use std::io::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

use super::cdp::client::{InspectProxyHandle, RawCdpMessage};

/// Counter for unique attach IDs so concurrent connections don't collide.
static ATTACH_ID: AtomicI64 = AtomicI64::new(-1000);

/// Lightweight HTTP + WebSocket server for `agent-browser inspect`.
///
/// Serves two purposes:
/// - `GET /` redirects to Chrome's built-in DevTools frontend with `ws=` pointing to this server
/// - WebSocket connections create a dedicated CDP session via `Target.attachToTarget` and proxy
///   CDP messages through the daemon's existing browser-level connection, injecting/stripping
///   `sessionId` so the DevTools frontend sees a page-level view
pub struct InspectServer {
    port: u16,
    token: String,
    _handle: tokio::task::JoinHandle<()>,
}

impl InspectServer {
    /// Start the inspect proxy server.
    ///
    /// - `proxy_handle`: lightweight handle for sending/receiving raw CDP messages
    /// - `target_id`: the CDP target ID of the page to inspect
    /// - `chrome_host_port`: the Chrome debug server address (e.g. "127.0.0.1:9222")
    pub async fn start(
        proxy_handle: InspectProxyHandle,
        target_id: String,
        chrome_host_port: String,
    ) -> Result<Self, String> {
        let token = crate::control_token::generate_token()?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("Failed to bind inspect server: {}", e))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Failed to get local addr: {}", e))?
            .port();

        let proxy = Arc::new(proxy_handle);
        let token_arc: Arc<str> = Arc::from(token.as_str());

        let handle = tokio::spawn(accept_loop(
            listener,
            proxy,
            target_id,
            chrome_host_port,
            port,
            token_arc,
        ));

        Ok(Self {
            port,
            token,
            _handle: handle,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Authenticated local entrypoint URL to open in a browser.
    pub fn entry_url(&self) -> String {
        format!("http://127.0.0.1:{}/?token={}", self.port, self.token)
    }

    pub fn shutdown(self) {
        self._handle.abort();
    }
}

async fn accept_loop(
    listener: TcpListener,
    proxy: Arc<InspectProxyHandle>,
    target_id: String,
    chrome_host_port: String,
    proxy_port: u16,
    token: Arc<str>,
) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => continue,
        };

        let proxy = proxy.clone();
        let tid = target_id.clone();
        let chp = chrome_host_port.clone();
        let token = token.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, proxy, tid, chp, proxy_port, token).await {
                let _ = writeln!(std::io::stderr(), "[inspect] connection error: {}", e);
            }
        });
    }
}

async fn handle_connection(
    stream: tokio::net::TcpStream,
    proxy: Arc<InspectProxyHandle>,
    target_id: String,
    chrome_host_port: String,
    proxy_port: u16,
    token: Arc<str>,
) -> Result<(), String> {
    // Peek at the request line to determine routing WITHOUT consuming bytes.
    // This is critical: tokio_tungstenite::accept_async needs to read the full
    // HTTP upgrade request itself, so we must not consume anything for WS paths.
    let mut peek_buf = [0u8; 256];
    let n = stream
        .peek(&mut peek_buf)
        .await
        .map_err(|e| e.to_string())?;
    let peek = String::from_utf8_lossy(&peek_buf[..n]);
    let target = peek
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    let path = target.split(['?', '#']).next().unwrap_or(target);

    if path == "/ws" || path.starts_with("/ws/") {
        return handle_ws_proxy(stream, proxy, target_id, chrome_host_port, token).await;
    }

    if peek.starts_with("GET ") && path == "/" {
        let buf_reader = BufReader::new(stream);
        return handle_http_redirect(buf_reader, chrome_host_port, proxy_port, &token).await;
    }

    // Unknown request -- consume and respond 404
    let mut stream = stream;
    let mut discard = [0u8; 4096];
    let _ = stream.read(&mut discard).await;
    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

const MAX_HEADER_BYTES: usize = 8192;

async fn handle_http_redirect(
    buf_reader: BufReader<tokio::net::TcpStream>,
    chrome_host_port: String,
    proxy_port: u16,
    expected_token: &str,
) -> Result<(), String> {
    let mut br = buf_reader;
    let mut total_bytes = 0usize;
    let mut request_head = String::new();
    loop {
        let mut line = String::new();
        let n = br.read_line(&mut line).await.map_err(|e| e.to_string())?;
        total_bytes += n;
        request_head.push_str(&line);
        if line == "\r\n" || line == "\n" || line.is_empty() || total_bytes > MAX_HEADER_BYTES {
            break;
        }
    }

    let target = request_head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let mut stream = br.into_inner();
    if !crate::control_token::verify_header_or_query_token(&request_head, target, expected_token) {
        let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }

    let location = format!(
        "http://{}/devtools/devtools_app.html?ws=127.0.0.1:{}/ws/{}",
        chrome_host_port, proxy_port, expected_token
    );
    let body = format!(
        "<html><body>Redirecting to <a href=\"{url}\">{url}</a></body></html>",
        url = location
    );
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        location,
        body.len(),
        body
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn inspect_ws_token_from_request(req: &Request) -> Option<&str> {
    if let Some(tok) = req
        .headers()
        .get(crate::control_token::CONTROL_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        return Some(tok);
    }
    if let Some(tok) = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, cred) = v.split_once(' ')?;
            let cred = cred.trim();
            (scheme.eq_ignore_ascii_case("bearer") && !cred.is_empty()).then_some(cred)
        })
    {
        return Some(tok);
    }
    if let Some(tok) = req
        .uri()
        .path_and_query()
        .and_then(|pq| crate::control_token::extract_query_token(pq.as_str()))
    {
        return Some(tok);
    }
    req.uri()
        .path()
        .strip_prefix("/ws/")
        .filter(|s| !s.is_empty() && !s.contains('/'))
}

#[allow(clippy::result_large_err)]
async fn handle_ws_proxy(
    stream: tokio::net::TcpStream,
    proxy: Arc<InspectProxyHandle>,
    target_id: String,
    chrome_host_port: String,
    expected_token: Arc<str>,
) -> Result<(), String> {
    let ws_stream = tokio_tungstenite::accept_hdr_async(stream, |req: &Request, resp: Response| {
        let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
        if !inspect_origin_allowed(origin, &chrome_host_port) {
            let err: ErrorResponse = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Some("Forbidden".to_string()))
                .unwrap();
            return Err(err);
        }
        let token_ok = inspect_ws_token_from_request(req)
            .is_some_and(|tok| crate::control_token::constant_time_eq(&expected_token, tok));
        if !token_ok {
            let err: ErrorResponse = Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Some("Unauthorized".to_string()))
                .unwrap();
            return Err(err);
        }
        Ok(resp)
    })
    .await
    .map_err(|e| format!("WebSocket handshake failed: {}", e))?;

    // Create a dedicated CDP session for this DevTools connection.
    // Each connection gets its own session so domain enablements (DOM.enable, etc.)
    // always trigger fresh initial state dumps from Chrome.
    let attach_id = ATTACH_ID.fetch_sub(1, Ordering::SeqCst);
    let attach_cmd = format!(
        r#"{{"id":{},"method":"Target.attachToTarget","params":{{"targetId":"{}","flatten":true}}}}"#,
        attach_id, target_id
    );

    // Subscribe BEFORE sending so we don't miss the response (tokio broadcast
    // receivers only deliver messages to receivers that already exist).
    let mut raw_rx = proxy.subscribe_raw();

    proxy
        .send_raw(attach_cmd)
        .await
        .map_err(|e| format!("Failed to send attachToTarget: {}", e))?;

    // Wait for the attachToTarget response to extract the session ID
    let session_id = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        wait_for_attach_session_id(&mut raw_rx, attach_id),
    )
    .await
    .map_err(|_| "Timed out waiting for attachToTarget response".to_string())?
    .map_err(|e| format!("Failed to create DevTools session: {}", e))?;

    let (ws_tx, mut ws_rx) = ws_stream.split();
    let ws_tx = Arc::new(Mutex::new(ws_tx));

    let mut raw_rx = proxy.subscribe_raw();
    let ws_tx_clone = ws_tx.clone();
    let session_id_clone = session_id.clone();

    // Chrome -> DevTools: forward messages matching our session, strip sessionId
    let mut chrome_to_devtools = tokio::spawn(async move {
        loop {
            let raw_msg = match raw_rx.recv().await {
                Ok(msg) => msg,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[inspect] warning: dropped {} CDP messages (channel lag)",
                        n
                    );
                    continue;
                }
                Err(_) => break,
            };

            if raw_msg.session_id.as_deref() != Some(&session_id_clone) {
                continue;
            }

            let stripped = strip_session_id(&raw_msg.text);

            let mut tx = ws_tx_clone.lock().await;
            if tx.send(Message::Text(stripped)).await.is_err() {
                break;
            }
        }
    });

    // DevTools -> Chrome: inject sessionId and forward
    let proxy_for_send = proxy.clone();
    let session_id_for_send = session_id.clone();
    let mut devtools_to_chrome = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            let text = match msg {
                Message::Text(t) => t,
                Message::Close(_) => break,
                _ => continue,
            };

            let injected = inject_session_id(&text, &session_id_for_send);
            if proxy_for_send.send_raw(injected).await.is_err() {
                break;
            }
        }
    });

    tokio::select! {
        _ = &mut chrome_to_devtools => {
            devtools_to_chrome.abort();
        },
        _ = &mut devtools_to_chrome => {
            chrome_to_devtools.abort();
        },
    }

    // Clean up the CDP session so Chrome doesn't leak attached targets
    let detach_cmd = format!(
        r#"{{"id":{},"method":"Target.detachFromTarget","params":{{"sessionId":"{}"}}}}"#,
        ATTACH_ID.fetch_sub(1, Ordering::SeqCst),
        session_id
    );
    let _ = proxy.send_raw(detach_cmd).await;

    Ok(())
}

/// Wait for the `Target.attachToTarget` response and return its session ID.
///
/// The raw broadcast channel drops messages for a receiver that falls behind
/// heavy CDP traffic. A lag only means earlier messages were skipped, so the
/// wait continues; only a closed channel ends it.
async fn wait_for_attach_session_id(
    raw_rx: &mut tokio::sync::broadcast::Receiver<RawCdpMessage>,
    attach_id: i64,
) -> Result<String, String> {
    loop {
        let raw_msg = match raw_rx.recv().await {
            Ok(msg) => msg,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "[inspect] warning: dropped {} CDP messages while waiting for attach (channel lag)",
                    n
                );
                continue;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                return Err("raw message channel closed".to_string());
            }
        };

        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_msg.text) {
            if val.get("id").and_then(|v| v.as_i64()) == Some(attach_id) {
                if let Some(sid) = val
                    .get("result")
                    .and_then(|r| r.get("sessionId"))
                    .and_then(|s| s.as_str())
                {
                    return Ok(sid.to_string());
                }
                return Err("attachToTarget failed".to_string());
            }
        }
    }
}

/// Return whether a WebSocket handshake Origin points at the local Chrome instance.
fn inspect_origin_allowed(origin: Option<&str>, chrome_host_port: &str) -> bool {
    match origin {
        None => true,
        Some(o) => o.eq_ignore_ascii_case(&format!("http://{}", chrome_host_port)),
    }
}

fn inject_session_id(json: &str, session_id: &str) -> String {
    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(json) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "sessionId".to_string(),
                serde_json::Value::String(session_id.to_string()),
            );
        }
        serde_json::to_string(&val).unwrap_or_else(|_| json.to_string())
    } else {
        json.to_string()
    }
}

fn strip_session_id(json: &str) -> String {
    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(json) {
        if let Some(obj) = val.as_object_mut() {
            obj.remove("sessionId");
        }
        serde_json::to_string(&val).unwrap_or_else(|_| json.to_string())
    } else {
        json.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inject_session_id() {
        let input = r#"{"id":1,"method":"DOM.getDocument"}"#;
        let result = inject_session_id(input, "abc123");
        let parsed: serde_json::Value = serde_json::from_str(&result).expect("valid JSON");
        assert_eq!(parsed["sessionId"], "abc123");
        assert_eq!(parsed["method"], "DOM.getDocument");
        assert_eq!(parsed["id"], 1);
    }

    #[test]
    fn test_inject_session_id_empty_object() {
        let result = inject_session_id("{}", "abc");
        let parsed: serde_json::Value = serde_json::from_str(&result).expect("valid JSON");
        assert_eq!(parsed["sessionId"], "abc");
    }

    #[test]
    fn test_strip_session_id() {
        let input = r#"{"id":1,"result":{},"sessionId":"abc123"}"#;
        let result = strip_session_id(input);
        let parsed: serde_json::Value = serde_json::from_str(&result).expect("valid JSON");
        assert!(parsed.get("sessionId").is_none());
        assert_eq!(parsed["id"], 1);
    }

    #[test]
    fn test_inspect_origin_allowed() {
        assert!(inspect_origin_allowed(None, "127.0.0.1:9222"));
        assert!(inspect_origin_allowed(
            Some("http://127.0.0.1:9222"),
            "127.0.0.1:9222"
        ));
        assert!(!inspect_origin_allowed(
            Some("https://evil.example"),
            "127.0.0.1:9222"
        ));
        assert!(!inspect_origin_allowed(
            Some("http://localhost:3000"),
            "127.0.0.1:9222"
        ));
        assert!(!inspect_origin_allowed(Some("null"), "127.0.0.1:9222"));
    }

    #[test]
    fn test_inject_then_strip_roundtrip() {
        let input = r#"{"id":42,"method":"Runtime.evaluate"}"#;
        let injected = inject_session_id(input, "sess1");
        let stripped = strip_session_id(&injected);
        let original: serde_json::Value = serde_json::from_str(input).unwrap();
        let result: serde_json::Value = serde_json::from_str(&stripped).unwrap();
        assert_eq!(original, result);
    }

    fn raw_msg(text: String) -> RawCdpMessage {
        RawCdpMessage {
            text,
            session_id: None,
        }
    }

    #[tokio::test]
    async fn test_wait_for_attach_session_id_survives_lagged_channel() {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<RawCdpMessage>(4);

        // Overflow the channel with unrelated traffic so the receiver lags
        // before the attach response arrives.
        for id in 0..64 {
            tx.send(raw_msg(format!(
                r#"{{"id":{},"method":"Page.frameNavigated"}}"#,
                id
            )))
            .expect("receiver is alive");
        }

        let attach_id = -1001;
        tx.send(raw_msg(format!(
            r#"{{"id":{},"result":{{"sessionId":"sid-1"}}}}"#,
            attach_id
        )))
        .expect("receiver is alive");

        let session_id = wait_for_attach_session_id(&mut rx, attach_id)
            .await
            .expect("a lagged channel must not abort the attach wait");
        assert_eq!(session_id, "sid-1");
    }

    #[tokio::test]
    async fn test_inspect_server_requires_token_on_http_and_ws() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let (raw_tx, _) = tokio::sync::broadcast::channel::<RawCdpMessage>(4);
        let handle = InspectProxyHandle::test_stub(raw_tx).await.unwrap();
        let server =
            InspectServer::start(handle, "target-1".to_string(), "127.0.0.1:9222".to_string())
                .await
                .expect("inspect server start");
        let port = server.port();
        let token = server.token().to_string();

        // HTTP redirect without token must return 401.
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        client
            .write_all(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "{resp}");

        // HTTP redirect with valid token redirects to /ws/<token>.
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        client
            .write_all(
                format!("GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 302 Found"), "{resp}");
        assert!(resp.contains(&format!("/ws/{token}")), "{resp}");

        // WS without token must fail with 401.
        let err = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/ws"))
            .await
            .expect_err("tokenless inspect ws must fail");
        assert!(
            matches!(
                err,
                tokio_tungstenite::tungstenite::Error::Http(ref r) if r.status() == 401
            ),
            "unexpected error: {err:?}"
        );

        // WS with wrong origin must fail with 403 even with valid token.
        let mut bad_origin_req = format!("ws://127.0.0.1:{port}/ws/{token}")
            .into_client_request()
            .unwrap();
        bad_origin_req
            .headers_mut()
            .insert("origin", "https://evil.example".parse().unwrap());
        let err = tokio_tungstenite::connect_async(bad_origin_req)
            .await
            .expect_err("foreign origin inspect ws must fail");
        assert!(
            matches!(
                err,
                tokio_tungstenite::tungstenite::Error::Http(ref r) if r.status() == 403
            ),
            "unexpected error: {err:?}"
        );

        server.shutdown();
    }

    #[tokio::test]
    async fn test_wait_for_attach_session_id_reports_closed_channel() {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<RawCdpMessage>(4);
        drop(tx);

        let err = wait_for_attach_session_id(&mut rx, -1001)
            .await
            .expect_err("a closed channel must fail");
        assert_eq!(err, "raw message channel closed");
    }
}
