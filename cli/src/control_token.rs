//! Shared capability token and owner-only filesystem helpers for the local
//! control plane (daemon IPC, stream server, dashboard, and inspect proxy).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Filename storing the per-socket-directory control capability token.
pub(crate) const CONTROL_TOKEN_FILE: &str = ".control-token";

/// HTTP header accepted for control-plane authentication.
pub(crate) const CONTROL_TOKEN_HEADER: &str = "x-agent-browser-token";

/// Length in ASCII hex characters of a 256-bit capability token.
pub(crate) const TOKEN_HEX_LEN: usize = 64;

/// Constant-time comparison for secret tokens to avoid timing side channels.
pub(crate) fn constant_time_eq(expected: &str, provided: &str) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    expected
        .bytes()
        .zip(provided.bytes())
        .fold(0u8, |diff, (left, right)| diff | (left ^ right))
        == 0
}

/// Returns true when `value` is a 64-character ASCII hexadecimal token.
pub(crate) fn is_valid_token(value: &str) -> bool {
    value.len() == TOKEN_HEX_LEN && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Generate a cryptographically random 256-bit hex capability token.
pub(crate) fn generate_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("Failed to generate control token: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Path to the control token file in `socket_dir`.
pub(crate) fn token_path_in(socket_dir: &Path) -> PathBuf {
    socket_dir.join(CONTROL_TOKEN_FILE)
}

/// Creates `dir` (including missing parents) with owner-only `0700`
/// permissions on Unix, and tightens an existing directory to `0700`.
pub(crate) fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Writes `bytes` to `path` with owner-only `0600` permissions on Unix,
/// refusing to follow a symlink at `path`.
pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = fs::OpenOptions::new();
        opts.create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut file = opts.open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.set_len(0)?;
        file.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)
    }
}

/// Restricts an existing file or Unix domain socket to owner-only `0600`.
#[cfg(unix)]
pub(crate) fn set_private_mode(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) fn set_private_mode(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Reads an existing valid control token from `socket_dir` without creating one.
pub(crate) fn read_token(socket_dir: &Path) -> Option<String> {
    let path = token_path_in(socket_dir);
    let raw = read_private_regular_file(&path).ok()?;
    let trimmed = raw.trim();
    is_valid_token(trimmed).then(|| trimmed.to_string())
}

fn read_private_regular_file(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control token path is not a regular file",
            ));
        }
        let current_uid = unsafe { libc::geteuid() };
        if meta.uid() != current_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "control token file is not owned by the current user",
            ));
        }
        if meta.mode() & 0o077 != 0 {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        let mut out = String::new();
        file.read_to_string(&mut out)?;
        Ok(out)
    }
    #[cfg(not(unix))]
    {
        let mut file = opts.open(path)?;
        let mut out = String::new();
        file.read_to_string(&mut out)?;
        Ok(out)
    }
}

/// Loads the control token for `socket_dir`, creating a fresh 256-bit random
/// token atomically (0600 on Unix inside a 0700 dir) if none exists.
pub(crate) fn load_or_create(socket_dir: &Path) -> Result<String, String> {
    ensure_private_dir(socket_dir)
        .map_err(|e| format!("Failed to create socket directory: {e}"))?;

    if let Some(existing) = read_token(socket_dir) {
        return Ok(existing);
    }

    let path = token_path_in(socket_dir);
    let token = generate_token()?;
    let tmp_path = socket_dir.join(format!(
        "{CONTROL_TOKEN_FILE}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create temporary control token file: {e}"))?;
        if let Err(e) = file.write_all(format!("{token}\n").as_bytes()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to write temporary control token file: {e}"));
        }
    }

    let link_result = fs::hard_link(&tmp_path, &path);
    let _ = fs::remove_file(&tmp_path);
    match link_result {
        Ok(()) => Ok(token),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read_token(socket_dir)
            .ok_or_else(|| "Control token file exists but is invalid or unreadable".to_string()),
        Err(_) => {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(mut file) => {
                    file.write_all(format!("{token}\n").as_bytes())
                        .map_err(|e| format!("Failed to write control token file: {e}"))?;
                    Ok(token)
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read_token(socket_dir)
                    .ok_or_else(|| {
                        "Control token file exists but is invalid or unreadable".to_string()
                    }),
                Err(e) => Err(format!("Failed to create control token file: {e}")),
            }
        }
    }
}

/// Extract a control token from an HTTP request header block via
/// `X-Agent-Browser-Token` or `Authorization: Bearer <token>`.
pub(crate) fn extract_header_token(headers: &str) -> Option<&str> {
    let header_block = headers
        .find("\r\n\r\n")
        .or_else(|| headers.find("\n\n"))
        .map(|end| &headers[..end])
        .unwrap_or(headers);

    for line in header_block.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case(CONTROL_TOKEN_HEADER) && !value.is_empty() {
            return Some(value);
        }
        if name.eq_ignore_ascii_case("authorization") {
            if let Some((scheme, cred)) = value.split_once(' ') {
                let cred = cred.trim();
                if scheme.eq_ignore_ascii_case("bearer") && !cred.is_empty() {
                    return Some(cred);
                }
            }
        }
    }
    None
}

/// Extract a `token` query parameter from a request target such as
/// `/ws?token=<hex>&foo=bar`. Used only where browser APIs cannot set custom
/// headers (WebSocket upgrades and browser redirect entrypoints).
pub(crate) fn extract_query_token(target: &str) -> Option<&str> {
    let query = target.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == "token" && !v.is_empty()).then_some(v)
    })
}

/// Validate a header-supplied token against `expected` in constant time.
pub(crate) fn verify_header_token(request: &str, expected: &str) -> bool {
    extract_header_token(request).is_some_and(|provided| constant_time_eq(expected, provided))
}

/// Validate a token from headers or the `token` query parameter (for WebSocket
/// upgrades where browsers cannot send custom headers) in constant time.
pub(crate) fn verify_header_or_query_token(request: &str, target: &str, expected: &str) -> bool {
    extract_header_token(request)
        .or_else(|| extract_query_token(target))
        .is_some_and(|provided| constant_time_eq(expected, provided))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_checks_exact_match() {
        let token = generate_token().unwrap();
        assert!(constant_time_eq(&token, &token));
        assert!(!constant_time_eq(&token, &format!("{token}0")));
        assert!(!constant_time_eq(&token, &token[..token.len() - 1]));
        let mut flipped = token.clone();
        let replacement = if token.starts_with('0') { "1" } else { "0" };
        flipped.replace_range(0..1, replacement);
        assert!(!constant_time_eq(&token, &flipped));
    }

    #[test]
    fn load_or_create_persists_valid_token_and_reuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("sock");
        let first = load_or_create(&nested).unwrap();
        assert!(is_valid_token(&first));
        let second = load_or_create(&nested).unwrap();
        assert_eq!(first, second);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(token_path_in(&nested))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }

    #[test]
    fn extract_tokens_from_headers_and_query_ignores_body_lines() {
        let token = "a".repeat(64);
        let req_header = format!(
            "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:1\r\nX-Agent-Browser-Token: {token}\r\n\r\n"
        );
        assert_eq!(extract_header_token(&req_header), Some(token.as_str()));
        assert!(verify_header_token(&req_header, &token));

        let req_bearer = format!(
            "GET /api/tabs HTTP/1.1\r\nHost: 127.0.0.1:1\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        assert_eq!(extract_header_token(&req_bearer), Some(token.as_str()));

        let req_body_spoof = format!(
            "POST /api/command HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\nX-Agent-Browser-Token: {token}"
        );
        assert_eq!(extract_header_token(&req_body_spoof), None);
        assert!(!verify_header_token(&req_body_spoof, &token));

        assert_eq!(
            extract_query_token(&format!("/ws?foo=1&token={token}&bar=2")),
            Some(token.as_str())
        );
        assert_eq!(extract_query_token("/ws?foo=1"), None);
    }

    #[cfg(unix)]
    #[test]
    fn read_token_refuses_symlink_and_tightens_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let token = generate_token().unwrap();
        fs::write(&real, format!("{token}\n")).unwrap();
        let link = token_path_in(dir.path());
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(read_token(dir.path()), None);
        fs::remove_file(&link).unwrap();

        fs::write(&link, format!("{token}\n")).unwrap();
        fs::set_permissions(&link, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_token(dir.path()).as_deref(), Some(token.as_str()));
        let mode = fs::metadata(&link).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
