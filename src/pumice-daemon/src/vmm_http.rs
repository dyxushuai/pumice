//! Minimal async HTTP/1.1 client over a Unix domain socket for Firecracker's local API server.

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::warn;

/// Send an HTTP/1.1 request with a JSON body over a Unix domain socket and return
/// `(status_code, response_body_bytes)`.
pub async fn http_request_uds(
    sock_path: &Path,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let mut stream = UnixStream::connect(sock_path).await.with_context(|| {
        format!(
            "failed to connect to Firecracker API {}",
            sock_path.display()
        )
    })?;

    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(512);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(anyhow!(
                "malformed HTTP response from Firecracker (EOF before header end)"
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let header_str = std::str::from_utf8(&raw[..header_end])
        .context("non-UTF-8 HTTP response headers from Firecracker")?;
    let mut header_lines = header_str.lines();
    let status_line = header_lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line from Firecracker"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("missing HTTP status code in '{status_line}'"))?
        .parse::<u16>()
        .with_context(|| format!("invalid HTTP status code in '{status_line}'"))?;

    let mut content_length: Option<usize> = None;
    for line in header_lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .with_context(|| format!("invalid Content-Length header '{value}'"))?,
            );
        }
    }

    let body_start = header_end + 4;
    let body_bytes = if matches!(status_code, 204 | 304) || content_length == Some(0) {
        Vec::new()
    } else if let Some(expected_len) = content_length {
        while raw.len().saturating_sub(body_start) < expected_len {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(anyhow!(
                    "truncated HTTP response body from Firecracker (got {} of {expected_len} bytes)",
                    raw.len().saturating_sub(body_start)
                ));
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        raw[body_start..body_start + expected_len].to_vec()
    } else {
        stream.read_to_end(&mut raw).await?;
        raw[body_start..].to_vec()
    };

    if status_code >= 500 {
        warn!(status_code, path, "Firecracker API returned 5xx");
    }
    Ok((status_code, body_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmm_proc::VmmRollbackResponse;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn http_request_uds_roundtrips_json_and_status() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /vm/rollback HTTP/1.1"));
            assert!(req.contains("\"epoch_id\":7"));
            let body = r#"{"epoch_id":7,"dirty_pages_discarded":42,"rollback_us":350}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(resp.as_bytes()).await.unwrap();
        });

        let (status, body) = http_request_uds(&sock, "PUT", "/vm/rollback", br#"{"epoch_id":7}"#)
            .await
            .unwrap();
        assert_eq!(status, 200);
        let parsed: VmmRollbackResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed,
            VmmRollbackResponse {
                epoch_id: 7,
                dirty_pages_discarded: 42,
                rollback_us: 350,
            }
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn http_request_uds_does_not_hang_on_keepalive_204_and_200() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            // Connection 1: 204 No Content on keep-alive socket (never closed by server first).
            let (mut conn1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = conn1.read(&mut buf).await.unwrap();
            conn1
                .write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\n\r\n")
                .await
                .unwrap();

            // Connection 2: 200 OK with Content-Length on keep-alive socket.
            let (mut conn2, _) = listener.accept().await.unwrap();
            let _ = conn2.read(&mut buf).await.unwrap();
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            conn2.write_all(resp.as_bytes()).await.unwrap();

            // Wait for client to close both connections (proving client didn't block on EOF).
            let _ = conn1.read(&mut buf).await;
            let _ = conn2.read(&mut buf).await;
        });

        let (st1, b1) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            http_request_uds(&sock, "PUT", "/machine-config", b"{}"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(st1, 204);
        assert!(b1.is_empty());

        let (st2, b2) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            http_request_uds(&sock, "GET", "/version", b""),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(st2, 200);
        assert_eq!(b2, br#"{"ok":true}"#);
        srv.await.unwrap();
    }
}
