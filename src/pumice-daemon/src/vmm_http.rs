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

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from Firecracker (missing header end)"))?;

    let header_str = std::str::from_utf8(&raw[..header_end])
        .context("non-UTF-8 HTTP response headers from Firecracker")?;
    let status_line = header_str
        .lines()
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line from Firecracker"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("missing HTTP status code in '{status_line}'"))?
        .parse::<u16>()
        .with_context(|| format!("invalid HTTP status code in '{status_line}'"))?;

    let body_bytes = raw[header_end + 4..].to_vec();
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
}
