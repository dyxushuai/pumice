//! Minimal async HTTP/1.1 client over a Unix domain socket for Firecracker's local API server,
//! supporting both one-shot requests and persistent HTTP/1.1 keep-alive connections (`VmmApiClient`).

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tracing::warn;

const INITIAL_WRITE_BUF_CAP: usize = 512;
const INITIAL_READ_BUF_CAP: usize = 1024;
const MAX_RETAINED_BUF_CAP: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug)]
struct KeepAliveConn {
    stream: UnixStream,
    write_buf: Vec<u8>,
    read_buf: Vec<u8>,
}

impl KeepAliveConn {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            write_buf: Vec::with_capacity(INITIAL_WRITE_BUF_CAP),
            read_buf: Vec::with_capacity(INITIAL_READ_BUF_CAP),
        }
    }

    fn trim_buffers(&mut self) {
        if self.write_buf.capacity() > MAX_RETAINED_BUF_CAP {
            self.write_buf = Vec::with_capacity(INITIAL_WRITE_BUF_CAP);
        }
        if self.read_buf.capacity() > MAX_RETAINED_BUF_CAP {
            self.read_buf = Vec::with_capacity(INITIAL_READ_BUF_CAP);
        }
    }
}

/// Failure classification for a single HTTP/1.1 keep-alive round-trip.
enum RoundTripError {
    /// Cached keep-alive socket was closed by peer before responding; safe to reconnect once.
    StaleConnection(anyhow::Error),
    /// Hard protocol or I/O failure on an active exchange; must not be retried automatically.
    Fatal(anyhow::Error),
}

struct ParsedHeaders {
    status_code: u16,
    content_length: Option<usize>,
    connection_close: bool,
}

fn parse_response_headers(header_bytes: &[u8]) -> Result<ParsedHeaders> {
    let header_str = std::str::from_utf8(header_bytes)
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
    let mut connection_close = false;
    for line in header_lines {
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .with_context(|| format!("invalid Content-Length header '{value}'"))?,
                );
            } else if trimmed_name.eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
            {
                connection_close = true;
            }
        }
    }

    Ok(ParsedHeaders {
        status_code,
        content_length,
        connection_close,
    })
}

fn is_stale_write_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

struct RoundTripResponse {
    status_code: u16,
    body_range: std::ops::Range<usize>,
    should_close: bool,
}

async fn execute_round_trip(
    conn: &mut KeepAliveConn,
    method: &str,
    path: &str,
    body: &[u8],
    keep_alive: bool,
    reused: bool,
) -> std::result::Result<RoundTripResponse, RoundTripError> {
    conn.write_buf.clear();
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    // Write headers + body into one contiguous buffer so `write_all` sends the full request in a
    // single UDS write syscall (avoiding split epoll wakeups in Firecracker's `micro_http`).
    let _ = write!(
        &mut conn.write_buf,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    conn.write_buf.extend_from_slice(body);

    if let Err(err) = conn.stream.write_all(&conn.write_buf).await {
        if reused && is_stale_write_error(&err) {
            return Err(RoundTripError::StaleConnection(anyhow::Error::from(err)));
        }
        return Err(RoundTripError::Fatal(anyhow::Error::from(err)));
    }

    conn.read_buf.clear();
    let header_end = loop {
        if let Some(pos) = conn.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if conn.read_buf.len() > MAX_HEADER_BYTES {
            return Err(RoundTripError::Fatal(anyhow!(
                "Firecracker HTTP response headers exceeded {MAX_HEADER_BYTES} bytes"
            )));
        }
        if conn.read_buf.len() == conn.read_buf.capacity() {
            conn.read_buf.reserve(4096);
        }
        match conn.stream.read_buf(&mut conn.read_buf).await {
            Ok(0) => {
                let err =
                    anyhow!("malformed HTTP response from Firecracker (EOF before header end)");
                if reused && conn.read_buf.is_empty() {
                    return Err(RoundTripError::StaleConnection(err));
                }
                return Err(RoundTripError::Fatal(err));
            }
            Ok(_) => {}
            Err(err) => {
                if reused && conn.read_buf.is_empty() && is_stale_write_error(&err) {
                    return Err(RoundTripError::StaleConnection(anyhow::Error::from(err)));
                }
                return Err(RoundTripError::Fatal(anyhow::Error::from(err)));
            }
        }
    };

    let parsed =
        parse_response_headers(&conn.read_buf[..header_end]).map_err(RoundTripError::Fatal)?;
    let body_start = header_end + 4;
    let mut should_close = !keep_alive || parsed.connection_close;

    let body_end = if matches!(parsed.status_code, 204 | 304) || parsed.content_length == Some(0) {
        body_start
    } else if let Some(expected_len) = parsed.content_length {
        let target_len = body_start.saturating_add(expected_len);
        while conn.read_buf.len() < target_len {
            let remaining = target_len - conn.read_buf.len();
            if conn.read_buf.capacity() < target_len {
                conn.read_buf.reserve(remaining.max(4096));
            }
            let n = conn
                .stream
                .read_buf(&mut conn.read_buf)
                .await
                .map_err(|e| RoundTripError::Fatal(anyhow::Error::from(e)))?;
            if n == 0 {
                return Err(RoundTripError::Fatal(anyhow!(
                    "truncated HTTP response body from Firecracker (got {} of {expected_len} bytes)",
                    conn.read_buf.len().saturating_sub(body_start)
                )));
            }
        }
        target_len
    } else {
        // Response has no Content-Length; read until EOF and mark the connection closed.
        should_close = true;
        conn.stream
            .read_to_end(&mut conn.read_buf)
            .await
            .map_err(|e| RoundTripError::Fatal(anyhow::Error::from(e)))?;
        conn.read_buf.len()
    };

    if conn.read_buf.len() > body_end {
        // Unexpected pipelined/trailing bytes: never reuse a potentially desynchronized stream.
        should_close = true;
    }

    if parsed.status_code >= 500 {
        warn!(
            status_code = parsed.status_code,
            path, "Firecracker API returned 5xx"
        );
    }

    Ok(RoundTripResponse {
        status_code: parsed.status_code,
        body_range: body_start..body_end,
        should_close,
    })
}

/// Persistent HTTP/1.1 keep-alive client over a single Firecracker `api.sock` Unix domain socket.
///
/// Reuses one connected `UnixStream` plus its request/response buffers across API calls so hot
/// paths like `PUT /vm/rollback` execute with zero `connect()`/`accept()`/`close()` syscalls and
/// zero per-request buffer allocations.
#[derive(Debug)]
pub struct VmmApiClient {
    sock_path: PathBuf,
    conn: Mutex<Option<KeepAliveConn>>,
}

impl VmmApiClient {
    /// Create a new client targeting `sock_path` (connects lazily or via [`Self::seed_stream`]).
    #[must_use]
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            conn: Mutex::new(None),
        }
    }

    /// Adopt an already-connected `UnixStream` (e.g., from readiness probing) so the very first
    /// API request skips `UnixStream::connect`.
    pub async fn seed_stream(&self, stream: UnixStream) {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(KeepAliveConn::new(stream));
        }
    }

    /// Explicitly close any cached keep-alive connection.
    pub async fn close(&self) {
        let mut guard = self.conn.lock().await;
        *guard = None;
    }

    /// Send an HTTP/1.1 keep-alive request and pass `(status_code, response_body_slice)` to
    /// `parse` without allocating an owned body `Vec<u8>`.
    pub async fn request_with<T, F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        parse: F,
    ) -> Result<T>
    where
        F: FnOnce(u16, &[u8]) -> Result<T>,
    {
        let mut guard = self.conn.lock().await;

        if let Some(ref mut conn) = *guard {
            match execute_round_trip(conn, method, path, body, true, true).await {
                Ok(resp) => {
                    let result = parse(resp.status_code, &conn.read_buf[resp.body_range]);
                    conn.trim_buffers();
                    if resp.should_close {
                        *guard = None;
                    }
                    return result;
                }
                Err(RoundTripError::StaleConnection(_)) => {
                    // Peer closed an idle keep-alive socket before responding; reconnect once.
                    *guard = None;
                }
                Err(RoundTripError::Fatal(err)) => {
                    *guard = None;
                    return Err(err);
                }
            }
        }

        let stream = UnixStream::connect(&self.sock_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to Firecracker API {}",
                    self.sock_path.display()
                )
            })?;
        let mut conn = KeepAliveConn::new(stream);
        match execute_round_trip(&mut conn, method, path, body, true, false).await {
            Ok(resp) => {
                let result = parse(resp.status_code, &conn.read_buf[resp.body_range]);
                conn.trim_buffers();
                if !resp.should_close {
                    *guard = Some(conn);
                }
                result
            }
            Err(RoundTripError::StaleConnection(err) | RoundTripError::Fatal(err)) => Err(err),
        }
    }

    /// Send an HTTP/1.1 keep-alive request and return `(status_code, response_body_bytes)`.
    pub async fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        self.request_with(method, path, body, |status, slice| {
            Ok((status, slice.to_vec()))
        })
        .await
    }
}

/// Send a one-shot HTTP/1.1 request with a JSON body over a Unix domain socket and return
/// `(status_code, response_body_bytes)`.
pub async fn http_request_uds(
    sock_path: &Path,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let stream = UnixStream::connect(sock_path).await.with_context(|| {
        format!(
            "failed to connect to Firecracker API {}",
            sock_path.display()
        )
    })?;
    let mut conn = KeepAliveConn::new(stream);
    match execute_round_trip(&mut conn, method, path, body, false, false).await {
        Ok(resp) => Ok((resp.status_code, conn.read_buf[resp.body_range].to_vec())),
        Err(RoundTripError::StaleConnection(err) | RoundTripError::Fatal(err)) => Err(err),
    }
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

    #[tokio::test]
    async fn vmm_api_client_reuses_single_keepalive_connection_and_reconnects_on_idle_close() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            // Accept #1: serve TWO sequential requests on the SAME persistent UDS connection,
            // then close the socket after the second response.
            let (mut conn1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];

            let n1 = conn1.read(&mut buf).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(req1.contains("Connection: keep-alive"));
            assert!(req1.contains("PATCH /vm HTTP/1.1"));
            conn1
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .unwrap();

            let n2 = conn1.read(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.contains("PUT /vm/rollback HTTP/1.1"));
            assert!(req2.contains("\"epoch_id\":1"));
            let body2 = r#"{"epoch_id":1,"dirty_pages_discarded":16,"rollback_us":220}"#;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nServer: Firecracker API\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body2}",
                body2.len()
            );
            conn1.write_all(resp2.as_bytes()).await.unwrap();
            // Simulate server closing the idle keep-alive socket unexpectedly after req #2.
            drop(conn1);

            // Accept #2: client must transparently reconnect once and complete req #3.
            let (mut conn2, _) = listener.accept().await.unwrap();
            let n3 = conn2.read(&mut buf).await.unwrap();
            let req3 = String::from_utf8_lossy(&buf[..n3]);
            assert!(req3.contains("PUT /vm/rollback HTTP/1.1"));
            assert!(req3.contains("\"epoch_id\":2"));
            let body3 = r#"{"epoch_id":2,"dirty_pages_discarded":32,"rollback_us":190}"#;
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nServer: Firecracker API\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body3}",
                body3.len()
            );
            conn2.write_all(resp3.as_bytes()).await.unwrap();
        });

        let client = VmmApiClient::new(sock.clone());
        let (s1, b1) = client
            .request("PATCH", "/vm", br#"{"state":"Resumed"}"#)
            .await
            .unwrap();
        assert_eq!(s1, 204);
        assert!(b1.is_empty());

        let rb1: VmmRollbackResponse = client
            .request_with(
                "PUT",
                "/vm/rollback",
                br#"{"epoch_id":1}"#,
                |status, body| {
                    assert_eq!(status, 200);
                    Ok(serde_json::from_slice(body)?)
                },
            )
            .await
            .unwrap();
        assert_eq!(rb1.epoch_id, 1);
        assert_eq!(rb1.dirty_pages_discarded, 16);

        // Give the server task a moment to drop `conn1` so the next request hits a stale socket.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let rb2: VmmRollbackResponse = client
            .request_with(
                "PUT",
                "/vm/rollback",
                br#"{"epoch_id":2}"#,
                |status, body| {
                    assert_eq!(status, 200);
                    Ok(serde_json::from_slice(body)?)
                },
            )
            .await
            .unwrap();
        assert_eq!(rb2.epoch_id, 2);
        assert_eq!(rb2.dirty_pages_discarded, 32);

        srv.await.unwrap();
    }
}
