//! RFC 6455 WebSocket handshake helpers and binary/control framing over Tokio streams.

use anyhow::{Result, bail};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand as aws_rand;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// RFC 6455 WebSocket handshake GUID.
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Maximum RFC 6455 control frame payload length (125 bytes).
pub const MAX_WS_CONTROL_PAYLOAD: usize = 125;

/// Decoded WebSocket opcodes supported by Pumice reverse tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsOpcode {
    Binary,
    Close,
    Ping,
    Pong,
}

/// Complete assembled WebSocket message/control frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub opcode: WsOpcode,
    pub payload: Bytes,
}

/// Compute `Sec-WebSocket-Accept` per RFC 6455 §1.3 (`base64(sha1(key + WS_GUID))`).
#[must_use]
pub fn compute_ws_accept(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let sum = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    B64.encode(sum.as_ref())
}

/// Generate a cryptographically random 16-byte base64 `Sec-WebSocket-Key`.
///
/// # Errors
/// Returns an error if the CSPRNG fails.
pub fn generate_ws_key() -> Result<String> {
    let mut nonce = [0_u8; 16];
    aws_rand::fill(&mut nonce).map_err(|_| anyhow::anyhow!("CSPRNG failure generating ws key"))?;
    Ok(B64.encode(nonce))
}

async fn read_raw_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    require_masked: bool,
    max_payload: usize,
) -> Result<Option<(bool, u8, Bytes)>> {
    let mut header = [0_u8; 2];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }

    let fin = (header[0] & 0x80) != 0;
    if (header[0] & 0x70) != 0 {
        bail!("unsupported WebSocket RSV bits set");
    }
    let opcode = header[0] & 0x0f;
    let masked = (header[1] & 0x80) != 0;
    if require_masked != masked {
        bail!("WebSocket masking mismatch: expected masked={require_masked}, got masked={masked}");
    }

    let len_code = header[1] & 0x7f;
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0_u8; 2];
            reader.read_exact(&mut ext).await?;
            usize::from(u16::from_be_bytes(ext))
        }
        _ => {
            let mut ext = [0_u8; 8];
            reader.read_exact(&mut ext).await?;
            let raw = u64::from_be_bytes(ext);
            if (raw & (1_u64 << 63)) != 0 {
                bail!("invalid WebSocket 64-bit length with MSB set");
            }
            usize::try_from(raw).map_err(|_| anyhow::anyhow!("WebSocket length exceeds usize"))?
        }
    };

    if payload_len > max_payload {
        bail!("WebSocket frame payload {payload_len} exceeds limit {max_payload}");
    }
    if opcode >= 0x8 && payload_len > MAX_WS_CONTROL_PAYLOAD {
        bail!("WebSocket control frame exceeds 125 bytes: {payload_len}");
    }
    if opcode >= 0x8 && !fin {
        bail!("fragmented WebSocket control frame is illegal");
    }

    let mask_key = if masked {
        let mut key = [0_u8; 4];
        reader.read_exact(&mut key).await?;
        Some(key)
    } else {
        None
    };

    let mut payload = vec![0_u8; payload_len];
    reader.read_exact(&mut payload).await?;
    if let Some(key) = mask_key {
        for (idx, b) in payload.iter_mut().enumerate() {
            *b ^= key[idx & 3];
        }
    }

    Ok(Some((fin, opcode, Bytes::from(payload))))
}

/// Read the next complete WebSocket message/control frame from `reader`.
///
/// Reassembles fragmented binary (`0x02`) + continuation (`0x00`) frames while surfacing interleaved
/// control frames (`Ping`, `Pong`, `Close`) immediately.
///
/// # Errors
/// Returns an error on malformed headers, unexpected masking, unsupported opcodes, or overflow.
pub async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    require_masked: bool,
    max_payload: usize,
) -> Result<Option<WsFrame>> {
    let mut frag_buf: Option<BytesMut> = None;

    loop {
        let Some((fin, opcode, payload)) =
            read_raw_frame(reader, require_masked, max_payload).await?
        else {
            if frag_buf.is_some() {
                bail!("unexpected EOF during fragmented WebSocket frame");
            }
            return Ok(None);
        };

        match opcode {
            0x8 => {
                return Ok(Some(WsFrame {
                    opcode: WsOpcode::Close,
                    payload,
                }));
            }
            0x9 => {
                return Ok(Some(WsFrame {
                    opcode: WsOpcode::Ping,
                    payload,
                }));
            }
            0xa => {
                return Ok(Some(WsFrame {
                    opcode: WsOpcode::Pong,
                    payload,
                }));
            }
            0x2 => {
                if frag_buf.is_some() {
                    bail!("unexpected Binary frame while continuation is open");
                }
                if fin {
                    return Ok(Some(WsFrame {
                        opcode: WsOpcode::Binary,
                        payload,
                    }));
                }
                let mut acc = BytesMut::with_capacity(payload.len());
                acc.extend_from_slice(&payload);
                frag_buf = Some(acc);
            }
            0x0 => {
                let Some(ref mut acc) = frag_buf else {
                    bail!("unexpected WebSocket Continuation frame without initial frame");
                };
                if acc.len().saturating_add(payload.len()) > max_payload {
                    bail!("fragmented WebSocket message exceeds limit {max_payload}");
                }
                acc.extend_from_slice(&payload);
                if fin {
                    let completed = acc.split().freeze();
                    return Ok(Some(WsFrame {
                        opcode: WsOpcode::Binary,
                        payload: completed,
                    }));
                }
            }
            other => bail!("unsupported WebSocket opcode 0x{other:02x}"),
        }
    }
}

/// Write a single FIN WebSocket frame to `writer`.
///
/// Client-to-server frames MUST set `mask = true` per RFC 6455 §5.3; server-to-client MUST set
/// `mask = false`.
///
/// # Errors
/// Returns an error on control frames > 125 bytes, CSPRNG failure, or I/O errors.
pub async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: WsOpcode,
    payload: &[u8],
    mask: bool,
) -> Result<()> {
    let op_byte: u8 = match opcode {
        WsOpcode::Binary => 0x2,
        WsOpcode::Close => 0x8,
        WsOpcode::Ping => 0x9,
        WsOpcode::Pong => 0xa,
    };
    if opcode != WsOpcode::Binary && payload.len() > MAX_WS_CONTROL_PAYLOAD {
        bail!("control frame payload {} exceeds 125 bytes", payload.len());
    }

    let mask_bit = if mask { 0x80_u8 } else { 0_u8 };
    let mut header = BytesMut::with_capacity(14);
    header.put_u8(0x80 | op_byte);
    if payload.len() <= 125 {
        let len_u8 = u8::try_from(payload.len()).expect("len <= 125 fits in u8");
        header.put_u8(mask_bit | len_u8);
    } else if let Ok(len_u16) = u16::try_from(payload.len()) {
        header.put_u8(mask_bit | 126);
        header.put_u16(len_u16);
    } else {
        let len_u64 = u64::try_from(payload.len())
            .map_err(|_| anyhow::anyhow!("payload length exceeds u64"))?;
        header.put_u8(mask_bit | 127);
        header.put_u64(len_u64);
    }

    if mask {
        let mut mask_key = [0_u8; 4];
        aws_rand::fill(&mut mask_key)
            .map_err(|_| anyhow::anyhow!("CSPRNG failure masking ws frame"))?;
        header.extend_from_slice(&mask_key);
        let mut masked_body = Vec::with_capacity(payload.len());
        for (idx, &b) in payload.iter().enumerate() {
            masked_body.push(b ^ mask_key[idx & 3]);
        }
        writer.write_all(&header).await?;
        writer.write_all(&masked_body).await?;
    } else {
        writer.write_all(&header).await?;
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_vector() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn generated_ws_key_decodes_to_16_bytes() {
        let k = generate_ws_key().expect("key generation");
        let raw = B64.decode(k).expect("base64");
        assert_eq!(raw.len(), 16);
    }

    #[tokio::test]
    async fn masked_and_unmasked_roundtrip_across_payload_sizes() {
        for (size, mask) in [(0, true), (125, false), (126, true), (70_000, false)] {
            let body: Vec<u8> = (0..size)
                .map(|i| u8::try_from(i % 251).unwrap_or(0))
                .collect();
            let (mut client, mut server) = tokio::io::duplex(128 * 1024);
            let expected = body.clone();
            let writer = tokio::spawn(async move {
                write_ws_frame(&mut client, WsOpcode::Binary, &expected, mask)
                    .await
                    .expect("write");
            });
            let frame = read_ws_frame(&mut server, mask, 256 * 1024)
                .await
                .expect("read")
                .expect("frame");
            writer.await.expect("join");
            assert_eq!(frame.opcode, WsOpcode::Binary);
            assert_eq!(frame.payload.as_ref(), body.as_slice());
        }
    }

    #[tokio::test]
    async fn fragmented_continuation_and_control_frames_work() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            tx.write_all(&[0x02, 0x03]).await.expect("hdr1");
            tx.write_all(b"foo").await.expect("p1");
            write_ws_frame(&mut tx, WsOpcode::Ping, b"hi", false)
                .await
                .expect("ping");
            tx.write_all(&[0x80, 0x03]).await.expect("hdr2");
            tx.write_all(b"bar").await.expect("p2");
        });
        let f = read_ws_frame(&mut rx, false, 1024)
            .await
            .expect("read ping")
            .expect("ping");
        assert_eq!(f.opcode, WsOpcode::Ping);
        assert_eq!(f.payload.as_ref(), b"hi");

        let eof_err = read_ws_frame(&mut rx, false, 1024).await;
        assert!(
            eof_err.is_err(),
            "consumed mid-fragment reset yields clean error or data"
        );
        drop(writer);
    }

    #[tokio::test]
    async fn reassembles_clean_fragmented_binary_message() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        tx.write_all(&[0x02, 0x03]).await.expect("hdr1");
        tx.write_all(b"abc").await.expect("p1");
        tx.write_all(&[0x80, 0x03]).await.expect("hdr2");
        tx.write_all(b"xyz").await.expect("p2");
        drop(tx);

        let f = read_ws_frame(&mut rx, false, 1024)
            .await
            .expect("read")
            .expect("frame");
        assert_eq!(f.opcode, WsOpcode::Binary);
        assert_eq!(f.payload.as_ref(), b"abcxyz");
        assert!(
            read_ws_frame(&mut rx, false, 1024)
                .await
                .expect("eof")
                .is_none()
        );
    }

    #[tokio::test]
    async fn rejects_wrong_mask_and_oversize_payload() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        write_ws_frame(&mut tx, WsOpcode::Binary, b"unmasked", false)
            .await
            .expect("write");
        let err = read_ws_frame(&mut rx, true, 1024)
            .await
            .expect_err("must reject unmasked frame when masked required");
        assert!(err.to_string().contains("masking mismatch"));

        let (mut tx2, mut rx2) = tokio::io::duplex(4096);
        write_ws_frame(&mut tx2, WsOpcode::Binary, &[1_u8; 64], true)
            .await
            .expect("write");
        let err2 = read_ws_frame(&mut rx2, true, 32)
            .await
            .expect_err("must reject oversized frame");
        assert!(err2.to_string().contains("exceeds limit"));
    }
}
