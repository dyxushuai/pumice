// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Host-side Unix domain socket IPC (`ctrl.sock`) and binary wire framing for `VirtioConsole`.

use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};

use vmm_sys_util::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};

use crate::logger::{debug, warn};

/// Binary frame magic (`0x504D`, little-endian `"MP"`).
pub const WIRE_MAGIC: u16 = 0x504D;
/// Current wire protocol version.
pub const WIRE_VERSION: u8 = 1;
/// Fixed wire frame header size in bytes.
pub const WIRE_HEADER_LEN: usize = 28;
/// Hard cap on a single frame's payload length (256 KiB).
pub const MAX_FRAME_PAYLOAD: usize = 256 * 1024;
/// Maximum total wire frame size (header + payload).
pub const MAX_FRAME_LEN: usize = WIRE_HEADER_LEN + MAX_FRAME_PAYLOAD;
/// `msg_type` values `< 0x20` route to Port 0 (`pumice.ctrl`); `>= 0x20` route to Port 1
/// (`pumice.data`).
pub const DATA_MSG_TYPE_THRESHOLD: u8 = 0x20;
/// Maximum queued host-outbound bytes before backpressure drops/stalls new frames.
pub const MAX_HOST_TX_BYTES: usize = 4 * 1024 * 1024;

const EPOLL_TOKEN_LISTENER: u64 = 1;
const EPOLL_TOKEN_CLIENT: u64 = 2;

/// Parsed 28-byte little-endian binary wire frame header.
///
/// Layout:
/// - `[0..2]`   `magic: u16` (`0x504D`)
/// - `[2]`      `version: u8` (`1`)
/// - `[3]`      `msg_type: u8`
/// - `[4..6]`   `flags: u16`
/// - `[6..8]`   `reserved: u16`
/// - `[8..16]`  `epoch_id: u64`
/// - `[16..24]` `req_id: u64`
/// - `[24..28]` `payload_len: u32`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u8,
    pub msg_type: u8,
    pub flags: u16,
    pub reserved: u16,
    pub epoch_id: u64,
    pub req_id: u64,
    pub payload_len: u32,
}

/// Errors encountered while validating a wire frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum FrameError {
    /// Invalid frame magic: 0x{0:04X}
    InvalidMagic(u16),
    /// Unsupported wire version: {0}
    UnsupportedVersion(u8),
    /// Frame payload length {0} exceeds maximum allowed (262144 bytes)
    PayloadTooLarge(u32),
}

impl FrameHeader {
    /// Decode a 28-byte stack buffer (already copied out of guest RAM) in little-endian order.
    pub fn from_le_bytes(buf: &[u8; WIRE_HEADER_LEN]) -> Self {
        Self {
            magic: u16::from_le_bytes([buf[0], buf[1]]),
            version: buf[2],
            msg_type: buf[3],
            flags: u16::from_le_bytes([buf[4], buf[5]]),
            reserved: u16::from_le_bytes([buf[6], buf[7]]),
            epoch_id: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            req_id: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            payload_len: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
        }
    }

    /// Encode this header into a 28-byte little-endian array.
    pub fn to_le_bytes(&self) -> [u8; WIRE_HEADER_LEN] {
        let mut out = [0u8; WIRE_HEADER_LEN];
        out[0..2].copy_from_slice(&self.magic.to_le_bytes());
        out[2] = self.version;
        out[3] = self.msg_type;
        out[4..6].copy_from_slice(&self.flags.to_le_bytes());
        out[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.req_id.to_le_bytes());
        out[24..28].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    /// Validate magic, version, and payload length cap.
    pub fn validate(&self) -> Result<(), FrameError> {
        if self.magic != WIRE_MAGIC {
            return Err(FrameError::InvalidMagic(self.magic));
        }
        if self.version != WIRE_VERSION {
            return Err(FrameError::UnsupportedVersion(self.version));
        }
        if (self.payload_len as usize) > MAX_FRAME_PAYLOAD {
            return Err(FrameError::PayloadTooLarge(self.payload_len));
        }
        Ok(())
    }

    /// Target VirtIO console port index derived from `msg_type`.
    #[inline]
    pub fn target_port(&self) -> usize {
        if self.msg_type < DATA_MSG_TYPE_THRESHOLD {
            0
        } else {
            1
        }
    }
}

/// Complete, validated wire frame held in host memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedFrame {
    pub header: FrameHeader,
    /// Full wire frame bytes (`header || payload`).
    pub raw: Vec<u8>,
}

/// Streaming incremental wire frame decoder with bounded host memory and zero-TOCTOU validation.
///
/// Always copies header bytes into an internal 28-byte stack-sized array and validates them
/// before allocating any payload storage.
#[derive(Debug)]
pub struct FrameDecoder {
    header_buf: [u8; WIRE_HEADER_LEN],
    header_len: usize,
    active_header: Option<FrameHeader>,
    frame_buf: Vec<u8>,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self {
            header_buf: [0u8; WIRE_HEADER_LEN],
            header_len: 0,
            active_header: None,
            frame_buf: Vec::new(),
        }
    }

    /// Discard any partial frame state.
    pub fn reset(&mut self) {
        self.header_len = 0;
        self.active_header = None;
        self.frame_buf.clear();
    }

    /// Feed a slice of host-owned bytes into the decoder, invoking `on_frame` for each complete
    /// validated frame.
    ///
    /// On a malformed header, resets internal state and returns `Err(FrameError)` immediately
    /// without panicking.
    pub fn feed<F>(&mut self, mut input: &[u8], mut on_frame: F) -> Result<(), FrameError>
    where
        F: FnMut(DecodedFrame),
    {
        while !input.is_empty() {
            if let Some(hdr) = self.active_header {
                let total_len = WIRE_HEADER_LEN + hdr.payload_len as usize;
                let needed = total_len - self.frame_buf.len();
                let take = needed.min(input.len());
                self.frame_buf.extend_from_slice(&input[..take]);
                input = &input[take..];

                if self.frame_buf.len() == total_len {
                    let raw = std::mem::take(&mut self.frame_buf);
                    self.active_header = None;
                    self.header_len = 0;
                    on_frame(DecodedFrame { header: hdr, raw });
                }
            } else {
                let needed = WIRE_HEADER_LEN - self.header_len;
                let take = needed.min(input.len());
                self.header_buf[self.header_len..self.header_len + take]
                    .copy_from_slice(&input[..take]);
                self.header_len += take;
                input = &input[take..];

                if self.header_len == WIRE_HEADER_LEN {
                    // Validate header from the host-owned fixed array before allocating payload.
                    let hdr = FrameHeader::from_le_bytes(&self.header_buf);
                    if let Err(err) = hdr.validate() {
                        self.reset();
                        return Err(err);
                    }

                    let payload_len = hdr.payload_len as usize;
                    let mut raw = Vec::with_capacity(WIRE_HEADER_LEN + payload_len);
                    raw.extend_from_slice(&self.header_buf);

                    if payload_len == 0 {
                        self.header_len = 0;
                        on_frame(DecodedFrame { header: hdr, raw });
                    } else {
                        self.frame_buf = raw;
                        self.active_header = Some(hdr);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Errors produced by the host `ctrl.sock` IPC backend.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ConsoleIpcError {
    /// Failed to bind console UDS listener at `{path}`: {source}
    Bind {
        path: String,
        #[source]
        source: io::Error,
    },
    /// Failed to configure non-blocking console socket: {0}
    SetNonBlocking(io::Error),
    /// Failed to create or update console epoll instance: {0}
    Epoll(io::Error),
}

/// Non-blocking host Unix domain socket backend (`ctrl.sock`) for `VirtioConsole`.
///
/// Uses a nested `Epoll` FD (same pattern as `VsockMuxer`) so Firecracker's `EventManager`
/// only needs to watch a single FD for both `accept` and active client `read`/`write` readiness.
#[derive(Debug)]
pub struct ConsoleIpc {
    uds_path: String,
    listener: UnixListener,
    client: Option<UnixStream>,
    client_write_armed: bool,
    epoll: Epoll,
    client_decoder: FrameDecoder,
    tx_queue: VecDeque<Vec<u8>>,
    tx_front_offset: usize,
    tx_queued_bytes: usize,
}

impl ConsoleIpc {
    /// Bind a new non-blocking Unix domain socket listener at `uds_path`.
    pub fn new(uds_path: String) -> Result<Self, ConsoleIpcError> {
        let listener = UnixListener::bind(&uds_path).map_err(|source| ConsoleIpcError::Bind {
            path: uds_path.clone(),
            source,
        })?;
        listener
            .set_nonblocking(true)
            .map_err(ConsoleIpcError::SetNonBlocking)?;

        let epoll = Epoll::new().map_err(ConsoleIpcError::Epoll)?;
        epoll
            .ctl(
                ControlOperation::Add,
                listener.as_raw_fd(),
                EpollEvent::new(EventSet::IN, EPOLL_TOKEN_LISTENER),
            )
            .map_err(ConsoleIpcError::Epoll)?;

        Ok(Self {
            uds_path,
            listener,
            client: None,
            client_write_armed: false,
            epoll,
            client_decoder: FrameDecoder::new(),
            tx_queue: VecDeque::new(),
            tx_front_offset: 0,
            tx_queued_bytes: 0,
        })
    }

    pub fn uds_path(&self) -> &str {
        &self.uds_path
    }

    pub fn has_client(&self) -> bool {
        self.client.is_some()
    }

    pub fn tx_queued_bytes(&self) -> usize {
        self.tx_queued_bytes
    }

    /// Queue a validated guest->host wire frame to be written to the connected `ctrl.sock` client.
    /// Returns `false` if the outbound queue is full (backpressure cap reached).
    pub fn enqueue_host_tx(&mut self, raw_frame: Vec<u8>) -> bool {
        if self.tx_queued_bytes.saturating_add(raw_frame.len()) > MAX_HOST_TX_BYTES {
            warn!(
                "console: host tx queue full ({} bytes), dropping frame",
                self.tx_queued_bytes
            );
            return false;
        }
        self.tx_queued_bytes += raw_frame.len();
        self.tx_queue.push_back(raw_frame);
        self.flush_tx();
        self.update_client_epoll_interest();
        true
    }

    /// Clear queued outbound frames while preserving the live listening socket, active `pumiced`
    /// client connection, and byte-stream framing boundaries (used during in-place rollback).
    ///
    /// If the front outbound frame has already been partially written to the Unix stream socket
    /// (`tx_front_offset > 0`), we MUST finish sending that single frame so the peer's binary
    /// stream decoder stays aligned on a frame boundary (the peer will discard it by its stale
    /// `epoch_id`). Likewise, `client_decoder` is NOT reset so any partially received inbound
    /// frame finishes cleanly on its boundary and is discarded by epoch filtering.
    pub fn reset_buffers_keep_connection(&mut self) {
        if self.tx_front_offset > 0 && !self.tx_queue.is_empty() {
            self.tx_queue.truncate(1);
            self.tx_queued_bytes = self.tx_queue[0]
                .len()
                .saturating_sub(self.tx_front_offset);
        } else {
            self.tx_queue.clear();
            self.tx_front_offset = 0;
            self.tx_queued_bytes = 0;
        }
        self.update_client_epoll_interest();
    }

    /// Drain nested epoll readiness and perform non-blocking accept/read/write progress.
    pub fn notify_epoll<F>(&mut self, on_host_frame: F) -> bool
    where
        F: FnMut(DecodedFrame),
    {
        let mut events = [EpollEvent::default(); 8];
        let _ = self.epoll.wait(0, &mut events);
        self.poll_nonblocking(on_host_frame)
    }

    /// Perform a hot-path non-blocking pass during adaptive spinning: skips `accept4()` when a
    /// host client is already connected and avoids redundant `flush_tx()` calls when outbound
    /// queue is empty.
    pub fn poll_hot_nonblocking<F>(&mut self, mut on_host_frame: F) -> bool
    where
        F: FnMut(DecodedFrame),
    {
        let mut progress = false;

        if self.client.is_none() && self.accept_pending() {
            progress = true;
        }

        if self.read_client(&mut on_host_frame) {
            progress = true;
        }

        if !self.tx_queue.is_empty() && self.flush_tx() {
            progress = true;
        }

        progress
    }

    /// Perform a single non-blocking pass: accept pending client, drain readable frames from the
    /// host client, and flush queued guest->host frames. Returns `true` if any progress occurred.
    pub fn poll_nonblocking<F>(&mut self, mut on_host_frame: F) -> bool
    where
        F: FnMut(DecodedFrame),
    {
        let mut progress = false;

        if self.accept_pending() {
            progress = true;
        }

        if self.read_client(&mut on_host_frame) {
            progress = true;
        }

        if self.flush_tx() {
            progress = true;
        }

        self.update_client_epoll_interest();
        progress
    }

    fn accept_pending(&mut self) -> bool {
        let mut accepted = false;
        loop {
            match self.listener.accept() {
                Ok((stream, _addr)) => {
                    if let Err(err) = stream.set_nonblocking(true) {
                        warn!("console: failed to set accepted client non-blocking: {err}");
                        continue;
                    }
                    self.replace_client(stream);
                    accepted = true;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    warn!("console: accept error on {}: {err}", self.uds_path);
                    break;
                }
            }
        }
        accepted
    }

    fn replace_client(&mut self, stream: UnixStream) {
        self.disconnect_client();
        let fd = stream.as_raw_fd();
        let mut ev = EventSet::IN | EventSet::READ_HANG_UP;
        if !self.tx_queue.is_empty() {
            ev |= EventSet::OUT;
            self.client_write_armed = true;
        } else {
            self.client_write_armed = false;
        }
        if let Err(err) = self.epoll.ctl(
            ControlOperation::Add,
            fd,
            EpollEvent::new(ev, EPOLL_TOKEN_CLIENT),
        ) {
            warn!("console: failed to register client fd in epoll: {err}");
            return;
        }
        self.client = Some(stream);
        self.client_decoder.reset();
        debug!("console: accepted host control client on {}", self.uds_path);
    }

    fn disconnect_client(&mut self) {
        if let Some(old) = self.client.take() {
            let _ = self.epoll.ctl(
                ControlOperation::Delete,
                old.as_raw_fd(),
                EpollEvent::default(),
            );
        }
        self.client_write_armed = false;
        self.client_decoder.reset();
    }

    fn read_client<F>(&mut self, on_host_frame: &mut F) -> bool
    where
        F: FnMut(DecodedFrame),
    {
        let mut progress = false;
        let mut buf = [0u8; 8192];
        let mut should_disconnect = false;

        if let Some(stream) = self.client.as_mut() {
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => {
                        debug!("console: host control client disconnected");
                        should_disconnect = true;
                        break;
                    }
                    Ok(n) => {
                        progress = true;
                        if let Err(err) = self.client_decoder.feed(&buf[..n], &mut *on_host_frame) {
                            warn!("console: malformed frame from host client: {err}");
                            should_disconnect = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => {
                        warn!("console: host client read error: {err}");
                        should_disconnect = true;
                        break;
                    }
                }
            }
        }

        if should_disconnect {
            self.disconnect_client();
        }
        progress
    }

    /// Immediately attempt a non-blocking flush of queued guest->host frames to the connected
    /// host client, updating `EPOLLOUT` interest if partial writes remain.
    pub fn flush_tx(&mut self) -> bool {
        let mut progress = false;
        let mut should_disconnect = false;

        if let Some(stream) = self.client.as_mut() {
            while let Some(front) = self.tx_queue.front() {
                let slice = &front[self.tx_front_offset..];
                match stream.write(slice) {
                    Ok(0) => {
                        should_disconnect = true;
                        break;
                    }
                    Ok(n) => {
                        progress = true;
                        self.tx_front_offset += n;
                        self.tx_queued_bytes -= n;
                        if self.tx_front_offset >= front.len() {
                            self.tx_queue.pop_front();
                            self.tx_front_offset = 0;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => {
                        warn!("console: host client write error: {err}");
                        should_disconnect = true;
                        break;
                    }
                }
            }
        }

        if should_disconnect {
            self.disconnect_client();
        }
        progress
    }

    fn update_client_epoll_interest(&mut self) {
        let want_write = !self.tx_queue.is_empty();
        if let Some(stream) = self.client.as_ref()
            && want_write != self.client_write_armed
        {
            let mut ev = EventSet::IN | EventSet::READ_HANG_UP;
            if want_write {
                ev |= EventSet::OUT;
            }
            if let Err(err) = self.epoll.ctl(
                ControlOperation::Modify,
                stream.as_raw_fd(),
                EpollEvent::new(ev, EPOLL_TOKEN_CLIENT),
            ) {
                warn!("console: failed to update client epoll interest: {err}");
            } else {
                self.client_write_armed = want_write;
            }
        }
    }
}

impl AsRawFd for ConsoleIpc {
    fn as_raw_fd(&self) -> RawFd {
        self.epoll.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_frame(msg_type: u8, epoch_id: u64, req_id: u64, payload: &[u8]) -> Vec<u8> {
        let hdr = FrameHeader {
            magic: WIRE_MAGIC,
            version: WIRE_VERSION,
            msg_type,
            flags: 0,
            reserved: 0,
            epoch_id,
            req_id,
            payload_len: u32::try_from(payload.len()).unwrap(),
        };
        let mut buf = Vec::with_capacity(WIRE_HEADER_LEN + payload.len());
        buf.extend_from_slice(&hdr.to_le_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_frame_header_roundtrip_and_port_routing() {
        let hdr = FrameHeader {
            magic: WIRE_MAGIC,
            version: WIRE_VERSION,
            msg_type: 0x02,
            flags: 0x0001,
            reserved: 0,
            epoch_id: 42,
            req_id: 99,
            payload_len: 128,
        };
        let bytes = hdr.to_le_bytes();
        let parsed = FrameHeader::from_le_bytes(&bytes);
        assert_eq!(parsed, hdr);
        parsed.validate().unwrap();
        assert_eq!(parsed.target_port(), 0);

        let data_hdr = FrameHeader {
            msg_type: 0x20,
            ..hdr
        };
        assert_eq!(data_hdr.target_port(), 1);
    }

    #[test]
    fn test_decoder_split_and_coalesced_frames() {
        let f1 = make_frame(0x02, 1, 10, b"ping");
        let f2 = make_frame(0x20, 1, 11, b"stdout-chunk");
        let mut combined = Vec::new();
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2);

        let mut dec = FrameDecoder::new();
        let mut decoded = Vec::new();
        // Feed 7 bytes at a time across header and payload boundaries.
        for chunk in combined.chunks(7) {
            dec.feed(chunk, |frame| decoded.push(frame)).unwrap();
        }
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].raw, f1);
        assert_eq!(decoded[1].raw, f2);
    }

    #[test]
    fn test_decoder_rejects_bad_magic_version_and_oversized() {
        let mut dec = FrameDecoder::new();

        // Bad magic
        let mut bad_magic = make_frame(0x02, 0, 1, b"");
        bad_magic[0] = 0xFF;
        assert_eq!(
            dec.feed(&bad_magic, |_| {}),
            Err(FrameError::InvalidMagic(0x50FF))
        );

        // Bad version
        let mut bad_ver = make_frame(0x02, 0, 1, b"");
        bad_ver[2] = 9;
        assert_eq!(
            dec.feed(&bad_ver, |_| {}),
            Err(FrameError::UnsupportedVersion(9))
        );

        // Oversized payload (> 256 KiB)
        let oversized_len = u32::try_from(MAX_FRAME_PAYLOAD).unwrap() + 1;
        let oversized = FrameHeader {
            magic: WIRE_MAGIC,
            version: WIRE_VERSION,
            msg_type: 0x20,
            flags: 0,
            reserved: 0,
            epoch_id: 0,
            req_id: 1,
            payload_len: oversized_len,
        }
        .to_le_bytes();
        assert_eq!(
            dec.feed(&oversized, |_| {}),
            Err(FrameError::PayloadTooLarge(oversized_len))
        );

        // Decoder remains usable after error reset.
        let valid = make_frame(0x03, 0, 2, b"ok");
        let mut out = Vec::new();
        dec.feed(&valid, |f| out.push(f)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].raw, valid);
    }

    #[test]
    fn test_reset_buffers_keep_connection_preserves_partial_tx_frame_boundary() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        use vmm_sys_util::tempdir::TempDir;

        let dir = TempDir::new().unwrap();
        let sock_path = dir.as_path().join("ctrl.sock");
        let mut ipc = ConsoleIpc::new(sock_path.to_str().unwrap().to_string()).unwrap();

        let mut host = UnixStream::connect(&sock_path).unwrap();
        host.set_nonblocking(false).unwrap();
        assert!(ipc.poll_nonblocking(|_| {}));
        assert!(ipc.has_client());

        // Simulate a partial in-flight write on frame 1 (`tx_front_offset > 0`) plus a queued
        // frame 2 from the old epoch (epoch 1).
        let f1 = make_frame(0x20, 1, 10, b"partial-stdout-frame");
        let f2 = make_frame(0x20, 1, 11, b"dropped-second-frame");
        let split = 12usize;
        // Write the first `split` bytes directly as if `flush_tx` had hit EAGAIN mid-frame.
        {
            use std::io::Write;
            ipc.client.as_mut().unwrap().write_all(&f1[..split]).unwrap();
        }
        ipc.tx_queue.push_back(f1.clone());
        ipc.tx_front_offset = split;
        ipc.tx_queue.push_back(f2);
        ipc.tx_queued_bytes = (f1.len() - split) + (WIRE_HEADER_LEN + 20);

        // Rollback clears queued frames AFTER f1 but MUST preserve f1's remaining tail so the
        // host byte stream stays aligned on a frame boundary.
        ipc.reset_buffers_keep_connection();
        assert_eq!(ipc.tx_queue.len(), 1);
        assert_eq!(ipc.tx_front_offset, split);
        assert_eq!(ipc.tx_queued_bytes, f1.len() - split);

        // Enqueue a post-rollback frame (epoch 2) and flush both.
        let f3 = make_frame(0x03, 2, 12, b"pong-after-rollback");
        assert!(ipc.enqueue_host_tx(f3.clone()));

        // Host must decode f1 cleanly (stale epoch 1, discardable) followed by f3 (epoch 2)
        // with zero framing corruption; f2 must NOT appear.
        let mut expected = vec![0u8; f1.len() + f3.len()];
        host.read_exact(&mut expected).unwrap();
        let mut dec = FrameDecoder::new();
        let mut decoded = Vec::new();
        dec.feed(&expected, |f| decoded.push(f)).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].header.epoch_id, 1);
        assert_eq!(decoded[0].raw, f1);
        assert_eq!(decoded[1].header.epoch_id, 2);
        assert_eq!(decoded[1].raw, f3);
    }
}
