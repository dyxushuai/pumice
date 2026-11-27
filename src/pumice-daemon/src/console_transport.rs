//! Background frame reader/writer tasks and shared demux tables for [`crate::console_client::ConsoleClient`].

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pumice_proto::wire::{
    AgentReady, CopyAck, CopyDone, ErrorCode, ErrorPayload, ExecExit, FLAG_NONE, FlowCredit, Frame,
    MsgType, Pong,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tracing::{debug, trace, warn};

/// Replenish `FlowCredit` to the guest after accumulating this many inbound Port 1 bytes.
pub(crate) const CREDIT_REPLENISH_THRESHOLD: u32 = 64 * 1024;

/// Structured error returned by the guest agent or transport layer.
#[derive(Debug, thiserror::Error)]
pub enum ConsoleClientError {
    #[error("guest error ({code:?}): {message}")]
    Guest { code: ErrorCode, message: String },
    #[error("console transport closed: {0}")]
    TransportClosed(String),
    #[error("console request timed out: {0}")]
    TimedOut(String),
    #[error("wire protocol error: {0}")]
    Wire(#[from] pumice_proto::wire::WireError),
    #[error("{0}")]
    Other(String),
}

/// Stream event produced by an active `Exec` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecWireEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdoutEof,
    StderrEof,
    Exit(ExecExit),
    Error(ErrorCode, String),
}

/// Inbound frame routed to a pending `Copy` session.
#[derive(Debug)]
pub(crate) enum CopyWireEvent {
    Ack(CopyAck),
    Chunk { data: Vec<u8>, eof: bool },
    FlowCredit(u32),
    Done(CopyDone),
    Error(ErrorCode, String),
}

#[derive(Debug, Default)]
pub(crate) struct PendingTables {
    pub(crate) pings: HashMap<u64, oneshot::Sender<Result<u64, ConsoleClientError>>>,
    pub(crate) execs: HashMap<u64, mpsc::Sender<ExecWireEvent>>,
    pub(crate) copies: HashMap<u64, mpsc::Sender<CopyWireEvent>>,
}

#[derive(Debug)]
pub(crate) struct SharedState {
    pub(crate) epoch_id: AtomicU64,
    pub(crate) next_req_id: AtomicU64,
    pub(crate) pending: Mutex<PendingTables>,
    pub(crate) closed_reason: Mutex<Option<String>>,
    pub(crate) ready_tx: watch::Sender<Option<AgentReady>>,
}

pub(crate) async fn run_writer(
    mut write_half: tokio::net::unix::OwnedWriteHalf,
    mut ctrl_rx: mpsc::Receiver<Vec<u8>>,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    shared: Arc<SharedState>,
) {
    loop {
        let next_bytes = tokio::select! {
            biased;
            ctrl = ctrl_rx.recv() => match ctrl {
                Some(b) => Some(b),
                None => data_rx.recv().await,
            },
            data = data_rx.recv() => match data {
                Some(b) => Some(b),
                None => ctrl_rx.recv().await,
            },
        };
        let Some(bytes) = next_bytes else {
            break;
        };
        if let Err(err) = write_half.write_all(&bytes).await {
            record_transport_close(&shared, format!("write failed: {err}")).await;
            break;
        }
    }
}

pub(crate) async fn run_reader(
    mut read_half: tokio::net::unix::OwnedReadHalf,
    shared: Arc<SharedState>,
    data_tx: mpsc::Sender<Vec<u8>>,
) {
    let mut buf = Vec::with_capacity(64 * 1024);
    let mut tmp = [0u8; 32 * 1024];
    let mut exec_uncredited: HashMap<u64, u32> = HashMap::new();

    loop {
        match read_half.read(&mut tmp).await {
            Ok(0) => {
                record_transport_close(&shared, "peer closed ctrl.sock (EOF)".to_string()).await;
                break;
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                loop {
                    match Frame::decode_stream(&buf) {
                        Ok(Some((frame, consumed))) => {
                            buf.drain(..consumed);
                            dispatch_frame(&shared, &data_tx, &mut exec_uncredited, frame).await;
                        }
                        Ok(None) => break,
                        Err(err) => {
                            warn!(error = %err, "malformed wire frame from VirtioConsole");
                            record_transport_close(
                                &shared,
                                format!("wire frame decode error: {err}"),
                            )
                            .await;
                            return;
                        }
                    }
                }
            }
            Err(err) => {
                record_transport_close(&shared, format!("read failed: {err}")).await;
                break;
            }
        }
    }
}

async fn dispatch_frame(
    shared: &SharedState,
    data_tx: &mpsc::Sender<Vec<u8>>,
    exec_uncredited: &mut HashMap<u64, u32>,
    frame: Frame,
) {
    let current_epoch = shared.epoch_id.load(Ordering::Acquire);
    let msg_type = frame.header.msg_type;
    let req_id = frame.header.req_id;

    if frame.header.epoch_id < current_epoch {
        trace!(
            msg_type = ?msg_type,
            frame_epoch = frame.header.epoch_id,
            current_epoch,
            req_id,
            "discarding stale-epoch frame"
        );
        return;
    }

    match msg_type {
        MsgType::AgentReady => match AgentReady::decode(&frame.payload) {
            Ok(ready) => {
                debug!(?ready, "received AgentReady");
                let _ = shared.ready_tx.send(Some(ready));
            }
            Err(err) => warn!(error = %err, "failed to decode AgentReady"),
        },
        MsgType::Pong => match Pong::decode(&frame.payload) {
            Ok(pong) => {
                if let Some(tx) = shared.pending.lock().await.pings.remove(&req_id) {
                    let _ = tx.send(Ok(pong.nonce));
                }
            }
            Err(err) => warn!(error = %err, "failed to decode Pong"),
        },
        MsgType::ExecStdout | MsgType::ExecStderr => {
            let chunk_len = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
            let is_empty = frame.payload.is_empty();
            let is_eof = frame.header.is_eof();
            let ev = if msg_type == MsgType::ExecStdout {
                ExecWireEvent::Stdout(frame.payload)
            } else {
                ExecWireEvent::Stderr(frame.payload)
            };
            let tx_opt = shared.pending.lock().await.execs.get(&req_id).cloned();
            if let Some(tx) = tx_opt {
                if !is_empty {
                    let _ = tx.send(ev).await;
                }
                if is_eof {
                    let eof_ev = if msg_type == MsgType::ExecStdout {
                        ExecWireEvent::StdoutEof
                    } else {
                        ExecWireEvent::StderrEof
                    };
                    let _ = tx.send(eof_ev).await;
                } else {
                    let acc = exec_uncredited.entry(req_id).or_insert(0);
                    *acc = acc.saturating_add(chunk_len);
                    if *acc >= CREDIT_REPLENISH_THRESHOLD {
                        let grant = std::mem::take(acc);
                        if let Ok(credit_frame) = Frame::new(
                            MsgType::FlowCredit,
                            FLAG_NONE,
                            current_epoch,
                            req_id,
                            FlowCredit {
                                credit_bytes: grant,
                            }
                            .encode(),
                        ) && let Ok(encoded) = credit_frame.encode()
                        {
                            let _ = data_tx.try_send(encoded);
                        }
                    }
                }
            }
        }
        MsgType::ExecExit => match ExecExit::decode(&frame.payload) {
            Ok(exit) => {
                exec_uncredited.remove(&req_id);
                // Keep the exec entry registered until `sandbox_io` unregisters it so Port 1
                // stdout/stderr chunks that arrive slightly after Port 0 `ExecExit` are never
                // dropped across the two VirtioConsole queues.
                if let Some(tx) = shared.pending.lock().await.execs.get(&req_id).cloned() {
                    let _ = tx.send(ExecWireEvent::Exit(exit)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode ExecExit"),
        },
        MsgType::CopyAck => match CopyAck::decode(&frame.payload) {
            Ok(ack) => {
                if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                    let _ = tx.send(CopyWireEvent::Ack(ack)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode CopyAck"),
        },
        MsgType::CopyChunk => {
            if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                let _ = tx
                    .send(CopyWireEvent::Chunk {
                        data: frame.payload,
                        eof: frame.header.is_eof(),
                    })
                    .await;
            }
        }
        MsgType::FlowCredit => match FlowCredit::decode(&frame.payload) {
            Ok(fc) => {
                if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                    let _ = tx.send(CopyWireEvent::FlowCredit(fc.credit_bytes)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode FlowCredit"),
        },
        MsgType::CopyDone => match CopyDone::decode(&frame.payload) {
            Ok(done) => {
                // Keep the copy entry registered until `copy_to_guest`/`copy_from_guest` removes
                // it on completion so Port 1 `CopyChunk` frames arriving behind Port 0 `CopyDone`
                // are delivered cleanly.
                if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                    let _ = tx.send(CopyWireEvent::Done(done)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode CopyDone"),
        },
        MsgType::Error => match ErrorPayload::decode(&frame.payload) {
            Ok(err) => {
                exec_uncredited.remove(&req_id);
                let mut pending = shared.pending.lock().await;
                if let Some(tx) = pending.pings.remove(&req_id) {
                    let _ = tx.send(Err(ConsoleClientError::Guest {
                        code: err.code,
                        message: err.message,
                    }));
                } else if let Some(tx) = pending.execs.remove(&req_id) {
                    drop(pending);
                    let _ = tx.send(ExecWireEvent::Error(err.code, err.message)).await;
                } else if let Some(tx) = pending.copies.remove(&req_id) {
                    drop(pending);
                    let _ = tx.send(CopyWireEvent::Error(err.code, err.message)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode ErrorPayload"),
        },
        other => trace!(?other, req_id, "ignoring host-originated frame type on RX"),
    }
}

async fn record_transport_close(shared: &SharedState, reason: String) {
    {
        let mut slot = shared.closed_reason.lock().await;
        if slot.is_none() {
            *slot = Some(reason.clone());
        }
    }
    let mut pending = shared.pending.lock().await;
    for (_, tx) in pending.pings.drain() {
        let _ = tx.send(Err(ConsoleClientError::TransportClosed(reason.clone())));
    }
    pending.execs.clear();
    pending.copies.clear();
}
