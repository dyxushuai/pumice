//! Sandbox guest I/O operations: streaming `RunCommand`, interactive PTY `RunInteractive`,
//! internal guest helpers, `CopyToSandbox`, and `CopyFromSandbox`.

use std::sync::Arc;
use std::time::Duration;

use pumice_proto::v1::{
    CommandExit, CopyFormat as ProtoCopyFormat, PtyConfig, RunCommandEvent, RunInteractiveRequest,
    run_command_event, run_interactive_request,
};
use pumice_proto::wire::{
    CancelReason, CopyDone, CopyFormat as WireCopyFormat, ErrorCode, ExecExitStatus, ExecStart,
};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt;
use tracing::warn;

use crate::archive::{ExtractLimits, validate_guest_path, validate_tar_bytes};
use crate::console_client::{COPY_CHUNK_SIZE, ConsoleClient, ConsoleClientError, ExecWireEvent};
use crate::sandbox::{ActiveRunHandle, SandboxManager};
use crate::sandbox_state::{
    CopyFromOutcome, RunCommandParams, SandboxError, SandboxPhase, map_console_err,
    map_exit_status, map_wire_error_to_status, wait_optional_vmm_exit,
};

/// Timeout for single file/archive copy operations.
const DEFAULT_COPY_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_PTY_COLS: u16 = 80;
const DEFAULT_PTY_ROWS: u16 = 24;
const DEFAULT_PTY_TERM: &str = "xterm-256color";
const GUEST_MOUNT_TIMEOUT: Duration = Duration::from_secs(10);
const GUEST_UMOUNT_TIMEOUT: Duration = Duration::from_secs(3);
const GUEST_CA_COPY_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
struct ResolvedPty {
    enabled: bool,
    cols: u16,
    rows: u16,
    term: Option<String>,
}

fn validate_pty_config(pty: Option<&PtyConfig>) -> Result<ResolvedPty, SandboxError> {
    let Some(cfg) = pty else {
        return Ok(ResolvedPty {
            enabled: false,
            cols: 0,
            rows: 0,
            term: None,
        });
    };
    if !cfg.enabled {
        return Ok(ResolvedPty {
            enabled: false,
            cols: 0,
            rows: 0,
            term: None,
        });
    }
    let cols = if cfg.cols == 0 {
        DEFAULT_PTY_COLS
    } else {
        u16::try_from(cfg.cols).map_err(|_| {
            SandboxError::InvalidArgument(format!("pty.cols {} exceeds u16::MAX", cfg.cols))
        })?
    };
    let rows = if cfg.rows == 0 {
        DEFAULT_PTY_ROWS
    } else {
        u16::try_from(cfg.rows).map_err(|_| {
            SandboxError::InvalidArgument(format!("pty.rows {} exceeds u16::MAX", cfg.rows))
        })?
    };
    if cfg.term.contains('\0') {
        return Err(SandboxError::InvalidArgument(
            "pty.term must not contain NUL bytes".to_string(),
        ));
    }
    let term = if cfg.term.is_empty() {
        None
    } else {
        Some(cfg.term.clone())
    };
    Ok(ResolvedPty {
        enabled: true,
        cols,
        rows,
        term,
    })
}

impl SandboxManager {
    /// Execute a command inside a `Ready` sandbox and return a live gRPC event stream receiver.
    pub async fn run_command(
        self: &Arc<Self>,
        params: RunCommandParams,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        self.start_exec_stream(params, None).await
    }

    /// Execute an interactive command (with live stdin, stdin EOF, and PTY window resizing) inside
    /// a `Ready` sandbox and return a live gRPC event stream receiver.
    pub async fn run_interactive(
        self: &Arc<Self>,
        params: RunCommandParams,
        in_stream: tonic::Streaming<RunInteractiveRequest>,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        self.start_exec_stream(params, Some(in_stream)).await
    }

    async fn start_exec_stream(
        self: &Arc<Self>,
        params: RunCommandParams,
        mut in_stream: Option<tonic::Streaming<RunInteractiveRequest>>,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        if params.argv.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "RunCommand argv must not be empty".to_string(),
            ));
        }
        let resolved_pty = validate_pty_config(params.pty.as_ref())?;

        let (console, mut merged_env, default_cwd, vmm_exit_rx) = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(&params.sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(params.sandbox_id.clone()))?;
            if let Some(ref net) = entry.network_info {
                for secret_name in &net.secret_names {
                    if params.env.contains_key(secret_name) {
                        return Err(SandboxError::InvalidArgument(format!(
                            "RunCommand env var `{secret_name}` conflicts with declared secret \
                             placeholder `{secret_name}`; remove it so real credentials never \
                             enter the guest"
                        )));
                    }
                }
            }
            entry.phase = entry
                .phase
                .transition_to(SandboxPhase::Running, &params.sandbox_id)?;
            let console = entry.console.clone().ok_or_else(|| {
                entry.phase = SandboxPhase::Ready;
                SandboxError::FailedPrecondition(format!(
                    "sandbox '{}' has no VirtioConsole connection",
                    params.sandbox_id
                ))
            })?;
            let mut env = entry.default_env.clone();
            env.extend(params.env);
            let default_cwd = entry.default_cwd.clone();
            let exit_rx = entry.vmm.as_ref().map(|v| v.subscribe_exit());
            (console, env, default_cwd, exit_rx)
        };

        if resolved_pty.enabled {
            if let Some(term) = resolved_pty.term {
                merged_env.insert("TERM".to_string(), term);
            } else {
                merged_env
                    .entry("TERM".to_string())
                    .or_insert_with(|| DEFAULT_PTY_TERM.to_string());
            }
        }

        let timeout_ms = if params.timeout_ms == 0 {
            self.config.default_command_timeout_ms
        } else {
            params.timeout_ms
        };
        let cwd = if !params.cwd.is_empty() {
            params.cwd
        } else if !default_cwd.is_empty() {
            default_cwd
        } else {
            "/".to_string()
        };
        let start_req = ExecStart {
            timeout_ms,
            cwd,
            argv: params.argv,
            env: merged_env.into_iter().collect(),
            initial_data_credit: 0,
            tty: resolved_pty.enabled,
            cols: resolved_pty.cols,
            rows: resolved_pty.rows,
        };

        let mut exec_handle = match console.start_exec(start_req).await {
            Ok(h) => h,
            Err(err) => {
                self.abort_unregistered_run(&params.sandbox_id);
                return Err(map_console_err(err));
            }
        };

        let (abort_tx, mut abort_rx) = oneshot::channel::<String>();
        let req_id = exec_handle.req_id;
        let installed = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            match guard.get_mut(&params.sandbox_id) {
                Some(entry)
                    if entry.phase == SandboxPhase::Running && entry.active_run.is_none() =>
                {
                    entry.active_run = Some(ActiveRunHandle { req_id, abort_tx });
                    true
                }
                _ => false,
            }
        };
        if !installed {
            let _ = console
                .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                .await;
            console.unregister_exec(req_id).await;
            return Err(SandboxError::FailedPrecondition(format!(
                "sandbox '{}' state changed before command could start",
                params.sandbox_id
            )));
        }

        let (out_tx, out_rx) = mpsc::channel::<Result<RunCommandEvent, tonic::Status>>(128);
        let mgr = Arc::clone(self);
        let sandbox_id = params.sandbox_id;
        let pty_enabled = resolved_pty.enabled;

        tokio::spawn(async move {
            let mut seq: u64 = 0;
            let mut vmm_exit_rx = vmm_exit_rx;
            let mut stdout_eof = false;
            let mut stderr_eof = false;
            let mut pending_exit: Option<pumice_proto::wire::ExecExit> = None;
            let mut exit_drain_deadline: Option<tokio::time::Instant> = None;
            let mut stdin_eof_sent = false;

            loop {
                if stdout_eof
                    && stderr_eof
                    && let Some(exit) = pending_exit.take()
                {
                    seq = seq.saturating_add(1);
                    let ev = RunCommandEvent {
                        event: Some(run_command_event::Event::Exit(CommandExit {
                            exit_code: exit.exit_code,
                            signal: exit.signal,
                            status: map_exit_status(exit.status) as i32,
                            duration_ms: exit.duration_ms,
                            error_message: exit.error_message,
                        })),
                        seq,
                    };
                    let _ = out_tx.send(Ok(ev)).await;
                    break;
                }

                let drain_sleep = async {
                    if let Some(deadline) = exit_drain_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };

                let next_in = async {
                    if let Some(stream) = in_stream.as_mut() {
                        stream.next().await
                    } else {
                        std::future::pending::<Option<Result<RunInteractiveRequest, tonic::Status>>>().await
                    }
                };

                tokio::select! {
                    biased;
                    abort_reason = &mut abort_rx => {
                        let msg = abort_reason.unwrap_or_else(|_| "command aborted".to_string());
                        let _ = out_tx.send(Err(tonic::Status::aborted(msg))).await;
                        break;
                    }
                    _ = out_tx.closed() => {
                        let _ = console
                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                            .await;
                        break;
                    }
                    _ = wait_optional_vmm_exit(&mut vmm_exit_rx) => {
                        let _ = out_tx
                            .send(Err(tonic::Status::internal(
                                "sandbox VMM exited unexpectedly during command execution",
                            )))
                            .await;
                        break;
                    }
                    maybe_in = next_in => {
                        match maybe_in {
                            Some(Ok(req)) => match req.input {
                                Some(run_interactive_request::Input::Start(_)) => {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    let _ = out_tx
                                        .send(Err(tonic::Status::invalid_argument(
                                            "duplicate `start` frame in RunInteractive stream",
                                        )))
                                        .await;
                                    break;
                                }
                                Some(run_interactive_request::Input::Stdin(data)) => {
                                    if stdin_eof_sent {
                                        let _ = console
                                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                            .await;
                                        let _ = out_tx
                                            .send(Err(tonic::Status::invalid_argument(
                                                "cannot send stdin after stdin_eof",
                                            )))
                                            .await;
                                        break;
                                    }
                                    if pending_exit.is_none()
                                        && let Err(err) = console.send_exec_stdin(req_id, data, false).await
                                    {
                                        let _ = out_tx.send(Err(crate::service::map_sandbox_error(map_console_err(err)))).await;
                                        break;
                                    }
                                }
                                Some(run_interactive_request::Input::StdinEof(eof)) => {
                                    if eof && !stdin_eof_sent {
                                        stdin_eof_sent = true;
                                        if pending_exit.is_none()
                                            && let Err(err) = console.send_exec_stdin(req_id, Vec::new(), true).await
                                        {
                                            let _ = out_tx.send(Err(crate::service::map_sandbox_error(map_console_err(err)))).await;
                                            break;
                                        }
                                    }
                                }
                                Some(run_interactive_request::Input::Resize(resize)) => {
                                    if !pty_enabled {
                                        let _ = console
                                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                            .await;
                                        let _ = out_tx
                                            .send(Err(tonic::Status::invalid_argument(
                                                "cannot resize non-PTY interactive session",
                                            )))
                                            .await;
                                        break;
                                    }
                                    let cols = u16::try_from(resize.cols).ok().filter(|&c| c > 0);
                                    let rows = u16::try_from(resize.rows).ok().filter(|&r| r > 0);
                                    let (Some(cols), Some(rows)) = (cols, rows) else {
                                        let _ = console
                                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                            .await;
                                        let _ = out_tx
                                            .send(Err(tonic::Status::invalid_argument(format!(
                                                "invalid PTY resize dimensions cols={} rows={}",
                                                resize.cols, resize.rows
                                            ))))
                                            .await;
                                        break;
                                    };
                                    if pending_exit.is_none()
                                        && let Err(err) = console.resize_pty(req_id, cols, rows).await
                                    {
                                        let _ = out_tx.send(Err(crate::service::map_sandbox_error(map_console_err(err)))).await;
                                        break;
                                    }
                                }
                                None => {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    let _ = out_tx
                                        .send(Err(tonic::Status::invalid_argument(
                                            "empty RunInteractiveRequest frame",
                                        )))
                                        .await;
                                    break;
                                }
                            },
                            Some(Err(_status)) => {
                                let _ = console
                                    .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                    .await;
                                break;
                            }
                            None => {
                                in_stream = None;
                                if !stdin_eof_sent {
                                    stdin_eof_sent = true;
                                    if pending_exit.is_none() {
                                        let _ = console.send_exec_stdin(req_id, Vec::new(), true).await;
                                    }
                                }
                            }
                        }
                    }
                    maybe_ev = exec_handle.events.recv() => {
                        match maybe_ev {
                            Some(ExecWireEvent::Stdout(bytes)) => {
                                seq = seq.saturating_add(1);
                                let ev = RunCommandEvent {
                                    event: Some(run_command_event::Event::Stdout(bytes)),
                                    seq,
                                };
                                if out_tx.send(Ok(ev)).await.is_err() {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    break;
                                }
                            }
                            Some(ExecWireEvent::Stderr(bytes)) => {
                                seq = seq.saturating_add(1);
                                let ev = RunCommandEvent {
                                    event: Some(run_command_event::Event::Stderr(bytes)),
                                    seq,
                                };
                                if out_tx.send(Ok(ev)).await.is_err() {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    break;
                                }
                            }
                            Some(ExecWireEvent::StdoutEof) => {
                                stdout_eof = true;
                            }
                            Some(ExecWireEvent::StderrEof) => {
                                stderr_eof = true;
                            }
                            Some(ExecWireEvent::Exit(exit)) => {
                                let expect_eofs = matches!(
                                    exit.status,
                                    pumice_proto::wire::ExecExitStatus::Exited
                                        | pumice_proto::wire::ExecExitStatus::Signaled
                                );
                                if !expect_eofs || (stdout_eof && stderr_eof) {
                                    seq = seq.saturating_add(1);
                                    let ev = RunCommandEvent {
                                        event: Some(run_command_event::Event::Exit(CommandExit {
                                            exit_code: exit.exit_code,
                                            signal: exit.signal,
                                            status: map_exit_status(exit.status) as i32,
                                            duration_ms: exit.duration_ms,
                                            error_message: exit.error_message,
                                        })),
                                        seq,
                                    };
                                    let _ = out_tx.send(Ok(ev)).await;
                                    break;
                                }
                                // Port 0 `ExecExit` raced ahead of Port 1 stdout/stderr EOFs;
                                // wait briefly for Port 1 to drain cleanly before emitting Exit.
                                pending_exit = Some(exit);
                                exit_drain_deadline =
                                    Some(tokio::time::Instant::now() + Duration::from_millis(100));
                            }
                            Some(ExecWireEvent::Error(code, msg)) => {
                                if code != ErrorCode::Busy {
                                    let _ = console
                                        .cancel_exec(
                                            req_id,
                                            libc::SIGKILL,
                                            CancelReason::UserCancelled,
                                        )
                                        .await;
                                }
                                let _ = out_tx.send(Err(map_wire_error_to_status(code, msg))).await;
                                break;
                            }
                            None => {
                                if let Some(exit) = pending_exit.take() {
                                    seq = seq.saturating_add(1);
                                    let ev = RunCommandEvent {
                                        event: Some(run_command_event::Event::Exit(CommandExit {
                                            exit_code: exit.exit_code,
                                            signal: exit.signal,
                                            status: map_exit_status(exit.status) as i32,
                                            duration_ms: exit.duration_ms,
                                            error_message: exit.error_message,
                                        })),
                                        seq,
                                    };
                                    let _ = out_tx.send(Ok(ev)).await;
                                } else {
                                    let _ = out_tx
                                        .send(Err(tonic::Status::aborted(
                                            "console stream closed before CommandExit",
                                        )))
                                        .await;
                                }
                                break;
                            }
                        }
                    }
                    () = drain_sleep => {
                        if let Some(exit) = pending_exit.take() {
                            seq = seq.saturating_add(1);
                            let ev = RunCommandEvent {
                                event: Some(run_command_event::Event::Exit(CommandExit {
                                    exit_code: exit.exit_code,
                                    signal: exit.signal,
                                    status: map_exit_status(exit.status) as i32,
                                    duration_ms: exit.duration_ms,
                                    error_message: exit.error_message,
                                })),
                                seq,
                            };
                            let _ = out_tx.send(Ok(ev)).await;
                        }
                        break;
                    }
                }
            }

            console.unregister_exec(req_id).await;
            mgr.finish_run_to_ready(&sandbox_id, req_id);
        });

        Ok(out_rx)
    }

    /// Stream a file or archive from the host into a `Ready` sandbox.
    pub async fn copy_to_sandbox(
        &self,
        sandbox_id: &str,
        guest_path: String,
        format: WireCopyFormat,
        mode: u32,
        total_bytes: u64,
        chunks_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Result<CopyDone, SandboxError> {
        validate_guest_path(&guest_path)
            .map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
        let console = self.require_ready_console(sandbox_id)?;
        console
            .copy_to_guest(
                guest_path,
                format,
                mode,
                total_bytes,
                chunks_rx,
                DEFAULT_COPY_TIMEOUT,
            )
            .await
            .map_err(map_console_err)
    }

    /// Copy a file or directory archive from a `Ready` sandbox, validating untrusted tar streams
    /// against Invariant I7 before returning any bytes.
    pub async fn copy_from_sandbox(
        &self,
        sandbox_id: &str,
        guest_path: String,
        requested_format: ProtoCopyFormat,
        limits: ExtractLimits,
    ) -> Result<CopyFromOutcome, SandboxError> {
        validate_guest_path(&guest_path)
            .map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
        let console = self.require_ready_console(sandbox_id)?;

        let (resolved_proto_fmt, ack, payload, done) = match requested_format {
            ProtoCopyFormat::Unspecified => {
                match console
                    .copy_from_guest(
                        guest_path.clone(),
                        WireCopyFormat::SingleFile,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                {
                    Ok((ack, data, done)) => (ProtoCopyFormat::SingleFile, ack, data, done),
                    Err(ConsoleClientError::Guest {
                        code: ErrorCode::InvalidArgument,
                        ..
                    }) => {
                        let (ack, data, done) = console
                            .copy_from_guest(
                                guest_path,
                                WireCopyFormat::TarGz,
                                limits.max_bytes,
                                DEFAULT_COPY_TIMEOUT,
                            )
                            .await
                            .map_err(map_console_err)?;
                        (ProtoCopyFormat::TarGz, ack, data, done)
                    }
                    Err(err) => return Err(map_console_err(err)),
                }
            }
            ProtoCopyFormat::SingleFile => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::SingleFile,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::SingleFile, ack, data, done)
            }
            ProtoCopyFormat::Tar => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::Tar,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::Tar, ack, data, done)
            }
            ProtoCopyFormat::TarGz => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::TarGz,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::TarGz, ack, data, done)
            }
        };

        let mut files_transferred = done.files_transferred;
        if matches!(
            resolved_proto_fmt,
            ProtoCopyFormat::Tar | ProtoCopyFormat::TarGz
        ) {
            let compressed = resolved_proto_fmt == ProtoCopyFormat::TarGz;
            let stats = validate_tar_bytes(&payload, compressed, limits).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("limit") {
                    SandboxError::ResourceExhausted(msg)
                } else {
                    SandboxError::InvalidArgument(msg)
                }
            })?;
            if files_transferred == 0 {
                files_transferred = stats.total_files;
            }
        }

        let total_bytes = u64::try_from(payload.len()).unwrap_or(ack.accepted_size);
        let bytes_transferred = if done.bytes_transferred == 0 {
            total_bytes
        } else {
            done.bytes_transferred
        };
        Ok(CopyFromOutcome {
            format: resolved_proto_fmt,
            total_bytes,
            mode: ack.mode,
            bytes: payload,
            bytes_transferred,
            files_transferred,
        })
    }
}

/// Run an internal guest command over `console` (outside user `Running` accounting, e.g. during
/// boot mount, checkpoint/teardown unmount, or CA setup) and return `(exit_code, stdout, stderr)`.
pub(crate) async fn run_internal_guest_exec(
    console: &ConsoleClient,
    argv: Vec<String>,
    timeout: Duration,
) -> Result<(i32, String, String), SandboxError> {
    let timeout_ms = u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let mut handle = console
        .start_exec(ExecStart {
            timeout_ms,
            cwd: "/".to_string(),
            argv,
            env: Vec::new(),
            initial_data_credit: 0,
            ..Default::default()
        })
        .await
        .map_err(map_console_err)?;
    let req_id = handle.req_id;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut pending_exit = None;
    let mut drain_deadline: Option<tokio::time::Instant> = None;

    let res = tokio::time::timeout(timeout + Duration::from_secs(2), async {
        loop {
            if pending_exit.is_some() && stdout_eof && stderr_eof {
                break;
            }
            let drain_sleep = async {
                if let Some(d) = drain_deadline {
                    tokio::time::sleep_until(d).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                biased;
                ev = handle.events.recv() => match ev {
                    Some(ExecWireEvent::Stdout(b)) => stdout.extend_from_slice(&b),
                    Some(ExecWireEvent::Stderr(b)) => stderr.extend_from_slice(&b),
                    Some(ExecWireEvent::StdoutEof) => stdout_eof = true,
                    Some(ExecWireEvent::StderrEof) => stderr_eof = true,
                    Some(ExecWireEvent::Exit(exit)) => {
                        let expect_eofs = matches!(
                            exit.status,
                            ExecExitStatus::Exited | ExecExitStatus::Signaled
                        );
                        pending_exit = Some(exit);
                        if !expect_eofs || (stdout_eof && stderr_eof) {
                            break;
                        }
                        drain_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(100));
                    }
                    Some(ExecWireEvent::Error(code, msg)) => {
                        return Err(SandboxError::Internal(format!(
                            "guest exec wire error ({code:?}): {msg}"
                        )));
                    }
                    None => {
                        if pending_exit.is_none() {
                            return Err(SandboxError::Internal(
                                "console stream closed during internal guest exec".to_string(),
                            ));
                        }
                        break;
                    }
                },
                () = drain_sleep => break,
            }
        }
        Ok::<_, SandboxError>(pending_exit)
    })
    .await;

    console.unregister_exec(req_id).await;

    let exit = match res {
        Ok(Ok(Some(exit))) => exit,
        Ok(Ok(None)) => {
            return Err(SandboxError::Internal(
                "internal guest exec ended without exit event".to_string(),
            ));
        }
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            let _ = console
                .cancel_exec(req_id, libc::SIGKILL, CancelReason::TimedOut)
                .await;
            return Err(SandboxError::DeadlineExceeded(
                "internal guest exec timed out".to_string(),
            ));
        }
    };

    let out_str = String::from_utf8_lossy(&stdout).into_owned();
    let err_str = String::from_utf8_lossy(&stderr).into_owned();
    if exit.status != ExecExitStatus::Exited {
        return Err(SandboxError::Internal(format!(
            "internal guest exec failed ({:?}): {}",
            exit.status, exit.error_message
        )));
    }
    Ok((exit.exit_code, out_str, err_str))
}

/// Mount the attached `/dev/vda` ext4 persistent disk at `mount_path` inside the guest.
pub(crate) async fn mount_guest_disk(
    console: &ConsoleClient,
    mount_path: &str,
    read_only: bool,
) -> Result<(), SandboxError> {
    let script = if read_only {
        "mkdir -p -- \"$1\" && mount -t ext4 -o ro /dev/vda \"$1\""
    } else {
        "mkdir -p -- \"$1\" && mount -t ext4 /dev/vda \"$1\""
    };
    let (code, stdout, stderr) = run_internal_guest_exec(
        console,
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            script.to_string(),
            "pumice-mount".to_string(),
            mount_path.to_string(),
        ],
        GUEST_MOUNT_TIMEOUT,
    )
    .await?;
    if code != 0 {
        return Err(SandboxError::Internal(format!(
            "failed to mount persistent disk /dev/vda at `{mount_path}` (exit={code}): \
             stdout={stdout:?} stderr={stderr:?}"
        )));
    }
    Ok(())
}

/// Best-effort sync and unmount of the guest persistent disk prior to VMM stop or checkpointing.
pub(crate) async fn unmount_guest_disk(console: &ConsoleClient, mount_path: &str) {
    match run_internal_guest_exec(
        console,
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sync && umount -- \"$1\"".to_string(),
            "pumice-umount".to_string(),
            mount_path.to_string(),
        ],
        GUEST_UMOUNT_TIMEOUT,
    )
    .await
    {
        Ok((0, _, _)) => {}
        Ok((code, stdout, stderr)) => {
            warn!(
                mount_path,
                exit_code = code,
                stdout = %stdout.trim(),
                stderr = %stderr.trim(),
                "best-effort guest disk unmount returned non-zero status"
            );
        }
        Err(err) => {
            warn!(mount_path, error = %err, "best-effort guest disk unmount failed");
        }
    }
}

/// Copy the public ephemeral MITM root CA certificate PEM bytes to `guest_path` inside the guest.
pub(crate) async fn install_mitm_ca(
    console: &ConsoleClient,
    guest_path: &str,
    ca_cert_pem: &str,
) -> Result<(), SandboxError> {
    let bytes = ca_cert_pem.as_bytes();
    let total_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let (tx, rx) = mpsc::channel(8);
    let owned = bytes.to_vec();
    tokio::spawn(async move {
        for chunk in owned.chunks(COPY_CHUNK_SIZE) {
            if tx.send(chunk.to_vec()).await.is_err() {
                break;
            }
        }
    });
    console
        .copy_to_guest(
            guest_path.to_string(),
            WireCopyFormat::SingleFile,
            0o644,
            total_bytes,
            rx,
            GUEST_CA_COPY_TIMEOUT,
        )
        .await
        .map_err(map_console_err)?;
    Ok(())
}
