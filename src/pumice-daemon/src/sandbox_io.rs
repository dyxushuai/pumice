//! Sandbox guest I/O operations: streaming `RunCommand`, `CopyToSandbox`, and `CopyFromSandbox`.

use std::sync::Arc;
use std::time::Duration;

use pumice_proto::v1::{
    CommandExit, CopyFormat as ProtoCopyFormat, RunCommandEvent, run_command_event,
};
use pumice_proto::wire::{
    CancelReason, CopyDone, CopyFormat as WireCopyFormat, ErrorCode, ExecStart,
};
use tokio::sync::{mpsc, oneshot};

use crate::archive::{ExtractLimits, validate_guest_path, validate_tar_bytes};
use crate::console_client::{ConsoleClientError, ExecWireEvent};
use crate::sandbox::{ActiveRunHandle, SandboxManager};
use crate::sandbox_state::{
    CopyFromOutcome, RunCommandParams, SandboxError, SandboxPhase, map_console_err,
    map_exit_status, map_wire_error_to_status, wait_optional_vmm_exit,
};

/// Timeout for single file/archive copy operations.
const DEFAULT_COPY_TIMEOUT: Duration = Duration::from_secs(60);

impl SandboxManager {
    /// Execute a command inside a `Ready` sandbox and return a live gRPC event stream receiver.
    pub async fn run_command(
        self: &Arc<Self>,
        params: RunCommandParams,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        if params.argv.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "RunCommand argv must not be empty".to_string(),
            ));
        }

        let (console, merged_env, default_cwd, vmm_exit_rx) = {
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
            ..Default::default()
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

        tokio::spawn(async move {
            let mut seq: u64 = 0;
            let mut vmm_exit_rx = vmm_exit_rx;
            let mut stdout_eof = false;
            let mut stderr_eof = false;
            let mut pending_exit: Option<pumice_proto::wire::ExecExit> = None;
            let mut exit_drain_deadline: Option<tokio::time::Instant> = None;

            loop {
                if pending_exit.is_some() && stdout_eof && stderr_eof {
                    let exit = pending_exit.take().unwrap();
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
