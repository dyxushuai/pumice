//! Command execution, process-group cancellation, detached daemon survival, and zombie reaping.

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::time::{Duration, Instant};

use pumice_proto::wire::{
    CancelReason, DEFAULT_FLOW_CREDIT, ErrorCode, ErrorPayload, ExecCancel, ExecExit,
    ExecExitStatus, ExecStart, FLAG_EOF, FLAG_NONE, Frame, MsgType,
};

use crate::transport::{PortChannel, set_nonblock_cloexec};

/// Grace period to drain remaining stdout/stderr bytes after the main child exits,
/// before closing pipes and returning `ExecExit` (allowing detached daemons to survive).
const EXIT_DRAIN_GRACE: Duration = Duration::from_millis(50);

/// Maximum bytes read from a child pipe per `epoll` drain call.
const PIPE_READ_CHUNK: usize = 64 * 1024;

/// High-water mark on Port 1 TX queue above which pipe reads pause to avoid OOM
/// and keep Port 0 completely unblocked.
pub const DATA_TX_HIGH_WATER: usize = 256 * 1024;

/// Low-water mark below which paused pipe reads resume.
pub const DATA_TX_LOW_WATER: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeKind {
    Stdout,
    Stderr,
}

#[derive(Debug)]
enum ExitState {
    Running,
    ExitedWaitDrain {
        exit_code: i32,
        signal: i32,
        status: ExecExitStatus,
        duration_ms: u64,
        drain_deadline: Instant,
    },
    Cancelling {
        reason: CancelReason,
    },
}

#[derive(Debug)]
struct ActiveExec {
    req_id: u64,
    epoch_id: u64,
    pid: libc::pid_t,
    pgid: libc::pid_t,
    started_at: Instant,
    deadline: Option<Instant>,
    stdout_fd: Option<OwnedFd>,
    stderr_fd: Option<OwnedFd>,
    stdout_paused: bool,
    stderr_paused: bool,
    stdout_eof_sent: bool,
    stderr_eof_sent: bool,
    data_credit: u64,
    exit_state: ExitState,
}

/// Manages active guest command executions, pipe FDs, and orphan reaping.
#[derive(Debug)]
pub struct ExecManager {
    active: HashMap<u64, ActiveExec>,
    pid_to_req: HashMap<libc::pid_t, u64>,
    fd_to_pipe: HashMap<RawFd, (u64, PipeKind)>,
    reaped_orphans: u64,
}

impl ExecManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
            pid_to_req: HashMap::new(),
            fd_to_pipe: HashMap::new(),
            reaped_orphans: 0,
        }
    }

    /// Look up which active execution owns a pipe FD.
    #[must_use]
    pub fn lookup_pipe_fd(&self, fd: RawFd) -> Option<(u64, PipeKind)> {
        self.fd_to_pipe.get(&fd).copied()
    }

    /// Start a new command from an `ExecStart` control frame.
    pub fn start_exec(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        req: ExecStart,
    ) {
        if self.active.contains_key(&req_id) {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::Busy,
                "duplicate active req_id",
            );
            return;
        }
        if req.argv.is_empty() {
            send_spawn_error(ctrl, epoch_id, req_id, "argv must not be empty");
            return;
        }

        let started_at = Instant::now();
        match spawn_child(&req) {
            Ok((pid, stdout_fd, stderr_fd)) => {
                let raw_out = stdout_fd.as_raw_fd();
                let raw_err = stderr_fd.as_raw_fd();
                let _ = epoll_add(epoll_fd, raw_out, libc::EPOLLIN as u32);
                let _ = epoll_add(epoll_fd, raw_err, libc::EPOLLIN as u32);
                self.fd_to_pipe.insert(raw_out, (req_id, PipeKind::Stdout));
                self.fd_to_pipe.insert(raw_err, (req_id, PipeKind::Stderr));
                self.pid_to_req.insert(pid, req_id);

                let credit = if req.initial_data_credit == 0 {
                    u64::from(DEFAULT_FLOW_CREDIT)
                } else {
                    u64::from(req.initial_data_credit)
                };
                let deadline = if req.timeout_ms > 0 {
                    Some(started_at + Duration::from_millis(req.timeout_ms))
                } else {
                    None
                };

                self.active.insert(
                    req_id,
                    ActiveExec {
                        req_id,
                        epoch_id,
                        pid,
                        pgid: pid,
                        started_at,
                        deadline,
                        stdout_fd: Some(stdout_fd),
                        stderr_fd: Some(stderr_fd),
                        stdout_paused: false,
                        stderr_paused: false,
                        stdout_eof_sent: false,
                        stderr_eof_sent: false,
                        data_credit: credit,
                        exit_state: ExitState::Running,
                    },
                );
            }
            Err(msg) => {
                send_spawn_error(ctrl, epoch_id, req_id, &msg);
            }
        }
    }

    /// Cancel an active command by killing its entire process group (`kill(-pgid, SIGKILL)`).
    pub fn cancel_exec(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        cancel: ExecCancel,
    ) {
        let Some(exec) = self.active.get_mut(&req_id) else {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::NotFound,
                "no active execution for req_id",
            );
            return;
        };

        exec.epoch_id = epoch_id;
        let sig = if cancel.signal <= 0 {
            libc::SIGKILL
        } else {
            cancel.signal
        };

        // Send SIGKILL to the entire process group FIRST (and direct pid as belt-and-suspenders)
        // before closing pipes, so a flooding child dies from SIGKILL rather than racing SIGPIPE.
        // SAFETY: pgid > 0 (child pid), valid signal number.
        unsafe {
            libc::kill(-exec.pgid, sig);
            if sig != libc::SIGKILL {
                libc::kill(-exec.pgid, libc::SIGKILL);
            }
            libc::kill(exec.pid, libc::SIGKILL);
        }
        // Immediately tear down pipes so a stdout/stderr flood stops right away.
        close_exec_pipes(epoll_fd, &mut self.fd_to_pipe, exec);

        match exec.exit_state {
            ExitState::ExitedWaitDrain { .. } => {
                // Already reaped earlier; finalize immediately with cancellation status.
                self.finalize_exec(
                    epoll_fd,
                    ctrl,
                    data,
                    req_id,
                    (
                        -libc::SIGKILL,
                        libc::SIGKILL,
                        cancel_reason_to_status(cancel.reason),
                    ),
                );
            }
            ExitState::Running | ExitState::Cancelling { .. } => {
                exec.exit_state = ExitState::Cancelling {
                    reason: cancel.reason,
                };
                // Reap immediately if the kernel already processed SIGKILL.
                self.reap_children(epoll_fd, ctrl, data);
            }
        }
    }

    /// Grant additional Port 1 data credit for an active execution and resume paused pipes.
    pub fn add_flow_credit(
        &mut self,
        epoll_fd: RawFd,
        data: &PortChannel,
        req_id: u64,
        credit_bytes: u32,
    ) {
        if let Some(exec) = self.active.get_mut(&req_id) {
            exec.data_credit = exec.data_credit.saturating_add(u64::from(credit_bytes));
            if data.queued_tx_bytes() <= DATA_TX_LOW_WATER && exec.data_credit > 0 {
                resume_exec_pipes(epoll_fd, exec);
            }
        }
    }

    /// Resume any backpressured pipes once Port 1 TX queue drops below the low-water mark.
    pub fn maybe_resume_pipes(&mut self, epoll_fd: RawFd, data: &PortChannel) {
        if data.queued_tx_bytes() > DATA_TX_LOW_WATER {
            return;
        }
        for exec in self.active.values_mut() {
            if exec.data_credit > 0 {
                resume_exec_pipes(epoll_fd, exec);
            }
        }
    }

    /// Drain a readable child stdout/stderr pipe into Port 1 frames.
    pub fn handle_pipe_event(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
        req_id: u64,
        kind: PipeKind,
    ) {
        let mut ready_to_finalize: Option<(i32, i32, ExecExitStatus)> = None;

        if let Some(exec) = self.active.get_mut(&req_id) {
            let mut buf = [0u8; PIPE_READ_CHUNK];
            loop {
                let fd_opt = match kind {
                    PipeKind::Stdout => exec.stdout_fd.as_ref().map(AsRawFd::as_raw_fd),
                    PipeKind::Stderr => exec.stderr_fd.as_ref().map(AsRawFd::as_raw_fd),
                };
                let Some(fd) = fd_opt else {
                    break;
                };

                if data.queued_tx_bytes() >= DATA_TX_HIGH_WATER || exec.data_credit == 0 {
                    pause_pipe(epoll_fd, exec, kind);
                    break;
                }

                let max_read = usize::try_from(exec.data_credit)
                    .unwrap_or(PIPE_READ_CHUNK)
                    .min(PIPE_READ_CHUNK);
                // SAFETY: valid non-blocking pipe fd and buffer slice.
                let n =
                    unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), max_read) };
                if n > 0 {
                    let count = usize::try_from(n).unwrap_or(0);
                    exec.data_credit = exec.data_credit.saturating_sub(count as u64);
                    let msg_type = match kind {
                        PipeKind::Stdout => MsgType::ExecStdout,
                        PipeKind::Stderr => MsgType::ExecStderr,
                    };
                    if let Ok(frame) = Frame::new(
                        msg_type,
                        FLAG_NONE,
                        exec.epoch_id,
                        exec.req_id,
                        buf[..count].to_vec(),
                    ) {
                        let _ = data.send_frame(&frame);
                    }
                    // Yield back to epoll after one full chunk so Port 0 stays ultra-responsive.
                    break;
                } else if n == 0 {
                    // EOF on this pipe.
                    close_single_pipe(epoll_fd, &mut self.fd_to_pipe, exec, kind);
                    send_stream_eof(data, exec, kind);
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EAGAIN) => break,
                        Some(libc::EINTR) => continue,
                        _ => {
                            close_single_pipe(epoll_fd, &mut self.fd_to_pipe, exec, kind);
                            send_stream_eof(data, exec, kind);
                            break;
                        }
                    }
                }
            }

            if exec.stdout_fd.is_none()
                && exec.stderr_fd.is_none()
                && let ExitState::ExitedWaitDrain {
                    exit_code,
                    signal,
                    status,
                    ..
                } = exec.exit_state
            {
                ready_to_finalize = Some((exit_code, signal, status));
            }
        }

        if let Some((exit_code, signal, status)) = ready_to_finalize {
            self.finalize_exec(epoll_fd, ctrl, data, req_id, (exit_code, signal, status));
        }
    }

    /// Reap ALL exited children via `waitpid(-1, WNOHANG)` so zombies never leak.
    pub fn reap_children(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
    ) {
        loop {
            let mut raw_status: libc::c_int = 0;
            // SAFETY: valid waitpid(-1, &mut raw_status, WNOHANG).
            let pid = unsafe { libc::waitpid(-1, &raw mut raw_status, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }

            let Some(req_id) = self.pid_to_req.remove(&pid) else {
                // Detached daemon or orphaned grandchild: cleanly reaped.
                self.reaped_orphans = self.reaped_orphans.saturating_add(1);
                continue;
            };

            let (exit_code, signal, status) = decode_wait_status(raw_status);

            let mut finalize_now: Option<(i32, i32, ExecExitStatus)> = None;
            if let Some(exec) = self.active.get_mut(&req_id) {
                match exec.exit_state {
                    ExitState::Cancelling { reason } => {
                        finalize_now = Some((
                            exit_code,
                            if signal == 0 { libc::SIGKILL } else { signal },
                            cancel_reason_to_status(reason),
                        ));
                    }
                    ExitState::Running => {
                        // Do NOT kill -pgid: surviving detached background daemons must persist!
                        let duration_ms = elapsed_ms(exec.started_at);
                        // Eagerly drain any immediately buffered bytes before deciding whether to wait.
                        if exec.stdout_fd.is_none() && exec.stderr_fd.is_none() {
                            finalize_now = Some((exit_code, signal, status));
                        } else {
                            exec.exit_state = ExitState::ExitedWaitDrain {
                                exit_code,
                                signal,
                                status,
                                duration_ms,
                                drain_deadline: Instant::now() + EXIT_DRAIN_GRACE,
                            };
                        }
                    }
                    ExitState::ExitedWaitDrain { .. } => {}
                }
            }

            if let Some((ec, sig, st)) = finalize_now {
                self.finalize_exec(epoll_fd, ctrl, data, req_id, (ec, sig, st));
            } else {
                // Perform one non-blocking drain pass immediately so short commands with
                // closed pipes finish in microseconds without waiting for another epoll turn.
                if self
                    .active
                    .get(&req_id)
                    .is_some_and(|e| e.stdout_fd.is_some())
                {
                    self.handle_pipe_event(epoll_fd, ctrl, data, req_id, PipeKind::Stdout);
                }
                if self
                    .active
                    .get(&req_id)
                    .is_some_and(|e| e.stderr_fd.is_some())
                {
                    self.handle_pipe_event(epoll_fd, ctrl, data, req_id, PipeKind::Stderr);
                }
            }
        }
    }

    /// Process execution timeouts and post-exit pipe drain grace deadlines.
    /// Returns the shortest duration until the next deadline, if any.
    pub fn tick(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
    ) -> Option<Duration> {
        let now = Instant::now();
        let mut timed_out: Vec<(u64, u64)> = Vec::new();
        let mut drain_expired: Vec<(u64, i32, i32, ExecExitStatus)> = Vec::new();
        let mut has_cancelling = false;
        let mut next_deadline: Option<Instant> = None;

        for exec in self.active.values() {
            match exec.exit_state {
                ExitState::Running => {
                    if let Some(dl) = exec.deadline {
                        if dl <= now {
                            timed_out.push((exec.req_id, exec.epoch_id));
                        } else {
                            next_deadline = Some(min_instant(next_deadline, dl));
                        }
                    }
                }
                ExitState::ExitedWaitDrain {
                    exit_code,
                    signal,
                    status,
                    drain_deadline,
                    ..
                } => {
                    if drain_deadline <= now {
                        drain_expired.push((exec.req_id, exit_code, signal, status));
                    } else {
                        next_deadline = Some(min_instant(next_deadline, drain_deadline));
                    }
                }
                ExitState::Cancelling { .. } => {
                    has_cancelling = true;
                }
            }
        }

        for (req_id, epoch_id) in timed_out {
            self.cancel_exec(
                epoll_fd,
                ctrl,
                data,
                epoch_id,
                req_id,
                ExecCancel {
                    signal: libc::SIGKILL,
                    reason: CancelReason::TimedOut,
                },
            );
        }

        for (req_id, exit_code, signal, status) in drain_expired {
            // Grace window expired (likely a surviving detached background daemon holds the pipe FD).
            // Close our read ends and return ExecExit WITHOUT killing the daemon.
            self.finalize_exec(epoll_fd, ctrl, data, req_id, (exit_code, signal, status));
        }

        if has_cancelling {
            self.reap_children(epoll_fd, ctrl, data);
            if self
                .active
                .values()
                .any(|e| matches!(e.exit_state, ExitState::Cancelling { .. }))
            {
                let poll_again = Instant::now() + Duration::from_millis(5);
                next_deadline = Some(min_instant(next_deadline, poll_again));
            }
        }

        next_deadline.map(|dl| dl.saturating_duration_since(Instant::now()))
    }

    fn finalize_exec(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
        req_id: u64,
        (exit_code, signal, status): (i32, i32, ExecExitStatus),
    ) {
        let Some(mut exec) = self.active.remove(&req_id) else {
            return;
        };
        self.pid_to_req.remove(&exec.pid);
        close_exec_pipes(epoll_fd, &mut self.fd_to_pipe, &mut exec);
        send_stream_eof(data, &mut exec, PipeKind::Stdout);
        send_stream_eof(data, &mut exec, PipeKind::Stderr);

        let duration_ms = match exec.exit_state {
            ExitState::ExitedWaitDrain { duration_ms, .. } => duration_ms,
            _ => elapsed_ms(exec.started_at),
        };

        let exit = ExecExit {
            exit_code,
            signal,
            status,
            duration_ms,
            error_message: String::new(),
        };
        if let Ok(payload) = exit.encode()
            && let Ok(frame) =
                Frame::new(MsgType::ExecExit, FLAG_NONE, exec.epoch_id, req_id, payload)
        {
            let _ = ctrl.send_frame(&frame);
        }
    }
}

fn send_stream_eof(data: &mut PortChannel, exec: &mut ActiveExec, kind: PipeKind) {
    let (flag, msg_type) = match kind {
        PipeKind::Stdout => (&mut exec.stdout_eof_sent, MsgType::ExecStdout),
        PipeKind::Stderr => (&mut exec.stderr_eof_sent, MsgType::ExecStderr),
    };
    if *flag {
        return;
    }
    *flag = true;
    if let Ok(frame) = Frame::new(msg_type, FLAG_EOF, exec.epoch_id, exec.req_id, Vec::new()) {
        let _ = data.send_frame(&frame);
    }
}

fn pause_pipe(epoll_fd: RawFd, exec: &mut ActiveExec, kind: PipeKind) {
    let (fd_opt, paused) = match kind {
        PipeKind::Stdout => (exec.stdout_fd.as_ref(), &mut exec.stdout_paused),
        PipeKind::Stderr => (exec.stderr_fd.as_ref(), &mut exec.stderr_paused),
    };
    if !*paused && let Some(fd) = fd_opt {
        let _ = epoll_del(epoll_fd, fd.as_raw_fd());
        *paused = true;
    }
}

fn resume_exec_pipes(epoll_fd: RawFd, exec: &mut ActiveExec) {
    if exec.stdout_paused
        && let Some(fd) = exec.stdout_fd.as_ref()
    {
        let _ = epoll_add(epoll_fd, fd.as_raw_fd(), libc::EPOLLIN as u32);
        exec.stdout_paused = false;
    }
    if exec.stderr_paused
        && let Some(fd) = exec.stderr_fd.as_ref()
    {
        let _ = epoll_add(epoll_fd, fd.as_raw_fd(), libc::EPOLLIN as u32);
        exec.stderr_paused = false;
    }
}

fn close_single_pipe(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    exec: &mut ActiveExec,
    kind: PipeKind,
) {
    let (slot, paused) = match kind {
        PipeKind::Stdout => (&mut exec.stdout_fd, &mut exec.stdout_paused),
        PipeKind::Stderr => (&mut exec.stderr_fd, &mut exec.stderr_paused),
    };
    if let Some(fd) = slot.take() {
        let raw = fd.as_raw_fd();
        fd_to_pipe.remove(&raw);
        if !*paused {
            let _ = epoll_del(epoll_fd, raw);
        }
        *paused = false;
        drop(fd);
    }
}

fn close_exec_pipes(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    exec: &mut ActiveExec,
) {
    close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::Stdout);
    close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::Stderr);
}

fn decode_wait_status(status: libc::c_int) -> (i32, i32, ExecExitStatus) {
    if libc::WIFEXITED(status) {
        (libc::WEXITSTATUS(status), 0, ExecExitStatus::Exited)
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        (-sig, sig, ExecExitStatus::Signaled)
    } else {
        (-1, 0, ExecExitStatus::Exited)
    }
}

const fn cancel_reason_to_status(reason: CancelReason) -> ExecExitStatus {
    match reason {
        CancelReason::UserCancelled => ExecExitStatus::Cancelled,
        CancelReason::TimedOut => ExecExitStatus::TimedOut,
    }
}

fn elapsed_ms(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn min_instant(cur: Option<Instant>, candidate: Instant) -> Instant {
    match cur {
        Some(a) if a < candidate => a,
        _ => candidate,
    }
}

fn send_spawn_error(ctrl: &mut PortChannel, epoch_id: u64, req_id: u64, msg: &str) {
    let exit = ExecExit {
        exit_code: -1,
        signal: 0,
        status: ExecExitStatus::SpawnError,
        duration_ms: 0,
        error_message: msg.to_owned(),
    };
    if let Ok(payload) = exit.encode()
        && let Ok(frame) = Frame::new(MsgType::ExecExit, FLAG_NONE, epoch_id, req_id, payload)
    {
        let _ = ctrl.send_frame(&frame);
    }
}

fn send_error(ctrl: &mut PortChannel, epoch_id: u64, req_id: u64, code: ErrorCode, msg: &str) {
    let err = ErrorPayload {
        code,
        message: msg.to_owned(),
    };
    if let Ok(payload) = err.encode()
        && let Ok(frame) = Frame::new(MsgType::Error, FLAG_NONE, epoch_id, req_id, payload)
    {
        let _ = ctrl.send_frame(&frame);
    }
}

/// Spawn a child in its own process group (`setpgid(0, 0)`) with non-blocking stdout/stderr pipes
/// using `clone(CLONE_VM | CLONE_VFORK | SIGCHLD)` to avoid page-table duplication and CoW faults
/// on the agent's address space.
fn spawn_child(req: &ExecStart) -> Result<(libc::pid_t, OwnedFd, OwnedFd), String> {
    let c_argv: Vec<CString> = req
        .argv
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|_| "argv contains NUL byte".to_string()))
        .collect::<Result<_, _>>()?;
    let c_cwd: Option<CString> = if req.cwd.is_empty() {
        None
    } else {
        Some(CString::new(req.cwd.as_str()).map_err(|_| "cwd contains NUL byte".to_string())?)
    };

    // Merge current process environment with per-command overrides in the parent BEFORE `vfork`,
    // so the `CLONE_VM` child never mutates parent `environ`.
    let mut merged_env: HashMap<String, String> = std::env::vars().collect();
    for (k, v) in &req.env {
        if k.contains('\0') || k.contains('=') || v.contains('\0') {
            return Err("env key/value contains invalid byte".to_string());
        }
        merged_env.insert(k.clone(), v.clone());
    }
    let c_env_entries: Vec<CString> = merged_env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).map_err(|_| "env contains NUL".to_string()))
        .collect::<Result<_, _>>()?;
    let mut envp_ptrs: Vec<*const libc::c_char> =
        c_env_entries.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(ptr::null());

    // Resolve `argv[0]` against `PATH` in the parent when it contains no `/`.
    let prog_path: CString = if req.argv[0].contains('/') {
        c_argv[0].clone()
    } else {
        let path_val = merged_env
            .get("PATH")
            .map(String::as_str)
            .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        let mut resolved = None;
        for dir in path_val.split(':') {
            let candidate = if dir.is_empty() {
                req.argv[0].clone()
            } else {
                format!("{dir}/{}", req.argv[0])
            };
            if let Ok(c_cand) = CString::new(candidate) {
                // SAFETY: `c_cand` is a valid NUL-terminated path string and `st` is POD.
                let is_exec_file = unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    libc::stat(c_cand.as_ptr(), &raw mut st) == 0
                        && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                        && libc::access(c_cand.as_ptr(), libc::X_OK) == 0
                };
                if is_exec_file {
                    resolved = Some(c_cand);
                    break;
                }
            }
        }
        resolved.unwrap_or_else(|| c_argv[0].clone())
    };

    let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(ptr::null());

    let (out_r, out_w_raw) = make_pipe(libc::O_CLOEXEC)?;
    let (err_r, err_w_raw) = make_pipe(libc::O_CLOEXEC)?;
    let out_w = ensure_fd_above_stdio(out_w_raw)?;
    let err_w = ensure_fd_above_stdio(err_w_raw)?;
    let _ = set_nonblock_cloexec(out_r.as_raw_fd());
    let _ = set_nonblock_cloexec(err_r.as_raw_fd());

    struct CloneChildArgs {
        prog: *const libc::c_char,
        argv: *const *const libc::c_char,
        envp: *const *const libc::c_char,
        cwd: *const libc::c_char,
        out_r: RawFd,
        out_w: RawFd,
        err_r: RawFd,
        err_w: RawFd,
        child_errno: std::sync::atomic::AtomicI32,
    }

    extern "C" fn child_entry(raw_arg: *mut libc::c_void) -> libc::c_int {
        // SAFETY: `raw_arg` points to the parent's stack-allocated `CloneChildArgs`, which stays
        // alive until this `CLONE_VFORK` child calls `execve` or `_exit`.
        let args = unsafe { &*(raw_arg.cast::<CloneChildArgs>()) };
        // SAFETY: `child_entry` runs inside a `CLONE_VM | CLONE_VFORK` child with only
        // async-signal-safe syscalls on valid parent-prepared pointers and fds, ending in
        // `execve` or `_exit`.
        unsafe {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &raw const empty, ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);

            let _ = libc::setpgid(0, 0);

            libc::close(args.out_r);
            libc::close(args.err_r);

            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
            if devnull >= 0 {
                libc::dup2(devnull, libc::STDIN_FILENO);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }

            libc::dup2(args.out_w, libc::STDOUT_FILENO);
            libc::dup2(args.err_w, libc::STDERR_FILENO);
            libc::fcntl(libc::STDOUT_FILENO, libc::F_SETFD, 0);
            libc::fcntl(libc::STDERR_FILENO, libc::F_SETFD, 0);

            if !args.cwd.is_null() && libc::chdir(args.cwd) != 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOENT);
                args.child_errno
                    .store(err, std::sync::atomic::Ordering::Release);
                libc::_exit(127);
            }

            libc::execve(args.prog, args.argv, args.envp);
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOENT);
            args.child_errno
                .store(err, std::sync::atomic::Ordering::Release);
            libc::_exit(127);
        }
    }

    let mut args = CloneChildArgs {
        prog: prog_path.as_ptr(),
        argv: argv_ptrs.as_ptr(),
        envp: envp_ptrs.as_ptr(),
        cwd: c_cwd.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
        out_r: out_r.as_raw_fd(),
        out_w: out_w.as_raw_fd(),
        err_r: err_r.as_raw_fd(),
        err_w: err_w.as_raw_fd(),
        child_errno: std::sync::atomic::AtomicI32::new(0),
    };

    // Dedicated 16-byte-aligned child stack for `clone(CLONE_VM | CLONE_VFORK | SIGCHLD)`.
    #[repr(align(16))]
    struct ChildStack([u8; 32 * 1024]);
    let mut stack = ChildStack([0u8; 32 * 1024]);
    // SAFETY: stack grows downward on x86_64/aarch64; top pointer is 16-byte aligned.
    let stack_top = unsafe {
        stack
            .0
            .as_mut_ptr()
            .add(stack.0.len())
            .cast::<libc::c_void>()
    };

    // SAFETY: single-threaded process; child runs `child_entry` on `stack` with `CLONE_VFORK`
    // suspending the parent until `execve` or `_exit`, without mutating parent memory other than
    // `args.child_errno`.
    let pid = unsafe {
        libc::clone(
            child_entry,
            stack_top,
            libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD,
            (&raw mut args).cast::<libc::c_void>(),
        )
    };
    if pid < 0 {
        return Err(format!(
            "clone(vfork) failed: {}",
            io::Error::last_os_error()
        ));
    }

    // --- Parent process (resumes only after child `execve` or `_exit`) ---
    // SAFETY: valid child pid.
    unsafe {
        let _ = libc::setpgid(pid, pid);
    }
    drop(out_w);
    drop(err_w);

    let child_err = args.child_errno.load(std::sync::atomic::Ordering::Acquire);
    if child_err != 0 {
        // Reap the failed child synchronously so it never leaks.
        // SAFETY: valid child pid we just spawned.
        unsafe {
            let mut st = 0;
            libc::waitpid(pid, &raw mut st, 0);
        }
        return Err(format!(
            "exec failed: {}",
            io::Error::from_raw_os_error(child_err)
        ));
    }

    Ok((pid, out_r, err_r))
}

fn ensure_fd_above_stdio(fd: OwnedFd) -> Result<OwnedFd, String> {
    if fd.as_raw_fd() > libc::STDERR_FILENO {
        return Ok(fd);
    }
    // SAFETY: valid open fd; `F_DUPFD_CLOEXEC` duplicates it to an fd >= 3 with `O_CLOEXEC`.
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(format!(
            "fcntl(F_DUPFD_CLOEXEC) failed: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `dup` is a freshly duplicated valid fd owned by us; `fd` drops and closes original.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn make_pipe(flags: libc::c_int) -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: valid 2-element array for Linux pipe2.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), flags) } != 0 {
        return Err(format!("pipe2 failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: pipe2 succeeded and returned two newly opened FDs.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

pub fn epoll_add(epoll_fd: RawFd, fd: RawFd, events: u32) -> io::Result<()> {
    let mut ev = libc::epoll_event {
        events,
        u64: u64::try_from(fd).unwrap_or(0),
    };
    // SAFETY: valid epoll_fd and target fd.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, fd, &raw mut ev) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn epoll_del(epoll_fd: RawFd, fd: RawFd) -> io::Result<()> {
    // SAFETY: valid epoll_fd and target fd.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_DEL, fd, ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn spawn_child_skips_directory_matching_binary_in_path() {
        let dir =
            std::env::temp_dir().join(format!("pumice-agent-path-test-{}", std::process::id()));
        let fake_echo_dir = dir.join("echo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&fake_echo_dir).unwrap();

        let req = ExecStart {
            timeout_ms: 5000,
            cwd: "/".to_string(),
            argv: vec!["echo".to_string(), "path-ok".to_string()],
            env: vec![(
                "PATH".to_string(),
                format!("{}:/usr/bin:/bin", dir.display()),
            )],
            initial_data_credit: 0,
        };
        let (pid, out_r, _err_r) = spawn_child(&req).expect("should skip dir and exec /bin/echo");

        // Reap child and read stdout.
        let mut status = 0;
        // SAFETY: valid child pid.
        unsafe {
            libc::waitpid(pid, &raw mut status, 0);
        }
        let mut out = String::new();
        let mut f = std::fs::File::from(out_r);
        let _ = f.read_to_string(&mut out);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        assert_eq!(out.trim(), "path-ok");
    }
}
