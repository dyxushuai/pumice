//! Sandbox lifecycle, streaming command execution, file copy, fork, and rollback commands.

use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use pumice_proto::v1::{
    ClosePtySessionRequest, CommandExit, CommandExitStatus, CreateSandboxRequest,
    ForkSandboxRequest, GetSandboxRequest, ListPtySessionsRequest, ListSandboxesRequest,
    NetworkConfig, PersistentDiskConfig, ProxyUpstreamTlsMode, PtyConfig, PtyResizeRequest,
    RemoveSandboxRequest, RollbackSandboxRequest, RunCommandRequest, RunInteractiveRequest,
    SandboxState, SecretPlaceholderConfig, WorkspaceConfig, run_command_event,
    run_interactive_request,
};
use serde::Serialize;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::archive::{
    DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits, copy_from_sandbox,
    copy_to_sandbox,
};
use crate::client::connect_uds;
use crate::commands::checkpoint::{self, CreateCheckpointArgs};
use crate::commands::{CommandContext, parse_key_val, resolve_host_path_string};
use crate::exit_code_from_i32;
use crate::output::{
    CopyView, CreateSandboxView, ForkSandboxView, PtySessionView, RollbackSandboxView,
    RunStreamEventView, SandboxView, print_json, print_ndjson, print_pty_sessions_table,
    print_sandbox_attachments, print_sandbox_detail, print_sandbox_table,
};

#[derive(Debug, Args)]
pub struct SandboxArgs {
    #[command(subcommand)]
    pub action: SandboxAction,
}

#[derive(Debug, Subcommand)]
pub enum SandboxAction {
    /// Boot a fresh sandbox from the offline base image.
    Create(CreateArgs),
    /// List sandboxes.
    Ls(LsArgs),
    /// Inspect a single sandbox.
    Get(GetArgs),
    /// Execute a command inside a sandbox with live output streaming.
    Run(RunArgs),
    /// Copy files or directories between host and sandbox.
    Cp(CpArgs),
    /// Stop and remove a sandbox.
    Rm(RmArgs),
    /// Fork a sandbox from a warm baseline checkpoint.
    Fork(ForkArgs),
    /// Roll back a forked sandbox in place to its parent checkpoint.
    Rollback(RollbackArgs),
    /// Capture a warm baseline checkpoint from a READY sandbox.
    Checkpoint(CreateCheckpointArgs),
    /// Attach to an existing named persistent PTY session inside a sandbox.
    Attach(AttachArgs),
    /// List named persistent PTY sessions inside a sandbox.
    Sessions(SessionsArgs),
    /// Close (terminate and remove) a named persistent PTY session inside a sandbox.
    CloseSession(CloseSessionArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpstreamTlsModeArg {
    /// Disable automatic HTTP-to-HTTPS upstream TLS upgrades.
    None,
    /// Upgrade all allowlisted plain HTTP requests to HTTPS.
    All,
    /// Upgrade plain HTTP requests only for hosts specified via `--upstream-tls-host`.
    Matched,
}

impl From<UpstreamTlsModeArg> for ProxyUpstreamTlsMode {
    fn from(mode: UpstreamTlsModeArg) -> Self {
        match mode {
            UpstreamTlsModeArg::None => Self::Unspecified,
            UpstreamTlsModeArg::All => Self::AllAllowlisted,
            UpstreamTlsModeArg::Matched => Self::MatchedHosts,
        }
    }
}

/// Shared Path B network egress proxy, TLS Mode 1/2, zero-trust secret placeholder, CAS workspace,
/// and persistent CoW disk flags for `pumice sandbox create` and `pumice sandbox fork`.
#[derive(Debug, Args, Default)]
pub struct SandboxExtensionArgs {
    /// Enable host-side default-deny egress proxy for this sandbox (ADR-0001).
    #[arg(long)]
    pub network: bool,

    /// Allowlisted outbound host/CIDR/port spec (repeatable; implies `--network`).
    #[arg(long = "allow-host")]
    pub allow_hosts: Vec<String>,

    /// Deny HTTP `CONNECT` tunneling even to allowlisted hosts (implies `--network`).
    #[arg(long)]
    pub deny_connect: bool,

    /// Zero-trust host-side secret placeholder binding (repeatable; implies `--network`).
    /// Format: `NAME=env:HOST_VAR@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`
    /// or `NAME=file:/path/to/secret@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`.
    #[arg(long = "secret", value_parser = parse_secret_placeholder_spec)]
    pub secrets: Vec<SecretPlaceholderConfig>,

    /// Mode 1 upstream HTTP->HTTPS TLS upgrade policy (`none`, `all`, or `matched`;
    /// `all`/`matched` imply `--network`).
    #[arg(long, value_enum)]
    pub upstream_tls_mode: Option<UpstreamTlsModeArg>,

    /// Host spec for `--upstream-tls-mode matched` HTTP->HTTPS upgrade (repeatable).
    #[arg(long = "upstream-tls-host")]
    pub upstream_tls_hosts: Vec<String>,

    /// Mode 2 opt-in TLS `CONNECT` MITM inspection with an ephemeral host-only root CA (implies
    /// `--network`).
    #[arg(long)]
    pub enable_mitm: bool,

    /// Host/port spec opted into `CONNECT` MITM inspection (repeatable; requires `--enable-mitm`).
    #[arg(long = "mitm-host")]
    pub mitm_hosts: Vec<String>,

    /// Guest path where the ephemeral MITM root CA PEM certificate is exposed (requires
    /// `--enable-mitm`).
    #[arg(long)]
    pub mitm_ca_guest_path: Option<String>,

    /// Attach an existing host-side CAS workspace branch (synced on startup, zero guest FUSE).
    #[arg(long)]
    pub workspace_branch: Option<String>,

    /// Snapshot a host directory or Git repo into host-side CAS and sync on startup.
    #[arg(long)]
    pub workspace_dir: Option<PathBuf>,

    /// Guest destination directory for workspace sync (defaults to `/workspace`).
    #[arg(long)]
    pub workspace_mount: Option<String>,

    /// Record Git repository metadata (`HEAD`, branch, clean state) for `--workspace-dir`.
    #[arg(long)]
    pub workspace_git: bool,

    /// Attach a persistent CoW disk (`<ID>[:<MOUNT_PATH>[:ro]]`).
    #[arg(long, value_parser = parse_disk_spec)]
    pub disk: Option<PersistentDiskConfig>,
}

impl SandboxExtensionArgs {
    fn to_network_config(&self) -> Result<Option<NetworkConfig>> {
        if self.upstream_tls_hosts.iter().any(|h| h.trim().is_empty()) {
            bail!("--upstream-tls-host must not be empty");
        }
        if !self.upstream_tls_hosts.is_empty()
            && self.upstream_tls_mode != Some(UpstreamTlsModeArg::Matched)
        {
            bail!("--upstream-tls-host requires --upstream-tls-mode matched");
        }
        if self.mitm_hosts.iter().any(|h| h.trim().is_empty()) {
            bail!("--mitm-host must not be empty");
        }
        if !self.enable_mitm && !self.mitm_hosts.is_empty() {
            bail!("--mitm-host requires --enable-mitm");
        }
        if let Some(ref ca_path) = self.mitm_ca_guest_path {
            if ca_path.trim().is_empty() {
                bail!("--mitm-ca-guest-path must not be empty");
            }
            if !self.enable_mitm {
                bail!("--mitm-ca-guest-path requires --enable-mitm");
            }
        }

        let has_active_tls_mode = matches!(
            self.upstream_tls_mode,
            Some(UpstreamTlsModeArg::All | UpstreamTlsModeArg::Matched)
        );
        let enabled = self.network
            || !self.allow_hosts.is_empty()
            || !self.secrets.is_empty()
            || self.deny_connect
            || has_active_tls_mode
            || self.enable_mitm;
        if !enabled {
            return Ok(None);
        }
        let mut secrets = Vec::with_capacity(self.secrets.len());
        for secret in &self.secrets {
            let mut resolved = secret.clone();
            if !resolved.host_file_path.is_empty() {
                resolved.host_file_path =
                    resolve_host_path_string(Path::new(&resolved.host_file_path))?;
            }
            secrets.push(resolved);
        }
        let upstream_tls_mode = self.upstream_tls_mode.map_or(
            ProxyUpstreamTlsMode::Unspecified,
            ProxyUpstreamTlsMode::from,
        );
        Ok(Some(NetworkConfig {
            enabled: true,
            allowed_hosts: self.allow_hosts.clone(),
            secrets,
            deny_connect: self.deny_connect,
            upstream_tls_mode: upstream_tls_mode as i32,
            upstream_tls_hosts: self.upstream_tls_hosts.clone(),
            enable_mitm: self.enable_mitm,
            mitm_hosts: self.mitm_hosts.clone(),
            mitm_ca_guest_path: self.mitm_ca_guest_path.clone().unwrap_or_default(),
        }))
    }

    fn to_workspace_config(&self) -> Result<Option<WorkspaceConfig>> {
        if self.workspace_branch.is_none() && self.workspace_dir.is_none() {
            if self.workspace_mount.is_some() || self.workspace_git {
                bail!(
                    "--workspace-mount and --workspace-git require --workspace-branch or \
                     --workspace-dir"
                );
            }
            return Ok(None);
        }
        let host_repo_path = match self.workspace_dir.as_deref() {
            Some(path) => resolve_host_path_string(path)?,
            None => String::new(),
        };
        Ok(Some(WorkspaceConfig {
            host_repo_path,
            mount_path: self.workspace_mount.clone().unwrap_or_default(),
            read_only_anchor: false,
            branch: self.workspace_branch.clone().unwrap_or_default(),
            git_repo: self.workspace_git,
        }))
    }
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Optional human-readable sandbox name.
    #[arg(long)]
    pub name: Option<String>,

    /// vCPU count (defaults to daemon setting).
    #[arg(long)]
    pub vcpus: Option<u32>,

    /// Guest RAM in MiB (defaults to daemon setting).
    #[arg(long)]
    pub mem_mib: Option<u32>,

    /// Explicitly request a cold boot from the base image (default in MVP 1).
    #[arg(long)]
    pub cold: bool,

    /// Imported image name (from `pumice image ls`, or `default`).
    #[arg(long, conflicts_with = "assets_dir")]
    pub image: Option<String>,

    /// Directory where imported images are stored (used with `--image`).
    #[arg(long, env = "PUMICE_IMAGES_DIR")]
    pub images_dir: Option<PathBuf>,

    /// Override offline assets directory for this sandbox.
    #[arg(long)]
    pub assets_dir: Option<PathBuf>,

    /// Environment variable overrides (`KEY=VAL`).
    #[arg(long = "env", value_parser = parse_key_val)]
    pub env: Vec<(String, String)>,

    /// Sandbox labels (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,

    /// Boot timeout in milliseconds.
    #[arg(long)]
    pub boot_timeout_ms: Option<u64>,

    #[command(flatten)]
    pub extensions: SandboxExtensionArgs,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    /// Filter by sandbox state (e.g. READY, RUNNING, FAILED).
    #[arg(long = "state")]
    pub states: Vec<String>,

    /// Filter by parent checkpoint ID.
    #[arg(long)]
    pub checkpoint: Option<String>,

    /// Filter by label (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,
}

#[derive(Debug, Args)]
pub struct GetArgs {
    /// Sandbox ID.
    pub id: String,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Sandbox ID.
    pub id: String,

    /// Working directory inside the guest.
    #[arg(long)]
    pub cwd: Option<String>,

    /// Environment variables (`KEY=VAL`).
    #[arg(long = "env", value_parser = parse_key_val)]
    pub env: Vec<(String, String)>,

    /// Command timeout in milliseconds.
    #[arg(long)]
    pub timeout_ms: Option<u64>,

    /// Keep stdin open and forward stdin/EOF to the guest command.
    #[arg(short = 'i', long)]
    pub interactive: bool,

    /// Allocate a guest PTY (and enable raw terminal mode when stdin is a TTY).
    #[arg(short = 't', long)]
    pub tty: bool,

    /// Guest `TERM` environment variable when `--tty` is set.
    #[arg(long)]
    pub term: Option<String>,

    /// Initial PTY column count (auto-detected from host terminal if omitted).
    #[arg(long)]
    pub cols: Option<u32>,

    /// Initial PTY row count (auto-detected from host terminal if omitted).
    #[arg(long)]
    pub rows: Option<u32>,

    /// Named persistent PTY session ID (requires `--tty`).
    #[arg(long = "session")]
    pub session: Option<String>,

    /// Keep the named PTY session alive in the guest if the client disconnects (requires `--tty`
    /// and `--session`).
    #[arg(long = "detach-on-disconnect")]
    pub detach_on_disconnect: bool,

    /// Command and arguments to execute (use `-- <cmd...>`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct AttachArgs {
    /// Sandbox ID.
    pub sandbox_id: String,

    /// Named persistent PTY session ID.
    pub session_id: String,

    /// Maximum scrollback bytes to replay on attach (0 = daemon default).
    #[arg(long)]
    pub replay_bytes: Option<u32>,

    /// Override PTY column count on attach.
    #[arg(long)]
    pub cols: Option<u32>,

    /// Override PTY row count on attach.
    #[arg(long)]
    pub rows: Option<u32>,

    /// Guest `TERM` override (optional).
    #[arg(long)]
    pub term: Option<String>,
}

#[derive(Debug, Args)]
pub struct SessionsArgs {
    /// Sandbox ID.
    pub sandbox_id: String,
}

#[derive(Debug, Args)]
pub struct CloseSessionArgs {
    /// Sandbox ID.
    pub sandbox_id: String,

    /// Named persistent PTY session ID.
    pub session_id: String,

    /// Optional POSIX signal number (defaults to SIGKILL on daemon).
    #[arg(long)]
    pub signal: Option<i32>,
}

#[derive(Debug, Args)]
pub struct CpArgs {
    /// Source path (`<host_path>` or `<sandbox_id>:<guest_path>`).
    pub src: String,

    /// Destination path (`<sandbox_id>:<guest_path>` or `<host_path>`).
    pub dst: String,

    /// Maximum bytes allowed when copying from sandbox.
    #[arg(long, default_value_t = DEFAULT_MAX_COPY_BYTES)]
    pub max_bytes: u64,

    /// Maximum file count allowed when copying from sandbox.
    #[arg(long, default_value_t = DEFAULT_MAX_COPY_FILES)]
    pub max_files: u32,
}

#[derive(Debug, Args)]
pub struct RmArgs {
    /// Sandbox ID.
    pub id: String,

    /// Force removal even if running.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ForkArgs {
    /// Warm baseline checkpoint ID.
    pub checkpoint_id: String,

    /// Optional sandbox name.
    #[arg(long)]
    pub name: Option<String>,

    /// Sandbox labels (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,

    /// Pre-warm hot checkpoint pages on fork.
    #[arg(long)]
    pub prewarm_hot_pages: bool,

    #[command(flatten)]
    pub extensions: SandboxExtensionArgs,
}

#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Forked sandbox ID to roll back in place.
    pub sandbox_id: String,
}

#[derive(Debug, Serialize)]
struct RemoveSandboxView {
    sandbox_id: String,
    removed: bool,
}

#[derive(Debug, Serialize)]
struct ClosePtySessionView {
    sandbox_id: String,
    session_id: String,
    closed: bool,
}

pub async fn execute(ctx: &CommandContext, args: SandboxArgs) -> Result<ExitCode> {
    match args.action {
        SandboxAction::Create(a) => run_create(ctx, a).await,
        SandboxAction::Ls(a) => run_ls(ctx, a).await,
        SandboxAction::Get(a) => run_get(ctx, a).await,
        SandboxAction::Run(a) => run_exec(ctx, a).await,
        SandboxAction::Cp(a) => run_cp(ctx, a).await,
        SandboxAction::Rm(a) => run_rm(ctx, a).await,
        SandboxAction::Fork(a) => run_fork(ctx, a).await,
        SandboxAction::Rollback(a) => run_rollback(ctx, a).await,
        SandboxAction::Checkpoint(a) => checkpoint::run_create(ctx, a).await,
        SandboxAction::Attach(a) => run_attach(ctx, a).await,
        SandboxAction::Sessions(a) => run_sessions(ctx, a).await,
        SandboxAction::CloseSession(a) => run_close_session(ctx, a).await,
    }
}

pub async fn run_create(ctx: &CommandContext, args: CreateArgs) -> Result<ExitCode> {
    let _cold = args.cold;
    let assets_dir = if let Some(ref image) = args.image {
        crate::image_build::resolve_image_to_assets_dir(image, args.images_dir.as_deref(), None)?
            .display()
            .to_string()
    } else {
        args.assets_dir
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    };

    let network = args.extensions.to_network_config()?;
    let workspace = args.extensions.to_workspace_config()?;
    let disk = args.extensions.disk;

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .create_sandbox(CreateSandboxRequest {
            name: args.name.unwrap_or_default(),
            vcpu_count: args.vcpus.unwrap_or(0),
            mem_size_mib: args.mem_mib.unwrap_or(0),
            env: args.env.into_iter().collect(),
            labels: args.labels.into_iter().collect(),
            assets_dir,
            boot_timeout_ms: args.boot_timeout_ms.unwrap_or(0),
            network,
            workspace,
            disk,
        })
        .await
        .context("CreateSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&CreateSandboxView::from(&resp))?;
    } else if let Some(ref sb) = resp.sandbox {
        println!(
            "Created sandbox {} (state: {}, boot: {} us)",
            sb.id,
            crate::output::sandbox_state_name(sb.state),
            resp.boot_us
        );
        print_sandbox_attachments(sb);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_ls(ctx: &CommandContext, args: LsArgs) -> Result<ExitCode> {
    let mut states = Vec::with_capacity(args.states.len());
    for raw in &args.states {
        states.push(parse_sandbox_state(raw)? as i32);
    }

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .list_sandboxes(ListSandboxesRequest {
            states,
            label_selector: args.labels.into_iter().collect(),
            parent_checkpoint_id: args.checkpoint.unwrap_or_default(),
        })
        .await
        .context("ListSandboxes RPC failed")?
        .into_inner();

    if ctx.json {
        let views: Vec<SandboxView> = resp.sandboxes.iter().map(SandboxView::from).collect();
        print_json(&serde_json::json!({ "sandboxes": views }))?;
    } else {
        print_sandbox_table(&resp.sandboxes);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_get(ctx: &CommandContext, args: GetArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .get_sandbox(GetSandboxRequest {
            sandbox_id: args.id,
        })
        .await
        .context("GetSandbox RPC failed")?
        .into_inner();

    let sb = resp
        .sandbox
        .context("daemon returned empty GetSandboxResponse")?;

    if ctx.json {
        print_json(&SandboxView::from(&sb))?;
    } else {
        print_sandbox_detail(&sb);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_exec(ctx: &CommandContext, args: RunArgs) -> Result<ExitCode> {
    if (args.session.is_some() || args.detach_on_disconnect) && !args.tty {
        bail!("--session and --detach-on-disconnect require -t/--tty");
    }
    if args.session.as_deref() == Some("") {
        bail!("--session must not be empty");
    }
    if args.detach_on_disconnect && args.session.is_none() {
        bail!("--detach-on-disconnect requires --session <NAME>");
    }
    if args.interactive || args.tty {
        return run_interactive_exec(ctx, args).await;
    }
    let mut client = connect_uds(&ctx.socket_path).await?;
    let req = RunCommandRequest {
        sandbox_id: args.id,
        argv: args.command,
        env: args.env.into_iter().collect::<HashMap<_, _>>(),
        cwd: args.cwd.unwrap_or_default(),
        timeout_ms: args.timeout_ms.unwrap_or(0),
        pty: None,
    };

    let mut stream = client
        .run_command(req)
        .await
        .context("RunCommand RPC failed")?
        .into_inner();

    let mut last_seq: u64 = 0;
    let mut final_exit: Option<CommandExit> = None;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            biased;
            sig = &mut ctrl_c => {
                if sig.is_ok() {
                    // Dropping `stream` cancels the HTTP/2 gRPC stream so `pumiced` sends ExecCancel.
                    drop(stream);
                    if ctx.json {
                        print_ndjson(&RunStreamEventView::cancelled(last_seq.saturating_add(1)))?;
                    } else {
                        eprintln!("pumice: cancelled (SIGINT)");
                    }
                    return Ok(ExitCode::from(130));
                }
            }
            next_item = stream.next() => {
                match next_item {
                    Some(Ok(ev)) => {
                        last_seq = ev.seq;
                        match ev.event {
                            Some(run_command_event::Event::Stdout(bytes)) => {
                                if ctx.json {
                                    print_ndjson(&RunStreamEventView::stdout(ev.seq, &bytes))?;
                                } else {
                                    let mut out = io::stdout().lock();
                                    out.write_all(&bytes)?;
                                    out.flush()?;
                                }
                            }
                            Some(run_command_event::Event::Stderr(bytes)) => {
                                if ctx.json {
                                    print_ndjson(&RunStreamEventView::stderr(ev.seq, &bytes))?;
                                } else {
                                    let mut err = io::stderr().lock();
                                    err.write_all(&bytes)?;
                                    err.flush()?;
                                }
                            }
                            Some(run_command_event::Event::Exit(exit)) => {
                                if ctx.json {
                                    print_ndjson(&RunStreamEventView::exit(ev.seq, &exit))?;
                                } else if !exit.error_message.is_empty()
                                    && exit.status != CommandExitStatus::Exited as i32
                                {
                                    eprintln!("pumice: {}", exit.error_message);
                                }
                                final_exit = Some(exit);
                                break;
                            }
                            None => {}
                        }
                    }
                    Some(Err(status)) => {
                        return Err(anyhow::anyhow!("RunCommand stream error: {status}"));
                    }
                    None => break,
                }
            }
        }
    }

    match final_exit {
        Some(exit) => Ok(map_command_exit_code(&exit)),
        None => bail!("RunCommand stream closed without CommandExit event"),
    }
}

struct RawTerminalGuard {
    fd: RawFd,
    original: libc::termios,
}

impl RawTerminalGuard {
    fn enter(fd: RawFd) -> io::Result<Self> {
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is a valid open terminal file descriptor and `original` is a writable
        // pointer to `libc::termios`.
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tcgetattr` succeeded and fully initialized `original`.
        let original = unsafe { original.assume_init() };
        let mut raw = original;
        // SAFETY: `raw` is a valid initialized `libc::termios`.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: `fd` is valid and `raw` is an initialized `libc::termios`.
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, original })
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        // SAFETY: `self.fd` remains open for the process lifetime and `self.original` was
        // captured by `tcgetattr`. Use `TCSANOW` so `Drop` never blocks.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

struct StdinPumpGuard {
    stop: Arc<AtomicBool>,
    wake_wr: Option<OwnedFd>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn send_interactive_interruptible(
    tx: &mpsc::Sender<RunInteractiveRequest>,
    stop: &AtomicBool,
    req: RunInteractiveRequest,
) -> bool {
    let mut pending = Some(req);
    loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let item = pending.take().expect("pending RunInteractiveRequest");
        match tx.try_send(item) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(returned)) => {
                pending = Some(returned);
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

impl StdinPumpGuard {
    fn spawn(stdin_fd: RawFd, tx: mpsc::Sender<RunInteractiveRequest>) -> io::Result<Self> {
        let mut pipe_fds = [0 as RawFd; 2];
        // SAFETY: `pipe_fds` points to a 2-element `RawFd` array.
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` succeeded and initialized both file descriptors exclusively.
        let wake_rd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        // SAFETY: `pipe2` succeeded and initialized both file descriptors exclusively.
        let wake_wr = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);

        let handle = std::thread::Builder::new()
            .name("pumice-stdin-pump".to_string())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                while !stop_thread.load(Ordering::Acquire) {
                    let mut fds = [
                        libc::pollfd {
                            fd: stdin_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_rd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    // SAFETY: `fds` points to a valid 2-element `pollfd` array with open
                    // descriptors.
                    let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        let _ = send_interactive_interruptible(
                            &tx,
                            &stop_thread,
                            RunInteractiveRequest {
                                input: Some(run_interactive_request::Input::StdinEof(true)),
                            },
                        );
                        break;
                    }
                    if fds[1].revents != 0 || stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    if fds[0].revents
                        & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                        != 0
                    {
                        // SAFETY: `stdin_fd` is valid fd 0 and `buf` is a writable byte buffer.
                        let n = unsafe { libc::read(stdin_fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            let _ = send_interactive_interruptible(
                                &tx,
                                &stop_thread,
                                RunInteractiveRequest {
                                    input: Some(run_interactive_request::Input::StdinEof(true)),
                                },
                            );
                            break;
                        }
                        if n == 0 {
                            let _ = send_interactive_interruptible(
                                &tx,
                                &stop_thread,
                                RunInteractiveRequest {
                                    input: Some(run_interactive_request::Input::StdinEof(true)),
                                },
                            );
                            break;
                        }
                        let len = usize::try_from(n).unwrap_or(0);
                        if !send_interactive_interruptible(
                            &tx,
                            &stop_thread,
                            RunInteractiveRequest {
                                input: Some(run_interactive_request::Input::Stdin(
                                    buf[..len].to_vec(),
                                )),
                            },
                        ) {
                            break;
                        }
                    }
                }
            })?;

        Ok(Self {
            stop,
            wake_wr: Some(wake_wr),
            handle: Some(handle),
        })
    }
}

impl Drop for StdinPumpGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        drop(self.wake_wr.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn query_terminal_winsize(fd: RawFd) -> Option<(u32, u32)> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `ws` is a valid mutable `libc::winsize` pointer for `TIOCGWINSZ`.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((u32::from(ws.ws_col), u32::from(ws.ws_row)))
    } else {
        None
    }
}

async fn run_interactive_exec(ctx: &CommandContext, args: RunArgs) -> Result<ExitCode> {
    if args.cols == Some(0) {
        bail!("--cols must be greater than 0");
    }
    if args.rows == Some(0) {
        bail!("--rows must be greater than 0");
    }

    let stdin_is_tty = io::stdin().is_terminal();
    let stdout_is_tty = io::stdout().is_terminal();
    let winsize_fd = if stdin_is_tty {
        Some(io::stdin().as_raw_fd())
    } else if stdout_is_tty {
        Some(io::stdout().as_raw_fd())
    } else {
        None
    };

    let detected_winsize = winsize_fd.and_then(query_terminal_winsize);
    let (cols, rows) = if args.tty {
        let cols = args
            .cols
            .or_else(|| detected_winsize.map(|(c, _)| c))
            .unwrap_or(80);
        let rows = args
            .rows
            .or_else(|| detected_winsize.map(|(_, r)| r))
            .unwrap_or(24);
        (cols, rows)
    } else {
        (args.cols.unwrap_or(0), args.rows.unwrap_or(0))
    };

    let term = if args.tty {
        args.term
            .or_else(|| std::env::var("TERM").ok().filter(|t| !t.is_empty()))
            .unwrap_or_else(|| "xterm-256color".to_string())
    } else {
        args.term.unwrap_or_default()
    };

    let mut client = connect_uds(&ctx.socket_path).await?;
    let start_req = RunCommandRequest {
        sandbox_id: args.id,
        argv: args.command,
        env: args.env.into_iter().collect::<HashMap<_, _>>(),
        cwd: args.cwd.unwrap_or_default(),
        timeout_ms: args.timeout_ms.unwrap_or(0),
        pty: Some(PtyConfig {
            enabled: args.tty,
            rows,
            cols,
            term,
            session_id: args.session.unwrap_or_default(),
            detach_on_disconnect: args.detach_on_disconnect,
            replay_bytes: 0,
        }),
    };

    drive_interactive_stream(ctx, &mut client, start_req, args.tty, winsize_fd).await
}

pub async fn run_attach(ctx: &CommandContext, args: AttachArgs) -> Result<ExitCode> {
    if args.session_id.is_empty() {
        bail!("session_id must not be empty");
    }
    if args.cols == Some(0) {
        bail!("--cols must be greater than 0");
    }
    if args.rows == Some(0) {
        bail!("--rows must be greater than 0");
    }

    let stdin_is_tty = io::stdin().is_terminal();
    let stdout_is_tty = io::stdout().is_terminal();
    let winsize_fd = if stdin_is_tty {
        Some(io::stdin().as_raw_fd())
    } else if stdout_is_tty {
        Some(io::stdout().as_raw_fd())
    } else {
        None
    };

    let detected_winsize = winsize_fd.and_then(query_terminal_winsize);
    let (cols, rows) = if args.cols.is_some() || args.rows.is_some() || detected_winsize.is_some() {
        (
            args.cols
                .or_else(|| detected_winsize.map(|(c, _)| c))
                .unwrap_or(80),
            args.rows
                .or_else(|| detected_winsize.map(|(_, r)| r))
                .unwrap_or(24),
        )
    } else {
        (0, 0)
    };

    let mut client = connect_uds(&ctx.socket_path).await?;
    let start_req = RunCommandRequest {
        sandbox_id: args.sandbox_id,
        argv: Vec::new(),
        env: HashMap::new(),
        cwd: String::new(),
        timeout_ms: 0,
        pty: Some(PtyConfig {
            enabled: true,
            rows,
            cols,
            term: args.term.unwrap_or_default(),
            session_id: args.session_id,
            detach_on_disconnect: true,
            replay_bytes: args.replay_bytes.unwrap_or(0),
        }),
    };

    drive_interactive_stream(ctx, &mut client, start_req, true, winsize_fd).await
}

pub async fn run_sessions(ctx: &CommandContext, args: SessionsArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .list_pty_sessions(ListPtySessionsRequest {
            sandbox_id: args.sandbox_id.clone(),
        })
        .await
        .context("ListPtySessions RPC failed")?
        .into_inner();

    if ctx.json {
        let views: Vec<PtySessionView> = resp.sessions.iter().map(PtySessionView::from).collect();
        print_json(&serde_json::json!({
            "sandbox_id": args.sandbox_id,
            "sessions": views,
        }))?;
    } else {
        print_pty_sessions_table(&resp.sessions);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_close_session(ctx: &CommandContext, args: CloseSessionArgs) -> Result<ExitCode> {
    if args.session_id.is_empty() {
        bail!("session_id must not be empty");
    }
    if let Some(sig) = args.signal
        && sig < 0
    {
        bail!("--signal must be >= 0");
    }
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .close_pty_session(ClosePtySessionRequest {
            sandbox_id: args.sandbox_id,
            session_id: args.session_id,
            signal: args.signal.unwrap_or(0),
        })
        .await
        .context("ClosePtySession RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&ClosePtySessionView {
            sandbox_id: resp.sandbox_id,
            session_id: resp.session_id,
            closed: resp.closed,
        })?;
    } else {
        println!(
            "Closed PTY session {} in sandbox {} (closed: {})",
            resp.session_id, resp.sandbox_id, resp.closed
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn drive_interactive_stream(
    ctx: &CommandContext,
    client: &mut pumice_proto::v1::sandbox_service_client::SandboxServiceClient<
        tonic::transport::Channel,
    >,
    start_req: RunCommandRequest,
    tty: bool,
    winsize_fd: Option<RawFd>,
) -> Result<ExitCode> {
    let stdin_is_tty = io::stdin().is_terminal();
    let detach_session = start_req
        .pty
        .as_ref()
        .filter(|p| p.detach_on_disconnect && !p.session_id.is_empty())
        .map(|p| p.session_id.clone());

    // Declaration order guarantees Drop unwinds in reverse: `stream` -> `stdin_pump` ->
    // `raw_guard`.
    let raw_guard = if tty && stdin_is_tty {
        Some(
            RawTerminalGuard::enter(io::stdin().as_raw_fd())
                .context("failed to enter raw terminal mode")?,
        )
    } else {
        None
    };

    let (tx, rx) = mpsc::channel::<RunInteractiveRequest>(64);
    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(start_req)),
    })
    .await
    .map_err(|_| anyhow::anyhow!("failed to enqueue initial RunInteractive start request"))?;

    let mut sigwinch = if tty && winsize_fd.is_some() {
        Some(signal(SignalKind::window_change()).context("failed to subscribe to SIGWINCH")?)
    } else {
        None
    };

    let stdin_pump = StdinPumpGuard::spawn(io::stdin().as_raw_fd(), tx.clone())
        .context("failed to start stdin reader")?;

    let mut stream = client
        .run_interactive(ReceiverStream::new(rx))
        .await
        .context("RunInteractive RPC failed")?
        .into_inner();

    let mut last_seq: u64 = 0;
    let mut final_exit: Option<CommandExit> = None;
    let mut cancelled = false;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            biased;
            sig = &mut ctrl_c => {
                if sig.is_ok() {
                    cancelled = true;
                    break;
                }
            }
            Some(()) = async {
                match sigwinch.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(fd) = winsize_fd
                    && let Some((new_cols, new_rows)) = query_terminal_winsize(fd)
                {
                    let _ = tx.try_send(RunInteractiveRequest {
                        input: Some(run_interactive_request::Input::Resize(PtyResizeRequest {
                            cols: new_cols,
                            rows: new_rows,
                        })),
                    });
                }
            }
            next_item = stream.next() => {
                match next_item {
                    Some(Ok(ev)) => {
                        last_seq = ev.seq;
                        match ev.event {
                            Some(run_command_event::Event::Stdout(bytes)) => {
                                if ctx.json {
                                    print_ndjson(&RunStreamEventView::stdout(ev.seq, &bytes))?;
                                } else {
                                    let mut out = io::stdout().lock();
                                    out.write_all(&bytes)?;
                                    out.flush()?;
                                }
                            }
                            Some(run_command_event::Event::Stderr(bytes)) => {
                                if ctx.json {
                                    print_ndjson(&RunStreamEventView::stderr(ev.seq, &bytes))?;
                                } else {
                                    let mut err = io::stderr().lock();
                                    err.write_all(&bytes)?;
                                    err.flush()?;
                                }
                            }
                            Some(run_command_event::Event::Exit(exit)) => {
                                final_exit = Some(exit);
                                break;
                            }
                            None => {}
                        }
                    }
                    Some(Err(status)) => {
                        drop(stream);
                        drop(tx);
                        drop(stdin_pump);
                        drop(raw_guard);
                        return Err(anyhow::anyhow!("RunInteractive stream error: {status}"));
                    }
                    None => break,
                }
            }
        }
    }

    // Explicitly tear down stream -> stdin pump -> raw terminal mode before printing exit notes.
    drop(stream);
    drop(tx);
    drop(stdin_pump);
    drop(raw_guard);

    if cancelled {
        if ctx.json {
            print_ndjson(&RunStreamEventView::cancelled(last_seq.saturating_add(1)))?;
        } else if let Some(session_id) = detach_session {
            eprintln!("pumice: detached from PTY session '{session_id}' (SIGINT)");
        } else {
            eprintln!("pumice: cancelled (SIGINT)");
        }
        return Ok(ExitCode::from(130));
    }

    match final_exit {
        Some(exit) => {
            if ctx.json {
                print_ndjson(&RunStreamEventView::exit(last_seq, &exit))?;
            } else if !exit.error_message.is_empty()
                && exit.status != CommandExitStatus::Exited as i32
            {
                eprintln!("pumice: {}", exit.error_message);
            }
            Ok(map_command_exit_code(&exit))
        }
        None => bail!("RunInteractive stream closed without CommandExit event"),
    }
}

pub async fn run_cp(ctx: &CommandContext, args: CpArgs) -> Result<ExitCode> {
    let src_spec = parse_copy_endpoint(&args.src);
    let dst_spec = parse_copy_endpoint(&args.dst);
    let mut client = connect_uds(&ctx.socket_path).await?;

    match (src_spec, dst_spec) {
        (
            CopyEndpoint::Local(host_path),
            CopyEndpoint::Remote {
                sandbox_id,
                guest_path,
            },
        ) => {
            let resp = copy_to_sandbox(&mut client, &sandbox_id, &host_path, &guest_path).await?;
            let view = CopyView::from_upload(
                &sandbox_id,
                &guest_path,
                &host_path.display().to_string(),
                &resp,
            );
            if ctx.json {
                print_json(&view)?;
            } else {
                println!(
                    "Copied {} -> {}:{} ({} bytes, {} files)",
                    host_path.display(),
                    sandbox_id,
                    guest_path,
                    resp.bytes_transferred,
                    resp.files_transferred
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        (
            CopyEndpoint::Remote {
                sandbox_id,
                guest_path,
            },
            CopyEndpoint::Local(host_path),
        ) => {
            let limits = ExtractLimits {
                max_bytes: args.max_bytes,
                max_files: args.max_files,
            };
            let res = copy_from_sandbox(&mut client, &sandbox_id, &guest_path, &host_path, limits)
                .await?;
            let view = CopyView::from_download(&sandbox_id, &guest_path, &res);
            if ctx.json {
                print_json(&view)?;
            } else {
                println!(
                    "Copied {}:{} -> {} ({} bytes, {} files)",
                    sandbox_id,
                    guest_path,
                    host_path.display(),
                    res.bytes_transferred,
                    res.files_transferred
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        (CopyEndpoint::Local(_), CopyEndpoint::Local(_)) => {
            bail!(
                "either source or destination must specify `<sandbox_id>:<guest_path>` (both \
                 paths look local)"
            )
        }
        (CopyEndpoint::Remote { .. }, CopyEndpoint::Remote { .. }) => {
            bail!("sandbox-to-sandbox copy is not supported; one endpoint must be a local path")
        }
    }
}

pub async fn run_rm(ctx: &CommandContext, args: RmArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: args.id,
            force: args.force,
        })
        .await
        .context("RemoveSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&RemoveSandboxView {
            sandbox_id: resp.sandbox_id,
            removed: true,
        })?;
    } else {
        println!("Removed sandbox {}", resp.sandbox_id);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_fork(ctx: &CommandContext, args: ForkArgs) -> Result<ExitCode> {
    let network = args.extensions.to_network_config()?;
    let workspace = args.extensions.to_workspace_config()?;
    let disk = args.extensions.disk;

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: args.checkpoint_id,
            name: args.name.unwrap_or_default(),
            labels: args.labels.into_iter().collect(),
            prewarm_hot_pages: args.prewarm_hot_pages,
            network,
            workspace,
            disk,
        })
        .await
        .context("ForkSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&ForkSandboxView::from(&resp))?;
    } else if let Some(ref sb) = resp.sandbox {
        println!(
            "Forked sandbox {} from {} (fork: {} us, epoch: {})",
            sb.id, sb.parent_checkpoint_id, resp.fork_us, sb.epoch_id
        );
        print_sandbox_attachments(sb);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_rollback(ctx: &CommandContext, args: RollbackArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: args.sandbox_id,
        })
        .await
        .context("RollbackSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&RollbackSandboxView::from(&resp))?;
    } else {
        let id = resp.sandbox.as_ref().map_or("", |s| s.id.as_str());
        println!(
            "Rolled back sandbox {} to epoch {} ({} dirty pages discarded, {} us)",
            id, resp.epoch_id, resp.dirty_pages_discarded, resp.rollback_us
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Convert a guest `CommandExit` into the CLI process exit code.
pub fn map_command_exit_code(exit: &CommandExit) -> ExitCode {
    match CommandExitStatus::try_from(exit.status).unwrap_or(CommandExitStatus::Unspecified) {
        CommandExitStatus::Exited => exit_code_from_i32(exit.exit_code),
        CommandExitStatus::Signaled => {
            if exit.signal > 0 {
                exit_code_from_i32(128 + exit.signal)
            } else {
                ExitCode::FAILURE
            }
        }
        CommandExitStatus::Cancelled => ExitCode::from(130),
        CommandExitStatus::TimedOut => ExitCode::from(124),
        CommandExitStatus::SpawnError | CommandExitStatus::Unspecified => ExitCode::FAILURE,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CopyEndpoint {
    Local(PathBuf),
    Remote {
        sandbox_id: String,
        guest_path: String,
    },
}

fn parse_copy_endpoint(raw: &str) -> CopyEndpoint {
    // Paths starting with `/`, `./`, or `../` are always local.
    if raw.starts_with('/') || raw.starts_with("./") || raw.starts_with("../") {
        return CopyEndpoint::Local(PathBuf::from(raw));
    }
    if let Some((sandbox_id, guest_path)) = raw.split_once(':')
        && !sandbox_id.is_empty()
        && !sandbox_id.contains('/')
        && !guest_path.is_empty()
        && !Path::new(raw).exists()
    {
        return CopyEndpoint::Remote {
            sandbox_id: sandbox_id.to_string(),
            guest_path: guest_path.to_string(),
        };
    }
    CopyEndpoint::Local(PathBuf::from(raw))
}

/// Parse a zero-trust host-side secret placeholder specification:
/// `NAME=env:HOST_VAR@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`
/// or `NAME=file:/path/to/secret@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`.
///
/// Raw inline secret literals are intentionally rejected so credentials never enter CLI argv.
pub fn parse_secret_placeholder_spec(raw: &str) -> Result<SecretPlaceholderConfig> {
    let Some((name, rhs)) = raw.split_once('=') else {
        bail!(
            "invalid --secret spec '{raw}': expected NAME=env:VAR@HOST1,HOST2 or \
             NAME=file:/path@HOST1,HOST2"
        );
    };
    let name = name.trim();
    if name.is_empty() {
        bail!("secret name cannot be empty in '{raw}'");
    }

    let Some((source_part, host_and_opts)) = rhs.rsplit_once('@') else {
        bail!(
            "invalid --secret spec '{raw}': missing '@HOST1[,HOST2...]' allowlist (secrets must \
             be scoped to explicit hosts)"
        );
    };

    let (host_env_var, host_file_path) = if let Some(var) = source_part.strip_prefix("env:") {
        let var = var.trim();
        if var.is_empty() {
            bail!("empty env var name in --secret spec '{raw}'");
        }
        (var.to_string(), String::new())
    } else if let Some(path) = source_part.strip_prefix("file:") {
        let path = path.trim();
        if path.is_empty() {
            bail!("empty file path in --secret spec '{raw}'");
        }
        (String::new(), path.to_string())
    } else {
        bail!(
            "invalid --secret source in '{raw}': must start with 'env:' or 'file:' (inline secret \
             literals are forbidden on the CLI)"
        );
    };

    let mut segments = host_and_opts.split(';');
    let hosts_raw = segments.next().unwrap_or("");
    let allowed_hosts: Vec<String> = hosts_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if allowed_hosts.is_empty() {
        bail!("--secret '{name}' must specify at least one host after '@'");
    }

    let mut inject_query = false;
    let mut inject_body = false;
    let mut placeholder = String::new();
    for opt in segments {
        let opt = opt.trim();
        if opt.is_empty() {
            continue;
        }
        if opt == "query" {
            inject_query = true;
        } else if opt == "body" {
            inject_body = true;
        } else if let Some(tok) = opt.strip_prefix("placeholder=") {
            if tok.trim().is_empty() {
                bail!("empty placeholder option in --secret '{name}'");
            }
            placeholder = tok.trim().to_string();
        } else {
            bail!("unknown --secret option '{opt}' (supported: query, body, placeholder=TOKEN)");
        }
    }

    Ok(SecretPlaceholderConfig {
        name: name.to_string(),
        allowed_hosts,
        host_env_var,
        host_file_path,
        placeholder,
        inject_query,
        inject_body,
    })
}

fn parse_disk_spec(raw: &str) -> Result<PersistentDiskConfig> {
    let mut segments = raw.split(':');
    let disk_id = segments.next().unwrap_or("").trim();
    if disk_id.is_empty() || disk_id == "." || disk_id == ".." || disk_id.contains('/') {
        bail!("invalid --disk spec '{raw}': invalid disk ID");
    }
    let (mount_path, read_only) = match (segments.next(), segments.next(), segments.next()) {
        (None, _, _) => (String::new(), false),
        (Some(seg1), None, _) => {
            let seg1 = seg1.trim();
            if seg1.is_empty() {
                bail!("invalid --disk spec '{raw}': empty mount path after ':'");
            }
            if seg1 == "ro" {
                (String::new(), true)
            } else if seg1 == "rw" {
                (String::new(), false)
            } else {
                if !seg1.starts_with('/') {
                    bail!("invalid --disk spec '{raw}': mount path '{seg1}' must start with '/'");
                }
                (seg1.to_string(), false)
            }
        }
        (Some(seg1), Some(seg2), None) => {
            let mount = seg1.trim();
            let mode = seg2.trim();
            if !mount.is_empty() && !mount.starts_with('/') {
                bail!("invalid --disk spec '{raw}': mount path '{mount}' must start with '/'");
            }
            let ro = match mode {
                "ro" => true,
                "rw" => false,
                other => bail!(
                    "invalid --disk spec '{raw}': unknown mode '{other}' (expected 'ro' or 'rw')"
                ),
            };
            (mount.to_string(), ro)
        }
        (Some(_), Some(_), Some(_)) => {
            bail!("invalid --disk spec '{raw}': expected <ID>[:<MOUNT_PATH>[:ro]]");
        }
    };

    Ok(PersistentDiskConfig {
        disk_id: disk_id.to_string(),
        mount_path,
        read_only,
    })
}

fn parse_sandbox_state(raw: &str) -> Result<SandboxState> {
    match raw.to_ascii_uppercase().as_str() {
        "STARTING" => Ok(SandboxState::Starting),
        "READY" => Ok(SandboxState::Ready),
        "RUNNING" => Ok(SandboxState::Running),
        "CHECKPOINTING" => Ok(SandboxState::Checkpointing),
        "ROLLING_BACK" => Ok(SandboxState::RollingBack),
        "STOPPING" => Ok(SandboxState::Stopping),
        "STOPPED" => Ok(SandboxState::Stopped),
        "FAILED" => Ok(SandboxState::Failed),
        other => bail!("unknown sandbox state '{other}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_endpoint_parsing() {
        assert_eq!(
            parse_copy_endpoint("sb-1:/workspace/app.py"),
            CopyEndpoint::Remote {
                sandbox_id: "sb-1".to_string(),
                guest_path: "/workspace/app.py".to_string()
            }
        );
        assert_eq!(
            parse_copy_endpoint("/tmp/local.txt"),
            CopyEndpoint::Local(PathBuf::from("/tmp/local.txt"))
        );
        assert_eq!(
            parse_copy_endpoint("./dir/file.txt"),
            CopyEndpoint::Local(PathBuf::from("./dir/file.txt"))
        );
    }

    #[test]
    fn secret_placeholder_spec_parsing() {
        let env_spec =
            parse_secret_placeholder_spec("OPENAI_API_KEY=env:HOST_OPENAI@api.openai.com").unwrap();
        assert_eq!(env_spec.name, "OPENAI_API_KEY");
        assert_eq!(env_spec.host_env_var, "HOST_OPENAI");
        assert!(env_spec.host_file_path.is_empty());
        assert_eq!(env_spec.allowed_hosts, vec!["api.openai.com"]);
        assert!(!env_spec.inject_query);
        assert!(!env_spec.inject_body);

        let file_spec = parse_secret_placeholder_spec(
            "GITHUB_TOKEN=file:/run/secrets/gh.tok@api.github.com,uploads.github.com;body;\
             placeholder=pumice_tok_12345",
        )
        .unwrap();
        assert_eq!(file_spec.name, "GITHUB_TOKEN");
        assert!(file_spec.host_env_var.is_empty());
        assert_eq!(file_spec.host_file_path, "/run/secrets/gh.tok");
        assert_eq!(
            file_spec.allowed_hosts,
            vec!["api.github.com", "uploads.github.com"]
        );
        assert!(file_spec.inject_body);
        assert!(!file_spec.inject_query);
        assert_eq!(file_spec.placeholder, "pumice_tok_12345");

        // Reject inline literal secrets and missing host allowlists.
        let _ = parse_secret_placeholder_spec("KEY=sk-live-secret@api.example.com").unwrap_err();
        let _ = parse_secret_placeholder_spec("KEY=env:HOST_KEY").unwrap_err();
        let _ = parse_secret_placeholder_spec("KEY=env:HOST_KEY@").unwrap_err();
    }

    #[test]
    fn disk_spec_parsing() {
        let bare = parse_disk_spec("work-disk").unwrap();
        assert_eq!(bare.disk_id, "work-disk");
        assert!(bare.mount_path.is_empty());
        assert!(!bare.read_only);

        let custom = parse_disk_spec("work-disk:/mnt/work").unwrap();
        assert_eq!(custom.disk_id, "work-disk");
        assert_eq!(custom.mount_path, "/mnt/work");
        assert!(!custom.read_only);

        let custom_ro = parse_disk_spec("work-disk:/mnt/work:ro").unwrap();
        assert_eq!(custom_ro.disk_id, "work-disk");
        assert_eq!(custom_ro.mount_path, "/mnt/work");
        assert!(custom_ro.read_only);

        let default_mount_ro = parse_disk_spec("work-disk::ro").unwrap();
        assert_eq!(default_mount_ro.disk_id, "work-disk");
        assert!(default_mount_ro.mount_path.is_empty());
        assert!(default_mount_ro.read_only);

        let short_ro = parse_disk_spec("work-disk:ro").unwrap();
        assert_eq!(short_ro.disk_id, "work-disk");
        assert!(short_ro.mount_path.is_empty());
        assert!(short_ro.read_only);

        let _ = parse_disk_spec("").unwrap_err();
        let _ = parse_disk_spec(":/mnt/work").unwrap_err();
        let _ = parse_disk_spec("work-disk:").unwrap_err();
        let _ = parse_disk_spec("work-disk:relative").unwrap_err();
        let _ = parse_disk_spec("work-disk:/mnt/work:bad").unwrap_err();
        let _ = parse_disk_spec("work-disk:/mnt/work:ro:extra").unwrap_err();
    }

    #[test]
    fn tls_and_mitm_extension_validation() {
        let matched = SandboxExtensionArgs {
            allow_hosts: vec!["api.openai.com".to_string()],
            upstream_tls_mode: Some(UpstreamTlsModeArg::Matched),
            upstream_tls_hosts: vec!["api.openai.com".to_string()],
            enable_mitm: true,
            mitm_hosts: vec!["api.openai.com:443".to_string()],
            mitm_ca_guest_path: Some("/etc/ssl/pumice-mitm.crt".to_string()),
            ..Default::default()
        };
        let cfg = matched.to_network_config().unwrap().unwrap();
        assert!(cfg.enabled);
        assert_eq!(
            cfg.upstream_tls_mode,
            ProxyUpstreamTlsMode::MatchedHosts as i32
        );
        assert_eq!(cfg.upstream_tls_hosts, vec!["api.openai.com"]);
        assert!(cfg.enable_mitm);
        assert_eq!(cfg.mitm_hosts, vec!["api.openai.com:443"]);
        assert_eq!(cfg.mitm_ca_guest_path, "/etc/ssl/pumice-mitm.crt");

        // `--upstream-tls-host` requires `--upstream-tls-mode matched`.
        let bad_tls_host_no_mode = SandboxExtensionArgs {
            network: true,
            upstream_tls_hosts: vec!["api.openai.com".to_string()],
            ..Default::default()
        };
        let _ = bad_tls_host_no_mode.to_network_config().unwrap_err();

        let bad_tls_host_all = SandboxExtensionArgs {
            network: true,
            upstream_tls_mode: Some(UpstreamTlsModeArg::All),
            upstream_tls_hosts: vec!["api.openai.com".to_string()],
            ..Default::default()
        };
        let _ = bad_tls_host_all.to_network_config().unwrap_err();

        // `--mitm-host` and `--mitm-ca-guest-path` require `--enable-mitm`.
        let bad_mitm_host = SandboxExtensionArgs {
            network: true,
            mitm_hosts: vec!["api.openai.com:443".to_string()],
            ..Default::default()
        };
        let _ = bad_mitm_host.to_network_config().unwrap_err();

        let bad_mitm_ca = SandboxExtensionArgs {
            network: true,
            mitm_ca_guest_path: Some("/etc/ssl/mitm.pem".to_string()),
            ..Default::default()
        };
        let _ = bad_mitm_ca.to_network_config().unwrap_err();
    }
}
