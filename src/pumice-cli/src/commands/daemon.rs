//! Local `pumiced` daemon lifecycle management (`pumice daemon start|stop|status|install|uninstall`).

use std::env;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use pumice_proto::v1::GetCapabilitiesRequest;
use serde::Serialize;
use tokio::process::Command;

use crate::client::{connect_uds, log_file_for_socket, pid_file_for_socket, resolve_assets_dir};
use crate::commands::CommandContext;
use crate::exit_code_from_i32;
use crate::output::{CapabilitiesView, print_json};

const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(5);
const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Installed `systemd --user` unit filename.
pub const SYSTEMD_UNIT_NAME: &str = "pumiced.service";

/// Environment variable consumed by `pumiced` for strict persistent-disk checkpointing.
const ENV_STRICT_DISK_CHECKPOINT: &str = "PUMICE_STRICT_DISK_CHECKPOINT";

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub action: DaemonAction,
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Start the local `pumiced` daemon.
    Start(StartArgs),
    /// Stop the running `pumiced` daemon.
    Stop,
    /// Inspect `pumiced` status and capabilities.
    Status,
    /// Install a hardened `systemd --user` service unit (`pumiced.service`).
    Install(InstallArgs),
    /// Uninstall the `systemd --user` service unit (`pumiced.service`).
    Uninstall(UninstallArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootfsFsMode {
    /// Auto-detect rootfs from `manifest.json`.
    Auto,
    /// Require an `ext4` DAX rootfs.
    Ext4,
    /// Require an `erofs` DAX rootfs.
    Erofs,
}

impl RootfsFsMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
        }
    }
}

#[derive(Debug, Args)]
pub struct StartArgs {
    /// Run `pumiced` in the foreground instead of detaching.
    #[arg(long)]
    pub foreground: bool,

    /// Directory containing offline base assets (`vmlinux`, `rootfs.ext4`, `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Explicit path to the `pumiced` binary.
    #[arg(long, env = "PUMICED_BIN")]
    pub pumiced_bin: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Optional loopback bind address for read-only Prometheus `/metrics` endpoint
    /// (e.g. `127.0.0.1:9090` or `[::1]:9090`).
    #[arg(long, value_name = "ADDR")]
    pub metrics_addr: Option<SocketAddr>,

    /// Rootfs filesystem selection (`auto`, `ext4`, or `erofs`).
    #[arg(long, value_enum)]
    pub rootfs_fs: Option<RootfsFsMode>,

    /// Directory containing offline base assets (`vmlinux`, `rootfs.ext4`, `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Directory for checkpoints, runtime work directories, and cached warm baselines.
    #[arg(long, env = "PUMICE_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Explicit path to the `firecracker` binary.
    #[arg(long, env = "PUMICE_FIRECRACKER_BIN")]
    pub firecracker_bin: Option<PathBuf>,

    /// Explicit path to the `pumiced` binary.
    #[arg(long, env = "PUMICED_BIN")]
    pub pumiced_bin: Option<PathBuf>,

    /// Enable warm `C0` baseline forking on `CreateSandbox` by default.
    #[arg(long)]
    pub warm_create: bool,

    /// Enforce strict persistent-disk unmount before `CreateCheckpoint`
    /// (`Environment=PUMICE_STRICT_DISK_CHECKPOINT=1`).
    #[arg(long)]
    pub strict_disk_checkpoint: bool,

    /// Target directory for `pumiced.service`
    /// (defaults to `$XDG_CONFIG_HOME/systemd/user` or `$HOME/.config/systemd/user`).
    #[arg(long)]
    pub unit_dir: Option<PathBuf>,

    /// Render the unit file without writing to disk or calling `systemctl`.
    #[arg(long)]
    pub dry_run: bool,

    /// Write the unit file without running `systemctl --user daemon-reload` or `enable --now`.
    #[arg(long)]
    pub no_enable: bool,

    /// Overwrite an existing `pumiced.service` unit file.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Directory containing `pumiced.service`
    /// (defaults to `$XDG_CONFIG_HOME/systemd/user` or `$HOME/.config/systemd/user`).
    #[arg(long)]
    pub unit_dir: Option<PathBuf>,

    /// Remove the unit file without running `systemctl --user disable --now` or `daemon-reload`.
    #[arg(long)]
    pub no_reload: bool,
}

#[derive(Debug, Serialize)]
struct DaemonStartView {
    status: &'static str,
    pid: Option<u32>,
    socket: String,
    log_file: Option<String>,
    already_running: bool,
}

#[derive(Debug, Serialize)]
struct DaemonStopView {
    stopped: bool,
    pid: Option<u32>,
    socket: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct DaemonStatusView {
    running: bool,
    pid: Option<u32>,
    socket: String,
    pid_file: String,
    capabilities: Option<CapabilitiesView>,
}

#[derive(Debug, Serialize)]
struct DaemonInstallView {
    status: &'static str,
    unit_name: &'static str,
    unit_path: String,
    pumiced_bin: String,
    socket: String,
    dry_run: bool,
    installed: bool,
    enabled: bool,
    reloaded: bool,
    overwrote: bool,
    strict_disk_checkpoint: bool,
    unit_content: String,
}

#[derive(Debug, Serialize)]
struct DaemonUninstallView {
    status: &'static str,
    unit_name: &'static str,
    unit_path: String,
    removed: bool,
    disabled: bool,
    reloaded: bool,
    message: String,
}

pub async fn execute(ctx: &CommandContext, args: DaemonArgs) -> Result<ExitCode> {
    match args.action {
        DaemonAction::Start(start) => run_start(ctx, start).await,
        DaemonAction::Stop => run_stop(ctx).await,
        DaemonAction::Status => run_status(ctx).await,
        DaemonAction::Install(install) => run_install(ctx, install).await,
        DaemonAction::Uninstall(uninstall) => run_uninstall(ctx, uninstall).await,
    }
}

/// Ensure a background `pumiced` daemon is reachable on `socket_path`.
/// Never writes to `stdout` (safe for `pumice mcp --auto-start-daemon`).
pub async fn ensure_daemon_running(
    socket_path: &Path,
    assets_dir: Option<&Path>,
    pumiced_bin: Option<&Path>,
) -> Result<(Option<u32>, bool)> {
    if probe_capabilities(socket_path).await.is_ok() {
        let pid = read_pid_file(&pid_file_for_socket(socket_path));
        return Ok((pid, true));
    }

    let pid = spawn_background_daemon(socket_path, assets_dir, pumiced_bin).await?;
    Ok((Some(pid), false))
}

async fn run_start(ctx: &CommandContext, args: StartArgs) -> Result<ExitCode> {
    let assets_dir = resolve_assets_dir(args.assets_dir.as_deref());

    if !args.foreground && probe_capabilities(&ctx.socket_path).await.is_ok() {
        let pid = read_pid_file(&pid_file_for_socket(&ctx.socket_path));
        let view = DaemonStartView {
            status: "running",
            pid,
            socket: ctx.socket_path.display().to_string(),
            log_file: None,
            already_running: true,
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            println!(
                "pumiced is already running (socket: {}, pid: {})",
                view.socket,
                pid.map_or_else(|| "unknown".to_string(), |p| p.to_string())
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.foreground {
        let bin = resolve_pumiced_bin(args.pumiced_bin.as_deref())?;
        ensure_runtime_dir(&ctx.socket_path)?;
        let pid_file = pid_file_for_socket(&ctx.socket_path);

        let mut child = Command::new(&bin)
            .arg("--socket")
            .arg(&ctx.socket_path)
            .arg("--assets-dir")
            .arg(&assets_dir)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("failed to spawn {}", bin.display()))?;

        if let Some(pid) = child.id() {
            let _ = fs::write(&pid_file, format!("{pid}\n"));
        }

        let status = child.wait().await.context("failed waiting on pumiced")?;
        let _ = fs::remove_file(&pid_file);
        return Ok(exit_code_from_i32(status.code().unwrap_or(1)));
    }

    let pid = spawn_background_daemon(
        &ctx.socket_path,
        Some(&assets_dir),
        args.pumiced_bin.as_deref(),
    )
    .await?;
    let log_file = log_file_for_socket(&ctx.socket_path);
    let view = DaemonStartView {
        status: "started",
        pid: Some(pid),
        socket: ctx.socket_path.display().to_string(),
        log_file: Some(log_file.display().to_string()),
        already_running: false,
    };

    if ctx.json {
        print_json(&view)?;
    } else {
        println!(
            "Started pumiced (pid {}, socket {}, log {})",
            pid,
            view.socket,
            log_file.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn spawn_background_daemon(
    socket_path: &Path,
    assets_dir: Option<&Path>,
    pumiced_bin: Option<&Path>,
) -> Result<u32> {
    let bin = resolve_pumiced_bin(pumiced_bin)?;
    ensure_runtime_dir(socket_path)?;

    let pid_file = pid_file_for_socket(socket_path);
    let log_file = log_file_for_socket(socket_path);
    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_file)
        .with_context(|| format!("failed to open daemon log {}", log_file.display()))?;
    let log_err = log_out.try_clone()?;

    let resolved_assets = resolve_assets_dir(assets_dir);
    let mut cmd = Command::new(&bin);
    cmd.arg("--socket")
        .arg(socket_path)
        .arg("--assets-dir")
        .arg(&resolved_assets)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {}", bin.display()))?;

    let pid = child.id().context("spawned pumiced has no PID")?;
    fs::write(&pid_file, format!("{pid}\n"))
        .with_context(|| format!("failed to write PID file {}", pid_file.display()))?;

    let deadline = Instant::now() + DAEMON_START_TIMEOUT;
    loop {
        if let Some(status) = child
            .try_wait()
            .context("failed polling spawned pumiced status")?
        {
            let _ = fs::remove_file(&pid_file);
            bail!(
                "pumiced exited prematurely with status {status}; check {}",
                log_file.display()
            );
        }

        if probe_capabilities(socket_path).await.is_ok() {
            return Ok(pid);
        }

        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for pumiced socket {} to become ready (pid {}, log {})",
                socket_path.display(),
                pid,
                log_file.display()
            );
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_stop(ctx: &CommandContext) -> Result<ExitCode> {
    let pid_file = pid_file_for_socket(&ctx.socket_path);
    let Some(pid) = read_pid_file(&pid_file) else {
        let view = DaemonStopView {
            stopped: false,
            pid: None,
            socket: ctx.socket_path.display().to_string(),
            message: format!(
                "pumiced is not running (no PID file at {})",
                pid_file.display()
            ),
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            println!("{}", view.message);
        }
        return Ok(ExitCode::SUCCESS);
    };

    if !is_pid_alive(pid) {
        let _ = fs::remove_file(&pid_file);
        let view = DaemonStopView {
            stopped: true,
            pid: Some(pid),
            socket: ctx.socket_path.display().to_string(),
            message: format!("removed stale PID file for dead pid {pid}"),
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            println!("{}", view.message);
        }
        return Ok(ExitCode::SUCCESS);
    }

    send_signal(pid, libc::SIGTERM)?;

    let deadline = Instant::now() + DAEMON_STOP_TIMEOUT;
    while is_pid_alive(pid) {
        if Instant::now() >= deadline {
            bail!("timed out waiting for pumiced (pid {pid}) to exit after SIGTERM");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = fs::remove_file(&pid_file);
    let view = DaemonStopView {
        stopped: true,
        pid: Some(pid),
        socket: ctx.socket_path.display().to_string(),
        message: format!("stopped pumiced (pid {pid})"),
    };
    if ctx.json {
        print_json(&view)?;
    } else {
        println!("{}", view.message);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_status(ctx: &CommandContext) -> Result<ExitCode> {
    let pid_file = pid_file_for_socket(&ctx.socket_path);
    let pid = read_pid_file(&pid_file).filter(|p| is_pid_alive(*p));
    let caps = probe_capabilities(&ctx.socket_path)
        .await
        .ok()
        .map(|r| CapabilitiesView::from(&r));
    let running = caps.is_some() || pid.is_some();

    let view = DaemonStatusView {
        running,
        pid,
        socket: ctx.socket_path.display().to_string(),
        pid_file: pid_file.display().to_string(),
        capabilities: caps,
    };

    if ctx.json {
        print_json(&view)?;
    } else if view.running {
        println!("Status:   running");
        println!("Socket:   {}", view.socket);
        if let Some(p) = view.pid {
            println!("PID:      {p}");
        }
        if let Some(ref c) = view.capabilities {
            println!("Version:  {} (api {})", c.daemon_version, c.api_version);
            println!("KVM:      {}", c.kvm_available);
            println!("Assets:   {} ({})", c.assets_ready, c.asset_version);
        }
    } else {
        println!("Status:   stopped");
        println!("Socket:   {}", view.socket);
    }

    if running {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

async fn probe_capabilities(
    socket_path: &Path,
) -> Result<pumice_proto::v1::GetCapabilitiesResponse> {
    let mut client = connect_uds(socket_path).await?;
    let resp = client
        .get_capabilities(GetCapabilitiesRequest {})
        .await
        .context("GetCapabilities RPC failed")?
        .into_inner();
    Ok(resp)
}

fn ensure_runtime_dir(socket_path: &Path) -> Result<()> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create runtime dir {}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Locate the `pumiced` binary from explicit path, sibling of `pumice`, or `PATH`.
pub fn resolve_pumiced_bin(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        bail!("pumiced binary not found at {}", path.display());
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("pumiced");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(found) = find_in_path("pumiced") {
        return Ok(found);
    }
    bail!(
        "could not locate `pumiced` binary (set --pumiced-bin / PUMICED_BIN or place `pumiced` on PATH)"
    )
}

/// Search `PATH` for an executable file named `binary`.
#[must_use]
pub fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Return true if `path` is a regular file with any executable bit set.
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn read_pid_file(pid_file: &Path) -> Option<u32> {
    let raw = fs::read_to_string(pid_file).ok()?;
    raw.trim().parse::<u32>().ok()
}

fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only checks process existence without delivering a signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn send_signal(pid: u32, sig: i32) -> Result<()> {
    let raw_pid = i32::try_from(pid).context("invalid PID out of range")?;
    if raw_pid <= 0 {
        bail!("refusing to signal non-positive PID {pid}");
    }
    // SAFETY: `raw_pid` is strictly positive and `sig` is a valid POSIX signal (`SIGTERM`).
    let rc = unsafe { libc::kill(raw_pid, sig) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to send signal {sig} to pid {pid}"));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct SystemdUnitConfig {
    pumiced_bin: PathBuf,
    socket_path: PathBuf,
    assets_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    firecracker_bin: Option<PathBuf>,
    metrics_addr: Option<SocketAddr>,
    rootfs_fs: Option<RootfsFsMode>,
    warm_create: bool,
    strict_disk_checkpoint: bool,
}

#[derive(Debug)]
enum SystemctlOutcome {
    Ok,
    UnitNotFound(String),
    BusUnavailable(String),
    Failed { code: Option<i32>, stderr: String },
}

async fn run_install(ctx: &CommandContext, args: InstallArgs) -> Result<ExitCode> {
    if let Some(addr) = args.metrics_addr {
        validate_metrics_addr(addr)?;
    }

    let resolved_bin = if args.dry_run {
        match args.pumiced_bin.as_deref() {
            Some(explicit_bin) => resolve_absolute_path(explicit_bin, "--pumiced-bin")?,
            None => {
                let bin = resolve_pumiced_bin(None)?;
                resolve_absolute_path(&bin, "--pumiced-bin")?
            }
        }
    } else {
        let bin = resolve_pumiced_bin(args.pumiced_bin.as_deref())?;
        let abs = resolve_absolute_path(&bin, "--pumiced-bin")?;
        if !is_executable_file(&abs) {
            bail!(
                "pumiced binary at {} is not executable (chmod +x required)",
                abs.display()
            );
        }
        abs
    };

    let socket_path = resolve_absolute_path(&ctx.socket_path, "--socket")?;
    let assets_dir = args
        .assets_dir
        .as_deref()
        .map(|p| resolve_absolute_path(p, "--assets-dir"))
        .transpose()?;
    let state_dir = args
        .state_dir
        .as_deref()
        .map(|p| resolve_absolute_path(p, "--state-dir"))
        .transpose()?;
    let firecracker_bin = args
        .firecracker_bin
        .as_deref()
        .map(|p| resolve_absolute_path(p, "--firecracker-bin"))
        .transpose()?;
    let unit_dir = resolve_unit_dir(args.unit_dir.as_deref())?;
    let unit_path = unit_dir.join(SYSTEMD_UNIT_NAME);

    let config = SystemdUnitConfig {
        pumiced_bin: resolved_bin.clone(),
        socket_path: socket_path.clone(),
        assets_dir,
        state_dir,
        firecracker_bin,
        metrics_addr: args.metrics_addr,
        rootfs_fs: args.rootfs_fs,
        warm_create: args.warm_create,
        strict_disk_checkpoint: args.strict_disk_checkpoint,
    };
    let unit_content = render_systemd_unit(&config)?;

    if args.dry_run {
        let view = DaemonInstallView {
            status: "dry_run",
            unit_name: SYSTEMD_UNIT_NAME,
            unit_path: unit_path.display().to_string(),
            pumiced_bin: resolved_bin.display().to_string(),
            socket: socket_path.display().to_string(),
            dry_run: true,
            installed: false,
            enabled: false,
            reloaded: false,
            overwrote: false,
            strict_disk_checkpoint: args.strict_disk_checkpoint,
            unit_content: unit_content.clone(),
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            print!("# Target: {}\n{unit_content}", unit_path.display());
        }
        return Ok(ExitCode::SUCCESS);
    }

    fs::create_dir_all(&unit_dir).with_context(|| {
        format!(
            "failed to create systemd user unit dir {}",
            unit_dir.display()
        )
    })?;

    let overwrote = write_unit_file(&unit_dir, &unit_path, &unit_content, args.force)?;

    let (reloaded, enabled) = if args.no_enable {
        (false, false)
    } else {
        run_systemctl_required(
            &["daemon-reload"],
            &format!("unit file was written to {}", unit_path.display()),
        )
        .await?;
        run_systemctl_required(
            &["enable", "--now", SYSTEMD_UNIT_NAME],
            &format!(
                "unit file was written to {} (pass --no-enable when using a custom --unit-dir outside systemd's search path)",
                unit_path.display()
            ),
        )
        .await?;
        (true, true)
    };

    let view = DaemonInstallView {
        status: if enabled { "enabled" } else { "installed" },
        unit_name: SYSTEMD_UNIT_NAME,
        unit_path: unit_path.display().to_string(),
        pumiced_bin: resolved_bin.display().to_string(),
        socket: socket_path.display().to_string(),
        dry_run: false,
        installed: true,
        enabled,
        reloaded,
        overwrote,
        strict_disk_checkpoint: args.strict_disk_checkpoint,
        unit_content,
    };

    if ctx.json {
        print_json(&view)?;
    } else if enabled {
        println!(
            "Installed and enabled {SYSTEMD_UNIT_NAME} at {} (socket: {})",
            unit_path.display(),
            socket_path.display()
        );
    } else {
        println!("Installed {SYSTEMD_UNIT_NAME} at {}", unit_path.display());
        println!("Run the following to reload systemd and start the service:");
        println!("  systemctl --user daemon-reload");
        println!("  systemctl --user enable --now {SYSTEMD_UNIT_NAME}");
    }

    Ok(ExitCode::SUCCESS)
}

async fn run_uninstall(ctx: &CommandContext, args: UninstallArgs) -> Result<ExitCode> {
    let unit_dir = resolve_unit_dir(args.unit_dir.as_deref())?;
    let unit_path = unit_dir.join(SYSTEMD_UNIT_NAME);

    let disabled = if args.no_reload {
        false
    } else {
        match invoke_systemctl_user(&["disable", "--now", SYSTEMD_UNIT_NAME]).await? {
            SystemctlOutcome::Ok => true,
            SystemctlOutcome::UnitNotFound(_) => false,
            SystemctlOutcome::BusUnavailable(detail) => {
                bail!(
                    "{}",
                    format_bus_unavailable_error(
                        "disable --now pumiced.service",
                        &detail,
                        "--no-reload",
                    )
                );
            }
            SystemctlOutcome::Failed { code, stderr } => {
                bail!(
                    "`systemctl --user disable --now {SYSTEMD_UNIT_NAME}` failed (exit {:?}): {stderr} \
                     (pass --no-reload to remove the unit file without calling systemctl)",
                    code
                );
            }
        }
    };

    let removed = match fs::remove_file(&unit_path) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to remove systemd unit file {}", unit_path.display())
            });
        }
    };

    let reloaded = if args.no_reload {
        false
    } else {
        run_systemctl_required(
            &["daemon-reload"],
            "unit file removal completed, but systemd reload failed (pass --no-reload to skip)",
        )
        .await?;
        true
    };

    let status = if removed || disabled {
        "uninstalled"
    } else {
        "not_installed"
    };
    let message = if removed {
        format!(
            "uninstalled {SYSTEMD_UNIT_NAME} from {}",
            unit_path.display()
        )
    } else {
        format!("unit file not present at {}", unit_path.display())
    };

    let view = DaemonUninstallView {
        status,
        unit_name: SYSTEMD_UNIT_NAME,
        unit_path: unit_path.display().to_string(),
        removed,
        disabled,
        reloaded,
        message: message.clone(),
    };

    if ctx.json {
        print_json(&view)?;
    } else {
        println!("{message}");
    }

    Ok(ExitCode::SUCCESS)
}

fn write_unit_file(unit_dir: &Path, unit_path: &Path, content: &str, force: bool) -> Result<bool> {
    if !force {
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(unit_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                bail!(
                    "systemd unit file already exists at {} (pass --force to overwrite)",
                    unit_path.display()
                );
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to create systemd unit file {}", unit_path.display())
                });
            }
        };
        file.write_all(content.as_bytes()).with_context(|| {
            format!("failed to write systemd unit file {}", unit_path.display())
        })?;
        file.sync_all().with_context(|| {
            format!("failed to flush systemd unit file {}", unit_path.display())
        })?;
        return Ok(false);
    }

    let existed = unit_path.symlink_metadata().is_ok();
    let tmp_path = unit_dir.join(format!(".{SYSTEMD_UNIT_NAME}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp unit file {}", tmp_path.display()))?;
        file.write_all(content.as_bytes())
            .with_context(|| format!("failed to write temp unit file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to flush temp unit file {}", tmp_path.display()))?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("failed to set permissions on {}", tmp_path.display()))?;
        fs::rename(&tmp_path, unit_path).with_context(|| {
            format!(
                "failed to replace systemd unit file {}",
                unit_path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(existed)
}

fn validate_metrics_addr(addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!("--metrics-addr must be loopback-bound (127.0.0.1 or ::1), got {addr}");
    }
    Ok(())
}

fn resolve_unit_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return resolve_absolute_path(dir, "--unit-dir");
    }
    if let Ok(xdg_config) = env::var("XDG_CONFIG_HOME")
        && !xdg_config.is_empty()
    {
        validate_systemd_str(&xdg_config, "XDG_CONFIG_HOME")?;
        return resolve_absolute_path(
            &PathBuf::from(xdg_config).join("systemd").join("user"),
            "XDG_CONFIG_HOME",
        );
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        validate_systemd_str(&home, "HOME")?;
        return resolve_absolute_path(
            &PathBuf::from(home)
                .join(".config")
                .join("systemd")
                .join("user"),
            "HOME",
        );
    }
    bail!(
        "could not determine systemd user unit directory (set --unit-dir, XDG_CONFIG_HOME, or HOME)"
    )
}

fn resolve_absolute_path(path: &Path, label: &str) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("{label} cannot be empty");
    }
    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} contains non-UTF-8 bytes"))?;
    validate_systemd_str(raw, label)?;
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = env::current_dir().context("failed to determine current working directory")?;
    let abs = cwd.join(path);
    let abs_str = abs
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} resolved to non-UTF-8 path"))?;
    validate_systemd_str(abs_str, label)?;
    Ok(abs)
}

fn validate_systemd_str(value: &str, label: &str) -> Result<()> {
    if value.is_empty() {
        bail!("{label} cannot be empty");
    }
    if let Some(ch) = value.chars().find(|c| c.is_control()) {
        bail!(
            "{label} contains forbidden control character {:?} (U+{:04X}); rejecting to prevent systemd unit directive injection",
            ch,
            ch as u32
        );
    }
    Ok(())
}

fn path_to_validated_str<'a>(path: &'a Path, label: &str) -> Result<&'a str> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} contains non-UTF-8 bytes"))?;
    validate_systemd_str(s, label)?;
    Ok(s)
}

const fn is_safe_systemd_bare_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '=' | ',')
}

/// Escape the executable path (first token) for a systemd `ExecStart=` command line.
///
/// Per `systemd.service(5)`, the executable path is not subject to `$VAR` / `$$` expansion
/// (unlike arguments), must be an absolute path (preventing systemd prefix chars `@`, `-`, `:`,
/// `+`, `!`, `|`), and cannot contain `'`, `"`, `\`, or control characters. `%` specifiers are
/// still expanded so `%` is doubled to `%%`, and paths with spaces or special characters are
/// double-quoted.
fn escape_systemd_exec_path(path: &str, label: &str) -> Result<String> {
    validate_systemd_str(path, label)?;
    if !path.starts_with('/') {
        bail!("{label} must be an absolute path for systemd ExecStart=: {path}");
    }
    if let Some(bad) = path.chars().find(|c| matches!(c, '\\' | '"' | '\'')) {
        bail!(
            "{label} contains character {bad:?} forbidden in systemd ExecStart= executable paths"
        );
    }
    if path.chars().all(is_safe_systemd_bare_char) {
        return Ok(path.to_string());
    }
    let mut quoted = String::with_capacity(path.len() + 4);
    quoted.push('"');
    for ch in path.chars() {
        match ch {
            '%' => quoted.push_str("%%"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

/// Escape an argument for a systemd `ExecStart=` command line.
///
/// Rejects all control characters (including `\n`, `\r`, `\0`, `\t`), doubles `%` (specifier
/// escape) and `$` (environment expansion escape), and double-quotes arguments containing spaces
/// or shell/systemd special characters.
fn escape_systemd_exec_arg(arg: &str, label: &str) -> Result<String> {
    validate_systemd_str(arg, label)?;
    if arg.chars().all(is_safe_systemd_bare_char) {
        return Ok(arg.to_string());
    }
    let mut quoted = String::with_capacity(arg.len() + 4);
    quoted.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            '$' => quoted.push_str("$$"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

/// Escape a `KEY=VALUE` assignment for a systemd `Environment=` directive.
///
/// Rejects control characters and invalid variable names, doubles `%` (specifier escape), and
/// double-quotes values containing spaces or special characters.
fn escape_systemd_env_assignment(key: &str, value: &str) -> Result<String> {
    validate_systemd_str(key, "environment variable name")?;
    if !key.chars().enumerate().all(|(idx, c)| {
        (idx == 0 && (c.is_ascii_alphabetic() || c == '_'))
            || (idx > 0 && (c.is_ascii_alphanumeric() || c == '_'))
    }) {
        bail!("invalid systemd Environment variable name: {key:?}");
    }
    validate_systemd_str(value, key)?;

    if value.chars().all(is_safe_systemd_bare_char) {
        return Ok(format!("{key}={value}"));
    }

    let mut quoted = String::with_capacity(key.len() + value.len() + 5);
    quoted.push('"');
    quoted.push_str(key);
    quoted.push('=');
    for ch in value.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

fn render_systemd_unit(config: &SystemdUnitConfig) -> Result<String> {
    if let Some(addr) = config.metrics_addr {
        validate_metrics_addr(addr)?;
    }

    let mut exec_parts = Vec::with_capacity(14);
    exec_parts.push(escape_systemd_exec_path(
        path_to_validated_str(&config.pumiced_bin, "--pumiced-bin")?,
        "--pumiced-bin",
    )?);

    exec_parts.push("--socket".to_string());
    exec_parts.push(escape_systemd_exec_arg(
        path_to_validated_str(&config.socket_path, "--socket")?,
        "--socket",
    )?);

    if let Some(ref assets_dir) = config.assets_dir {
        exec_parts.push("--assets-dir".to_string());
        exec_parts.push(escape_systemd_exec_arg(
            path_to_validated_str(assets_dir, "--assets-dir")?,
            "--assets-dir",
        )?);
    }

    if let Some(ref state_dir) = config.state_dir {
        exec_parts.push("--state-dir".to_string());
        exec_parts.push(escape_systemd_exec_arg(
            path_to_validated_str(state_dir, "--state-dir")?,
            "--state-dir",
        )?);
    }

    if let Some(ref firecracker_bin) = config.firecracker_bin {
        exec_parts.push("--firecracker-bin".to_string());
        exec_parts.push(escape_systemd_exec_arg(
            path_to_validated_str(firecracker_bin, "--firecracker-bin")?,
            "--firecracker-bin",
        )?);
    }

    if let Some(metrics_addr) = config.metrics_addr {
        exec_parts.push("--metrics-addr".to_string());
        exec_parts.push(escape_systemd_exec_arg(
            &metrics_addr.to_string(),
            "--metrics-addr",
        )?);
    }

    if let Some(rootfs_fs) = config.rootfs_fs {
        exec_parts.push("--rootfs-fs".to_string());
        exec_parts.push(rootfs_fs.as_str().to_string());
    }

    if config.warm_create {
        exec_parts.push("--warm-create".to_string());
    }

    let exec_start = exec_parts.join(" ");

    let mut unit = String::new();
    let _ = writeln!(unit, "[Unit]");
    let _ = writeln!(unit, "Description=Pumice local microVM sandbox daemon");
    let _ = writeln!(unit);
    let _ = writeln!(unit, "[Service]");
    let _ = writeln!(unit, "Type=simple");
    let _ = writeln!(unit, "ExecStart={exec_start}");
    if config.strict_disk_checkpoint {
        let env_line = escape_systemd_env_assignment(ENV_STRICT_DISK_CHECKPOINT, "1")?;
        let _ = writeln!(unit, "Environment={env_line}");
    }
    let _ = writeln!(unit, "Delegate=yes");
    let _ = writeln!(unit, "Restart=on-failure");
    let _ = writeln!(unit, "RestartSec=2");
    let _ = writeln!(unit, "TimeoutStopSec=30");
    let _ = writeln!(unit, "NoNewPrivileges=yes");
    let _ = writeln!(unit, "RestrictSUIDSGID=yes");
    let _ = writeln!(unit, "RestrictRealtime=yes");
    let _ = writeln!(unit, "LockPersonality=yes");
    let _ = writeln!(unit, "LimitNOFILE=65536");
    let _ = writeln!(unit);
    let _ = writeln!(unit, "[Install]");
    let _ = writeln!(unit, "WantedBy=default.target");

    Ok(unit)
}

async fn run_systemctl_required(args: &[&str], context_note: &str) -> Result<()> {
    let cmd_str = args.join(" ");
    match invoke_systemctl_user(args).await? {
        SystemctlOutcome::Ok => Ok(()),
        SystemctlOutcome::BusUnavailable(detail) => {
            bail!(
                "{} ({context_note})",
                format_bus_unavailable_error(&cmd_str, &detail, "--no-enable")
            );
        }
        SystemctlOutcome::UnitNotFound(detail)
        | SystemctlOutcome::Failed { stderr: detail, .. } => {
            bail!("`systemctl --user {cmd_str}` failed: {detail} ({context_note})");
        }
    }
}

async fn invoke_systemctl_user(args: &[&str]) -> Result<SystemctlOutcome> {
    let output = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "failed to execute `systemctl --user {}`: `systemctl` binary not found in PATH \
                     (pass --no-enable / --no-reload to skip systemctl)",
                    args.join(" ")
                )
            } else {
                anyhow::anyhow!(
                    "failed to execute `systemctl --user {}`: {err}",
                    args.join(" ")
                )
            }
        })?;

    if output.status.success() {
        return Ok(SystemctlOutcome::Ok);
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let combined = if stderr.is_empty() { stdout } else { stderr };

    if is_systemd_bus_unavailable(&combined) {
        return Ok(SystemctlOutcome::BusUnavailable(combined));
    }
    if is_systemd_unit_missing(&combined) {
        return Ok(SystemctlOutcome::UnitNotFound(combined));
    }

    Ok(SystemctlOutcome::Failed {
        code: output.status.code(),
        stderr: combined,
    })
}

fn is_systemd_bus_unavailable(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("failed to connect to bus")
        || lower.contains("failed to connect to user scope bus")
        || lower.contains("no medium found")
        || lower.contains("not been booted with systemd")
        || lower.contains("dbus_session_bus_address")
}

fn is_systemd_unit_missing(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("does not exist")
        || lower.contains("not loaded")
        || lower.contains("not-found")
        || lower.contains("no such file or directory")
}

fn format_bus_unavailable_error(cmd: &str, detail: &str, skip_flag: &str) -> String {
    format!(
        "systemd user bus is unavailable while running `systemctl --user {cmd}`: {detail}\n\
         hint: ensure `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` point to an active systemd --user session \
         (or enable lingering with `loginctl enable-linger $USER`), or pass `{skip_flag}` to skip systemctl"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> SystemdUnitConfig {
        SystemdUnitConfig {
            pumiced_bin: PathBuf::from("/usr/local/bin/pumiced"),
            socket_path: PathBuf::from("/run/user/1000/pumice/pumiced.sock"),
            assets_dir: None,
            state_dir: None,
            firecracker_bin: None,
            metrics_addr: None,
            rootfs_fs: None,
            warm_create: false,
            strict_disk_checkpoint: false,
        }
    }

    #[test]
    fn render_systemd_unit_defaults_and_hardening() {
        let unit = render_systemd_unit(&base_config()).expect("render default unit");
        assert!(unit.contains("[Unit]\n"));
        assert!(unit.contains("[Service]\n"));
        assert!(unit.contains("[Install]\nWantedBy=default.target\n"));
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/pumiced --socket /run/user/1000/pumice/pumiced.sock\n"
        ));
        assert!(unit.contains("Delegate=yes\n"));
        assert!(unit.contains("Restart=on-failure\n"));
        assert!(unit.contains("RestartSec=2\n"));
        assert!(unit.contains("NoNewPrivileges=yes\n"));
        assert!(!unit.contains(ENV_STRICT_DISK_CHECKPOINT));
        assert!(!unit.contains("--strict-disk-checkpoint"));
    }

    #[test]
    fn render_systemd_unit_all_options_and_strict_disk_checkpoint_env() {
        let cfg = SystemdUnitConfig {
            pumiced_bin: PathBuf::from("/opt/pumice/bin/pumiced"),
            socket_path: PathBuf::from("/run/user/1000/pumice/pumiced.sock"),
            assets_dir: Some(PathBuf::from("/var/lib/pumice/assets")),
            state_dir: Some(PathBuf::from("/var/lib/pumice/state")),
            firecracker_bin: Some(PathBuf::from("/usr/bin/firecracker")),
            metrics_addr: Some("127.0.0.1:9090".parse().expect("valid SocketAddr")),
            rootfs_fs: Some(RootfsFsMode::Erofs),
            warm_create: true,
            strict_disk_checkpoint: true,
        };
        let unit = render_systemd_unit(&cfg).expect("render full unit");
        assert!(unit.contains(
            "ExecStart=/opt/pumice/bin/pumiced --socket /run/user/1000/pumice/pumiced.sock \
             --assets-dir /var/lib/pumice/assets --state-dir /var/lib/pumice/state \
             --firecracker-bin /usr/bin/firecracker --metrics-addr 127.0.0.1:9090 \
             --rootfs-fs erofs --warm-create\n"
        ));
        assert!(unit.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1\n"));
        assert!(!unit.contains("--strict-disk-checkpoint"));
    }

    #[test]
    fn render_systemd_unit_rejects_non_loopback_metrics_addr() {
        for raw in ["0.0.0.0:9090", "192.168.1.10:9090", "[::]:9090"] {
            let mut cfg = base_config();
            cfg.metrics_addr = Some(raw.parse().expect("valid SocketAddr"));
            let err = render_systemd_unit(&cfg).expect_err("non-loopback metrics_addr must fail");
            assert!(
                err.to_string().contains("loopback"),
                "unexpected error for {raw}: {err}"
            );
        }

        for raw in ["127.0.0.1:9090", "[::1]:9090"] {
            let mut cfg = base_config();
            cfg.metrics_addr = Some(raw.parse().expect("valid SocketAddr"));
            let unit = render_systemd_unit(&cfg).expect("loopback metrics_addr must succeed");
            assert!(unit.contains("--metrics-addr"));
        }
    }

    #[test]
    fn escape_systemd_exec_path_keeps_literal_dollar_and_rejects_bad_chars() {
        assert_eq!(
            escape_systemd_exec_path("/usr/bin/pumiced", "--pumiced-bin").expect("bare path"),
            "/usr/bin/pumiced"
        );
        assert_eq!(
            escape_systemd_exec_path("/opt/my dir 100%/$VAR/pumiced", "--pumiced-bin")
                .expect("space/percent/dollar path"),
            "\"/opt/my dir 100%%/$VAR/pumiced\""
        );
        for bad in [
            "relative/pumiced",
            "-/usr/bin/pumiced",
            "/opt/a'b/pumiced",
            "/opt/a\"b/pumiced",
            "/opt/a\\b/pumiced",
        ] {
            escape_systemd_exec_path(bad, "--pumiced-bin")
                .expect_err("invalid ExecStart executable path must fail");
        }
    }

    #[test]
    fn escape_systemd_exec_arg_quotes_spaces_and_special_chars() {
        assert_eq!(
            escape_systemd_exec_arg("/usr/bin/pumiced", "bin").expect("bare arg"),
            "/usr/bin/pumiced"
        );
        assert_eq!(
            escape_systemd_exec_arg("/opt/my dir/pumiced", "bin").expect("space arg"),
            "\"/opt/my dir/pumiced\""
        );
        assert_eq!(
            escape_systemd_exec_arg("/opt/100%dir/$VAR/a\"b\\c", "bin").expect("special arg"),
            "\"/opt/100%%dir/$$VAR/a\\\"b\\\\c\""
        );
        assert_eq!(
            escape_systemd_exec_arg("[::1]:9090", "metrics").expect("ipv6 arg"),
            "\"[::1]:9090\""
        );
    }

    #[test]
    fn escape_systemd_env_assignment_quotes_and_escapes_specifiers() {
        assert_eq!(
            escape_systemd_env_assignment(ENV_STRICT_DISK_CHECKPOINT, "1").expect("simple env"),
            "PUMICE_STRICT_DISK_CHECKPOINT=1"
        );
        assert_eq!(
            escape_systemd_env_assignment("MY_VAR", "val with space \"q\" \\s 50% $ok")
                .expect("quoted env"),
            "\"MY_VAR=val with space \\\"q\\\" \\\\s 50%% $ok\""
        );
        let bad_key =
            escape_systemd_env_assignment("BAD=KEY", "1").expect_err("invalid env key must fail");
        assert!(bad_key.to_string().contains("invalid"));
    }

    #[test]
    fn injection_rejects_control_characters_and_newlines() {
        for bad in [
            "/tmp/pumice\nExecStart=/bin/evil",
            "/tmp/pumice\rExecStart=/bin/evil",
            "/tmp/pumice\0null",
            "/tmp/pumice\ttab",
            "/tmp/pumice\x1besc",
        ] {
            let mut cfg = base_config();
            cfg.state_dir = Some(PathBuf::from(bad));
            let err = render_systemd_unit(&cfg).expect_err("control char in path must fail");
            assert!(
                err.to_string().contains("control character"),
                "unexpected error for {bad:?}: {err}"
            );

            let env_err = escape_systemd_env_assignment("TEST_VAR", bad)
                .expect_err("control char in env must fail");
            assert!(env_err.to_string().contains("control character"));
        }
    }
}
