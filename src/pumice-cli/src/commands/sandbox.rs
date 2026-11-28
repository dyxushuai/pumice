//! Sandbox lifecycle, streaming command execution, file copy, fork, and rollback commands.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use pumice_proto::v1::{
    CommandExit, CommandExitStatus, CreateSandboxRequest, ForkSandboxRequest, GetSandboxRequest,
    ListSandboxesRequest, NetworkConfig, RemoveSandboxRequest, RollbackSandboxRequest,
    RunCommandRequest, SandboxState, SecretPlaceholderConfig, WorkspaceConfig, run_command_event,
};
use serde::Serialize;
use tokio_stream::StreamExt;

use crate::archive::{
    DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits, copy_from_sandbox,
    copy_to_sandbox,
};
use crate::client::connect_uds;
use crate::commands::checkpoint::{self, CreateCheckpointArgs};
use crate::commands::{CommandContext, parse_key_val, resolve_host_path_string};
use crate::exit_code_from_i32;
use crate::output::{
    CopyView, CreateSandboxView, ForkSandboxView, RollbackSandboxView, RunStreamEventView,
    SandboxView, print_json, print_ndjson, print_sandbox_detail, print_sandbox_table,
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
}

/// Shared Path B network egress proxy, zero-trust secret placeholder, and CAS workspace flags
/// for `pumice sandbox create` and `pumice sandbox fork`.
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
}

impl SandboxExtensionArgs {
    fn to_network_config(&self) -> Result<Option<NetworkConfig>> {
        let enabled = self.network
            || !self.allow_hosts.is_empty()
            || !self.secrets.is_empty()
            || self.deny_connect;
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
        Ok(Some(NetworkConfig {
            enabled: true,
            allowed_hosts: self.allow_hosts.clone(),
            secrets,
            deny_connect: self.deny_connect,
            ..Default::default()
        }))
    }

    fn to_workspace_config(&self) -> Result<Option<WorkspaceConfig>> {
        if self.workspace_branch.is_none() && self.workspace_dir.is_none() {
            if self.workspace_mount.is_some() || self.workspace_git {
                bail!("--workspace-mount and --workspace-git require --workspace-branch or --workspace-dir");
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

    /// Command and arguments to execute (use `-- <cmd...>`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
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
            ..Default::default()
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

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: args.checkpoint_id,
            name: args.name.unwrap_or_default(),
            labels: args.labels.into_iter().collect(),
            prewarm_hot_pages: args.prewarm_hot_pages,
            network,
            workspace,
            ..Default::default()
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
            "invalid --secret source in '{raw}': must start with 'env:' or 'file:' \
             (inline secret literals are forbidden on the CLI)"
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
            parse_secret_placeholder_spec("OPENAI_API_KEY=env:HOST_OPENAI@api.openai.com")
                .unwrap();
        assert_eq!(env_spec.name, "OPENAI_API_KEY");
        assert_eq!(env_spec.host_env_var, "HOST_OPENAI");
        assert!(env_spec.host_file_path.is_empty());
        assert_eq!(env_spec.allowed_hosts, vec!["api.openai.com"]);
        assert!(!env_spec.inject_query);
        assert!(!env_spec.inject_body);

        let file_spec = parse_secret_placeholder_spec(
            "GITHUB_TOKEN=file:/run/secrets/gh.tok@api.github.com,uploads.github.com;body;placeholder=pumice_tok_12345",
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
}
