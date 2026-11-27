//! Sandbox lifecycle, streaming command execution, file copy, fork, and rollback commands.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use pumice_proto::v1::{
    CommandExit, CommandExitStatus, CreateSandboxRequest, ForkSandboxRequest, GetSandboxRequest,
    ListSandboxesRequest, RemoveSandboxRequest, RollbackSandboxRequest, RunCommandRequest,
    SandboxState, run_command_event,
};
use serde::Serialize;
use tokio_stream::StreamExt;

use crate::archive::{
    DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits, copy_from_sandbox,
    copy_to_sandbox,
};
use crate::client::connect_uds;
use crate::commands::checkpoint::{self, CreateCheckpointArgs};
use crate::commands::{CommandContext, parse_key_val};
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
            network: None,
            workspace: None,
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
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: args.checkpoint_id,
            name: args.name.unwrap_or_default(),
            labels: args.labels.into_iter().collect(),
            prewarm_hot_pages: args.prewarm_hot_pages,
            network: None,
            workspace: None,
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
}
