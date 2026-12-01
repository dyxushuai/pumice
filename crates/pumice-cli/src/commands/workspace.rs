//! Host-side CAS workspace subcommands (`pumice workspace ...`) per ADR-0003.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use pumice_proto::v1::{
    DeleteWorkspaceBranchRequest, DiffWorkspaceRequest, DiffWorkspaceResponse,
    ForkWorkspaceBranchRequest, ListWorkspaceBranchesRequest, MergeBackWorkspaceRequest,
    MergeBackWorkspaceResponse, SnapshotWorkspaceRequest, SnapshotWorkspaceResponse,
    SyncWorkspaceFromSandboxRequest, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxRequest, SyncWorkspaceToSandboxResponse, WorkspaceDiffKind,
    WorkspaceDriftPolicy, WorkspaceGitMergeMode,
};
use serde::Serialize;

use crate::client::connect_uds;
use crate::commands::{CommandContext, resolve_host_path_string};
use crate::output::{
    WorkspaceBranchView as BranchView, WorkspaceCommitView as CommitView,
    WorkspaceDiffEntryView as DiffEntryView, WorkspaceDiffStatsView as DiffStatsView,
    WorkspaceDriftEntryView as DriftEntryView, print_json,
};
use crate::profile::{
    ca_cert_value_parser, ignore_empty_env_path, ignore_empty_env_str, resolve_remote_connection,
};
use crate::remote_http::RemoteHttpClient;
use crate::remote_sync::{
    RemoteMergeBackRequest, RemoteMergeSecurityWarning, remote_merge_back, remote_pull, remote_push,
};

#[derive(Debug, Args)]
pub struct WorkspaceArgs {
    #[command(subcommand)]
    pub action: WorkspaceAction,
}

#[derive(Debug, Subcommand)]
pub enum WorkspaceAction {
    /// Snapshot a host directory or Git worktree into a host-side CAS workspace branch.
    Snapshot(SnapshotArgs),
    /// List branches stored in the host-side CAS workspace store.
    #[command(visible_alias = "ls")]
    Branches,
    /// Zero-copy O(1) fork of an existing CAS workspace branch.
    Fork(ForkBranchArgs),
    /// Delete a CAS workspace branch reference.
    #[command(visible_alias = "delete")]
    Rm(RmBranchArgs),
    /// Inspect structured diff and optional unified patch between two workspace refs.
    Diff(DiffArgs),
    /// Push a CAS workspace branch into a READY sandbox (incremental delta sync by default).
    #[command(visible_alias = "sync-to")]
    Push(PushArgs),
    /// Pull a workspace directory from a READY sandbox and commit it to a CAS branch.
    #[command(visible_alias = "sync-from")]
    Pull(PullArgs),
    /// Safe drift-checked merge-back from a CAS workspace branch to a host directory or Git repo.
    MergeBack(MergeBackArgs),
}

#[derive(Debug, Args)]
pub struct SnapshotArgs {
    /// Host directory or Git worktree path to snapshot.
    pub host_path: PathBuf,

    /// Target CAS workspace branch name.
    #[arg(long)]
    pub branch: String,

    /// Optional commit message.
    #[arg(long)]
    pub message: Option<String>,

    /// Optional commit author.
    #[arg(long)]
    pub author: Option<String>,

    /// Inspect Git metadata (`HEAD`, branch, clean state) when snapshotting a Git repo.
    #[arg(long)]
    pub git: bool,
}

#[derive(Debug, Args)]
pub struct ForkBranchArgs {
    /// Source CAS workspace branch name.
    pub source_branch: String,

    /// New CAS workspace branch name.
    pub new_branch: String,
}

#[derive(Debug, Args)]
pub struct RmBranchArgs {
    /// CAS workspace branch name to delete.
    pub branch: String,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Base workspace branch name or 64-hex commit/tree digest.
    pub base_ref: String,

    /// Target workspace branch name or 64-hex commit/tree digest.
    pub target_ref: String,

    /// Render a Git-compatible unified patch.
    #[arg(long)]
    pub patch: bool,

    /// Number of context lines for unified patch output (default 3).
    #[arg(long, default_value_t = 3)]
    pub context: u32,
}

#[derive(Debug, Args)]
pub struct PushArgs {
    /// Target READY sandbox ID (local UDS mode) or local workspace directory (`--remote` mode).
    #[arg(value_name = "SANDBOX_OR_DIR")]
    pub target: String,

    /// CAS workspace branch to push.
    #[arg(long)]
    pub branch: String,

    /// Guest destination directory (local UDS mode, defaults to `/workspace`).
    #[arg(long, default_value = "/workspace")]
    pub guest_path: String,

    /// Force a full archive sync instead of incremental content-hash delta transfer (local UDS mode).
    #[arg(long)]
    pub full: bool,

    /// Remote `pumiced` HTTP/HTTPS gateway URL (e.g. `https://kvm-host:8443`).
    #[arg(long, env = "PUMICE_REMOTE_URL")]
    pub remote: Option<String>,

    /// Operator bearer token for `--remote` authentication.
    #[arg(long, env = "PUMICE_REMOTE_TOKEN")]
    pub token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` `--remote` TLS verification.
    #[arg(long, env = "PUMICE_CA_CERT", value_name = "PATH", value_parser = ca_cert_value_parser())]
    pub ca_cert: Option<PathBuf>,

    /// Named remote profile from `pumice remote` config (or `PUMICE_PROFILE`) for `--remote` mode.
    #[arg(long, env = "PUMICE_PROFILE")]
    pub profile: Option<String>,

    /// Optional commit message (`--remote` mode).
    #[arg(long)]
    pub message: Option<String>,

    /// Optional commit author (`--remote` mode).
    #[arg(long)]
    pub author: Option<String>,

    /// Preview missing blobs and upload size without mutating the remote store (`--remote` mode).
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct PullArgs {
    /// Source READY sandbox ID (local UDS mode) or local workspace directory (`--remote` mode).
    #[arg(value_name = "SANDBOX_OR_DIR")]
    pub target: String,

    /// CAS workspace branch to commit onto (local UDS mode) or pull from (`--remote` mode).
    #[arg(long)]
    pub branch: String,

    /// Guest workspace directory to pull (local UDS mode, defaults to `/workspace`).
    #[arg(long, default_value = "/workspace")]
    pub guest_path: String,

    /// Optional commit message (local UDS mode).
    #[arg(long)]
    pub message: Option<String>,

    /// Optional commit author (local UDS mode).
    #[arg(long)]
    pub author: Option<String>,

    /// Remote `pumiced` HTTP/HTTPS gateway URL (e.g. `https://kvm-host:8443`).
    #[arg(long, env = "PUMICE_REMOTE_URL")]
    pub remote: Option<String>,

    /// Operator bearer token for `--remote` authentication.
    #[arg(long, env = "PUMICE_REMOTE_TOKEN")]
    pub token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` `--remote` TLS verification.
    #[arg(long, env = "PUMICE_CA_CERT", value_name = "PATH", value_parser = ca_cert_value_parser())]
    pub ca_cert: Option<PathBuf>,

    /// Named remote profile from `pumice remote` config (or `PUMICE_PROFILE`) for `--remote` mode.
    #[arg(long, env = "PUMICE_PROFILE")]
    pub profile: Option<String>,

    /// Base branch or commit digest for remote delta export (`--remote` mode).
    #[arg(long)]
    pub base: Option<String>,

    /// Permit applying changes touching high-risk host auto-execution surfaces (`--remote` mode).
    #[arg(long)]
    pub allow_high_risk: bool,

    /// Preview delta diff, unified patch, and security warnings without modifying local files (`--remote` mode).
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DriftPolicyArg {
    FailOnConflict,
    FailOnAny,
    Force,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum GitMergeModeArg {
    None,
    WorkingTree,
    NewBranch,
}

#[derive(Debug, Args)]
pub struct MergeBackArgs {
    /// Target workspace branch or commit digest to merge back.
    #[arg(long)]
    pub target: String,

    /// Base workspace branch or commit digest (defaults to `target`'s parent commit).
    #[arg(long)]
    pub base: Option<String>,

    /// Destination host directory or Git repository path.
    #[arg(long)]
    pub host_dir: PathBuf,

    /// Plan and render unified patch + host drift conflicts without modifying host files.
    #[arg(long)]
    pub dry_run: bool,

    /// Policy for handling external host directory modifications since `base`.
    #[arg(long, value_enum, default_value_t = DriftPolicyArg::FailOnConflict)]
    pub drift_policy: DriftPolicyArg,

    /// Git integration mode (`none` for plain directory, `working-tree`, or `new-branch`).
    #[arg(long, value_enum, default_value_t = GitMergeModeArg::None)]
    pub git_mode: GitMergeModeArg,

    /// New Git branch name (required when `--git-mode new-branch`).
    #[arg(long)]
    pub git_branch: Option<String>,

    /// Optional base Git revision for `--git-mode new-branch` (defaults to `HEAD`).
    #[arg(long)]
    pub git_base_rev: Option<String>,

    /// Permit applying to a dirty Git working tree when no conflicting drift exists.
    #[arg(long)]
    pub allow_dirty: bool,

    /// Commit message for `--git-mode new-branch`.
    #[arg(long)]
    pub message: Option<String>,

    /// Author name for `--git-mode new-branch`.
    #[arg(long)]
    pub author_name: Option<String>,

    /// Author email for `--git-mode new-branch`.
    #[arg(long)]
    pub author_email: Option<String>,

    /// Remote `pumiced` HTTP/HTTPS gateway URL (e.g. `http://127.0.0.1:8080`).
    #[arg(long, env = "PUMICE_REMOTE_URL")]
    pub remote: Option<String>,

    /// Operator bearer token for `--remote` authentication.
    #[arg(long, env = "PUMICE_REMOTE_TOKEN")]
    pub token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` `--remote` TLS verification.
    #[arg(long, env = "PUMICE_CA_CERT", value_name = "PATH", value_parser = ca_cert_value_parser())]
    pub ca_cert: Option<PathBuf>,

    /// Named remote profile from `pumice remote` config (or `PUMICE_PROFILE`) for `--remote` mode.
    #[arg(long, env = "PUMICE_PROFILE")]
    pub profile: Option<String>,

    /// Permit merging back changes touching high-risk host auto-execution surfaces (`--remote` only).
    #[arg(long)]
    pub allow_high_risk: bool,
}

#[derive(Debug, Serialize)]
struct SnapshotView {
    branch: String,
    commit: Option<CommitView>,
    file_count: u64,
    total_bytes: u64,
    new_blobs: u64,
    reused_blobs: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    git_head_oid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    git_branch: String,
    git_is_clean: bool,
}

impl From<&SnapshotWorkspaceResponse> for SnapshotView {
    fn from(r: &SnapshotWorkspaceResponse) -> Self {
        Self {
            branch: r.branch.clone(),
            commit: r.commit.as_ref().map(CommitView::from),
            file_count: r.file_count,
            total_bytes: r.total_bytes,
            new_blobs: r.new_blobs,
            reused_blobs: r.reused_blobs,
            git_head_oid: r.git_head_oid.clone(),
            git_branch: r.git_branch.clone(),
            git_is_clean: r.git_is_clean,
        }
    }
}

#[derive(Debug, Serialize)]
struct DiffView {
    base_tree: String,
    target_tree: String,
    entries: Vec<DiffEntryView>,
    stats: Option<DiffStatsView>,
    #[serde(skip_serializing_if = "String::is_empty")]
    unified_patch: String,
}

impl From<&DiffWorkspaceResponse> for DiffView {
    fn from(r: &DiffWorkspaceResponse) -> Self {
        Self {
            base_tree: r.base_tree.clone(),
            target_tree: r.target_tree.clone(),
            entries: r.entries.iter().map(DiffEntryView::from).collect(),
            stats: r.stats.as_ref().map(DiffStatsView::from),
            unified_patch: r.unified_patch.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct PushView {
    branch: String,
    commit_id: String,
    tree_id: String,
    guest_path: String,
    incremental: bool,
    written_entries: u64,
    deleted_entries: u64,
    unchanged_entries: u64,
    bytes_transferred: u64,
}

impl From<&SyncWorkspaceToSandboxResponse> for PushView {
    fn from(r: &SyncWorkspaceToSandboxResponse) -> Self {
        Self {
            branch: r.branch.clone(),
            commit_id: r.commit_id.clone(),
            tree_id: r.tree_id.clone(),
            guest_path: r.guest_path.clone(),
            incremental: r.incremental,
            written_entries: r.written_entries,
            deleted_entries: r.deleted_entries,
            unchanged_entries: r.unchanged_entries,
            bytes_transferred: r.bytes_transferred,
        }
    }
}

#[derive(Debug, Serialize)]
struct PullView {
    branch: String,
    commit: Option<CommitView>,
    parent_commit_id: String,
    file_count: u64,
    total_bytes: u64,
    new_blobs: u64,
    reused_blobs: u64,
    diff_from_parent: Option<DiffStatsView>,
}

impl From<&SyncWorkspaceFromSandboxResponse> for PullView {
    fn from(r: &SyncWorkspaceFromSandboxResponse) -> Self {
        Self {
            branch: r.branch.clone(),
            commit: r.commit.as_ref().map(CommitView::from),
            parent_commit_id: r.parent_commit_id.clone(),
            file_count: r.file_count,
            total_bytes: r.total_bytes,
            new_blobs: r.new_blobs,
            reused_blobs: r.reused_blobs,
            diff_from_parent: r.diff_from_parent.as_ref().map(DiffStatsView::from),
        }
    }
}

#[derive(Debug, Serialize)]
struct MergeBackView {
    applied: bool,
    dry_run: bool,
    base_tree: String,
    target_tree: String,
    stats: Option<DiffStatsView>,
    #[serde(skip_serializing_if = "String::is_empty")]
    unified_patch: String,
    conflicting_drift: Vec<DriftEntryView>,
    non_conflicting_drift: Vec<DriftEntryView>,
    #[serde(skip_serializing_if = "String::is_empty")]
    git_branch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    git_commit_oid: String,
}

impl From<&MergeBackWorkspaceResponse> for MergeBackView {
    fn from(r: &MergeBackWorkspaceResponse) -> Self {
        Self {
            applied: r.applied,
            dry_run: r.dry_run,
            base_tree: r.base_tree.clone(),
            target_tree: r.target_tree.clone(),
            stats: r.stats.as_ref().map(DiffStatsView::from),
            unified_patch: r.unified_patch.clone(),
            conflicting_drift: r
                .conflicting_drift
                .iter()
                .map(DriftEntryView::from)
                .collect(),
            non_conflicting_drift: r
                .non_conflicting_drift
                .iter()
                .map(DriftEntryView::from)
                .collect(),
            git_branch: r.git_branch.clone(),
            git_commit_oid: r.git_commit_oid.clone(),
        }
    }
}

pub async fn execute(ctx: &CommandContext, args: WorkspaceArgs) -> Result<ExitCode> {
    match args.action {
        WorkspaceAction::Snapshot(a) => run_snapshot(ctx, a).await,
        WorkspaceAction::Branches => run_branches(ctx).await,
        WorkspaceAction::Fork(a) => run_fork(ctx, a).await,
        WorkspaceAction::Rm(a) => run_rm(ctx, a).await,
        WorkspaceAction::Diff(a) => run_diff(ctx, a).await,
        WorkspaceAction::Push(a) => run_push(ctx, a).await,
        WorkspaceAction::Pull(a) => run_pull(ctx, a).await,
        WorkspaceAction::MergeBack(a) => run_merge_back(ctx, a).await,
    }
}

async fn run_snapshot(ctx: &CommandContext, args: SnapshotArgs) -> Result<ExitCode> {
    let host_path = resolve_host_path_string(&args.host_path)?;
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .snapshot_workspace(SnapshotWorkspaceRequest {
            host_path,
            branch: args.branch,
            message: args.message.unwrap_or_default(),
            author: args.author.unwrap_or_default(),
            git_repo: args.git,
        })
        .await
        .context("SnapshotWorkspace RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&SnapshotView::from(&resp))?;
    } else {
        let commit_short = resp
            .commit
            .as_ref()
            .map_or("-", |c| short_hex(&c.commit_id));
        println!(
            "Snapshotted branch {} @ {} ({} files, {} bytes; {} new / {} reused blobs)",
            resp.branch,
            commit_short,
            resp.file_count,
            resp.total_bytes,
            resp.new_blobs,
            resp.reused_blobs
        );
        if !resp.git_head_oid.is_empty() {
            println!(
                "Git: head={} branch={} clean={}",
                short_hex(&resp.git_head_oid),
                if resp.git_branch.is_empty() {
                    "DETACHED"
                } else {
                    &resp.git_branch
                },
                resp.git_is_clean
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_branches(ctx: &CommandContext) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .list_workspace_branches(ListWorkspaceBranchesRequest {})
        .await
        .context("ListWorkspaceBranches RPC failed")?
        .into_inner();

    if ctx.json {
        let views: Vec<BranchView> = resp.branches.iter().map(BranchView::from).collect();
        print_json(&views)?;
    } else if resp.branches.is_empty() {
        println!("No workspace branches.");
    } else {
        println!("{:<24} {:<14} {:<14} MESSAGE", "BRANCH", "COMMIT", "TREE");
        for b in &resp.branches {
            println!(
                "{:<24} {:<14} {:<14} {}",
                b.name,
                short_hex(&b.head_commit_id),
                short_hex(&b.tree_id),
                b.message
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_fork(ctx: &CommandContext, args: ForkBranchArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .fork_workspace_branch(ForkWorkspaceBranchRequest {
            source_branch: args.source_branch,
            new_branch: args.new_branch,
        })
        .await
        .context("ForkWorkspaceBranch RPC failed")?
        .into_inner();

    if ctx.json {
        let view = resp.branch.as_ref().map(BranchView::from);
        print_json(&view)?;
    } else if let Some(ref b) = resp.branch {
        println!(
            "Forked workspace branch {} @ {}",
            b.name,
            short_hex(&b.head_commit_id)
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_rm(ctx: &CommandContext, args: RmBranchArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .delete_workspace_branch(DeleteWorkspaceBranchRequest {
            branch: args.branch,
        })
        .await
        .context("DeleteWorkspaceBranch RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&serde_json::json!({
            "branch": resp.branch,
            "deleted": true,
        }))?;
    } else {
        println!("Deleted workspace branch {}", resp.branch);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_diff(ctx: &CommandContext, args: DiffArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .diff_workspace(DiffWorkspaceRequest {
            base_ref: args.base_ref,
            target_ref: args.target_ref,
            include_patch: args.patch,
            context_lines: args.context,
        })
        .await
        .context("DiffWorkspace RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&DiffView::from(&resp))?;
    } else {
        if let Some(ref stats) = resp.stats {
            println!(
                "Diff {} -> {}: +{} -{} ~{}",
                short_hex(&resp.base_tree),
                short_hex(&resp.target_tree),
                stats.added,
                stats.deleted,
                stats.modified
            );
        }
        for e in &resp.entries {
            let symbol = match WorkspaceDiffKind::try_from(e.kind)
                .unwrap_or(WorkspaceDiffKind::Unspecified)
            {
                WorkspaceDiffKind::Added => "A",
                WorkspaceDiffKind::Deleted => "D",
                WorkspaceDiffKind::Modified => "M",
                WorkspaceDiffKind::Unspecified => "?",
            };
            println!("  {symbol} {}", e.path);
        }
        if !resp.unified_patch.is_empty() {
            print!("{}", resp.unified_patch);
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_push(ctx: &CommandContext, args: PushArgs) -> Result<ExitCode> {
    let remote = ignore_empty_env_str(args.remote, "PUMICE_REMOTE_URL");
    let token = ignore_empty_env_str(args.token, "PUMICE_REMOTE_TOKEN");
    let ca_cert = ignore_empty_env_path(args.ca_cert, "PUMICE_CA_CERT");
    let profile = ignore_empty_env_str(args.profile, "PUMICE_PROFILE");
    if let Some(conn) = resolve_remote_connection(remote, token, ca_cert, profile, false)? {
        let client = RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token, conn.ca_cert)?;
        let report = remote_push(
            &client,
            std::path::Path::new(&args.target),
            &args.branch,
            args.message.as_deref(),
            args.author.as_deref(),
            args.dry_run,
        )
        .await?;

        if ctx.json {
            print_json(&report)?;
        } else if report.dry_run {
            println!(
                "Remote push [DRY-RUN] {} -> branch {} ({} files, {} bytes; {} missing blobs / {} bytes to upload, {} deduplicated)",
                args.target,
                report.branch,
                report.file_count,
                report.total_bytes,
                report.missing_blobs,
                report.uploaded_bytes,
                report.deduplicated_blobs
            );
        } else {
            println!(
                "Pushed {} -> remote branch {} @ {} ({} files, {} bytes; {} uploaded blobs / {} bytes, {} deduplicated)",
                args.target,
                report.branch,
                short_hex(&report.commit_id),
                report.file_count,
                report.total_bytes,
                report.uploaded_blobs,
                report.uploaded_bytes,
                report.deduplicated_blobs
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.dry_run {
        bail!("--dry-run on `workspace push` is only supported with --remote <URL>");
    }

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .sync_workspace_to_sandbox(SyncWorkspaceToSandboxRequest {
            sandbox_id: args.target,
            branch: args.branch,
            guest_path: args.guest_path,
            full_sync: args.full,
        })
        .await
        .context("SyncWorkspaceToSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&PushView::from(&resp))?;
    } else {
        let mode = if resp.incremental {
            "incremental"
        } else {
            "full"
        };
        println!(
            "Synced branch {} @ {} -> {} ({mode}: {} written, {} deleted, {} unchanged, {} bytes)",
            resp.branch,
            short_hex(&resp.commit_id),
            resp.guest_path,
            resp.written_entries,
            resp.deleted_entries,
            resp.unchanged_entries,
            resp.bytes_transferred
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_pull(ctx: &CommandContext, args: PullArgs) -> Result<ExitCode> {
    let remote = ignore_empty_env_str(args.remote, "PUMICE_REMOTE_URL");
    let token = ignore_empty_env_str(args.token, "PUMICE_REMOTE_TOKEN");
    let ca_cert = ignore_empty_env_path(args.ca_cert, "PUMICE_CA_CERT");
    let profile = ignore_empty_env_str(args.profile, "PUMICE_PROFILE");
    if let Some(conn) = resolve_remote_connection(remote, token, ca_cert, profile, false)? {
        let base_ref = args
            .base
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .context(
                "--base <BASE_BRANCH_OR_COMMIT> is required when using --remote or --profile",
            )?;
        let client = RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token, conn.ca_cert)?;
        let report = remote_pull(
            &client,
            std::path::Path::new(&args.target),
            base_ref,
            &args.branch,
            args.allow_high_risk,
            args.dry_run,
        )
        .await?;

        print_security_warnings(&report.security_warnings, !ctx.json);
        if !report.base_matched_local {
            let action = if report.dry_run {
                "previewed delta against"
            } else {
                "applied delta onto"
            };
            eprintln!(
                "note: local directory state differed from remote base tree {}; {action} current local snapshot",
                short_hex(&report.base_tree)
            );
        }

        if ctx.json {
            print_json(&report)?;
        } else {
            let status = if report.dry_run {
                "DRY-RUN"
            } else if report.applied {
                "APPLIED"
            } else {
                "NO-OP"
            };
            println!(
                "Remote pull [{status}] {} ({} -> {}) into {}: +{} -{} ~{} ({} unchanged entries, {} transfer bytes)",
                report.branch,
                short_hex(&report.base_tree),
                short_hex(&report.target_tree),
                args.target,
                report.stats.added,
                report.stats.deleted,
                report.stats.modified,
                report.unchanged_entries,
                report.transfer_bytes
            );
            if !report.conflicting_drift.is_empty() {
                println!(
                    "Conflicting host drift ({}):",
                    report.conflicting_drift.len()
                );
                for d in &report.conflicting_drift {
                    println!("  ! {} ({})", d.path, d.reason);
                }
            }
            if !report.unified_patch.is_empty() {
                print!("{}", report.unified_patch);
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.base.is_some() {
        bail!("--base on `workspace pull` is only supported with --remote <URL>");
    }
    if args.allow_high_risk {
        bail!("--allow-high-risk on `workspace pull` is only supported with --remote <URL>");
    }
    if args.dry_run {
        bail!("--dry-run on `workspace pull` is only supported with --remote <URL>");
    }

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .sync_workspace_from_sandbox(SyncWorkspaceFromSandboxRequest {
            sandbox_id: args.target,
            branch: args.branch,
            guest_path: args.guest_path,
            message: args.message.unwrap_or_default(),
            author: args.author.unwrap_or_default(),
        })
        .await
        .context("SyncWorkspaceFromSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&PullView::from(&resp))?;
    } else {
        let commit_short = resp
            .commit
            .as_ref()
            .map_or("-", |c| short_hex(&c.commit_id));
        println!(
            "Pulled into branch {} @ {} ({} files, {} bytes; {} new / {} reused blobs)",
            resp.branch,
            commit_short,
            resp.file_count,
            resp.total_bytes,
            resp.new_blobs,
            resp.reused_blobs
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_merge_back(ctx: &CommandContext, args: MergeBackArgs) -> Result<ExitCode> {
    if args.git_mode_is_new_branch() && args.git_branch.as_deref().unwrap_or("").is_empty() {
        bail!("--git-branch is required when --git-mode is new-branch");
    }

    let host_dir = resolve_host_path_string(&args.host_dir)?;

    let remote = ignore_empty_env_str(args.remote, "PUMICE_REMOTE_URL");
    let token = ignore_empty_env_str(args.token, "PUMICE_REMOTE_TOKEN");
    let ca_cert = ignore_empty_env_path(args.ca_cert, "PUMICE_CA_CERT");
    let profile = ignore_empty_env_str(args.profile, "PUMICE_PROFILE");
    if let Some(conn) = resolve_remote_connection(remote, token, ca_cert, profile, false)? {
        let drift_policy_str = match args.drift_policy {
            DriftPolicyArg::FailOnConflict => "FAIL_ON_CONFLICT",
            DriftPolicyArg::FailOnAny => "FAIL_ON_ANY_DRIFT",
            DriftPolicyArg::Force => "FORCE_OVERWRITE",
        };
        let git_mode_str = match args.git_mode {
            GitMergeModeArg::None => "NONE",
            GitMergeModeArg::WorkingTree => "WORKING_TREE",
            GitMergeModeArg::NewBranch => "NEW_BRANCH",
        };
        let client = RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token, conn.ca_cert)?;
        let resp = remote_merge_back(
            &client,
            &RemoteMergeBackRequest {
                base_ref: args.base.unwrap_or_default(),
                target_ref: args.target,
                host_dir,
                dry_run: args.dry_run,
                drift_policy: drift_policy_str,
                git_mode: git_mode_str,
                git_branch: args.git_branch.unwrap_or_default(),
                git_base_rev: args.git_base_rev.unwrap_or_default(),
                git_allow_dirty: args.allow_dirty,
                commit_message: args.message.unwrap_or_default(),
                author_name: args.author_name.unwrap_or_default(),
                author_email: args.author_email.unwrap_or_default(),
                allow_high_risk_paths: args.allow_high_risk,
            },
        )
        .await?;

        print_security_warnings(&resp.security_warnings, !ctx.json);

        if ctx.json {
            print_json(&resp)?;
        } else {
            let status = if resp.dry_run {
                "DRY-RUN"
            } else if resp.applied {
                "APPLIED"
            } else {
                "NO-OP"
            };
            println!(
                "Merge-back [{status}] {} -> {}",
                short_hex(&resp.base_tree),
                short_hex(&resp.target_tree)
            );
            if !resp.git_branch.is_empty() {
                println!(
                    "Git branch: {} (commit: {})",
                    resp.git_branch,
                    if resp.git_commit_oid.is_empty() {
                        "-"
                    } else {
                        short_hex(&resp.git_commit_oid)
                    }
                );
            }
            if !resp.conflicting_drift.is_empty() {
                println!("Conflicting host drift ({}):", resp.conflicting_drift.len());
                for d in &resp.conflicting_drift {
                    println!("  ! {} ({})", d.path, d.reason);
                }
            }
            if !resp.unified_patch.is_empty() {
                print!("{}", resp.unified_patch);
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.allow_high_risk {
        bail!(
            "--allow-high-risk requires --remote <URL> (e.g. --remote http://127.0.0.1:8080) because UDS gRPC does not carry allow_high_risk_paths"
        );
    }

    let git_mode = match args.git_mode {
        GitMergeModeArg::None => WorkspaceGitMergeMode::None,
        GitMergeModeArg::WorkingTree => WorkspaceGitMergeMode::WorkingTree,
        GitMergeModeArg::NewBranch => WorkspaceGitMergeMode::NewBranch,
    };
    let drift_policy = match args.drift_policy {
        DriftPolicyArg::FailOnConflict => WorkspaceDriftPolicy::FailOnConflict,
        DriftPolicyArg::FailOnAny => WorkspaceDriftPolicy::FailOnAnyDrift,
        DriftPolicyArg::Force => WorkspaceDriftPolicy::ForceOverwrite,
    };

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .merge_back_workspace(MergeBackWorkspaceRequest {
            base_ref: args.base.unwrap_or_default(),
            target_ref: args.target,
            host_dir,
            dry_run: args.dry_run,
            drift_policy: drift_policy as i32,
            git_mode: git_mode as i32,
            git_branch: args.git_branch.unwrap_or_default(),
            git_base_rev: args.git_base_rev.unwrap_or_default(),
            git_allow_dirty: args.allow_dirty,
            commit_message: args.message.unwrap_or_default(),
            author_name: args.author_name.unwrap_or_default(),
            author_email: args.author_email.unwrap_or_default(),
        })
        .await
        .context("MergeBackWorkspace RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&MergeBackView::from(&resp))?;
    } else {
        let status = if resp.dry_run {
            "DRY-RUN"
        } else if resp.applied {
            "APPLIED"
        } else {
            "NO-OP"
        };
        println!(
            "Merge-back [{status}] {} -> {}",
            short_hex(&resp.base_tree),
            short_hex(&resp.target_tree)
        );
        if !resp.git_branch.is_empty() {
            println!(
                "Git branch: {} (commit: {})",
                resp.git_branch,
                if resp.git_commit_oid.is_empty() {
                    "-"
                } else {
                    short_hex(&resp.git_commit_oid)
                }
            );
        }
        if !resp.conflicting_drift.is_empty() {
            println!("Conflicting host drift ({}):", resp.conflicting_drift.len());
            for d in &resp.conflicting_drift {
                println!("  ! {} ({})", d.path, d.reason);
            }
        }
        if !resp.unified_patch.is_empty() {
            print!("{}", resp.unified_patch);
        }
    }
    Ok(ExitCode::SUCCESS)
}

impl MergeBackArgs {
    const fn git_mode_is_new_branch(&self) -> bool {
        matches!(self.git_mode, GitMergeModeArg::NewBranch)
    }
}

fn print_security_warnings(warnings: &[RemoteMergeSecurityWarning], emit_stdout: bool) {
    if warnings.is_empty() {
        return;
    }
    eprintln!(
        "SECURITY WARNING: {} high-risk host auto-execution path(s) touched:",
        warnings.len()
    );
    for w in warnings {
        eprintln!("  [HIGH-RISK] {}: {}", w.path, w.reason);
    }
    if emit_stdout {
        println!("Security warnings ({}):", warnings.len());
        for w in warnings {
            println!("  [HIGH-RISK] {}: {}", w.path, w.reason);
        }
    }
}

fn short_hex(hex: &str) -> &str {
    hex.get(..12).unwrap_or(hex)
}
