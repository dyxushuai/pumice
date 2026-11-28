//! Host-side CAS workspace subcommands (`pumice workspace ...`) per ADR-0003.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use pumice_proto::v1::{
    DeleteWorkspaceBranchRequest, DiffWorkspaceRequest, DiffWorkspaceResponse,
    ForkWorkspaceBranchRequest, ListWorkspaceBranchesRequest, MergeBackWorkspaceRequest,
    MergeBackWorkspaceResponse, SnapshotWorkspaceRequest, SnapshotWorkspaceResponse,
    SyncWorkspaceFromSandboxRequest, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxRequest, SyncWorkspaceToSandboxResponse, WorkspaceBranchInfo,
    WorkspaceCommitInfo, WorkspaceDiffEntry, WorkspaceDiffKind, WorkspaceDiffStats,
    WorkspaceDriftEntry, WorkspaceDriftPolicy, WorkspaceGitMergeMode,
};
use serde::Serialize;

use crate::client::connect_uds;
use crate::commands::{CommandContext, resolve_host_path_string};
use crate::output::print_json;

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
    /// Target READY sandbox ID.
    pub sandbox_id: String,

    /// CAS workspace branch to push into the sandbox.
    #[arg(long)]
    pub branch: String,

    /// Guest destination directory (defaults to `/workspace`).
    #[arg(long, default_value = "/workspace")]
    pub guest_path: String,

    /// Force a full archive sync instead of incremental content-hash delta transfer.
    #[arg(long)]
    pub full: bool,
}

#[derive(Debug, Args)]
pub struct PullArgs {
    /// Source READY sandbox ID.
    pub sandbox_id: String,

    /// CAS workspace branch to commit pulled changes onto.
    #[arg(long)]
    pub branch: String,

    /// Guest workspace directory to pull (defaults to `/workspace`).
    #[arg(long, default_value = "/workspace")]
    pub guest_path: String,

    /// Optional commit message.
    #[arg(long)]
    pub message: Option<String>,

    /// Optional commit author.
    #[arg(long)]
    pub author: Option<String>,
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
}

#[derive(Debug, Serialize)]
struct CommitView {
    commit_id: String,
    tree_id: String,
    parents: Vec<String>,
    message: String,
    author: String,
    created_at_unix_ms: u64,
    metadata: BTreeMap<String, String>,
}

impl From<&WorkspaceCommitInfo> for CommitView {
    fn from(c: &WorkspaceCommitInfo) -> Self {
        Self {
            commit_id: c.commit_id.clone(),
            tree_id: c.tree_id.clone(),
            parents: c.parents.clone(),
            message: c.message.clone(),
            author: c.author.clone(),
            created_at_unix_ms: c.created_at_unix_ms,
            metadata: c
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
struct BranchView {
    name: String,
    head_commit_id: String,
    tree_id: String,
    message: String,
    created_at_unix_ms: u64,
    metadata: BTreeMap<String, String>,
}

impl From<&WorkspaceBranchInfo> for BranchView {
    fn from(b: &WorkspaceBranchInfo) -> Self {
        Self {
            name: b.name.clone(),
            head_commit_id: b.head_commit_id.clone(),
            tree_id: b.tree_id.clone(),
            message: b.message.clone(),
            created_at_unix_ms: b.created_at_unix_ms,
            metadata: b
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
struct DiffStatsView {
    added: u64,
    deleted: u64,
    modified: u64,
    bytes_added: u64,
    bytes_deleted: u64,
}

impl From<&WorkspaceDiffStats> for DiffStatsView {
    fn from(s: &WorkspaceDiffStats) -> Self {
        Self {
            added: s.added,
            deleted: s.deleted,
            modified: s.modified,
            bytes_added: s.bytes_added,
            bytes_deleted: s.bytes_deleted,
        }
    }
}

#[derive(Debug, Serialize)]
struct DiffEntryView {
    path: String,
    kind: &'static str,
    old_kind: String,
    new_kind: String,
    old_size: u64,
    new_size: u64,
}

impl From<&WorkspaceDiffEntry> for DiffEntryView {
    fn from(e: &WorkspaceDiffEntry) -> Self {
        let kind =
            match WorkspaceDiffKind::try_from(e.kind).unwrap_or(WorkspaceDiffKind::Unspecified) {
                WorkspaceDiffKind::Added => "ADDED",
                WorkspaceDiffKind::Deleted => "DELETED",
                WorkspaceDiffKind::Modified => "MODIFIED",
                WorkspaceDiffKind::Unspecified => "UNSPECIFIED",
            };
        Self {
            path: e.path.clone(),
            kind,
            old_kind: e.old_kind.clone(),
            new_kind: e.new_kind.clone(),
            old_size: e.old_size,
            new_size: e.new_size,
        }
    }
}

#[derive(Debug, Serialize)]
struct DriftEntryView {
    path: String,
    reason: String,
}

impl From<&WorkspaceDriftEntry> for DriftEntryView {
    fn from(d: &WorkspaceDriftEntry) -> Self {
        Self {
            path: d.path.clone(),
            reason: d.reason.clone(),
        }
    }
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

#[derive(Debug, Serialize)]
struct DeleteBranchView {
    branch: String,
    deleted: bool,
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
        print_json(&DeleteBranchView {
            branch: resp.branch,
            deleted: true,
        })?;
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
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .sync_workspace_to_sandbox(SyncWorkspaceToSandboxRequest {
            sandbox_id: args.sandbox_id,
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
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .sync_workspace_from_sandbox(SyncWorkspaceFromSandboxRequest {
            sandbox_id: args.sandbox_id,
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
    let git_mode = match args.git_mode {
        GitMergeModeArg::None => WorkspaceGitMergeMode::None,
        GitMergeModeArg::WorkingTree => WorkspaceGitMergeMode::WorkingTree,
        GitMergeModeArg::NewBranch => {
            if args.git_branch.as_deref().unwrap_or("").is_empty() {
                bail!("--git-branch is required when --git-mode is new-branch");
            }
            WorkspaceGitMergeMode::NewBranch
        }
    };
    let drift_policy = match args.drift_policy {
        DriftPolicyArg::FailOnConflict => WorkspaceDriftPolicy::FailOnConflict,
        DriftPolicyArg::FailOnAny => WorkspaceDriftPolicy::FailOnAnyDrift,
        DriftPolicyArg::Force => WorkspaceDriftPolicy::ForceOverwrite,
    };

    let host_dir = resolve_host_path_string(&args.host_dir)?;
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

fn short_hex(hex: &str) -> &str {
    hex.get(..12).unwrap_or(hex)
}
