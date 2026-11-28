//! Warm baseline checkpoint CLI commands (`pumice checkpoint create|ls|rm`).

use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use pumice_proto::v1::{CreateCheckpointRequest, ListCheckpointsRequest, RemoveCheckpointRequest};
use serde::Serialize;

use crate::client::connect_uds;
use crate::commands::{CommandContext, parse_key_val};
use crate::output::{
    CheckpointView, CreateCheckpointView, print_checkpoint_table, print_checkpoint_tree, print_json,
};

#[derive(Debug, Args)]
pub struct CheckpointArgs {
    #[command(subcommand)]
    pub action: CheckpointAction,
}

#[derive(Debug, Subcommand)]
pub enum CheckpointAction {
    /// Capture a named warm baseline checkpoint (C0) from a READY sandbox.
    Create(CreateCheckpointArgs),
    /// List stored warm baseline checkpoints.
    Ls(ListCheckpointsArgs),
    /// Remove a stored checkpoint.
    Rm(RemoveCheckpointArgs),
}

#[derive(Debug, Args)]
pub struct CreateCheckpointArgs {
    /// Source sandbox ID (must be in READY state).
    pub sandbox_id: String,

    /// Optional checkpoint name.
    #[arg(long)]
    pub name: Option<String>,

    /// Checkpoint labels (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,
}

#[derive(Debug, Args)]
pub struct ListCheckpointsArgs {
    /// Filter checkpoints by source sandbox ID.
    #[arg(long)]
    pub sandbox: Option<String>,

    /// Filter checkpoints by direct parent checkpoint ID.
    #[arg(long)]
    pub parent: Option<String>,

    /// Filter checkpoints to the subtree rooted at (and including) this ancestor checkpoint ID.
    #[arg(long)]
    pub ancestor: Option<String>,

    /// Render checkpoints as a parent-child tree (`C0 -> C1 -> C2`).
    #[arg(long)]
    pub tree: bool,

    /// Filter checkpoints by label (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,
}

#[derive(Debug, Args)]
pub struct RemoveCheckpointArgs {
    /// Checkpoint ID to remove.
    pub checkpoint_id: String,

    /// Force removal of an active cached default baseline C0 (still blocked if live sandboxes reference it).
    #[arg(long)]
    pub force: bool,

    /// Recursively remove the checkpoint and all descendant checkpoints in its subtree.
    #[arg(short = 'r', long)]
    pub recursive: bool,
}

#[derive(Debug, Serialize)]
struct RemoveCheckpointView {
    checkpoint_id: String,
    removed: bool,
    removed_checkpoint_ids: Vec<String>,
}

pub async fn execute(ctx: &CommandContext, args: CheckpointArgs) -> Result<ExitCode> {
    match args.action {
        CheckpointAction::Create(a) => run_create(ctx, a).await,
        CheckpointAction::Ls(a) => run_ls(ctx, a).await,
        CheckpointAction::Rm(a) => run_rm(ctx, a).await,
    }
}

pub async fn run_create(ctx: &CommandContext, args: CreateCheckpointArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: args.sandbox_id,
            name: args.name.unwrap_or_default(),
            labels: args.labels.into_iter().collect(),
        })
        .await
        .context("CreateCheckpoint RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&CreateCheckpointView::from(&resp))?;
    } else if let Some(ref cp) = resp.checkpoint {
        println!(
            "Created checkpoint {} from {} ({} us)",
            cp.id, cp.source_sandbox_id, resp.checkpoint_us
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_ls(ctx: &CommandContext, args: ListCheckpointsArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let mut resp = client
        .list_checkpoints(ListCheckpointsRequest {
            label_selector: args.labels.into_iter().collect(),
            parent_checkpoint_id: args.parent.unwrap_or_default(),
            ancestor_checkpoint_id: args.ancestor.unwrap_or_default(),
        })
        .await
        .context("ListCheckpoints RPC failed")?
        .into_inner();

    if let Some(ref sandbox_id) = args.sandbox {
        resp.checkpoints
            .retain(|cp| cp.source_sandbox_id == *sandbox_id);
    }

    if ctx.json {
        let views: Vec<CheckpointView> =
            resp.checkpoints.iter().map(CheckpointView::from).collect();
        print_json(&serde_json::json!({ "checkpoints": views }))?;
    } else if args.tree {
        print_checkpoint_tree(&resp.checkpoints);
    } else {
        print_checkpoint_table(&resp.checkpoints);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_rm(ctx: &CommandContext, args: RemoveCheckpointArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: args.checkpoint_id,
            force: args.force,
            recursive: args.recursive,
        })
        .await
        .context("RemoveCheckpoint RPC failed")?
        .into_inner();

    let removed_ids = if resp.removed_checkpoint_ids.is_empty() {
        vec![resp.checkpoint_id.clone()]
    } else {
        resp.removed_checkpoint_ids
    };

    if ctx.json {
        print_json(&RemoveCheckpointView {
            checkpoint_id: resp.checkpoint_id,
            removed: true,
            removed_checkpoint_ids: removed_ids,
        })?;
    } else if removed_ids.len() > 1 {
        println!(
            "Removed {} checkpoints: {}",
            removed_ids.len(),
            removed_ids.join(", ")
        );
    } else {
        println!("Removed checkpoint {}", resp.checkpoint_id);
    }
    Ok(ExitCode::SUCCESS)
}
