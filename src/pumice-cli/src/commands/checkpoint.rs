//! Warm baseline checkpoint CLI commands (`pumice checkpoint create|ls|rm`).

use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use pumice_proto::v1::{CreateCheckpointRequest, ListCheckpointsRequest, RemoveCheckpointRequest};
use serde::Serialize;

use crate::client::connect_uds;
use crate::commands::{CommandContext, parse_key_val};
use crate::output::{CheckpointView, CreateCheckpointView, print_checkpoint_table, print_json};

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

    /// Filter checkpoints by label (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,
}

#[derive(Debug, Args)]
pub struct RemoveCheckpointArgs {
    /// Checkpoint ID to remove.
    pub checkpoint_id: String,

    /// Force removal (if supported by daemon).
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Serialize)]
struct RemoveCheckpointView {
    checkpoint_id: String,
    removed: bool,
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
        })
        .await
        .context("RemoveCheckpoint RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&RemoveCheckpointView {
            checkpoint_id: resp.checkpoint_id,
            removed: true,
        })?;
    } else {
        println!("Removed checkpoint {}", resp.checkpoint_id);
    }
    Ok(ExitCode::SUCCESS)
}
