//! Persistent CoW workspace disk management commands (`pumice disk ...`).

use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use pumice_proto::v1::{
    CloneDiskRequest, CreateDiskRequest, DeleteDiskRequest, GetDiskRequest, ListDisksRequest,
    RollbackDiskRequest, SnapshotDiskRequest,
};
use serde::Serialize;

use crate::client::connect_uds;
use crate::commands::CommandContext;
use crate::output::{
    CloneDiskView, CreateDiskView, DiskView, RollbackDiskView, SnapshotDiskView,
    disk_clone_method_name, format_byte_size, print_disk_detail, print_disk_table, print_json,
};

#[derive(Debug, Args)]
pub struct DiskArgs {
    #[command(subcommand)]
    pub action: DiskAction,
}

#[derive(Debug, Subcommand)]
pub enum DiskAction {
    /// Create a new sparse CoW persistent disk.
    Create(CreateDiskArgs),
    /// List managed persistent disks.
    Ls,
    /// Inspect a single persistent disk and its snapshots.
    Get(GetDiskArgs),
    /// Delete an unattached persistent disk and all of its snapshots.
    Rm(RmDiskArgs),
    /// Capture a CoW snapshot of a persistent disk.
    Snapshot(SnapshotDiskArgs),
    /// Clone a persistent disk (optionally from a named snapshot) into a new disk.
    Clone(CloneDiskArgs),
    /// Roll back a persistent disk in place to one of its snapshots.
    Rollback(RollbackDiskArgs),
}

#[derive(Debug, Args)]
pub struct CreateDiskArgs {
    /// Persistent disk identifier.
    pub id: String,

    /// Disk logical size in bytes or with unit suffix (e.g. `512M`, `2G`, `1073741824`).
    #[arg(long, value_name = "BYTES|SIZE", value_parser = parse_byte_size)]
    pub size: u64,

    /// Optional disk label.
    #[arg(long)]
    pub label: Option<String>,
}

#[derive(Debug, Args)]
pub struct GetDiskArgs {
    /// Persistent disk identifier.
    pub id: String,
}

#[derive(Debug, Args)]
pub struct RmDiskArgs {
    /// Persistent disk identifier.
    pub id: String,
}

#[derive(Debug, Args)]
pub struct SnapshotDiskArgs {
    /// Persistent disk identifier.
    pub disk_id: String,

    /// Snapshot identifier to create.
    pub snapshot_id: String,
}

#[derive(Debug, Args)]
pub struct CloneDiskArgs {
    /// Source persistent disk identifier.
    pub source_disk_id: String,

    /// New destination disk identifier.
    pub new_disk_id: String,

    /// Optional snapshot ID on the source disk to clone from.
    #[arg(long)]
    pub snapshot: Option<String>,
}

#[derive(Debug, Args)]
pub struct RollbackDiskArgs {
    /// Persistent disk identifier.
    pub disk_id: String,

    /// Snapshot identifier to roll back to.
    pub snapshot_id: String,
}

#[derive(Debug, Serialize)]
struct DeleteDiskView {
    disk_id: String,
    deleted: bool,
}

pub async fn execute(ctx: &CommandContext, args: DiskArgs) -> Result<ExitCode> {
    match args.action {
        DiskAction::Create(a) => run_create(ctx, a).await,
        DiskAction::Ls => run_ls(ctx).await,
        DiskAction::Get(a) => run_get(ctx, a).await,
        DiskAction::Rm(a) => run_rm(ctx, a).await,
        DiskAction::Snapshot(a) => run_snapshot(ctx, a).await,
        DiskAction::Clone(a) => run_clone(ctx, a).await,
        DiskAction::Rollback(a) => run_rollback(ctx, a).await,
    }
}

async fn run_create(ctx: &CommandContext, args: CreateDiskArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .create_disk(CreateDiskRequest {
            id: args.id,
            size_bytes: args.size,
            label: args.label.unwrap_or_default(),
        })
        .await
        .context("CreateDisk RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&CreateDiskView::from(&resp))?;
    } else if let Some(ref disk) = resp.disk {
        println!(
            "Created disk {} (size: {}, allocated: {})",
            disk.id,
            format_byte_size(disk.logical_bytes),
            format_byte_size(disk.allocated_bytes)
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_ls(ctx: &CommandContext) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .list_disks(ListDisksRequest {})
        .await
        .context("ListDisks RPC failed")?
        .into_inner();

    if ctx.json {
        let views: Vec<DiskView> = resp.disks.iter().map(DiskView::from).collect();
        print_json(&serde_json::json!({ "disks": views }))?;
    } else {
        print_disk_table(&resp.disks);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_get(ctx: &CommandContext, args: GetDiskArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .get_disk(GetDiskRequest { disk_id: args.id })
        .await
        .context("GetDisk RPC failed")?
        .into_inner();

    let disk = resp.disk.context("daemon returned empty GetDiskResponse")?;
    if ctx.json {
        print_json(&DiskView::from(&disk))?;
    } else {
        print_disk_detail(&disk);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_rm(ctx: &CommandContext, args: RmDiskArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .delete_disk(DeleteDiskRequest { disk_id: args.id })
        .await
        .context("DeleteDisk RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&DeleteDiskView {
            disk_id: resp.disk_id,
            deleted: true,
        })?;
    } else {
        println!("Deleted disk {}", resp.disk_id);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_snapshot(ctx: &CommandContext, args: SnapshotDiskArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .snapshot_disk(SnapshotDiskRequest {
            disk_id: args.disk_id,
            snapshot_id: args.snapshot_id,
        })
        .await
        .context("SnapshotDisk RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&SnapshotDiskView::from(&resp))?;
    } else {
        println!(
            "Snapshotted disk {} -> {} (method: {}, logical: {}, allocated: {})",
            resp.disk_id,
            resp.snapshot_id,
            disk_clone_method_name(resp.clone_method),
            format_byte_size(resp.logical_bytes),
            format_byte_size(resp.allocated_bytes)
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_clone(ctx: &CommandContext, args: CloneDiskArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .clone_disk(CloneDiskRequest {
            source_disk_id: args.source_disk_id,
            source_snapshot_id: args.snapshot.unwrap_or_default(),
            new_disk_id: args.new_disk_id,
        })
        .await
        .context("CloneDisk RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&CloneDiskView::from(&resp))?;
    } else if let Some(ref disk) = resp.disk {
        println!(
            "Cloned disk {} (size: {}, method: {})",
            disk.id,
            format_byte_size(disk.logical_bytes),
            disk_clone_method_name(resp.clone_method)
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_rollback(ctx: &CommandContext, args: RollbackDiskArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .rollback_disk(RollbackDiskRequest {
            disk_id: args.disk_id,
            snapshot_id: args.snapshot_id,
        })
        .await
        .context("RollbackDisk RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&RollbackDiskView::from(&resp))?;
    } else if let Some(ref disk) = resp.disk {
        println!(
            "Rolled back disk {} (method: {})",
            disk.id,
            disk_clone_method_name(resp.clone_method)
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Parse a disk size from raw bytes or human unit suffixes (`K`/`KiB`, `M`/`MiB`, `G`/`GiB`,
/// `T`/`TiB`, `B`).
pub fn parse_byte_size(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("disk size cannot be empty");
    }

    let split_idx = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_part, suffix_part) = s.split_at(split_idx);
    if num_part.is_empty() {
        bail!(
            "invalid disk size '{raw}': expected integer followed by optional unit (B, K, M, G, T)"
        );
    }

    let base: u64 = num_part
        .parse()
        .with_context(|| format!("invalid disk size integer '{num_part}'"))?;

    let multiplier: u64 = match suffix_part.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1024,
        "M" | "MB" | "MIB" => 1024 * 1024,
        "G" | "GB" | "GIB" => 1024 * 1024 * 1024,
        "T" | "TB" | "TIB" => 1024 * 1024 * 1024 * 1024,
        other => bail!(
            "unknown disk size unit '{other}' in '{raw}' (supported: B, K/KB/KiB, M/MB/MiB, \
             G/GB/GiB, T/TB/TiB)"
        ),
    };

    let bytes = base
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow::anyhow!("disk size '{raw}' overflows u64"))?;
    if bytes == 0 {
        bail!("disk size must be greater than 0 bytes");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_raw_bytes_and_human_units() {
        assert_eq!(parse_byte_size("1048576").unwrap(), 1_048_576);
        assert_eq!(parse_byte_size("4096B").unwrap(), 4096);
        assert_eq!(parse_byte_size("64K").unwrap(), 64 * 1024);
        assert_eq!(parse_byte_size("512M").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_byte_size("512MiB").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_byte_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("1GiB").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("1T").unwrap(), 1024 * 1024 * 1024 * 1024);
    }

    #[test]
    fn rejects_invalid_and_zero_sizes() {
        let _ = parse_byte_size("").unwrap_err();
        let _ = parse_byte_size("0").unwrap_err();
        let _ = parse_byte_size("0M").unwrap_err();
        let _ = parse_byte_size("-512M").unwrap_err();
        let _ = parse_byte_size("512X").unwrap_err();
        let _ = parse_byte_size("999999999999999T").unwrap_err();
    }
}
