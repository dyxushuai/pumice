//! Immutable anti-poisoning CoW cache base commands (`pumice cache ...`).

use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use pumice_proto::v1::{
    CacheBaseInfo, DeleteCacheBaseRequest, ListCacheBasesRequest, PromoteCacheBaseRequest,
};
use serde::Serialize;

use crate::client::connect_uds;
use crate::commands::CommandContext;
use crate::output::{format_byte_size, print_json};

#[derive(Debug, Args)]
pub struct CacheArgs {
    #[command(subcommand)]
    pub action: CacheAction,
}

#[derive(Debug, Subcommand)]
pub enum CacheAction {
    /// Promote a detached (or RO) persistent disk into an immutable `0o444` cache base.
    Promote(PromoteCacheArgs),
    /// List immutable `0o444` CoW cache base volumes.
    Ls,
    /// Delete an immutable `0o444` CoW cache base volume.
    Rm(RmCacheArgs),
}

#[derive(Debug, Args)]
pub struct PromoteCacheArgs {
    /// Source persistent disk identifier (`pumice disk ls`).
    pub source_disk_id: String,
    /// Destination cache base key (used with `pumice sandbox create --cache <KEY>`).
    pub cache_key: String,
}

#[derive(Debug, Args)]
pub struct RmCacheArgs {
    /// Cache base key to remove.
    pub cache_key: String,
}

#[derive(Debug, Clone, Serialize)]
struct CacheBaseView {
    key: String,
    digest_sha256: String,
    logical_bytes: u64,
    allocated_bytes: u64,
    block_size: u64,
}

impl From<&CacheBaseInfo> for CacheBaseView {
    fn from(info: &CacheBaseInfo) -> Self {
        Self {
            key: info.key.clone(),
            digest_sha256: info.digest_sha256.clone(),
            logical_bytes: info.logical_bytes,
            allocated_bytes: info.allocated_bytes,
            block_size: info.block_size,
        }
    }
}

pub async fn execute(ctx: &CommandContext, args: CacheArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    match args.action {
        CacheAction::Promote(a) => {
            let resp = client
                .promote_cache_base(PromoteCacheBaseRequest {
                    source_disk_id: a.source_disk_id,
                    cache_key: a.cache_key,
                })
                .await
                .context("PromoteCacheBase RPC failed")?
                .into_inner();
            let cache = resp
                .cache
                .context("PromoteCacheBase response omitted cache metadata")?;
            if ctx.json {
                print_json(&serde_json::json!({ "cache": CacheBaseView::from(&cache) }))?;
            } else {
                println!(
                    "Promoted cache base {} ({}, sha256:{})",
                    cache.key,
                    format_byte_size(cache.logical_bytes),
                    &cache.digest_sha256[..cache.digest_sha256.len().min(12)]
                );
            }
        }
        CacheAction::Ls => {
            let resp = client
                .list_cache_bases(ListCacheBasesRequest {})
                .await
                .context("ListCacheBases RPC failed")?
                .into_inner();
            if ctx.json {
                let views: Vec<CacheBaseView> =
                    resp.caches.iter().map(CacheBaseView::from).collect();
                print_json(&serde_json::json!({ "caches": views }))?;
            } else if resp.caches.is_empty() {
                println!("No cache base volumes found.");
            } else {
                println!("{:<24} {:<10} {:<10} SHA256", "KEY", "LOGICAL", "ALLOCATED");
                for c in &resp.caches {
                    println!(
                        "{:<24} {:<10} {:<10} {}",
                        c.key,
                        format_byte_size(c.logical_bytes),
                        format_byte_size(c.allocated_bytes),
                        c.digest_sha256
                    );
                }
            }
        }
        CacheAction::Rm(a) => {
            let resp = client
                .delete_cache_base(DeleteCacheBaseRequest {
                    cache_key: a.cache_key,
                })
                .await
                .context("DeleteCacheBase RPC failed")?
                .into_inner();
            if ctx.json {
                print_json(&serde_json::json!({
                    "cache_key": resp.cache_key,
                    "deleted": resp.deleted,
                }))?;
            } else {
                println!("Deleted cache base {}", resp.cache_key);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
