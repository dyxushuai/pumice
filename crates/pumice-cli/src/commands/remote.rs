//! Remote `pumiced` gateway profile management commands (`pumice remote ...`).

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::commands::CommandContext;
use crate::output::print_json;
use crate::profile::{ProfileConfig, REMOTE_SETUP_HINT, resolve_config_path};

#[derive(Debug, Args)]
pub struct RemoteArgs {
    #[command(subcommand)]
    pub action: RemoteAction,
}

#[derive(Debug, Subcommand)]
pub enum RemoteAction {
    /// Add or update a named remote `pumiced` gateway profile.
    Add(RemoteAddArgs),
    /// Set the active default remote profile.
    Use(RemoteUseArgs),
    /// List configured remote profiles (tokens are always redacted).
    #[command(visible_alias = "list")]
    Ls,
    /// Remove a named remote profile.
    #[command(visible_alias = "delete")]
    Rm(RemoteRmArgs),
}

#[derive(Debug, Args)]
pub struct RemoteAddArgs {
    /// Profile name (`[a-zA-Z0-9._-]`).
    pub name: String,

    /// Remote `pumiced` HTTP/HTTPS gateway URL (e.g. `https://kvm-host:8443`).
    #[arg(long)]
    pub url: String,

    /// Optional bearer token stored in the local profile file (`0600` permissions).
    #[arg(long)]
    pub token: Option<String>,

    /// Optional custom PEM root CA certificate path for `https://` verification.
    #[arg(long, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Mark this profile as the active default immediately.
    #[arg(long = "use")]
    pub set_active: bool,
}

#[derive(Debug, Args)]
pub struct RemoteUseArgs {
    /// Profile name to set as active.
    pub name: String,
}

#[derive(Debug, Args)]
pub struct RemoteRmArgs {
    /// Profile name to remove.
    pub name: String,
}

#[derive(Debug, Serialize)]
struct RemoteProfileView {
    name: String,
    url: String,
    active: bool,
    has_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_cert: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct RemoteListView {
    config_path: PathBuf,
    active_profile: Option<String>,
    profiles: Vec<RemoteProfileView>,
}

#[derive(Debug, Serialize)]
struct RemoteRemoveView {
    name: String,
    removed: bool,
    was_active: bool,
    config_path: PathBuf,
}

pub async fn execute(ctx: &CommandContext, args: RemoteArgs) -> Result<ExitCode> {
    match args.action {
        RemoteAction::Add(a) => run_add(ctx, a),
        RemoteAction::Use(a) => run_use(ctx, a),
        RemoteAction::Ls => run_ls(ctx),
        RemoteAction::Rm(a) => run_rm(ctx, a),
    }
}

fn run_add(ctx: &CommandContext, args: RemoteAddArgs) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    cfg.upsert_profile(
        &args.name,
        &args.url,
        args.token,
        args.ca_cert,
        args.set_active,
    )?;
    cfg.save_to_path(&config_path)?;

    let stored = &cfg.profiles[&args.name];
    let active = cfg.active_profile.as_deref() == Some(args.name.as_str());

    if ctx.json {
        let view = RemoteProfileView {
            name: args.name,
            url: stored.url.clone(),
            active,
            has_token: stored.token.is_some(),
            token: stored.token.as_ref().map(|_| "[REDACTED]"),
            ca_cert: stored.ca_cert.clone(),
        };
        print_json(&view)?;
    } else {
        let active_note = if active { " (active)" } else { "" };
        println!(
            "Saved remote profile `{}` -> {}{} [{}]",
            args.name,
            stored.url,
            active_note,
            config_path.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_use(ctx: &CommandContext, args: RemoteUseArgs) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    cfg.set_active(&args.name)?;
    cfg.save_to_path(&config_path)?;

    let stored = &cfg.profiles[&args.name];
    if ctx.json {
        let view = RemoteProfileView {
            name: args.name,
            url: stored.url.clone(),
            active: true,
            has_token: stored.token.is_some(),
            token: stored.token.as_ref().map(|_| "[REDACTED]"),
            ca_cert: stored.ca_cert.clone(),
        };
        print_json(&view)?;
    } else {
        println!(
            "Active remote profile set to `{}` ({})",
            args.name, stored.url
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_ls(ctx: &CommandContext) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let cfg = ProfileConfig::load_or_default_from_path(&config_path)?;

    if ctx.json {
        let profiles = cfg
            .profiles
            .iter()
            .map(|(name, profile)| RemoteProfileView {
                name: name.clone(),
                url: profile.url.clone(),
                active: cfg.active_profile.as_deref() == Some(name.as_str()),
                has_token: profile.token.is_some(),
                token: profile.token.as_ref().map(|_| "[REDACTED]"),
                ca_cert: profile.ca_cert.clone(),
            })
            .collect();
        print_json(&RemoteListView {
            config_path,
            active_profile: cfg.active_profile,
            profiles,
        })?;
        return Ok(ExitCode::SUCCESS);
    }

    if cfg.profiles.is_empty() {
        println!("No remote profiles configured.");
        println!("{REMOTE_SETUP_HINT}");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<6} {:<16} {:<32} {:<12} CA_CERT",
        "ACTIVE", "NAME", "URL", "TOKEN"
    );
    for (name, profile) in &cfg.profiles {
        let active = if cfg.active_profile.as_deref() == Some(name.as_str()) {
            "*"
        } else {
            "-"
        };
        let token_col = if profile.token.is_some() {
            "[REDACTED]"
        } else {
            "-"
        };
        let ca_col = profile
            .ca_cert
            .as_ref()
            .map_or_else(|| "-".to_owned(), |p| p.display().to_string());
        println!(
            "{active:<6} {name:<16} {:<32} {token_col:<12} {ca_col}",
            profile.url
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_rm(ctx: &CommandContext, args: RemoteRmArgs) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    let was_active = cfg.remove_profile(&args.name)?;
    cfg.save_to_path(&config_path)?;

    if ctx.json {
        print_json(&RemoteRemoveView {
            name: args.name,
            removed: true,
            was_active,
            config_path,
        })?;
    } else {
        println!("Removed remote profile `{}`", args.name);
    }
    Ok(ExitCode::SUCCESS)
}
