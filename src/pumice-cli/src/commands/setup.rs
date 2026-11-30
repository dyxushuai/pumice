//! Zero-friction base asset bootstrap and host readiness (`pumice setup`).

use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use clap::Args;
use pumice_cas::safe_tar::{ExtractLimits, extract_tar_file_no_symlinks};
use serde::Serialize;

use crate::client::resolve_assets_dir;
use crate::commands::CommandContext;
use crate::commands::daemon::ensure_daemon_running;
use crate::commands::doctor::{
    self, CheckResult, CheckStatus, DoctorArgs, DoctorReport, check_assets, compute_sha256_hex,
};
use crate::output::print_json;

const MAX_TARBALL_ENTRIES: usize = 4096;
const MAX_SINGLE_ASSET_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const ALLOWED_ASSET_FILES: &[&str] = &[
    "manifest.json",
    "vmlinux",
    "vmlinux.config",
    "rootfs.ext4",
    "rootfs.erofs",
];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Args)]
pub struct SetupArgs {
    /// Target offline assets directory (`vmlinux`, `rootfs.*`, `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Copy and verify assets from an existing local directory.
    #[arg(long, conflicts_with_all = ["from_tarball", "from_url"])]
    pub from_dir: Option<PathBuf>,

    /// Extract and verify assets from a local `.tar.gz` or `.tar` archive.
    #[arg(long, conflicts_with_all = ["from_dir", "from_url"])]
    pub from_tarball: Option<PathBuf>,

    /// Download and verify an HTTPS asset tarball (requires `--sha256`).
    #[arg(long, conflicts_with_all = ["from_dir", "from_tarball"])]
    pub from_url: Option<String>,

    /// Expected 64-hex SHA-256 digest for `--from-url` (required) or `--from-tarball`.
    #[arg(long)]
    pub sha256: Option<String>,

    /// Reinstall/overwrite assets even if `--assets-dir` already verifies clean.
    #[arg(long)]
    pub force: bool,

    /// Explicit path to the `pumice-vmm` binary for readiness checks.
    #[arg(long, env = "PUMICE_VMM_BIN")]
    pub vmm_bin: Option<PathBuf>,

    /// Path to KVM device node (override for testing).
    #[arg(long, env = "PUMICE_KVM_PATH", default_value = "/dev/kvm")]
    pub kvm_path: PathBuf,

    /// Start `pumiced` in the background if not already running.
    #[arg(long)]
    pub start_daemon: bool,
}

#[derive(Debug, Serialize)]
pub struct SetupReport {
    pub ok: bool,
    pub assets_dir: String,
    pub assets_action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub doctor: DoctorReport,
}

struct CleanupDir(Option<PathBuf>);

impl CleanupDir {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CleanupDir {
    fn drop(&mut self) {
        if let Some(ref path) = self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}

enum AssetSource {
    AlreadyReady,
    LocalDir { path: PathBuf, origin: String },
    Tarball { path: PathBuf, origin: String },
    RemoteUrl { url: String, sha256: String },
}

pub async fn execute(ctx: &CommandContext, args: SetupArgs) -> Result<ExitCode> {
    let report = run_setup(ctx, &args).await?;

    if ctx.json {
        print_json(&report)?;
    } else {
        print_human_setup_report(&report);
    }

    if report.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

async fn run_setup(ctx: &CommandContext, args: &SetupArgs) -> Result<SetupReport> {
    let assets_dir = resolve_assets_dir(args.assets_dir.as_deref());
    let expected_sha = match args.sha256.as_deref() {
        Some(raw) => Some(validate_sha256_hex(raw)?),
        None => None,
    };
    if args.from_url.is_none() && args.from_tarball.is_none() && expected_sha.is_some() {
        bail!("--sha256 requires --from-url or --from-tarball");
    }

    let source = resolve_asset_source(&assets_dir, args, expected_sha.as_deref())?;
    let mut scratch_guard: Option<CleanupDir> = None;

    let (assets_action, source_desc) = match source {
        AssetSource::AlreadyReady => ("already_ready", None),
        AssetSource::LocalDir { path, origin } => {
            install_from_asset_dir(&path, &assets_dir)?;
            ("installed", Some(origin))
        }
        AssetSource::Tarball { path, origin } => {
            if let Some(ref sha) = expected_sha {
                verify_file_sha256(&path, sha)?;
            }
            let extract_dir = unique_sibling_temp_dir(
                assets_dir.parent().unwrap_or_else(|| Path::new("/tmp")),
                "pumice-setup-extract",
            )?;
            scratch_guard = Some(CleanupDir::new(extract_dir.clone()));
            let limits = ExtractLimits {
                max_bytes: MAX_SINGLE_ASSET_BYTES,
                max_files: u32::try_from(MAX_TARBALL_ENTRIES).unwrap_or(u32::MAX),
            };
            extract_tar_file_no_symlinks(&path, &extract_dir, limits)?;
            let manifest_dir = locate_manifest_root(&extract_dir)?;
            install_from_asset_dir(&manifest_dir, &assets_dir)?;
            ("installed", Some(origin))
        }
        AssetSource::RemoteUrl { url, sha256 } => {
            let dl_dir = unique_sibling_temp_dir(
                assets_dir.parent().unwrap_or_else(|| Path::new("/tmp")),
                "pumice-setup-download",
            )?;
            scratch_guard = Some(CleanupDir::new(dl_dir.clone()));
            let archive_path = dl_dir.join("assets.tar.gz");
            download_https_tarball(&url, &archive_path)?;
            verify_file_sha256(&archive_path, &sha256)?;
            let extract_dir = dl_dir.join("extracted");
            let limits = ExtractLimits {
                max_bytes: MAX_SINGLE_ASSET_BYTES,
                max_files: u32::try_from(MAX_TARBALL_ENTRIES).unwrap_or(u32::MAX),
            };
            extract_tar_file_no_symlinks(&archive_path, &extract_dir, limits)?;
            let manifest_dir = locate_manifest_root(&extract_dir)?;
            install_from_asset_dir(&manifest_dir, &assets_dir)?;
            ("installed", Some(url))
        }
    };
    drop(scratch_guard);

    if args.start_daemon {
        ensure_daemon_running(&ctx.socket_path, Some(&assets_dir), None)
            .await
            .context("failed starting pumiced during setup")?;
    }

    let doctor_args = DoctorArgs {
        assets_dir: Some(assets_dir.clone()),
        vmm_bin: args.vmm_bin.clone(),
        kvm_path: args.kvm_path.clone(),
    };
    let doctor_report = doctor::run_diagnostics(&ctx.socket_path, &doctor_args).await;

    Ok(SetupReport {
        ok: doctor_report.ok,
        assets_dir: assets_dir.display().to_string(),
        assets_action,
        source: source_desc,
        doctor: doctor_report,
    })
}

fn resolve_asset_source(
    assets_dir: &Path,
    args: &SetupArgs,
    expected_sha: Option<&str>,
) -> Result<AssetSource> {
    if let Some(ref dir) = args.from_dir {
        if !dir.is_dir() {
            bail!("--from-dir path is not a directory: {}", dir.display());
        }
        return Ok(AssetSource::LocalDir {
            path: dir.clone(),
            origin: dir.display().to_string(),
        });
    }

    if let Some(ref tarball) = args.from_tarball {
        if !tarball.is_file() {
            bail!(
                "--from-tarball path is not a regular file: {}",
                tarball.display()
            );
        }
        return Ok(AssetSource::Tarball {
            path: tarball.clone(),
            origin: tarball.display().to_string(),
        });
    }

    if let Some(ref url) = args.from_url {
        if !url.starts_with("https://") {
            bail!("--from-url must use https:// (got '{url}')");
        }
        let Some(sha256) = expected_sha else {
            bail!("--from-url requires --sha256 <64-hex-digest> for fail-closed verification");
        };
        return Ok(AssetSource::RemoteUrl {
            url: url.clone(),
            sha256: sha256.to_string(),
        });
    }

    let existing = check_assets(assets_dir);
    let existing_ok = existing.iter().all(|c| c.status != CheckStatus::Fail);
    if existing_ok && !args.force {
        return Ok(AssetSource::AlreadyReady);
    }

    if let Some(bundled_dir) = find_bundled_assets_dir() {
        return Ok(AssetSource::LocalDir {
            origin: bundled_dir.display().to_string(),
            path: bundled_dir,
        });
    }

    bail!(
        "no verified assets found at {} and no source specified; pass --from-dir <DIR>, \
         --from-tarball <TAR.GZ>, --from-url <HTTPS_URL> --sha256 <HEX>, or build locally via \
         `bash tools/pumice-assets/build-assets.sh --rootfs-fs both`",
        assets_dir.display()
    )
}

fn find_bundled_assets_dir() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let bin_dir = exe.parent()?;
    let prefix = bin_dir.parent()?;
    let candidate = prefix
        .join("share")
        .join("pumice")
        .join("assets")
        .join("default");
    if candidate.join("manifest.json").is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn validate_sha256_hex(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid --sha256 digest '{raw}': expected 64 hexadecimal characters");
    }
    Ok(trimmed)
}

fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<()> {
    let actual = compute_sha256_hex(path)?;
    if !actual.eq_ignore_ascii_case(expected_hex) {
        bail!(
            "SHA-256 mismatch for {}: actual {actual} != expected {expected_hex}",
            path.display()
        );
    }
    Ok(())
}

fn download_https_tarball(url: &str, dest_path: &Path) -> Result<()> {
    let status = Command::new("curl")
        .args(["-fsSL", "--proto", "=https", "--tlsv1.2", "-o"])
        .arg(dest_path)
        .arg(url)
        .status()
        .context("failed invoking curl to fetch asset archive")?;
    if !status.success() {
        bail!("curl download from {url} failed with status {status}");
    }
    Ok(())
}

fn locate_manifest_root(extract_dir: &Path) -> Result<PathBuf> {
    if extract_dir.join("manifest.json").is_file() {
        return Ok(extract_dir.to_path_buf());
    }
    let direct_assets = extract_dir.join("assets");
    if direct_assets.join("manifest.json").is_file() {
        return Ok(direct_assets);
    }

    let mut subdirs = Vec::new();
    for entry in fs::read_dir(extract_dir)
        .with_context(|| format!("failed reading extracted dir {}", extract_dir.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            subdirs.push(entry.path());
        }
    }
    if subdirs.len() == 1 {
        let top = &subdirs[0];
        if top.join("manifest.json").is_file() {
            return Ok(top.clone());
        }
        let nested_assets = top.join("assets");
        if nested_assets.join("manifest.json").is_file() {
            return Ok(nested_assets);
        }
    }

    bail!(
        "extracted archive does not contain manifest.json (expected at root, assets/, or <bundle>/assets/)"
    )
}

fn install_from_asset_dir(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    let parent = dst_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating parent dir {}", parent.display()))?;

    let staging = unique_sibling_temp_dir(parent, "pumice-assets-staging")?;
    let mut staging_guard = CleanupDir::new(staging.clone());

    let mut copied_any = false;
    for name in ALLOWED_ASSET_FILES {
        let src_file = src_dir.join(name);
        let Ok(meta) = fs::symlink_metadata(&src_file) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            bail!(
                "source asset must be a regular non-symlink file: {}",
                src_file.display()
            );
        }
        let dst_file = staging.join(name);
        fs::copy(&src_file, &dst_file).with_context(|| {
            format!(
                "failed copying asset {} -> {}",
                src_file.display(),
                dst_file.display()
            )
        })?;
        fs::set_permissions(&dst_file, fs::Permissions::from_mode(0o644)).ok();
        copied_any = true;
    }

    if !copied_any {
        bail!("no Pumice asset files found under {}", src_dir.display());
    }

    let checks = check_assets(&staging);
    let failures: Vec<&CheckResult> = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .collect();
    if !failures.is_empty() {
        let summary = failures
            .iter()
            .map(|c| format!("{}: {}", c.name, c.message))
            .collect::<Vec<_>>()
            .join("; ");
        bail!("staged assets failed verification: {summary}");
    }

    promote_staging_dir(&staging, dst_dir)?;
    staging_guard.disarm();
    Ok(())
}

fn promote_staging_dir(staging: &Path, target: &Path) -> Result<()> {
    if !target.exists() {
        fs::rename(staging, target).with_context(|| {
            format!(
                "failed promoting {} -> {}",
                staging.display(),
                target.display()
            )
        })?;
        return Ok(());
    }

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backup = unique_sibling_path(parent, "pumice-assets-backup");
    fs::rename(target, &backup).with_context(|| {
        format!(
            "failed moving previous assets {} -> {}",
            target.display(),
            backup.display()
        )
    })?;

    if let Err(err) = fs::rename(staging, target) {
        let _ = fs::rename(&backup, target);
        return Err(err)
            .with_context(|| format!("failed promoting staged assets into {}", target.display()));
    }

    let _ = fs::remove_dir_all(&backup);
    Ok(())
}

fn unique_sibling_path(parent: &Path, prefix: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{prefix}-{}-{seq}", std::process::id()))
}

fn unique_sibling_temp_dir(parent: &Path, prefix: &str) -> Result<PathBuf> {
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating parent directory {}", parent.display()))?;
    for _ in 0..16 {
        let path = unique_sibling_path(parent, prefix);
        match fs::create_dir(&path) {
            Ok(()) => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).ok();
                return Ok(path);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed creating temporary directory {}", path.display())
                });
            }
        }
    }
    bail!(
        "failed creating unique temporary directory under {}",
        parent.display()
    )
}

fn print_human_setup_report(report: &SetupReport) {
    println!("Assets:   {} ({})", report.assets_dir, report.assets_action);
    if let Some(ref src) = report.source {
        println!("Source:   {src}");
    }
    println!();
    doctor::print_human_report(&report.doctor);
    if report.ok {
        println!("\nNext:");
        println!("  pumice daemon start");
        println!("  pumice sandbox create --name demo");
    }
}
