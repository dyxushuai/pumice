//! Offline OCI image builder: converts flattened OCI layers into a 2 MiB-aligned read-only DAX
//! `ext4` image with static `pumice-agent`, baked `ENV`/`PATH`/`WORKDIR`, and `manifest.json`.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::client::resolve_assets_dir;
use crate::oci::{
    FlattenStats, OciImageConfig, apply_deferred_dir_modes, flatten_oci_source,
    make_tree_owner_writable, remove_path_if_exists, resolve_in_rootfs,
};

/// Mandatory 2 MiB alignment for `virtio-pmem` RO DAX rootfs images.
pub const PMEM_ALIGNMENT_BYTES: u64 = 2 * 1024 * 1024;
/// Mandatory 4 KiB ext4 block size for x86_64 `FS_DAX`.
pub const EXT4_BLOCK_SIZE: u32 = 4096;
/// Minimum rootfs image size (64 MiB).
pub const MIN_ROOTFS_BYTES: u64 = 64 * 1024 * 1024;
/// Default kernel command line for RO DAX `pmem0` boot into static `pumice-agent`.
pub const DEFAULT_KERNEL_CMDLINE: &str = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 \
                                          ro rootflags=dax init=/sbin/pumice-agent quiet \
                                          cryptomgr.notests=1";

/// Options for offline OCI image import.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub source: String,
    pub name: String,
    pub images_dir: PathBuf,
    pub default_assets_dir: PathBuf,
    pub agent_bin: Option<PathBuf>,
    pub kernel_path: Option<PathBuf>,
    pub size_mib: Option<u64>,
    pub force: bool,
}

/// Persisted `image_config` block inside `manifest.json` (read by `pumiced` and `pumice image`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageConfigManifest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub source_ref: Option<String>,
    #[serde(default)]
    pub oci_digest: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
}

/// Summary returned after importing an OCI image.
#[derive(Debug, Clone, Serialize)]
pub struct ImportedImageSummary {
    pub name: String,
    pub image_dir: String,
    pub asset_version: String,
    pub source_ref: String,
    pub oci_digest: String,
    pub rootfs_size_bytes: u64,
    pub rootfs_sha256: String,
    pub kernel_sha256: String,
    pub working_dir: Option<String>,
    pub env_count: usize,
    pub layers: FlattenStats,
    pub warm_checkpoint_id: Option<String>,
}

/// Summary row for `pumice image ls`.
#[derive(Debug, Clone, Serialize)]
pub struct ImageListEntry {
    pub name: String,
    pub asset_version: String,
    pub source_ref: Option<String>,
    pub oci_digest: Option<String>,
    pub rootfs_size_bytes: u64,
    pub working_dir: Option<String>,
    pub image_dir: String,
}

/// Full inspection payload for `pumice image inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct ImageInspectView {
    pub name: String,
    pub image_dir: String,
    pub asset_version: String,
    pub kernel_cmdline: String,
    pub rootfs_size_bytes: u64,
    pub rootfs_sha256: String,
    pub kernel_sha256: String,
    pub image_config: ImageConfigManifest,
}

#[derive(Debug, Deserialize)]
struct StoredManifest {
    #[serde(default)]
    asset_version: Option<String>,
    #[serde(default)]
    kernel_cmdline: Option<String>,
    #[serde(default)]
    image_config: Option<ImageConfigManifest>,
    #[serde(default)]
    assets: Option<StoredManifestAssets>,
    #[serde(default)]
    sha256: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct StoredManifestAssets {
    #[serde(default)]
    vmlinux: Option<StoredManifestFile>,
    #[serde(default)]
    rootfs: Option<StoredManifestFile>,
}

#[derive(Debug, Deserialize)]
struct StoredManifestFile {
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    sha256: Option<String>,
}

/// Resolve the local imported images directory:
/// explicit -> `$PUMICE_IMAGES_DIR` -> `$XDG_DATA_HOME/pumice/images`
/// -> `$HOME/.local/share/pumice/images`.
#[must_use]
pub fn resolve_images_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(from_env) = env::var("PUMICE_IMAGES_DIR")
        && !from_env.is_empty()
    {
        return PathBuf::from(from_env);
    }
    if let Ok(xdg_data) = env::var("XDG_DATA_HOME")
        && !xdg_data.is_empty()
    {
        return PathBuf::from(xdg_data).join("pumice").join("images");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("pumice")
            .join("images");
    }
    PathBuf::from(".local/share/pumice/images")
}

/// Validate a local imported image name (safe single path component).
pub fn validate_image_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        bail!("image name must be 1..=128 characters, got '{name}'");
    }
    if name == "." || name == ".." || name == "default" {
        bail!("image name '{name}' is reserved");
    }
    if name.starts_with('.') || name.starts_with('-') {
        bail!("image name '{name}' must not start with '.' or '-'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("image name '{name}' may only contain ASCII letters, digits, '.', '_', or '-'");
    }
    Ok(())
}

/// Derive a safe image name from an OCI reference or archive path.
#[must_use]
pub fn derive_image_name(source: &str) -> String {
    let trimmed = source
        .strip_prefix("docker:")
        .or_else(|| source.strip_prefix("podman:"))
        .unwrap_or(source)
        .trim_end_matches('/');

    let base = if Path::new(trimmed).exists() {
        Path::new(trimmed)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image")
            .trim_end_matches(".tar.gz")
            .trim_end_matches(".tgz")
            .trim_end_matches(".tar")
    } else {
        trimmed.rsplit('/').next().unwrap_or(trimmed)
    };

    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let cleaned = out.trim_matches(['.', '-']).to_string();
    if cleaned.is_empty() || cleaned == "default" {
        "imported-image".to_string()
    } else {
        cleaned.chars().take(128).collect()
    }
}

/// Resolve an image identifier (`"default"`, local image name, or path) to an assets directory.
pub fn resolve_image_to_assets_dir(
    image: &str,
    images_dir: Option<&Path>,
    default_assets_dir: Option<&Path>,
) -> Result<PathBuf> {
    if image == "default" {
        return Ok(resolve_assets_dir(default_assets_dir));
    }
    validate_image_name(image)?;
    let dir = resolve_images_dir(images_dir).join(image);
    if !dir.join("manifest.json").is_file() {
        bail!(
            "imported image '{image}' not found in {} (run `pumice image ls`)",
            resolve_images_dir(images_dir).display()
        );
    }
    Ok(dir)
}

/// Import an OCI/Docker image offline into `<images_dir>/<name>`.
pub fn import_oci_image(opts: &ImportOptions) -> Result<ImportedImageSummary> {
    validate_image_name(&opts.name)?;
    fs::create_dir_all(&opts.images_dir)
        .with_context(|| format!("failed to create images dir {}", opts.images_dir.display()))?;

    let final_dir = opts.images_dir.join(&opts.name);
    if final_dir.exists() && !opts.force {
        bail!(
            "image '{}' already exists at {} (pass --force to overwrite)",
            opts.name,
            final_dir.display()
        );
    }

    let agent_bin = resolve_agent_bin(opts.agent_bin.as_deref())?;
    let kernel_src = resolve_kernel_path(opts.kernel_path.as_deref(), &opts.default_assets_dir)?;
    let mke2fs_bin = find_ext4_tool("mke2fs")
        .or_else(|| find_ext4_tool("mkfs.ext4"))
        .ok_or_else(|| anyhow!("missing `mke2fs` / `mkfs.ext4` (install e2fsprogs)"))?;
    let e2fsck_bin =
        find_ext4_tool("e2fsck").ok_or_else(|| anyhow!("missing `e2fsck` (install e2fsprogs)"))?;

    let staging_parent = opts.images_dir.join(format!(
        ".importing-{}-{}-{}",
        opts.name,
        std::process::id(),
        now_unix_millis()
    ));
    fs::create_dir_all(&staging_parent)?;
    let _cleanup = StagingGuard::new(staging_parent.clone());

    let rootfs_dir = staging_parent.join("rootfs");
    let work_dir = staging_parent.join("work");
    let out_dir = staging_parent.join("out");
    fs::create_dir_all(&out_dir)?;

    let outcome = flatten_oci_source(&opts.source, &rootfs_dir, &work_dir)?;
    inject_pumice_runtime(&rootfs_dir, &agent_bin, &outcome.config, &opts.name)?;
    apply_deferred_dir_modes(&rootfs_dir, &outcome.dir_modes);

    let rootfs_img = out_dir.join("rootfs.ext4");
    let rootfs_size_bytes = build_aligned_ext4(
        &rootfs_dir,
        &rootfs_img,
        opts.size_mib,
        &mke2fs_bin,
        &e2fsck_bin,
    )?;

    let out_kernel = out_dir.join("vmlinux");
    if fs::hard_link(&kernel_src, &out_kernel).is_err() {
        fs::copy(&kernel_src, &out_kernel).with_context(|| {
            format!(
                "failed to copy kernel {} -> {}",
                kernel_src.display(),
                out_kernel.display()
            )
        })?;
    }

    let kernel_size = fs::metadata(&out_kernel)?.len();
    let kernel_sha256 = compute_sha256_hex(&out_kernel)?;
    let rootfs_sha256 = compute_sha256_hex(&rootfs_img)?;

    let short_digest = outcome
        .config
        .oci_digest
        .strip_prefix("sha256:")
        .unwrap_or(&outcome.config.oci_digest)
        .chars()
        .take(12)
        .collect::<String>();
    let asset_version = format!("oci-{}-{short_digest}", opts.name);

    let image_config = ImageConfigManifest {
        name: Some(opts.name.clone()),
        source_ref: Some(outcome.config.source_ref.clone()),
        oci_digest: Some(outcome.config.oci_digest.clone()),
        env: outcome.config.env.clone(),
        working_dir: outcome.config.working_dir.clone(),
        entrypoint: outcome.config.entrypoint.clone(),
        cmd: outcome.config.cmd.clone(),
    };

    let manifest_json = serde_json::json!({
        "schema_version": 1,
        "asset_version": asset_version,
        "arch": std::env::consts::ARCH,
        "kernel_cmdline": DEFAULT_KERNEL_CMDLINE,
        "pmem_alignment_bytes": PMEM_ALIGNMENT_BYTES,
        "agent_embedded": true,
        "init_mode": "agent",
        "built_at_unix_ms": now_unix_millis(),
        "image_config": image_config,
        "assets": {
            "vmlinux": {
                "filename": "vmlinux",
                "size_bytes": kernel_size,
                "sha256": kernel_sha256
            },
            "rootfs": {
                "filename": "rootfs.ext4",
                "size_bytes": rootfs_size_bytes,
                "block_size": EXT4_BLOCK_SIZE,
                "aligned_2mib": true,
                "sha256": rootfs_sha256
            }
        },
        "sha256": {
            "vmlinux": kernel_sha256,
            "rootfs.ext4": rootfs_sha256
        }
    });
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest_json)?,
    )?;

    let backup_dir = if final_dir.exists() {
        let backup = staging_parent.join("backup");
        fs::rename(&final_dir, &backup).with_context(|| {
            format!(
                "failed to stage existing image directory {} for replacement",
                final_dir.display()
            )
        })?;
        Some(backup)
    } else {
        None
    };
    if let Err(err) = fs::rename(&out_dir, &final_dir) {
        if let Some(backup) = backup_dir {
            let _ = fs::rename(&backup, &final_dir);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to install image directory {} -> {}",
                out_dir.display(),
                final_dir.display()
            )
        });
    }

    let canonical_dir = fs::canonicalize(&final_dir).unwrap_or(final_dir);
    Ok(ImportedImageSummary {
        name: opts.name.clone(),
        image_dir: canonical_dir.display().to_string(),
        asset_version,
        source_ref: outcome.config.source_ref,
        oci_digest: outcome.config.oci_digest,
        rootfs_size_bytes,
        rootfs_sha256,
        kernel_sha256,
        working_dir: outcome.config.working_dir,
        env_count: outcome.config.env.len(),
        layers: outcome.stats,
        warm_checkpoint_id: None,
    })
}

/// List all imported images under `images_dir`.
pub fn list_images(images_dir: &Path) -> Result<Vec<ImageListEntry>> {
    if !images_dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for item in fs::read_dir(images_dir)? {
        let item = item?;
        let path = item.path();
        let Some(name) = item.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with('.') || !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        let Ok(raw) = fs::read(&manifest_path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<StoredManifest>(&raw) else {
            continue;
        };
        let cfg = manifest.image_config.unwrap_or_default();
        let rootfs_size_bytes = manifest
            .assets
            .as_ref()
            .and_then(|a| a.rootfs.as_ref())
            .and_then(|r| r.size_bytes)
            .or_else(|| fs::metadata(path.join("rootfs.ext4")).ok().map(|m| m.len()))
            .unwrap_or(0);
        entries.push(ImageListEntry {
            name,
            asset_version: manifest.asset_version.unwrap_or_else(|| "unknown".into()),
            source_ref: cfg.source_ref,
            oci_digest: cfg.oci_digest,
            rootfs_size_bytes,
            working_dir: cfg.working_dir,
            image_dir: path.display().to_string(),
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Inspect a single imported image by name.
pub fn inspect_image(images_dir: &Path, name: &str) -> Result<ImageInspectView> {
    validate_image_name(name)?;
    let dir = images_dir.join(name);
    let manifest_path = dir.join("manifest.json");
    let raw = fs::read(&manifest_path)
        .with_context(|| format!("image '{name}' not found at {}", dir.display()))?;
    let manifest: StoredManifest = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

    let rootfs_size_bytes = manifest
        .assets
        .as_ref()
        .and_then(|a| a.rootfs.as_ref())
        .and_then(|r| r.size_bytes)
        .unwrap_or(0);
    let rootfs_sha256 = manifest
        .assets
        .as_ref()
        .and_then(|a| a.rootfs.as_ref())
        .and_then(|r| r.sha256.clone())
        .or_else(|| manifest.sha256.get("rootfs.ext4").cloned())
        .unwrap_or_default();
    let kernel_sha256 = manifest
        .assets
        .as_ref()
        .and_then(|a| a.vmlinux.as_ref())
        .and_then(|v| v.sha256.clone())
        .or_else(|| manifest.sha256.get("vmlinux").cloned())
        .unwrap_or_default();

    Ok(ImageInspectView {
        name: name.to_string(),
        image_dir: dir.display().to_string(),
        asset_version: manifest.asset_version.unwrap_or_else(|| "unknown".into()),
        kernel_cmdline: manifest
            .kernel_cmdline
            .unwrap_or_else(|| DEFAULT_KERNEL_CMDLINE.into()),
        rootfs_size_bytes,
        rootfs_sha256,
        kernel_sha256,
        image_config: manifest.image_config.unwrap_or_default(),
    })
}

/// Remove an imported image directory.
pub fn remove_image(images_dir: &Path, name: &str) -> Result<PathBuf> {
    validate_image_name(name)?;
    let dir = images_dir.join(name);
    if !dir.exists() {
        bail!("image '{name}' not found at {}", dir.display());
    }
    fs::remove_dir_all(&dir)
        .with_context(|| format!("failed to remove image directory {}", dir.display()))?;
    Ok(dir)
}

fn inject_pumice_runtime(
    rootfs: &Path,
    agent_bin: &Path,
    config: &OciImageConfig,
    image_name: &str,
) -> Result<()> {
    for rel in [
        "dev",
        "dev/pts",
        "proc",
        "sys",
        "tmp",
        "run",
        "mnt/rw",
        "mnt/merged",
        "workspace",
        "root",
        "etc",
        "etc/pumice",
        "sbin",
    ] {
        let dir = resolve_in_rootfs(rootfs, Path::new(rel), true)?;
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }

    let tmp_dir = resolve_in_rootfs(rootfs, Path::new("tmp"), true)?;
    let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o1777));

    if let Some(ref wd) = config.working_dir {
        let wd_rel = wd.trim_start_matches('/');
        if !wd_rel.is_empty() {
            let wd_path = resolve_in_rootfs(rootfs, Path::new(wd_rel), true)?;
            if !wd_path.is_dir() {
                fs::create_dir_all(&wd_path)?;
            }
        }
    }

    let etc_dir = resolve_in_rootfs(rootfs, Path::new("etc"), true)?;
    let hostname_path = etc_dir.join("hostname");
    // Use `symlink_metadata` (not `.exists()`) so a dangling symlink inside the OCI image cannot
    // redirect writes onto the host filesystem.
    if fs::symlink_metadata(&hostname_path).is_err() {
        fs::write(&hostname_path, b"pumice\n")?;
    }
    let hosts_path = etc_dir.join("hosts");
    if fs::symlink_metadata(&hosts_path).is_err() {
        fs::write(
            &hosts_path,
            b"127.0.0.1 localhost pumice\n::1 localhost pumice\n",
        )?;
    }

    let sbin_dir = resolve_in_rootfs(rootfs, Path::new("sbin"), true)?;
    let agent_dst = sbin_dir.join("pumice-agent");
    remove_path_if_exists(&agent_dst)?;
    fs::copy(agent_bin, &agent_dst).with_context(|| {
        format!(
            "failed to install pumice-agent from {} to {}",
            agent_bin.display(),
            agent_dst.display()
        )
    })?;
    fs::set_permissions(&agent_dst, fs::Permissions::from_mode(0o755))?;

    let init_link = sbin_dir.join("init");
    if fs::symlink_metadata(&init_link).is_err() {
        symlink("/sbin/pumice-agent", &init_link)?;
    }

    // Bake OCI metadata for PID 1 (`pumice-agent`) and introspection.
    let pumice_etc = resolve_in_rootfs(rootfs, Path::new("etc/pumice"), true)?;
    let mut env_bytes = Vec::new();
    for (k, v) in &config.env {
        env_bytes.extend_from_slice(k.as_bytes());
        env_bytes.push(b'=');
        env_bytes.extend_from_slice(v.as_bytes());
        env_bytes.push(0);
    }
    let env_path = pumice_etc.join("env");
    remove_path_if_exists(&env_path)?;
    fs::write(&env_path, &env_bytes)?;

    if let Some(ref wd) = config.working_dir {
        let wd_file = pumice_etc.join("workdir");
        remove_path_if_exists(&wd_file)?;
        fs::write(&wd_file, format!("{wd}\n"))?;
    }

    let cfg_manifest = ImageConfigManifest {
        name: Some(image_name.to_string()),
        source_ref: Some(config.source_ref.clone()),
        oci_digest: Some(config.oci_digest.clone()),
        env: config.env.clone(),
        working_dir: config.working_dir.clone(),
        entrypoint: config.entrypoint.clone(),
        cmd: config.cmd.clone(),
    };
    let cfg_path = pumice_etc.join("image-config.json");
    remove_path_if_exists(&cfg_path)?;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_manifest)?)?;

    Ok(())
}

fn build_aligned_ext4(
    rootfs_dir: &Path,
    out_img: &Path,
    explicit_size_mib: Option<u64>,
    mke2fs_bin: &Path,
    e2fsck_bin: &Path,
) -> Result<u64> {
    let (content_bytes, entry_count) = compute_dir_stats(rootfs_dir)?;
    let required_inodes = entry_count
        .saturating_add(entry_count / 4)
        .saturating_add(1024);
    let inode_table_bytes = required_inodes.saturating_mul(512);
    let auto_bytes = content_bytes
        .saturating_add(content_bytes / 3)
        .saturating_add(inode_table_bytes)
        .saturating_add(32 * 1024 * 1024)
        .max(MIN_ROOTFS_BYTES);

    let requested_bytes = if let Some(mib) = explicit_size_mib {
        let bytes = mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("--size-mib overflow"))?;
        if bytes < auto_bytes {
            bail!(
                "--size-mib ({mib} MiB) is smaller than estimated ext4 image requirement ({} MiB)",
                auto_bytes.div_ceil(1024 * 1024)
            );
        }
        bytes
    } else {
        auto_bytes
    };

    let aligned_bytes = align_up(requested_bytes, PMEM_ALIGNMENT_BYTES);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_img)
        .with_context(|| format!("failed to create {}", out_img.display()))?;
    file.set_len(aligned_bytes)?;
    drop(file);

    let mut cmd = Command::new(mke2fs_bin);
    if mke2fs_bin
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "mke2fs")
    {
        cmd.args(["-t", "ext4"]);
    }
    cmd.args([
        "-q",
        "-F",
        "-b",
        &EXT4_BLOCK_SIZE.to_string(),
        "-L",
        "pumice-rootfs",
        "-O",
        "^has_journal",
    ]);
    // Default `mke2fs` allocates ~1 inode per 16 KiB, which exhausts inodes on small-file-dense
    // Python/Node/SWE-bench images unless `-N` is explicitly raised.
    let default_inodes = aligned_bytes / 16_384;
    if required_inodes > default_inodes {
        cmd.args(["-N", &required_inodes.to_string()]);
    }
    let output = cmd
        .arg("-d")
        .arg(rootfs_dir)
        .arg(out_img)
        .output()
        .with_context(|| format!("failed to execute {}", mke2fs_bin.display()))?;
    if !output.status.success() {
        bail!(
            "`{}` failed ({}): {}",
            mke2fs_bin.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let fsck = Command::new(e2fsck_bin)
        .args(["-fn"])
        .arg(out_img)
        .output()
        .with_context(|| format!("failed to execute {}", e2fsck_bin.display()))?;
    if !fsck.status.success() {
        bail!(
            "`e2fsck -fn` failed on generated rootfs ({}): {}",
            fsck.status,
            String::from_utf8_lossy(&fsck.stderr).trim()
        );
    }

    let actual_len = fs::metadata(out_img)?.len();
    if actual_len == 0 || !actual_len.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        bail!(
            "generated rootfs.ext4 size ({actual_len} bytes) is not a positive multiple of 2 MiB"
        );
    }
    Ok(actual_len)
}

fn compute_dir_stats(root: &Path) -> Result<(u64, u64)> {
    let mut total_bytes = 0u64;
    let mut entry_count = 1u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        total_bytes = total_bytes.saturating_add(4096);
        for entry_res in fs::read_dir(&dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            entry_count = entry_count.saturating_add(1);
            if meta.is_dir() {
                stack.push(path);
            } else {
                // Account for 4 KiB block rounding + inode/extent overhead.
                total_bytes = total_bytes.saturating_add(align_up(meta.len().max(1), 4096) + 512);
            }
        }
    }
    Ok((total_bytes, entry_count))
}

const fn align_up(value: u64, alignment: u64) -> u64 {
    value.div_ceil(alignment).saturating_mul(alignment)
}

/// Resolve the static `pumice-agent` binary path.
pub fn resolve_agent_bin(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if is_executable_file(p) {
            return Ok(p.to_path_buf());
        }
        bail!("--agent-bin {} is not an executable file", p.display());
    }
    if let Ok(from_env) = env::var("PUMICE_AGENT_BIN")
        && !from_env.is_empty()
    {
        let p = PathBuf::from(from_env);
        if is_executable_file(&p) {
            return Ok(p);
        }
    }

    let musl_triple = format!("{}-unknown-linux-musl", env::consts::ARCH);
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        // Prefer static musl target builds over a sibling host glibc binary (e.g.
        // `target/debug/pumice-agent` built by `cargo test`), which would panic in Alpine/scratch.
        if let Some(target_root) = exe_dir.parent() {
            candidates.push(
                target_root
                    .join(&musl_triple)
                    .join("release")
                    .join("pumice-agent"),
            );
            candidates.push(
                target_root
                    .join(&musl_triple)
                    .join("debug")
                    .join("pumice-agent"),
            );
        }
        candidates.push(exe_dir.join("pumice-agent"));
    }
    candidates.push(
        PathBuf::from("build/cargo_target")
            .join(&musl_triple)
            .join("release/pumice-agent"),
    );
    candidates.push(
        PathBuf::from("target")
            .join(&musl_triple)
            .join("release/pumice-agent"),
    );

    for cand in candidates {
        if is_executable_file(&cand) && is_static_elf(&cand) {
            return Ok(cand);
        }
    }
    bail!(
        "could not locate static musl `pumice-agent` binary (dynamically linked host binaries are \
         rejected); pass --agent-bin or build it via `cargo build -p pumice-agent --release \
         --target {musl_triple}`"
    );
}

/// Returns `true` when `path` is a 64-bit ELF executable with no `PT_INTERP` dynamic linker
/// segment (covers both fully static and static-PIE musl binaries).
fn is_static_elf(path: &Path) -> bool {
    const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const PT_INTERP: u32 = 3;

    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 64];
    if file.read_exact(&mut hdr).is_err() {
        return false;
    }
    if hdr[0..4] != ELF_MAGIC || hdr[4] != ELFCLASS64 || hdr[5] != ELFDATA2LSB {
        return false;
    }
    let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap_or([0; 8]));
    let e_phentsize = u16::from_le_bytes(hdr[54..56].try_into().unwrap_or([0; 2]));
    let e_phnum = u16::from_le_bytes(hdr[56..58].try_into().unwrap_or([0; 2]));
    if e_phoff == 0 || e_phentsize < 4 || e_phnum == 0 || e_phnum > 1024 {
        return false;
    }
    for i in 0..u64::from(e_phnum) {
        let off = e_phoff.saturating_add(i.saturating_mul(u64::from(e_phentsize)));
        if file.seek(SeekFrom::Start(off)).is_err() {
            return false;
        }
        let mut p_type_bytes = [0u8; 4];
        if file.read_exact(&mut p_type_bytes).is_err() {
            return false;
        }
        if u32::from_le_bytes(p_type_bytes) == PT_INTERP {
            return false;
        }
    }
    true
}

fn resolve_kernel_path(explicit: Option<&Path>, default_assets_dir: &Path) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        bail!("--kernel {} does not exist or is not a file", p.display());
    }
    let from_default = default_assets_dir.join("vmlinux");
    if from_default.is_file() {
        return Ok(from_default);
    }
    bail!(
        "could not locate `vmlinux` kernel in default assets dir {}; pass --kernel <path>",
        default_assets_dir.display()
    );
}

fn find_ext4_tool(name: &str) -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    for fallback in ["/usr/sbin", "/sbin", "/usr/bin"] {
        let cand = Path::new(fallback).join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn compute_sha256_hex(path: &Path) -> Result<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    Ok(out)
}

fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Ensures staging directories (including any extracted read-only subdirs) are always cleaned up.
struct StagingGuard {
    dir: PathBuf,
}

impl StagingGuard {
    const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.dir.exists() {
            make_tree_owner_writable(&self.dir);
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_derives_image_names() {
        validate_image_name("python-3.12_slim").unwrap();
        validate_image_name("default").unwrap_err();
        validate_image_name("../evil").unwrap_err();
        validate_image_name(".hidden").unwrap_err();
        validate_image_name("-dash").unwrap_err();

        assert_eq!(derive_image_name("python:3.12-slim"), "python-3.12-slim");
        assert_eq!(
            derive_image_name("ghcr.io/org/swe-bench:v1.2"),
            "swe-bench-v1.2"
        );
        assert_eq!(derive_image_name("docker:alpine:3.21"), "alpine-3.21");
    }

    #[test]
    fn aligns_up_to_2mib() {
        assert_eq!(align_up(1, PMEM_ALIGNMENT_BYTES), PMEM_ALIGNMENT_BYTES);
        assert_eq!(
            align_up(PMEM_ALIGNMENT_BYTES, PMEM_ALIGNMENT_BYTES),
            PMEM_ALIGNMENT_BYTES
        );
        assert_eq!(
            align_up(PMEM_ALIGNMENT_BYTES + 1, PMEM_ALIGNMENT_BYTES),
            2 * PMEM_ALIGNMENT_BYTES
        );
    }

    #[test]
    fn inject_pumice_runtime_never_writes_through_dangling_symlinks_to_host() {
        let tmp = tempfile::tempdir().unwrap();
        let host_dir = tmp.path().join("host-secret");
        fs::create_dir_all(&host_dir).unwrap();
        let canary_hostname = host_dir.join("hostname");
        let canary_hosts = host_dir.join("hosts");
        let canary_env = host_dir.join("env");
        let canary_wd = host_dir.join("workdir");
        let canary_cfg = host_dir.join("cfg.json");

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc/pumice")).unwrap();
        symlink(&canary_hostname, rootfs.join("etc/hostname")).unwrap();
        symlink(&canary_hosts, rootfs.join("etc/hosts")).unwrap();
        symlink(&canary_env, rootfs.join("etc/pumice/env")).unwrap();
        symlink(&canary_wd, rootfs.join("etc/pumice/workdir")).unwrap();
        symlink(&canary_cfg, rootfs.join("etc/pumice/image-config.json")).unwrap();

        let fake_agent = tmp.path().join("fake-agent");
        fs::write(&fake_agent, b"agent-bytes").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();

        let mut env_map = BTreeMap::new();
        env_map.insert("FOO".to_string(), "bar".to_string());
        let cfg = OciImageConfig {
            source_ref: "evil:latest".to_string(),
            oci_digest: "sha256:0000".to_string(),
            env: env_map,
            working_dir: Some("/app".to_string()),
            ..OciImageConfig::default()
        };

        inject_pumice_runtime(&rootfs, &fake_agent, &cfg, "evil").unwrap();

        // None of the host canary targets may be created or modified!
        for canary in [
            &canary_hostname,
            &canary_hosts,
            &canary_env,
            &canary_wd,
            &canary_cfg,
        ] {
            assert!(
                !canary.exists(),
                "host escape! symlink target was created: {}",
                canary.display()
            );
        }
        // Baked pumice metadata files inside rootfs must be real regular files, not symlinks.
        assert!(
            fs::symlink_metadata(rootfs.join("etc/pumice/env"))
                .unwrap()
                .is_file()
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/pumice/workdir")).unwrap(),
            "/app\n"
        );
    }

    #[test]
    fn is_static_elf_distinguishes_static_from_dynamic_interp() {
        let tmp = tempfile::tempdir().unwrap();
        let make_elf = |p_type: u32| -> Vec<u8> {
            let mut bytes = vec![0u8; 64 + 56];
            bytes[0..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2; // ELFCLASS64
            bytes[5] = 1; // ELFDATA2LSB
            bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
            bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
            bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
            bytes[64..68].copy_from_slice(&p_type.to_le_bytes());
            bytes
        };

        let static_bin = tmp.path().join("static-agent");
        fs::write(&static_bin, make_elf(1)).unwrap(); // PT_LOAD only
        assert!(is_static_elf(&static_bin));

        let dynamic_bin = tmp.path().join("dynamic-agent");
        fs::write(&dynamic_bin, make_elf(3)).unwrap(); // PT_INTERP
        assert!(!is_static_elf(&dynamic_bin));

        let script = tmp.path().join("script");
        fs::write(&script, b"#!/bin/sh\n").unwrap();
        assert!(!is_static_elf(&script));
    }
}
