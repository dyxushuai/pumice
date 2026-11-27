//! Host KVM capability probing and offline asset manifest verification.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Required 2 MiB alignment for `virtio-pmem` RO DAX rootfs images.
pub const PMEM_ALIGNMENT_BYTES: u64 = 2 * 1024 * 1024;

/// Default kernel command line if absent from `manifest.json`.
pub const DEFAULT_KERNEL_CMDLINE: &str = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 \
                                          ro rootflags=dax init=/sbin/pumice-agent quiet \
                                          cryptomgr.notests=1";

/// Linux `KVM_GET_API_VERSION` ioctl number (`_IO(0xAE, 0x00)`).
const KVM_GET_API_VERSION_IOCTL: libc::Ioctl = 0xAE00;
/// Linux `KVM_CREATE_VM` ioctl number (`_IO(0xAE, 0x01)`).
const KVM_CREATE_VM_IOCTL: libc::Ioctl = 0xAE01;

/// Optional OCI image metadata baked into `manifest.json` by `pumice image import`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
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

/// Parsed offline asset manifest (`manifest.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct AssetManifest {
    #[serde(default)]
    pub asset_version: Option<String>,
    #[serde(default)]
    pub kernel_cmdline: Option<String>,
    #[serde(default)]
    pub agent_embedded: Option<bool>,
    #[serde(default)]
    pub image_config: Option<ImageConfigManifest>,
    #[serde(default)]
    pub assets: Option<ManifestAssets>,
    #[serde(default)]
    pub sha256: BTreeMap<String, String>,
}

/// Structured file metadata inside `manifest.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ManifestAssets {
    #[serde(default)]
    pub vmlinux: Option<ManifestFileEntry>,
    #[serde(default)]
    pub rootfs: Option<ManifestFileEntry>,
}

/// Single asset entry inside `manifest.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ManifestFileEntry {
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Verified offline base image paths, kernel cmdline, and content digest.
#[derive(Debug, Clone)]
pub struct VerifiedAssets {
    pub assets_dir: PathBuf,
    pub asset_version: String,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub kernel_cmdline: String,
    /// Stable hex SHA-256 over the manifest/asset digests, used to key cached `C0` baselines.
    pub manifest_digest: String,
    /// Default environment variables baked from OCI image metadata (`manifest.json`).
    pub default_env: HashMap<String, String>,
    /// Default working directory baked from OCI image metadata (`manifest.json`).
    pub default_cwd: Option<String>,
}

/// Snapshot of host KVM and asset readiness exposed by `GetCapabilities`.
#[derive(Debug, Clone)]
pub struct HostStatus {
    pub kvm_available: bool,
    pub kvm_error: Option<String>,
    pub assets_ready: bool,
    pub asset_version: String,
    pub assets_error: Option<String>,
    pub verified_assets: Option<VerifiedAssets>,
    pub firecracker_bin: Option<PathBuf>,
}

/// Probe host KVM usability and verify offline assets in `assets_dir`.
#[must_use]
pub fn probe_host_status(
    kvm_path: &Path,
    assets_dir: &Path,
    firecracker_bin: Option<PathBuf>,
) -> HostStatus {
    let (kvm_available, kvm_error) = match check_kvm_available(kvm_path) {
        Ok(()) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    };

    let (assets_ready, asset_version, assets_error, verified_assets) =
        match verify_assets(assets_dir) {
            Ok(verified) => (true, verified.asset_version.clone(), None, Some(verified)),
            Err(err) => (false, String::new(), Some(err.to_string()), None),
        };

    HostStatus {
        kvm_available,
        kvm_error,
        assets_ready,
        asset_version,
        assets_error,
        verified_assets,
        firecracker_bin,
    }
}

/// Fast non-allocating check that `/dev/kvm` is openable read/write and answers
/// `KVM_GET_API_VERSION == 12` (avoids the ~10-15ms `synchronize_srcu()` teardown cost of
/// `KVM_CREATE_VM` on latency-critical `fork` paths).
pub fn check_kvm_device_fast(kvm_path: &Path) -> Result<()> {
    let kvm_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm_path)
        .with_context(|| format!("failed to open {} RW", kvm_path.display()))?;

    // SAFETY: `KVM_GET_API_VERSION` takes no arguments and returns the KVM API version integer.
    let api_ver = unsafe {
        libc::ioctl(
            kvm_file.as_raw_fd(),
            KVM_GET_API_VERSION_IOCTL,
            0 as libc::c_ulong,
        )
    };
    if api_ver != 12 {
        if api_ver < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("KVM_GET_API_VERSION ioctl failed on {}", kvm_path.display())
            });
        }
        bail!(
            "unexpected KVM API version {api_ver} on {} (expected 12)",
            kvm_path.display()
        );
    }
    Ok(())
}

/// Verify `/dev/kvm` is openable read/write and accepts a real `KVM_CREATE_VM` ioctl.
pub fn check_kvm_available(kvm_path: &Path) -> Result<()> {
    let kvm_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm_path)
        .with_context(|| format!("failed to open {} RW", kvm_path.display()))?;

    // SAFETY: `KVM_CREATE_VM` with machine type 0 creates a temporary VM fd and takes no pointer.
    let vm_fd = unsafe {
        libc::ioctl(
            kvm_file.as_raw_fd(),
            KVM_CREATE_VM_IOCTL,
            0 as libc::c_ulong,
        )
    };
    if vm_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("KVM_CREATE_VM ioctl failed on {}", kvm_path.display()));
    }
    // SAFETY: `vm_fd` is a freshly returned non-negative file descriptor owned by this call.
    unsafe {
        libc::close(vm_fd);
    }
    Ok(())
}

/// Verify `manifest.json`, `vmlinux`, and 2 MiB-aligned `rootfs.ext4` digests under `assets_dir`.
pub fn verify_assets(assets_dir: &Path) -> Result<VerifiedAssets> {
    let manifest_path = assets_dir.join("manifest.json");
    let raw = fs::read(&manifest_path)
        .with_context(|| format!("failed to read asset manifest {}", manifest_path.display()))?;
    let manifest: AssetManifest = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

    let kernel_name = manifest
        .assets
        .as_ref()
        .and_then(|a| a.vmlinux.as_ref())
        .and_then(|e| e.filename.as_deref())
        .unwrap_or("vmlinux");
    let rootfs_name = manifest
        .assets
        .as_ref()
        .and_then(|a| a.rootfs.as_ref())
        .and_then(|e| e.filename.as_deref())
        .unwrap_or("rootfs.ext4");

    let kernel_path = assets_dir.join(kernel_name);
    let rootfs_path = assets_dir.join(rootfs_name);

    let kernel_sha = verify_single_file(
        &kernel_path,
        manifest
            .assets
            .as_ref()
            .and_then(|a| a.vmlinux.as_ref())
            .and_then(|e| e.sha256.as_deref())
            .or_else(|| manifest.sha256.get(kernel_name).map(String::as_str)),
        manifest
            .assets
            .as_ref()
            .and_then(|a| a.vmlinux.as_ref())
            .and_then(|e| e.size_bytes),
    )?;

    let rootfs_sha = verify_single_file(
        &rootfs_path,
        manifest
            .assets
            .as_ref()
            .and_then(|a| a.rootfs.as_ref())
            .and_then(|e| e.sha256.as_deref())
            .or_else(|| manifest.sha256.get(rootfs_name).map(String::as_str)),
        manifest
            .assets
            .as_ref()
            .and_then(|a| a.rootfs.as_ref())
            .and_then(|e| e.size_bytes),
    )?;

    let rootfs_len = fs::metadata(&rootfs_path)
        .with_context(|| format!("failed to stat {}", rootfs_path.display()))?
        .len();
    if rootfs_len == 0 || !rootfs_len.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        bail!(
            "rootfs image {} size ({rootfs_len} bytes) is not a positive multiple of 2 MiB",
            rootfs_path.display()
        );
    }

    let kernel_cmdline = manifest
        .kernel_cmdline
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_KERNEL_CMDLINE.to_string());
    let asset_version = manifest
        .asset_version
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let (default_env, default_cwd) = if let Some(ref img_cfg) = manifest.image_config {
        let env_map: HashMap<String, String> = img_cfg
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let cwd = img_cfg
            .working_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.starts_with('/'))
            .map(str::to_string);
        (env_map, cwd)
    } else {
        (HashMap::new(), None)
    };

    let mut digest_hasher = Sha256::new();
    digest_hasher.update(asset_version.as_bytes());
    digest_hasher.update(b"\0");
    digest_hasher.update(kernel_cmdline.as_bytes());
    digest_hasher.update(b"\0");
    digest_hasher.update(kernel_sha.as_bytes());
    digest_hasher.update(b"\0");
    digest_hasher.update(rootfs_sha.as_bytes());
    if let Some(ref img_cfg) = manifest.image_config {
        digest_hasher.update(b"\0image_config\0");
        if let Some(ref wd) = default_cwd {
            digest_hasher.update(wd.as_bytes());
        }
        digest_hasher.update(b"\0");
        for (k, v) in &img_cfg.env {
            digest_hasher.update(k.as_bytes());
            digest_hasher.update(b"=");
            digest_hasher.update(v.as_bytes());
            digest_hasher.update(b"\0");
        }
    }
    let manifest_digest = encode_hex_lower(&digest_hasher.finalize());

    let canonical_assets =
        fs::canonicalize(assets_dir).unwrap_or_else(|_| assets_dir.to_path_buf());
    let canonical_kernel = fs::canonicalize(&kernel_path).unwrap_or(kernel_path);
    let canonical_rootfs = fs::canonicalize(&rootfs_path).unwrap_or(rootfs_path);

    Ok(VerifiedAssets {
        assets_dir: canonical_assets,
        asset_version,
        kernel_path: canonical_kernel,
        rootfs_path: canonical_rootfs,
        kernel_cmdline,
        manifest_digest,
        default_env,
        default_cwd,
    })
}

fn verify_single_file(
    path: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
) -> Result<String> {
    let meta =
        fs::metadata(path).with_context(|| format!("missing asset file {}", path.display()))?;
    if !meta.is_file() {
        bail!("asset path {} is not a regular file", path.display());
    }
    if let Some(size) = expected_size
        && meta.len() != size
    {
        bail!(
            "asset {} size mismatch: expected {size} bytes, got {} bytes",
            path.display(),
            meta.len()
        );
    }
    let actual_sha = compute_sha256_hex(path)?;
    if let Some(expected) = expected_sha256
        && !actual_sha.eq_ignore_ascii_case(expected)
    {
        bail!(
            "asset {} SHA-256 mismatch: expected {expected}, got {actual_sha}",
            path.display()
        );
    }
    Ok(actual_sha)
}

/// Compute lowercase hexadecimal SHA-256 digest of a file.
pub fn compute_sha256_hex(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(encode_hex_lower(&hasher.finalize()))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_assets_validates_digests_and_2mib_alignment() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        fs::write(&kernel, b"fake-vmlinux-bytes").unwrap();
        fs::write(&rootfs, vec![0u8; 2 * 1024 * 1024]).unwrap();

        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let r_sha = compute_sha256_hex(&rootfs).unwrap();
        let manifest = serde_json::json!({
            "asset_version": "test-v1",
            "kernel_cmdline": "console=ttyS0 root=/dev/pmem0 ro",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": 2 * 1024 * 1024, "sha256": r_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), manifest.to_string()).unwrap();

        let verified = verify_assets(tmp.path()).unwrap();
        assert_eq!(verified.asset_version, "test-v1");
        assert_eq!(verified.manifest_digest.len(), 64);

        // Corrupt rootfs digest -> fails.
        let mut corrupted = vec![0u8; 2 * 1024 * 1024];
        corrupted[0] = 0xAA;
        fs::write(&rootfs, corrupted).unwrap();
        let err = verify_assets(tmp.path()).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"), "err={err}");
    }

    #[test]
    fn verify_assets_rejects_unaligned_rootfs() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        fs::write(&kernel, b"k").unwrap();
        fs::write(&rootfs, vec![0u8; 4096]).unwrap();

        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let r_sha = compute_sha256_hex(&rootfs).unwrap();
        let manifest = serde_json::json!({
            "asset_version": "unaligned-v1",
            "sha256": { "vmlinux": k_sha, "rootfs.ext4": r_sha }
        });
        fs::write(tmp.path().join("manifest.json"), manifest.to_string()).unwrap();

        let err = verify_assets(tmp.path()).unwrap_err();
        assert!(err.to_string().contains("2 MiB"), "err={err}");
    }

    #[test]
    fn verify_assets_extracts_oci_image_config_and_hashes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        fs::write(&kernel, b"fake-vmlinux-bytes").unwrap();
        fs::write(&rootfs, vec![0u8; 2 * 1024 * 1024]).unwrap();
        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let r_sha = compute_sha256_hex(&rootfs).unwrap();

        let base_manifest = serde_json::json!({
            "asset_version": "oci-app-1234",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": 2 * 1024 * 1024, "sha256": r_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), base_manifest.to_string()).unwrap();
        let base_verified = verify_assets(tmp.path()).unwrap();
        assert!(base_verified.default_env.is_empty());
        assert!(base_verified.default_cwd.is_none());

        let oci_manifest = serde_json::json!({
            "asset_version": "oci-app-1234",
            "image_config": {
                "name": "app",
                "source_ref": "app:latest",
                "oci_digest": "sha256:deadbeef",
                "env": { "PATH": "/opt/venv/bin:/usr/bin", "FOO": "bar" },
                "working_dir": "/testbed"
            },
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": 2 * 1024 * 1024, "sha256": r_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), oci_manifest.to_string()).unwrap();
        let oci_verified = verify_assets(tmp.path()).unwrap();
        assert_eq!(oci_verified.default_cwd.as_deref(), Some("/testbed"));
        assert_eq!(
            oci_verified.default_env.get("FOO").map(String::as_str),
            Some("bar")
        );
        assert_ne!(base_verified.manifest_digest, oci_verified.manifest_digest);
    }
}
