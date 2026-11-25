//! Host, KVM, Firecracker, offline asset, and daemon diagnostics (`pumice doctor`).

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result};
use clap::Args;
use pumice_proto::v1::GetCapabilitiesRequest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::client::{connect_uds, resolve_assets_dir};
use crate::commands::CommandContext;
use crate::commands::daemon::{find_in_path, is_executable_file};
use crate::output::{CapabilitiesView, print_json};

/// Required alignment for `virtio-pmem` RO rootfs image (2 MiB).
pub const PMEM_ALIGNMENT_BYTES: u64 = 2 * 1024 * 1024;

/// Recommended minimum `RLIMIT_NOFILE`.
const MIN_NOFILE_RECOMMENDED: u64 = 4096;

/// Recommended minimum `vm.max_map_count`.
const MIN_MAX_MAP_COUNT: u64 = 65_530;

/// Linux `KVM_CREATE_VM` ioctl number (`_IO(0xAE, 0x01)`).
const KVM_CREATE_VM_IOCTL: libc::Ioctl = 0xAE01;

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Directory containing offline base assets (`vmlinux`, `rootfs.ext4`, `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Explicit path to the `firecracker` binary.
    #[arg(long, env = "PUMICE_FIRECRACKER_BIN")]
    pub firecracker_bin: Option<PathBuf>,

    /// Path to KVM device node (override for testing).
    #[arg(long, env = "PUMICE_KVM_PATH", default_value = "/dev/kvm")]
    pub kvm_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<CheckResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<CapabilitiesView>,
}

#[derive(Debug, Deserialize)]
struct AssetManifest {
    #[serde(default)]
    asset_version: Option<String>,
    #[serde(default)]
    agent_embedded: Option<bool>,
    #[serde(default)]
    assets: Option<ManifestAssets>,
    #[serde(default)]
    sha256: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ManifestAssets {
    #[serde(default)]
    vmlinux: Option<ManifestFileEntry>,
    #[serde(default)]
    kernel_config: Option<ManifestFileEntry>,
    #[serde(default)]
    rootfs: Option<ManifestFileEntry>,
}

#[derive(Debug, Deserialize)]
struct ManifestFileEntry {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    sha256: Option<String>,
}

pub async fn execute(ctx: &CommandContext, args: DoctorArgs) -> Result<ExitCode> {
    let report = run_diagnostics(&ctx.socket_path, &args).await;

    if ctx.json {
        print_json(&report)?;
    } else {
        print_human_report(&report);
    }

    if report.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

/// Run all host/asset/daemon diagnostic checks and produce a structured [`DoctorReport`].
pub async fn run_diagnostics(socket_path: &Path, args: &DoctorArgs) -> DoctorReport {
    let mut checks = Vec::new();
    checks.push(check_kvm(&args.kvm_path));
    checks.push(check_firecracker(args.firecracker_bin.as_deref()));

    let assets_dir = resolve_assets_dir(args.assets_dir.as_deref());
    checks.extend(check_assets(&assets_dir));
    checks.push(check_host_limits());

    let (daemon_check, capabilities) = check_daemon(socket_path).await;
    checks.push(daemon_check);

    let ok = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport {
        ok,
        checks,
        capabilities,
    }
}

fn check_kvm(kvm_path: &Path) -> CheckResult {
    let file = match OpenOptions::new().read(true).write(true).open(kvm_path) {
        Ok(f) => f,
        Err(err) => {
            let hint = if err.kind() == std::io::ErrorKind::NotFound {
                "Enable KVM virtualization in BIOS/host kernel (`modprobe kvm_intel` or `kvm_amd`)."
            } else {
                "Add your user to the `kvm` group or grant read/write access to /dev/kvm."
            };
            return CheckResult {
                name: "kvm".to_string(),
                status: CheckStatus::Fail,
                message: format!("cannot open {} read/write: {err}", kvm_path.display()),
                hint: Some(hint.to_string()),
            };
        }
    };

    // SAFETY: `KVM_CREATE_VM` takes a single integer argument (0 for default VM type) and returns
    // a new file descriptor >= 0 or -1 with errno set. We immediately close any returned fd.
    let vm_fd = unsafe { libc::ioctl(file.as_raw_fd(), KVM_CREATE_VM_IOCTL, 0 as libc::c_ulong) };
    if vm_fd < 0 {
        let err = std::io::Error::last_os_error();
        return CheckResult {
            name: "kvm".to_string(),
            status: CheckStatus::Fail,
            message: format!(
                "{} is accessible but KVM_CREATE_VM ioctl failed: {err}",
                kvm_path.display()
            ),
            hint: Some(
                "Verify host virtualization extensions are enabled and no hypervisor conflict blocks KVM_CREATE_VM."
                    .to_string(),
            ),
        };
    }

    // SAFETY: `vm_fd` is a valid open file descriptor just returned by `KVM_CREATE_VM`.
    unsafe {
        libc::close(vm_fd);
    }

    CheckResult {
        name: "kvm".to_string(),
        status: CheckStatus::Pass,
        message: format!(
            "{} RW access and KVM_CREATE_VM ioctl OK",
            kvm_path.display()
        ),
        hint: None,
    }
}

fn check_firecracker(explicit: Option<&Path>) -> CheckResult {
    let resolved = if let Some(path) = explicit {
        if is_executable_file(path) {
            Some(path.to_path_buf())
        } else {
            return CheckResult {
                name: "firecracker".to_string(),
                status: CheckStatus::Fail,
                message: format!(
                    "firecracker binary not executable at {}",
                    path.display()
                ),
                hint: Some(
                    "Build Firecracker (`cargo build --release -p firecracker`) or pass `--firecracker-bin`."
                        .to_string(),
                ),
            };
        }
    } else {
        env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|d| d.join("firecracker")))
            .filter(|p| is_executable_file(p))
            .or_else(|| find_in_path("firecracker"))
    };

    let Some(bin) = resolved else {
        return CheckResult {
            name: "firecracker".to_string(),
            status: CheckStatus::Fail,
            message: "firecracker binary not found in sibling dir or PATH".to_string(),
            hint: Some(
                "Build Firecracker (`cargo build --release -p firecracker`) and place it on PATH or set PUMICE_FIRECRACKER_BIN."
                    .to_string(),
            ),
        };
    };

    let version = Command::new(&bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty());

    let msg = match version {
        Some(v) => format!("found {} ({v})", bin.display()),
        None => format!("found executable {}", bin.display()),
    };

    CheckResult {
        name: "firecracker".to_string(),
        status: CheckStatus::Pass,
        message: msg,
        hint: None,
    }
}

fn check_assets(assets_dir: &Path) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let manifest_path = assets_dir.join("manifest.json");

    let manifest_raw = match fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(err) => {
            results.push(CheckResult {
                name: "assets.manifest".to_string(),
                status: CheckStatus::Fail,
                message: format!(
                    "cannot read {}: {err}",
                    manifest_path.display()
                ),
                hint: Some(
                    "Build offline assets with `tools/pumice-assets/build-assets.sh` or set `--assets-dir` / `PUMICE_ASSETS_DIR`."
                        .to_string(),
                ),
            });
            return results;
        }
    };

    let manifest: AssetManifest = match serde_json::from_str(&manifest_raw) {
        Ok(m) => m,
        Err(err) => {
            results.push(CheckResult {
                name: "assets.manifest".to_string(),
                status: CheckStatus::Fail,
                message: format!("invalid JSON in {}: {err}", manifest_path.display()),
                hint: Some(
                    "Regenerate assets with `tools/pumice-assets/build-assets.sh`.".to_string(),
                ),
            });
            return results;
        }
    };

    let version_label = manifest.asset_version.as_deref().unwrap_or("unknown");
    if manifest.agent_embedded == Some(false) {
        results.push(CheckResult {
            name: "assets.manifest".to_string(),
            status: CheckStatus::Warn,
            message: format!("manifest loaded (version={version_label}), but agent_embedded=false"),
            hint: Some("Rebuild rootfs with `--agent-bin <pumice-agent>`.".to_string()),
        });
    } else {
        results.push(CheckResult {
            name: "assets.manifest".to_string(),
            status: CheckStatus::Pass,
            message: format!(
                "manifest valid at {} (version={version_label})",
                manifest_path.display()
            ),
            hint: None,
        });
    }

    // Verify vmlinux
    let vmlinux_entry = manifest.assets.as_ref().and_then(|a| a.vmlinux.as_ref());
    let vmlinux_name = vmlinux_entry
        .and_then(|e| e.filename.as_deref())
        .unwrap_or("vmlinux");
    let vmlinux_sha = vmlinux_entry
        .and_then(|e| e.sha256.as_deref())
        .or_else(|| manifest.sha256.get(vmlinux_name).map(String::as_str))
        .or_else(|| manifest.sha256.get("vmlinux").map(String::as_str));
    let vmlinux_size = vmlinux_entry.and_then(|e| e.size_bytes);
    results.push(verify_asset_file(
        "assets.vmlinux",
        &assets_dir.join(vmlinux_name),
        vmlinux_sha,
        vmlinux_size,
        false,
    ));

    // Verify rootfs.ext4 (including strict 2 MiB alignment)
    let rootfs_entry = manifest.assets.as_ref().and_then(|a| a.rootfs.as_ref());
    let rootfs_name = rootfs_entry
        .and_then(|e| e.filename.as_deref())
        .unwrap_or("rootfs.ext4");
    let rootfs_sha = rootfs_entry
        .and_then(|e| e.sha256.as_deref())
        .or_else(|| manifest.sha256.get(rootfs_name).map(String::as_str))
        .or_else(|| manifest.sha256.get("rootfs.ext4").map(String::as_str));
    let rootfs_size = rootfs_entry.and_then(|e| e.size_bytes);
    results.push(verify_asset_file(
        "assets.rootfs",
        &assets_dir.join(rootfs_name),
        rootfs_sha,
        rootfs_size,
        true,
    ));

    // Verify kernel_config if present in manifest
    let cfg_entry = manifest
        .assets
        .as_ref()
        .and_then(|a| a.kernel_config.as_ref());
    let cfg_name = cfg_entry
        .and_then(|e| e.filename.as_deref())
        .unwrap_or("vmlinux.config");
    let cfg_sha = cfg_entry
        .and_then(|e| e.sha256.as_deref())
        .or_else(|| manifest.sha256.get(cfg_name).map(String::as_str));
    if let Some(expected) = cfg_sha {
        results.push(verify_asset_file(
            "assets.kernel_config",
            &assets_dir.join(cfg_name),
            Some(expected),
            cfg_entry.and_then(|e| e.size_bytes),
            false,
        ));
    }

    results
}

fn verify_asset_file(
    check_name: &str,
    path: &Path,
    expected_sha: Option<&str>,
    expected_size: Option<u64>,
    require_2mib_align: bool,
) -> CheckResult {
    let meta = match fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            return CheckResult {
                name: check_name.to_string(),
                status: CheckStatus::Fail,
                message: format!("asset path is not a regular file: {}", path.display()),
                hint: Some(
                    "Rebuild assets with `tools/pumice-assets/build-assets.sh`.".to_string(),
                ),
            };
        }
        Err(err) => {
            return CheckResult {
                name: check_name.to_string(),
                status: CheckStatus::Fail,
                message: format!("missing asset {}: {err}", path.display()),
                hint: Some(
                    "Rebuild assets with `tools/pumice-assets/build-assets.sh`.".to_string(),
                ),
            };
        }
    };

    let size = meta.len();
    if size == 0 {
        return CheckResult {
            name: check_name.to_string(),
            status: CheckStatus::Fail,
            message: format!("asset {} is empty (0 bytes)", path.display()),
            hint: Some("Rebuild assets with `tools/pumice-assets/build-assets.sh`.".to_string()),
        };
    }

    if require_2mib_align && !size.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        return CheckResult {
            name: check_name.to_string(),
            status: CheckStatus::Fail,
            message: format!(
                "{} size ({size} bytes) is not aligned to 2 MiB ({PMEM_ALIGNMENT_BYTES} bytes)",
                path.display()
            ),
            hint: Some(
                "Pad rootfs.ext4 to an exact 2 MiB multiple via `tools/pumice-assets/build-assets.sh`."
                    .to_string(),
            ),
        };
    }

    if let Some(exp_size) = expected_size
        && size != exp_size
    {
        return CheckResult {
            name: check_name.to_string(),
            status: CheckStatus::Fail,
            message: format!(
                "{} size mismatch: actual {size} bytes != manifest {exp_size} bytes",
                path.display()
            ),
            hint: Some("Asset may be truncated or corrupted; rebuild assets.".to_string()),
        };
    }

    let Some(expected_hex) = expected_sha else {
        return CheckResult {
            name: check_name.to_string(),
            status: CheckStatus::Fail,
            message: format!(
                "manifest.json is missing SHA-256 digest for {}",
                path.display()
            ),
            hint: Some(
                "Regenerate manifest.json with `tools/pumice-assets/build-assets.sh`.".to_string(),
            ),
        };
    };

    let actual_hex = match compute_sha256_hex(path) {
        Ok(h) => h,
        Err(err) => {
            return CheckResult {
                name: check_name.to_string(),
                status: CheckStatus::Fail,
                message: format!("failed hashing {}: {err}", path.display()),
                hint: None,
            };
        }
    };

    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return CheckResult {
            name: check_name.to_string(),
            status: CheckStatus::Fail,
            message: format!(
                "SHA-256 mismatch for {}: actual {actual_hex} != expected {expected_hex}",
                path.display()
            ),
            hint: Some(
                "Asset file is corrupted or out of sync with manifest.json; rebuild assets."
                    .to_string(),
            ),
        };
    }

    let align_note = if require_2mib_align {
        ", 2 MiB-aligned"
    } else {
        ""
    };
    CheckResult {
        name: check_name.to_string(),
        status: CheckStatus::Pass,
        message: format!(
            "{} OK ({size} bytes{align_note}, sha256 verified)",
            path.display()
        ),
        hint: None,
    }
}

fn check_host_limits() -> CheckResult {
    let mut warnings = Vec::new();

    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes into the valid `rlimit` struct pointer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
    let nofile = if rc == 0 { Some(rl.rlim_cur) } else { None };
    if let Some(cur) = nofile
        && cur < MIN_NOFILE_RECOMMENDED
    {
        warnings.push(format!(
            "RLIMIT_NOFILE={cur} (< recommended {MIN_NOFILE_RECOMMENDED})"
        ));
    }

    let max_map_count = fs::read_to_string("/proc/sys/vm/max_map_count")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    if let Some(val) = max_map_count
        && val < MIN_MAX_MAP_COUNT
    {
        warnings.push(format!(
            "vm.max_map_count={val} (< recommended {MIN_MAX_MAP_COUNT})"
        ));
    }

    if warnings.is_empty() {
        CheckResult {
            name: "host_limits".to_string(),
            status: CheckStatus::Pass,
            message: format!(
                "RLIMIT_NOFILE={}, vm.max_map_count={}",
                nofile.map_or_else(|| "unknown".to_string(), |v| v.to_string()),
                max_map_count.map_or_else(|| "unknown".to_string(), |v| v.to_string())
            ),
            hint: None,
        }
    } else {
        CheckResult {
            name: "host_limits".to_string(),
            status: CheckStatus::Warn,
            message: warnings.join("; "),
            hint: Some(
                "Raise open file descriptors (`ulimit -n 65536`) or `vm.max_map_count` for high sandbox concurrency."
                    .to_string(),
            ),
        }
    }
}

async fn check_daemon(socket_path: &Path) -> (CheckResult, Option<CapabilitiesView>) {
    if !socket_path.exists() {
        return (
            CheckResult {
                name: "daemon".to_string(),
                status: CheckStatus::Warn,
                message: format!(
                    "pumiced is not running (socket {} not found)",
                    socket_path.display()
                ),
                hint: Some("Start the daemon with `pumice daemon start`.".to_string()),
            },
            None,
        );
    }

    match connect_uds(socket_path).await {
        Ok(mut client) => match client.get_capabilities(GetCapabilitiesRequest {}).await {
            Ok(resp) => {
                let inner = resp.into_inner();
                let view = CapabilitiesView::from(&inner);
                let msg = format!(
                    "pumiced reachable at {} (version={}, api={}, kvm={}, assets_ready={})",
                    socket_path.display(),
                    view.daemon_version,
                    view.api_version,
                    view.kvm_available,
                    view.assets_ready
                );
                (
                    CheckResult {
                        name: "daemon".to_string(),
                        status: CheckStatus::Pass,
                        message: msg,
                        hint: None,
                    },
                    Some(view),
                )
            }
            Err(status) => (
                CheckResult {
                    name: "daemon".to_string(),
                    status: CheckStatus::Fail,
                    message: format!(
                        "connected to {} but GetCapabilities failed: {status}",
                        socket_path.display()
                    ),
                    hint: Some(
                        "Restart pumiced (`pumice daemon stop && pumice daemon start`)."
                            .to_string(),
                    ),
                },
                None,
            ),
        },
        Err(err) => (
            CheckResult {
                name: "daemon".to_string(),
                status: CheckStatus::Warn,
                message: format!(
                    "socket {} exists but is not accepting connections: {err}",
                    socket_path.display()
                ),
                hint: Some(
                    "Remove stale socket or restart with `pumice daemon start`.".to_string(),
                ),
            },
            None,
        ),
    }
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
    let digest = hasher.finalize();
    Ok(encode_hex_lower(&digest))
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

fn print_human_report(report: &DoctorReport) {
    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        println!("[{badge}] {:<20} {}", check.name, check.message);
        if let Some(ref hint) = check.hint {
            println!("       hint: {hint}");
        }
    }
    println!("\nOverall: {}", if report.ok { "READY" } else { "FAILED" });
}
