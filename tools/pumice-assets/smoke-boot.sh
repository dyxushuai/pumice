#!/usr/bin/env bash
# Empirically boot-test Pumice offline assets (vmlinux + RO 2 MiB-aligned rootfs.ext4)
# with Firecracker over virtio-pmem (read_only=true, root_device=true) + DAX on /dev/kvm.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ASSETS_DIR="${PUMICE_ASSETS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pumice/assets/default}"
FIRECRACKER_BIN=""
ROOTFS_FS="auto"
TIMEOUT_SEC=15

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Verify manifest digests, 2 MiB alignment, and real Firecracker /dev/kvm boot over
read-only virtio-pmem + DAX + overlayfs (ext4 or EROFS).

Options:
  --assets-dir <dir>    Directory containing vmlinux, rootfs image, manifest.json (default: ${ASSETS_DIR})
  --rootfs-fs <fs>      Rootfs filesystem to boot: auto (default, from manifest.json), ext4, or erofs
  --firecracker <path>  Path to firecracker binary (auto-detected if omitted)
  --timeout <sec>       Boot timeout in seconds (default: ${TIMEOUT_SEC})
  -h, --help            Show this help message
EOF
}

die() {
    printf '[smoke-boot] ERROR: %s\n' "$*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --assets-dir) ASSETS_DIR="$2"; shift 2 ;;
        --rootfs-fs) ROOTFS_FS="$2"; shift 2 ;;
        --firecracker) FIRECRACKER_BIN="$2"; shift 2 ;;
        --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

case "${ROOTFS_FS}" in
    auto|ext4|erofs) ;;
    *) die "Unsupported --rootfs-fs '${ROOTFS_FS}' (expected: auto, ext4, or erofs)" ;;
esac

ASSETS_DIR="$(cd "${ASSETS_DIR}" && pwd)"
VMLINUX="${ASSETS_DIR}/vmlinux"
MANIFEST="${ASSETS_DIR}/manifest.json"
VMLINUX_CFG="${ASSETS_DIR}/vmlinux.config"

[[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not readable/writable"
[[ -f "${VMLINUX}" ]] || die "Missing vmlinux: ${VMLINUX}"
[[ -f "${MANIFEST}" ]] || die "Missing manifest.json: ${MANIFEST}"

ROOTFS_NAME="rootfs.ext4"
EXPECTED_FS="ext4"
if [[ "${ROOTFS_FS}" == "auto" ]]; then
    if command -v jq >/dev/null 2>&1; then
        MANIFEST_ROOTFS="$(jq -r '.assets.rootfs.filename // "rootfs.ext4"' "${MANIFEST}")"
        ROOTFS_NAME="${MANIFEST_ROOTFS}"
        if [[ "${ROOTFS_NAME}" == *.erofs ]]; then
            EXPECTED_FS="erofs"
        else
            EXPECTED_FS="ext4"
        fi
    elif grep -qE '"filename"[[:space:]]*:[[:space:]]*"rootfs\.erofs"' "${MANIFEST}" \
        || [[ ! -f "${ASSETS_DIR}/rootfs.ext4" && -f "${ASSETS_DIR}/rootfs.erofs" ]]; then
        ROOTFS_NAME="rootfs.erofs"
        EXPECTED_FS="erofs"
    fi
elif [[ "${ROOTFS_FS}" == "erofs" ]]; then
    ROOTFS_NAME="rootfs.erofs"
    EXPECTED_FS="erofs"
else
    ROOTFS_NAME="rootfs.ext4"
    EXPECTED_FS="ext4"
fi
ROOTFS="${ASSETS_DIR}/${ROOTFS_NAME}"
[[ -f "${ROOTFS}" ]] || die "Missing ${ROOTFS_NAME}: ${ROOTFS}"

if [[ -z "${FIRECRACKER_BIN}" ]]; then
    for candidate in \
        "${REPO_ROOT}/build/cargo_target/x86_64-unknown-linux-musl/release/firecracker" \
        "${REPO_ROOT}/build/cargo_target/release/firecracker" \
        "${REPO_ROOT}/build/cargo_target/debug/firecracker" \
        "$(command -v firecracker 2>/dev/null || true)"; do
        if [[ -n "${candidate}" && -x "${candidate}" ]]; then
            FIRECRACKER_BIN="${candidate}"
            break
        fi
    done
fi
[[ -n "${FIRECRACKER_BIN}" && -x "${FIRECRACKER_BIN}" ]] || die "Firecracker binary not found (pass --firecracker)"

# 1. Verify manifest JSON & SHA-256 digests
if command -v jq >/dev/null 2>&1; then
    EXPECTED_VMLINUX_SHA="$(jq -r '.assets.vmlinux.sha256' "${MANIFEST}")"
    EXPECTED_ROOTFS_SHA="$(jq -r --arg name "${ROOTFS_NAME}" '.sha256[$name] // (if .assets.rootfs.filename == $name then .assets.rootfs.sha256 else empty end)' "${MANIFEST}")"
    ACTUAL_VMLINUX_SHA="$(sha256sum "${VMLINUX}" | awk '{print $1}')"
    ACTUAL_ROOTFS_SHA="$(sha256sum "${ROOTFS}" | awk '{print $1}')"
    [[ "${EXPECTED_VMLINUX_SHA}" == "${ACTUAL_VMLINUX_SHA}" ]] || die "vmlinux SHA-256 mismatch"
    [[ -n "${EXPECTED_ROOTFS_SHA}" ]] || die "manifest.json has no SHA-256 entry for ${ROOTFS_NAME}"
    [[ "${EXPECTED_ROOTFS_SHA}" == "${ACTUAL_ROOTFS_SHA}" ]] || die "${ROOTFS_NAME} SHA-256 mismatch"
    printf '[smoke-boot] Verified manifest.json SHA-256 digests (%s)\n' "${ROOTFS_NAME}"
fi

# 2. Verify 2 MiB alignment and filesystem header invariants
ROOTFS_SIZE="$(stat -c '%s' "${ROOTFS}")"
PMEM_ALIGNMENT=$((2 * 1024 * 1024))
[[ $(( ROOTFS_SIZE % PMEM_ALIGNMENT )) -eq 0 ]] || die "${ROOTFS_NAME} (${ROOTFS_SIZE}B) is not 2 MiB aligned"
if [[ "${EXPECTED_FS}" == "erofs" ]]; then
    SB_MAGIC="$(od -An -tx1 -j1024 -N4 "${ROOTFS}" | tr -d ' \n')"
    [[ "${SB_MAGIC}" == "e2e1f5e0" ]] || die "${ROOTFS_NAME} is not a valid EROFS image (magic=${SB_MAGIC})"
    BLKSZBITS_HEX="$(od -An -tx1 -j1036 -N1 "${ROOTFS}" | tr -d ' \n')"
    [[ $(( 1 << 16#${BLKSZBITS_HEX} )) -eq 4096 ]] || die "${ROOTFS_NAME} block size is not 4096B (required for DAX)"
    FEATURE_INCOMPAT="$(od -An -tu4 -j1104 -N4 "${ROOTFS}" | tr -d ' \n')"
    [[ $(( FEATURE_INCOMPAT & 0x04 )) -ne 0 ]] || die "${ROOTFS_NAME} lacks EROFS_FEATURE_INCOMPAT_CHUNKED_FILE (feature_incompat=${FEATURE_INCOMPAT})"
    [[ $(( FEATURE_INCOMPAT & 0x32 )) -eq 0 ]] || die "${ROOTFS_NAME} has compressed incompat features incompatible with FS_DAX (feature_incompat=${FEATURE_INCOMPAT})"
fi

# 3. Verify mandatory kernel configs if vmlinux.config is present
if [[ -f "${VMLINUX_CFG}" ]]; then
    EROFS_MISSING=()
    while IFS= read -r line; do
        line="${line%%#*}"
        line="$(printf '%s' "${line}" | tr -d '[:space:]')"
        [[ -n "${line}" ]] || continue
        if ! grep -qxF "${line}" "${VMLINUX_CFG}"; then
            if [[ "${EXPECTED_FS}" == "ext4" && "${line}" == CONFIG_EROFS_FS* ]]; then
                EROFS_MISSING+=("${line}")
            else
                die "Missing mandatory config in ${VMLINUX_CFG}: ${line}"
            fi
        fi
    done < "${SCRIPT_DIR}/kernel.fragment"
    if [[ ${#EROFS_MISSING[@]} -gt 0 ]]; then
        printf '[smoke-boot] WARNING: Pre-EROFS ext4 kernel config lacks (%s); rebuild vmlinux for EROFS support\n' "${EROFS_MISSING[*]}"
    else
        printf '[smoke-boot] Verified all mandatory CONFIG_* flags in vmlinux.config\n'
    fi
fi

TMP_DIR="$(mktemp -d /tmp/pumice-smoke-boot.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

CFG_JSON="${TMP_DIR}/vm-config.json"
CONSOLE_RAW="${TMP_DIR}/console.raw"
CONSOLE_LOG="${TMP_DIR}/console.log"
FC_LOG="${TMP_DIR}/firecracker.log"

cat > "${CFG_JSON}" <<EOF
{
  "boot-source": {
    "kernel_image_path": "${VMLINUX}",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off rootflags=dax init=/sbin/pumice-smoke-init pumice_smoke_poweroff=1"
  },
  "machine-config": {
    "vcpu_count": 1,
    "mem_size_mib": 128,
    "smt": false
  },
  "drives": [],
  "pmem": [
    {
      "id": "rootfs",
      "path_on_host": "${ROOTFS}",
      "root_device": true,
      "read_only": true
    }
  ],
  "entropy": {}
}
EOF

printf '[smoke-boot] Booting Firecracker (%s) with RO virtio-pmem + DAX...\n' "${FIRECRACKER_BIN}"
set +e
timeout "${TIMEOUT_SEC}" "${FIRECRACKER_BIN}" \
    --no-api \
    --config-file "${CFG_JSON}" \
    --log-path "${FC_LOG}" \
    </dev/null >"${CONSOLE_RAW}" 2>&1
RC=$?
set -e

tr -d '\r' < "${CONSOLE_RAW}" > "${CONSOLE_LOG}"

if [[ "${RC}" -ne 0 ]]; then
    printf '[smoke-boot] Firecracker exited with code %d. Firecracker log:\n' "${RC}" >&2
    tail -n 30 "${FC_LOG}" >&2 || true
    printf '[smoke-boot] Console tail:\n' >&2
    tail -n 60 "${CONSOLE_LOG}" >&2
    exit 1
fi

# Assert expected boot evidence
grep -q '^PUMICE_SMOKE_BOOT_OK$' "${CONSOLE_LOG}" || {
    printf '[smoke-boot] Missing PUMICE_SMOKE_BOOT_OK in serial output:\n' >&2
    cat "${CONSOLE_LOG}" >&2
    exit 1
}
grep -q '^PUMICE_SMOKE_OVERLAY_WRITE=ok$' "${CONSOLE_LOG}" || die "Overlayfs write check failed"
grep -q '^PUMICE_SMOKE_LOWER_RO=ok$' "${CONSOLE_LOG}" || die "Lower rootfs RO check failed"
grep -E "^PUMICE_SMOKE_PMEM_MOUNT=.*\b${EXPECTED_FS}\b.*\bro\b.*\bdax" "${CONSOLE_LOG}" >/dev/null || {
    printf '[smoke-boot] Root pmem mount did not report %s + ro + dax:\n' "${EXPECTED_FS}" >&2
    grep '^PUMICE_SMOKE_' "${CONSOLE_LOG}" >&2
    exit 1
}
if grep -qiE 'Kernel panic|DAX unsupported' "${CONSOLE_LOG}"; then
    printf '[smoke-boot] Detected kernel panic or DAX error:\n' >&2
    cat "${CONSOLE_LOG}" >&2
    exit 1
fi

printf '[smoke-boot] PASS! Serial boot summary:\n'
grep '^PUMICE_SMOKE_' "${CONSOLE_LOG}"
