#!/usr/bin/env bash
# Empirically boot-test Pumice offline assets (vmlinux + RO 2 MiB-aligned rootfs.ext4)
# with Firecracker over virtio-pmem (read_only=true, root_device=true) + DAX on /dev/kvm.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ASSETS_DIR="${PUMICE_ASSETS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pumice/assets/default}"
FIRECRACKER_BIN=""
TIMEOUT_SEC=15

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Verify manifest digests, 2 MiB alignment, and real Firecracker /dev/kvm boot over
read-only virtio-pmem + DAX + overlayfs.

Options:
  --assets-dir <dir>    Directory containing vmlinux, rootfs.ext4, manifest.json (default: ${ASSETS_DIR})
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
        --firecracker) FIRECRACKER_BIN="$2"; shift 2 ;;
        --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

ASSETS_DIR="$(cd "${ASSETS_DIR}" && pwd)"
VMLINUX="${ASSETS_DIR}/vmlinux"
ROOTFS="${ASSETS_DIR}/rootfs.ext4"
MANIFEST="${ASSETS_DIR}/manifest.json"
VMLINUX_CFG="${ASSETS_DIR}/vmlinux.config"

[[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not readable/writable"
[[ -f "${VMLINUX}" ]] || die "Missing vmlinux: ${VMLINUX}"
[[ -f "${ROOTFS}" ]] || die "Missing rootfs.ext4: ${ROOTFS}"
[[ -f "${MANIFEST}" ]] || die "Missing manifest.json: ${MANIFEST}"

if [[ -z "${FIRECRACKER_BIN}" ]]; then
    for candidate in \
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
    EXPECTED_ROOTFS_SHA="$(jq -r '.assets.rootfs.sha256' "${MANIFEST}")"
    ACTUAL_VMLINUX_SHA="$(sha256sum "${VMLINUX}" | awk '{print $1}')"
    ACTUAL_ROOTFS_SHA="$(sha256sum "${ROOTFS}" | awk '{print $1}')"
    [[ "${EXPECTED_VMLINUX_SHA}" == "${ACTUAL_VMLINUX_SHA}" ]] || die "vmlinux SHA-256 mismatch"
    [[ "${EXPECTED_ROOTFS_SHA}" == "${ACTUAL_ROOTFS_SHA}" ]] || die "rootfs.ext4 SHA-256 mismatch"
    printf '[smoke-boot] Verified manifest.json SHA-256 digests\n'
fi

# 2. Verify 2 MiB alignment
ROOTFS_SIZE="$(stat -c '%s' "${ROOTFS}")"
PMEM_ALIGNMENT=$((2 * 1024 * 1024))
[[ $(( ROOTFS_SIZE % PMEM_ALIGNMENT )) -eq 0 ]] || die "rootfs.ext4 (${ROOTFS_SIZE}B) is not 2 MiB aligned"

# 3. Verify mandatory kernel configs if vmlinux.config is present
if [[ -f "${VMLINUX_CFG}" ]]; then
    while IFS= read -r line; do
        line="${line%%#*}"
        line="$(printf '%s' "${line}" | tr -d '[:space:]')"
        [[ -n "${line}" ]] || continue
        grep -qxF "${line}" "${VMLINUX_CFG}" || die "Missing mandatory config in ${VMLINUX_CFG}: ${line}"
    done < "${SCRIPT_DIR}/kernel.fragment"
    printf '[smoke-boot] Verified all mandatory CONFIG_* flags in vmlinux.config\n'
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
grep -E '^PUMICE_SMOKE_PMEM_MOUNT=.*\bro\b.*\bdax' "${CONSOLE_LOG}" >/dev/null || {
    printf '[smoke-boot] Root pmem mount did not report ro + dax:\n' >&2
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
