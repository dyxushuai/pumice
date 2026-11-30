// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Defines state structures for saving/restoring a Firecracker microVM.

use std::fmt::Debug;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::forget;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use userfaultfd::{FeatureFlags, Uffd, UffdBuilder};
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::vcpu::get_manufacturer_id_from_host;
use crate::builder::{self, BuildMicrovmFromSnapshotError};
use crate::cpu_config::templates::StaticCpuTemplate;
#[cfg(target_arch = "x86_64")]
use crate::cpu_config::x86_64::cpuid::CpuidTrait;
#[cfg(target_arch = "x86_64")]
use crate::cpu_config::x86_64::cpuid::common::get_vendor_id_from_host;
// Re-exported so external crates inspecting a `MicrovmState` snapshot can match on the
// serialised virtio transport variant.
pub use crate::device_manager::VirtioDevicesState;
use crate::device_manager::persist::{DeviceStates, VirtioDeviceState};
use crate::device_manager::{DevicePersistError, DevicesState};
use crate::devices::virtio::block::persist::BlockState;
use crate::logger::{info, warn};
use crate::resources::VmResources;
use crate::seccomp::BpfThreadMap;
use crate::snapshot::Snapshot;
use crate::utils::{Version, u64_to_usize};
use crate::vmm_config::boot_source::BootSourceConfig;
use crate::vmm_config::instance_info::InstanceInfo;
use crate::vmm_config::machine_config::{HugePageConfig, MachineConfigError, MachineConfigUpdate};
use crate::vmm_config::memory_hotplug::MemoryHotplugConfigError;
use crate::vmm_config::snapshot::{CreateSnapshotParams, LoadSnapshotParams, MemBackendType};
use crate::vstate::kvm::KvmState;
use crate::vstate::memory::{
    self, GuestMemoryState, GuestRegionMmap, GuestRegionType, MemoryError,
};
use crate::vstate::vcpu::{VcpuSendEventError, VcpuState};
use crate::vstate::vm::{VmError, VmState};
use crate::{EventManager, Vmm, vstate};

/// Holds information related to the VM that is not part of VmState.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct VmInfo {
    /// Guest memory size.
    pub mem_size_mib: u64,
    /// smt information
    pub smt: bool,
    /// CPU template type
    pub cpu_template: StaticCpuTemplate,
    /// Boot source information.
    pub boot_source: BootSourceConfig,
    /// Huge page configuration
    pub huge_pages: HugePageConfig,
    /// Number of PCIe hot-plug ports
    pub pcie_hotplug_ports: u8,
}

impl From<&VmResources> for VmInfo {
    fn from(value: &VmResources) -> Self {
        Self {
            mem_size_mib: value.machine_config.mem_size_mib as u64,
            smt: value.machine_config.smt,
            cpu_template: StaticCpuTemplate::from(&value.machine_config.cpu_template),
            boot_source: value.boot_source.config.clone(),
            huge_pages: value.machine_config.huge_pages,
            pcie_hotplug_ports: value.machine_config.pcie_hotplug_ports,
        }
    }
}

impl From<&Vmm> for VmInfo {
    fn from(value: &Vmm) -> Self {
        let machine_config = &value.machine_config;
        Self {
            mem_size_mib: machine_config.mem_size_mib as u64,
            smt: machine_config.smt,
            cpu_template: StaticCpuTemplate::from(&machine_config.cpu_template),
            boot_source: value.boot_source_config.clone(),
            huge_pages: machine_config.huge_pages,
            pcie_hotplug_ports: machine_config.pcie_hotplug_ports,
        }
    }
}

/// Parameters for an in-place microVM rollback (`PUT /vm/rollback`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackParams {
    /// Optional explicit epoch identifier for the post-rollback epoch.
    /// When omitted, the VMM increments its monotonic rollback counter by 1.
    #[serde(default)]
    pub epoch_id: Option<u64>,
}

/// Metrics and metadata returned after a successful in-place rollback (`PUT /vm/rollback`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackResult {
    /// Monotonic epoch identifier active after this rollback.
    pub epoch_id: u64,
    /// Number of dirty 4 KiB host pages reverted via `MADV_DONTNEED`.
    pub dirty_pages_discarded: u64,
    /// End-to-end rollback latency measured inside the VMM in microseconds.
    pub rollback_us: u64,
}

/// Error type for [`Vmm::rollback`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum RollbackError {
    /// Rollback is not supported on {0} VMs.
    NotSupportedOnVmType(&'static str),
    /// Rollback requires a snapshot-restored microVM with MAP_PRIVATE file-backed memory and dirty
    /// page tracking enabled.
    NoBaseline,
    /// Guest memory is not eligible for in-place rollback (requires MAP_PRIVATE file-backed mapping
    /// with dirty page tracking).
    MemoryNotEligible,
    /// Rollback is only supported for MMIO VirtIO transports.
    UnsupportedTransport,
    /// Rollback is only supported on x86_64.
    UnsupportedArchitecture,
    /// Live vCPU count ({live}) does not match saved baseline ({saved}).
    VcpuCountMismatch {
        /// Number of live vCPU threads.
        live: usize,
        /// Number of vCPUs recorded in the cached `C0` baseline.
        saved: usize,
    },
    /// Failed to pause vCPUs before rollback: {0}
    PauseVcpus(crate::VmmError),
    /// Failed to resume vCPUs after rollback: {0}
    ResumeVcpus(crate::VmmError),
    /// Failed to collect dirty page bitmap: {0}
    DirtyBitmap(VmError),
    /// Failed to revert dirty guest memory pages: {0}
    RevertMemory(MemoryError),
    /// Failed to restore KVM VM state: {0}
    RestoreVmState(crate::vstate::vm::KvmVmError),
    /// Failed to signal vCPU thread during rollback: {0}
    SignalVcpu(VcpuSendEventError),
    /// Unexpected response from vCPU thread during rollback.
    UnexpectedVcpuResponse,
    /// vCPU refused state restore: {0}
    VcpuNotAllowed(String),
    /// Failed to restore vCPU state: {0}
    RestoreVcpuState(crate::vstate::vcpu::VcpuError),
    /// Failed to reset MMIO devices: {0}
    ResetMmioDevices(#[from] crate::device_manager::mmio::MmioRollbackError),
    /// Failed to refresh ACPI devices (VmGenId/VmClock): {0}
    RefreshAcpi(#[from] crate::device_manager::acpi::ACPIDeviceError),
}

/// Contains the necessary state for saving/restoring a microVM.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct MicrovmState {
    /// Miscellaneous VM info.
    pub vm_info: VmInfo,
    /// KVM KVM state.
    pub kvm_state: KvmState,
    /// VM KVM state.
    pub vm_state: VmState,
    /// Vcpu states.
    pub vcpu_states: Vec<VcpuState>,
    /// Device states.
    pub device_states: DevicesState,
}

/// This describes the mapping between Firecracker base virtual address and
/// offset in the buffer or file backend for a guest memory region. It is used
/// to tell an external process/thread where to populate the guest memory data
/// for this range.
///
/// E.g. Guest memory contents for a region of `size` bytes can be found in the
/// backend at `offset` bytes from the beginning, and should be copied/populated
/// into `base_host_address`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestRegionUffdMapping {
    /// Base host virtual address where the guest memory contents for this
    /// region should be copied/populated.
    pub base_host_virt_addr: u64,
    /// Region size.
    pub size: usize,
    /// Offset in the backend file/buffer where the region contents are.
    pub offset: u64,
    /// The configured page size for this memory region.
    pub page_size: usize,
    /// The configured page size **in bytes** for this memory region. The name is
    /// wrong but cannot be changed due to being API, so this field is deprecated,
    /// to be removed in 2.0.
    #[deprecated]
    pub page_size_kib: usize,
}

/// Errors related to saving and restoring Microvm state.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MicrovmStateError {
    /// Operation not allowed: {0}
    NotAllowed(String),
    /// Cannot restore devices: {0}
    RestoreDevices(#[from] DevicePersistError),
    /// Cannot save Vcpu state: {0}
    SaveVcpuState(vstate::vcpu::VcpuError),
    /// Cannot save KvmVm state: {0}
    SaveVmState(vstate::vm::KvmVmError),
    /// Cannot signal Vcpu: {0}
    SignalVcpu(VcpuSendEventError),
    /// Vcpu is in unexpected state.
    UnexpectedVcpuResponse,
}

/// Errors associated with creating a snapshot.
#[rustfmt::skip]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum CreateSnapshotError {
    /// Cannot get dirty bitmap: {0}
    DirtyBitmap(#[from] VmError),
    /// Cannot write memory file: {0}
    Memory(#[from] MemoryError),
    /// Cannot perform {0} on the memory backing file: {1}
    MemoryBackingFile(&'static str, io::Error),
    /// Cannot save the microVM state: {0}
    MicrovmState(MicrovmStateError),
    /// Cannot serialize the microVM state: {0}
    SerializeMicrovmState(#[from] crate::snapshot::SnapshotError),
    /// Cannot perform {0} on the snapshot backing file: {1}
    SnapshotBackingFile(&'static str, io::Error),
}

/// Snapshot version
pub const SNAPSHOT_VERSION: Version = Version::new(13, 0, 0);

/// Creates a Microvm snapshot.
pub fn create_snapshot(
    vmm: &mut Vmm,
    vm_info: &VmInfo,
    params: &CreateSnapshotParams,
) -> Result<(), CreateSnapshotError> {
    vmm.can_snapshot(params.snapshot_type)
        .map_err(CreateSnapshotError::MicrovmState)?;

    let microvm_state = vmm
        .save_state(vm_info)
        .map_err(CreateSnapshotError::MicrovmState)?;

    snapshot_state_to_file(
        &microvm_state,
        &params.snapshot_path,
        params.sync_snapshot_files,
    )?;

    let kvm_vm = vmm.vm.as_kvm().ok_or_else(|| {
        CreateSnapshotError::MicrovmState(MicrovmStateError::NotAllowed(
            "snapshot requires KVM".into(),
        ))
    })?;
    // Devices record which queue pages they wrote, but only report them to the dirty bitmap
    // when asked, to keep the data path free of contention on the bitmap.
    vmm.device_manager.commit_dirty();

    // When capturing a Full snapshot from a rollback-eligible VM (e.g. creating child checkpoint
    // C1 from a sandbox forked from C0), retain accumulated dirty bits so a later in-place
    // rollback on this VM still reverts pages dirtied before the snapshot.
    let preserve_dirty_bitmap = vmm.c0_baseline.is_some()
        && params.snapshot_type == crate::vmm_config::snapshot::SnapshotType::Full;
    kvm_vm.snapshot_memory_to_path(
        &params.mem_file_path,
        params.snapshot_type,
        params.sync_snapshot_files,
        preserve_dirty_bitmap,
    )?;
    // The memory file now holds all of the guest memory, so Diff snapshots can build on it
    vmm.can_create_diff_snapshots = true;

    Ok(())
}

fn snapshot_state_to_file(
    microvm_state: &MicrovmState,
    snapshot_path: &Path,
    sync_snapshot_files: bool,
) -> Result<(), CreateSnapshotError> {
    use self::CreateSnapshotError::*;
    let mut snapshot_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(snapshot_path)
        .map_err(|err| SnapshotBackingFile("open", err))?;

    let snapshot = Snapshot::new(microvm_state);
    snapshot.save(&mut snapshot_file)?;
    snapshot_file
        .flush()
        .map_err(|err| SnapshotBackingFile("flush", err))?;
    if sync_snapshot_files {
        snapshot_file
            .sync_all()
            .map_err(|err| SnapshotBackingFile("sync_all", err))?;
    }
    Ok(())
}

/// Validates that snapshot CPU vendor matches the host CPU vendor.
///
/// # Errors
///
/// When:
/// - Failed to read host vendor.
/// - Failed to read snapshot vendor.
#[cfg(target_arch = "x86_64")]
pub fn validate_cpu_vendor(microvm_state: &MicrovmState) {
    let host_vendor_id = get_vendor_id_from_host();
    let snapshot_vendor_id = microvm_state.vcpu_states[0].cpuid.vendor_id();
    match (host_vendor_id, snapshot_vendor_id) {
        (Ok(host_id), Some(snapshot_id)) => {
            info!("Host CPU vendor ID: {host_id:?}");
            info!("Snapshot CPU vendor ID: {snapshot_id:?}");
            if host_id != snapshot_id {
                warn!("Host CPU vendor ID differs from the snapshotted one",);
            }
        }
        (Ok(host_id), None) => {
            info!("Host CPU vendor ID: {host_id:?}");
            warn!("Snapshot CPU vendor ID: couldn't get from the snapshot");
        }
        (Err(_), Some(snapshot_id)) => {
            warn!("Host CPU vendor ID: couldn't get from the host");
            info!("Snapshot CPU vendor ID: {snapshot_id:?}");
        }
        (Err(_), None) => {
            warn!("Host CPU vendor ID: couldn't get from the host");
            warn!("Snapshot CPU vendor ID: couldn't get from the snapshot");
        }
    }
}

/// Validate that Snapshot Manufacturer ID matches
/// the one from the Host
///
/// The manufacturer ID for the Snapshot is taken from each VCPU state.
/// # Errors
///
/// When:
/// - Failed to read host vendor.
/// - Failed to read snapshot vendor.
#[cfg(target_arch = "aarch64")]
pub fn validate_cpu_manufacturer_id(microvm_state: &MicrovmState) {
    let host_cpu_id = get_manufacturer_id_from_host();
    let snapshot_cpu_id = microvm_state.vcpu_states[0].regs.manifacturer_id();
    match (host_cpu_id, snapshot_cpu_id) {
        (Some(host_id), Some(snapshot_id)) => {
            info!("Host CPU manufacturer ID: {host_id:?}");
            info!("Snapshot CPU manufacturer ID: {snapshot_id:?}");
            if host_id != snapshot_id {
                warn!("Host CPU manufacturer ID differs from the snapshotted one",);
            }
        }
        (Some(host_id), None) => {
            info!("Host CPU manufacturer ID: {host_id:?}");
            warn!("Snapshot CPU manufacturer ID: couldn't get from the snapshot");
        }
        (None, Some(snapshot_id)) => {
            warn!("Host CPU manufacturer ID: couldn't get from the host");
            info!("Snapshot CPU manufacturer ID: {snapshot_id:?}");
        }
        (None, None) => {
            warn!("Host CPU manufacturer ID: couldn't get from the host");
            warn!("Snapshot CPU manufacturer ID: couldn't get from the snapshot");
        }
    }
}
/// Error type for [`snapshot_state_sanity_check`].
#[derive(Debug, thiserror::Error, displaydoc::Display, PartialEq, Eq)]
pub enum SnapShotStateSanityCheckError {
    /// No memory region defined.
    NoMemory,
    /// No DRAM memory region defined.
    NoDramMemory,
    /// DRAM memory has more than a single slot.
    DramMemoryTooManySlots,
    /// DRAM memory is unplugged.
    DramMemoryUnplugged,
    /// Hotpluggable memory needs exactly one region and a memory hotplug device.
    HotpluggableMemoryMismatch,
    /// Memory hotplug device size of {0} bytes is not a whole number of MiB that fits in 32 bits.
    MemoryHotplugSizeNotMib(u64),
    /// Memory hotplug config error: {0}
    MemoryHotplugConfig(#[from] MemoryHotplugConfigError),
    /// Memory hotplug device {0} is not a multiple of its block size.
    MemoryHotplugDeviceUnaligned(&'static str),
    /// Memory hotplug device {0} is larger than its region.
    MemoryHotplugDeviceTooLarge(&'static str),
    /// Memory hotplug device does not have one plugged bit per block.
    MemoryHotplugBlockCountMismatch,
    /// Hotpluggable memory region does not match the device's address, size or slot count.
    MemoryHotplugRegionMismatch,
    /// Hotpluggable memory slot {0} plug state does not match its blocks.
    MemoryHotplugSlotMismatch(usize),
}

/// Performs sanity checks against the state file and returns specific errors.
pub fn snapshot_state_sanity_check(
    microvm_state: &MicrovmState,
) -> Result<(), SnapShotStateSanityCheckError> {
    // Check that the snapshot contains at least 1 mem region, that at least one is Dram,
    // that Dram region contains a single plugged slot, and that a hotpluggable region matches
    // the memory hotplug device.
    // Upper bound check will be done when creating guest memory by comparing against
    // KVM max supported value kvm_context.max_memslots().
    let regions = &microvm_state.vm_state.memory.regions;

    if regions.is_empty() {
        return Err(SnapShotStateSanityCheckError::NoMemory);
    }

    if !regions
        .iter()
        .any(|r| r.region_type == GuestRegionType::Dram)
    {
        return Err(SnapShotStateSanityCheckError::NoDramMemory);
    }

    for dram_region in regions
        .iter()
        .filter(|r| r.region_type == GuestRegionType::Dram)
    {
        if dram_region.plugged.len() != 1 {
            return Err(SnapShotStateSanityCheckError::DramMemoryTooManySlots);
        }

        if !dram_region.plugged[0] {
            return Err(SnapShotStateSanityCheckError::DramMemoryUnplugged);
        }
    }

    let memory_device = match &microvm_state.device_states.virtio_state {
        VirtioDevicesState::Mmio(mmio_state) => mmio_state
            .memory_device
            .as_ref()
            .map(|device| &device.device_state),
        VirtioDevicesState::Pci(pci_state) => pci_state
            .virtio_devices
            .memory_device
            .as_ref()
            .map(|device| &device.device_state),
    };
    let mut hotpluggable = regions
        .iter()
        .filter(|r| r.region_type == GuestRegionType::Hotpluggable);
    match (hotpluggable.next(), hotpluggable.next(), memory_device) {
        (None, _, None) => {}
        (Some(region), None, Some(device)) => device.validate_layout(region)?,
        _ => return Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch),
    }

    #[cfg(target_arch = "x86_64")]
    validate_cpu_vendor(microvm_state);
    #[cfg(target_arch = "aarch64")]
    validate_cpu_manufacturer_id(microvm_state);

    Ok(())
}

/// Error type for [`restore_from_snapshot`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum RestoreFromSnapshotError {
    /// Failed to get snapshot state from file: {0}
    File(#[from] SnapshotStateFromFileError),
    /// Invalid snapshot state: {0}
    Invalid(#[from] SnapShotStateSanityCheckError),
    /// Failed to load guest memory: {0}
    GuestMemory(#[from] RestoreFromSnapshotGuestMemoryError),
    /// Failed to build microVM from snapshot: {0}
    Build(#[from] BuildMicrovmFromSnapshotError),
}
/// Sub-Error type for [`restore_from_snapshot`] to contain either [`GuestMemoryFromFileError`] or
/// [`GuestMemoryFromUffdError`] within [`RestoreFromSnapshotError`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum RestoreFromSnapshotGuestMemoryError {
    /// Error creating guest memory from file: {0}
    File(#[from] GuestMemoryFromFileError),
    /// Error creating guest memory from uffd: {0}
    Uffd(#[from] GuestMemoryFromUffdError),
}

/// Loads a Microvm snapshot producing a 'paused' Microvm.
pub fn restore_from_snapshot(
    instance_info: &InstanceInfo,
    event_manager: &mut EventManager,
    seccomp_filters: &BpfThreadMap,
    params: &LoadSnapshotParams,
    vm_resources: &mut VmResources,
) -> Result<Arc<Mutex<Vmm>>, RestoreFromSnapshotError> {
    let mut microvm_state = snapshot_state_from_file(&params.snapshot_path)?;
    match &mut microvm_state.device_states.virtio_state {
        VirtioDevicesState::Mmio(devices) => apply_device_overrides(devices, params)?,
        VirtioDevicesState::Pci(pci) => apply_device_overrides(&mut pci.virtio_devices, params)?,
    }

    let track_dirty_pages = params.track_dirty_pages;

    let vcpu_count = microvm_state
        .vcpu_states
        .len()
        .try_into()
        .map_err(|_| MachineConfigError::InvalidVcpuCount)
        .map_err(BuildMicrovmFromSnapshotError::VmUpdateConfig)?;

    // Due to questionable past API design decisions whether the restored VM
    // uses PCI is decided by the snapshot and not by the --enable-pci flag of
    // the process doing the restore. Set the option based on the snapshot
    // state.
    let pci_enabled = matches!(
        microvm_state.device_states.virtio_state,
        VirtioDevicesState::Pci(_)
    );
    if pci_enabled != vm_resources.pci_enabled {
        warn!(
            "The snapshot's PCI configuration does not match --enable-pci; following the snapshot \
             configuration."
        );
    }
    vm_resources.pci_enabled = pci_enabled;

    vm_resources
        .update_machine_config(&MachineConfigUpdate {
            vcpu_count: Some(vcpu_count),
            mem_size_mib: Some(u64_to_usize(microvm_state.vm_info.mem_size_mib)),
            smt: Some(microvm_state.vm_info.smt),
            cpu_template: Some(microvm_state.vm_info.cpu_template),
            track_dirty_pages: Some(track_dirty_pages),
            huge_pages: Some(params.huge_pages.resolve(microvm_state.vm_info.huge_pages)),
            pcie_hotplug_ports: Some(microvm_state.vm_info.pcie_hotplug_ports),
            #[cfg(feature = "gdb")]
            gdb_socket_path: None,
        })
        .map_err(BuildMicrovmFromSnapshotError::VmUpdateConfig)?;

    // Some sanity checks before building the microvm.
    snapshot_state_sanity_check(&microvm_state)?;

    let mem_backend_path = &params.mem_backend.backend_path;
    let mem_state = &microvm_state.vm_state.memory;

    let (guest_memory, uffd) = match params.mem_backend.backend_type {
        MemBackendType::File => {
            if vm_resources.machine_config.huge_pages.is_hugetlbfs() {
                return Err(RestoreFromSnapshotGuestMemoryError::File(
                    GuestMemoryFromFileError::HugetlbfsSnapshot,
                )
                .into());
            }
            (
                guest_memory_from_file(
                    mem_backend_path,
                    mem_state,
                    track_dirty_pages,
                    vm_resources.machine_config.huge_pages,
                )
                .map_err(RestoreFromSnapshotGuestMemoryError::File)?,
                None,
            )
        }
        MemBackendType::Uffd => guest_memory_from_uffd(
            mem_backend_path,
            mem_state,
            track_dirty_pages,
            vm_resources.machine_config.huge_pages,
        )
        .map_err(RestoreFromSnapshotGuestMemoryError::Uffd)?,
    };
    builder::build_microvm_from_snapshot(
        instance_info,
        event_manager,
        microvm_state,
        guest_memory,
        uffd,
        seccomp_filters,
        vm_resources,
        params.clock_realtime,
        params.prefault_memory,
    )
    .map_err(RestoreFromSnapshotError::Build)
}

/// Points the saved state of each device named in `params` at its new host resource, so that the
/// snapshot can be restored where that resource is at a different location.
fn apply_device_overrides<Tr>(
    devices: &mut DeviceStates<Tr>,
    params: &LoadSnapshotParams,
) -> Result<(), SnapshotStateFromFileError> {
    for entry in &params.network_overrides {
        device_state_mut(&mut devices.net_devices, &entry.iface_id)
            .ok_or(SnapshotStateFromFileError::UnknownNetworkDevice)?
            .tap_if_name
            .clone_from(&entry.host_dev_name);
    }
    if let Some(entry) = &params.vsock_override {
        devices
            .vsock_device
            .as_mut()
            .ok_or(SnapshotStateFromFileError::UnknownVsockDevice)?
            .device_state
            .backend
            .uds_path
            .clone_from(&entry.uds_path);
    }
    if let Some(entry) = &params.console_override {
        let console = devices
            .console_device
            .as_mut()
            .ok_or(SnapshotStateFromFileError::UnknownConsoleDevice)?;
        console.device_state.uds_path.clone_from(&entry.uds_path);
        if let Some(epoch_id) = entry.epoch_id {
            console.device_state.epoch_id = epoch_id;
        }
    }
    for entry in &params.drive_overrides {
        match device_state_mut(&mut devices.block_devices, &entry.drive_id)
            .ok_or(SnapshotStateFromFileError::UnknownBlockDevice)?
        {
            BlockState::Virtio(state) => state.disk_path.clone_from(&entry.path_on_host),
            // vhost-user-block devices cannot be snapshotted; only a crafted snapshot gets here.
            BlockState::VhostUser(_) => return Err(SnapshotStateFromFileError::VhostUserDrive),
        }
    }
    for entry in &params.pmem_overrides {
        device_state_mut(&mut devices.pmem_devices, &entry.id)
            .ok_or(SnapshotStateFromFileError::UnknownPmemDevice)?
            .config
            .path_on_host
            .clone_from(&entry.path_on_host);
    }
    Ok(())
}

/// Returns the saved state of the device with ID `device_id`.
fn device_state_mut<'a, T, Tr>(
    devices: &'a mut [VirtioDeviceState<T, Tr>],
    device_id: &str,
) -> Option<&'a mut T> {
    devices
        .iter_mut()
        .find(|dev| dev.device_id == device_id)
        .map(|dev| &mut dev.device_state)
}

/// Error type for [`snapshot_state_from_file`]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum SnapshotStateFromFileError {
    /// Failed to open snapshot file: {0}
    Open(#[from] std::io::Error),
    /// Failed to load snapshot state from file: {0}
    Load(#[from] crate::snapshot::SnapshotError),
    /// Unknown Network Device.
    UnknownNetworkDevice,
    /// Unknown Vsock Device.
    UnknownVsockDevice,
    /// Unknown Console Device.
    UnknownConsoleDevice,
    /// Unknown Block Device.
    UnknownBlockDevice,
    /// Cannot override the backing file of a vhost-user block device.
    VhostUserDrive,
    /// Unknown Pmem Device.
    UnknownPmemDevice,
}

fn snapshot_state_from_file(
    snapshot_path: &Path,
) -> Result<MicrovmState, SnapshotStateFromFileError> {
    let mut snapshot_reader = File::open(snapshot_path)?;
    let snapshot = Snapshot::load(&mut snapshot_reader)?;

    Ok(snapshot.data)
}

/// Error type for [`guest_memory_from_file`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum GuestMemoryFromFileError {
    /// Failed to load guest memory: {0}
    File(#[from] std::io::Error),
    /// Failed to restore guest memory: {0}
    Restore(#[from] MemoryError),
    /// Cannot restore hugetlbfs backed snapshot by mapping the memory file. Please use uffd.
    HugetlbfsSnapshot,
}

fn guest_memory_from_file(
    mem_file_path: &Path,
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, GuestMemoryFromFileError> {
    let mem_file = File::open(mem_file_path)?;
    let guest_mem = memory::snapshot_file(
        mem_file,
        &mem_state.regions(),
        track_dirty_pages,
        huge_pages,
    )?;
    Ok(guest_mem)
}

/// Error type for [`guest_memory_from_uffd`]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum GuestMemoryFromUffdError {
    /// Failed to restore guest memory: {0}
    Restore(#[from] MemoryError),
    /// Failed to UFFD object: {0}
    Create(userfaultfd::Error),
    /// Failed to register memory address range with the userfaultfd object: {0}
    Register(userfaultfd::Error),
    /// Failed to connect to UDS Unix stream: {0}
    Connect(#[from] std::io::Error),
    /// Failed to sends file descriptor: {0}
    Send(#[from] vmm_sys_util::errno::Error),
}

fn guest_memory_from_uffd(
    mem_uds_path: &Path,
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<(Vec<GuestRegionMmap>, Option<Uffd>), GuestMemoryFromUffdError> {
    let (guest_memory, backend_mappings) =
        create_guest_memory(mem_state, track_dirty_pages, huge_pages)?;

    let mut uffd_builder = UffdBuilder::new();

    // We only make use of this if balloon devices are present, but we can enable it unconditionally
    // because the only place the kernel checks this is in a hook from madvise, e.g. it doesn't
    // actively change the behavior of UFFD, only passively. Without balloon devices
    // we never call madvise anyway, so no need to put this into a conditional.
    uffd_builder.require_features(FeatureFlags::EVENT_REMOVE);

    let uffd = uffd_builder
        .close_on_exec(true)
        .non_blocking(true)
        .user_mode_only(false)
        .create()
        .map_err(GuestMemoryFromUffdError::Create)?;

    for mem_region in guest_memory.iter() {
        uffd.register(mem_region.as_ptr().cast(), mem_region.size() as _)
            .map_err(GuestMemoryFromUffdError::Register)?;
    }

    send_uffd_handshake(mem_uds_path, &backend_mappings, &uffd)?;

    Ok((guest_memory, Some(uffd)))
}

fn create_guest_memory(
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<(Vec<GuestRegionMmap>, Vec<GuestRegionUffdMapping>), GuestMemoryFromUffdError> {
    let guest_memory = memory::anonymous(&mem_state.regions(), track_dirty_pages, huge_pages)?;
    let mut backend_mappings = Vec::with_capacity(guest_memory.len());
    let mut offset = 0;
    for mem_region in guest_memory.iter() {
        #[allow(deprecated)]
        backend_mappings.push(GuestRegionUffdMapping {
            base_host_virt_addr: mem_region.as_ptr() as u64,
            size: mem_region.size(),
            offset,
            page_size: huge_pages.page_size(),
            page_size_kib: huge_pages.page_size(),
        });
        offset += mem_region.size() as u64;
    }

    Ok((guest_memory, backend_mappings))
}

fn send_uffd_handshake(
    mem_uds_path: &Path,
    backend_mappings: &[GuestRegionUffdMapping],
    uffd: &impl AsRawFd,
) -> Result<(), GuestMemoryFromUffdError> {
    // This is safe to unwrap() because we control the contents of the vector
    // (i.e GuestRegionUffdMapping entries).
    let backend_mappings = serde_json::to_string(backend_mappings).unwrap();

    let socket = UnixStream::connect(mem_uds_path)?;
    socket.send_with_fd(
        backend_mappings.as_bytes(),
        // In the happy case we can close the fd since the other process has it open and is
        // using it to serve us pages.
        //
        // The problem is that if other process crashes/exits, firecracker guest memory
        // will simply revert to anon-mem behavior which would lead to silent errors and
        // undefined behavior.
        //
        // To tackle this scenario, the page fault handler can notify Firecracker of any
        // crashes/exits. There is no need for Firecracker to explicitly send its process ID.
        // The external process can obtain Firecracker's PID by calling `getsockopt` with
        // `libc::SO_PEERCRED` option like so:
        //
        // let mut val = libc::ucred { pid: 0, gid: 0, uid: 0 };
        // let mut ucred_size: u32 = mem::size_of::<libc::ucred>() as u32;
        // libc::getsockopt(
        //      socket.as_raw_fd(),
        //      libc::SOL_SOCKET,
        //      libc::SO_PEERCRED,
        //      &mut val as *mut _ as *mut _,
        //      &mut ucred_size as *mut libc::socklen_t,
        // );
        //
        // Per this linux man page: https://man7.org/linux/man-pages/man7/unix.7.html,
        // `SO_PEERCRED` returns the credentials (PID, UID and GID) of the peer process
        // connected to this socket. The returned credentials are those that were in effect
        // at the time of the `connect` call.
        //
        // Moreover, Firecracker holds a copy of the UFFD fd as well, so that even if the
        // page fault handler process does not tear down Firecracker when necessary, the
        // uffd will still be alive but with no one to serve faults, leading to guest freeze.
        uffd.as_raw_fd(),
    )?;

    // We prevent Rust from closing the socket file descriptor to avoid a potential race condition
    // between the mappings message and the connection shutdown. If the latter arrives at the UFFD
    // handler first, the handler never sees the mappings.
    forget(socket);

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::Vmm;
    #[cfg(target_arch = "x86_64")]
    use crate::builder::tests::insert_vmclock_device;
    #[cfg(target_arch = "x86_64")]
    use crate::builder::tests::insert_vmgenid_device;
    use crate::builder::tests::{
        CustomBlockConfig, default_kernel_cmdline, default_vmm, default_vmm_with_pci,
        insert_balloon_device, insert_block_devices, insert_net_device, insert_pmem_devices,
        insert_virtio_mem_device, insert_vsock_device,
    };
    #[cfg(target_arch = "aarch64")]
    use crate::construct_kvm_mpidrs;
    use crate::devices::virtio::block::CacheType;
    use crate::devices::virtio::mem::device::test_utils::default_hotpluggable_region;
    use crate::snapshot::Persist;
    use crate::vmm_config::balloon::BalloonDeviceConfig;
    use crate::vmm_config::memory_hotplug::MemoryHotplugConfig;
    use crate::vmm_config::net::NetworkInterfaceConfig;
    use crate::vmm_config::pmem::PmemConfig;
    use crate::vmm_config::snapshot::{
        DriveOverride, MemBackendConfig, NetworkOverride, PmemOverride, SnapshotLoadHugePageConfig,
        SnapshotType, VsockOverride,
    };
    use crate::vmm_config::vsock::tests::default_config;
    use crate::vstate::memory::{GuestMemoryRegionState, GuestRegionType};

    fn vmm_with_devices(mut vmm: Vmm) -> Vmm {
        let mut event_manager = EventManager::new().expect("Cannot create EventManager");
        let mut cmdline = default_kernel_cmdline();

        // Add a balloon device.
        let balloon_config = BalloonDeviceConfig {
            amount_mib: 0,
            deflate_on_oom: false,
            stats_polling_interval_s: 0,
            free_page_hinting: false,
            free_page_reporting: false,
        };
        insert_balloon_device(&mut vmm, &mut cmdline, &mut event_manager, balloon_config);

        // Add a block device.
        let drive_id = String::from("root");
        let block_configs = vec![CustomBlockConfig::new(
            drive_id,
            true,
            None,
            true,
            CacheType::Unsafe,
        )];
        insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);

        // Add net device.
        let network_interface = NetworkInterfaceConfig {
            iface_id: String::from("netif"),
            host_dev_name: String::from("hostname"),
            guest_mac: None,
            mtu: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
            dmb_size_mib: None,
        };
        insert_net_device(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            network_interface,
        );

        // Add vsock device.
        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();
        let vsock_config = default_config(&tmp_sock_file);

        insert_vsock_device(&mut vmm, &mut cmdline, &mut event_manager, vsock_config);

        // Add pmem device. Its saved state only records the backing file path, so the file
        // does not need to outlive this function.
        let pmem_config = PmemConfig {
            id: String::from("pmem"),
            path_on_host: String::new(),
            root_device: false,
            read_only: false,
            rate_limiter: None,
        };
        insert_pmem_devices(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            vec![pmem_config],
        );

        #[cfg(target_arch = "x86_64")]
        insert_vmgenid_device(&mut vmm);
        #[cfg(target_arch = "x86_64")]
        insert_vmclock_device(&mut vmm);

        vmm
    }

    #[test]
    fn test_microvm_state_snapshot() {
        let vmm = vmm_with_devices(default_vmm());
        let states = vmm.device_manager.save();

        // Only checking that all devices are saved, actual device state
        // is tested by that device's tests.
        let VirtioDevicesState::Mmio(mmio_state) = &states.virtio_state else {
            panic!("expected MMIO virtio device state");
        };
        assert_eq!(mmio_state.block_devices.len(), 1);
        assert_eq!(mmio_state.net_devices.len(), 1);
        assert!(mmio_state.vsock_device.is_some());
        assert!(mmio_state.balloon_device.is_some());

        let vcpu_states = vec![VcpuState::default()];
        #[cfg(target_arch = "aarch64")]
        let mpidrs = construct_kvm_mpidrs(&vcpu_states);
        let microvm_state = MicrovmState {
            device_states: states,
            vcpu_states,
            kvm_state: Default::default(),
            vm_info: VmInfo {
                mem_size_mib: 1u64,
                ..Default::default()
            },
            #[cfg(target_arch = "aarch64")]
            vm_state: vmm.vm.as_kvm().unwrap().save_state(&mpidrs).unwrap(),
            #[cfg(target_arch = "x86_64")]
            vm_state: vmm.vm.as_kvm().unwrap().save_state().unwrap(),
        };

        let serialized_data = bitcode::serialize(&microvm_state).unwrap();

        let restored_microvm_state: MicrovmState = bitcode::deserialize(&serialized_data).unwrap();

        assert_eq!(restored_microvm_state.vm_info, microvm_state.vm_info);
        let (VirtioDevicesState::Mmio(restored_mmio), VirtioDevicesState::Mmio(mmio)) = (
            &restored_microvm_state.device_states.virtio_state,
            &microvm_state.device_states.virtio_state,
        ) else {
            panic!("expected MMIO virtio device state");
        };
        assert_eq!(restored_mmio, mmio)
    }

    fn default_load_snapshot_params() -> LoadSnapshotParams {
        LoadSnapshotParams {
            snapshot_path: PathBuf::new(),
            mem_backend: MemBackendConfig {
                backend_path: PathBuf::new(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: false,
            resume_vm: false,
            network_overrides: vec![],
            vsock_override: None,
            console_override: None,
            drive_overrides: vec![],
            pmem_overrides: vec![],
            clock_realtime: false,
            huge_pages: SnapshotLoadHugePageConfig::Snapshot,
            prefault_memory: false,
        }
    }

    #[test]
    fn test_apply_device_overrides() {
        fn check<Tr>(devices: &mut DeviceStates<Tr>) {
            let params = LoadSnapshotParams {
                network_overrides: vec![NetworkOverride {
                    iface_id: String::from("netif"),
                    host_dev_name: String::from("tap_override"),
                }],
                vsock_override: Some(VsockOverride {
                    uds_path: String::from("/vsock_override"),
                }),
                drive_overrides: vec![DriveOverride {
                    drive_id: String::from("root"),
                    path_on_host: String::from("/root_override"),
                }],
                pmem_overrides: vec![PmemOverride {
                    id: String::from("pmem"),
                    path_on_host: String::from("/pmem_override"),
                }],
                ..default_load_snapshot_params()
            };
            apply_device_overrides(devices, &params).unwrap();

            let net = device_state_mut(&mut devices.net_devices, "netif").unwrap();
            assert_eq!(net.tap_if_name, "tap_override");
            let vsock = &devices.vsock_device.as_ref().unwrap().device_state;
            assert_eq!(vsock.backend.uds_path, "/vsock_override");
            let Some(BlockState::Virtio(block)) =
                device_state_mut(&mut devices.block_devices, "root")
            else {
                panic!("expected virtio-block device state");
            };
            assert_eq!(block.disk_path, "/root_override");
            let pmem = device_state_mut(&mut devices.pmem_devices, "pmem").unwrap();
            assert_eq!(pmem.config.path_on_host, "/pmem_override");
        }

        for (vmm, is_pci) in [(default_vmm(), false), (default_vmm_with_pci(), true)] {
            let mut states = vmm_with_devices(vmm).device_manager.save().virtio_state;
            assert_eq!(matches!(states, VirtioDevicesState::Pci(_)), is_pci);
            match &mut states {
                VirtioDevicesState::Mmio(devices) => check(devices),
                VirtioDevicesState::Pci(pci) => check(&mut pci.virtio_devices),
            }
        }
    }

    #[test]
    fn test_apply_device_overrides_unknown_device() {
        fn check<Tr>(devices: &mut DeviceStates<Tr>) {
            // "root" belongs to a block device, so it must not match a network override.
            let mut params = LoadSnapshotParams {
                network_overrides: vec![NetworkOverride {
                    iface_id: String::from("root"),
                    host_dev_name: String::from("tap_override"),
                }],
                ..default_load_snapshot_params()
            };
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownNetworkDevice)
            ));

            params.network_overrides.clear();
            params.drive_overrides = vec![DriveOverride {
                drive_id: String::from("netif"),
                path_on_host: String::from("/netif_override"),
            }];
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownBlockDevice)
            ));
            params.drive_overrides.clear();
            params.pmem_overrides = vec![PmemOverride {
                id: String::from("root"),
                path_on_host: String::from("/root_override"),
            }];
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownPmemDevice)
            ));
            params.pmem_overrides.clear();
            params.vsock_override = Some(VsockOverride {
                uds_path: String::from("/vsock_override"),
            });
            devices.vsock_device = None;
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownVsockDevice)
            ));
        }

        for vmm in [default_vmm(), default_vmm_with_pci()] {
            let mut states = vmm_with_devices(vmm).device_manager.save().virtio_state;
            match &mut states {
                VirtioDevicesState::Mmio(devices) => check(devices),
                VirtioDevicesState::Pci(pci) => check(&mut pci.virtio_devices),
            }
        }
    }

    #[test]
    fn test_snapshot_state_sanity_check_memory_hotplug() {
        let without_device = DevicesState::default();
        let dram = GuestMemoryRegionState {
            base_address: 0,
            size: 0x20000,
            region_type: GuestRegionType::Dram,
            plugged: vec![true],
        };
        let hotpluggable = default_hotpluggable_region();
        let mut small_slots = hotpluggable.clone();
        small_slots.plugged = vec![false; 8192];

        let check = |regions: &[&GuestMemoryRegionState], device_states: &DevicesState| {
            let mut microvm_state = MicrovmState {
                device_states: device_states.clone(),
                vcpu_states: vec![VcpuState::default()],
                ..Default::default()
            };
            microvm_state.vm_state.memory.regions = regions.iter().copied().cloned().collect();
            snapshot_state_sanity_check(&microvm_state)
        };

        check(&[&dram], &without_device).unwrap();
        assert_eq!(
            check(&[&dram, &hotpluggable], &without_device),
            Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch)
        );
        for mut vmm in [default_vmm(), default_vmm_with_pci()] {
            insert_virtio_mem_device(
                &mut vmm,
                &mut default_kernel_cmdline(),
                &mut EventManager::new().unwrap(),
                MemoryHotplugConfig {
                    total_size_mib: 1024,
                    block_size_mib: 2,
                    slot_size_mib: 128,
                },
            );
            let with_device = vmm.device_manager.save();

            check(&[&dram, &hotpluggable], &with_device).unwrap();
            assert_eq!(
                check(&[&dram], &with_device),
                Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch)
            );
            assert_eq!(
                check(&[&dram, &hotpluggable, &hotpluggable], &with_device),
                Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch)
            );
            assert_eq!(
                check(&[&dram, &small_slots], &with_device),
                Err(SnapShotStateSanityCheckError::MemoryHotplugRegionMismatch)
            );
        }
    }

    #[test]
    fn test_diff_snapshot_after_untracked_device() {
        let mut vmm = default_vmm();
        vmm.instance_info.state = crate::vmm_config::instance_info::VmState::Paused;
        let vm_info = VmInfo::from(&vmm);
        let snapshot_file = TempFile::new().unwrap();
        let mem_file = TempFile::new().unwrap();
        let mut params = CreateSnapshotParams {
            snapshot_type: SnapshotType::Diff,
            snapshot_path: snapshot_file.as_path().to_path_buf(),
            mem_file_path: mem_file.as_path().to_path_buf(),
            sync_snapshot_files: false,
        };
        let diff_rejected = |vmm: &mut Vmm, params: &CreateSnapshotParams| {
            matches!(
                create_snapshot(vmm, &vm_info, params),
                Err(CreateSnapshotError::MicrovmState(MicrovmStateError::NotAllowed(msg)))
                    if msg.starts_with("Diff snapshots are not allowed")
            )
        };

        // As if a passthrough device was hot-plugged and unplugged
        vmm.can_create_diff_snapshots = false;
        assert!(diff_rejected(&mut vmm, &params));

        // A failed Full snapshot does not count
        params.snapshot_type = SnapshotType::Full;
        params.mem_file_path = "/nonexistent/mem".into();
        create_snapshot(&mut vmm, &vm_info, &params).unwrap_err();
        params.snapshot_type = SnapshotType::Diff;
        params.mem_file_path = mem_file.as_path().to_path_buf();
        assert!(diff_rejected(&mut vmm, &params));

        params.snapshot_type = SnapshotType::Full;
        create_snapshot(&mut vmm, &vm_info, &params).unwrap();
        params.snapshot_type = SnapshotType::Diff;
        create_snapshot(&mut vmm, &vm_info, &params).unwrap();
    }

    #[test]
    fn test_create_guest_memory() {
        let mem_state = GuestMemoryState {
            regions: vec![GuestMemoryRegionState {
                base_address: 0,
                size: 0x20000,
                region_type: GuestRegionType::Dram,
                plugged: vec![true],
            }],
        };

        let (_, uffd_regions) =
            create_guest_memory(&mem_state, false, HugePageConfig::None).unwrap();

        assert_eq!(uffd_regions.len(), 1);
        assert_eq!(uffd_regions[0].size, 0x20000);
        assert_eq!(uffd_regions[0].offset, 0);
        assert_eq!(uffd_regions[0].page_size, HugePageConfig::None.page_size());
    }

    #[test]
    fn test_send_uffd_handshake() {
        #[allow(deprecated)]
        let uffd_regions = vec![
            GuestRegionUffdMapping {
                base_host_virt_addr: 0,
                size: 0x100000,
                offset: 0,
                page_size: HugePageConfig::None.page_size(),
                page_size_kib: HugePageConfig::None.page_size(),
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: 0x100000,
                size: 0x200000,
                offset: 0,
                page_size: HugePageConfig::Hugetlbfs2M.page_size(),
                page_size_kib: HugePageConfig::Hugetlbfs2M.page_size(),
            },
        ];

        let uds_path = TempFile::new().unwrap();
        let uds_path = uds_path.as_path();
        std::fs::remove_file(uds_path).unwrap();

        let listener = UnixListener::bind(uds_path).expect("Cannot bind to socket path");

        send_uffd_handshake(uds_path, &uffd_regions, &std::io::stdin()).unwrap();

        let (stream, _) = listener.accept().expect("Cannot listen on UDS socket");

        let mut message_buf = vec![0u8; 1024];
        let (bytes_read, _) = stream
            .recv_with_fd(&mut message_buf[..])
            .expect("Cannot recv_with_fd");
        message_buf.resize(bytes_read, 0);

        let deserialized: Vec<GuestRegionUffdMapping> =
            serde_json::from_slice(&message_buf).unwrap();

        assert_eq!(uffd_regions, deserialized);
    }

    #[cfg(target_arch = "x86_64")]
    #[allow(clippy::type_complexity)]
    fn create_rollback_test_snapshot(
        mem_mib: usize,
        vcpu_count: u8,
        pmem_read_only: Option<bool>,
        with_block: bool,
    ) -> (
        TempFile,
        TempFile,
        Option<TempFile>,
        Option<Vec<TempFile>>,
        Option<u64>,
        Option<u64>,
    ) {
        use std::io::Write;
        use std::sync::Arc;

        use crate::arch::host_page_size;
        use crate::builder::tests::{insert_entropy_device, insert_vmclock_device};
        use crate::cpu_config::templates::StaticCpuTemplate;
        use crate::device_manager::tests::default_device_manager;
        use crate::devices::virtio::rng::device::Entropy;
        use crate::seccomp::get_empty_filters;
        use crate::utils::mib_to_bytes;
        use crate::vmm_config::boot_source::BootSourceConfig;
        use crate::vmm_config::entropy::EntropyDeviceConfig;
        use crate::vmm_config::instance_info::InstanceInfo;
        use crate::vmm_config::machine_config::{HugePageConfig, MachineConfig};
        use crate::vstate::memory::{Bytes, GuestAddress};
        use crate::vstate::vm::Vm;
        use crate::vstate::vm::tests::setup_vm_with_memory;

        let vm = setup_vm_with_memory(mib_to_bytes(mem_mib));

        // Populate guest RAM with a deterministic non-zero pattern across pages.
        let page_size = host_page_size();
        let num_pages = mib_to_bytes(mem_mib) / page_size;
        let mut page_buf = vec![0u8; page_size];
        for page_idx in 0..num_pages {
            let fill = u8::try_from(page_idx & 0xff).unwrap() ^ 0x5a;
            page_buf.fill(fill);
            vm.guest_memory()
                .write_slice(&page_buf, GuestAddress((page_idx * page_size) as u64))
                .unwrap();
        }

        let vcpus = vm.create_vcpus(vcpu_count).unwrap();
        // Configure valid CPUID so KVM_RUN and KVM_SET_* succeed.
        let cpuid = vm
            .kvm()
            .fd
            .get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
            .unwrap();
        for vcpu in &vcpus {
            vcpu.kvm_vcpu.fd.set_cpuid2(&cpuid).unwrap();
        }

        let mut vmm = Vmm {
            instance_info: InstanceInfo::default(),
            machine_config: MachineConfig {
                vcpu_count: vcpu_count.into(),
                mem_size_mib: mem_mib,
                smt: false,
                cpu_template: Some(crate::cpu_config::templates::CpuTemplateType::Static(
                    StaticCpuTemplate::None,
                )),
                track_dirty_pages: true,
                huge_pages: HugePageConfig::None,
                pcie_hotplug_ports: 0,
                #[cfg(feature = "gdb")]
                gdb_socket_path: None,
            },
            boot_source_config: BootSourceConfig::default(),
            shutdown_exit_code: None,
            vm: Vm::Kvm(Arc::new(vm)),
            device_manager: default_device_manager(),
            can_create_diff_snapshots: true,
            c0_baseline: None,
            c0_clock_realtime: false,
            rollback_epoch: 0,
        };

        // Attach VmGenId/VmClock from the real VM resource allocator BEFORE virtio devices
        // so their GSIs do not collide on snapshot restore.
        insert_vmgenid_device(&mut vmm);
        insert_vmclock_device(&mut vmm);

        let mut event_manager = EventManager::new().unwrap();
        let mut cmdline = default_kernel_cmdline();

        let pmem_file = if let Some(read_only) = pmem_read_only {
            let f = TempFile::new().unwrap();
            f.as_file()
                .write_all(&vec![0x33u8; 2 * 1024 * 1024])
                .unwrap();
            let pmem_cfg = PmemConfig {
                id: String::from("rootfs"),
                path_on_host: f.as_path().to_str().unwrap().to_string(),
                root_device: false,
                read_only,
                rate_limiter: None,
            };
            insert_pmem_devices(&mut vmm, &mut cmdline, &mut event_manager, vec![pmem_cfg]);
            Some(f)
        } else {
            None
        };

        let block_files = if with_block {
            let block_cfg =
                CustomBlockConfig::new(String::from("blk0"), true, None, true, CacheType::Unsafe);
            Some(insert_block_devices(
                &mut vmm,
                &mut cmdline,
                &mut event_manager,
                vec![block_cfg],
            ))
        } else {
            None
        };

        // Attach entropy to exercise MMIO rollback path alongside ACPI VmGenId.
        let _ = Entropy::new;
        insert_entropy_device(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            EntropyDeviceConfig::default(),
        );
        let vmgenid_addr = Some(vmm.device_manager.acpi_devices.vmgenid().guest_address.0);
        let vmclock_addr = Some(vmm.device_manager.acpi_devices.vmclock().guest_address.0);

        let seccomp_filters = get_empty_filters();
        vmm.vm
            .as_kvm()
            .unwrap()
            .start_vcpus(vcpus, seccomp_filters.get("vcpu").unwrap().clone())
            .unwrap();
        vmm.instance_info.state = crate::vmm_config::instance_info::VmState::Paused;

        let snap_file = TempFile::new().unwrap();
        let mem_file = TempFile::new().unwrap();
        let vm_info = VmInfo::from(&vmm);
        let snap_params = CreateSnapshotParams {
            snapshot_type: SnapshotType::Full,
            snapshot_path: snap_file.as_path().to_path_buf(),
            mem_file_path: mem_file.as_path().to_path_buf(),
            sync_snapshot_files: false,
        };
        create_snapshot(&mut vmm, &vm_info, &snap_params).unwrap();
        vmm.stop(crate::FcExitCode::Ok);

        (
            snap_file,
            mem_file,
            pmem_file,
            block_files,
            vmgenid_addr,
            vmclock_addr,
        )
    }

    #[cfg(target_arch = "x86_64")]
    fn sha256_masked(bytes: &[u8], masks: &[(usize, usize)]) -> Vec<u8> {
        let mut masked = bytes.to_vec();
        for &(off, len) in masks {
            if off + len <= masked.len() {
                masked[off..off + len].fill(0);
            }
        }
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &masked)
            .as_ref()
            .to_vec()
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_rollback_precondition_errors() {
        use crate::device_manager::mmio::MmioRollbackError;
        use crate::devices::virtio::device::VirtioDeviceType;
        use crate::resources::VmResources;
        use crate::seccomp::get_empty_filters;
        use crate::vmm_config::instance_info::InstanceInfo;

        // 1. Cold-boot anonymous-RAM microVM has no C0 baseline.
        let mut cold_vmm = default_vmm();
        let err = cold_vmm.rollback(&RollbackParams::default()).unwrap_err();
        assert!(matches!(err, RollbackError::NoBaseline), "got: {err:?}");

        // 2. Snapshot restored without dirty-page tracking is not rollback-eligible.
        let (snap_file, mem_file, pmem_file, _blk, _vmgenid, _vmclock) =
            create_rollback_test_snapshot(4, 1, Some(true), false);
        let pmem_override = PmemOverride {
            id: String::from("rootfs"),
            path_on_host: pmem_file
                .as_ref()
                .unwrap()
                .as_path()
                .to_str()
                .unwrap()
                .to_string(),
        };
        let load_params_no_dirty = LoadSnapshotParams {
            snapshot_path: snap_file.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: mem_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: false,
            resume_vm: false,
            pmem_overrides: vec![pmem_override],
            ..default_load_snapshot_params()
        };
        let mut event_manager = EventManager::new().unwrap();
        let mut vm_resources = VmResources::default();
        let vmm_arc = restore_from_snapshot(
            &InstanceInfo::default(),
            &mut event_manager,
            &get_empty_filters(),
            &load_params_no_dirty,
            &mut vm_resources,
        )
        .unwrap();
        {
            let mut vmm = vmm_arc.lock().unwrap();
            assert!(!vmm.vm.as_kvm().unwrap().is_rollback_eligible());
            let err = vmm.rollback(&RollbackParams::default()).unwrap_err();
            assert!(matches!(err, RollbackError::NoBaseline), "got: {err:?}");
            vmm.stop(crate::FcExitCode::Ok);
        }

        // 3. Snapshot with unsupported MMIO device (Block) is rejected cleanly before mutation.
        let (snap_blk, mem_blk, _pmem_blk, _blk_files, _vmgenid_blk, _vmclock_blk) =
            create_rollback_test_snapshot(4, 1, None, true);
        let load_params_blk = LoadSnapshotParams {
            snapshot_path: snap_blk.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: mem_blk.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: true,
            resume_vm: false,
            ..default_load_snapshot_params()
        };
        let mut event_manager = EventManager::new().unwrap();
        let mut vm_resources = VmResources::default();
        let vmm_blk = restore_from_snapshot(
            &InstanceInfo::default(),
            &mut event_manager,
            &get_empty_filters(),
            &load_params_blk,
            &mut vm_resources,
        )
        .unwrap();
        {
            let mut vmm = vmm_blk.lock().unwrap();
            let err = vmm.rollback(&RollbackParams::default()).unwrap_err();
            assert!(
                matches!(
                    err,
                    RollbackError::ResetMmioDevices(MmioRollbackError::UnsupportedDevice {
                        device_type: VirtioDeviceType::Block,
                        ..
                    })
                ),
                "got: {err:?}"
            );
            vmm.stop(crate::FcExitCode::Ok);
        }

        // 4. Snapshot with writable Pmem (`read_only: false`) uses MAP_SHARED and is rejected
        // cleanly before mutating VM state.
        let (snap_rw, mem_rw, pmem_rw, _blk_rw, _vmgenid_rw, _vmclock_rw) =
            create_rollback_test_snapshot(4, 1, Some(false), false);
        let load_params_rw = LoadSnapshotParams {
            snapshot_path: snap_rw.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: mem_rw.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: true,
            resume_vm: false,
            pmem_overrides: vec![PmemOverride {
                id: String::from("rootfs"),
                path_on_host: pmem_rw
                    .as_ref()
                    .unwrap()
                    .as_path()
                    .to_str()
                    .unwrap()
                    .to_string(),
            }],
            ..default_load_snapshot_params()
        };
        let mut event_manager = EventManager::new().unwrap();
        let mut vm_resources = VmResources::default();
        let vmm_rw = restore_from_snapshot(
            &InstanceInfo::default(),
            &mut event_manager,
            &get_empty_filters(),
            &load_params_rw,
            &mut vm_resources,
        )
        .unwrap();
        {
            let mut vmm = vmm_rw.lock().unwrap();
            let err = vmm.rollback(&RollbackParams::default()).unwrap_err();
            assert!(
                matches!(
                    err,
                    RollbackError::ResetMmioDevices(MmioRollbackError::WritablePmem {
                        ref device_id
                    }) if device_id == "rootfs"
                ),
                "got: {err:?}"
            );
            vmm.stop(crate::FcExitCode::Ok);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_rollback_kvm_end_to_end_sha256_vmgenid_and_smp() {
        use std::io::Read;

        use crate::arch::host_page_size;
        use crate::resources::VmResources;
        use crate::seccomp::get_empty_filters;
        use crate::vmm_config::instance_info::InstanceInfo;
        use crate::vstate::memory::{Bytes, GuestAddress};

        let page_size = host_page_size();
        // 8 MiB guest RAM, 2 vCPUs (exercises SMP TSC offset sync + multi-vCPU RestoreState),
        // RO Pmem + Entropy + VmGenId.
        let mem_mib = 8usize;
        let total_bytes = mem_mib * 1024 * 1024;
        let (snap_file, mem_file, pmem_file, _blk, vmgenid_addr, vmclock_addr) =
            create_rollback_test_snapshot(mem_mib, 2, Some(true), false);
        let vmgenid_off = usize::try_from(vmgenid_addr.expect("vmgenid must be attached")).unwrap();
        let vmclock_off = usize::try_from(vmclock_addr.expect("vmclock must be attached")).unwrap();
        let masks = [(vmgenid_off, 16), (vmclock_off, 4096)];

        let mut c0_file_bytes = Vec::with_capacity(total_bytes);
        File::open(mem_file.as_path())
            .unwrap()
            .read_to_end(&mut c0_file_bytes)
            .unwrap();
        assert_eq!(c0_file_bytes.len(), total_bytes);
        let expected_c0_hash = sha256_masked(&c0_file_bytes, &masks);

        let load_params = LoadSnapshotParams {
            snapshot_path: snap_file.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: mem_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: true,
            resume_vm: false,
            pmem_overrides: vec![PmemOverride {
                id: String::from("rootfs"),
                path_on_host: pmem_file
                    .as_ref()
                    .unwrap()
                    .as_path()
                    .to_str()
                    .unwrap()
                    .to_string(),
            }],
            ..default_load_snapshot_params()
        };
        let mut event_manager = EventManager::new().unwrap();
        let mut vm_resources = VmResources::default();
        let vmm_arc = restore_from_snapshot(
            &InstanceInfo::default(),
            &mut event_manager,
            &get_empty_filters(),
            &load_params,
            &mut vm_resources,
        )
        .unwrap();

        let mut vmm = vmm_arc.lock().unwrap();
        assert!(vmm.vm.as_kvm().unwrap().is_rollback_eligible());

        // Helper to read full guest RAM into a Vec.
        let read_all_ram = |vmm: &Vmm| -> Vec<u8> {
            let mut buf = vec![0u8; total_bytes];
            vmm.vm
                .as_kvm()
                .unwrap()
                .guest_memory()
                .read_slice(&mut buf, GuestAddress(0))
                .unwrap();
            buf
        };

        let mut pre_genid = [0u8; 16];
        vmm.vm
            .as_kvm()
            .unwrap()
            .guest_memory()
            .read_slice(&mut pre_genid, GuestAddress(vmgenid_off as u64))
            .unwrap();

        // Rollback #1: coalesced per-extent path (64 contiguous + 10 isolated pages).
        {
            let mem = vmm.vm.as_kvm().unwrap().guest_memory();
            let dirty_page = vec![0xdeu8; page_size];
            for p in 16..80 {
                mem.write_slice(&dirty_page, GuestAddress((p * page_size) as u64))
                    .unwrap();
            }
            for i in 0..10 {
                let p = 200 + i * 3;
                mem.write_slice(&dirty_page, GuestAddress((p * page_size) as u64))
                    .unwrap();
            }
        }
        let res1 = vmm.rollback(&RollbackParams::default()).unwrap();
        assert_eq!(res1.epoch_id, 1);
        assert!(
            res1.dirty_pages_discarded >= 74,
            "expected >=74 dirty pages, got {}",
            res1.dirty_pages_discarded
        );

        let ram_after_1 = read_all_ram(&vmm);
        assert_eq!(
            sha256_masked(&ram_after_1, &masks),
            expected_c0_hash,
            "guest RAM SHA-256 must match C0 after coalesced rollback"
        );
        let genid_1 = &ram_after_1[vmgenid_off..vmgenid_off + 16];
        assert_ne!(genid_1, &pre_genid, "VmGenId must refresh on rollback");

        // Rollback #2: immediate consecutive rollback with explicit epoch_id and zero new writes.
        // The dirty-tracked VmGenId write from rollback #1 must be captured and discarded!
        let res2 = vmm
            .rollback(&RollbackParams { epoch_id: Some(42) })
            .unwrap();
        assert_eq!(res2.epoch_id, 42);
        assert!(
            res2.dirty_pages_discarded >= 1,
            "VmGenId write from rollback #1 must be dirty-tracked"
        );
        let ram_after_2 = read_all_ram(&vmm);
        assert_eq!(sha256_masked(&ram_after_2, &masks), expected_c0_hash);
        let genid_2 = &ram_after_2[vmgenid_off..vmgenid_off + 16];
        assert_ne!(genid_2, genid_1, "VmGenId must refresh on every rollback");

        // Rollback #3: > MADV_EXTENT_THRESHOLD (300 alternating pages -> whole-slot fallback).
        {
            let mem = vmm.vm.as_kvm().unwrap().guest_memory();
            let dirty_page = vec![0xabu8; page_size];
            for i in 0..300 {
                let p = 10 + i * 2;
                mem.write_slice(&dirty_page, GuestAddress((p * page_size) as u64))
                    .unwrap();
            }
        }
        let res3 = vmm.rollback(&RollbackParams::default()).unwrap();
        assert_eq!(res3.epoch_id, 43);
        assert!(
            res3.dirty_pages_discarded >= 300,
            "expected >=300 dirty pages, got {}",
            res3.dirty_pages_discarded
        );
        let ram_after_3 = read_all_ram(&vmm);
        assert_eq!(
            sha256_masked(&ram_after_3, &masks),
            expected_c0_hash,
            "guest RAM SHA-256 must match C0 after whole-slot fallback rollback"
        );

        // Rollback #4 (direct KvmVm zero-dirty-bitmap check): verify overlapped
        // `finish_restore_and_revert_dirty_pages` drains vCPU `RestoredState` responses cleanly
        // even when `dirty_bitmap` is completely empty (early-return path).
        {
            use vm_memory::GuestMemoryBackend;
            let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
            let c0 = vmm.c0_baseline.clone().unwrap();
            let empty_bitmap: Vec<Vec<u64>> = kvm_vm
                .guest_memory()
                .iter()
                .map(|r| vec![0u64; (r.size() / page_size).div_ceil(64)])
                .collect();
            kvm_vm.begin_restore_vcpu_states(&c0).unwrap();
            assert_eq!(
                kvm_vm
                    .finish_restore_and_revert_dirty_pages(&empty_bitmap)
                    .unwrap(),
                0
            );
            let res4 = vmm.rollback(&RollbackParams::default()).unwrap();
            assert_eq!(res4.epoch_id, 44);
        }

        vmm.stop(crate::FcExitCode::Ok);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_rollback_under_default_seccomp_and_latency_gate() {
        use std::io::Read;

        use crate::arch::host_page_size;
        use crate::resources::VmResources;
        use crate::vmm_config::instance_info::InstanceInfo;
        use crate::vstate::memory::{Bytes, GuestAddress};

        // Compile or load the production x86_64 seccomp policy from resources/seccomp/.
        //
        // On non-musl (glibc) builds we:
        // 1. Compile the unmodified `resources/seccomp/x86_64-unknown-linux-musl.json` to prove it
        //    is valid and contains `vmm` and `vcpu` policies.
        // 2. Install the unmodified `vcpu` BPF filter verbatim on all vCPU threads.
        // 3. Install the `vmm` BPF filter with only glibc's `pthread_kill` wrapper syscalls
        //    (`getpid`, `tgkill`, `rt_sigprocmask`) appended—zero ioctl or madvise relaxations— so
        //    every rollback KVM ioctl and `madvise(MADV_DONTNEED)` is strictly enforced by the
        //    kernel seccomp-BPF verifier on both `vmm` and `vcpu` threads.
        //
        // On musl builds (`--target x86_64-unknown-linux-musl`), if `SECCOMP_BPF_PATH` points
        // to the precompiled `x86_64-unknown-linux-musl.json` BPF binary, both `vmm` and `vcpu`
        // threads run under the 100% unmodified production musl BPF filters.
        #[cfg(not(target_env = "musl"))]
        let (seccomp_filters, enforce_vmm_filter) = {
            let json_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../resources/seccomp/x86_64-unknown-linux-musl.json");
            let prod_bpf_out = TempFile::new().unwrap();
            seccompiler::compile_bpf(
                json_path.to_str().unwrap(),
                "x86_64",
                prod_bpf_out.as_path().to_str().unwrap(),
                false,
                false,
            )
            .expect("production seccomp json must compile cleanly");
            let prod_filters =
                crate::seccomp::deserialize_binary(File::open(prod_bpf_out.as_path()).unwrap())
                    .expect("compiled production seccomp bpf must deserialize");
            assert!(prod_filters.contains_key("vmm"));
            assert!(prod_filters.contains_key("vcpu"));

            // Clone JSON and append only glibc's `pthread_kill` syscalls to `vmm` (never
            // ioctl/madvise). In debug builds, Rust std also calls `fcntl(fd, F_GETFD)` when
            // dropping `VcpuFd` on `VcpuEvent::Finish` (the same reason `firecracker/build.rs`
            // disables seccomp in debug).
            let mut policy: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
            let vmm_rules = policy["vmm"]["filter"].as_array_mut().unwrap();
            for sc in ["getpid", "tgkill", "rt_sigprocmask"] {
                vmm_rules.push(serde_json::json!({ "syscall": sc }));
            }
            if cfg!(debug_assertions) {
                let fcntl_getfd = serde_json::json!({
                    "syscall": "fcntl",
                    "args": [{ "index": 1, "type": "dword", "op": "eq", "val": 1 }]
                });
                vmm_rules.push(fcntl_getfd.clone());
                let vcpu_rules = policy["vcpu"]["filter"].as_array_mut().unwrap();
                vcpu_rules.push(fcntl_getfd);
            }
            let glibc_json = TempFile::new().unwrap();
            std::fs::write(glibc_json.as_path(), serde_json::to_vec(&policy).unwrap()).unwrap();
            let glibc_bpf_out = TempFile::new().unwrap();
            seccompiler::compile_bpf(
                glibc_json.as_path().to_str().unwrap(),
                "x86_64",
                glibc_bpf_out.as_path().to_str().unwrap(),
                false,
                false,
            )
            .expect("glibc-test seccomp json must compile cleanly");
            let mut filters =
                crate::seccomp::deserialize_binary(File::open(glibc_bpf_out.as_path()).unwrap())
                    .expect("compiled glibc-test seccomp bpf must deserialize");
            if !cfg!(debug_assertions) {
                // In release builds, keep the 100% unmodified production `vcpu` BPF filter.
                filters.insert(
                    "vcpu".to_string(),
                    prod_filters.get("vcpu").unwrap().clone(),
                );
            }
            (filters, true)
        };
        #[cfg(target_env = "musl")]
        let (seccomp_filters, enforce_vmm_filter) = match std::env::var("SECCOMP_BPF_PATH") {
            Ok(path) => {
                let filters = crate::seccomp::deserialize_binary(File::open(&path).unwrap())
                    .expect("compiled production musl seccomp bpf must deserialize");
                assert!(filters.contains_key("vmm"));
                assert!(filters.contains_key("vcpu"));
                (filters, true)
            }
            Err(_) => (crate::seccomp::get_empty_filters(), false),
        };

        let page_size = host_page_size();
        let mem_mib = 16usize;
        let total_bytes = mem_mib * 1024 * 1024;
        let (snap_file, mem_file, pmem_file, _blk, vmgenid_addr, vmclock_addr) =
            create_rollback_test_snapshot(mem_mib, 2, Some(true), false);
        let vmgenid_off = usize::try_from(vmgenid_addr.expect("vmgenid must be attached")).unwrap();
        let vmclock_off = usize::try_from(vmclock_addr.expect("vmclock must be attached")).unwrap();
        let masks = [(vmgenid_off, 16usize), (vmclock_off, 4096usize)];

        let mut c0_file_bytes = Vec::with_capacity(total_bytes);
        File::open(mem_file.as_path())
            .unwrap()
            .read_to_end(&mut c0_file_bytes)
            .unwrap();
        let expected_c0_hash = sha256_masked(&c0_file_bytes, &masks);

        let load_params = LoadSnapshotParams {
            snapshot_path: snap_file.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: mem_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: true,
            resume_vm: false,
            pmem_overrides: vec![PmemOverride {
                id: String::from("rootfs"),
                path_on_host: pmem_file
                    .as_ref()
                    .unwrap()
                    .as_path()
                    .to_str()
                    .unwrap()
                    .to_string(),
            }],
            ..default_load_snapshot_params()
        };

        // Run restore + seccomp installation + rollbacks on a dedicated thread so that
        // installing the per-thread `vmm` BPF filter does not affect other unit tests or
        // TempFile cleanup (`unlink`) on the parent test thread.
        let handle = std::thread::Builder::new()
            .name("fc_vmm_seccomp_test".to_string())
            .spawn(move || -> (Vec<u64>, Vec<u8>, Arc<Mutex<Vmm>>) {
                let mut event_manager = EventManager::new().unwrap();
                let mut vm_resources = VmResources::default();
                let vmm_arc = restore_from_snapshot(
                    &InstanceInfo::default(),
                    &mut event_manager,
                    &seccomp_filters,
                    &load_params,
                    &mut vm_resources,
                )
                .unwrap();

                // Pre-allocate test buffers before installing the strict seccomp filter
                // so the test harness does not issue extra `mmap`/`brk` syscalls inside the loop.
                let dirty_page = vec![0xcau8; page_size];
                let mut ram_buf = vec![0u8; total_bytes];
                let mut latencies_us = Vec::with_capacity(21);

                // Install the production `vmm` seccomp filter on this thread BEFORE rollback.
                // Both `vmm` and `vcpu` threads are now under kernel-enforced seccomp-BPF.
                if enforce_vmm_filter {
                    let vmm_filter = seccomp_filters.get("vmm").unwrap();
                    crate::seccomp::apply_filter(vmm_filter)
                        .expect("failed to install production vmm seccomp filter");
                }

                {
                    let mut vmm = vmm_arc.lock().unwrap();

                    // Warm up 1 iteration, then measure 21 iterations (1 MiB dirty per iteration =
                    // 256 pages).
                    for iter in 0..22usize {
                        {
                            let mem = vmm.vm.as_kvm().unwrap().guest_memory();
                            for p in 0..256usize {
                                mem.write_slice(
                                    &dirty_page,
                                    GuestAddress(((16 + p) * page_size) as u64),
                                )
                                .unwrap();
                            }
                        }
                        let res = vmm.rollback(&RollbackParams::default()).unwrap();
                        assert!(res.dirty_pages_discarded >= 256);
                        if iter > 0 {
                            latencies_us.push(res.rollback_us);
                        }
                    }

                    vmm.vm
                        .as_kvm()
                        .unwrap()
                        .guest_memory()
                        .read_slice(&mut ram_buf, GuestAddress(0))
                        .unwrap();
                }
                let final_hash = sha256_masked(&ram_buf, &masks);

                // Return `vmm_arc` so VMM teardown (`Vmm::drop` -> glibc `TCGETS2` on stdin,
                // `pthread_join`) happens on the unjailed parent thread while all 22 rollbacks
                // executed strictly under the `vmm` + `vcpu` seccomp filters.
                (latencies_us, final_hash, vmm_arc)
            })
            .unwrap();

        let (mut latencies_us, final_hash, vmm_arc) = handle
            .join()
            .expect("rollback thread panicked or was killed by seccomp SIGSYS");
        vmm_arc.lock().unwrap().stop(crate::FcExitCode::Ok);
        drop(vmm_arc);
        assert_eq!(
            final_hash, expected_c0_hash,
            "guest RAM SHA-256 must match C0 after 22 rollbacks under default seccomp"
        );

        latencies_us.sort_unstable();
        let p50 = latencies_us[latencies_us.len() / 2];
        let p95 = latencies_us[(latencies_us.len() * 95) / 100];
        let max = *latencies_us.last().unwrap();
        eprintln!(
            "rollback_seccomp_latency (16MiB RAM, 2vCPU, 1MiB dirty, default seccomp): \
             p50={p50}us p95={p95}us max={max}us"
        );
        assert!(
            p50 < 1000,
            "rollback p50 latency {p50}us exceeded 1000us (1ms) Unit 0 exit gate"
        );
    }

    #[test]
    fn test_apply_console_override() {
        use crate::devices::virtio::console::Console;
        use crate::vmm_config::snapshot::ConsoleOverride;

        let mut sock = TempFile::new().unwrap();
        let sock_path = sock.as_path().to_str().unwrap().to_string();
        sock.remove().unwrap();

        let mut vmm = default_vmm();
        let mut event_manager = EventManager::new().unwrap();
        let mut cmdline = default_kernel_cmdline();
        let console = Arc::new(Mutex::new(
            Console::new(sock_path.clone(), Some(200)).unwrap(),
        ));
        vmm.device_manager
            .attach_boot_virtio_device(
                &vmm.vm,
                String::from("console"),
                console,
                &mut cmdline,
                &mut event_manager,
                false,
            )
            .unwrap();

        let mut states = vmm.device_manager.save().virtio_state;
        let params = LoadSnapshotParams {
            console_override: Some(ConsoleOverride {
                uds_path: String::from("/override/ctrl.sock"),
                epoch_id: Some(7),
            }),
            ..default_load_snapshot_params()
        };
        match &mut states {
            VirtioDevicesState::Mmio(devices) => {
                apply_device_overrides(devices, &params).unwrap();
                let cs = &devices.console_device.as_ref().unwrap().device_state;
                assert_eq!(cs.uds_path, "/override/ctrl.sock");
                assert_eq!(cs.epoch_id, 7);

                devices.console_device = None;
                assert!(matches!(
                    apply_device_overrides(devices, &params),
                    Err(SnapshotStateFromFileError::UnknownConsoleDevice)
                ));
            }
            VirtioDevicesState::Pci(_) => unreachable!("default_vmm uses MMIO"),
        }
        let _ = std::fs::remove_file(&sock_path);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_rollback_with_console_epoch_sync_stale_drop_and_sibling_fork_isolation() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        use crate::arch::host_page_size;
        use crate::builder::tests::insert_entropy_device;
        use crate::device_manager::VirtioDevices;
        use crate::device_manager::tests::default_device_manager;
        use crate::devices::virtio::console::ipc::{
            FrameHeader, WIRE_HEADER_LEN, WIRE_MAGIC, WIRE_VERSION,
        };
        use crate::devices::virtio::console::persist::ConsolePortState;
        use crate::devices::virtio::console::{
            CONSOLE_DEV_ID, Console, NUM_QUEUES, PORT0_TXQ, VIRTIO_CONSOLE_F_MULTIPORT,
        };
        use crate::devices::virtio::device::{VirtioDevice, VirtioDeviceType};
        use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
        use crate::devices::virtio::test_utils::VirtQueue;
        use crate::resources::VmResources;
        use crate::seccomp::get_empty_filters;
        use crate::utils::mib_to_bytes;
        use crate::vmm_config::boot_source::BootSourceConfig;
        use crate::vmm_config::entropy::EntropyDeviceConfig;
        use crate::vmm_config::instance_info::InstanceInfo;
        use crate::vmm_config::machine_config::{HugePageConfig, MachineConfig};
        use crate::vmm_config::pmem::PmemConfig;
        use crate::vmm_config::snapshot::{ConsoleOverride, PmemOverride};
        use crate::vstate::bus::BusDevice;
        use crate::vstate::memory::{Bytes, GuestAddress};
        use crate::vstate::vm::Vm;
        use crate::vstate::vm::tests::setup_vm_with_memory;

        fn make_wire_frame(msg_type: u8, epoch_id: u64, req_id: u64, payload: &[u8]) -> Vec<u8> {
            let hdr = FrameHeader {
                magic: WIRE_MAGIC,
                version: WIRE_VERSION,
                msg_type,
                flags: 0,
                reserved: 0,
                epoch_id,
                req_id,
                payload_len: u32::try_from(payload.len()).unwrap(),
            };
            let mut out = Vec::with_capacity(WIRE_HEADER_LEN + payload.len());
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(payload);
            out
        }

        fn push_tx_frames(
            mem: &crate::vstate::memory::GuestMemoryMmap,
            vq_base: u64,
            frames: &[(u16, u64, &[u8])],
        ) {
            let vq = VirtQueue::new(GuestAddress(vq_base), mem, 16);
            for &(desc_idx, buf_addr, data) in frames {
                mem.write_slice(data, GuestAddress(buf_addr)).unwrap();
                vq.dtable[desc_idx as usize].set(
                    buf_addr,
                    u32::try_from(data.len()).unwrap(),
                    0,
                    0,
                );
                let avail_idx = vq.avail.idx.get();
                vq.avail.ring[(avail_idx % 16) as usize].set(desc_idx);
                vq.avail.idx.set(avail_idx.wrapping_add(1));
            }
        }

        // Build a C0 snapshot containing RO Pmem + Entropy + activated VirtioConsole (epoch=2).
        let mem_mib = 8usize;
        let vm = setup_vm_with_memory(mib_to_bytes(mem_mib));
        let vcpus = vm.create_vcpus(1).unwrap();
        let cpuid = vm
            .kvm()
            .fd
            .get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
            .unwrap();
        for vcpu in &vcpus {
            vcpu.kvm_vcpu.fd.set_cpuid2(&cpuid).unwrap();
        }

        let mut vmm = Vmm {
            instance_info: InstanceInfo::default(),
            machine_config: MachineConfig {
                vcpu_count: 1,
                mem_size_mib: mem_mib,
                smt: false,
                cpu_template: Some(crate::cpu_config::templates::CpuTemplateType::Static(
                    StaticCpuTemplate::None,
                )),
                track_dirty_pages: true,
                huge_pages: HugePageConfig::None,
                pcie_hotplug_ports: 0,
                #[cfg(feature = "gdb")]
                gdb_socket_path: None,
            },
            boot_source_config: BootSourceConfig::default(),
            shutdown_exit_code: None,
            vm: Vm::Kvm(Arc::new(vm)),
            device_manager: default_device_manager(),
            can_create_diff_snapshots: true,
            c0_baseline: None,
            c0_clock_realtime: false,
            rollback_epoch: 0,
        };
        insert_vmgenid_device(&mut vmm);
        insert_vmclock_device(&mut vmm);

        let mut event_manager = EventManager::new().unwrap();
        let mut cmdline = default_kernel_cmdline();

        let pmem_file = TempFile::new().unwrap();
        pmem_file
            .as_file()
            .write_all(&vec![0x22u8; 2 * 1024 * 1024])
            .unwrap();
        insert_pmem_devices(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            vec![PmemConfig {
                id: String::from("rootfs"),
                path_on_host: pmem_file.as_path().to_str().unwrap().to_string(),
                root_device: false,
                read_only: true,
                rate_limiter: None,
            }],
        );
        insert_entropy_device(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            EntropyDeviceConfig::default(),
        );

        let mut base_sock = TempFile::new().unwrap();
        let base_sock_path = base_sock.as_path().to_str().unwrap().to_string();
        base_sock.remove().unwrap();
        let console_dev = Arc::new(Mutex::new(
            Console::new(base_sock_path.clone(), Some(0)).unwrap(),
        ));
        vmm.device_manager
            .attach_boot_virtio_device(
                &vmm.vm,
                String::from(CONSOLE_DEV_ID),
                console_dev.clone(),
                &mut cmdline,
                &mut event_manager,
                false,
            )
            .unwrap();

        // Initialize 6 valid VirtQueues in guest RAM and activate Console at epoch 2.
        let vq_bases: [u64; NUM_QUEUES] =
            [0x20_000, 0x22_000, 0x24_000, 0x26_000, 0x28_000, 0x2a_000];
        {
            let mem = vmm.vm.as_kvm().unwrap().guest_memory().clone();
            let VirtioDevices::Mmio(mmio) = &vmm.device_manager.virtio_devices else {
                unreachable!()
            };
            let mmio_dev = mmio
                .get_virtio_device(VirtioDeviceType::Console, CONSOLE_DEV_ID)
                .unwrap();
            let mut transport = mmio_dev.inner.lock().unwrap();
            {
                let mut dev = transport.locked_device();
                dev.set_acked_features(
                    (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_CONSOLE_F_MULTIPORT),
                );
                let c = dev.as_mut_any().downcast_mut::<Console>().unwrap();
                for (q_idx, &base) in vq_bases.iter().enumerate() {
                    let vq = VirtQueue::new(GuestAddress(base), &mem, 16);
                    let mut q = vq.create_queue();
                    q.config.max_size = 256;
                    c.queues[q_idx] = q;
                }
                c.activate(mem.clone(), transport.interrupt.clone())
                    .unwrap();
                c.set_device_ready(true);
                c.set_epoch_id(2);
                c.set_port_states([
                    ConsolePortState {
                        guest_ready: true,
                        guest_open: true,
                        host_open: true,
                    },
                    ConsolePortState {
                        guest_ready: true,
                        guest_open: true,
                        host_open: true,
                    },
                ]);
            }
            transport.device_status = 0x1 | 0x2 | 0x4 | 0x8;
        }

        let seccomp_filters = get_empty_filters();
        vmm.vm
            .as_kvm()
            .unwrap()
            .start_vcpus(vcpus, seccomp_filters.get("vcpu").unwrap().clone())
            .unwrap();
        vmm.instance_info.state = crate::vmm_config::instance_info::VmState::Paused;

        let snap_file = TempFile::new().unwrap();
        let mem_file = TempFile::new().unwrap();
        let vm_info = VmInfo::from(&vmm);
        create_snapshot(
            &mut vmm,
            &vm_info,
            &CreateSnapshotParams {
                snapshot_type: SnapshotType::Full,
                snapshot_path: snap_file.as_path().to_path_buf(),
                mem_file_path: mem_file.as_path().to_path_buf(),
                sync_snapshot_files: false,
            },
        )
        .unwrap();
        vmm.stop(crate::FcExitCode::Ok);
        drop(vmm);
        let _ = std::fs::remove_file(&base_sock_path);

        // Restore two sibling VMs (A and B) from the same C0 snapshot with distinct UDS paths.
        let mut sock_a = TempFile::new().unwrap();
        let sock_a_path = sock_a.as_path().to_str().unwrap().to_string();
        sock_a.remove().unwrap();

        let mut sock_b = TempFile::new().unwrap();
        let sock_b_path = sock_b.as_path().to_str().unwrap().to_string();
        sock_b.remove().unwrap();

        let make_load_params = |uds: &str, ep: Option<u64>| LoadSnapshotParams {
            snapshot_path: snap_file.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: mem_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: true,
            resume_vm: false,
            pmem_overrides: vec![PmemOverride {
                id: String::from("rootfs"),
                path_on_host: pmem_file.as_path().to_str().unwrap().to_string(),
            }],
            console_override: Some(ConsoleOverride {
                uds_path: uds.to_string(),
                epoch_id: ep,
            }),
            ..default_load_snapshot_params()
        };

        let mut em_a = EventManager::new().unwrap();
        let mut res_a = VmResources::default();
        let vmm_a = restore_from_snapshot(
            &InstanceInfo::default(),
            &mut em_a,
            &get_empty_filters(),
            &make_load_params(&sock_a_path, None),
            &mut res_a,
        )
        .unwrap();

        let mut em_b = EventManager::new().unwrap();
        let mut res_b = VmResources::default();
        let vmm_b = restore_from_snapshot(
            &InstanceInfo::default(),
            &mut em_b,
            &get_empty_filters(),
            &make_load_params(&sock_b_path, Some(50)),
            &mut res_b,
        )
        .unwrap();

        // Connect live host UDS clients to both sibling VMs.
        let mut client_a = UnixStream::connect(&sock_a_path).unwrap();
        client_a
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut client_b = UnixStream::connect(&sock_b_path).unwrap();
        client_b
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let _ = em_a.run_with_timeout(10);
        let _ = em_a.run_with_timeout(10);
        let _ = em_b.run_with_timeout(10);
        let _ = em_b.run_with_timeout(10);

        let console_a = res_a.console.get().unwrap().clone();
        let console_b = res_b.console.get().unwrap().clone();
        assert_eq!(console_a.lock().unwrap().epoch_id(), 2);
        assert_eq!(console_b.lock().unwrap().epoch_id(), 50);

        // 1. Auto-increment rollback on sibling A: epoch 2 -> 3 (strictly synced with Console).
        {
            let mut v = vmm_a.lock().unwrap();
            let rb1 = v.rollback(&RollbackParams::default()).unwrap();
            assert_eq!(rb1.epoch_id, 3);
            assert_eq!(console_a.lock().unwrap().epoch_id(), 3);
        }

        // 2. Explicit epoch rollback on sibling A: epoch -> 10.
        {
            let mut v = vmm_a.lock().unwrap();
            let rb2 = v.rollback(&RollbackParams { epoch_id: Some(10) }).unwrap();
            assert_eq!(rb2.epoch_id, 10);
            assert_eq!(console_a.lock().unwrap().epoch_id(), 10);
        }

        // 3. Stale-epoch frame (epoch=3) is dropped, current-epoch frame (epoch=10) arrives over
        //    the ALREADY-CONNECTED ctrl.sock (zero reconnect!).
        let stale_frame = make_wire_frame(0x03, 3, 101, b"stale");
        let fresh_frame = make_wire_frame(0x03, 10, 102, b"fresh");
        {
            let v = vmm_a.lock().unwrap();
            let mem = v.vm.as_kvm().unwrap().guest_memory();
            push_tx_frames(
                mem,
                vq_bases[PORT0_TXQ],
                &[
                    (0, 0x80_000, stale_frame.as_slice()),
                    (1, 0x81_000, fresh_frame.as_slice()),
                ],
            );
            let mut c = console_a.lock().unwrap();
            assert!(c.process_port_tx(0).unwrap());
            assert_eq!(c.stats().stale_epoch_drops, 1);
            assert_eq!(c.stats().guest_tx_frames, 1);
        }
        let mut rx_buf = vec![0u8; fresh_frame.len()];
        client_a.read_exact(&mut rx_buf).unwrap();
        assert_eq!(rx_buf, fresh_frame);

        // 4. Simulate untrusted guest MMIO reset (device_status = 0) on sibling A before rollback,
        //    plus dirty RAM write, then roll back and verify full recovery on the SAME UDS!
        {
            let mut v = vmm_a.lock().unwrap();
            let mem = v.vm.as_kvm().unwrap().guest_memory();
            mem.write_slice(&vec![0xeeu8; host_page_size()], GuestAddress(0x90_000))
                .unwrap();
            let VirtioDevices::Mmio(mmio) = &v.device_manager.virtio_devices else {
                unreachable!()
            };
            let mmio_dev = mmio
                .get_virtio_device(VirtioDeviceType::Console, CONSOLE_DEV_ID)
                .unwrap();
            mmio_dev
                .inner
                .lock()
                .unwrap()
                .write(0, 0x70, &0u32.to_le_bytes());
            assert!(!console_a.lock().unwrap().is_activated());

            let rb3 = v.rollback(&RollbackParams::default()).unwrap();
            assert_eq!(rb3.epoch_id, 11);
            assert!(rb3.dirty_pages_discarded >= 1);
        }
        assert!(console_a.lock().unwrap().is_activated());
        assert!(console_a.lock().unwrap().device_ready());
        assert_eq!(console_a.lock().unwrap().epoch_id(), 11);

        // Post-recovery frame at epoch=11 arrives cleanly on existing client_a without reconnect.
        let recovered_frame = make_wire_frame(0x03, 11, 103, b"after-reset");
        {
            let v = vmm_a.lock().unwrap();
            let mem = v.vm.as_kvm().unwrap().guest_memory();
            push_tx_frames(
                mem,
                vq_bases[PORT0_TXQ],
                &[(0, 0x80_000, recovered_frame.as_slice())],
            );
            assert!(console_a.lock().unwrap().process_port_tx(0).unwrap());
        }
        let mut rx_buf2 = vec![0u8; recovered_frame.len()];
        client_a.read_exact(&mut rx_buf2).unwrap();
        assert_eq!(rx_buf2, recovered_frame);

        // 5. Sibling B stayed completely isolated at epoch 50 and its own UDS delivers
        //    independently.
        assert_eq!(console_b.lock().unwrap().epoch_id(), 50);
        let sibling_b_frame = make_wire_frame(0x03, 50, 201, b"sibling-b");
        {
            let v = vmm_b.lock().unwrap();
            let mem = v.vm.as_kvm().unwrap().guest_memory();
            push_tx_frames(
                mem,
                vq_bases[PORT0_TXQ],
                &[(0, 0x80_000, sibling_b_frame.as_slice())],
            );
            assert!(console_b.lock().unwrap().process_port_tx(0).unwrap());
        }
        let mut rx_b = vec![0u8; sibling_b_frame.len()];
        client_b.read_exact(&mut rx_b).unwrap();
        assert_eq!(rx_b, sibling_b_frame);

        vmm_a.lock().unwrap().stop(crate::FcExitCode::Ok);
        vmm_b.lock().unwrap().stop(crate::FcExitCode::Ok);
        let _ = std::fs::remove_file(&sock_a_path);
        let _ = std::fs::remove_file(&sock_b_path);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_rollback_smp_running_resume_async_and_racing_pause() {
        use std::io::Read;
        use std::time::{Duration, Instant};

        use crate::arch::host_page_size;
        use crate::builder::tests::insert_vmclock_device;
        use crate::cpu_config::templates::StaticCpuTemplate;
        use crate::device_manager::tests::default_device_manager;
        use crate::resources::VmResources;
        use crate::seccomp::get_empty_filters;
        use crate::utils::mib_to_bytes;
        use crate::vmm_config::boot_source::BootSourceConfig;
        use crate::vmm_config::instance_info::InstanceInfo;
        use crate::vmm_config::machine_config::{HugePageConfig, MachineConfig};
        use crate::vstate::memory::{Bytes, GuestAddress};
        use crate::vstate::vm::Vm;
        use crate::vstate::vm::tests::setup_vm_with_memory;

        let mem_mib = 8usize;
        let total_bytes = mib_to_bytes(mem_mib);
        let page_size = host_page_size();
        let vm = setup_vm_with_memory(total_bytes);

        // Place tiny real-mode tight loops on page 1 that continuously dirty page 2 (vCPU 0)
        // and page 3 (vCPU 1):
        //   0x1000: inc byte ptr ds:[0x2000]; jmp 0x1000  (FE 06 00 20 EB FA)
        //   0x1010: inc byte ptr ds:[0x3000]; jmp 0x1010  (FE 06 00 30 EB FA)
        vm.guest_memory()
            .write_slice(&[0xfe, 0x06, 0x00, 0x20, 0xeb, 0xfa], GuestAddress(0x1000))
            .unwrap();
        vm.guest_memory()
            .write_slice(&[0xfe, 0x06, 0x00, 0x30, 0xeb, 0xfa], GuestAddress(0x1010))
            .unwrap();
        vm.guest_memory()
            .write_slice(&[0x11u8], GuestAddress(0x2000))
            .unwrap();
        vm.guest_memory()
            .write_slice(&[0x22u8], GuestAddress(0x3000))
            .unwrap();

        let vcpus = vm.create_vcpus(2).unwrap();
        let cpuid = vm
            .kvm()
            .fd
            .get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
            .unwrap();
        for (idx, vcpu) in vcpus.iter().enumerate() {
            vcpu.kvm_vcpu.fd.set_cpuid2(&cpuid).unwrap();
            let mut sregs = vcpu.kvm_vcpu.fd.get_sregs().unwrap();
            sregs.cs.base = 0;
            sregs.cs.selector = 0;
            sregs.ds.base = 0;
            sregs.ds.selector = 0;
            vcpu.kvm_vcpu.fd.set_sregs(&sregs).unwrap();
            let mut regs = vcpu.kvm_vcpu.fd.get_regs().unwrap();
            regs.rip = if idx == 0 { 0x1000 } else { 0x1010 };
            regs.rflags = 0x2;
            vcpu.kvm_vcpu.fd.set_regs(&regs).unwrap();
            vcpu.kvm_vcpu
                .fd
                .set_mp_state(kvm_bindings::kvm_mp_state {
                    mp_state: kvm_bindings::KVM_MP_STATE_RUNNABLE,
                })
                .unwrap();
        }

        let mut src_vmm = Vmm {
            instance_info: InstanceInfo::default(),
            machine_config: MachineConfig {
                vcpu_count: 2,
                mem_size_mib: mem_mib,
                smt: false,
                cpu_template: Some(crate::cpu_config::templates::CpuTemplateType::Static(
                    StaticCpuTemplate::None,
                )),
                track_dirty_pages: true,
                huge_pages: HugePageConfig::None,
                pcie_hotplug_ports: 0,
                #[cfg(feature = "gdb")]
                gdb_socket_path: None,
            },
            boot_source_config: BootSourceConfig::default(),
            shutdown_exit_code: None,
            vm: Vm::Kvm(Arc::new(vm)),
            device_manager: default_device_manager(),
            can_create_diff_snapshots: true,
            c0_baseline: None,
            c0_clock_realtime: false,
            rollback_epoch: 0,
        };
        insert_vmgenid_device(&mut src_vmm);
        insert_vmclock_device(&mut src_vmm);
        let vmgenid_off = usize::try_from(
            src_vmm
                .device_manager
                .acpi_devices
                .vmgenid()
                .guest_address
                .0,
        )
        .unwrap();
        let vmclock_off = usize::try_from(
            src_vmm
                .device_manager
                .acpi_devices
                .vmclock()
                .guest_address
                .0,
        )
        .unwrap();
        let masks = [(vmgenid_off, 16usize), (vmclock_off, 4096usize)];

        let seccomp_filters = get_empty_filters();
        src_vmm
            .vm
            .as_kvm()
            .unwrap()
            .start_vcpus(vcpus, seccomp_filters.get("vcpu").unwrap().clone())
            .unwrap();
        src_vmm.instance_info.state = crate::vmm_config::instance_info::VmState::Paused;

        let snap_file = TempFile::new().unwrap();
        let mem_file = TempFile::new().unwrap();
        let vm_info = VmInfo::from(&src_vmm);
        let snap_params = CreateSnapshotParams {
            snapshot_type: SnapshotType::Full,
            snapshot_path: snap_file.as_path().to_path_buf(),
            mem_file_path: mem_file.as_path().to_path_buf(),
            sync_snapshot_files: false,
        };
        create_snapshot(&mut src_vmm, &vm_info, &snap_params).unwrap();
        src_vmm.stop(crate::FcExitCode::Ok);

        let mut c0_file_bytes = Vec::with_capacity(total_bytes);
        File::open(mem_file.as_path())
            .unwrap()
            .read_to_end(&mut c0_file_bytes)
            .unwrap();
        let expected_c0_hash = sha256_masked(&c0_file_bytes, &masks);

        // Restore with `resume_vm: true` so both vCPUs actively execute KVM_RUN.
        let load_params = LoadSnapshotParams {
            snapshot_path: snap_file.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: mem_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: true,
            resume_vm: true,
            ..default_load_snapshot_params()
        };
        let mut event_manager = EventManager::new().unwrap();
        let mut vm_resources = VmResources::default();
        let vmm_arc = restore_from_snapshot(
            &InstanceInfo::default(),
            &mut event_manager,
            &get_empty_filters(),
            &load_params,
            &mut vm_resources,
        )
        .unwrap();

        let mut vmm = vmm_arc.lock().unwrap();
        vmm.resume_vm().unwrap();
        assert_eq!(
            vmm.instance_info.state,
            crate::vmm_config::instance_info::VmState::Running
        );

        // Confirm both vCPU 0 and vCPU 1 genuinely execute and mutate guest memory.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut b0 = [0u8; 1];
            let mut b1 = [0u8; 1];
            let mem = vmm.vm.as_kvm().unwrap().guest_memory();
            mem.read_slice(&mut b0, GuestAddress(0x2000)).unwrap();
            mem.read_slice(&mut b1, GuestAddress(0x3000)).unwrap();
            if b0[0] != 0x11 && b1[0] != 0x22 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "both SMP vCPUs must mutate their guest counters (got b0={:#x}, b1={:#x})",
                b0[0],
                b1[0]
            );
            std::thread::yield_now();
        }

        // Stress 25 back-to-back running rollbacks: each rollback finishes with
        // `resume_vcpus_async()` and is immediately raced by the next rollback's `pause_vcpus()`.
        for iter in 1..=25u64 {
            let res = vmm.rollback(&RollbackParams::default()).unwrap();
            assert_eq!(res.epoch_id, iter);
            assert_eq!(
                vmm.instance_info.state,
                crate::vmm_config::instance_info::VmState::Running
            );
            if iter % 5 == 0 {
                // Allow vCPUs to run briefly so both dirty pages via KVM_RUN before next rollback.
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        // Race `pause_vm()` directly against the previous `resume_vcpus_async()`, then verify
        // full RAM SHA-256 invariance via a paused rollback.
        vmm.pause_vm().unwrap();
        let paused_res = vmm.rollback(&RollbackParams::default()).unwrap();
        assert_eq!(paused_res.epoch_id, 26);
        assert_eq!(
            vmm.instance_info.state,
            crate::vmm_config::instance_info::VmState::Paused
        );
        let mut ram_buf = vec![0u8; total_bytes];
        vmm.vm
            .as_kvm()
            .unwrap()
            .guest_memory()
            .read_slice(&mut ram_buf, GuestAddress(0))
            .unwrap();
        if sha256_masked(&ram_buf, &masks) != expected_c0_hash {
            let mut diffs = Vec::new();
            for (i, (&got, &want)) in ram_buf.iter().zip(c0_file_bytes.iter()).enumerate() {
                if got != want && !masks.iter().any(|&(off, len)| i >= off && i < off + len) {
                    diffs.push((i, got, want));
                    if diffs.len() >= 16 {
                        break;
                    }
                }
            }
            panic!(
                "SMP RAM mismatch after 26 rollbacks: b0={:#x} b1={:#x} diffs={diffs:x?}",
                ram_buf[0x2000], ram_buf[0x3000]
            );
        }
        assert_eq!(ram_buf[0x2000], 0x11);
        assert_eq!(ram_buf[0x3000], 0x22);

        // Resume, perform one more running rollback (queuing `ResumeAsync`), and immediately race
        // `stop()` (`VcpuEvent::Finish`) against `ResumeAsync` on both vCPUs.
        vmm.resume_vm().unwrap();
        let dirty_page = vec![0xaau8; page_size];
        vmm.vm
            .as_kvm()
            .unwrap()
            .guest_memory()
            .write_slice(&dirty_page, GuestAddress((16 * page_size) as u64))
            .unwrap();
        let final_res = vmm.rollback(&RollbackParams::default()).unwrap();
        assert!(final_res.dirty_pages_discarded >= 1);
        vmm.stop(crate::FcExitCode::Ok);
    }
}
