// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};

#[cfg(target_arch = "x86_64")]
use acpi_tables::{Aml, aml};
use event_manager::SubscriberOps;
use kvm_ioctls::IoEventAddress;
use linux_loader::cmdline as kernel_cmdline;
use serde::{Deserialize, Serialize};
use vm_allocator::AllocPolicy;

use crate::EventManager;
use crate::arch::BOOT_DEVICE_MEM_START;
#[cfg(target_arch = "aarch64")]
use crate::arch::{GPIO_PL061_MEM_START, RTC_MEM_START, SERIAL_MEM_START};
#[cfg(target_arch = "aarch64")]
use crate::devices::legacy::{PL061Device, RTCDevice, SerialDevice};
use crate::devices::pseudo::BootTimer;
use crate::devices::virtio::device::{VirtioDevice, VirtioDeviceId, VirtioDeviceType};
use crate::devices::virtio::transport::mmio::{IrqTrigger, MmioTransport};
#[cfg(target_arch = "x86_64")]
use crate::logger::debug;
use crate::vstate::bus::{Bus, BusError};
#[cfg(target_arch = "x86_64")]
use crate::vstate::memory::GuestAddress;
use crate::vstate::resources::ResourceAllocator;
use crate::vstate::vm::KvmVm;

/// Errors for MMIO device manager.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MmioError {
    /// Failed to allocate requested resource: {0}
    Allocator(#[from] vm_allocator::Error),
    /// Device {0} sets dmb_size_mib, which this transport does not support
    DmbNotSupported(String),
    /// Failed to insert device on the bus: {0}
    BusInsert(#[from] BusError),
    /// Failed to allocate requested resourc: {0}
    Cmdline(#[from] linux_loader::cmdline::Error),
    /// Could not create IRQ for MMIO device: {0}
    CreateIrq(#[from] std::io::Error),
    /// Invalid MMIO IRQ configuration.
    InvalidIrqConfig,
    /// Failed to register IO event: {0}
    RegisterIoEvent(kvm_ioctls::Error),
    /// Failed to register irqfd: {0}
    RegisterIrqFd(kvm_ioctls::Error),
    #[cfg(target_arch = "x86_64")]
    /// Failed to create AML code for device: {0}
    AmlError(#[from] aml::AmlError),
}

/// Errors encountered while resetting MMIO VirtIO devices in place during rollback.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MmioRollbackError {
    /// Device {device_type:?} (id={device_id}) does not support in-place rollback
    UnsupportedDevice {
        /// Type of the unsupported device.
        device_type: VirtioDeviceType,
        /// Identifier of the unsupported device.
        device_id: String,
    },
    /// Writable pmem device (id={device_id}) uses MAP_SHARED and does not support atomic rollback
    WritablePmem {
        /// Identifier of the writable pmem device.
        device_id: String,
    },
    /// Saved snapshot state is missing MMIO device {device_type:?} (id={device_id})
    MissingSavedState {
        /// Type of the missing device.
        device_type: VirtioDeviceType,
        /// Identifier of the missing device.
        device_id: String,
    },
    /// Failed to restore VirtIO queue state for device {device_id}: {source}
    RestoreQueues {
        /// Identifier of the device whose queues failed to restore.
        device_id: String,
        /// Underlying persistence error.
        source: crate::devices::virtio::persist::PersistError,
    },
    /// Failed to downcast MMIO device {device_id} to expected concrete type
    DowncastFailed {
        /// Identifier of the device.
        device_id: String,
    },
    /// Failed to roll back VirtIO console device {device_id}: {source}
    ConsoleRollback {
        /// Identifier of the console device.
        device_id: String,
        /// Underlying console rollback error.
        source: crate::devices::virtio::console::ConsoleError,
    },
}

/// This represents the size of the mmio device specified to the kernel through ACPI and as a
/// command line option.
/// It has to be larger than 0x100 (the offset where the configuration space starts from
/// the beginning of the memory mapped device registers) + the size of the configuration space
/// Currently hardcoded to 4K.
pub const MMIO_LEN: u64 = 0x1000;

/// Stores the address range and irq allocated to this device.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MMIODeviceInfo {
    /// Mmio address at which the device is registered.
    pub addr: u64,
    /// Mmio addr range length.
    pub len: u64,
    /// Used GSI (interrupt line) for the device.
    pub gsi: Option<u32>,
}

#[cfg(target_arch = "x86_64")]
fn add_virtio_aml(
    dsdt_data: &mut Vec<u8>,
    addr: u64,
    len: u64,
    gsi: u32,
) -> Result<(), aml::AmlError> {
    let dev_id = gsi - crate::arch::GSI_LEGACY_START;
    debug!(
        "acpi: Building AML for VirtIO device _SB_.V{:03}. memory range: {:#010x}:{} gsi: {}",
        dev_id, addr, len, gsi
    );
    aml::Device::new(
        format!("V{:03}", dev_id).as_str().try_into()?,
        vec![
            &aml::Name::new("_HID".try_into()?, &"LNRO0005")?,
            &aml::Name::new("_UID".try_into()?, &dev_id)?,
            &aml::Name::new("_CCA".try_into()?, &aml::ONE)?,
            &aml::Name::new(
                "_CRS".try_into()?,
                &aml::ResourceTemplate::new(vec![
                    &aml::Memory32Fixed::new(
                        true,
                        addr.try_into().unwrap(),
                        len.try_into().unwrap(),
                    ),
                    &aml::Interrupt::new(true, true, false, false, gsi),
                ]),
            )?,
        ],
    )
    .append_aml_bytes(dsdt_data)
}

#[derive(Debug, Clone)]
/// A descriptor for MMIO devices
pub struct MMIODevice<T> {
    /// MMIO resources allocated to the device
    pub(crate) resources: MMIODeviceInfo,
    /// The actual device
    pub(crate) inner: Arc<Mutex<T>>,
    /// The subscriber ID returned by the EventManager
    pub(crate) sub_id: Option<event_manager::SubscriberId>,
}

/// Manages the complexities of registering a MMIO device.
#[derive(Debug, Default)]
pub struct MMIOVirtioDevices {
    /// VirtIO devices using an MMIO transport layer
    pub(crate) virtio_devices: HashMap<VirtioDeviceId, MMIODevice<MmioTransport>>,
    #[cfg(target_arch = "x86_64")]
    // We create the AML byte code for every VirtIO device in the order we build
    // it, so that we ensure the root block device is appears first in the DSDT.
    // This is needed, so that the root device appears as `/dev/vda` in the guest
    // filesystem.
    // The alternative would be that we iterate the bus to get the data after all
    // of the devices are build. However, iterating the bus won't give us the
    // devices in the order they were added.
    pub(crate) dsdt_data: Vec<u8>,
}

impl MMIOVirtioDevices {
    /// Create a new manager for virtio devices using the MMIO transport.
    pub fn new() -> MMIOVirtioDevices {
        Default::default()
    }

    /// Attach a VirtioDevice using the MMIO transport.
    pub(crate) fn attach_mmio_virtio_device(
        &mut self,
        vm: &KvmVm,
        id: String,
        device: Arc<Mutex<dyn VirtioDevice>>,
        cmdline: &mut kernel_cmdline::Cmdline,
        event_manager: &mut EventManager,
        is_vhost_user: bool,
    ) -> Result<(), MmioError> {
        if device
            .lock()
            .expect("Poisoned lock")
            .dmb_size_mib()
            .is_some()
        {
            return Err(MmioError::DmbNotSupported(id));
        }

        let interrupt = Arc::new(IrqTrigger::new());
        // The device mutex mustn't be locked here otherwise it will deadlock.
        let device =
            MmioTransport::new(vm.guest_memory().clone(), interrupt, device, is_vhost_user);
        self.register_mmio_virtio_for_boot(vm, id, device, event_manager, cmdline)?;

        Ok(())
    }

    /// Allocates resources for a new device to be added.
    fn allocate_mmio_resources(
        &mut self,
        resource_allocator: &mut ResourceAllocator,
        irq_count: u32,
    ) -> Result<MMIODeviceInfo, MmioError> {
        let gsi = match resource_allocator.allocate_gsi_legacy(irq_count)?[..] {
            [] => None,
            [gsi] => Some(gsi),
            _ => return Err(MmioError::InvalidIrqConfig),
        };

        let range = resource_allocator.mmio32_memory.allocate(
            MMIO_LEN,
            MMIO_LEN,
            AllocPolicy::FirstMatch,
        )?;
        let device_info = MMIODeviceInfo {
            addr: range.start(),
            len: MMIO_LEN,
            gsi,
        };
        Ok(device_info)
    }

    /// Register a virtio-over-MMIO device to be used via MMIO transport at a specific slot.
    pub fn register_mmio_virtio(
        &mut self,
        vm: &KvmVm,
        device_id: String,
        mut device: MMIODevice<MmioTransport>,
        event_manager: &mut EventManager,
    ) -> Result<(), MmioError> {
        // Our virtio devices are currently hardcoded to use a single IRQ.
        // Validate that requirement.
        let gsi = device.resources.gsi.ok_or(MmioError::InvalidIrqConfig)?;
        let identifier;
        {
            let mmio_device = device.inner.lock().expect("Poisoned lock");
            let locked_device = mmio_device.locked_device();
            identifier = (locked_device.device_type(), device_id);
            for i in 0..locked_device.num_queues() {
                let queue_evt = locked_device
                    .queue_event(i)
                    .expect("queue event must exist for each advertised queue");
                let io_addr = IoEventAddress::Mmio(
                    device.resources.addr + u64::from(crate::devices::virtio::NOTIFY_REG_OFFSET),
                );
                vm.fd()
                    .register_ioevent(queue_evt, &io_addr, u32::try_from(i).unwrap())
                    .map_err(MmioError::RegisterIoEvent)?;
            }
            vm.register_irq(&mmio_device.interrupt.irq_evt, gsi)
                .map_err(MmioError::RegisterIrqFd)?;
        }

        vm.common.mmio_bus.insert(
            device.inner.clone(),
            device.resources.addr,
            device.resources.len,
        )?;

        let sub_id =
            event_manager.add_subscriber(device.inner.lock().expect("Poisoned lock").device());
        device.sub_id = Some(sub_id);

        self.virtio_devices.insert(identifier, device);

        Ok(())
    }

    /// Append a registered virtio-over-MMIO device to the kernel cmdline.
    #[cfg(target_arch = "x86_64")]
    pub fn add_virtio_device_to_cmdline(
        cmdline: &mut kernel_cmdline::Cmdline,
        device_info: &MMIODeviceInfo,
    ) -> Result<(), MmioError> {
        // as per doc, [virtio_mmio.]device=<size>@<baseaddr>:<irq> needs to be appended
        // to kernel command line for virtio mmio devices to get recognized
        // the size parameter has to be transformed to KiB, so dividing hexadecimal value in
        // bytes to 1024; further, the '{}' formatting rust construct will automatically
        // transform it to decimal
        cmdline
            .add_virtio_mmio_device(
                device_info.len,
                GuestAddress(device_info.addr),
                device_info.gsi.unwrap(),
                None,
            )
            .map_err(MmioError::Cmdline)
    }

    /// Allocate slot and register an already created virtio-over-MMIO device. Also Adds the device
    /// to the boot cmdline.
    pub fn register_mmio_virtio_for_boot(
        &mut self,
        vm: &KvmVm,
        device_id: String,
        mmio_device: MmioTransport,
        event_manager: &mut EventManager,
        _cmdline: &mut kernel_cmdline::Cmdline,
    ) -> Result<(), MmioError> {
        let device = MMIODevice {
            resources: self.allocate_mmio_resources(&mut vm.resource_allocator(), 1)?,
            inner: Arc::new(Mutex::new(mmio_device)),
            sub_id: None,
        };

        #[cfg(target_arch = "x86_64")]
        {
            Self::add_virtio_device_to_cmdline(_cmdline, &device.resources)?;
            add_virtio_aml(
                &mut self.dsdt_data,
                device.resources.addr,
                device.resources.len,
                // We are sure that `irqs` has at least one element; allocate_mmio_resources makes
                // sure of it.
                device.resources.gsi.unwrap(),
            )?;
        }
        self.register_mmio_virtio(vm, device_id, device, event_manager)?;
        Ok(())
    }

    /// Gets the specified device.
    pub fn get_virtio_device(
        &self,
        device_type: VirtioDeviceType,
        device_id: &str,
    ) -> Option<&MMIODevice<MmioTransport>> {
        self.virtio_devices
            .get(&(device_type, device_id.to_string()))
    }

    pub(crate) fn get_device(
        &self,
        device_type: VirtioDeviceType,
        device_id: &str,
    ) -> Option<Arc<Mutex<dyn VirtioDevice>>> {
        self.get_virtio_device(device_type, device_id)
            .map(|device| device.inner.lock().expect("Poisoned lock").device())
    }

    /// Run fn for each registered virtio device.
    pub fn for_each_virtio_mmio_device<F, E: Debug>(&self, mut f: F) -> Result<(), E>
    where
        F: FnMut(&VirtioDeviceType, &String, &MMIODevice<MmioTransport>) -> Result<(), E>,
    {
        for ((device_type, device_id), mmio_device) in &self.virtio_devices {
            f(device_type, device_id, mmio_device)?;
        }
        Ok(())
    }

    pub fn for_each_virtio_device(&self, mut f: impl FnMut(VirtioDeviceType, &dyn VirtioDevice)) {
        for ((device_type, _), virtio_device) in &self.virtio_devices {
            let device_arc = virtio_device.inner.lock().expect("Poisoned lock").device();
            let virtio_device = device_arc.lock().expect("Poisoned lock");
            f(*device_type, &*virtio_device);
        }
    }

    pub(crate) fn for_each_virtio_device_mut(
        &self,
        mut f: impl FnMut(VirtioDeviceType, &mut dyn VirtioDevice),
    ) {
        for ((device_type, _), virtio_device) in &self.virtio_devices {
            let device_arc = virtio_device.inner.lock().expect("Poisoned lock").device();
            let mut virtio_device = device_arc.lock().expect("Poisoned lock");
            f(*device_type, &mut *virtio_device);
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn append_aml_bytes(&self, dsdt_data: &mut Vec<u8>) -> Result<(), aml::AmlError> {
        dsdt_data.extend_from_slice(&self.dsdt_data);
        Ok(())
    }

    /// Validates that every attached MMIO VirtIO device supports in-place rollback and has a
    /// matching entry in `state`. Called before mutating VM state so rejections stay clean.
    pub(crate) fn validate_rollback_devices(
        &self,
        state: &crate::device_manager::persist::DeviceStates<
            crate::device_manager::persist::MMIODeviceState,
        >,
    ) -> Result<(), MmioRollbackError> {
        use crate::devices::virtio::pmem::device::Pmem;

        for ((device_type, device_id), mmio_dev) in &self.virtio_devices {
            match device_type {
                VirtioDeviceType::Pmem => {
                    if !state
                        .pmem_devices
                        .iter()
                        .any(|saved| saved.device_id == *device_id)
                    {
                        return Err(MmioRollbackError::MissingSavedState {
                            device_type: *device_type,
                            device_id: device_id.clone(),
                        });
                    }
                    let device_arc = mmio_dev.inner.lock().expect("Poisoned lock").device();
                    let dev = device_arc.lock().expect("Poisoned lock");
                    let pmem = dev.as_any().downcast_ref::<Pmem>().ok_or_else(|| {
                        MmioRollbackError::DowncastFailed {
                            device_id: device_id.clone(),
                        }
                    })?;
                    if !pmem.config.read_only {
                        return Err(MmioRollbackError::WritablePmem {
                            device_id: device_id.clone(),
                        });
                    }
                }
                VirtioDeviceType::Rng => {
                    if state.entropy_device.is_none() {
                        return Err(MmioRollbackError::MissingSavedState {
                            device_type: *device_type,
                            device_id: device_id.clone(),
                        });
                    }
                }
                VirtioDeviceType::Console => {
                    if state.console_device.is_none() {
                        return Err(MmioRollbackError::MissingSavedState {
                            device_type: *device_type,
                            device_id: device_id.clone(),
                        });
                    }
                }
                _ => {
                    return Err(MmioRollbackError::UnsupportedDevice {
                        device_type: *device_type,
                        device_id: device_id.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Resets all attached MMIO VirtIO transports, queues, and eventfds in place to `state`.
    ///
    /// Returns the resulting `VirtioConsole` epoch identifier when a console device is attached,
    /// keeping `Vmm::rollback` and `VirtioConsole.epoch_id` strictly synchronized.
    pub(crate) fn reset_to_state(
        &mut self,
        mem: &crate::vstate::memory::GuestMemoryMmap,
        state: &crate::device_manager::persist::DeviceStates<
            crate::device_manager::persist::MMIODeviceState,
        >,
        epoch_id: Option<u64>,
    ) -> Result<Option<u64>, MmioRollbackError> {
        use crate::devices::virtio::console::Console;
        use crate::devices::virtio::device::{ActiveState, DeviceState};
        use crate::devices::virtio::pmem::device::Pmem;
        use crate::devices::virtio::rng::Entropy;
        use crate::devices::virtio::transport::VirtioInterrupt;
        use crate::devices::virtio::transport::mmio::drain_eventfd;

        let mut console_epoch = None;

        for ((device_type, device_id), mmio_dev) in &self.virtio_devices {
            let mut transport = mmio_dev.inner.lock().expect("Poisoned lock");
            let device_arc = transport.device();
            let interrupt: Arc<dyn VirtioInterrupt> = transport.interrupt.clone();

            match device_type {
                VirtioDeviceType::Pmem => {
                    let saved = state
                        .pmem_devices
                        .iter()
                        .find(|d| d.device_id == *device_id)
                        .ok_or_else(|| MmioRollbackError::MissingSavedState {
                            device_type: *device_type,
                            device_id: device_id.clone(),
                        })?;
                    transport.reset_to_state(&saved.transport_state.transport_state);
                    drop(transport);

                    let mut dev = device_arc.lock().expect("Poisoned lock");
                    for q in 0..dev.num_queues() {
                        if let Some(evt) = dev.queue_event(q) {
                            drain_eventfd(evt);
                        }
                    }
                    let pmem = dev.as_mut_any().downcast_mut::<Pmem>().ok_or_else(|| {
                        MmioRollbackError::DowncastFailed {
                            device_id: device_id.clone(),
                        }
                    })?;
                    pmem.acked_features = saved.device_state.virtio_state.acked_features;
                    drain_eventfd(&pmem.activate_event);
                    saved
                        .device_state
                        .virtio_state
                        .restore_queues_in_place(mem, &mut pmem.queues)
                        .map_err(|source| MmioRollbackError::RestoreQueues {
                            device_id: device_id.clone(),
                            source,
                        })?;
                    if saved.device_state.virtio_state.activated {
                        if !pmem.is_activated() {
                            pmem.device_state = DeviceState::Activated(ActiveState {
                                mem: mem.clone(),
                                interrupt,
                            });
                        }
                    } else if pmem.is_activated() {
                        pmem.deactivate();
                    }
                }
                VirtioDeviceType::Rng => {
                    let saved = state.entropy_device.as_ref().ok_or_else(|| {
                        MmioRollbackError::MissingSavedState {
                            device_type: *device_type,
                            device_id: device_id.clone(),
                        }
                    })?;
                    transport.reset_to_state(&saved.transport_state.transport_state);
                    drop(transport);

                    let mut dev = device_arc.lock().expect("Poisoned lock");
                    for q in 0..dev.num_queues() {
                        if let Some(evt) = dev.queue_event(q) {
                            drain_eventfd(evt);
                        }
                    }
                    let entropy = dev.as_mut_any().downcast_mut::<Entropy>().ok_or_else(|| {
                        MmioRollbackError::DowncastFailed {
                            device_id: device_id.clone(),
                        }
                    })?;
                    entropy.set_acked_features(saved.device_state.virtio_state.acked_features);
                    drain_eventfd(entropy.activate_event());
                    saved
                        .device_state
                        .virtio_state
                        .restore_queues_in_place(mem, &mut entropy.queues)
                        .map_err(|source| MmioRollbackError::RestoreQueues {
                            device_id: device_id.clone(),
                            source,
                        })?;
                    if saved.device_state.virtio_state.activated {
                        if !entropy.is_activated() {
                            entropy.set_device_state(DeviceState::Activated(ActiveState {
                                mem: mem.clone(),
                                interrupt,
                            }));
                        }
                    } else if entropy.is_activated() {
                        entropy.deactivate();
                    }
                }
                VirtioDeviceType::Console => {
                    let saved = state.console_device.as_ref().ok_or_else(|| {
                        MmioRollbackError::MissingSavedState {
                            device_type: *device_type,
                            device_id: device_id.clone(),
                        }
                    })?;
                    transport.reset_to_state(&saved.transport_state.transport_state);
                    drop(transport);

                    let mut dev = device_arc.lock().expect("Poisoned lock");
                    for q in 0..dev.num_queues() {
                        if let Some(evt) = dev.queue_event(q) {
                            drain_eventfd(evt);
                        }
                    }
                    let console = dev.as_mut_any().downcast_mut::<Console>().ok_or_else(|| {
                        MmioRollbackError::DowncastFailed {
                            device_id: device_id.clone(),
                        }
                    })?;
                    let new_epoch = if saved.device_state.virtio_state.activated {
                        if console.runtime_events_registered() {
                            drain_eventfd(console.activate_event());
                        }
                        if !console.is_activated() {
                            console.set_device_state(DeviceState::Activated(ActiveState {
                                mem: mem.clone(),
                                interrupt,
                            }));
                        }
                        console
                            .rollback_in_place(&saved.device_state, epoch_id)
                            .map_err(|source| MmioRollbackError::ConsoleRollback {
                                device_id: device_id.clone(),
                                source,
                            })?
                    } else {
                        drain_eventfd(console.activate_event());
                        console
                            .rollback_inactive_in_place(mem, &saved.device_state, epoch_id)
                            .map_err(|source| MmioRollbackError::ConsoleRollback {
                                device_id: device_id.clone(),
                                source,
                            })?
                    };
                    console_epoch = Some(new_epoch);
                }
                _ => {
                    return Err(MmioRollbackError::UnsupportedDevice {
                        device_type: *device_type,
                        device_id: device_id.clone(),
                    });
                }
            }
        }
        Ok(console_epoch)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn virtio_device_info(&self) -> Vec<&MMIODeviceInfo> {
        let mut device_info = Vec::new();
        for dev in self.virtio_devices.values() {
            device_info.push(&dev.resources);
        }
        device_info
    }
}

#[derive(Debug, Default)]
pub struct MMIOPlatformDevices {
    /// Boot timer device
    pub(crate) boot_timer: Option<MMIODevice<BootTimer>>,
    #[cfg(target_arch = "aarch64")]
    /// Real-Time clock on Aarch64 platforms
    pub(crate) rtc: Option<MMIODevice<RTCDevice>>,
    #[cfg(target_arch = "aarch64")]
    /// Serial device on Aarch64 platforms
    pub(crate) serial: Option<MMIODevice<SerialDevice>>,
    #[cfg(target_arch = "aarch64")]
    /// PL061 GPIO controller on Aarch64 platforms
    pub(crate) gpio_pl061: Option<MMIODevice<PL061Device>>,
}

impl MMIOPlatformDevices {
    /// Create a new manager for MMIO platform devices.
    pub fn new() -> Self {
        Default::default()
    }

    /// Register a boot timer device.
    pub fn register_mmio_boot_timer(
        &mut self,
        mmio_bus: &Bus,
        boot_timer: Arc<Mutex<BootTimer>>,
    ) -> Result<(), MmioError> {
        // Attach a new boot timer device.
        let device_info = MMIODeviceInfo {
            addr: BOOT_DEVICE_MEM_START,
            len: MMIO_LEN,
            gsi: None,
        };

        let device = MMIODevice {
            resources: device_info,
            inner: boot_timer,
            sub_id: None,
        };

        mmio_bus.insert(
            device.inner.clone(),
            device.resources.addr,
            device.resources.len,
        )?;
        self.boot_timer = Some(device);

        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    /// Register an early console at the specified MMIO configuration if given as parameter,
    /// otherwise allocate a new MMIO resources for it.
    pub fn register_mmio_serial(
        &mut self,
        vm: &KvmVm,
        serial: Arc<Mutex<SerialDevice>>,
        device_info_opt: Option<MMIODeviceInfo>,
    ) -> Result<(), MmioError> {
        // Create a new MMIODeviceInfo object on boot path or unwrap the
        // existing object on restore path.
        let device_info = if let Some(device_info) = device_info_opt {
            vm.resource_allocator()
                .gsi_legacy_allocator
                .allocate_id_at(device_info.gsi.ok_or(MmioError::InvalidIrqConfig)?)?;
            device_info
        } else {
            let gsi = vm.resource_allocator().allocate_gsi_legacy(1)?;
            MMIODeviceInfo {
                addr: SERIAL_MEM_START,
                len: MMIO_LEN,
                gsi: Some(gsi[0]),
            }
        };

        vm.register_irq(
            serial.lock().expect("Poisoned lock").serial.interrupt_evt(),
            device_info.gsi.unwrap(),
        )
        .map_err(MmioError::RegisterIrqFd)?;

        let device = MMIODevice {
            resources: device_info,
            inner: serial,
            sub_id: None,
        };

        vm.common.mmio_bus.insert(
            device.inner.clone(),
            device.resources.addr,
            device.resources.len,
        )?;

        self.serial = Some(device);
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    /// Append the registered early console to the kernel cmdline.
    ///
    /// This assumes that the device has been registered with the device manager.
    pub fn add_mmio_serial_to_cmdline(
        &self,
        cmdline: &mut kernel_cmdline::Cmdline,
    ) -> Result<(), MmioError> {
        let device = self.serial.as_ref().unwrap();
        cmdline.insert(
            "earlycon",
            &format!("uart,mmio,0x{:08x}", device.resources.addr),
        )?;
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    /// Create and register a MMIO RTC device at the specified MMIO configuration if
    /// given as parameter, otherwise allocate a new MMIO resources for it.
    pub fn register_mmio_rtc(
        &mut self,
        vm: &KvmVm,
        rtc: Arc<Mutex<RTCDevice>>,
        device_info_opt: Option<MMIODeviceInfo>,
    ) -> Result<(), MmioError> {
        // Create a new MMIODeviceInfo object on boot path or unwrap the
        // existing object on restore path.
        let device_info = if let Some(device_info) = device_info_opt {
            vm.resource_allocator()
                .gsi_legacy_allocator
                .allocate_id_at(device_info.gsi.ok_or(MmioError::InvalidIrqConfig)?)?;
            device_info
        } else {
            let gsi = vm.resource_allocator().allocate_gsi_legacy(1)?;
            MMIODeviceInfo {
                addr: RTC_MEM_START,
                len: MMIO_LEN,
                gsi: Some(gsi[0]),
            }
        };

        let device = MMIODevice {
            resources: device_info,
            inner: rtc,
            sub_id: None,
        };

        vm.common.mmio_bus.insert(
            device.inner.clone(),
            device.resources.addr,
            device.resources.len,
        )?;
        self.rtc = Some(device);
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    /// Create and register a MMIO PL061 GPIO device at the specified MMIO configuration if
    /// given as parameter, otherwise allocate a new MMIO resources for it.
    pub fn register_mmio_gpio_pl061(
        &mut self,
        vm: &KvmVm,
        gpio_pl061: Arc<Mutex<PL061Device>>,
        device_info_opt: Option<MMIODeviceInfo>,
    ) -> Result<(), MmioError> {
        // Create a new MMIODeviceInfo object on boot path or unwrap the
        // existing object on restore path.
        let device_info = if let Some(device_info) = device_info_opt {
            vm.resource_allocator()
                .gsi_legacy_allocator
                .allocate_id_at(device_info.gsi.ok_or(MmioError::InvalidIrqConfig)?)?;
            device_info
        } else {
            let gsi = vm.resource_allocator().allocate_gsi_legacy(1)?;
            MMIODeviceInfo {
                addr: GPIO_PL061_MEM_START,
                len: MMIO_LEN,
                gsi: Some(gsi[0]),
            }
        };

        vm.register_irq(
            &gpio_pl061.lock().expect("Poisoned lock").interrupt_evt,
            device_info.gsi.ok_or(MmioError::InvalidIrqConfig)?,
        )
        .map_err(MmioError::RegisterIrqFd)?;

        let device = MMIODevice {
            resources: device_info,
            inner: gpio_pl061,
            sub_id: None,
        };

        vm.common.mmio_bus.insert(
            device.inner.clone(),
            device.resources.addr,
            device.resources.len,
        )?;
        self.gpio_pl061 = Some(device);
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    pub fn rtc_device_info(&self) -> Option<&MMIODeviceInfo> {
        self.rtc.as_ref().map(|device| &device.resources)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn serial_device_info(&self) -> Option<&MMIODeviceInfo> {
        self.serial.as_ref().map(|device| &device.resources)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn gpio_pl061_device_info(&self) -> Option<&MMIODeviceInfo> {
        self.gpio_pl061.as_ref().map(|device| &device.resources)
    }
}

#[cfg(test)]
pub(crate) mod tests {

    use std::ops::Deref;
    use std::sync::Arc;

    use event_manager::{EventOps, Events, MutEventSubscriber};
    use vmm_sys_util::eventfd::EventFd;

    use super::*;
    use crate::devices::virtio::ActivateError;
    use crate::devices::virtio::device::{VirtioDevice, VirtioDeviceType};
    use crate::devices::virtio::queue::{Queue, QueueConfig};
    use crate::devices::virtio::transport::VirtioInterrupt;
    use crate::devices::virtio::transport::mmio::IrqTrigger;
    use crate::test_utils::multi_region_mem_raw;
    use crate::vstate::kvm::Kvm;
    use crate::vstate::memory::{GuestAddress, GuestMemoryMmap};
    use crate::{arch, impl_device_type};

    const QUEUE_SIZES: &[u16] = &[64];

    impl MMIOVirtioDevices {
        pub(crate) fn register_virtio_test_device(
            &mut self,
            vm: &KvmVm,
            guest_mem: GuestMemoryMmap,
            device: Arc<Mutex<dyn VirtioDevice>>,
            event_manager: &mut EventManager,
            cmdline: &mut kernel_cmdline::Cmdline,
            dev_id: &str,
        ) -> Result<u64, MmioError> {
            let interrupt = Arc::new(IrqTrigger::new());
            let mmio_device = MmioTransport::new(guest_mem, interrupt, device.clone(), false);
            self.register_mmio_virtio_for_boot(
                vm,
                dev_id.to_string(),
                mmio_device,
                event_manager,
                cmdline,
            )?;
            Ok(self
                .get_virtio_device(device.lock().unwrap().device_type(), dev_id)
                .unwrap()
                .resources
                .addr)
        }

        #[cfg(target_arch = "x86_64")]
        /// Gets the number of interrupts used by the devices registered.
        pub fn used_irqs_count(&self) -> usize {
            self.virtio_devices
                .iter()
                .filter(|(_, mmio_dev)| mmio_dev.resources.gsi.is_some())
                .count()
        }
    }

    #[allow(dead_code)]
    #[derive(Debug)]
    pub(crate) struct DummyDevice {
        dummy: u32,
        queues: Vec<Queue>,
        queue_evts: [EventFd; 1],
        interrupt_trigger: Option<Arc<IrqTrigger>>,
    }

    impl DummyDevice {
        pub fn new() -> Self {
            DummyDevice {
                dummy: 0,
                queues: QUEUE_SIZES.iter().map(|&s| Queue::new(s)).collect(),
                queue_evts: [EventFd::new(libc::EFD_NONBLOCK).expect("cannot create eventFD")],
                interrupt_trigger: None,
            }
        }
    }

    impl MutEventSubscriber for DummyDevice {
        fn process(&mut self, _: Events, _: &mut EventOps) {}
        fn init(&mut self, _: &mut EventOps) {}
    }

    impl VirtioDevice for DummyDevice {
        impl_device_type!(VirtioDeviceType::Net);

        fn id(&self) -> &str {
            "dummy"
        }

        fn avail_features(&self) -> u64 {
            0
        }

        fn acked_features(&self) -> u64 {
            0
        }

        fn set_acked_features(&mut self, _: u64) {}

        fn num_queues(&self) -> usize {
            self.queues.len()
        }

        fn queue_config(&self, index: usize) -> Option<&QueueConfig> {
            self.queues.get(index).map(|queue| &queue.config)
        }

        fn queue_config_mut(&mut self, index: usize) -> Option<&mut QueueConfig> {
            self.queues.get_mut(index).map(|queue| &mut queue.config)
        }

        fn queue_event(&self, index: usize) -> Option<&EventFd> {
            self.queue_evts.get(index)
        }

        fn interrupt_trigger(&self) -> &dyn VirtioInterrupt {
            self.interrupt_trigger.as_ref().unwrap().deref()
        }

        fn ack_features_by_page(&mut self, page: u32, value: u32) {
            let _ = page;
            let _ = value;
        }

        fn config_as_bytes(&self) -> &[u8] {
            &[]
        }

        fn write_config(&mut self, offset: u64, data: &[u8]) {
            let _ = offset;
            let _ = data;
        }

        fn activate(
            &mut self,
            _: GuestMemoryMmap,
            _: Arc<dyn VirtioInterrupt>,
        ) -> Result<(), ActivateError> {
            Ok(())
        }

        fn is_activated(&self) -> bool {
            false
        }

        fn deactivate(&mut self) {}

        fn _reset(&mut self) -> bool {
            false
        }

        fn reset_queues(&mut self) {
            self.queues.iter_mut().for_each(Queue::reset);
        }

        fn commit_dirty(&self) {
            for queue in &self.queues {
                queue.commit_dirty();
            }
        }
    }

    #[test]
    #[cfg_attr(target_arch = "x86_64", allow(unused_mut))]
    fn test_register_virtio_device() {
        let start_addr1 = GuestAddress(0x0);
        let start_addr2 = GuestAddress(0x1000);
        let guest_mem = multi_region_mem_raw(&[(start_addr1, 0x1000), (start_addr2, 0x1000)]);
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        let mut vm = KvmVm::new(kvm).unwrap();
        vm.register_dram_memory_regions(guest_mem).unwrap();
        let mut device_manager = MMIOVirtioDevices::new();

        let mut cmdline = kernel_cmdline::Cmdline::new(4096).unwrap();
        let dummy = Arc::new(Mutex::new(DummyDevice::new()));
        #[cfg(target_arch = "x86_64")]
        vm.setup_irqchip().unwrap();
        #[cfg(target_arch = "aarch64")]
        vm.setup_irqchip(1).unwrap();

        let mut event_manager = EventManager::new().unwrap();
        device_manager
            .register_virtio_test_device(
                &vm,
                vm.guest_memory().clone(),
                dummy,
                &mut event_manager,
                &mut cmdline,
                "dummy",
            )
            .unwrap();

        assert!(
            device_manager
                .get_virtio_device(VirtioDeviceType::Net, "foo")
                .is_none()
        );
        let dev = device_manager
            .get_virtio_device(VirtioDeviceType::Net, "dummy")
            .unwrap();
        assert_eq!(dev.resources.addr, arch::MEM_32BIT_DEVICES_START);
        assert_eq!(dev.resources.len, MMIO_LEN);
        assert_eq!(dev.resources.gsi, Some(arch::GSI_LEGACY_START));

        device_manager
            .for_each_virtio_mmio_device(|device_type, device_id, mmio_device| {
                assert_eq!(*device_type, VirtioDeviceType::Net);
                assert_eq!(device_id, "dummy");
                assert_eq!(mmio_device.resources.addr, arch::MEM_32BIT_DEVICES_START);
                assert_eq!(mmio_device.resources.len, MMIO_LEN);
                assert_eq!(mmio_device.resources.gsi, Some(arch::GSI_LEGACY_START));
                Ok::<(), ()>(())
            })
            .unwrap();
    }

    #[test]
    #[cfg_attr(target_arch = "x86_64", allow(unused_mut))]
    fn test_register_too_many_devices() {
        let start_addr1 = GuestAddress(0x0);
        let start_addr2 = GuestAddress(0x1000);
        let guest_mem = multi_region_mem_raw(&[(start_addr1, 0x1000), (start_addr2, 0x1000)]);
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        let mut vm = KvmVm::new(kvm).unwrap();
        vm.register_dram_memory_regions(guest_mem).unwrap();
        let mut device_manager = MMIOVirtioDevices::new();

        let mut cmdline = kernel_cmdline::Cmdline::new(4096).unwrap();
        #[cfg(target_arch = "x86_64")]
        vm.setup_irqchip().unwrap();
        #[cfg(target_arch = "aarch64")]
        vm.setup_irqchip(1).unwrap();

        let mut event_manager = EventManager::new().unwrap();
        for _i in crate::arch::GSI_LEGACY_START..=crate::arch::GSI_LEGACY_END {
            device_manager
                .register_virtio_test_device(
                    &vm,
                    vm.guest_memory().clone(),
                    Arc::new(Mutex::new(DummyDevice::new())),
                    &mut event_manager,
                    &mut cmdline,
                    "dummy1",
                )
                .unwrap();
        }
        assert_eq!(
            format!(
                "{}",
                device_manager
                    .register_virtio_test_device(
                        &vm,
                        vm.guest_memory().clone(),
                        Arc::new(Mutex::new(DummyDevice::new())),
                        &mut event_manager,
                        &mut cmdline,
                        "dummy2"
                    )
                    .unwrap_err()
            ),
            "Failed to allocate requested resource: The requested resource is not available."
                .to_string()
        );
    }

    #[test]
    fn test_dummy_device() {
        let dummy = DummyDevice::new();
        assert_eq!(dummy.device_type(), VirtioDeviceType::Net);
        assert_eq!(dummy.num_queues(), QUEUE_SIZES.len());
    }

    #[test]
    #[cfg_attr(target_arch = "x86_64", allow(unused_mut))]
    fn test_device_info() {
        let start_addr1 = GuestAddress(0x0);
        let start_addr2 = GuestAddress(0x1000);
        let guest_mem = multi_region_mem_raw(&[(start_addr1, 0x1000), (start_addr2, 0x1000)]);
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        let mut vm = KvmVm::new(kvm).unwrap();
        vm.register_dram_memory_regions(guest_mem).unwrap();

        #[cfg(target_arch = "x86_64")]
        vm.setup_irqchip().unwrap();
        #[cfg(target_arch = "aarch64")]
        vm.setup_irqchip(1).unwrap();

        let mut device_manager = MMIOVirtioDevices::new();
        let mut cmdline = kernel_cmdline::Cmdline::new(4096).unwrap();
        let dummy = Arc::new(Mutex::new(DummyDevice::new()));

        let type_id = dummy.lock().unwrap().device_type();
        let id = String::from("foo");
        let mut event_manager = EventManager::new().unwrap();
        let addr = device_manager
            .register_virtio_test_device(
                &vm,
                vm.guest_memory().clone(),
                dummy,
                &mut event_manager,
                &mut cmdline,
                &id,
            )
            .unwrap();
        assert!(device_manager.get_virtio_device(type_id, &id).is_some());
        assert_eq!(
            addr,
            device_manager.virtio_devices[&(type_id, id.clone())]
                .resources
                .addr
        );
        assert_eq!(
            crate::arch::GSI_LEGACY_START,
            device_manager.virtio_devices[&(type_id, id)]
                .resources
                .gsi
                .unwrap()
        );

        let id = "bar";
        assert!(device_manager.get_virtio_device(type_id, id).is_none());

        let dummy2 = Arc::new(Mutex::new(DummyDevice::new()));
        let id2 = String::from("foo2");
        device_manager
            .register_virtio_test_device(
                &vm,
                vm.guest_memory().clone(),
                dummy2,
                &mut event_manager,
                &mut cmdline,
                &id2,
            )
            .unwrap();

        let mut count = 0;
        let _: Result<(), MmioError> =
            device_manager.for_each_virtio_mmio_device(|devtype, devid, _| {
                assert_eq!(*devtype, type_id);
                match devid.as_str() {
                    "foo" => count += 1,
                    "foo2" => count += 2,
                    _ => unreachable!(),
                };
                Ok(())
            });
        assert_eq!(count, 3);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(device_manager.used_irqs_count(), 2);
    }

    #[test]
    fn test_no_irq_allocation() {
        let mut device_manager = MMIOVirtioDevices::new();
        let mut resource_allocator = ResourceAllocator::new();

        let device_info = device_manager
            .allocate_mmio_resources(&mut resource_allocator, 0)
            .unwrap();
        assert!(device_info.gsi.is_none());
    }

    #[test]
    fn test_irq_allocation() {
        let mut device_manager = MMIOVirtioDevices::new();
        let mut resource_allocator = ResourceAllocator::new();

        let device_info = device_manager
            .allocate_mmio_resources(&mut resource_allocator, 1)
            .unwrap();
        assert_eq!(device_info.gsi.unwrap(), crate::arch::GSI_LEGACY_START);
    }

    #[test]
    fn test_allocation_failure() {
        let mut device_manager = MMIOVirtioDevices::new();
        let mut resource_allocator = ResourceAllocator::new();
        assert_eq!(
            format!(
                "{}",
                device_manager
                    .allocate_mmio_resources(&mut resource_allocator, 2)
                    .unwrap_err()
            ),
            "Invalid MMIO IRQ configuration.".to_string()
        );
    }

    #[test]
    fn test_mmio_rollback_restores_activated_state_after_guest_reset() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        use vmm_sys_util::tempfile::TempFile;

        use crate::devices::virtio::console::persist::ConsolePortState;
        use crate::devices::virtio::console::{Console, NUM_QUEUES, VIRTIO_CONSOLE_F_MULTIPORT};
        use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
        use crate::devices::virtio::pmem::device::Pmem;
        use crate::devices::virtio::rng::Entropy;
        use crate::rate_limiter::RateLimiter;
        use crate::snapshot::Persist;
        use crate::vmm_config::pmem::PmemConfig;
        use crate::vstate::bus::BusDevice;
        use crate::vstate::vm::tests::setup_vm_with_memory;

        const STATUS_INIT: u32 = 0x0;
        const STATUS_ACTIVE: u32 = 0x1 | 0x2 | 0x4 | 0x8; // ACKNOWLEDGE | DRIVER | DRIVER_OK | FEATURES_OK

        let vm = Arc::new(setup_vm_with_memory(0x40000));
        vm.setup_irqchip().unwrap();
        let mem = vm.guest_memory().clone();
        let mut event_manager = EventManager::new().unwrap();
        let mut cmdline = kernel_cmdline::Cmdline::new(4096).unwrap();
        let mut mmio_devices = MMIOVirtioDevices::new();

        // Attach RO Pmem + Entropy + VirtioConsole.
        let pmem_file = TempFile::new().unwrap();
        pmem_file
            .as_file()
            .write_all(&vec![0x11u8; 2 * 1024 * 1024])
            .unwrap();
        let pmem = Arc::new(Mutex::new(
            Pmem::new(
                vm.clone(),
                PmemConfig {
                    id: String::from("pmem0"),
                    path_on_host: pmem_file.as_path().to_str().unwrap().to_string(),
                    root_device: false,
                    read_only: true,
                    rate_limiter: None,
                },
            )
            .unwrap(),
        ));
        let entropy = Arc::new(Mutex::new(Entropy::new(RateLimiter::default()).unwrap()));
        let mut console_sock = TempFile::new().unwrap();
        let console_sock_path = console_sock.as_path().to_str().unwrap().to_string();
        console_sock.remove().unwrap();
        let console = Arc::new(Mutex::new(
            Console::new(console_sock_path.clone(), Some(0)).unwrap(),
        ));

        mmio_devices
            .register_virtio_test_device(
                &vm,
                mem.clone(),
                pmem.clone(),
                &mut event_manager,
                &mut cmdline,
                "pmem0",
            )
            .unwrap();
        mmio_devices
            .register_virtio_test_device(
                &vm,
                mem.clone(),
                entropy.clone(),
                &mut event_manager,
                &mut cmdline,
                "rng",
            )
            .unwrap();
        mmio_devices
            .register_virtio_test_device(
                &vm,
                mem.clone(),
                console.clone(),
                &mut event_manager,
                &mut cmdline,
                "console",
            )
            .unwrap();

        // Configure valid rings and activate all devices as if guest booted to C0.
        let active_status = STATUS_ACTIVE;
        for (dev_type, dev_id, base_addr) in [
            (VirtioDeviceType::Pmem, "pmem0", 0x1000u64),
            (VirtioDeviceType::Rng, "rng", 0x4000u64),
        ] {
            let mmio_dev = mmio_devices.get_virtio_device(dev_type, dev_id).unwrap();
            let mut transport = mmio_dev.inner.lock().unwrap();
            {
                let mut dev = transport.locked_device();
                let q = dev.queue_config_mut(0).unwrap();
                q.size = 16;
                q.desc_table_address = GuestAddress(base_addr);
                q.avail_ring_address = GuestAddress(base_addr + 0x100);
                q.used_ring_address = GuestAddress(base_addr + 0x200);
                q.ready = true;
                dev.activate(mem.clone(), transport.interrupt.clone())
                    .unwrap();
            }
            transport.device_status = active_status;
        }
        {
            let mmio_dev = mmio_devices
                .get_virtio_device(VirtioDeviceType::Console, "console")
                .unwrap();
            let mut transport = mmio_dev.inner.lock().unwrap();
            {
                let mut dev = transport.locked_device();
                let features =
                    (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_CONSOLE_F_MULTIPORT);
                dev.set_acked_features(features);
                for q_idx in 0..NUM_QUEUES {
                    let base = 0x8000u64 + u64::try_from(q_idx).unwrap() * 0x1000;
                    let q = dev.queue_config_mut(q_idx).unwrap();
                    q.size = 16;
                    q.desc_table_address = GuestAddress(base);
                    q.avail_ring_address = GuestAddress(base + 0x100);
                    q.used_ring_address = GuestAddress(base + 0x200);
                    q.ready = true;
                }
                dev.activate(mem.clone(), transport.interrupt.clone())
                    .unwrap();
                let c = dev.as_mut_any().downcast_mut::<Console>().unwrap();
                c.set_device_ready(true);
                c.set_epoch_id(3);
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
            transport.device_status = active_status;
        }
        assert!(pmem.lock().unwrap().is_activated());
        assert!(entropy.lock().unwrap().is_activated());
        assert!(console.lock().unwrap().is_activated());

        // Connect a live host UDS client to ctrl.sock and accept it via EventManager.
        let _host_client = UnixStream::connect(&console_sock_path).unwrap();
        let _ = event_manager.run_with_timeout(10);
        let _ = event_manager.run_with_timeout(10);

        // Capture C0 snapshot state.
        let saved = mmio_devices.save();
        mmio_devices.validate_rollback_devices(&saved).unwrap();

        // Simulate untrusted guest writing 0 (INIT) to MMIO device_status (offset 0x70) on all.
        for (dev_type, dev_id) in [
            (VirtioDeviceType::Pmem, "pmem0"),
            (VirtioDeviceType::Rng, "rng"),
            (VirtioDeviceType::Console, "console"),
        ] {
            let mmio_dev = mmio_devices.get_virtio_device(dev_type, dev_id).unwrap();
            let mut transport = mmio_dev.inner.lock().unwrap();
            transport.write(0, 0x70, &0u32.to_le_bytes());
            assert_eq!(transport.device_status, STATUS_INIT);
        }
        assert!(!pmem.lock().unwrap().is_activated());
        assert!(!entropy.lock().unwrap().is_activated());
        assert!(!console.lock().unwrap().is_activated());
        assert!(!console.lock().unwrap().device_ready());

        // Inject stale pending notifications on activate_event and queue_event(0).
        {
            let p = pmem.lock().unwrap();
            p.activate_event.write(1).unwrap();
            p.queue_event(0).unwrap().write(1).unwrap();
        }
        {
            let e = entropy.lock().unwrap();
            e.activate_event().write(1).unwrap();
            e.queue_event(0).unwrap().write(1).unwrap();
        }
        {
            let c = console.lock().unwrap();
            c.activate_event().write(1).unwrap();
            c.queue_event(0).unwrap().write(1).unwrap();
        }

        // Rollback must restore activation state, transport status, console epoch/ports,
        // preserve the live UDS client, and drain all stale eventfds.
        let new_epoch = mmio_devices.reset_to_state(&mem, &saved, Some(9)).unwrap();
        assert_eq!(new_epoch, Some(9));

        assert!(pmem.lock().unwrap().is_activated());
        assert!(entropy.lock().unwrap().is_activated());
        {
            let c = console.lock().unwrap();
            assert!(c.is_activated());
            assert!(c.device_ready());
            assert_eq!(c.epoch_id(), 9);
            assert!(c.port_states()[0].guest_open);
            assert!(c.port_states()[1].guest_open);
            assert_eq!(
                c.activate_event().read().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            assert_eq!(
                c.queue_event(0).unwrap().read().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        for (dev_type, dev_id) in [
            (VirtioDeviceType::Pmem, "pmem0"),
            (VirtioDeviceType::Rng, "rng"),
            (VirtioDeviceType::Console, "console"),
        ] {
            let mmio_dev = mmio_devices.get_virtio_device(dev_type, dev_id).unwrap();
            let transport = mmio_dev.inner.lock().unwrap();
            assert_eq!(transport.device_status, active_status);
        }
        {
            let p = pmem.lock().unwrap();
            assert_eq!(
                p.activate_event.read().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            assert_eq!(
                p.queue_event(0).unwrap().read().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        {
            let e = entropy.lock().unwrap();
            assert_eq!(
                e.activate_event().read().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            assert_eq!(
                e.queue_event(0).unwrap().read().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        let _ = std::fs::remove_file(&console_sock_path);
    }
}
