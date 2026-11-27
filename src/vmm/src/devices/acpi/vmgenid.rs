// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use acpi_tables::{Aml, aml};
use aws_lc_rs::rand;
use serde::{Deserialize, Serialize};
use vm_memory::{GuestAddress, GuestMemoryError};
use vm_superio::Trigger;
use vmm_sys_util::eventfd::EventFd;

use super::super::legacy::EventFdTrigger;
use crate::logger::debug;
use crate::snapshot::Persist;
use crate::vstate::memory::{Bytes, GuestMemoryExtension, GuestMemoryMmap};
use crate::vstate::resources::ResourceAllocator;

/// Bytes of memory we allocate for VMGenID device
pub const VMGENID_MEM_SIZE: u64 = 16;

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VmGenIdError {
    /// Could not create EventFd: {0}
    CreateEventFd(std::io::Error),
    /// Could not allocate GSI: {0}
    AllocateGsi(vm_allocator::Error),
    /// Could not allocate guest memory: {0}
    AllocateMemory(vm_allocator::Error),
    /// Could not write generation ID to guest memory: {0}
    WriteGuestMemory(#[from] GuestMemoryError),
    /// Could not notify guest: {0}
    NotifyGuest(std::io::Error),
}

/// Virtual Machine Generation ID device
///
/// VMGenID is an emulated device which exposes to the guest a 128-bit cryptographically random
/// integer value which will be different every time the virtual machine executes from a different
/// configuration file. In Firecracker terms this translates to a different value every time a new
/// microVM is created, either from scratch or restored from a snapshot.
///
/// The device specification can be found here: https://go.microsoft.com/fwlink/?LinkId=260709
#[derive(Debug)]
pub struct VmGenId {
    /// Current generation ID of guest VM
    pub gen_id: u128,
    /// Interrupt line for notifying the device about generation ID changes
    pub interrupt_evt: EventFdTrigger,
    /// Guest physical address where VMGenID data lives.
    pub guest_address: GuestAddress,
    /// GSI number for the device
    pub gsi: u32,
}

impl VmGenId {
    /// Create a new Vm Generation Id device using an address in the guest for writing the
    /// generation ID and a GSI for sending device notifications.
    pub fn from_parts(guest_address: GuestAddress, gsi: u32) -> Result<Self, VmGenIdError> {
        debug!(
            "vmgenid: building VMGenID device. Address: {:#010x}. IRQ: {}",
            guest_address.0, gsi
        );
        let interrupt_evt = EventFdTrigger::new(
            EventFd::new(libc::EFD_NONBLOCK).map_err(VmGenIdError::CreateEventFd)?,
        );
        let gen_id = Self::make_genid();

        Ok(Self {
            gen_id,
            interrupt_evt,
            guest_address,
            gsi,
        })
    }

    /// Create a new VMGenID device
    ///
    /// Allocate memory and a GSI for sending notifications and build the device
    pub fn new(resource_allocator: &mut ResourceAllocator) -> Result<Self, VmGenIdError> {
        let gsi = resource_allocator
            .allocate_gsi_legacy(1)
            .map_err(VmGenIdError::AllocateGsi)?[0];
        // The generation ID needs to live in an 8-byte aligned buffer
        let addr = resource_allocator
            .system_memory
            .allocate(VMGENID_MEM_SIZE, 8, vm_allocator::AllocPolicy::LastMatch)
            .map_err(VmGenIdError::AllocateMemory)?
            .start();

        Self::from_parts(GuestAddress(addr), gsi)
    }

    // Create a 16-bytes random number
    fn make_genid() -> u128 {
        let mut gen_id_bytes = [0u8; 16];
        rand::fill(&mut gen_id_bytes).expect("vmgenid: could not create new generation ID");
        u128::from_le_bytes(gen_id_bytes)
    }

    /// Notify guest after snapshot restore
    ///
    /// This will only have effect if we have updated the generation ID in guest memory, i.e. when
    /// re-creating the device after snapshot resumption.
    pub fn do_post_restore(&self) -> Result<(), VmGenIdError> {
        self.interrupt_evt
            .trigger()
            .map_err(VmGenIdError::NotifyGuest)?;
        debug!("vmgenid: notifying guest about new generation ID");
        Ok(())
    }

    /// Attach the [`VmGenId`] device
    pub fn activate(&self, mem: &GuestMemoryMmap) -> Result<(), VmGenIdError> {
        debug!(
            "vmgenid: writing new generation ID to guest: {:#034x}",
            self.gen_id
        );
        mem.check_range_plugged(self.guest_address, self.gen_id.to_le_bytes().len())?;
        mem.write_slice(&self.gen_id.to_le_bytes(), self.guest_address)
            .map_err(VmGenIdError::WriteGuestMemory)?;

        Ok(())
    }

    /// Refreshes the generation ID in place for an in-place rollback:
    /// generates a fresh 128-bit ID, drains any stale notification, writes the new ID
    /// through the dirty-tracked [`GuestMemoryMmap`] path, and raises the ACPI GED IRQ.
    pub fn refresh_in_place(&mut self, mem: &GuestMemoryMmap) -> Result<(), VmGenIdError> {
        let mut new_gen_id = Self::make_genid();
        if new_gen_id == self.gen_id {
            new_gen_id = Self::make_genid();
        }
        self.gen_id = new_gen_id;

        // Drain any stale unconsumed eventfd count before raising the fresh IRQ.
        while self.interrupt_evt.read().is_ok() {}

        // Write via `GuestMemoryMmap::write_slice` so the page is marked dirty in the
        // host dirty bitmap and will be discarded cleanly on subsequent rollbacks.
        self.activate(mem)?;
        self.do_post_restore()
    }
}

/// Logic to save/restore the state of a VMGenID device

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct VMGenIDState {
    /// GSI used for VMGenID device
    pub gsi: u32,
    /// memory address of generation ID
    pub addr: u64,
}

impl<'a> Persist<'a> for VmGenId {
    type State = VMGenIDState;
    type ConstructorArgs = ();
    type Error = VmGenIdError;

    fn save(&self) -> Self::State {
        VMGenIDState {
            gsi: self.gsi,
            addr: self.guest_address.0,
        }
    }

    fn restore(_: Self::ConstructorArgs, state: &Self::State) -> Result<Self, Self::Error> {
        Self::from_parts(GuestAddress(state.addr), state.gsi)
    }
}

impl Aml for VmGenId {
    fn append_aml_bytes(&self, v: &mut Vec<u8>) -> Result<(), aml::AmlError> {
        #[allow(clippy::cast_possible_truncation)]
        let addr_low = self.guest_address.0 as u32;
        let addr_high = (self.guest_address.0 >> 32) as u32;
        aml::Device::new(
            "_SB_.VGEN".try_into()?,
            vec![
                &aml::Name::new("_HID".try_into()?, &"VMGENCTR")?,
                &aml::Name::new("_CID".try_into()?, &"VM_Gen_Counter")?,
                &aml::Name::new("_DDN".try_into()?, &"VM_Gen_Counter")?,
                &aml::Name::new(
                    "ADDR".try_into()?,
                    &aml::Package::new(vec![&addr_low, &addr_high]),
                )?,
            ],
        )
        .append_aml_bytes(v)
    }
}

#[cfg(test)]
mod tests {
    use vm_memory::GuestMemoryBackend;

    use super::*;
    use crate::test_utils::single_region_mem_dirty_tracking;
    use crate::vstate::memory::{Bitmap, Bytes};

    #[test]
    fn test_vmgenid_refresh_in_place_dirty_tracks_and_signals() {
        let mem = single_region_mem_dirty_tracking(0x10000);
        let addr = GuestAddress(0x2000);
        let mut vmgenid = VmGenId::from_parts(addr, 5).unwrap();
        vmgenid.activate(&mem).unwrap();

        let mut initial_bytes = [0u8; 16];
        mem.read_slice(&mut initial_bytes, addr).unwrap();
        assert_eq!(u128::from_le_bytes(initial_bytes), vmgenid.gen_id);

        // Clear dirty bitmap and plant a stale eventfd count (>1).
        for region in mem.iter() {
            if let Some(bm) = region.bitmap().as_ref() {
                bm.reset();
            }
        }
        vmgenid.interrupt_evt.write(5).unwrap();

        let old_id = vmgenid.gen_id;
        vmgenid.refresh_in_place(&mem).unwrap();
        assert_ne!(vmgenid.gen_id, old_id);

        let mut refreshed_bytes = [0u8; 16];
        mem.read_slice(&mut refreshed_bytes, addr).unwrap();
        assert_eq!(u128::from_le_bytes(refreshed_bytes), vmgenid.gen_id);
        assert_ne!(refreshed_bytes, initial_bytes);

        // Write must be dirty-tracked in host bitmap so subsequent rollbacks discard it.
        let region = mem.iter().next().unwrap();
        assert!(region.bitmap().dirty_at(0x2000));

        // Stale count was drained and exactly one fresh IRQ was raised.
        assert_eq!(vmgenid.interrupt_evt.read().unwrap(), 1);
    }
}
