// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Snapshot save/restore persistence for `VirtioConsole`.

use serde::{Deserialize, Serialize};

use super::{Console, ConsoleError, NUM_PORTS, NUM_QUEUES};
use crate::devices::virtio::device::VirtioDeviceType;
use crate::devices::virtio::persist::{PersistError as VirtioStateError, VirtioDeviceState};
use crate::devices::virtio::queue::FIRECRACKER_MAX_QUEUE_SIZE;
use crate::snapshot::Persist;
use crate::vstate::memory::GuestMemoryMmap;

/// Persisted per-port handshake state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolePortState {
    pub guest_ready: bool,
    pub guest_open: bool,
    pub host_open: bool,
}

/// Persisted state of a `VirtioConsole` multiport device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleState {
    pub virtio_state: VirtioDeviceState,
    pub uds_path: String,
    pub epoch_id: u64,
    pub spin_window_us: u64,
    pub device_ready: bool,
    pub ports: [ConsolePortState; NUM_PORTS],
}

/// Arguments needed to restore a `VirtioConsole` device from a snapshot.
#[derive(Debug)]
pub struct ConsoleConstructorArgs {
    pub mem: GuestMemoryMmap,
    /// Optional per-VM UDS path override (e.g., for Warm Base Fork).
    pub uds_path_override: Option<String>,
    /// Optional epoch_id override (e.g., bumped epoch on Warm Base Fork).
    pub epoch_id_override: Option<u64>,
}

/// Errors returned while restoring a `VirtioConsole` device.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ConsolePersistError {
    /// Failed to construct console device: {0}
    CreateConsole(#[from] ConsoleError),
    /// Invalid virtio device state: {0}
    VirtioState(#[from] VirtioStateError),
}

impl Persist<'_> for Console {
    type State = ConsoleState;
    type ConstructorArgs = ConsoleConstructorArgs;
    type Error = ConsolePersistError;

    fn save(&self) -> Self::State {
        ConsoleState {
            virtio_state: VirtioDeviceState::from_device(self, &self.queues),
            uds_path: self.uds_path().to_owned(),
            epoch_id: self.epoch_id(),
            spin_window_us: self.spin_window_us(),
            device_ready: self.device_ready(),
            ports: self.port_states(),
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        let queues = state.virtio_state.build_queues_checked(
            &constructor_args.mem,
            VirtioDeviceType::Console,
            NUM_QUEUES,
            FIRECRACKER_MAX_QUEUE_SIZE,
        )?;

        let uds_path = constructor_args
            .uds_path_override
            .unwrap_or_else(|| state.uds_path.clone());
        let epoch_id = constructor_args.epoch_id_override.unwrap_or(state.epoch_id);

        let mut console =
            Console::new_with_queues(queues, uds_path, epoch_id, state.spin_window_us)?;
        console.set_avail_features(state.virtio_state.avail_features);
        console.set_acked_features(state.virtio_state.acked_features);
        console.set_device_ready(state.device_ready);
        console.set_port_states(state.ports);

        Ok(console)
    }
}

#[cfg(test)]
mod tests {
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::devices::virtio::console::CONSOLE_DEV_ID;
    use crate::devices::virtio::device::VirtioDevice;
    use crate::devices::virtio::test_utils::test::create_virtio_mem;

    #[test]
    fn test_console_persistence_roundtrip() {
        let mut orig_sock = TempFile::new().unwrap();
        let orig_path = orig_sock.as_path().to_str().unwrap().to_string();
        orig_sock.remove().unwrap();

        let mut fork_sock = TempFile::new().unwrap();
        let fork_path = fork_sock.as_path().to_str().unwrap().to_string();
        fork_sock.remove().unwrap();

        let mut console = Console::new(orig_path.clone(), Some(350)).unwrap();
        console.set_device_ready(true);
        console.set_epoch_id(3);
        console.set_port_states([
            ConsolePortState {
                guest_ready: true,
                guest_open: true,
                host_open: true,
            },
            ConsolePortState {
                guest_ready: true,
                guest_open: false,
                host_open: true,
            },
        ]);

        let saved = console.save();
        let serialized = bitcode::serialize(&saved).unwrap();
        let deserialized: ConsoleState = bitcode::deserialize(&serialized).unwrap();
        assert_eq!(deserialized, saved);

        // Restore with per-VM UDS override and bumped epoch (Warm Base Fork path).
        let guest_mem = create_virtio_mem();
        let restored = Console::restore(
            ConsoleConstructorArgs {
                mem: guest_mem,
                uds_path_override: Some(fork_path.clone()),
                epoch_id_override: Some(4),
            },
            &deserialized,
        )
        .unwrap();

        assert_eq!(restored.device_type(), VirtioDeviceType::Console);
        assert_eq!(restored.id(), CONSOLE_DEV_ID);
        assert_eq!(restored.uds_path(), fork_path);
        assert_eq!(restored.epoch_id(), 4);
        assert_eq!(restored.spin_window_us(), 350);
        assert!(restored.device_ready());
        assert_eq!(restored.port_states(), console.port_states());
        assert_eq!(restored.avail_features(), console.avail_features());
        assert_eq!(restored.acked_features(), console.acked_features());

        let _ = std::fs::remove_file(&orig_path);
        let _ = std::fs::remove_file(&fork_path);
    }
}
