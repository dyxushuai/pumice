// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! VirtIO Console multiport control-plane device (`VirtioDeviceType::Console`).
//!
//! Implements a VirtIO 1.2 compliant multiport console device (`VIRTIO_CONSOLE_F_MULTIPORT`)
//! exposing two raw non-console ports (`is_console = 0`):
//! - Port 0 (`/dev/vport0p0`, name `"pumice.ctrl"`): control messages (`msg_type < 0x20`)
//! - Port 1 (`/dev/vport0p1`, name `"pumice.data"`): data/stream messages (`msg_type >= 0x20`)
//!
//! Backed by a per-VM binary Unix domain socket (`ctrl.sock`) with zero-TOCTOU header
//! validation, epoch isolation across fork/rollback, dirty-page tracking, and an adaptive
//! spin-then-park polling loop.

pub mod device;
pub mod ipc;
pub mod persist;

pub use self::device::{
    Console, ConsoleError, ConsoleStats, clear_api_request_pending, notify_api_request_pending,
};

/// Default VirtIO device ID for the console device.
pub const CONSOLE_DEV_ID: &str = "console";

/// Feature bit: device has support for multiple ports (`VIRTIO_CONSOLE_F_MULTIPORT`).
pub const VIRTIO_CONSOLE_F_MULTIPORT: u32 = 1;

/// Number of exposed multiport channels (Port 0 control, Port 1 data).
pub const NUM_PORTS: usize = 2;

/// Total number of virtqueues for a 2-port VirtIO console device:
/// `q0`/`q1` (Port 0 RX/TX), `q2`/`q3` (Control RX/TX), `q4`/`q5` (Port 1 RX/TX).
pub const NUM_QUEUES: usize = 6;

/// Virtqueue indices following the VirtIO console multiport specification and Linux
/// `drivers/char/virtio_console.c`.
pub const PORT0_RXQ: usize = 0;
pub const PORT0_TXQ: usize = 1;
pub const CTRL_RXQ: usize = 2;
pub const CTRL_TXQ: usize = 3;
pub const PORT1_RXQ: usize = 4;
pub const PORT1_TXQ: usize = 5;

/// Port 0 sysfs/dev name (`pumice.ctrl` -> `/dev/vport0p0`).
pub const PORT0_NAME: &str = "pumice.ctrl";
/// Port 1 sysfs/dev name (`pumice.data` -> `/dev/vport0p1`).
pub const PORT1_NAME: &str = "pumice.data";

/// Default adaptive spin window in microseconds before parking on `epoll`.
pub const DEFAULT_SPIN_WINDOW_US: u64 = 200;

/// VirtIO split-ring used-ring flag: device suppresses driver notifications while set.
pub const VRING_USED_F_NO_NOTIFY: u16 = 1;

/// Advances a rollback epoch monotonically while skipping wildcard epoch `0`.
pub(crate) const fn next_non_zero_epoch(cur: u64) -> u64 {
    match cur.wrapping_add(1) {
        0 => 1,
        next => next,
    }
}

/// VirtIO console control message events (`include/uapi/linux/virtio_console.h`).
pub mod ctrl_events {
    pub const VIRTIO_CONSOLE_DEVICE_READY: u16 = 0;
    pub const VIRTIO_CONSOLE_PORT_ADD: u16 = 1;
    pub const VIRTIO_CONSOLE_PORT_REMOVE: u16 = 2;
    pub const VIRTIO_CONSOLE_PORT_READY: u16 = 3;
    pub const VIRTIO_CONSOLE_CONSOLE_PORT: u16 = 4;
    pub const VIRTIO_CONSOLE_RESIZE: u16 = 5;
    pub const VIRTIO_CONSOLE_PORT_OPEN: u16 = 6;
    pub const VIRTIO_CONSOLE_PORT_NAME: u16 = 7;
}
