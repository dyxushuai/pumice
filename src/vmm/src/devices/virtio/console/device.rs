// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! VirtIO Console multiport device implementation with adaptive spin-then-park loop,
//! dirty-page tracking, binary wire framing, and in-place rollback support.

use std::collections::VecDeque;
use std::io;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering, fence};
use std::time::{Duration, Instant};

use event_manager::{EventOps, Events, MutEventSubscriber};
use vm_memory::Bytes;
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

use super::ctrl_events::{
    VIRTIO_CONSOLE_DEVICE_READY, VIRTIO_CONSOLE_PORT_ADD, VIRTIO_CONSOLE_PORT_NAME,
    VIRTIO_CONSOLE_PORT_OPEN, VIRTIO_CONSOLE_PORT_READY,
};
use super::ipc::{ConsoleIpc, ConsoleIpcError, DecodedFrame, FrameDecoder, MAX_FRAME_LEN};
use super::persist::{ConsolePortState, ConsoleState};
use super::{
    CONSOLE_DEV_ID, CTRL_RXQ, CTRL_TXQ, DEFAULT_SPIN_WINDOW_US, NUM_PORTS, NUM_QUEUES, PORT0_NAME,
    PORT0_RXQ, PORT0_TXQ, PORT1_NAME, PORT1_RXQ, PORT1_TXQ, VIRTIO_CONSOLE_F_MULTIPORT,
    VRING_USED_F_NO_NOTIFY, next_non_zero_epoch,
};
use crate::devices::virtio::ActivateError;
use crate::devices::virtio::device::{ActiveState, DeviceState, VirtioDevice, VirtioDeviceType};
use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
use crate::devices::virtio::generated::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use crate::devices::virtio::iov_deque::IovDequeError;
use crate::devices::virtio::iovec::{IoVecBuffer, IoVecBufferMut};
use crate::devices::virtio::persist::PersistError as VirtioPersistError;
use crate::devices::virtio::queue::{
    FIRECRACKER_MAX_QUEUE_SIZE, InvalidAvailIdx, Queue, QueueConfig,
};
use crate::devices::virtio::transport::{VirtioInterrupt, VirtioInterruptType};
use crate::impl_device_type;
use crate::logger::{debug, error, warn};
use crate::vstate::memory::GuestMemoryMmap;

/// Size of `struct virtio_console_config` (`cols`, `rows`, `max_nr_ports`, `emerg_wr`).
const CONFIG_SPACE_SIZE: usize = 12;
/// Size of `struct virtio_console_control` (`id: u32`, `event: u16`, `value: u16`).
const CTRL_MSG_HEADER_LEN: usize = 8;
/// Maximum queued host->guest bytes per port before dropping excess frames.
const MAX_PORT_RX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum continuous time (us) spent in a single adaptive spin burst before yielding to the
/// shared Firecracker `EventManager` loop (prevents starving API/rollback requests under floods).
const MAX_SPIN_BURST_US: u64 = 2_000;
/// Stack chunk size used when copying guest TX descriptor bytes out of guest RAM.
const GUEST_TX_CHUNK_SIZE: usize = 4096;

/// Count of in-flight VMM API requests waiting for the VMM main event loop.
///
/// Checked inside [`Console::spin_then_park`] so incoming control-plane calls (such as
/// `PUT /vm/rollback` arriving right after an exec exits) preempt the adaptive spin window in
/// sub-microsecond time instead of waiting out `spin_window_us`.
static API_REQUEST_PENDING: AtomicUsize = AtomicUsize::new(0);

/// Notify the VMM event loop that an API request has been queued on `to_vmm_fd`.
pub fn notify_api_request_pending() {
    API_REQUEST_PENDING.fetch_add(1, Ordering::Release);
}

/// Clear one pending API request notification once the VMM response has been received.
pub fn clear_api_request_pending() {
    API_REQUEST_PENDING.fetch_sub(1, Ordering::Release);
}

#[inline]
fn has_pending_api_request() -> bool {
    API_REQUEST_PENDING.load(Ordering::Acquire) != 0
}

/// Errors returned by `Console` construction and in-place rollback.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ConsoleError {
    /// Failed to create EventFd: {0}
    EventFd(#[from] io::Error),
    /// Host IPC error: {0}
    Ipc(#[from] ConsoleIpcError),
    /// Failed to allocate IoVecBufferMut: {0}
    IovDeque(#[from] IovDequeError),
    /// Failed to restore virtio queue state: {0}
    VirtioState(#[from] VirtioPersistError),
    /// Device must be activated before in-place rollback
    NotActivated,
}

/// Diagnostic counters for `VirtioConsole` framing, epoch filtering, and spin loop behavior.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleStats {
    pub malformed_guest_frames: u64,
    pub stale_epoch_drops: u64,
    pub guest_tx_frames: u64,
    pub host_tx_frames: u64,
    pub spin_bursts: u64,
}

#[derive(Debug)]
struct PortRuntime {
    name: &'static str,
    rxq_index: usize,
    txq_index: usize,
    guest_ready: bool,
    guest_open: bool,
    host_open: bool,
    rx_queue: VecDeque<Vec<u8>>,
    rx_front_offset: usize,
    rx_queued_bytes: usize,
    tx_decoder: FrameDecoder,
}

impl PortRuntime {
    fn new(name: &'static str, rxq_index: usize, txq_index: usize) -> Self {
        Self {
            name,
            rxq_index,
            txq_index,
            guest_ready: false,
            guest_open: false,
            host_open: false,
            rx_queue: VecDeque::new(),
            rx_front_offset: 0,
            rx_queued_bytes: 0,
            tx_decoder: FrameDecoder::new(),
        }
    }

    fn state(&self) -> ConsolePortState {
        ConsolePortState {
            guest_ready: self.guest_ready,
            guest_open: self.guest_open,
            host_open: self.host_open,
        }
    }

    fn apply_state(&mut self, state: ConsolePortState) {
        self.guest_ready = state.guest_ready;
        self.guest_open = state.guest_open;
        self.host_open = state.host_open;
    }

    fn clear_transient_buffers(&mut self) {
        self.rx_queue.clear();
        self.rx_front_offset = 0;
        self.rx_queued_bytes = 0;
        self.tx_decoder.reset();
    }

    fn enqueue_rx(&mut self, raw_frame: Vec<u8>) -> bool {
        if self.rx_queued_bytes.saturating_add(raw_frame.len()) > MAX_PORT_RX_BYTES {
            warn!(
                "console: port {} rx queue full ({} bytes), dropping frame",
                self.name, self.rx_queued_bytes
            );
            return false;
        }
        self.rx_queued_bytes += raw_frame.len();
        self.rx_queue.push_back(raw_frame);
        true
    }
}

/// VirtIO Console multiport device (`VirtioDeviceType::Console`).
#[derive(Debug)]
pub struct Console {
    // VirtIO fields
    avail_features: u64,
    acked_features: u64,
    config_space: [u8; CONFIG_SPACE_SIZE],
    activate_event: EventFd,

    // Transport fields
    device_state: DeviceState,
    pub(crate) queues: Vec<Queue>,
    queue_events: Vec<EventFd>,

    // Control plane & multiport state
    ipc: ConsoleIpc,
    epoch_id: u64,
    spin_window_us: u64,
    device_ready: bool,
    runtime_events_registered: bool,
    ports: [PortRuntime; NUM_PORTS],
    pending_ctrl_events: VecDeque<Vec<u8>>,
    stats: ConsoleStats,

    // Reusable buffers to avoid per-frame allocations
    rx_iov: IoVecBufferMut,
    tx_iov: IoVecBuffer,
}

impl Console {
    const PROCESS_ACTIVATE: u32 = 0;
    const PROCESS_PORT0_RXQ: u32 = 1;
    const PROCESS_PORT0_TXQ: u32 = 2;
    const PROCESS_CTRL_RXQ: u32 = 3;
    const PROCESS_CTRL_TXQ: u32 = 4;
    const PROCESS_PORT1_RXQ: u32 = 5;
    const PROCESS_PORT1_TXQ: u32 = 6;
    const PROCESS_IPC: u32 = 7;

    /// Build the 12-byte little-endian `virtio_console_config`:
    /// `cols = 0, rows = 0, max_nr_ports = 2, emerg_wr = 0`.
    fn default_config_space() -> [u8; CONFIG_SPACE_SIZE] {
        let mut cfg = [0u8; CONFIG_SPACE_SIZE];
        let max_nr_ports = u32::try_from(NUM_PORTS).expect("NUM_PORTS fits in u32");
        cfg[4..8].copy_from_slice(&max_nr_ports.to_le_bytes());
        cfg
    }

    /// Default offered VirtIO feature set.
    pub fn default_avail_features() -> u64 {
        (1u64 << VIRTIO_F_VERSION_1)
            | (1u64 << VIRTIO_CONSOLE_F_MULTIPORT)
            | (1u64 << VIRTIO_RING_F_EVENT_IDX)
    }

    /// Create a new VirtIO console device bound to `uds_path`.
    pub fn new(uds_path: String, spin_window_us: Option<u64>) -> Result<Self, ConsoleError> {
        let queues = (0..NUM_QUEUES)
            .map(|_| Queue::new(FIRECRACKER_MAX_QUEUE_SIZE))
            .collect();
        Self::new_with_queues(
            queues,
            uds_path,
            0,
            spin_window_us.unwrap_or(DEFAULT_SPIN_WINDOW_US),
        )
    }

    pub(crate) fn new_with_queues(
        queues: Vec<Queue>,
        uds_path: String,
        epoch_id: u64,
        spin_window_us: u64,
    ) -> Result<Self, ConsoleError> {
        let activate_event = EventFd::new(libc::EFD_NONBLOCK)?;
        let queue_events = (0..NUM_QUEUES)
            .map(|_| EventFd::new(libc::EFD_NONBLOCK))
            .collect::<Result<Vec<EventFd>, io::Error>>()?;
        let ipc = ConsoleIpc::new(uds_path)?;
        let rx_iov = IoVecBufferMut::new()?;

        Ok(Self {
            avail_features: Self::default_avail_features(),
            acked_features: 0,
            config_space: Self::default_config_space(),
            activate_event,
            device_state: DeviceState::Inactive,
            queues,
            queue_events,
            ipc,
            epoch_id,
            spin_window_us,
            device_ready: false,
            runtime_events_registered: false,
            ports: [
                PortRuntime::new(PORT0_NAME, PORT0_RXQ, PORT0_TXQ),
                PortRuntime::new(PORT1_NAME, PORT1_RXQ, PORT1_TXQ),
            ],
            pending_ctrl_events: VecDeque::new(),
            stats: ConsoleStats::default(),
            rx_iov,
            tx_iov: IoVecBuffer::default(),
        })
    }

    pub fn uds_path(&self) -> &str {
        self.ipc.uds_path()
    }

    pub fn spin_window_us(&self) -> u64 {
        self.spin_window_us
    }

    pub fn epoch_id(&self) -> u64 {
        self.epoch_id
    }

    pub fn set_epoch_id(&mut self, epoch_id: u64) {
        self.epoch_id = epoch_id;
    }

    pub fn device_ready(&self) -> bool {
        self.device_ready
    }

    pub fn port_states(&self) -> [ConsolePortState; NUM_PORTS] {
        [self.ports[0].state(), self.ports[1].state()]
    }

    pub fn stats(&self) -> ConsoleStats {
        self.stats
    }

    pub(crate) fn set_avail_features(&mut self, features: u64) {
        self.avail_features = features;
    }

    pub(crate) fn set_acked_features(&mut self, features: u64) {
        self.acked_features = features;
    }

    pub(crate) fn set_device_ready(&mut self, ready: bool) {
        self.device_ready = ready;
    }

    pub(crate) fn set_port_states(&mut self, states: [ConsolePortState; NUM_PORTS]) {
        self.ports[0].apply_state(states[0]);
        self.ports[1].apply_state(states[1]);
    }

    pub(crate) fn activate_event(&self) -> &EventFd {
        &self.activate_event
    }

    pub(crate) fn set_device_state(&mut self, state: DeviceState) {
        self.device_state = state;
    }

    pub(crate) fn runtime_events_registered(&self) -> bool {
        self.runtime_events_registered
    }

    /// Reset an inactive `Console` device in place to a saved inactive `ConsoleState` without
    /// closing the host `ctrl.sock` listener/client connection.
    pub(crate) fn rollback_inactive_in_place(
        &mut self,
        mem: &GuestMemoryMmap,
        saved: &ConsoleState,
        new_epoch_id: Option<u64>,
    ) -> Result<u64, ConsoleError> {
        let restored_queues = saved.virtio_state.build_queues_checked(
            mem,
            VirtioDeviceType::Console,
            NUM_QUEUES,
            FIRECRACKER_MAX_QUEUE_SIZE,
        )?;

        self.commit_dirty();

        self.queues = restored_queues;
        self.avail_features = saved.virtio_state.avail_features;
        self.acked_features = saved.virtio_state.acked_features;
        self.device_ready = saved.device_ready;
        self.set_port_states(saved.ports);

        self.pending_ctrl_events.clear();
        for port in &mut self.ports {
            port.clear_transient_buffers();
        }
        self.ipc.reset_buffers_keep_connection();
        self.drain_queue_events();
        self.deactivate();

        self.epoch_id = new_epoch_id.unwrap_or_else(|| next_non_zero_epoch(self.epoch_id));
        Ok(self.epoch_id)
    }

    /// Reset this active `Console` device in place back to a saved `C0` baseline state without
    /// tearing down guest port FDs or the host `ctrl.sock` listener/client connection.
    ///
    /// Returns the new active `epoch_id` (either `new_epoch_id` or
    /// `self.epoch_id.wrapping_add(1)`).
    pub fn rollback_in_place(
        &mut self,
        saved: &ConsoleState,
        new_epoch_id: Option<u64>,
    ) -> Result<u64, ConsoleError> {
        let mem = self
            .device_state
            .active_state()
            .ok_or(ConsoleError::NotActivated)?
            .mem
            .clone();

        let restored_queues = saved.virtio_state.build_queues_checked(
            &mem,
            VirtioDeviceType::Console,
            NUM_QUEUES,
            FIRECRACKER_MAX_QUEUE_SIZE,
        )?;

        // Flush any dirty writes recorded on the old queues' used rings before dropping them.
        self.commit_dirty();

        self.queues = restored_queues;
        self.avail_features = saved.virtio_state.avail_features;
        self.acked_features = saved.virtio_state.acked_features;
        self.device_ready = saved.device_ready;
        self.set_port_states(saved.ports);

        self.pending_ctrl_events.clear();
        for port in &mut self.ports {
            port.clear_transient_buffers();
        }
        self.ipc.reset_buffers_keep_connection();
        self.drain_queue_events();

        self.epoch_id = new_epoch_id.unwrap_or_else(|| next_non_zero_epoch(self.epoch_id));
        Ok(self.epoch_id)
    }

    fn signal_used_queue(&self, queue_idx: usize) {
        let idx = u16::try_from(queue_idx).expect("console queue index fits in u16");
        if let Err(err) = self
            .interrupt_trigger()
            .trigger(VirtioInterruptType::Queue(idx))
        {
            error!("console: failed to signal irq for queue {queue_idx}: {err}");
        }
    }

    fn encode_ctrl_msg(id: u32, event: u16, value: u16, extra: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(CTRL_MSG_HEADER_LEN + extra.len());
        msg.extend_from_slice(&id.to_le_bytes());
        msg.extend_from_slice(&event.to_le_bytes());
        msg.extend_from_slice(&value.to_le_bytes());
        msg.extend_from_slice(extra);
        msg
    }

    /// Process Control TX queue (`q3`, guest -> host control messages).
    /// Returns `true` if any control descriptor was consumed.
    pub fn process_ctrl_tx(&mut self) -> Result<bool, InvalidAvailIdx> {
        let Some(active) = self.device_state.active_state() else {
            return Ok(false);
        };
        let mem = active.mem.clone();
        let mut used_any = false;

        while let Some(head) = self.queues[CTRL_TXQ].pop_or_enable_notification()? {
            let head_idx = head.index;
            used_any = true;

            // SAFETY: descriptor chain is owned exclusively by this pop until `add_used`.
            let load_res = unsafe { self.tx_iov.load_descriptor_chain(&mem, head) };
            match load_res {
                Ok(()) => {
                    if (self.tx_iov.len() as usize) < CTRL_MSG_HEADER_LEN {
                        warn!(
                            "console: short control TX message ({} bytes)",
                            self.tx_iov.len()
                        );
                    } else {
                        // Single copy out of guest RAM into stack array before inspection.
                        let mut hdr = [0u8; CTRL_MSG_HEADER_LEN];
                        if let Err(err) = self.tx_iov.read_exact_volatile_at(&mut hdr, 0) {
                            warn!("console: failed reading control TX message: {err}");
                        } else {
                            let port_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                            let event = u16::from_le_bytes([hdr[4], hdr[5]]);
                            let value = u16::from_le_bytes([hdr[6], hdr[7]]);
                            self.handle_ctrl_event(port_id, event, value);
                        }
                    }
                }
                Err(err) => {
                    warn!("console: invalid control TX descriptor chain: {err}");
                }
            }

            if let Err(err) = self.queues[CTRL_TXQ].add_used(head_idx, 0) {
                error!("console: failed adding control TX desc to used ring: {err}");
            }
        }

        if used_any {
            self.queues[CTRL_TXQ].advance_used_ring_idx();
            if self.queues[CTRL_TXQ].prepare_kick() {
                self.signal_used_queue(CTRL_TXQ);
            }
        }

        Ok(used_any)
    }

    fn handle_ctrl_event(&mut self, port_id: u32, event: u16, value: u16) {
        match event {
            VIRTIO_CONSOLE_DEVICE_READY => {
                self.device_ready = value != 0;
                if self.device_ready {
                    debug!("console: guest reported DEVICE_READY, advertising {NUM_PORTS} ports");
                    for idx in 0..u32::try_from(NUM_PORTS).expect("NUM_PORTS fits in u32") {
                        self.pending_ctrl_events.push_back(Self::encode_ctrl_msg(
                            idx,
                            VIRTIO_CONSOLE_PORT_ADD,
                            0,
                            &[],
                        ));
                    }
                }
            }
            VIRTIO_CONSOLE_PORT_READY => {
                let idx = port_id as usize;
                if idx >= NUM_PORTS {
                    warn!("console: PORT_READY for out-of-range port {port_id}");
                    return;
                }
                if value != 0 {
                    self.ports[idx].guest_ready = true;
                    let name = self.ports[idx].name;
                    // Never send VIRTIO_CONSOLE_CONSOLE_PORT so Linux skips TTY/hvc_console.
                    self.pending_ctrl_events.push_back(Self::encode_ctrl_msg(
                        port_id,
                        VIRTIO_CONSOLE_PORT_NAME,
                        1,
                        name.as_bytes(),
                    ));
                    self.ports[idx].host_open = true;
                    self.pending_ctrl_events.push_back(Self::encode_ctrl_msg(
                        port_id,
                        VIRTIO_CONSOLE_PORT_OPEN,
                        1,
                        &[],
                    ));
                    debug!("console: port {port_id} ({name}) ready -> sent PORT_NAME + PORT_OPEN");
                }
            }
            VIRTIO_CONSOLE_PORT_OPEN => {
                let idx = port_id as usize;
                if idx >= NUM_PORTS {
                    warn!("console: PORT_OPEN for out-of-range port {port_id}");
                    return;
                }
                let opened = value != 0;
                self.ports[idx].guest_open = opened;
                if !opened {
                    self.ports[idx].tx_decoder.reset();
                }
                debug!("console: guest port {port_id} open={opened}");
            }
            other => {
                debug!("console: ignoring control event={other} port={port_id} value={value}");
            }
        }
    }

    /// Flush queued host -> guest control events into `q2` (`CTRL_RXQ`).
    /// Returns `true` if any control RX descriptor was written.
    pub fn process_ctrl_rx(&mut self) -> Result<bool, InvalidAvailIdx> {
        let Some(active) = self.device_state.active_state() else {
            return Ok(false);
        };
        let mem = active.mem.clone();
        let mut used_any = false;

        while let Some(msg) = self.pending_ctrl_events.front() {
            let Some(head) = self.queues[CTRL_RXQ].pop_or_enable_notification()? else {
                break;
            };
            let head_idx = head.index;
            used_any = true;

            // SAFETY: descriptor chain is owned exclusively by this pop until `add_used`.
            let load_res = unsafe { self.rx_iov.load_descriptor_chain(&mem, head) };
            let written = match load_res {
                Ok(()) => {
                    if (self.rx_iov.len() as usize) < msg.len() {
                        warn!(
                            "console: control RX buffer too small ({} < {})",
                            self.rx_iov.len(),
                            msg.len()
                        );
                        0
                    } else if let Err(err) = self.rx_iov.write_all_volatile_at(&mem, msg, 0) {
                        warn!("console: failed writing control RX buffer: {err}");
                        0
                    } else {
                        let len = u32::try_from(msg.len()).unwrap_or(0);
                        self.pending_ctrl_events.pop_front();
                        len
                    }
                }
                Err(err) => {
                    warn!("console: invalid control RX descriptor chain: {err}");
                    0
                }
            };

            if let Err(err) = self.queues[CTRL_RXQ].add_used(head_idx, written) {
                error!("console: failed adding control RX desc to used ring: {err}");
            }
        }

        if used_any {
            self.queues[CTRL_RXQ].advance_used_ring_idx();
            if self.queues[CTRL_RXQ].prepare_kick() {
                self.signal_used_queue(CTRL_RXQ);
            }
        }

        Ok(used_any)
    }

    /// Drain guest -> host TX queue for `port_idx` (`q1` or `q5`), validating each binary wire
    /// frame in host memory (zero TOCTOU) and filtering stale epochs before forwarding to `ipc`.
    pub fn process_port_tx(&mut self, port_idx: usize) -> Result<bool, InvalidAvailIdx> {
        self.process_port_tx_inner(port_idx, true)
    }

    fn process_port_tx_inner(
        &mut self,
        port_idx: usize,
        enable_notifs: bool,
    ) -> Result<bool, InvalidAvailIdx> {
        let Some(active) = self.device_state.active_state() else {
            return Ok(false);
        };
        let mem = active.mem.clone();
        let txq_idx = self.ports[port_idx].txq_index;
        let mut used_any = false;
        let mut chunk_buf = [0u8; GUEST_TX_CHUNK_SIZE];

        loop {
            let head = if enable_notifs {
                self.queues[txq_idx].pop_or_enable_notification()?
            } else {
                self.queues[txq_idx].pop()?
            };
            let Some(head) = head else {
                break;
            };
            let head_idx = head.index;
            used_any = true;

            // SAFETY: descriptor chain is owned exclusively by this pop until `add_used`.
            let load_res = unsafe { self.tx_iov.load_descriptor_chain(&mem, head) };
            match load_res {
                Ok(()) => {
                    let chain_len = self.tx_iov.len() as usize;
                    if chain_len > MAX_FRAME_LEN * 2 {
                        // Guard against a malicious guest posting a massive TX descriptor chain.
                        warn!(
                            "console: port {port_idx} TX chain too large ({chain_len} bytes), \
                             rejecting"
                        );
                        self.ports[port_idx].tx_decoder.reset();
                        self.stats.malformed_guest_frames += 1;
                    } else {
                        let mut offset = 0usize;
                        let current_epoch = self.epoch_id;
                        let mut forward_frames: Vec<Vec<u8>> = Vec::new();
                        let mut malformed = false;

                        while offset < chain_len {
                            let to_read = (chain_len - offset).min(GUEST_TX_CHUNK_SIZE);
                            if let Err(err) = self
                                .tx_iov
                                .read_exact_volatile_at(&mut chunk_buf[..to_read], offset)
                            {
                                warn!("console: port {port_idx} TX read failed: {err}");
                                self.ports[port_idx].tx_decoder.reset();
                                malformed = true;
                                break;
                            }
                            offset += to_read;

                            let feed_res = self.ports[port_idx].tx_decoder.feed(
                                &chunk_buf[..to_read],
                                |frame: DecodedFrame| {
                                    if frame.header.epoch_id != current_epoch {
                                        debug!(
                                            "console: dropping stale guest frame (got epoch {}, \
                                             current {})",
                                            frame.header.epoch_id, current_epoch
                                        );
                                        self.stats.stale_epoch_drops += 1;
                                        return;
                                    }
                                    self.stats.guest_tx_frames += 1;
                                    forward_frames.push(frame.raw);
                                },
                            );

                            if let Err(err) = feed_res {
                                warn!("console: malformed guest frame on port {port_idx}: {err}");
                                malformed = true;
                                break;
                            }
                        }

                        if malformed {
                            self.stats.malformed_guest_frames += 1;
                        }
                        if !forward_frames.is_empty() {
                            for raw in forward_frames {
                                self.ipc.enqueue_host_tx(raw);
                            }
                            self.ipc.flush_tx();
                        }
                    }
                }
                Err(err) => {
                    warn!("console: invalid TX descriptor chain on port {port_idx}: {err}");
                    self.stats.malformed_guest_frames += 1;
                }
            }

            if let Err(err) = self.queues[txq_idx].add_used(head_idx, 0) {
                error!("console: failed adding port {port_idx} TX desc to used ring: {err}");
            }
        }

        if used_any {
            self.queues[txq_idx].advance_used_ring_idx();
            if self.queues[txq_idx].prepare_kick() {
                self.signal_used_queue(txq_idx);
            }
        }

        Ok(used_any)
    }

    /// Deliver queued host -> guest frames into writable RX buffers of `port_idx` (`q0` or `q4`).
    /// Uses `IoVecBufferMut::write_all_volatile_at` so every written guest page is marked dirty.
    pub fn process_port_rx(&mut self, port_idx: usize) -> Result<bool, InvalidAvailIdx> {
        self.process_port_rx_inner(port_idx, true)
    }

    fn process_port_rx_inner(
        &mut self,
        port_idx: usize,
        enable_notifs: bool,
    ) -> Result<bool, InvalidAvailIdx> {
        let Some(active) = self.device_state.active_state() else {
            return Ok(false);
        };
        let mem = active.mem.clone();
        let rxq_idx = self.ports[port_idx].rxq_index;
        let mut used_any = false;

        while !self.ports[port_idx].rx_queue.is_empty() {
            let head = if enable_notifs {
                self.queues[rxq_idx].pop_or_enable_notification()?
            } else {
                self.queues[rxq_idx].pop()?
            };
            let Some(head) = head else {
                break;
            };
            let head_idx = head.index;
            used_any = true;

            // SAFETY: descriptor chain is owned exclusively by this pop until `add_used`.
            let load_res = unsafe { self.rx_iov.load_descriptor_chain(&mem, head) };
            let written = match load_res {
                Ok(()) => {
                    let cap = self.rx_iov.len() as usize;
                    if cap == 0 {
                        0
                    } else {
                        let port = &mut self.ports[port_idx];
                        let front = port.rx_queue.front().expect("checked non-empty");
                        let remaining = front.len() - port.rx_front_offset;
                        let to_write = remaining.min(cap);
                        let slice = &front[port.rx_front_offset..port.rx_front_offset + to_write];

                        if let Err(err) = self.rx_iov.write_all_volatile_at(&mem, slice, 0) {
                            warn!("console: failed writing port {port_idx} RX buffer: {err}");
                            0
                        } else {
                            port.rx_front_offset += to_write;
                            port.rx_queued_bytes -= to_write;
                            if port.rx_front_offset >= front.len() {
                                port.rx_queue.pop_front();
                                port.rx_front_offset = 0;
                            }
                            u32::try_from(to_write).unwrap_or(0)
                        }
                    }
                }
                Err(err) => {
                    warn!("console: invalid RX descriptor chain on port {port_idx}: {err}");
                    0
                }
            };

            if let Err(err) = self.queues[rxq_idx].add_used(head_idx, written) {
                error!("console: failed adding port {port_idx} RX desc to used ring: {err}");
            }
        }

        if used_any {
            self.queues[rxq_idx].advance_used_ring_idx();
            if self.queues[rxq_idx].prepare_kick() {
                self.signal_used_queue(rxq_idx);
            }
        }

        Ok(used_any)
    }

    /// Poll `ctrl.sock` non-blockingly and route valid host->guest frames to Port 0 or Port 1.
    pub fn poll_ipc(&mut self) -> bool {
        let current_epoch = self.epoch_id;
        let mut routed_frames: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut stale_host_drops: u64 = 0;
        let progress = self.ipc.poll_nonblocking(|frame| {
            if frame.header.epoch_id < current_epoch {
                stale_host_drops += 1;
                return;
            }
            let port_idx = frame.header.target_port();
            routed_frames.push((port_idx, frame.raw));
        });
        self.stats.stale_epoch_drops += stale_host_drops;
        for (port_idx, raw) in routed_frames {
            if self.ports[port_idx].enqueue_rx(raw) {
                self.stats.host_tx_frames += 1;
            }
        }
        progress
    }

    fn poll_ipc_hot(&mut self) -> bool {
        let current_epoch = self.epoch_id;
        let mut routed_frames: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut stale_host_drops: u64 = 0;
        let progress = self.ipc.poll_hot_nonblocking(|frame| {
            if frame.header.epoch_id < current_epoch {
                stale_host_drops += 1;
                return;
            }
            let port_idx = frame.header.target_port();
            routed_frames.push((port_idx, frame.raw));
        });
        self.stats.stale_epoch_drops += stale_host_drops;
        for (port_idx, raw) in routed_frames {
            if self.ports[port_idx].enqueue_rx(raw) {
                self.stats.host_tx_frames += 1;
            }
        }
        progress
    }

    fn process_data_queues_hot(&mut self) -> Result<bool, InvalidAvailIdx> {
        let mut progress = false;
        if (!self.device_ready
            || !self.pending_ctrl_events.is_empty()
            || !self.queues[CTRL_TXQ].is_empty())
            && (self.process_ctrl_tx()? || self.process_ctrl_rx()?)
        {
            progress = true;
        }
        if self.process_port_tx_inner(0, false)? {
            progress = true;
        }
        if self.process_port_rx_inner(0, false)? {
            progress = true;
        }
        if self.process_port_tx_inner(1, false)? {
            progress = true;
        }
        if self.process_port_rx_inner(1, false)? {
            progress = true;
        }
        Ok(progress)
    }

    /// Process all 6 virtqueues in a single non-blocking pass. Returns `true` if any work was done.
    pub fn process_all_queues(&mut self) -> Result<bool, InvalidAvailIdx> {
        self.process_all_queues_inner(true)
    }

    fn process_all_queues_inner(&mut self, enable_notifs: bool) -> Result<bool, InvalidAvailIdx> {
        let mut progress = false;
        if self.process_ctrl_tx()? {
            progress = true;
        }
        if self.process_ctrl_rx()? {
            progress = true;
        }
        if self.process_port_tx_inner(0, enable_notifs)? {
            progress = true;
        }
        if self.process_port_rx_inner(0, enable_notifs)? {
            progress = true;
        }
        if self.process_port_tx_inner(1, enable_notifs)? {
            progress = true;
        }
        if self.process_port_rx_inner(1, enable_notifs)? {
            progress = true;
        }
        Ok(progress)
    }

    /// Suppress guest kick notifications across data-plane queues while spinning.
    ///
    /// Uses `EVENT_IDX` (`used_ring.avail_event`) when negotiated, or writes
    /// `VRING_USED_F_NO_NOTIFY` into `used_ring.flags` via dirty-tracking `GuestMemoryMmap`.
    pub(crate) fn suppress_guest_notifications(&mut self) {
        let Some(active) = self.device_state.active_state() else {
            return;
        };
        let mem = active.mem.clone();
        for q_idx in [PORT0_RXQ, PORT0_TXQ, PORT1_RXQ, PORT1_TXQ] {
            let q = &mut self.queues[q_idx];
            if !q.config.ready {
                continue;
            }
            if q.uses_notif_suppression {
                // Place avail_event behind next_avail so the driver suppresses kicks while
                // spinning.
                q.used_ring_avail_event_set(q.next_avail.0.wrapping_sub(1));
            } else {
                let _ = mem.write_obj(VRING_USED_F_NO_NOTIFY, q.config.used_ring_address);
            }
        }
        fence(Ordering::Release);
    }

    /// Re-enable guest kick notifications, issue a `SeqCst` memory barrier, and re-check
    /// `avail.idx` on every data-plane queue so no wakeup is lost when parking on `epoll`.
    ///
    /// Returns `Ok(true)` if any queue has newly published descriptors that must be processed
    /// before parking.
    #[cfg(test)]
    pub(crate) fn enable_guest_notifications_and_recheck(
        &mut self,
    ) -> Result<bool, InvalidAvailIdx> {
        Ok(self.enable_guest_notifications_and_recheck_mask()? != 0)
    }

    pub(crate) fn enable_guest_notifications_and_recheck_mask(
        &mut self,
    ) -> Result<u8, InvalidAvailIdx> {
        let Some(active) = self.device_state.active_state() else {
            return Ok(0);
        };
        let mem = active.mem.clone();

        // Drain any stale eventfd notifications that arrived before suppression took effect.
        for q_idx in [PORT0_RXQ, PORT0_TXQ, PORT1_RXQ, PORT1_TXQ] {
            let _ = self.queue_events[q_idx].read();
        }

        for q_idx in [PORT0_RXQ, PORT0_TXQ, PORT1_RXQ, PORT1_TXQ] {
            let q = &mut self.queues[q_idx];
            if !q.config.ready {
                continue;
            }
            if q.uses_notif_suppression {
                q.used_ring_avail_event_set(q.next_avail.0);
            } else {
                let _ = mem.write_obj(0u16, q.config.used_ring_address);
            }
        }

        // Pair with the guest driver's barrier before reading avail.idx.
        fence(Ordering::SeqCst);

        let mut pending_mask: u8 = 0;
        for q_idx in [PORT0_RXQ, PORT0_TXQ, PORT1_RXQ, PORT1_TXQ] {
            if !self.queues[q_idx].config.ready {
                continue;
            }
            let len = self.queues[q_idx].len();
            if len > self.queues[q_idx].config.size {
                // Delegate to `Queue::pop` to construct and return `Err(InvalidAvailIdx)`.
                let _ = self.queues[q_idx].pop()?;
            }
            if len > 0 {
                // Only count RX queues as pending work if we actually have frames waiting to send.
                let actionable = match q_idx {
                    PORT0_RXQ => !self.ports[0].rx_queue.is_empty(),
                    PORT1_RXQ => !self.ports[1].rx_queue.is_empty(),
                    _ => true,
                };
                if actionable {
                    pending_mask |= 1u8 << q_idx;
                }
            }
        }
        Ok(pending_mask)
    }

    fn signal_pending_queues(&self, pending_mask: u8) {
        if pending_mask == 0 {
            return;
        }
        for q_idx in [PORT0_RXQ, PORT0_TXQ, PORT1_RXQ, PORT1_TXQ] {
            if (pending_mask & (1u8 << q_idx)) != 0 {
                let _ = self.queue_events[q_idx].write(1);
            }
        }
    }

    /// Adaptive spin-then-park loop:
    /// - Suppresses guest kick notifications while active to minimize VMEXITs.
    /// - Polls virtqueues and `ctrl.sock` non-blockingly for up to `spin_window_us` of silence
    ///   (bounded by `MAX_SPIN_BURST_US` total so Firecracker's shared event loop is never
    ///   starved).
    /// - Re-enables notifications with a `SeqCst` barrier + `avail.idx` re-check before parking on
    ///   `epoll`.
    fn spin_then_park(&mut self) -> Result<(), InvalidAvailIdx> {
        if self.spin_window_us == 0 || !self.is_activated() || has_pending_api_request() {
            return Ok(());
        }
        if !self.ipc.has_client() && !self.ports[0].guest_open && !self.ports[1].guest_open {
            return Ok(());
        }

        self.stats.spin_bursts += 1;
        let spin_window = Duration::from_micros(self.spin_window_us);
        let max_burst = Duration::from_micros(MAX_SPIN_BURST_US.max(self.spin_window_us));
        let burst_start = Instant::now();
        let mut last_activity = burst_start;

        self.suppress_guest_notifications();

        let mut ipc_tick: u32 = 0;
        let mut idle_spins: u32 = 0;
        while !has_pending_api_request()
            && last_activity.elapsed() < spin_window
            && burst_start.elapsed() < max_burst
        {
            let q_work = self.process_data_queues_hot()?;
            // Poll guest virtqueues tightly (pure memory reads) and check `ctrl.sock` every 8
            // iterations or immediately on queue progress so guest replies flush in <1 us without
            // spending 90% of the spin loop inside host `read(EAGAIN)` syscalls.
            let ipc_work = if q_work || !self.ipc.has_client() || (ipc_tick & 7) == 0 {
                self.poll_ipc_hot()
            } else {
                false
            };
            ipc_tick = ipc_tick.wrapping_add(1);
            if ipc_work || q_work {
                last_activity = Instant::now();
                idle_spins = 0;
            } else {
                idle_spins = idle_spins.wrapping_add(1);
                if (idle_spins & 15) == 0 {
                    // Cooperatively yield every 16 idle polls so a co-located guest vCPU thread
                    // isn't starved behind the VMM spin burst on the same physical/logical core.
                    std::thread::yield_now();
                } else {
                    std::hint::spin_loop();
                }
            }
        }

        // Park transition: clear suppression, SeqCst fence, re-check avail.idx.
        for _ in 0..4 {
            let pending_mask = self.enable_guest_notifications_and_recheck_mask()?;
            if has_pending_api_request() {
                self.signal_pending_queues(pending_mask);
                return Ok(());
            }
            let ipc_work = self.poll_ipc();
            if pending_mask == 0 && !ipc_work {
                return Ok(());
            }
            self.process_all_queues()?;
        }

        // Re-arm notifications at the updated `next_avail` before yielding to Firecracker's epoll.
        // If descriptors remain pending, self-signal each pending queue's eventfd so epoll
        // re-enters immediately without losing Port 0 or Port 1 wakeups.
        let pending_mask = self.enable_guest_notifications_and_recheck_mask()?;
        self.signal_pending_queues(pending_mask);

        Ok(())
    }

    fn register_runtime_events(&mut self, ops: &mut EventOps) {
        let queue_tokens = [
            (PORT0_RXQ, Self::PROCESS_PORT0_RXQ),
            (PORT0_TXQ, Self::PROCESS_PORT0_TXQ),
            (CTRL_RXQ, Self::PROCESS_CTRL_RXQ),
            (CTRL_TXQ, Self::PROCESS_CTRL_TXQ),
            (PORT1_RXQ, Self::PROCESS_PORT1_RXQ),
            (PORT1_TXQ, Self::PROCESS_PORT1_TXQ),
        ];
        for (q_idx, token) in queue_tokens {
            if let Err(err) = ops.add(Events::with_data(
                &self.queue_events[q_idx],
                token,
                EventSet::IN,
            )) {
                error!("console: failed to register queue {q_idx} event: {err}");
            }
        }
        if let Err(err) = ops.add(Events::with_data(
            &self.ipc,
            Self::PROCESS_IPC,
            EventSet::IN,
        )) {
            error!("console: failed to register ipc epoll fd: {err}");
        }
        self.runtime_events_registered = true;
    }

    fn register_activate_event(&self, ops: &mut EventOps) {
        if let Err(err) = ops.add(Events::with_data(
            &self.activate_event,
            Self::PROCESS_ACTIVATE,
            EventSet::IN,
        )) {
            error!("console: failed to register activate event: {err}");
        }
    }

    fn process_activate_event(&mut self, ops: &mut EventOps) {
        if let Err(err) = self.activate_event.read() {
            error!("console: failed to consume activate event: {err}");
        }
        self.register_runtime_events(ops);
        if let Err(err) = ops.remove(Events::with_data(
            &self.activate_event,
            Self::PROCESS_ACTIVATE,
            EventSet::IN,
        )) {
            error!("console: failed to unregister activate event: {err}");
        }
    }
}

impl VirtioDevice for Console {
    impl_device_type!(VirtioDeviceType::Console);

    fn id(&self) -> &str {
        CONSOLE_DEV_ID
    }

    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
    }

    fn num_queues(&self) -> usize {
        self.queues.len()
    }

    fn queue_config(&self, index: usize) -> Option<&QueueConfig> {
        self.queues.get(index).map(|q| &q.config)
    }

    fn queue_config_mut(&mut self, index: usize) -> Option<&mut QueueConfig> {
        self.queues.get_mut(index).map(|q| &mut q.config)
    }

    fn queue_event(&self, index: usize) -> Option<&EventFd> {
        self.queue_events.get(index)
    }

    fn interrupt_trigger(&self) -> &dyn VirtioInterrupt {
        self.device_state
            .active_state()
            .expect("Console device is not activated")
            .interrupt
            .deref()
    }

    fn config_as_bytes(&self) -> &[u8] {
        &self.config_space
    }

    fn write_config(&mut self, _offset: u64, _data: &[u8]) {
        // emerg_wr is unused in non-console multiport mode; config space is read-only.
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn deactivate(&mut self) {
        self.device_state = DeviceState::Inactive;
    }

    fn kick(&mut self) {
        if !self.is_activated() {
            return;
        }
        // Only signal queues that actually have pending descriptors or queued host frames instead
        // of blindly kicking all 6 queues and triggering spurious `spin_then_park` bursts.
        match self.enable_guest_notifications_and_recheck_mask() {
            Ok(pending_mask) => self.signal_pending_queues(pending_mask),
            Err(_) => self.notify_queue_events(),
        }
        if self.queues[CTRL_RXQ].config.ready && !self.pending_ctrl_events.is_empty() {
            let _ = self.queue_events[CTRL_RXQ].write(1);
        }
        if self.queues[CTRL_TXQ].config.ready && !self.queues[CTRL_TXQ].is_empty() {
            let _ = self.queue_events[CTRL_TXQ].write(1);
        }
    }

    fn _reset(&mut self) -> bool {
        self.device_ready = false;
        self.pending_ctrl_events.clear();
        for port in &mut self.ports {
            port.guest_ready = false;
            port.guest_open = false;
            port.host_open = false;
            port.clear_transient_buffers();
        }
        self.ipc.reset_buffers_keep_connection();
        true
    }

    fn reset_queues(&mut self) {
        self.commit_dirty();
        self.queues.iter_mut().for_each(Queue::reset);
    }

    fn commit_dirty(&self) {
        for queue in &self.queues {
            queue.commit_dirty();
        }
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError> {
        assert!(!self.is_activated());

        if !self.has_feature(u64::from(VIRTIO_F_VERSION_1)) {
            return Err(ActivateError::RequiredFeatureNotAcked("VIRTIO_F_VERSION_1"));
        }
        if !self.has_feature(u64::from(VIRTIO_CONSOLE_F_MULTIPORT)) {
            return Err(ActivateError::RequiredFeatureNotAcked(
                "VIRTIO_CONSOLE_F_MULTIPORT",
            ));
        }

        let event_idx = self.has_feature(u64::from(VIRTIO_RING_F_EVENT_IDX));
        for q in &mut self.queues {
            q.initialize(&mem)
                .map_err(ActivateError::QueueMemoryError)?;
            if event_idx {
                q.enable_notif_suppression();
            }
        }

        self.activate_event
            .write(1)
            .map_err(|_| ActivateError::EventFd)?;
        self.device_state = DeviceState::Activated(ActiveState { mem, interrupt });
        Ok(())
    }
}

impl MutEventSubscriber for Console {
    fn init(&mut self, ops: &mut EventOps) {
        if self.is_activated() {
            self.register_runtime_events(ops);
        } else {
            self.register_activate_event(ops);
        }
    }

    fn process(&mut self, events: Events, ops: &mut EventOps) {
        let event_set = events.event_set();
        let source = events.data();

        if !event_set.contains(EventSet::IN) {
            warn!("console: unexpected event {event_set:?} from source {source}");
            return;
        }

        if !self.is_activated() {
            warn!("console: device not activated yet; ignoring spurious event {source}");
            match source {
                Self::PROCESS_ACTIVATE => {
                    let _ = self.activate_event.read();
                }
                Self::PROCESS_PORT0_RXQ..=Self::PROCESS_PORT1_TXQ => self.drain_queue_events(),
                _ => {}
            }
            return;
        }

        let mut should_spin = false;
        let res = match source {
            Self::PROCESS_ACTIVATE => {
                self.process_activate_event(ops);
                Ok(())
            }
            Self::PROCESS_CTRL_RXQ => {
                let _ = self.queue_events[CTRL_RXQ].read();
                self.process_ctrl_rx().map(|_| ())
            }
            Self::PROCESS_CTRL_TXQ => {
                let _ = self.queue_events[CTRL_TXQ].read();
                self.process_ctrl_tx()
                    .and_then(|_| self.process_ctrl_rx())
                    .map(|_| ())
            }
            Self::PROCESS_PORT0_RXQ => {
                let _ = self.queue_events[PORT0_RXQ].read();
                should_spin = true;
                self.poll_ipc();
                self.process_port_rx(0).map(|_| ())
            }
            Self::PROCESS_PORT0_TXQ => {
                let _ = self.queue_events[PORT0_TXQ].read();
                should_spin = true;
                self.process_port_tx(0)
                    .and_then(|_| {
                        self.poll_ipc();
                        self.process_port_rx(0)
                    })
                    .map(|_| ())
            }
            Self::PROCESS_PORT1_RXQ => {
                let _ = self.queue_events[PORT1_RXQ].read();
                should_spin = true;
                self.poll_ipc();
                self.process_port_rx(1).map(|_| ())
            }
            Self::PROCESS_PORT1_TXQ => {
                let _ = self.queue_events[PORT1_TXQ].read();
                should_spin = true;
                self.process_port_tx(1)
                    .and_then(|_| {
                        self.poll_ipc();
                        self.process_port_rx(1)
                    })
                    .map(|_| ())
            }
            Self::PROCESS_IPC => {
                should_spin = true;
                let mut routed = Vec::new();
                self.ipc.notify_epoll(|frame| {
                    routed.push((frame.header.target_port(), frame.raw));
                });
                for (port_idx, raw) in routed {
                    if self.ports[port_idx].enqueue_rx(raw) {
                        self.stats.host_tx_frames += 1;
                    }
                }
                self.process_all_queues().map(|_| ())
            }
            _ => {
                warn!("console: unknown event source {source}");
                Ok(())
            }
        };

        if let Err(err) = res {
            panic!("console: invalid avail idx from guest: {err}");
        }

        if should_spin && let Err(err) = self.spin_then_park() {
            panic!("console: invalid avail idx during spin loop: {err}");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    use vm_memory::{GuestMemoryBackend, GuestMemoryRegion};
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::devices::virtio::console::ipc::{
        FrameHeader, MAX_FRAME_PAYLOAD, WIRE_HEADER_LEN, WIRE_MAGIC, WIRE_VERSION,
    };
    use crate::devices::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::devices::virtio::test_utils::{VirtQueue, check_queue_accessors, default_interrupt};
    use crate::snapshot::Persist;
    use crate::test_utils::single_region_mem_dirty_tracking;
    use crate::vstate::memory::{Bitmap, GuestAddress, GuestMemoryExtension, GuestMemoryMmap};

    struct TempSocketPath(PathBuf);

    impl TempSocketPath {
        fn new() -> Self {
            let mut tf = TempFile::new().unwrap();
            let path = tf.as_path().to_path_buf();
            tf.remove().unwrap();
            Self(path)
        }

        fn as_str(&self) -> String {
            self.0.to_str().unwrap().to_string()
        }
    }

    impl Drop for TempSocketPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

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

    /// Helper setting up an activated `Console` with 6 `VirtQueue`s in dirty-tracked guest RAM.
    struct TestConsoleHarness<'a> {
        console: Console,
        vqs: Vec<VirtQueue<'a>>,
        mem: &'a GuestMemoryMmap,
        _sock: TempSocketPath,
    }

    impl<'a> TestConsoleHarness<'a> {
        fn new(mem: &'a GuestMemoryMmap, with_event_idx: bool) -> Self {
            let sock = TempSocketPath::new();
            let mut console = Console::new(sock.as_str(), Some(0)).unwrap();
            let mut features = (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_CONSOLE_F_MULTIPORT);
            if with_event_idx {
                features |= 1u64 << VIRTIO_RING_F_EVENT_IDX;
            }
            console.set_acked_features(features);

            let mut vqs = Vec::with_capacity(NUM_QUEUES);
            let mut addr = 0x1000u64;
            for queue in &mut console.queues {
                let vq = VirtQueue::new(GuestAddress(addr), mem, 16);
                let mut q = vq.create_queue();
                q.config.max_size = FIRECRACKER_MAX_QUEUE_SIZE;
                *queue = q;
                addr = (vq.end().0 + 0xfff) & !0xfff;
                vqs.push(vq);
            }

            console.activate(mem.clone(), default_interrupt()).unwrap();
            Self {
                console,
                vqs,
                mem,
                _sock: sock,
            }
        }

        fn push_rx_buf(&self, q_idx: usize, desc_idx: u16, buf_addr: u64, len: u32) {
            let vq = &self.vqs[q_idx];
            vq.dtable[desc_idx as usize].set(buf_addr, len, VIRTQ_DESC_F_WRITE, 0);
            let avail_idx = vq.avail.idx.get();
            vq.avail.ring[(avail_idx % 16) as usize].set(desc_idx);
            vq.avail.idx.set(avail_idx.wrapping_add(1));
        }

        fn push_tx_buf(&self, q_idx: usize, desc_idx: u16, buf_addr: u64, data: &[u8]) {
            let vq = &self.vqs[q_idx];
            self.mem.write_slice(data, GuestAddress(buf_addr)).unwrap();
            vq.dtable[desc_idx as usize].set(buf_addr, u32::try_from(data.len()).unwrap(), 0, 0);
            let avail_idx = vq.avail.idx.get();
            vq.avail.ring[(avail_idx % 16) as usize].set(desc_idx);
            vq.avail.idx.set(avail_idx.wrapping_add(1));
        }

        fn read_used_entry(&self, q_idx: usize, used_slot: usize) -> (u32, u32) {
            let elem = self.vqs[q_idx].used.ring[used_slot % 16].get();
            (elem.id, elem.len)
        }
    }

    impl Drop for TestConsoleHarness<'_> {
        fn drop(&mut self) {
            self.console.commit_dirty();
        }
    }

    #[test]
    fn test_console_config_features_and_queue_accessors() {
        let sock = TempSocketPath::new();
        let mut console = Console::new(sock.as_str(), None).unwrap();

        assert_eq!(console.device_type(), VirtioDeviceType::Console);
        assert_eq!(console.device_type() as u8, 3);
        assert_eq!(console.id(), CONSOLE_DEV_ID);
        assert_eq!(console.num_queues(), NUM_QUEUES);
        assert_eq!(console.spin_window_us(), DEFAULT_SPIN_WINDOW_US);

        let avail = console.avail_features();
        assert_ne!(avail & (1 << VIRTIO_F_VERSION_1), 0);
        assert_ne!(avail & (1 << VIRTIO_CONSOLE_F_MULTIPORT), 0);
        assert_ne!(avail & (1 << VIRTIO_RING_F_EVENT_IDX), 0);

        // Config space: cols=0, rows=0, max_nr_ports=2, emerg_wr=0 (12 bytes LE)
        let cfg = console.config_as_bytes();
        assert_eq!(cfg.len(), 12);
        assert_eq!(u16::from_le_bytes([cfg[0], cfg[1]]), 0);
        assert_eq!(u16::from_le_bytes([cfg[2], cfg[3]]), 0);
        assert_eq!(u32::from_le_bytes([cfg[4], cfg[5], cfg[6], cfg[7]]), 2);
        assert_eq!(u32::from_le_bytes([cfg[8], cfg[9], cfg[10], cfg[11]]), 0);

        check_queue_accessors(&mut console);
    }

    #[test]
    fn test_multiport_control_handshake() {
        let mem = single_region_mem_dirty_tracking(0x10_0000);
        let mut h = TestConsoleHarness::new(&mem, false);

        // Populate CTRL_RXQ with 8 writable buffers at 0x40000..
        for i in 0..8u16 {
            h.push_rx_buf(CTRL_RXQ, i, 0x40000 + u64::from(i) * 64, 64);
        }

        // Guest sends DEVICE_READY(value=1) on CTRL_TXQ.
        let dev_ready = Console::encode_ctrl_msg(0, VIRTIO_CONSOLE_DEVICE_READY, 1, &[]);
        h.push_tx_buf(CTRL_TXQ, 0, 0x50000, &dev_ready);

        assert!(h.console.process_ctrl_tx().unwrap());
        assert!(h.console.device_ready());
        assert!(h.console.process_ctrl_rx().unwrap());

        // Expect two PORT_ADD messages (Port 0 and Port 1).
        assert_eq!(h.vqs[CTRL_RXQ].used.idx.get(), 2);
        for port in 0..2u32 {
            let (id, len) = h.read_used_entry(CTRL_RXQ, port as usize);
            assert_eq!(len, 8);
            let mut buf = [0u8; 8];
            mem.read_slice(&mut buf, GuestAddress(0x40000 + u64::from(id) * 64))
                .unwrap();
            assert_eq!(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]), port);
            assert_eq!(
                u16::from_le_bytes([buf[4], buf[5]]),
                VIRTIO_CONSOLE_PORT_ADD
            );
            assert_eq!(u16::from_le_bytes([buf[6], buf[7]]), 0);
        }

        // Guest responds with PORT_READY for Port 0 and Port 1.
        let p0_ready = Console::encode_ctrl_msg(0, VIRTIO_CONSOLE_PORT_READY, 1, &[]);
        let p1_ready = Console::encode_ctrl_msg(1, VIRTIO_CONSOLE_PORT_READY, 1, &[]);
        h.push_tx_buf(CTRL_TXQ, 1, 0x50100, &p0_ready);
        h.push_tx_buf(CTRL_TXQ, 2, 0x50200, &p1_ready);

        assert!(h.console.process_ctrl_tx().unwrap());
        assert!(h.console.process_ctrl_rx().unwrap());

        // Expect PORT_NAME + PORT_OPEN for Port 0, then PORT_NAME + PORT_OPEN for Port 1 (4 more).
        // Crucially, VIRTIO_CONSOLE_CONSOLE_PORT (event=4) is NEVER sent.
        assert_eq!(h.vqs[CTRL_RXQ].used.idx.get(), 6);
        let expected_names = [PORT0_NAME, PORT1_NAME];
        for (port, expected_name) in expected_names.iter().enumerate() {
            let port_u32 = u32::try_from(port).unwrap();
            let name_slot = 2 + port * 2;
            let (desc_id, len) = h.read_used_entry(CTRL_RXQ, name_slot);
            let mut buf = vec![0u8; len as usize];
            mem.read_slice(&mut buf, GuestAddress(0x40000 + u64::from(desc_id) * 64))
                .unwrap();
            assert_eq!(
                u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
                port_u32
            );
            assert_eq!(
                u16::from_le_bytes([buf[4], buf[5]]),
                VIRTIO_CONSOLE_PORT_NAME
            );
            assert_eq!(u16::from_le_bytes([buf[6], buf[7]]), 1);
            assert_eq!(&buf[8..], expected_name.as_bytes());

            let open_slot = name_slot + 1;
            let (desc_id, len) = h.read_used_entry(CTRL_RXQ, open_slot);
            let mut open_buf = [0u8; 8];
            assert_eq!(len, 8);
            mem.read_slice(
                &mut open_buf,
                GuestAddress(0x40000 + u64::from(desc_id) * 64),
            )
            .unwrap();
            assert_eq!(
                u32::from_le_bytes([open_buf[0], open_buf[1], open_buf[2], open_buf[3]]),
                port_u32
            );
            assert_eq!(
                u16::from_le_bytes([open_buf[4], open_buf[5]]),
                VIRTIO_CONSOLE_PORT_OPEN
            );
            assert_eq!(u16::from_le_bytes([open_buf[6], open_buf[7]]), 1);
        }

        // Guest opens both ports.
        let p0_open = Console::encode_ctrl_msg(0, VIRTIO_CONSOLE_PORT_OPEN, 1, &[]);
        let p1_open = Console::encode_ctrl_msg(1, VIRTIO_CONSOLE_PORT_OPEN, 1, &[]);
        h.push_tx_buf(CTRL_TXQ, 3, 0x50300, &p0_open);
        h.push_tx_buf(CTRL_TXQ, 4, 0x50400, &p1_open);
        assert!(h.console.process_ctrl_tx().unwrap());

        let states = h.console.port_states();
        for st in states {
            assert!(st.guest_ready);
            assert!(st.guest_open);
            assert!(st.host_open);
        }
    }

    #[test]
    fn test_port0_and_port1_tx_rx_framing_and_dirty_tracking() {
        let mem = single_region_mem_dirty_tracking(0x10_0000);
        let mut h = TestConsoleHarness::new(&mem, false);

        // Connect host client to ctrl.sock.
        let mut client = UnixStream::connect(h.console.uds_path()).unwrap();
        client.set_nonblocking(true).unwrap();
        assert!(h.console.poll_ipc());
        assert!(h.console.ipc.has_client());

        // Host sends Port 0 control frame (msg_type = 0x02 Ping) and Port 1 data frame (0x20).
        let host_ctrl = make_wire_frame(0x02, 0, 100, b"ping-payload");
        let host_data = make_wire_frame(0x20, 0, 101, b"stdout-data-payload");
        client.write_all(&host_ctrl).unwrap();
        client.write_all(&host_data).unwrap();

        // Populate Port 0 RX (at 0x60000) and Port 1 RX (at 0x70000) buffers in guest RAM.
        let p0_rx_addr = 0x60000u64;
        let p1_rx_addr = 0x70000u64;
        h.push_rx_buf(PORT0_RXQ, 0, p0_rx_addr, 4096);
        h.push_rx_buf(PORT1_RXQ, 0, p1_rx_addr, 4096);

        // Reset dirty bitmap right before host writes into guest RX buffers and used rings.
        mem.reset_dirty();

        assert!(h.console.poll_ipc());
        assert!(h.console.process_all_queues().unwrap());
        h.console.commit_dirty();

        // Verify Port 0 and Port 1 received the exact framed bytes.
        let (_, p0_len) = h.read_used_entry(PORT0_RXQ, 0);
        assert_eq!(p0_len as usize, host_ctrl.len());
        let mut got_p0 = vec![0u8; p0_len as usize];
        mem.read_slice(&mut got_p0, GuestAddress(p0_rx_addr))
            .unwrap();
        assert_eq!(got_p0, host_ctrl);

        let (_, p1_len) = h.read_used_entry(PORT1_RXQ, 0);
        assert_eq!(p1_len as usize, host_data.len());
        let mut got_p1 = vec![0u8; p1_len as usize];
        mem.read_slice(&mut got_p1, GuestAddress(p1_rx_addr))
            .unwrap();
        assert_eq!(got_p1, host_data);

        // Verify dirty-page tracking marked both RX buffer pages AND both used-ring pages!
        let region = mem.find_region(GuestAddress(0)).unwrap();
        let bitmap = region.bitmap();
        assert!(
            bitmap.dirty_at(usize::try_from(p0_rx_addr).unwrap()),
            "Port 0 RX buffer must be dirty"
        );
        assert!(
            bitmap.dirty_at(usize::try_from(p1_rx_addr).unwrap()),
            "Port 1 RX buffer must be dirty"
        );
        assert!(
            bitmap.dirty_at(
                usize::try_from(h.console.queues[PORT0_RXQ].config.used_ring_address.0).unwrap()
            ),
            "Port 0 RX used ring must be dirty after commit_dirty()"
        );
        assert!(
            bitmap.dirty_at(
                usize::try_from(h.console.queues[PORT1_RXQ].config.used_ring_address.0).unwrap()
            ),
            "Port 1 RX used ring must be dirty after commit_dirty()"
        );

        // Guest replies on Port 0 TX and Port 1 TX.
        let guest_ctrl = make_wire_frame(0x03, 0, 100, b"pong");
        let guest_data = make_wire_frame(0x21, 0, 101, b"stderr-bytes");
        h.push_tx_buf(PORT0_TXQ, 0, 0x80000, &guest_ctrl);
        h.push_tx_buf(PORT1_TXQ, 0, 0x81000, &guest_data);

        assert!(h.console.process_all_queues().unwrap());
        h.console.commit_dirty();
        assert!(
            bitmap.dirty_at(
                usize::try_from(h.console.queues[PORT0_TXQ].config.used_ring_address.0).unwrap()
            ),
            "Port 0 TX used ring must be dirty after commit_dirty()"
        );
        assert!(
            bitmap.dirty_at(
                usize::try_from(h.console.queues[PORT1_TXQ].config.used_ring_address.0).unwrap()
            ),
            "Port 1 TX used ring must be dirty after commit_dirty()"
        );
        h.console.poll_ipc();

        let mut recv = vec![0u8; guest_ctrl.len() + guest_data.len()];
        client.set_nonblocking(false).unwrap();
        client.read_exact(&mut recv).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&guest_ctrl);
        expected.extend_from_slice(&guest_data);
        assert_eq!(recv, expected);
        assert_eq!(h.console.stats().guest_tx_frames, 2);
        assert_eq!(h.console.stats().host_tx_frames, 2);
    }

    #[test]
    fn test_malformed_oversized_and_stale_epoch_rejection() {
        let mem = single_region_mem_dirty_tracking(0x10_0000);
        let mut h = TestConsoleHarness::new(&mem, false);
        h.console.set_epoch_id(5);

        let mut client = UnixStream::connect(h.console.uds_path()).unwrap();
        client.set_nonblocking(true).unwrap();
        h.console.poll_ipc();

        // 1. Bad magic frame
        let mut bad_magic = make_wire_frame(0x02, 5, 1, b"bad");
        bad_magic[0] = 0x00;
        h.push_tx_buf(PORT0_TXQ, 0, 0x60000, &bad_magic);

        // 2. Oversized payload frame (> 256 KiB)
        let oversized = FrameHeader {
            magic: WIRE_MAGIC,
            version: WIRE_VERSION,
            msg_type: 0x02,
            flags: 0,
            reserved: 0,
            epoch_id: 5,
            req_id: 2,
            payload_len: u32::try_from(MAX_FRAME_PAYLOAD).unwrap() + 1,
        }
        .to_le_bytes();
        h.push_tx_buf(PORT0_TXQ, 1, 0x61000, &oversized);

        // 3. Stale epoch frame (epoch 4 != current epoch 5)
        let stale = make_wire_frame(0x03, 4, 3, b"old-epoch");
        h.push_tx_buf(PORT0_TXQ, 2, 0x62000, &stale);

        // 4. Valid current epoch frame (epoch 5)
        let valid = make_wire_frame(0x03, 5, 4, b"fresh-epoch");
        h.push_tx_buf(PORT0_TXQ, 3, 0x63000, &valid);

        assert!(h.console.process_port_tx(0).unwrap());
        h.console.poll_ipc();

        assert_eq!(h.console.stats().malformed_guest_frames, 2);
        assert_eq!(h.console.stats().stale_epoch_drops, 1);
        assert_eq!(h.console.stats().guest_tx_frames, 1);

        // Only the valid current-epoch frame should arrive on ctrl.sock.
        let mut got = vec![0u8; valid.len()];
        client.set_nonblocking(false).unwrap();
        client.read_exact(&mut got).unwrap();
        assert_eq!(got, valid);

        client.set_nonblocking(true).unwrap();
        let mut extra = [0u8; 8];
        assert_eq!(
            client.read(&mut extra).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn test_spin_then_park_notification_suppression_and_recheck() {
        // Test both EVENT_IDX and VRING_USED_F_NO_NOTIFY modes.
        for with_event_idx in [false, true] {
            let mem = single_region_mem_dirty_tracking(0x10_0000);
            let mut h = TestConsoleHarness::new(&mem, with_event_idx);

            h.console.suppress_guest_notifications();
            if with_event_idx {
                let ev = h.console.queues[PORT0_TXQ].used_ring_avail_event_get();
                assert_eq!(ev, u16::MAX);
            } else {
                let flags: u16 = mem
                    .read_obj(h.console.queues[PORT0_TXQ].config.used_ring_address)
                    .unwrap();
                assert_eq!(flags, VRING_USED_F_NO_NOTIFY);
            }

            // No descriptors published yet -> recheck reports empty and clears suppression.
            assert!(!h.console.enable_guest_notifications_and_recheck().unwrap());
            if with_event_idx {
                let ev = h.console.queues[PORT0_TXQ].used_ring_avail_event_get();
                assert_eq!(ev, 0);
            } else {
                let flags: u16 = mem
                    .read_obj(h.console.queues[PORT0_TXQ].config.used_ring_address)
                    .unwrap();
                assert_eq!(flags, 0);
            }

            // Simulate guest publishing a TX descriptor right as we park -> recheck MUST catch it!
            let frame = make_wire_frame(0x03, 0, 7, b"late");
            h.push_tx_buf(PORT0_TXQ, 0, 0x60000, &frame);
            assert!(h.console.enable_guest_notifications_and_recheck().unwrap());
        }
    }

    #[test]
    fn test_in_place_rollback_preserves_client_and_resets_queues() {
        let mem = single_region_mem_dirty_tracking(0x10_0000);
        let mut h = TestConsoleHarness::new(&mem, true);

        // Complete minimal handshake and mark ports open before taking baseline C0 snapshot.
        h.console.set_device_ready(true);
        h.console.set_port_states([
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

        let c0_state = h.console.save();
        assert_eq!(c0_state.epoch_id, 0);

        // Connect host client to ctrl.sock (must survive rollback without reconnect!).
        let client = UnixStream::connect(h.console.uds_path()).unwrap();
        client.set_nonblocking(true).unwrap();
        h.console.poll_ipc();
        assert!(h.console.ipc.has_client());

        // Mutate state post-C0: advance Port 0 TX queue, queue a partial RX frame, bump state.
        let frame_e0 = make_wire_frame(0x03, 0, 1, b"pre-rollback");
        h.push_tx_buf(PORT0_TXQ, 0, 0x60000, &frame_e0);
        assert!(h.console.process_port_tx(0).unwrap());
        assert_eq!(h.console.queues[PORT0_TXQ].next_avail.0, 1);

        // Enqueue an undelivered host->guest frame (must be cleared on rollback).
        let pending = make_wire_frame(0x02, 0, 2, b"pending");
        h.console.ports[0].enqueue_rx(pending);
        assert!(!h.console.ports[0].rx_queue.is_empty());

        // Perform in-place rollback (auto-increment epoch_id -> 1).
        let new_epoch = h.console.rollback_in_place(&c0_state, None).unwrap();
        assert_eq!(new_epoch, 1);
        assert_eq!(h.console.epoch_id(), 1);
        assert!(
            h.console.ipc.has_client(),
            "ctrl.sock client must stay connected"
        );
        assert_eq!(h.console.queues[PORT0_TXQ].next_avail.0, 0);
        assert_eq!(h.console.queues[PORT0_TXQ].next_used.0, 0);
        assert!(h.console.ports[0].rx_queue.is_empty());
        assert!(h.console.port_states()[0].guest_open);

        // Explicit epoch override also works.
        let explicit_epoch = h.console.rollback_in_place(&c0_state, Some(42)).unwrap();
        assert_eq!(explicit_epoch, 42);
        assert_eq!(h.console.epoch_id(), 42);
    }

    #[test]
    fn test_event_idx_advances_ctrl_and_data_queues_without_spin() {
        // Linux's `vring_need_event(event_idx, new_idx, old_idx)` check.
        let vring_need_event = |event_idx: u16, new_idx: u16, old_idx: u16| -> bool {
            new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
        };

        let mem = single_region_mem_dirty_tracking(0x10_0000);
        // `TestConsoleHarness::new` configures `spin_window_us = 0` and negotiates EVENT_IDX.
        let mut h = TestConsoleHarness::new(&mem, true);
        assert_eq!(h.console.spin_window_us(), 0);

        // 1. CTRL_TXQ + CTRL_RXQ:
        // Post only 1 CTRL_RXQ buffer before DEVICE_READY (which queues 2 PORT_ADD events) so
        // CTRL_RXQ runs dry with a pending event and must arm avail_event = 1.
        h.push_rx_buf(CTRL_RXQ, 0, 0x40000, 64);

        // Step A: guest sends DEVICE_READY (avail.idx: 0 -> 1).
        assert!(vring_need_event(
            h.console.queues[CTRL_TXQ].used_ring_avail_event_get(),
            1,
            0
        ));
        let dev_ready = Console::encode_ctrl_msg(0, VIRTIO_CONSOLE_DEVICE_READY, 1, &[]);
        h.push_tx_buf(CTRL_TXQ, 0, 0x41000, &dev_ready);
        assert!(h.console.process_ctrl_tx().unwrap());
        assert_eq!(
            h.console.queues[CTRL_TXQ].used_ring_avail_event_get(),
            1,
            "CTRL_TXQ avail_event must advance to 1 after DEVICE_READY"
        );

        assert!(h.console.process_ctrl_rx().unwrap());
        assert_eq!(
            h.console.queues[CTRL_RXQ].used_ring_avail_event_get(),
            1,
            "CTRL_RXQ avail_event must advance to 1 when pending events outlast RX buffers"
        );
        // Refilling CTRL_RXQ (1 -> 2) must trigger a guest kick under EVENT_IDX.
        assert!(vring_need_event(
            h.console.queues[CTRL_RXQ].used_ring_avail_event_get(),
            2,
            1
        ));
        h.push_rx_buf(CTRL_RXQ, 1, 0x40100, 64);
        assert!(h.console.process_ctrl_rx().unwrap());

        // Step B: guest sends PORT_READY(0) (avail.idx: 1 -> 2) — must need event!
        assert!(vring_need_event(
            h.console.queues[CTRL_TXQ].used_ring_avail_event_get(),
            2,
            1
        ));
        let port0_ready = Console::encode_ctrl_msg(0, VIRTIO_CONSOLE_PORT_READY, 1, &[]);
        h.push_tx_buf(CTRL_TXQ, 1, 0x41100, &port0_ready);
        assert!(h.console.process_ctrl_tx().unwrap());
        assert_eq!(
            h.console.queues[CTRL_TXQ].used_ring_avail_event_get(),
            2,
            "CTRL_TXQ avail_event must advance to 2 after PORT_READY"
        );

        // Step C: guest sends PORT_OPEN(0) (avail.idx: 2 -> 3) — must need event!
        assert!(vring_need_event(
            h.console.queues[CTRL_TXQ].used_ring_avail_event_get(),
            3,
            2
        ));
        let port0_open = Console::encode_ctrl_msg(0, VIRTIO_CONSOLE_PORT_OPEN, 1, &[]);
        h.push_tx_buf(CTRL_TXQ, 2, 0x41200, &port0_open);
        assert!(h.console.process_ctrl_tx().unwrap());
        assert_eq!(
            h.console.queues[CTRL_TXQ].used_ring_avail_event_get(),
            3,
            "CTRL_TXQ avail_event must advance to 3 after PORT_OPEN"
        );

        // 2. PORT0_TXQ and PORT1_TXQ with spin_window_us == 0:
        for (port_idx, txq_idx, msg_type, base_addr) in [
            (0usize, PORT0_TXQ, 0x03u8, 0x50000u64),
            (1usize, PORT1_TXQ, 0x20u8, 0x52000u64),
        ] {
            for seq in 0..3u16 {
                let next_idx = seq + 1;
                assert!(
                    vring_need_event(
                        h.console.queues[txq_idx].used_ring_avail_event_get(),
                        next_idx,
                        seq
                    ),
                    "port {port_idx} TX seq {seq} must require guest kick"
                );
                let frame = make_wire_frame(msg_type, 0, u64::from(seq), b"tx");
                h.push_tx_buf(txq_idx, seq, base_addr + u64::from(seq) * 0x100, &frame);
                assert!(h.console.process_port_tx(port_idx).unwrap());
                assert_eq!(
                    h.console.queues[txq_idx].used_ring_avail_event_get(),
                    next_idx,
                    "port {port_idx} TX avail_event must advance to {next_idx}"
                );
            }
        }

        // 3. PORT0_RXQ and PORT1_RXQ with spin_window_us == 0:
        // Queue 2 host->guest frames while guest has only 1 RX buffer posted; queue must arm
        // avail_event = 1 so guest refill (1 -> 2) triggers notification and drains frame 2.
        for (port_idx, rxq_idx, msg_type, base_addr) in [
            (0usize, PORT0_RXQ, 0x02u8, 0x60000u64),
            (1usize, PORT1_RXQ, 0x22u8, 0x62000u64),
        ] {
            h.push_rx_buf(rxq_idx, 0, base_addr, 256);
            h.console.ports[port_idx].enqueue_rx(make_wire_frame(msg_type, 0, 1, b"rx-1"));
            h.console.ports[port_idx].enqueue_rx(make_wire_frame(msg_type, 0, 2, b"rx-2"));

            assert!(h.console.process_port_rx(port_idx).unwrap());
            assert_eq!(
                h.console.ports[port_idx].rx_queue.len(),
                1,
                "second frame should remain queued until guest refills RX"
            );
            assert_eq!(
                h.console.queues[rxq_idx].used_ring_avail_event_get(),
                1,
                "port {port_idx} RX avail_event must advance to 1 when RX ring runs dry"
            );
            assert!(
                vring_need_event(h.console.queues[rxq_idx].used_ring_avail_event_get(), 2, 1),
                "port {port_idx} RX refill (1 -> 2) must require guest kick"
            );

            h.push_rx_buf(rxq_idx, 1, base_addr + 0x200, 256);
            assert!(h.console.process_port_rx(port_idx).unwrap());
            assert!(h.console.ports[port_idx].rx_queue.is_empty());
        }
    }

    #[test]
    fn test_poll_ipc_drops_stale_host_epoch_frames_after_rollback() {
        use std::io::Write;

        let mem = single_region_mem_dirty_tracking(0x10_0000);
        let mut h = TestConsoleHarness::new(&mem, true);
        let mut host = UnixStream::connect(h.console.uds_path()).unwrap();
        assert!(h.console.poll_ipc());

        // Bump epoch via rollback to 5.
        let saved = h.console.save();
        let new_epoch = h.console.rollback_in_place(&saved, Some(5)).unwrap();
        assert_eq!(new_epoch, 5);

        // Send a stale host->guest frame (epoch 4) followed by a current frame (epoch 5).
        let stale = make_wire_frame(0x05, 4, 1, b"stale-cancel");
        let fresh = make_wire_frame(0x02, 5, 2, b"fresh-ping");
        host.write_all(&stale).unwrap();
        host.write_all(&fresh).unwrap();
        host.flush().unwrap();

        assert!(h.console.poll_ipc());
        assert_eq!(h.console.stats().stale_epoch_drops, 1);
        assert_eq!(h.console.stats().host_tx_frames, 1);
        assert_eq!(h.console.ports[0].rx_queue.len(), 1);
        assert_eq!(h.console.ports[0].rx_queue.front().unwrap(), &fresh);
    }

    #[test]
    fn test_spin_then_park_api_preemption_signals_exact_pending_port1_queue() {
        struct PendingGuard;
        impl Drop for PendingGuard {
            fn drop(&mut self) {
                clear_api_request_pending();
            }
        }

        let mem = single_region_mem_dirty_tracking(0x10_0000);
        let mut h = TestConsoleHarness::new(&mem, true);
        h.console.spin_window_us = 50_000;
        h.console.set_device_ready(true);
        h.console.set_port_states([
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

        // Publish a pending descriptor ONLY on PORT1_TXQ (leave PORT0_TXQ empty).
        let frame = make_wire_frame(0x22, 0, 1, b"port1-payload");
        h.push_tx_buf(PORT1_TXQ, 0, 0x61000, &frame);

        let mask = h
            .console
            .enable_guest_notifications_and_recheck_mask()
            .unwrap();
        assert_eq!(mask, 1u8 << PORT1_TXQ);

        // Signaling pending queues must kick PORT1_TXQ's eventfd (not PORT0_TXQ).
        h.console.signal_pending_queues(mask);
        assert_eq!(h.console.queue_events[PORT1_TXQ].read().unwrap(), 1);
        h.console.queue_events[PORT0_TXQ].read().unwrap_err();

        // When an API request is pending, `spin_then_park` must return immediately without
        // waiting out the 50 ms spin window.
        notify_api_request_pending();
        let _guard = PendingGuard;
        let start = Instant::now();
        h.console.spin_then_park().unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(10),
            "spin_then_park should preempt immediately when API_REQUEST_PENDING is set"
        );
    }

    #[test]
    fn test_console_kick_signals_only_pending_queues() {
        let mem = single_region_mem_dirty_tracking(0x10_0000);
        let mut h = TestConsoleHarness::new(&mem, true);

        // Activated console with empty queues must not signal any eventfd on kick().
        h.console.kick();
        for (q_idx, evt) in h.console.queue_events.iter().enumerate().take(NUM_QUEUES) {
            evt.read().expect_err(&format!(
                "empty queue {q_idx} should not be signaled on kick"
            ));
        }

        // Queue one pending TX descriptor on PORT0_TXQ and one pending control event on CTRL_RXQ.
        let frame = make_wire_frame(0x02, 0, 1, b"ping");
        h.push_tx_buf(PORT0_TXQ, 0, 0x62000, &frame);
        h.console.pending_ctrl_events.push_back(vec![0u8; 8]);

        h.console.kick();
        assert_eq!(h.console.queue_events[PORT0_TXQ].read().unwrap(), 1);
        assert_eq!(h.console.queue_events[CTRL_RXQ].read().unwrap(), 1);
        for q_idx in [PORT0_RXQ, CTRL_TXQ, PORT1_RXQ, PORT1_TXQ] {
            h.console.queue_events[q_idx]
                .read()
                .expect_err(&format!("idle queue {q_idx} should remain unsignaled"));
        }
    }

    #[test]
    fn prop_next_non_zero_epoch_never_hits_wildcard_zero() {
        assert_eq!(next_non_zero_epoch(0), 1);
        assert_eq!(next_non_zero_epoch(1), 2);
        assert_eq!(next_non_zero_epoch(u64::MAX - 1), u64::MAX);
        assert_eq!(next_non_zero_epoch(u64::MAX), 1);

        let mut seed: u64 = 0x517C_C1B7_2722_0A95;
        for _ in 0..500 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let next = next_non_zero_epoch(seed);
            assert_ne!(next, 0, "epoch wrapped onto wildcard zero from {seed}");
            if seed == u64::MAX {
                assert_eq!(next, 1);
            } else {
                assert_eq!(next, seed + 1);
            }
        }
    }
}
