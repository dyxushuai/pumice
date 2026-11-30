// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Configuration and builder for the `VirtioConsole` multiport control-plane device.

use std::ops::Deref;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::devices::virtio::console::{Console, ConsoleError, DEFAULT_SPIN_WINDOW_US};

/// Strongly typed equivalent of the JSON body for `PUT /console`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleDeviceConfig {
    /// Path to the per-VM host Unix domain socket (`ctrl.sock`).
    pub uds_path: String,
    /// Optional adaptive spin window in microseconds before parking on epoll (default: 200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spin_window_us: Option<u64>,
}

impl From<&Console> for ConsoleDeviceConfig {
    fn from(dev: &Console) -> Self {
        let spin_window_us = if dev.spin_window_us() == DEFAULT_SPIN_WINDOW_US {
            None
        } else {
            Some(dev.spin_window_us())
        };
        ConsoleDeviceConfig {
            uds_path: dev.uds_path().to_owned(),
            spin_window_us,
        }
    }
}

/// Errors encountered while configuring a `VirtioConsole` device.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ConsoleConfigError {
    /// Failed to create console device: {0}
    CreateDevice(#[from] ConsoleError),
    /// Failed to remove previous console socket: {0}
    RemovePreviousSocket(std::io::Error),
}

/// Builder / holder for the optional `VirtioConsole` device in `VmResources`.
#[derive(Debug, Default)]
pub struct ConsoleBuilder {
    inner: Option<Arc<Mutex<Console>>>,
}

impl ConsoleBuilder {
    /// Creates an empty `ConsoleBuilder` with no configured console device.
    pub fn new() -> Self {
        Self { inner: None }
    }

    /// Insert or replace the console device from configuration.
    pub fn insert(&mut self, cfg: ConsoleDeviceConfig) -> Result<(), ConsoleConfigError> {
        if let Some(existing) = self.inner.take() {
            let old_path = existing
                .lock()
                .expect("Poisoned lock")
                .uds_path()
                .to_owned();
            drop(existing);
            let _ = std::fs::remove_file(&old_path);
        }
        let dev = Console::new(cfg.uds_path, cfg.spin_window_us)?;
        self.inner = Some(Arc::new(Mutex::new(dev)));
        Ok(())
    }

    /// Install an already constructed / restored console device.
    pub fn set_device(&mut self, device: Arc<Mutex<Console>>) {
        self.inner = Some(device);
    }

    /// Access the configured console device, if present.
    pub fn get(&self) -> Option<&Arc<Mutex<Console>>> {
        self.inner.as_ref()
    }

    /// Return the current configuration, if a console device is configured.
    pub fn config(&self) -> Option<ConsoleDeviceConfig> {
        self.inner
            .as_ref()
            .map(|dev| ConsoleDeviceConfig::from(dev.lock().expect("Poisoned lock").deref()))
    }
}

#[cfg(test)]
mod tests {
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::devices::virtio::console::CONSOLE_DEV_ID;
    use crate::devices::virtio::device::VirtioDevice;

    #[test]
    fn test_console_builder_insert_and_config() {
        let mut sock = TempFile::new().unwrap();
        let path = sock.as_path().to_str().unwrap().to_string();
        sock.remove().unwrap();

        let mut builder = ConsoleBuilder::new();
        assert!(builder.get().is_none());

        let cfg = ConsoleDeviceConfig {
            uds_path: path.clone(),
            spin_window_us: Some(150),
        };
        builder.insert(cfg.clone()).unwrap();
        assert_eq!(builder.get().unwrap().lock().unwrap().id(), CONSOLE_DEV_ID);
        assert_eq!(builder.config().unwrap(), cfg);

        // Replacing overwrites cleanly without EADDRINUSE.
        let cfg2 = ConsoleDeviceConfig {
            uds_path: path.clone(),
            spin_window_us: None,
        };
        builder.insert(cfg2.clone()).unwrap();
        assert_eq!(builder.config().unwrap(), cfg2);

        let _ = std::fs::remove_file(&path);
    }
}
