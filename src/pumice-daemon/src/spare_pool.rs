//! Pool of pre-spawned idle Firecracker VMM processes for sub-5ms `ForkSandbox`.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail};
use tokio::sync::Mutex;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::vmm_proc::VmmProcess;

/// Maintains up to `target_size` pre-spawned idle `firecracker` processes, each already bound
/// to its own isolated working directory and ready to receive `PUT /snapshot/load`.
#[derive(Debug)]
pub struct SpareVmmPool {
    firecracker_bin: Option<PathBuf>,
    sandboxes_dir: PathBuf,
    target_size: usize,
    idle: Arc<Mutex<VecDeque<VmmProcess>>>,
    shutdown: Arc<AtomicBool>,
}

impl SpareVmmPool {
    /// Create a new spare VMM pool (does not spawn processes until [`Self::warm_up`] or
    /// [`Self::acquire`] is called).
    #[must_use]
    pub fn new(
        firecracker_bin: Option<PathBuf>,
        sandboxes_dir: PathBuf,
        target_size: usize,
    ) -> Self {
        Self {
            firecracker_bin,
            sandboxes_dir,
            target_size,
            idle: Arc::new(Mutex::new(VecDeque::with_capacity(target_size))),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Configured target pool size.
    #[must_use]
    pub const fn target_size(&self) -> usize {
        self.target_size
    }

    /// Current number of live idle VMM processes queued in the pool.
    pub async fn warm_count(&self) -> usize {
        let mut guard = self.idle.lock().await;
        guard.retain(VmmProcess::is_alive);
        guard.len()
    }

    /// Spawn background replenishment tasks up to `target_size` (no-op if no firecracker binary
    /// is configured or `target_size == 0`).
    pub fn trigger_replenish(self: &Arc<Self>) {
        if self.target_size == 0
            || self.firecracker_bin.is_none()
            || self.shutdown.load(Ordering::Acquire)
        {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            pool.replenish_to_target().await;
        });
    }

    /// Synchronously fill the pool up to `target_size`.
    pub async fn replenish_to_target(&self) {
        let Some(ref bin) = self.firecracker_bin else {
            return;
        };
        while !self.shutdown.load(Ordering::Acquire) {
            let current = self.warm_count().await;
            if current >= self.target_size {
                break;
            }
            let workdir = self.alloc_workdir();
            match VmmProcess::spawn_idle(bin, workdir).await {
                Ok(proc) => {
                    if self.shutdown.load(Ordering::Acquire) {
                        proc.kill_and_reap().await;
                        break;
                    }
                    let mut guard = self.idle.lock().await;
                    if guard.len() < self.target_size {
                        debug!(
                            pid = proc.pid(),
                            pool_len = guard.len() + 1,
                            "added spare VMM"
                        );
                        guard.push_back(proc);
                    } else {
                        drop(guard);
                        proc.kill_and_reap().await;
                        break;
                    }
                }
                Err(err) => {
                    warn!(error = %err, "failed to pre-spawn spare Firecracker VMM");
                    break;
                }
            }
        }
    }

    /// Pop a live pre-spawned VMM from the pool (triggering async replenishment), or spawn a
    /// fresh idle VMM on demand if the pool is empty.
    pub async fn acquire(self: &Arc<Self>) -> Result<VmmProcess> {
        if self.shutdown.load(Ordering::Acquire) {
            bail!("daemon is shutting down");
        }
        loop {
            let popped = self.idle.lock().await.pop_front();
            match popped {
                Some(proc) if proc.is_alive() => {
                    self.trigger_replenish();
                    return Ok(proc);
                }
                Some(dead) => {
                    dead.kill_and_reap().await;
                }
                None => break,
            }
        }

        let Some(ref bin) = self.firecracker_bin else {
            bail!(
                "firecracker binary not found (configure --firecracker-bin or PUMICE_FIRECRACKER_BIN)"
            );
        };
        let workdir = self.alloc_workdir();
        let proc = VmmProcess::spawn_idle(bin, workdir).await?;
        self.trigger_replenish();
        Ok(proc)
    }

    /// Spawn a brand-new VMM in an explicit working directory (used for cold boots).
    pub async fn spawn_fresh(&self, sandbox_id: &str) -> Result<VmmProcess> {
        if self.shutdown.load(Ordering::Acquire) {
            bail!("daemon is shutting down");
        }
        let Some(ref bin) = self.firecracker_bin else {
            bail!(
                "firecracker binary not found (configure --firecracker-bin or PUMICE_FIRECRACKER_BIN)"
            );
        };
        let workdir = self.sandboxes_dir.join(sandbox_id);
        VmmProcess::spawn_idle(bin, workdir).await
    }

    /// Stop replenishment and terminate all idle VMM processes in the pool.
    pub async fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let drained: Vec<VmmProcess> = {
            let mut guard = self.idle.lock().await;
            guard.drain(..).collect()
        };
        for proc in drained {
            proc.kill_and_reap().await;
        }
    }

    fn alloc_workdir(&self) -> PathBuf {
        self.sandboxes_dir
            .join(format!("vmm-{}", Uuid::new_v4().simple()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_pool_without_binary_returns_clear_error_and_shuts_down_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = Arc::new(SpareVmmPool::new(None, tmp.path().join("sandboxes"), 2));
        assert_eq!(pool.warm_count().await, 0);
        let err = pool.acquire().await.unwrap_err();
        assert!(
            err.to_string().contains("firecracker binary not found"),
            "err={err}"
        );
        pool.shutdown().await;
    }
}
