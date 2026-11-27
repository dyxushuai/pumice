//! Checkpoint storage, refcount tracking, and cached warm baseline (`C0`) registry.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use pumice_proto::v1::CheckpointInfo;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::ensure_private_dir;

/// Key uniquely identifying a cached default warm baseline (`C0`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BaselineKey {
    pub manifest_digest: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
}

/// On-disk metadata persisted inside `<checkpoints_dir>/<checkpoint_id>/meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub id: String,
    pub name: String,
    pub source_sandbox_id: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub memory_file_bytes: u64,
    pub created_at_unix_ms: u64,
    pub labels: HashMap<String, String>,
    pub asset_version: String,
    pub manifest_digest: String,
    #[serde(default)]
    pub epoch_id: u64,
    #[serde(default)]
    pub default_env: HashMap<String, String>,
    #[serde(default)]
    pub default_cwd: String,
    pub is_default_baseline: bool,
    pub snapshot_path: PathBuf,
    pub mem_file_path: PathBuf,
    #[serde(skip)]
    pub ref_count: u32,
}

impl CheckpointRecord {
    /// Convert this checkpoint record into the gRPC wire [`CheckpointInfo`].
    #[must_use]
    pub fn to_proto(&self) -> CheckpointInfo {
        CheckpointInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            source_sandbox_id: self.source_sandbox_id.clone(),
            vcpu_count: self.vcpu_count,
            mem_size_mib: self.mem_size_mib,
            memory_file_bytes: self.memory_file_bytes,
            created_at_unix_ms: self.created_at_unix_ms,
            ref_count: self.ref_count,
            labels: self.labels.clone(),
            asset_version: self.asset_version.clone(),
        }
    }

    /// Directory containing this checkpoint's files (`state.snap`, `mem.bin`, `meta.json`).
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.snapshot_path.parent()
    }
}

/// Errors returned by [`CheckpointStore`] operations.
#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error("checkpoint '{0}' not found")]
    NotFound(String),
    #[error("checkpoint '{id}' is still referenced by {ref_count} live sandbox(es)")]
    InUse { id: String, ref_count: u32 },
    #[error("checkpoint '{0}' is the active warm baseline C0 (pass force=true to remove)")]
    ActiveBaseline(String),
    #[error("internal checkpoint store error: {0}")]
    Internal(String),
}

#[derive(Debug, Default)]
struct StoreInner {
    records: HashMap<String, CheckpointRecord>,
    active_baselines: HashMap<BaselineKey, String>,
}

/// Thread-safe checkpoint registry with disk persistence and sandbox refcount enforcement.
#[derive(Debug)]
pub struct CheckpointStore {
    root_dir: PathBuf,
    inner: RwLock<StoreInner>,
}

impl CheckpointStore {
    /// Open (or create) the checkpoint store under `root_dir` and reload any valid persisted
    /// checkpoints from disk.
    pub fn open(root_dir: PathBuf) -> Result<Self> {
        ensure_private_dir(&root_dir)?;
        let mut inner = StoreInner::default();

        if let Ok(entries) = fs::read_dir(&root_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let meta_path = path.join("meta.json");
                let Ok(raw) = fs::read(&meta_path) else {
                    continue;
                };
                match serde_json::from_slice::<CheckpointRecord>(&raw) {
                    Ok(mut rec) => {
                        if rec.snapshot_path.is_file() && rec.mem_file_path.is_file() {
                            rec.ref_count = 0;
                            if rec.is_default_baseline && !rec.manifest_digest.is_empty() {
                                let key = BaselineKey {
                                    manifest_digest: rec.manifest_digest.clone(),
                                    vcpu_count: rec.vcpu_count,
                                    mem_size_mib: rec.mem_size_mib,
                                };
                                inner.active_baselines.insert(key, rec.id.clone());
                            }
                            inner.records.insert(rec.id.clone(), rec);
                        } else {
                            warn!(
                                checkpoint_id = %rec.id,
                                "ignoring incomplete checkpoint missing snapshot/mem files"
                            );
                        }
                    }
                    Err(err) => {
                        warn!(
                            path = %meta_path.display(),
                            error = %err,
                            "ignoring unreadable checkpoint metadata"
                        );
                    }
                }
            }
        }

        Ok(Self {
            root_dir,
            inner: RwLock::new(inner),
        })
    }

    /// Allocate a directory and canonical `(snapshot_path, mem_file_path)` for a new checkpoint.
    pub fn prepare_checkpoint_paths(&self, checkpoint_id: &str) -> Result<(PathBuf, PathBuf)> {
        let dir = self.root_dir.join(checkpoint_id);
        ensure_private_dir(&dir)?;
        Ok((dir.join("state.snap"), dir.join("mem.bin")))
    }

    /// Persist `record` to disk (`meta.json`) and register it in memory.
    pub fn insert(&self, record: CheckpointRecord) -> Result<CheckpointRecord> {
        let dir = self.root_dir.join(&record.id);
        ensure_private_dir(&dir)?;
        let meta_path = dir.join("meta.json");
        let serialized = serde_json::to_vec_pretty(&record)
            .context("failed to serialize checkpoint metadata")?;
        fs::write(&meta_path, serialized)
            .with_context(|| format!("failed to write {}", meta_path.display()))?;

        let mut guard = self
            .inner
            .write()
            .map_err(|_| anyhow::anyhow!("checkpoint store lock poisoned"))?;
        if record.is_default_baseline && !record.manifest_digest.is_empty() {
            let key = BaselineKey {
                manifest_digest: record.manifest_digest.clone(),
                vcpu_count: record.vcpu_count,
                mem_size_mib: record.mem_size_mib,
            };
            guard.active_baselines.insert(key, record.id.clone());
        }
        guard.records.insert(record.id.clone(), record.clone());
        Ok(record)
    }

    /// Look up a checkpoint by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<CheckpointRecord> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.records.get(id).cloned())
    }

    /// Look up the cached default warm baseline (`C0`) matching `key`.
    #[must_use]
    pub fn get_baseline(&self, key: &BaselineKey) -> Option<CheckpointRecord> {
        let guard = self.inner.read().ok()?;
        let id = guard.active_baselines.get(key)?;
        guard.records.get(id).cloned()
    }

    /// List checkpoints optionally filtered by `label_selector`.
    #[must_use]
    pub fn list(&self, label_selector: &HashMap<String, String>) -> Vec<CheckpointRecord> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let mut items: Vec<CheckpointRecord> = guard
            .records
            .values()
            .filter(|rec| {
                label_selector
                    .iter()
                    .all(|(k, v)| rec.labels.get(k).is_some_and(|rv| rv == v))
            })
            .cloned()
            .collect();
        items.sort_by_key(|r| r.created_at_unix_ms);
        items
    }

    /// Atomically increment the live sandbox reference count for `checkpoint_id` and return a
    /// snapshot of its metadata.
    pub fn acquire_ref(&self, checkpoint_id: &str) -> Result<CheckpointRecord, CheckpointError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| CheckpointError::Internal("lock poisoned".to_string()))?;
        let rec = guard
            .records
            .get_mut(checkpoint_id)
            .ok_or_else(|| CheckpointError::NotFound(checkpoint_id.to_string()))?;
        rec.ref_count = rec.ref_count.saturating_add(1);
        Ok(rec.clone())
    }

    /// Decrement the live sandbox reference count for `checkpoint_id`.
    pub fn release_ref(&self, checkpoint_id: &str) {
        if let Ok(mut guard) = self.inner.write()
            && let Some(rec) = guard.records.get_mut(checkpoint_id)
        {
            rec.ref_count = rec.ref_count.saturating_sub(1);
        }
    }

    /// Remove a checkpoint if it has zero live sandbox references (and is not an active `C0`
    /// baseline unless `force == true`).
    pub fn remove(&self, checkpoint_id: &str, force: bool) -> Result<(), CheckpointError> {
        let removed = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| CheckpointError::Internal("lock poisoned".to_string()))?;
            let rec = guard
                .records
                .get(checkpoint_id)
                .ok_or_else(|| CheckpointError::NotFound(checkpoint_id.to_string()))?;

            if rec.ref_count > 0 {
                return Err(CheckpointError::InUse {
                    id: checkpoint_id.to_string(),
                    ref_count: rec.ref_count,
                });
            }

            let is_active_baseline = guard.active_baselines.values().any(|v| v == checkpoint_id);
            if is_active_baseline && !force {
                return Err(CheckpointError::ActiveBaseline(checkpoint_id.to_string()));
            }

            guard.active_baselines.retain(|_, v| v != checkpoint_id);
            guard
                .records
                .remove(checkpoint_id)
                .ok_or_else(|| CheckpointError::NotFound(checkpoint_id.to_string()))?
        };

        if let Some(dir) = removed.dir() {
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }
}

/// Current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_dummy_checkpoint(
        store: &CheckpointStore,
        id: &str,
        is_baseline: bool,
    ) -> CheckpointRecord {
        let (snap, mem) = store.prepare_checkpoint_paths(id).unwrap();
        fs::write(&snap, b"snap").unwrap();
        fs::write(&mem, b"memory-bytes").unwrap();
        let rec = CheckpointRecord {
            id: id.to_string(),
            name: id.to_string(),
            source_sandbox_id: "sb-src".to_string(),
            vcpu_count: 2,
            mem_size_mib: 512,
            memory_file_bytes: 12,
            created_at_unix_ms: now_unix_ms(),
            labels: HashMap::from([("env".to_string(), "test".to_string())]),
            asset_version: "v1".to_string(),
            manifest_digest: "abc123".to_string(),
            epoch_id: 0,
            default_env: HashMap::new(),
            default_cwd: String::new(),
            is_default_baseline: is_baseline,
            snapshot_path: snap,
            mem_file_path: mem,
            ref_count: 0,
        };
        store.insert(rec).unwrap()
    }

    #[test]
    fn refcount_blocks_checkpoint_removal_even_with_force() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::open(tmp.path().join("checkpoints")).unwrap();
        write_dummy_checkpoint(&store, "cp-1", false);

        let acquired = store.acquire_ref("cp-1").unwrap();
        assert_eq!(acquired.ref_count, 1);

        // Must fail while ref_count > 0, even when force=true.
        assert!(matches!(
            store.remove("cp-1", false),
            Err(CheckpointError::InUse { ref_count: 1, .. })
        ));
        assert!(matches!(
            store.remove("cp-1", true),
            Err(CheckpointError::InUse { ref_count: 1, .. })
        ));

        store.release_ref("cp-1");
        store.remove("cp-1", false).unwrap();
        assert!(store.get("cp-1").is_none());
    }

    #[test]
    fn active_baseline_requires_force_and_persists_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("checkpoints");
        let store = CheckpointStore::open(dir.clone()).unwrap();
        write_dummy_checkpoint(&store, "cp-c0", true);

        let key = BaselineKey {
            manifest_digest: "abc123".to_string(),
            vcpu_count: 2,
            mem_size_mib: 512,
        };
        assert_eq!(store.get_baseline(&key).unwrap().id, "cp-c0");

        // Reopen from disk preserves baseline mapping.
        let reopened = CheckpointStore::open(dir).unwrap();
        assert_eq!(reopened.get_baseline(&key).unwrap().id, "cp-c0");

        // Reject non-forced removal of active C0.
        assert!(matches!(
            reopened.remove("cp-c0", false),
            Err(CheckpointError::ActiveBaseline(_))
        ));

        // Forced removal succeeds when ref_count == 0.
        reopened.remove("cp-c0", true).unwrap();
        assert!(reopened.get_baseline(&key).is_none());
    }
}
