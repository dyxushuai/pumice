//! Host-side Copy-on-Write (CoW) persistent workspace disk tier for Pumice.
//!
//! Provides sparse ext4 raw disk creation, O(1) `FICLONE` reflink snapshots and clones with
//! automatic `SEEK_DATA`/`SEEK_HOLE` sparse-copy fallback, atomic snapshot rollback,
//! logical vs. physical (`st_blocks * 512`) quota accounting, and advisory `flock` locking.

pub mod cache;
pub mod cow;
pub mod error;
pub mod format;
pub mod lock;
pub mod path_guard;
pub mod store;
pub mod types;

pub use cache::{CacheBaseInfo, CacheKey};
pub use cow::{clone_image, clone_image_sparse_only, file_usage};
pub use error::{DiskError, Result};
pub use format::{DiskFormatter, MkfsExt4Formatter};
pub use lock::DiskLock;
pub use store::DiskStore;
pub use types::{
    CloneMethod, CloneReport, DiskFormatOptions, DiskId, DiskInfo, DiskStoreConfig, DiskUsage,
    OverwritePolicy, SnapshotId,
};
