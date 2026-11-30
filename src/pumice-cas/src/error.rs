//! Error types for the Pumice host-side workspace CAS.

use std::io;

use crate::merge_guard::MergeSecurityWarning;
use crate::types::RelPath;

/// Convenience result alias for `pumice-cas` operations.
pub type Result<T> = std::result::Result<T, CasError>;

/// Reason why a host file drifted from the expected CAS base tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DriftReason {
    /// Host file content, mode, or symlink target changed since the base snapshot.
    ModifiedOnHost,
    /// Host entry was deleted since the base snapshot.
    DeletedOnHost,
    /// Host entry was newly added since the base snapshot.
    AddedOnHost,
    /// Host entry changed kind (for example file to directory or symlink).
    TypeChangedOnHost,
}

/// A single host-directory path that drifted relative to the CAS base snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDriftConflict {
    /// Workspace-relative path of the drifted entry.
    pub path: RelPath,
    /// Classification of the host-side drift.
    pub reason: DriftReason,
}

/// Errors returned by `pumice-cas` operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CasError {
    /// A digest string was malformed (not 64 lowercase hexadecimal characters).
    #[error("invalid digest: {0}")]
    InvalidDigest(String),

    /// A workspace-relative path failed canonicalization or syntax checks.
    #[error("invalid workspace path: {0}")]
    InvalidPath(String),

    /// A branch name failed validation.
    #[error("invalid branch name: {0}")]
    InvalidBranchName(String),

    /// An image name failed validation.
    #[error("invalid image name: {0}")]
    InvalidImageName(String),

    /// An image manifest could not be found in the image CAS store.
    #[error("image not found: {0}")]
    ImageNotFound(String),

    /// An entry violated Invariant I7 path or symlink confinement rules.
    #[error("unsafe path or symlink rejected: {0}")]
    UnsafePath(String),

    /// An archive or directory contained an unsupported file type (hardlink, FIFO, device, socket).
    #[error("unsupported entry type at {path}: {kind}")]
    UnsupportedEntryType {
        /// Path of the rejected entry.
        path: String,
        /// Human-readable entry kind description.
        kind: String,
    },

    /// A path attempted to access or overwrite a protected directory such as `.git`.
    #[error("protected path rejected: {0}")]
    ProtectedPath(String),

    /// A merge-back path violated mandatory safety protections (such as targeting `.git`).
    #[error("unsafe merge-back path `{path}`: {reason}")]
    UnsafeMergePath {
        /// Workspace-relative path that was rejected.
        path: RelPath,
        /// Human-readable reason the path was rejected.
        reason: String,
    },

    /// Merge-back was blocked because target changes touch high-risk host auto-execution surfaces.
    #[error("merge-back blocked on {} high-risk path(s)", warnings.len())]
    HighRiskMergeBlocked {
        /// Security warnings for the high-risk paths in the merge-back diff.
        warnings: Vec<MergeSecurityWarning>,
    },

    /// An ingest or delta operation exceeded configured byte, file, or depth limits.
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),

    /// A referenced CAS object was missing from the store.
    #[error("missing {kind} object: {digest}")]
    ObjectNotFound {
        /// Object kind (`blob`, `tree`, or `commit`).
        kind: &'static str,
        /// Hexadecimal digest of the missing object.
        digest: String,
    },

    /// An object read from disk did not match its content-addressed SHA-256 digest.
    #[error("corrupt {kind} object {expected}: computed {actual}")]
    CorruptObject {
        /// Object kind (`blob`, `tree`, or `commit`).
        kind: &'static str,
        /// Expected hexadecimal digest.
        expected: String,
        /// Recomputed hexadecimal digest.
        actual: String,
    },

    /// A branch ref could not be found.
    #[error("branch not found: {0}")]
    BranchNotFound(String),

    /// Creating a branch failed because a branch with that name already exists.
    #[error("branch already exists: {0}")]
    BranchExists(String),

    /// An incremental delta bundle's resulting tree digest did not match its declared target.
    #[error("delta target mismatch: expected {expected}, computed {actual}")]
    DeltaTargetMismatch {
        /// Declared target tree digest.
        expected: String,
        /// Actual tree digest produced after applying the delta.
        actual: String,
    },

    /// A checkout refused to overwrite a non-empty destination directory.
    #[error("checkout destination is not empty: {0}")]
    DestinationNotEmpty(String),

    /// Host directory drift prevented a safe merge-back.
    #[error("host directory drift detected on {} path(s)", conflicts.len())]
    HostDrift {
        /// Paths that drifted on the host in violation of the configured drift policy.
        conflicts: Vec<HostDriftConflict>,
    },

    /// A Git command failed or repository preconditions were not satisfied.
    #[error("git error ({command}): {message}")]
    Git {
        /// Git subcommand or operation name.
        command: String,
        /// Diagnostic error details.
        message: String,
    },

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Filesystem or stream I/O error with operation context.
    #[error("i/o error ({context}): {source}")]
    Io {
        /// Operation context describing what failed.
        context: String,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
}

impl CasError {
    /// Construct a contextual I/O error.
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
