//! Core domain types and policies for `pumice-cas`.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::{CasError, Result};

/// Default maximum total uncompressed bytes accepted during ingest (512 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum single file size accepted during ingest (128 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Default maximum entry count accepted during ingest.
pub const DEFAULT_MAX_FILES: u32 = 50_000;
/// Default maximum path component depth.
pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;
/// Default maximum symlink indirection depth before declaring a cycle.
pub const DEFAULT_MAX_SYMLINK_DEPTH: usize = 32;
/// Maximum branch name length in bytes.
const MAX_BRANCH_NAME_LEN: usize = 128;

/// SHA-256 content-addressed digest represented as 32 raw bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Compute the SHA-256 digest of a byte slice.
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let out = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Construct a digest from raw 32-byte SHA-256 output.
    #[must_use]
    pub const fn from_raw(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parse a strict 64-character lowercase hexadecimal SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidDigest`] if `hex` is not exactly 64 lowercase hex digits.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let raw = hex.as_bytes();
        if raw.len() != 64 {
            return Err(CasError::InvalidDigest(format!(
                "expected 64 hex chars, got {}",
                raw.len()
            )));
        }
        let mut bytes = [0u8; 32];
        let (chunks, _) = raw.as_chunks::<2>();
        for (idx, chunk) in chunks.iter().enumerate() {
            let hi = decode_lower_hex(chunk[0])
                .ok_or_else(|| CasError::InvalidDigest(hex.to_owned()))?;
            let lo = decode_lower_hex(chunk[1])
                .ok_or_else(|| CasError::InvalidDigest(hex.to_owned()))?;
            bytes[idx] = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }

    /// Return the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode this digest as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &byte in &self.0 {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Return the 2-character directory shard prefix and 62-character filename suffix.
    #[must_use]
    pub(crate) fn shard_parts(&self) -> (String, String) {
        let hex = self.to_hex();
        let (prefix, rest) = hex.split_at(2);
        (prefix.to_owned(), rest.to_owned())
    }
}

fn decode_lower_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl FromStr for Digest {
    type Err = CasError;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_hex(s)
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Sanitized POSIX file or directory permission bits (`0o000..=0o777`).
///
/// Always masks off setuid, setgid, and sticky bits (`0o7000`) to prevent privilege escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct EntryMode(u32);

impl<'de> Deserialize<'de> for EntryMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = u32::deserialize(deserializer)?;
        if (raw & !0o777) != 0 {
            return Err(serde::de::Error::custom(format!(
                "invalid entry mode 0o{raw:o}: special bits outside 0o777 are forbidden"
            )));
        }
        Ok(Self(raw))
    }
}

impl EntryMode {
    /// Mask any raw Unix mode to safe `rwxrwxrwx` bits (`0o777`).
    #[must_use]
    pub const fn from_raw(mode: u32) -> Self {
        Self(mode & 0o777)
    }

    /// Standard non-executable regular file mode (`0o644`).
    #[must_use]
    pub const fn regular_default() -> Self {
        Self(0o644)
    }

    /// Standard executable regular file mode (`0o755`).
    #[must_use]
    pub const fn executable_default() -> Self {
        Self(0o755)
    }

    /// Standard directory mode (`0o755`).
    #[must_use]
    pub const fn dir_default() -> Self {
        Self(0o755)
    }

    /// Return the raw masked permission bits (`0o000..=0o777`).
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Return whether the owner-executable bit (`0o100`) is set.
    #[must_use]
    pub const fn is_executable(self) -> bool {
        (self.0 & 0o100) != 0
    }

    /// Return the Git tree mode representation for a regular file (`100644` or `100755`).
    #[must_use]
    pub const fn git_file_mode(self) -> &'static str {
        if self.is_executable() {
            "100755"
        } else {
            "100644"
        }
    }
}

/// Canonical, validated workspace-relative POSIX path (for example `src/lib.rs`).
///
/// Invariants guaranteed by construction:
/// - Non-empty UTF-8 string using `/` separators.
/// - No leading or trailing `/`, no empty segments (`//`), and no NUL bytes.
/// - No `.` (`CurDir`), `..` (`ParentDir`), root, or drive prefix components.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    /// Parse a strict canonical workspace-relative path.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidPath`] or [`CasError::UnsafePath`] if the input is empty,
    /// absolute, contains NUL bytes, or contains `.` or `..` segments.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Err(CasError::InvalidPath("path must not be empty".to_owned()));
        }
        if raw.contains('\0') {
            return Err(CasError::UnsafePath(format!(
                "path contains NUL byte: {raw:?}"
            )));
        }
        if raw.starts_with('/') {
            return Err(CasError::UnsafePath(format!(
                "absolute path rejected: {raw}"
            )));
        }
        if raw.ends_with('/') {
            return Err(CasError::InvalidPath(format!(
                "trailing slash not allowed: {raw}"
            )));
        }

        for segment in raw.split('/') {
            validate_segment(segment, raw)?;
        }

        Ok(Self(raw.to_owned()))
    }

    /// Normalize an untrusted archive or filesystem relative path, stripping benign `.` prefixes.
    ///
    /// Returns `Ok(None)` when `path` refers to the root directory itself (`.` or `./`).
    ///
    /// # Errors
    ///
    /// Rejects non-UTF-8 paths, NUL bytes, absolute paths, and any `..` traversal component.
    pub fn from_archive_path(path: &Path) -> Result<Option<Self>> {
        let Some(raw_str) = path.to_str() else {
            return Err(CasError::InvalidPath(format!(
                "non-UTF-8 path rejected: {}",
                path.display()
            )));
        };
        if raw_str.contains('\0') {
            return Err(CasError::UnsafePath(format!(
                "path contains NUL byte: {raw_str:?}"
            )));
        }

        let mut parts: Vec<&str> = Vec::new();
        for comp in path.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(os_part) => {
                    let part = os_part.to_str().ok_or_else(|| {
                        CasError::InvalidPath(format!(
                            "non-UTF-8 path component in {}",
                            path.display()
                        ))
                    })?;
                    validate_segment(part, raw_str)?;
                    parts.push(part);
                }
                Component::ParentDir => {
                    return Err(CasError::UnsafePath(format!(
                        "path traversal component '..' rejected in {}",
                        path.display()
                    )));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(CasError::UnsafePath(format!(
                        "absolute path rejected: {}",
                        path.display()
                    )));
                }
            }
        }

        if parts.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Self(parts.join("/"))))
        }
    }

    /// Borrow the canonical POSIX path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterate over individual path segments.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    /// Number of path segments (depth >= 1).
    #[must_use]
    pub fn depth(&self) -> usize {
        self.segments().count()
    }

    /// Return the parent path, or `None` for top-level entries.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0.rsplit_once('/').map(|(p, _)| Self(p.to_owned()))
    }

    /// Return the final path segment.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0
            .rsplit_once('/')
            .map_or(self.0.as_str(), |(_, leaf)| leaf)
    }

    /// Append a single validated path segment.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidPath`] or [`CasError::UnsafePath`] if `segment` is invalid.
    pub fn join_segment(&self, segment: &str) -> Result<Self> {
        validate_segment(segment, segment)?;
        Ok(Self(format!("{}/{segment}", self.0)))
    }

    /// Convert to a platform [`PathBuf`].
    #[must_use]
    pub fn to_path_buf(&self) -> PathBuf {
        let mut buf = PathBuf::new();
        for seg in self.segments() {
            buf.push(seg);
        }
        buf
    }

    /// Return true if any segment is `.git` (case-insensitively).
    #[must_use]
    pub fn has_git_dir_component(&self) -> bool {
        self.segments().any(|seg| seg.eq_ignore_ascii_case(".git"))
    }
}

pub(crate) fn validate_segment(segment: &str, full: &str) -> Result<()> {
    if segment.is_empty() {
        return Err(CasError::InvalidPath(format!(
            "empty path segment in {full}"
        )));
    }
    if segment.contains('/') || segment.contains('\0') {
        return Err(CasError::UnsafePath(format!(
            "invalid separator or NUL in segment {segment:?}"
        )));
    }
    if segment == "." {
        return Err(CasError::InvalidPath(format!(
            "non-canonical '.' segment in {full}"
        )));
    }
    if segment == ".." {
        return Err(CasError::UnsafePath(format!(
            "path traversal component '..' rejected in {full}"
        )));
    }
    Ok(())
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelPath({:?})", self.0)
    }
}

impl AsRef<str> for RelPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for RelPath {
    type Err = CasError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for RelPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RelPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Validated CAS/Git branch name.
///
/// Restricts characters to safe ASCII (`[A-Za-z0-9._/-]`) and rejects traversal or ref-format
/// hazards such as `..`, leading `-`, leading/trailing `/`, `//`, or `.lock` suffixes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BranchName(String);

impl BranchName {
    /// Validate and construct a [`BranchName`].
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidBranchName`] if `raw` violates branch naming rules.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_BRANCH_NAME_LEN {
            return Err(CasError::InvalidBranchName(format!(
                "branch name must be 1..={MAX_BRANCH_NAME_LEN} bytes: {raw:?}"
            )));
        }
        if raw.starts_with('-')
            || raw.starts_with('/')
            || raw.ends_with('/')
            || raw.ends_with('.')
            || raw.contains("..")
            || raw.contains("//")
        {
            return Err(CasError::InvalidBranchName(raw.to_owned()));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        {
            return Err(CasError::InvalidBranchName(raw.to_owned()));
        }
        for seg in raw.split('/') {
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.starts_with('.')
                || seg.ends_with(".lock")
            {
                return Err(CasError::InvalidBranchName(raw.to_owned()));
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the branch name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Encode this branch name into a flat, collision-free ref filename.
    ///
    /// Encoding `/` as `%2F` prevents POSIX directory-vs-file collisions between `feat` and
    /// `feat/sub`.
    #[must_use]
    pub(crate) fn encode_ref_filename(&self) -> String {
        let mut out = String::with_capacity(self.0.len() + 8);
        for ch in self.0.chars() {
            match ch {
                '/' => out.push_str("%2F"),
                '%' => out.push_str("%25"),
                other => out.push(other),
            }
        }
        out.push_str(".ref");
        out
    }

    /// Decode a flat ref filename produced by [`Self::encode_ref_filename`].
    pub(crate) fn decode_ref_filename(filename: &str) -> Result<Self> {
        let stem = filename
            .strip_suffix(".ref")
            .ok_or_else(|| CasError::InvalidBranchName(filename.to_owned()))?;
        let bytes = stem.as_bytes();
        let mut decoded = String::with_capacity(stem.len());
        let mut idx = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'%' {
                if idx + 2 >= bytes.len() {
                    return Err(CasError::InvalidBranchName(filename.to_owned()));
                }
                match &bytes[idx + 1..idx + 3] {
                    b"2F" => decoded.push('/'),
                    b"25" => decoded.push('%'),
                    _ => return Err(CasError::InvalidBranchName(filename.to_owned())),
                }
                idx += 3;
            } else {
                decoded.push(char::from(bytes[idx]));
                idx += 1;
            }
        }
        Self::parse(&decoded)
    }
}

impl fmt::Display for BranchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for BranchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BranchName({:?})", self.0)
    }
}

impl AsRef<str> for BranchName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for BranchName {
    type Err = CasError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for BranchName {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BranchName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Compression mode for tar archive ingestion and delta export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Compression {
    /// Uncompressed POSIX/GNU tar stream.
    #[default]
    None,
    /// Gzip-compressed `.tar.gz` stream.
    Gzip,
}

/// Policy controlling whether `.git` path components are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GitDirPolicy {
    /// Reject any path or symlink target referencing a `.git` component (default).
    #[default]
    Protect,
    /// Permit `.git` components (only for trusted internal fixtures).
    Allow,
}

/// Policy controlling how host directory merge-back responds to external host modifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriftPolicy {
    /// Abort if any host file modified since `base_tree` overlaps with changes in `target_tree`.
    #[default]
    FailOnConflict,
    /// Abort if the host directory has any drift at all relative to `base_tree`.
    FailOnAnyDrift,
    /// Apply `target_tree` changes even if overlapping host files drifted.
    Overwrite,
}

/// Resource limits enforced on untrusted archive streams and workspace directory walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasLimits {
    /// Maximum total uncompressed bytes across all files in an ingest operation.
    pub max_bytes: u64,
    /// Maximum single regular file size in bytes.
    pub max_file_bytes: u64,
    /// Maximum total entry count (files, directories, symlinks).
    pub max_files: u32,
    /// Maximum path segment depth.
    pub max_path_depth: usize,
    /// Maximum symlink chain indirection depth.
    pub max_symlink_depth: usize,
}

impl Default for CasLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_path_depth: DEFAULT_MAX_PATH_DEPTH,
            max_symlink_depth: DEFAULT_MAX_SYMLINK_DEPTH,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_roundtrip_and_validation() {
        let digest = Digest::from_bytes(b"pumice-cas");
        let hex = digest.to_hex();
        assert_eq!(hex.len(), 64);
        let parsed = Digest::from_hex(&hex).expect("valid lowercase hex");
        assert_eq!(parsed, digest);

        let upper = hex.to_ascii_uppercase();
        assert!(matches!(
            Digest::from_hex(&upper),
            Err(CasError::InvalidDigest(_))
        ));
        assert!(matches!(
            Digest::from_hex("deadbeef"),
            Err(CasError::InvalidDigest(_))
        ));
    }

    #[test]
    fn rel_path_validation_and_git_detection() {
        let p = RelPath::parse("src/sub/main.rs").expect("valid path");
        assert_eq!(p.depth(), 3);
        assert_eq!(p.file_name(), "main.rs");
        assert_eq!(
            p.parent().map(|v| v.as_str().to_owned()),
            Some("src/sub".to_owned())
        );
        assert!(!p.has_git_dir_component());

        let git_hook = RelPath::parse(".git/hooks/post-checkout").expect("valid relpath");
        assert!(git_hook.has_git_dir_component());
        let git_upper = RelPath::parse("sub/.GIT/config").expect("valid relpath");
        assert!(git_upper.has_git_dir_component());

        for bad in [
            "",
            "/etc/passwd",
            "../a",
            "a/../b",
            "a//b",
            "a/",
            "./a",
            "a/\0b",
        ] {
            let _ = RelPath::parse(bad)
                .expect_err(&format!("expected RelPath::parse({bad:?}) to fail"));
        }

        let norm = RelPath::from_archive_path(Path::new("./src/lib.rs"))
            .expect("leading ./ should normalize");
        assert_eq!(norm.as_ref().map(RelPath::as_str), Some("src/lib.rs"));
        assert_eq!(
            RelPath::from_archive_path(Path::new(".")).expect("root dot"),
            None
        );
        let _ = RelPath::from_archive_path(Path::new("../escape")).unwrap_err();
        let _ = RelPath::from_archive_path(Path::new("/abs/path")).unwrap_err();
    }

    #[test]
    fn branch_name_validation_and_flat_encoding() {
        let b1 = BranchName::parse("feat").expect("valid");
        let b2 = BranchName::parse("feat/agent-run-1").expect("valid");
        assert_ne!(b1.encode_ref_filename(), b2.encode_ref_filename());
        assert_eq!(
            BranchName::decode_ref_filename(&b2.encode_ref_filename()).expect("decode"),
            b2
        );

        for bad in [
            "",
            "-dash",
            "/leading",
            "trailing/",
            "a//b",
            "a/../b",
            ".hidden",
            "branch.lock",
            "bad space",
            "a..b",
        ] {
            let _ = BranchName::parse(bad)
                .expect_err(&format!("expected BranchName::parse({bad:?}) to fail"));
        }
    }

    #[test]
    fn entry_mode_strips_special_bits() {
        let suid = EntryMode::from_raw(0o4755);
        assert_eq!(suid.bits(), 0o755);
        assert!(suid.is_executable());

        let sgid = EntryMode::from_raw(0o2644);
        assert_eq!(sgid.bits(), 0o644);
        assert!(!sgid.is_executable());
    }
}
