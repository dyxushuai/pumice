//! Hardened `.tar` / `.tar.gz` ingestion into CAS and deterministic tar export.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use flate2::Compression as FlateCompression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use tar::{Archive, Builder, EntryType, Header};

use crate::error::{CasError, Result};
use crate::host_fs::read_bytes_with_limit;
use crate::object::{FlatEntry, ObjectStore, WriteStatus};
use crate::path_guard::{VirtualTreeValidator, validate_rel_path_policy};
use crate::store::IngestOptions;
use crate::types::{Compression, EntryMode, RelPath};

/// Internal counters collected during tar archive ingestion.
#[derive(Debug, Default)]
pub(crate) struct TarIngestCounters {
    pub(crate) files: u64,
    pub(crate) dirs: u64,
    pub(crate) symlinks: u64,
    pub(crate) total_bytes: u64,
    pub(crate) new_blobs: u64,
    pub(crate) deduplicated_blobs: u64,
}

/// Validate and ingest a `.tar` or `.tar.gz` byte payload into `objects`.
pub(crate) fn ingest_tar_entries(
    objects: &ObjectStore,
    data: &[u8],
    compression: Compression,
    options: &IngestOptions,
) -> Result<(BTreeMap<RelPath, FlatEntry>, TarIngestCounters)> {
    match compression {
        Compression::None => ingest_tar_reader(objects, data, options),
        Compression::Gzip => {
            let decoder = GzDecoder::new(data);
            ingest_tar_reader(objects, decoder, options)
        }
    }
}

fn ingest_tar_reader<R: Read>(
    objects: &ObjectStore,
    reader: R,
    options: &IngestOptions,
) -> Result<(BTreeMap<RelPath, FlatEntry>, TarIngestCounters)> {
    let mut archive = Archive::new(reader);
    let mut entries: BTreeMap<RelPath, FlatEntry> = BTreeMap::new();
    let mut validator = VirtualTreeValidator::new();
    let mut stats = TarIngestCounters::default();
    let mut seen_entries: u64 = 0;

    let tar_entries = archive
        .entries()
        .map_err(|e| CasError::io("read tar archive entries", e))?;

    for entry_res in tar_entries {
        let mut entry = entry_res.map_err(|e| CasError::io("corrupted tar entry", e))?;
        let raw_path = entry
            .path()
            .map_err(|e| CasError::io("invalid tar entry path", e))?
            .into_owned();
        let entry_type = entry.header().entry_type();

        let Some(rel_path) = RelPath::from_archive_path(&raw_path)? else {
            if entry_type == EntryType::Directory {
                continue;
            }
            return Err(CasError::UnsafePath(
                "empty relative path for non-directory tar entry".to_owned(),
            ));
        };

        validate_rel_path_policy(&rel_path, &options.limits, options.git_dir_policy)?;

        seen_entries = seen_entries.saturating_add(1);
        if seen_entries > u64::from(options.limits.max_files) {
            return Err(CasError::LimitExceeded(format!(
                "archive exceeds max_files limit ({})",
                options.limits.max_files
            )));
        }

        validator.check_entry_placement(&rel_path)?;
        if entries.contains_key(&rel_path) {
            return Err(CasError::UnsafePath(format!(
                "duplicate tar entry path rejected: {rel_path}"
            )));
        }

        match entry_type {
            EntryType::Directory => {
                let mode = entry
                    .header()
                    .mode()
                    .map(EntryMode::from_raw)
                    .unwrap_or_else(|_| EntryMode::dir_default());
                entries.insert(rel_path, FlatEntry::Dir { mode });
                stats.dirs = stats.dirs.saturating_add(1);
            }
            EntryType::Regular | EntryType::Continuous => {
                let remaining_total = options.limits.max_bytes.saturating_sub(stats.total_bytes);
                let limit = remaining_total.min(options.limits.max_file_bytes);
                let bytes = read_bytes_with_limit(&mut entry, limit)?;
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                stats.total_bytes = stats.total_bytes.saturating_add(size);

                let (digest, write_status) = objects.put_blob_with_status_unlocked(&bytes)?;
                match write_status {
                    WriteStatus::Created => stats.new_blobs = stats.new_blobs.saturating_add(1),
                    WriteStatus::Existing => {
                        stats.deduplicated_blobs = stats.deduplicated_blobs.saturating_add(1);
                    }
                }

                let mode = entry
                    .header()
                    .mode()
                    .map(EntryMode::from_raw)
                    .unwrap_or_else(|_| EntryMode::regular_default());
                validator.record_file(rel_path.clone());
                entries.insert(rel_path, FlatEntry::File { digest, size, mode });
                stats.files = stats.files.saturating_add(1);
            }
            EntryType::Symlink => {
                let link_target = entry
                    .link_name()
                    .map_err(|e| CasError::io("read tar symlink target", e))?
                    .ok_or_else(|| {
                        CasError::UnsafePath(format!("tar symlink {rel_path} missing target"))
                    })?;
                let target_str = link_target
                    .to_str()
                    .ok_or_else(|| {
                        CasError::UnsafePath(format!("non-UTF-8 symlink target for {rel_path}"))
                    })?
                    .to_owned();
                validator.validate_and_record_symlink(
                    rel_path.clone(),
                    &target_str,
                    &options.limits,
                    options.git_dir_policy,
                )?;
                entries.insert(rel_path, FlatEntry::Symlink { target: target_str });
                stats.symlinks = stats.symlinks.saturating_add(1);
            }
            EntryType::Link => {
                return Err(CasError::UnsupportedEntryType {
                    path: raw_path.display().to_string(),
                    kind: "hard_link".to_owned(),
                });
            }
            other => {
                return Err(CasError::UnsupportedEntryType {
                    path: raw_path.display().to_string(),
                    kind: format!("{other:?}"),
                });
            }
        }
    }

    Ok((entries, stats))
}

/// Pack sorted [`FlatEntry`] items into a deterministic `.tar` or `.tar.gz` byte payload.
pub(crate) fn pack_entries_to_tar(
    objects: &ObjectStore,
    entries: &BTreeMap<RelPath, FlatEntry>,
    compression: Compression,
) -> Result<Vec<u8>> {
    match compression {
        Compression::None => {
            let mut builder = Builder::new(Vec::new());
            append_entries_to_builder(objects, &mut builder, entries)?;
            builder
                .into_inner()
                .map_err(|e| CasError::io("finalize tar archive", e))
        }
        Compression::Gzip => {
            let encoder = GzEncoder::new(Vec::new(), FlateCompression::default());
            let mut builder = Builder::new(encoder);
            append_entries_to_builder(objects, &mut builder, entries)?;
            let encoder = builder
                .into_inner()
                .map_err(|e| CasError::io("finalize gzip tar builder", e))?;
            encoder
                .finish()
                .map_err(|e| CasError::io("finish gzip stream", e))
        }
    }
}

fn append_entries_to_builder<W: Write>(
    objects: &ObjectStore,
    builder: &mut Builder<W>,
    entries: &BTreeMap<RelPath, FlatEntry>,
) -> Result<()> {
    for (path, entry) in entries {
        match entry {
            FlatEntry::Dir { mode } => {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(EntryType::Directory);
                hdr.set_mode(mode.bits());
                hdr.set_size(0);
                hdr.set_mtime(0);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, path.as_str(), io::empty())
                    .map_err(|e| CasError::io(format!("append tar dir {path}"), e))?;
            }
            FlatEntry::File { digest, mode, .. } => {
                let bytes = objects.get_blob(*digest)?;
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(EntryType::Regular);
                hdr.set_mode(mode.bits());
                hdr.set_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                hdr.set_mtime(0);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, path.as_str(), bytes.as_slice())
                    .map_err(|e| CasError::io(format!("append tar file {path}"), e))?;
            }
            FlatEntry::Symlink { target } => {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(EntryType::Symlink);
                hdr.set_mode(0o777);
                hdr.set_size(0);
                hdr.set_mtime(0);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_cksum();
                builder
                    .append_link(&mut hdr, path.as_str(), target)
                    .map_err(|e| CasError::io(format!("append tar symlink {path}"), e))?;
            }
        }
    }
    Ok(())
}
