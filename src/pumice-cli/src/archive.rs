//! Safe single-file and `.tar.gz` streaming/extraction helpers for `sandbox cp`.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use pumice_proto::v1::{
    CopyFormat, CopyFromSandboxHeader, CopyFromSandboxRequest, CopyFromSandboxTrailer,
    CopyToSandboxHeader, CopyToSandboxRequest, CopyToSandboxResponse, copy_from_sandbox_response,
    copy_to_sandbox_request,
};
use tar::{Archive, Builder, EntryType};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::client::RpcClient;

/// Streaming chunk size for `CopyToSandbox` (64 KiB).
pub const COPY_CHUNK_BYTES: usize = 64 * 1024;

/// Default maximum bytes allowed when extracting from a sandbox (512 MiB).
pub const DEFAULT_MAX_COPY_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum file count allowed when extracting from a sandbox.
pub const DEFAULT_MAX_COPY_FILES: u32 = 50_000;

/// Limits applied when receiving files or archives from a sandbox.
#[derive(Debug, Clone, Copy)]
pub struct ExtractLimits {
    pub max_bytes: u64,
    pub max_files: u32,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_COPY_BYTES,
            max_files: DEFAULT_MAX_COPY_FILES,
        }
    }
}

/// Result returned by host-side `copy_from_sandbox`.
#[derive(Debug, Clone)]
pub struct CopyFromResult {
    pub format: CopyFormat,
    pub bytes_transferred: u64,
    pub files_transferred: u64,
    pub host_path: PathBuf,
}

/// Stream a host file or directory to a sandbox via `CopyToSandbox`.
pub async fn copy_to_sandbox(
    client: &mut RpcClient,
    sandbox_id: &str,
    host_path: &Path,
    guest_path: &str,
) -> Result<CopyToSandboxResponse> {
    let meta = fs::metadata(host_path)
        .with_context(|| format!("failed to stat host source path {}", host_path.display()))?;

    let (format, mode, payload_bytes) = if meta.is_file() {
        let mode = meta.permissions().mode() & 0o7777;
        let data = fs::read(host_path)
            .with_context(|| format!("failed to read host file {}", host_path.display()))?;
        (CopyFormat::SingleFile, mode, data)
    } else if meta.is_dir() {
        let host_path_owned = host_path.to_path_buf();
        let archive_bytes =
            tokio::task::spawn_blocking(move || pack_directory_tar_gz(&host_path_owned))
                .await
                .context("tar.gz packing task panicked")??;
        (CopyFormat::TarGz, 0o755, archive_bytes)
    } else {
        bail!(
            "unsupported host source path type (must be regular file or directory): {}",
            host_path.display()
        );
    };

    let total_bytes = u64::try_from(payload_bytes.len()).unwrap_or(u64::MAX);
    let header = CopyToSandboxHeader {
        sandbox_id: sandbox_id.to_string(),
        guest_path: guest_path.to_string(),
        format: format as i32,
        mode,
        total_bytes,
    };

    let (tx, rx) = mpsc::channel::<CopyToSandboxRequest>(16);
    let send_task = tokio::spawn(async move {
        if tx
            .send(CopyToSandboxRequest {
                payload: Some(copy_to_sandbox_request::Payload::Header(header)),
            })
            .await
            .is_err()
        {
            return;
        }
        for chunk in payload_bytes.chunks(COPY_CHUNK_BYTES) {
            if tx
                .send(CopyToSandboxRequest {
                    payload: Some(copy_to_sandbox_request::Payload::Chunk(chunk.to_vec())),
                })
                .await
                .is_err()
            {
                return;
            }
        }
    });

    let response = client
        .copy_to_sandbox(ReceiverStream::new(rx))
        .await
        .context("CopyToSandbox RPC failed")?
        .into_inner();

    let _ = send_task.await;
    Ok(response)
}

/// Receive a single file or archive from a sandbox via `CopyFromSandbox` and extract it safely.
pub async fn copy_from_sandbox(
    client: &mut RpcClient,
    sandbox_id: &str,
    guest_path: &str,
    host_path: &Path,
    limits: ExtractLimits,
) -> Result<CopyFromResult> {
    let mut stream = client
        .copy_from_sandbox(CopyFromSandboxRequest {
            sandbox_id: sandbox_id.to_string(),
            guest_path: guest_path.to_string(),
            format: CopyFormat::Unspecified as i32,
            max_bytes: limits.max_bytes,
            max_files: limits.max_files,
        })
        .await
        .context("CopyFromSandbox RPC failed")?
        .into_inner();

    let mut header: Option<CopyFromSandboxHeader> = None;
    let mut trailer: Option<CopyFromSandboxTrailer> = None;
    let mut data: Vec<u8> = Vec::new();
    let mut received_bytes: u64 = 0;

    while let Some(msg) = stream
        .next()
        .await
        .transpose()
        .context("CopyFromSandbox stream error")?
    {
        match msg.payload {
            Some(copy_from_sandbox_response::Payload::Header(h)) => {
                if header.is_some() {
                    bail!("protocol error: duplicate CopyFromSandbox header");
                }
                header = Some(h);
            }
            Some(copy_from_sandbox_response::Payload::Chunk(chunk)) => {
                if header.is_none() {
                    bail!("protocol error: received CopyFromSandbox chunk before header");
                }
                let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                received_bytes = received_bytes.saturating_add(chunk_len);
                if received_bytes > limits.max_bytes {
                    bail!(
                        "CopyFromSandbox payload exceeded max_bytes limit ({})",
                        limits.max_bytes
                    );
                }
                data.extend_from_slice(&chunk);
            }
            Some(copy_from_sandbox_response::Payload::Trailer(t)) => {
                trailer = Some(t);
            }
            None => {}
        }
    }

    let hdr = header.context("protocol error: CopyFromSandbox stream ended without header")?;
    let format = CopyFormat::try_from(hdr.format).unwrap_or(CopyFormat::Unspecified);
    let host_path_owned = host_path.to_path_buf();
    let guest_path_owned = guest_path.to_string();

    let (written_bytes, written_files) = tokio::task::spawn_blocking(move || match format {
        CopyFormat::SingleFile => {
            write_single_file(&host_path_owned, &guest_path_owned, hdr.mode, &data)
        }
        CopyFormat::Tar => extract_tar_safe(&host_path_owned, &data, false, limits),
        CopyFormat::TarGz => extract_tar_safe(&host_path_owned, &data, true, limits),
        CopyFormat::Unspecified => bail!("daemon returned unspecified CopyFormat"),
    })
    .await
    .context("copy extraction task panicked")??;

    let (bytes_transferred, files_transferred) = match trailer {
        Some(t) if t.bytes_transferred > 0 || t.files_transferred > 0 => {
            (t.bytes_transferred, t.files_transferred)
        }
        _ => (written_bytes, written_files),
    };

    Ok(CopyFromResult {
        format,
        bytes_transferred,
        files_transferred,
        host_path: host_path.to_path_buf(),
    })
}

/// Pack a local directory into a `.tar.gz` byte vector.
pub fn pack_directory_tar_gz(dir: &Path) -> Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = Builder::new(encoder);
    builder.follow_symlinks(false);
    builder
        .append_dir_all(".", dir)
        .with_context(|| format!("failed to archive directory {}", dir.display()))?;
    let encoder = builder
        .into_inner()
        .context("failed to finalize tar archive")?;
    encoder
        .finish()
        .context("failed to finalize gzip stream for archive")
}

fn write_single_file(
    host_path: &Path,
    guest_path: &str,
    mode: u32,
    data: &[u8],
) -> Result<(u64, u64)> {
    let target = if host_path.is_dir() {
        let name = Path::new(guest_path)
            .file_name()
            .context("guest path has no filename component")?;
        host_path.join(name)
    } else {
        if let Some(parent) = host_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create parent directory {}", parent.display())
            })?;
        }
        host_path.to_path_buf()
    };

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&target)
        .with_context(|| format!("failed to open {} for writing", target.display()))?;
    file.write_all(data)
        .with_context(|| format!("failed to write {}", target.display()))?;

    if mode != 0 {
        let perms = fs::Permissions::from_mode(mode & 0o777);
        fs::set_permissions(&target, perms)
            .with_context(|| format!("failed to set permissions on {}", target.display()))?;
    }

    Ok((u64::try_from(data.len()).unwrap_or(u64::MAX), 1))
}

/// Extract a `.tar` or `.tar.gz` archive into `dest_root` with strict safety validation.
///
/// Rejects path traversal (`..`), leading `/`, hard links, device/FIFO entries, symlinks
/// escaping `dest_root`, and payloads exceeding `limits.max_bytes` or `limits.max_files`.
pub fn extract_tar_safe(
    dest_root: &Path,
    archive_bytes: &[u8],
    gzipped: bool,
    limits: ExtractLimits,
) -> Result<(u64, u64)> {
    fs::create_dir_all(dest_root)
        .with_context(|| format!("failed to create destination dir {}", dest_root.display()))?;
    let canonical_root = fs::canonicalize(dest_root)
        .with_context(|| format!("failed to canonicalize {}", dest_root.display()))?;

    let reader: Box<dyn Read> = if gzipped {
        Box::new(GzDecoder::new(archive_bytes))
    } else {
        Box::new(archive_bytes)
    };

    let mut archive = Archive::new(reader);
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;

    for entry_res in archive.entries().context("failed to read tar entries")? {
        let mut entry = entry_res.context("corrupt tar entry")?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry.path().context("invalid tar entry path")?.into_owned();
        let rel_path = sanitize_relative_path(&raw_path)?;

        if rel_path.as_os_str().is_empty() {
            continue;
        }

        ensure_no_symlink_components(&canonical_root, &rel_path)?;

        match entry_type {
            EntryType::Directory => {
                let _ = create_dir_chain_no_symlinks(&canonical_root, &rel_path)?;
            }
            EntryType::Regular | EntryType::Continuous => {
                total_files = total_files.saturating_add(1);
                if total_files > u64::from(limits.max_files) {
                    bail!("archive exceeded max_files limit ({})", limits.max_files);
                }
                let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
                let file_name = rel_path
                    .file_name()
                    .context("regular tar entry missing filename")?;
                let canonical_parent = create_dir_chain_no_symlinks(&canonical_root, parent_rel)?;
                let target = canonical_parent.join(file_name);
                if let Ok(meta) = fs::symlink_metadata(&target)
                    && meta.file_type().is_symlink()
                {
                    bail!(
                        "unsafe tar entry rejected: target {} is a symlink",
                        target.display()
                    );
                }
                let mut out = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&target)
                    .with_context(|| format!("failed to create file {}", target.display()))?;
                let copied = copy_with_limit(&mut entry, &mut out, limits.max_bytes - total_bytes)?;
                total_bytes = total_bytes.saturating_add(copied);

                if let Ok(mode) = entry.header().mode() {
                    let _ = out.set_permissions(fs::Permissions::from_mode(mode & 0o777));
                }
            }
            EntryType::Symlink => {
                total_files = total_files.saturating_add(1);
                if total_files > u64::from(limits.max_files) {
                    bail!("archive exceeded max_files limit ({})", limits.max_files);
                }
                let link_target = entry
                    .link_name()
                    .context("invalid symlink target")?
                    .context("symlink entry missing link target")?
                    .into_owned();
                let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
                let file_name = rel_path
                    .file_name()
                    .context("symlink tar entry missing filename")?;
                let canonical_parent = create_dir_chain_no_symlinks(&canonical_root, parent_rel)?;
                let target = canonical_parent.join(file_name);
                validate_symlink_target(&canonical_root, &canonical_parent, &target, &link_target)?;
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "unsafe tar entry rejected: refusing to overwrite existing symlink {}",
                            target.display()
                        );
                    }
                    fs::remove_file(&target).with_context(|| {
                        format!("failed to replace existing file {}", target.display())
                    })?;
                }
                symlink(&link_target, &target).with_context(|| {
                    format!(
                        "failed to create symlink {} -> {}",
                        target.display(),
                        link_target.display()
                    )
                })?;
            }
            EntryType::Link => {
                bail!(
                    "unsafe tar entry rejected: hard links are not allowed ({})",
                    raw_path.display()
                );
            }
            other => {
                bail!(
                    "unsafe tar entry rejected: unsupported type {other:?} ({})",
                    raw_path.display()
                );
            }
        }
    }

    Ok((total_bytes, total_files))
}

fn sanitize_relative_path(path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir => {
                bail!(
                    "unsafe tar entry rejected: path traversal component in {}",
                    path.display()
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "unsafe tar entry rejected: absolute path in {}",
                    path.display()
                );
            }
        }
    }
    Ok(clean)
}

fn ensure_no_symlink_components(canonical_root: &Path, rel_path: &Path) -> Result<()> {
    let mut cur = canonical_root.to_path_buf();
    let mut components = rel_path.components().peekable();
    while let Some(comp) = components.next() {
        let Component::Normal(part) = comp else {
            bail!(
                "unsafe tar entry rejected: non-normal component in {}",
                rel_path.display()
            );
        };
        let is_leaf = components.peek().is_none();
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "unsafe tar entry rejected: {} traverses or overwrites symlink {}",
                        rel_path.display(),
                        cur.display()
                    );
                }
                if !is_leaf && !meta.is_dir() {
                    bail!(
                        "unsafe tar entry rejected: ancestor {} is not a directory",
                        cur.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect extraction path {}", cur.display())
                });
            }
        }
    }
    Ok(())
}

fn create_dir_chain_no_symlinks(canonical_root: &Path, rel_dir: &Path) -> Result<PathBuf> {
    let mut cur = canonical_root.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            bail!(
                "unsafe tar entry rejected: non-normal directory component in {}",
                rel_dir.display()
            );
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "unsafe tar entry rejected: ancestor {} is a symlink",
                        cur.display()
                    );
                }
                if !meta.is_dir() {
                    bail!(
                        "unsafe tar entry rejected: ancestor {} is not a directory",
                        cur.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("failed to create directory {}", cur.display()))?;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to inspect directory {}", cur.display()));
            }
        }
    }
    let resolved = fs::canonicalize(&cur)
        .with_context(|| format!("failed to canonicalize directory {}", cur.display()))?;
    if !resolved.starts_with(canonical_root) {
        bail!(
            "unsafe tar entry rejected: {} escapes destination root {}",
            cur.display(),
            canonical_root.display()
        );
    }
    Ok(resolved)
}

fn validate_symlink_target(
    canonical_root: &Path,
    canonical_parent: &Path,
    link_path: &Path,
    link_target: &Path,
) -> Result<()> {
    if link_target.is_absolute() {
        bail!(
            "unsafe tar symlink rejected: absolute target {}",
            link_target.display()
        );
    }
    let mut normalized = canonical_parent.to_path_buf();
    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                normalized.push(p);
                if let Ok(meta) = fs::symlink_metadata(&normalized)
                    && meta.file_type().is_symlink()
                {
                    let resolved = fs::canonicalize(&normalized).with_context(|| {
                        format!(
                            "unsafe tar symlink rejected: {} traverses unresolvable symlink {}",
                            link_path.display(),
                            normalized.display()
                        )
                    })?;
                    if !resolved.starts_with(canonical_root) {
                        bail!(
                            "unsafe tar symlink rejected: {} -> {} escapes root",
                            link_path.display(),
                            link_target.display()
                        );
                    }
                    normalized = resolved;
                }
            }
            Component::ParentDir => {
                if !normalized.pop() || !normalized.starts_with(canonical_root) {
                    bail!(
                        "unsafe tar symlink rejected: {} -> {} escapes root",
                        link_path.display(),
                        link_target.display()
                    );
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "unsafe tar symlink rejected: absolute component in {}",
                    link_target.display()
                );
            }
        }
    }
    if !normalized.starts_with(canonical_root) {
        bail!(
            "unsafe tar symlink rejected: {} -> {} escapes root",
            link_path.display(),
            link_target.display()
        );
    }
    Ok(())
}

fn copy_with_limit<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    remaining: u64,
) -> Result<u64> {
    let mut buf = [0u8; 16 * 1024];
    let mut written: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .context("failed reading archive entry")?;
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        if written.saturating_add(n_u64) > remaining {
            bail!("archive extraction exceeded max_bytes limit");
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| io::Error::new(e.kind(), format!("failed writing extracted file: {e}")))?;
        written = written.saturating_add(n_u64);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tar::Header;

    #[test]
    fn pack_and_extract_directory_roundtrip() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("nested")).unwrap();
        fs::write(src.path().join("hello.txt"), b"world").unwrap();
        fs::write(src.path().join("nested/data.bin"), b"\x00\x01\x02").unwrap();

        let tgz = pack_directory_tar_gz(src.path()).unwrap();
        let dst = tempfile::tempdir().unwrap();
        let (bytes, files) =
            extract_tar_safe(dst.path(), &tgz, true, ExtractLimits::default()).unwrap();

        assert_eq!(bytes, 8);
        assert_eq!(files, 2);
        assert_eq!(fs::read(dst.path().join("hello.txt")).unwrap(), b"world");
        assert_eq!(
            fs::read(dst.path().join("nested/data.bin")).unwrap(),
            b"\x00\x01\x02"
        );
    }

    #[test]
    fn extract_rejects_path_traversal() {
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_entry_type(EntryType::Regular);
        // Write raw path with `..` directly into GNU header name bytes.
        let bad = b"../evil.txt";
        header.as_gnu_mut().unwrap().name[..bad.len()].copy_from_slice(bad);
        header.set_cksum();
        builder.append(&header, &b"evil"[..]).unwrap();
        let raw_tar = builder.into_inner().unwrap();

        let dst = tempfile::tempdir().unwrap();
        let err =
            extract_tar_safe(dst.path(), &raw_tar, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("path traversal"), "err={err}");
    }

    #[test]
    fn extract_rejects_escaping_symlink() {
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o777);
        header.set_entry_type(EntryType::Symlink);
        builder
            .append_link(&mut header, "escape", "../../etc/passwd")
            .unwrap();
        let raw_tar = builder.into_inner().unwrap();

        let dst = tempfile::tempdir().unwrap();
        let err =
            extract_tar_safe(dst.path(), &raw_tar, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("escapes root"), "err={err}");
    }

    #[test]
    fn extract_rejects_symlink_chain_tar_slip() {
        let mut builder = Builder::new(Vec::new());

        // Entry 1: `d -> .`
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        builder.append_link(&mut h1, "d", ".").unwrap();

        // Entry 2: `d/pwn -> ../escaped.txt`
        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        builder
            .append_link(&mut h2, "d/pwn", "../escaped.txt")
            .unwrap();

        // Entry 3: regular file `pwn`
        let mut h3 = Header::new_gnu();
        h3.set_size(6);
        h3.set_mode(0o644);
        h3.set_entry_type(EntryType::Regular);
        builder.append_data(&mut h3, "pwn", &b"pwned!"[..]).unwrap();

        let raw_tar = builder.into_inner().unwrap();

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        let escaped = outer.path().join("escaped.txt");

        let err = extract_tar_safe(&dest, &raw_tar, false, ExtractLimits::default()).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink rejection error, got: {err}"
        );
        assert!(
            !escaped.exists(),
            "tar-slip wrote outside dest_root: {}",
            escaped.display()
        );
    }

    #[test]
    fn extract_rejects_overwrite_through_dangling_symlink() {
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        let escaped = outer.path().join("escaped.txt");
        symlink("../escaped.txt", dest.join("pwn")).unwrap();

        let mut builder = Builder::new(Vec::new());
        let mut hdr = Header::new_gnu();
        hdr.set_size(6);
        hdr.set_mode(0o644);
        hdr.set_entry_type(EntryType::Regular);
        builder
            .append_data(&mut hdr, "pwn", &b"pwned!"[..])
            .unwrap();
        let raw_tar = builder.into_inner().unwrap();

        let err = extract_tar_safe(&dest, &raw_tar, false, ExtractLimits::default()).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink rejection error, got: {err}"
        );
        assert!(!escaped.exists());
    }

    #[test]
    fn extract_rejects_multi_hop_symlink_escape() {
        let mut builder = Builder::new(Vec::new());

        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        builder.append_link(&mut h1, "a/b/sub", "../..").unwrap();

        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        builder
            .append_link(&mut h2, "a/b/esc", "sub/../escaped.txt")
            .unwrap();

        let raw_tar = builder.into_inner().unwrap();

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        let err = extract_tar_safe(&dest, &raw_tar, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("escapes root"), "err={err}");
        assert!(!outer.path().join("escaped.txt").exists());
    }
}
