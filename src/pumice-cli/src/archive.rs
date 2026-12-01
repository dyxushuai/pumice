//! Safe single-file and `.tar.gz` streaming/extraction helpers for `sandbox cp`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::Compression as FlateCompression;
use flate2::write::GzEncoder;
pub use pumice_cas::{
    Compression as ArchiveCompression, DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES,
    ExtractLimits,
};
use pumice_proto::v1::{
    CopyFormat, CopyFromSandboxHeader, CopyFromSandboxRequest, CopyFromSandboxTrailer,
    CopyToSandboxHeader, CopyToSandboxRequest, CopyToSandboxResponse, copy_from_sandbox_response,
    copy_to_sandbox_request,
};
use tar::Builder;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::client::RpcClient;

/// Streaming chunk size for `CopyToSandbox` (64 KiB).
pub const COPY_CHUNK_BYTES: usize = 64 * 1024;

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
        CopyFormat::Tar => {
            extract_tar_safe(&host_path_owned, &data, ArchiveCompression::None, limits)
        }
        CopyFormat::TarGz => {
            extract_tar_safe(&host_path_owned, &data, ArchiveCompression::Gzip, limits)
        }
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
    let encoder = GzEncoder::new(Vec::new(), FlateCompression::fast());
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

/// Safely extract a `.tar` or `.tar.gz` archive into `dest_root` via [`pumice_cas::extract_tar_safe`].
pub fn extract_tar_safe(
    dest_root: &Path,
    archive_bytes: &[u8],
    compression: ArchiveCompression,
    limits: ExtractLimits,
) -> Result<(u64, u64)> {
    let stats = pumice_cas::extract_tar_safe(dest_root, archive_bytes, compression, limits)?;
    Ok((stats.total_bytes, stats.total_files))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_extract_directory_roundtrip() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("nested")).unwrap();
        fs::write(src.path().join("hello.txt"), b"world").unwrap();
        fs::write(src.path().join("nested/data.bin"), b"\x00\x01\x02").unwrap();

        let tgz = pack_directory_tar_gz(src.path()).unwrap();
        let dst = tempfile::tempdir().unwrap();
        let (bytes, files) = extract_tar_safe(
            dst.path(),
            &tgz,
            ArchiveCompression::Gzip,
            ExtractLimits::default(),
        )
        .unwrap();

        assert_eq!(bytes, 8);
        assert_eq!(files, 2);
        assert_eq!(fs::read(dst.path().join("hello.txt")).unwrap(), b"world");
        assert_eq!(
            fs::read(dst.path().join("nested/data.bin")).unwrap(),
            b"\x00\x01\x02"
        );
    }
}
