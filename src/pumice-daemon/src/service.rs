//! gRPC `SandboxService` implementation backed by [`SandboxManager`].

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    CapabilityFlags, CloneDiskRequest, CloneDiskResponse, ClosePtySessionRequest,
    ClosePtySessionResponse, CopyFormat as ProtoCopyFormat, CopyFromSandboxHeader,
    CopyFromSandboxRequest, CopyFromSandboxResponse, CopyFromSandboxTrailer, CopyToSandboxRequest,
    CopyToSandboxResponse, CreateCheckpointRequest, CreateCheckpointResponse, CreateDiskRequest,
    CreateDiskResponse, CreateSandboxRequest, CreateSandboxResponse, DeleteDiskRequest,
    DeleteDiskResponse, DeleteWorkspaceBranchRequest, DeleteWorkspaceBranchResponse,
    DiffWorkspaceRequest, DiffWorkspaceResponse, ForkSandboxRequest, ForkSandboxResponse,
    ForkWorkspaceBranchRequest, ForkWorkspaceBranchResponse, GetCapabilitiesRequest,
    GetCapabilitiesResponse, GetDiskRequest, GetDiskResponse, GetSandboxRequest,
    GetSandboxResponse, ListCheckpointsRequest, ListCheckpointsResponse, ListDisksRequest,
    ListDisksResponse, ListPtySessionsRequest, ListPtySessionsResponse, ListSandboxesRequest,
    ListSandboxesResponse, ListWorkspaceBranchesRequest, ListWorkspaceBranchesResponse,
    MergeBackWorkspaceRequest, MergeBackWorkspaceResponse, RemoveCheckpointRequest,
    RemoveCheckpointResponse, RemoveSandboxRequest, RemoveSandboxResponse, RollbackDiskRequest,
    RollbackDiskResponse, RollbackSandboxRequest, RollbackSandboxResponse, RunCommandEvent,
    RunCommandRequest, RunInteractiveRequest, SnapshotDiskRequest, SnapshotDiskResponse,
    SnapshotWorkspaceRequest, SnapshotWorkspaceResponse, SyncWorkspaceFromSandboxRequest,
    SyncWorkspaceFromSandboxResponse, SyncWorkspaceToSandboxRequest,
    SyncWorkspaceToSandboxResponse, copy_from_sandbox_response, copy_to_sandbox_request,
};
use pumice_proto::wire::{CopyFormat as WireCopyFormat, PROTOCOL_VERSION};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::archive::{ExtractLimits, validate_guest_path};
use crate::baseline::{CheckpointError, RemoveOptions};
use crate::console_client::COPY_CHUNK_SIZE;
use crate::sandbox::{
    CreateSandboxParams, ForkSandboxParams, RunCommandParams, SandboxError, SandboxManager,
};

/// Tonic service implementing `pumice.v1.SandboxService`.
#[derive(Debug, Clone)]
pub struct SandboxServiceImpl {
    manager: Arc<SandboxManager>,
}

impl SandboxServiceImpl {
    /// Create a new gRPC service wrapper around `manager`.
    #[must_use]
    pub const fn new(manager: Arc<SandboxManager>) -> Self {
        Self { manager }
    }
}

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl SandboxService for SandboxServiceImpl {
    type RunCommandStream = BoxStream<RunCommandEvent>;
    type CopyFromSandboxStream = BoxStream<CopyFromSandboxResponse>;
    type RunInteractiveStream = BoxStream<RunCommandEvent>;

    async fn get_capabilities(
        &self,
        _request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        let host = self.manager.host_status();
        let cfg = self.manager.config();

        Ok(Response::new(GetCapabilitiesResponse {
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            wire_protocol_version: u32::from(PROTOCOL_VERSION),
            api_version: "pumice.v1".to_string(),
            host_arch: std::env::consts::ARCH.to_string(),
            kvm_available: host.kvm_available,
            asset_version: host.asset_version,
            assets_ready: host.assets_ready,
            default_vcpu_count: cfg.default_vcpu_count,
            default_mem_size_mib: cfg.default_mem_size_mib,
            default_command_timeout_ms: cfg.default_command_timeout_ms,
            capabilities: Some(CapabilityFlags {
                warm_base_fork: true,
                in_place_rollback: true,
                virtio_console_shm: true,
                pure_ram_overlay: true,
                file_copy: true,
                mcp_server: false,
                user_space_network: true,
                interactive_pty: true,
                workspace_cow: true,
            }),
        }))
    }

    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        let req = request.into_inner();
        let assets_dir = (!req.assets_dir.is_empty()).then(|| PathBuf::from(req.assets_dir));
        let (sandbox, boot_us) = self
            .manager
            .create_sandbox(CreateSandboxParams {
                name: req.name,
                vcpu_count: req.vcpu_count,
                mem_size_mib: req.mem_size_mib,
                env: req.env,
                labels: req.labels,
                assets_dir,
                boot_timeout_ms: req.boot_timeout_ms,
                network: req.network,
                workspace: req.workspace,
                disk: req.disk,
            })
            .await
            .map_err(map_sandbox_error)?;

        Ok(Response::new(CreateSandboxResponse {
            sandbox: Some(sandbox),
            boot_us,
        }))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let sandbox = self
            .manager
            .get_sandbox(&req.sandbox_id)
            .map_err(map_sandbox_error)?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(sandbox),
        }))
    }

    async fn list_sandboxes(
        &self,
        request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        let req = request.into_inner();
        let sandboxes = self.manager.list_sandboxes(
            &req.states,
            &req.label_selector,
            &req.parent_checkpoint_id,
        );
        Ok(Response::new(ListSandboxesResponse { sandboxes }))
    }

    async fn remove_sandbox(
        &self,
        request: Request<RemoveSandboxRequest>,
    ) -> Result<Response<RemoveSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let sandbox_id = self
            .manager
            .remove_sandbox(&req.sandbox_id, req.force)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(RemoveSandboxResponse { sandbox_id }))
    }

    async fn run_command(
        &self,
        request: Request<RunCommandRequest>,
    ) -> Result<Response<Self::RunCommandStream>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }

        let rx = self
            .manager
            .run_command(RunCommandParams {
                sandbox_id: req.sandbox_id,
                argv: req.argv,
                env: req.env,
                cwd: req.cwd,
                timeout_ms: req.timeout_ms,
                pty: req.pty,
            })
            .await
            .map_err(map_sandbox_error)?;

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn copy_to_sandbox(
        &self,
        request: Request<Streaming<CopyToSandboxRequest>>,
    ) -> Result<Response<CopyToSandboxResponse>, Status> {
        let mut inbound = request.into_inner();
        let first = inbound
            .next()
            .await
            .ok_or_else(|| Status::invalid_argument("empty CopyToSandbox stream"))??;

        let header = match first.payload {
            Some(copy_to_sandbox_request::Payload::Header(h)) => h,
            _ => {
                return Err(Status::invalid_argument(
                    "first CopyToSandbox message must be CopyToSandboxHeader",
                ));
            }
        };

        if header.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        validate_guest_path(&header.guest_path)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let wire_format = match ProtoCopyFormat::try_from(header.format)
            .unwrap_or(ProtoCopyFormat::Unspecified)
        {
            ProtoCopyFormat::SingleFile => WireCopyFormat::SingleFile,
            ProtoCopyFormat::Tar => WireCopyFormat::Tar,
            ProtoCopyFormat::TarGz => WireCopyFormat::TarGz,
            ProtoCopyFormat::Unspecified => {
                return Err(Status::invalid_argument(
                    "CopyToSandboxHeader.format must be specified",
                ));
            }
        };

        let (chunk_tx, chunk_rx) = mpsc::channel::<Vec<u8>>(32);
        let pump = tokio::spawn(async move {
            while let Some(item) = inbound.next().await {
                match item {
                    Ok(msg) => match msg.payload {
                        Some(copy_to_sandbox_request::Payload::Chunk(data)) => {
                            if chunk_tx.send(data).await.is_err() {
                                return Ok(());
                            }
                        }
                        Some(copy_to_sandbox_request::Payload::Header(_)) => {
                            return Err(Status::invalid_argument(
                                "unexpected duplicate CopyToSandboxHeader",
                            ));
                        }
                        None => {}
                    },
                    Err(status) => return Err(status),
                }
            }
            Ok(())
        });

        let copy_res = self
            .manager
            .copy_to_sandbox(
                &header.sandbox_id,
                header.guest_path,
                wire_format,
                header.mode,
                header.total_bytes,
                chunk_rx,
            )
            .await;

        let pump_res = pump
            .await
            .map_err(|e| Status::internal(format!("upload stream task failed: {e}")))?;
        pump_res?;
        let done = copy_res.map_err(map_sandbox_error)?;

        Ok(Response::new(CopyToSandboxResponse {
            bytes_transferred: done.bytes_transferred,
            files_transferred: done.files_transferred,
        }))
    }

    async fn copy_from_sandbox(
        &self,
        request: Request<CopyFromSandboxRequest>,
    ) -> Result<Response<Self::CopyFromSandboxStream>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        validate_guest_path(&req.guest_path)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let requested_format =
            ProtoCopyFormat::try_from(req.format).unwrap_or(ProtoCopyFormat::Unspecified);
        let limits = ExtractLimits::from_request(req.max_bytes, req.max_files);

        let outcome = self
            .manager
            .copy_from_sandbox(&req.sandbox_id, req.guest_path, requested_format, limits)
            .await
            .map_err(map_sandbox_error)?;

        let (tx, rx) = mpsc::channel::<Result<CopyFromSandboxResponse, Status>>(32);
        tokio::spawn(async move {
            let header = CopyFromSandboxResponse {
                payload: Some(copy_from_sandbox_response::Payload::Header(
                    CopyFromSandboxHeader {
                        format: outcome.format as i32,
                        total_bytes: outcome.total_bytes,
                        mode: outcome.mode,
                    },
                )),
            };
            if tx.send(Ok(header)).await.is_err() {
                return;
            }

            for chunk in outcome.bytes.chunks(COPY_CHUNK_SIZE) {
                let msg = CopyFromSandboxResponse {
                    payload: Some(copy_from_sandbox_response::Payload::Chunk(chunk.to_vec())),
                };
                if tx.send(Ok(msg)).await.is_err() {
                    return;
                }
            }

            let trailer = CopyFromSandboxResponse {
                payload: Some(copy_from_sandbox_response::Payload::Trailer(
                    CopyFromSandboxTrailer {
                        bytes_transferred: outcome.bytes_transferred,
                        files_transferred: outcome.files_transferred,
                    },
                )),
            };
            let _ = tx.send(Ok(trailer)).await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn create_checkpoint(
        &self,
        request: Request<CreateCheckpointRequest>,
    ) -> Result<Response<CreateCheckpointResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let (rec, checkpoint_us) = self
            .manager
            .create_checkpoint(&req.sandbox_id, req.name, req.labels)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(CreateCheckpointResponse {
            checkpoint: Some(rec.to_proto()),
            checkpoint_us,
        }))
    }

    async fn list_checkpoints(
        &self,
        request: Request<ListCheckpointsRequest>,
    ) -> Result<Response<ListCheckpointsResponse>, Status> {
        let req = request.into_inner();
        let checkpoints = self
            .manager
            .checkpoints()
            .list_filtered(
                &req.label_selector,
                &req.parent_checkpoint_id,
                &req.ancestor_checkpoint_id,
            )
            .into_iter()
            .map(|c| c.to_proto())
            .collect();
        Ok(Response::new(ListCheckpointsResponse { checkpoints }))
    }

    async fn remove_checkpoint(
        &self,
        request: Request<RemoveCheckpointRequest>,
    ) -> Result<Response<RemoveCheckpointResponse>, Status> {
        let req = request.into_inner();
        if req.checkpoint_id.is_empty() {
            return Err(Status::invalid_argument("checkpoint_id must not be empty"));
        }
        let removed_checkpoint_ids = self
            .manager
            .checkpoints()
            .remove_with_options(
                &req.checkpoint_id,
                RemoveOptions {
                    force: req.force,
                    recursive: req.recursive,
                },
            )
            .map_err(|e| map_sandbox_error(SandboxError::Checkpoint(e)))?;
        for removed_id in &removed_checkpoint_ids {
            self.manager.spare_pool().evict_checkpoint(removed_id).await;
        }
        Ok(Response::new(RemoveCheckpointResponse {
            checkpoint_id: req.checkpoint_id,
            removed_checkpoint_ids,
        }))
    }

    async fn fork_sandbox(
        &self,
        request: Request<ForkSandboxRequest>,
    ) -> Result<Response<ForkSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.checkpoint_id.is_empty() {
            return Err(Status::invalid_argument("checkpoint_id must not be empty"));
        }

        let (sandbox, fork_us) = self
            .manager
            .fork_sandbox(ForkSandboxParams {
                checkpoint_id: req.checkpoint_id,
                name: req.name,
                labels: req.labels,
                prewarm_hot_pages: req.prewarm_hot_pages,
                network: req.network,
                workspace: req.workspace,
                disk: req.disk,
            })
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(ForkSandboxResponse {
            sandbox: Some(sandbox),
            fork_us,
        }))
    }

    async fn rollback_sandbox(
        &self,
        request: Request<RollbackSandboxRequest>,
    ) -> Result<Response<RollbackSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let outcome = self
            .manager
            .rollback_sandbox(&req.sandbox_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(RollbackSandboxResponse {
            sandbox: Some(outcome.sandbox),
            epoch_id: outcome.epoch_id,
            dirty_pages_discarded: outcome.dirty_pages_discarded,
            rollback_us: outcome.rollback_us,
        }))
    }

    async fn snapshot_workspace(
        &self,
        request: Request<SnapshotWorkspaceRequest>,
    ) -> Result<Response<SnapshotWorkspaceResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .snapshot_workspace(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn list_workspace_branches(
        &self,
        _request: Request<ListWorkspaceBranchesRequest>,
    ) -> Result<Response<ListWorkspaceBranchesResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .list_branches()
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn fork_workspace_branch(
        &self,
        request: Request<ForkWorkspaceBranchRequest>,
    ) -> Result<Response<ForkWorkspaceBranchResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .fork_branch(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn delete_workspace_branch(
        &self,
        request: Request<DeleteWorkspaceBranchRequest>,
    ) -> Result<Response<DeleteWorkspaceBranchResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .delete_branch(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn diff_workspace(
        &self,
        request: Request<DiffWorkspaceRequest>,
    ) -> Result<Response<DiffWorkspaceResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .diff_workspace(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn sync_workspace_to_sandbox(
        &self,
        request: Request<SyncWorkspaceToSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceToSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let resp = self
            .manager
            .sync_workspace_to_sandbox(
                &req.sandbox_id,
                &req.branch,
                &req.guest_path,
                req.full_sync,
                None,
            )
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn sync_workspace_from_sandbox(
        &self,
        request: Request<SyncWorkspaceFromSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceFromSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let resp = self
            .manager
            .sync_workspace_from_sandbox(
                &req.sandbox_id,
                &req.branch,
                &req.guest_path,
                req.message,
                req.author,
            )
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn merge_back_workspace(
        &self,
        request: Request<MergeBackWorkspaceRequest>,
    ) -> Result<Response<MergeBackWorkspaceResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .merge_back(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn run_interactive(
        &self,
        request: Request<Streaming<RunInteractiveRequest>>,
    ) -> Result<Response<Self::RunInteractiveStream>, Status> {
        let mut inbound = request.into_inner();
        let first = inbound
            .next()
            .await
            .ok_or_else(|| {
                Status::invalid_argument("RunInteractive stream ended before `start` frame")
            })?
            .map_err(|e| Status::aborted(format!("RunInteractive stream error: {e}")))?;
        let start = match first.input {
            Some(pumice_proto::v1::run_interactive_request::Input::Start(req)) => req,
            _ => {
                return Err(Status::invalid_argument(
                    "first RunInteractive frame must be `start`",
                ));
            }
        };
        if start.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }

        let rx = self
            .manager
            .run_interactive(
                RunCommandParams {
                    sandbox_id: start.sandbox_id,
                    argv: start.argv,
                    env: start.env,
                    cwd: start.cwd,
                    timeout_ms: start.timeout_ms,
                    pty: start.pty,
                },
                inbound,
            )
            .await
            .map_err(map_sandbox_error)?;

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn list_pty_sessions(
        &self,
        request: Request<ListPtySessionsRequest>,
    ) -> Result<Response<ListPtySessionsResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let sessions = self
            .manager
            .list_pty_sessions(&req.sandbox_id)
            .map_err(map_sandbox_error)?;
        Ok(Response::new(ListPtySessionsResponse { sessions }))
    }

    async fn close_pty_session(
        &self,
        request: Request<ClosePtySessionRequest>,
    ) -> Result<Response<ClosePtySessionResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        if req.session_id.is_empty() {
            return Err(Status::invalid_argument("session_id must not be empty"));
        }
        let closed = self
            .manager
            .close_pty_session(&req.sandbox_id, &req.session_id, req.signal)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(ClosePtySessionResponse {
            sandbox_id: req.sandbox_id,
            session_id: req.session_id,
            closed,
        }))
    }

    async fn create_disk(
        &self,
        request: Request<CreateDiskRequest>,
    ) -> Result<Response<CreateDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .create_disk(&req.id, req.size_bytes, req.label)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn get_disk(
        &self,
        request: Request<GetDiskRequest>,
    ) -> Result<Response<GetDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .get_disk(&req.disk_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn list_disks(
        &self,
        _request: Request<ListDisksRequest>,
    ) -> Result<Response<ListDisksResponse>, Status> {
        let resp = self
            .manager
            .disks()
            .list_disks()
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn delete_disk(
        &self,
        request: Request<DeleteDiskRequest>,
    ) -> Result<Response<DeleteDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .delete_disk(&req.disk_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn snapshot_disk(
        &self,
        request: Request<SnapshotDiskRequest>,
    ) -> Result<Response<SnapshotDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .snapshot_disk(&req.disk_id, &req.snapshot_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn clone_disk(
        &self,
        request: Request<CloneDiskRequest>,
    ) -> Result<Response<CloneDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .clone_disk(
                &req.source_disk_id,
                &req.source_snapshot_id,
                &req.new_disk_id,
            )
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn rollback_disk(
        &self,
        request: Request<RollbackDiskRequest>,
    ) -> Result<Response<RollbackDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .rollback_disk(&req.disk_id, &req.snapshot_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }
}

pub(crate) fn map_sandbox_error(err: SandboxError) -> Status {
    match err {
        SandboxError::NotFound(m) => Status::not_found(m),
        SandboxError::FailedPrecondition(m) => Status::failed_precondition(m),
        SandboxError::InvalidArgument(m) => Status::invalid_argument(m),
        SandboxError::ResourceExhausted(m) => Status::resource_exhausted(m),
        SandboxError::DeadlineExceeded(m) => Status::deadline_exceeded(m),
        SandboxError::Internal(m) => Status::internal(m),
        SandboxError::Checkpoint(cp_err) => match cp_err {
            CheckpointError::NotFound(id) => {
                Status::not_found(format!("checkpoint '{id}' not found"))
            }
            CheckpointError::InUse { id, ref_count } => Status::failed_precondition(format!(
                "checkpoint '{id}' is still referenced by {ref_count} live sandbox(es)"
            )),
            CheckpointError::HasChildren { id, child_count } => {
                Status::failed_precondition(format!(
                    "checkpoint '{id}' has {child_count} child checkpoint(s) (remove children \
                     first or pass recursive=true)"
                ))
            }
            CheckpointError::SubtreeInUse {
                id,
                descendant_ref_count,
            } => Status::failed_precondition(format!(
                "checkpoint '{id}' has {descendant_ref_count} live sandbox(es) referencing \
                 descendant checkpoint(s)"
            )),
            CheckpointError::ActiveBaseline(id) => Status::failed_precondition(format!(
                "checkpoint '{id}' is the active warm baseline C0 (pass force=true to remove)"
            )),
            CheckpointError::Internal(m) => Status::internal(m),
        },
    }
}
