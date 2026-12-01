//! gRPC `SandboxService` implementation backed by [`SandboxManager`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    CapabilityFlags, CloneDiskRequest, CloneDiskResponse, ClosePtySessionRequest,
    ClosePtySessionResponse, CopyFormat as ProtoCopyFormat, CopyFromSandboxHeader,
    CopyFromSandboxRequest, CopyFromSandboxResponse, CopyFromSandboxTrailer, CopyToSandboxRequest,
    CopyToSandboxResponse, CreateCheckpointRequest, CreateCheckpointResponse, CreateDiskRequest,
    CreateDiskResponse, CreateSandboxRequest, CreateSandboxResponse, DeleteCacheBaseRequest,
    DeleteCacheBaseResponse, DeleteDiskRequest, DeleteDiskResponse, DeleteWorkspaceBranchRequest,
    DeleteWorkspaceBranchResponse, DiffWorkspaceRequest, DiffWorkspaceResponse, ForkSandboxRequest,
    ForkSandboxResponse, ForkWorkspaceBranchRequest, ForkWorkspaceBranchResponse,
    GetCapabilitiesRequest, GetCapabilitiesResponse, GetDiskRequest, GetDiskResponse,
    GetSandboxRequest, GetSandboxResponse, ListCacheBasesRequest, ListCacheBasesResponse,
    ListCheckpointsRequest, ListCheckpointsResponse, ListDisksRequest, ListDisksResponse,
    ListPtySessionsRequest, ListPtySessionsResponse, ListSandboxesRequest, ListSandboxesResponse,
    ListWorkspaceBranchesRequest, ListWorkspaceBranchesResponse, MergeBackWorkspaceRequest,
    MergeBackWorkspaceResponse, PromoteCacheBaseRequest, PromoteCacheBaseResponse,
    ReloadSecretsRequest, ReloadSecretsResponse, RemoveCheckpointRequest, RemoveCheckpointResponse,
    RemoveSandboxRequest, RemoveSandboxResponse, RollbackDiskRequest, RollbackDiskResponse,
    RollbackSandboxRequest, RollbackSandboxResponse, RunCommandEvent, RunCommandRequest,
    RunInteractiveRequest, SandboxInfo, SandboxNetworkInfo, SnapshotDiskRequest,
    SnapshotDiskResponse, SnapshotWorkspaceRequest, SnapshotWorkspaceResponse,
    SyncWorkspaceFromSandboxRequest, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxRequest, SyncWorkspaceToSandboxResponse, UpdateSandboxNetworkRequest,
    UpdateSandboxNetworkResponse, copy_from_sandbox_response, copy_to_sandbox_request,
};
use pumice_proto::wire::{CopyFormat as WireCopyFormat, PROTOCOL_VERSION};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::archive::{ExtractLimits, validate_guest_path};
use crate::baseline::{CheckpointError, RemoveOptions};
use crate::console_client::COPY_CHUNK_SIZE;
use crate::proxy_manager::{GUEST_LOOPBACK_PROXY_URL, ProxyRegistration};
use crate::sandbox::{
    CreateSandboxParams, ForkSandboxParams, RunCommandParams, SandboxEntry, SandboxError,
    SandboxManager,
};
use crate::sandbox_io::install_mitm_ca;
use crate::sandbox_state::SandboxPhase;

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

    async fn promote_cache_base(
        &self,
        request: Request<PromoteCacheBaseRequest>,
    ) -> Result<Response<PromoteCacheBaseResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .promote_cache_base(&req.source_disk_id, &req.cache_key)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn list_cache_bases(
        &self,
        _request: Request<ListCacheBasesRequest>,
    ) -> Result<Response<ListCacheBasesResponse>, Status> {
        let resp = self
            .manager
            .disks()
            .list_cache_bases()
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn delete_cache_base(
        &self,
        request: Request<DeleteCacheBaseRequest>,
    ) -> Result<Response<DeleteCacheBaseResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .delete_cache_base(&req.cache_key)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn update_sandbox_network(
        &self,
        request: Request<UpdateSandboxNetworkRequest>,
    ) -> Result<Response<UpdateSandboxNetworkResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let network_cfg = req
            .network
            .ok_or_else(|| Status::invalid_argument("network must be provided"))?;

        let _op_guard = self
            .manager
            .proxies()
            .lock_sandbox_op(&req.sandbox_id)
            .await;

        let (user_env, console, has_vmm, had_guest_loopback_url) = {
            let guard = self
                .manager
                .sandboxes
                .read()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            let entry = guard.get(&req.sandbox_id).ok_or_else(|| {
                Status::not_found(format!("sandbox '{}' not found", req.sandbox_id))
            })?;
            if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) {
                return Err(Status::failed_precondition(format!(
                    "sandbox '{}' must be READY or RUNNING to update network (current state: \
                     {:?})",
                    req.sandbox_id, entry.phase
                )));
            }
            (
                non_proxy_default_env(entry),
                entry.console.clone(),
                entry.vmm.is_some(),
                entry
                    .network_info
                    .as_ref()
                    .is_some_and(|n| n.proxy_url == GUEST_LOOPBACK_PROXY_URL),
            )
        };

        let prev_snapshot = self
            .manager
            .proxies()
            .snapshot_network(&req.sandbox_id)
            .map_err(map_sandbox_error)?;

        let outcome = self
            .manager
            .proxies()
            .update_network(&req.sandbox_id, &network_cfg, Some(&user_env))
            .await
            .map_err(map_sandbox_error)?;

        if outcome.needs_mitm_ca_install
            && let (Some(c), Some(reg)) = (console.as_ref(), outcome.registration.as_ref())
            && let Err(err) =
                install_mitm_ca(c, &reg.info.mitm_ca_guest_path, &reg.info.mitm_ca_cert_pem).await
        {
            if let Ok(Some(mut restored_reg)) = self
                .manager
                .proxies()
                .restore_network(&req.sandbox_id, prev_snapshot)
                .await
                && let Ok(mut guard) = self.manager.sandboxes.write()
                && let Some(entry) = guard.get_mut(&req.sandbox_id)
            {
                if has_vmm || had_guest_loopback_url {
                    restored_reg = restored_reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL);
                }
                apply_proxy_registration_to_entry(entry, restored_reg);
            }
            return Err(map_sandbox_error(err));
        }

        let commit_res: Result<(SandboxInfo, Option<SandboxNetworkInfo>), (Status, bool)> = {
            let mut guard = self
                .manager
                .sandboxes
                .write()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            match guard.get_mut(&req.sandbox_id) {
                None => Err((
                    Status::not_found(format!("sandbox '{}' not found", req.sandbox_id)),
                    outcome.registration.is_some(),
                )),
                Some(entry)
                    if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) =>
                {
                    let should_unregister = outcome.registration.is_some()
                        && matches!(
                            entry.phase,
                            SandboxPhase::Stopping | SandboxPhase::Stopped | SandboxPhase::Failed
                        );
                    Err((
                        Status::failed_precondition(format!(
                            "sandbox '{}' must be READY or RUNNING to update network (current \
                             state: {:?})",
                            req.sandbox_id, entry.phase
                        )),
                        should_unregister,
                    ))
                }
                Some(entry) => {
                    match outcome.registration {
                        Some(mut reg) => {
                            if has_vmm || had_guest_loopback_url {
                                reg = reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL);
                            }
                            apply_proxy_registration_to_entry(entry, reg);
                            if let Some(ref c) = entry.console {
                                c.set_net_open_handler(Some(
                                    self.manager.proxies().net_open_handler(&req.sandbox_id),
                                ));
                            }
                        }
                        None => {
                            clear_proxy_registration_from_entry(entry);
                            if let Some(ref c) = entry.console {
                                c.set_net_open_handler(None);
                            }
                        }
                    }
                    Ok((entry.to_proto(), entry.network_info.clone()))
                }
            }
        };

        let (sandbox_proto, network_proto) = match commit_res {
            Ok(pair) => pair,
            Err((status, should_unregister)) => {
                if should_unregister {
                    self.manager.proxies().unregister(&req.sandbox_id).await;
                }
                return Err(status);
            }
        };

        Ok(Response::new(UpdateSandboxNetworkResponse {
            sandbox: Some(sandbox_proto),
            network: network_proto,
        }))
    }

    async fn reload_secrets(
        &self,
        request: Request<ReloadSecretsRequest>,
    ) -> Result<Response<ReloadSecretsResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }

        let _op_guard = self
            .manager
            .proxies()
            .lock_sandbox_op(&req.sandbox_id)
            .await;

        let (user_env, has_vmm, had_guest_loopback_url) = {
            let guard = self
                .manager
                .sandboxes
                .read()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            let entry = guard.get(&req.sandbox_id).ok_or_else(|| {
                Status::not_found(format!("sandbox '{}' not found", req.sandbox_id))
            })?;
            if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) {
                return Err(Status::failed_precondition(format!(
                    "sandbox '{}' must be READY or RUNNING to reload secrets (current state: \
                     {:?})",
                    req.sandbox_id, entry.phase
                )));
            }
            (
                non_proxy_default_env(entry),
                entry.vmm.is_some(),
                entry
                    .network_info
                    .as_ref()
                    .is_some_and(|n| n.proxy_url == GUEST_LOOPBACK_PROXY_URL),
            )
        };

        let (mut reg, reloaded_secret_names) = self
            .manager
            .proxies()
            .reload_secrets(&req.sandbox_id, &req.secrets, Some(&user_env))
            .await
            .map_err(map_sandbox_error)?;

        let commit_res: Result<(SandboxInfo, Option<SandboxNetworkInfo>), (Status, bool)> = {
            let mut guard = self
                .manager
                .sandboxes
                .write()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            match guard.get_mut(&req.sandbox_id) {
                None => Err((
                    Status::not_found(format!("sandbox '{}' not found", req.sandbox_id)),
                    true,
                )),
                Some(entry)
                    if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) =>
                {
                    let should_unregister = matches!(
                        entry.phase,
                        SandboxPhase::Stopping | SandboxPhase::Stopped | SandboxPhase::Failed
                    );
                    Err((
                        Status::failed_precondition(format!(
                            "sandbox '{}' must be READY or RUNNING to reload secrets (current \
                             state: {:?})",
                            req.sandbox_id, entry.phase
                        )),
                        should_unregister,
                    ))
                }
                Some(entry) => {
                    if has_vmm || had_guest_loopback_url {
                        reg = reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL);
                    }
                    apply_proxy_registration_to_entry(entry, reg);
                    Ok((entry.to_proto(), entry.network_info.clone()))
                }
            }
        };

        let (sandbox_proto, network_proto) = match commit_res {
            Ok(pair) => pair,
            Err((status, should_unregister)) => {
                if should_unregister {
                    self.manager.proxies().unregister(&req.sandbox_id).await;
                }
                return Err(status);
            }
        };

        Ok(Response::new(ReloadSecretsResponse {
            sandbox: Some(sandbox_proto),
            network: network_proto,
            reloaded_secret_names,
        }))
    }
}

fn non_proxy_default_env(entry: &SandboxEntry) -> HashMap<String, String> {
    let mut env = entry.default_env.clone();
    for key in &entry.proxy_env_keys {
        env.remove(key);
    }
    env
}

fn clear_proxy_registration_from_entry(entry: &mut SandboxEntry) {
    for key in entry.proxy_env_keys.drain(..) {
        entry.default_env.remove(&key);
    }
    entry.network_info = None;
}

fn apply_proxy_registration_to_entry(entry: &mut SandboxEntry, reg: ProxyRegistration) {
    for key in entry.proxy_env_keys.drain(..) {
        entry.default_env.remove(&key);
    }
    entry.default_env.extend(reg.guest_env);
    entry.proxy_env_keys = reg.env_keys;
    for (key, val) in reg.ca_env {
        if !entry.default_env.contains_key(&key) {
            entry.default_env.insert(key.clone(), val);
            entry.proxy_env_keys.push(key);
        }
    }
    entry.network_info = Some(reg.info);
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

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::time::Duration;

    use clap::Parser;
    use hyper_util::rt::TokioIo;
    use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
    use pumice_proto::v1::{
        GetSandboxRequest, ListPtySessionsRequest, NetworkConfig, PtyConfig, PtySessionState,
        RunCommandRequest, SecretPlaceholderConfig, run_command_event, run_interactive_request,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    use pumice_proto::wire::{
        CopyAck, CopyDirection, CopyDone, CopyStart, ErrorCode, ErrorPayload, ExecExit,
        ExecExitStatus, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE, Frame, MsgType,
    };
    use pumice_proxy::{PrivateIpPolicy, ProxyLimits, SystemResolver};
    use tempfile::{NamedTempFile, TempDir};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::Code;
    use tonic::transport::{Channel, Endpoint, Uri};
    use tower::service_fn;

    use super::*;
    use crate::config::{CliArgs, DaemonConfig};
    use crate::console_client::ConsoleClient;
    use crate::proxy_manager::{DEFAULT_PROXY_BIND_ADDR, ProxyManager};
    use crate::server::DaemonServer;

    fn make_config(tmp: &TempDir) -> DaemonConfig {
        let sock = tmp.path().join("run").join("pumiced.sock");
        let state = tmp.path().join("state");
        let assets = tmp.path().join("assets");
        let cli = CliArgs::parse_from([
            "pumiced",
            "--socket",
            sock.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--assets-dir",
            assets.to_str().unwrap(),
            "--spare-pool-size",
            "0",
            "--disable-prewarm",
        ]);
        DaemonConfig::from_cli(cli)
    }

    async fn connect_channel(sock: &Path) -> Channel {
        let sock_path = sock.to_path_buf();
        Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let p = sock_path.clone();
                async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(p).await?)) }
            }))
            .await
            .unwrap()
    }

    async fn read_wire_frame(conn: &mut UnixStream, buf: &mut Vec<u8>) -> Option<Frame> {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((frame, consumed)) = Frame::decode_stream(buf).unwrap() {
                buf.drain(..consumed);
                return Some(frame);
            }
            let n = conn.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn write_wire_frame(conn: &mut UnixStream, frame: Frame) {
        conn.write_all(&frame.encode().unwrap()).await.unwrap();
    }

    async fn read_http_response(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn grpc_update_sandbox_network_and_reload_secrets_preserve_active_pty_session() {
        let tmp = TempDir::new().unwrap();
        let cfg = make_config(&tmp);
        let sock_path = cfg.socket_path.clone();

        let proxies = Arc::new(ProxyManager::with_options(
            DEFAULT_PROXY_BIND_ADDR,
            None,
            PrivateIpPolicy::AllowLoopbackOnly,
            ProxyLimits::default(),
            Arc::new(SystemResolver::default()),
        ));
        let mgr = SandboxManager::with_proxy_manager(cfg.clone(), proxies).unwrap();
        let spawned = DaemonServer::spawn_with_manager(&cfg, Arc::clone(&mgr)).unwrap();
        let mut client = SandboxServiceClient::new(connect_channel(&sock_path).await);

        let mut secret_file = NamedTempFile::new().unwrap();
        writeln!(secret_file, "sk-grpc-v1-secret").unwrap();
        let secret_path = secret_file.path().to_string_lossy().into_owned();

        // Two mock HTTP upstreams on loopback.
        let upstream_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = upstream_a.local_addr().unwrap().port();
        let task_a = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_a.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let body = format!("a:{}", String::from_utf8_lossy(&buf[..n]));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let upstream_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = upstream_b.local_addr().unwrap().port();
        let received_b = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let received_b_bg = Arc::clone(&received_b);
        let task_b = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_b.accept().await else {
                    break;
                };
                let rec = Arc::clone(&received_b_bg);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    rec.lock().await.push(req.clone());
                    let body = format!("b:{req}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Mock VirtioConsole peer supporting a long-lived named PTY session.
        let ctrl_sock = tmp.path().join("ctrl-pty.sock");
        let console_listener = UnixListener::bind(&ctrl_sock).unwrap();
        let mock_guest = tokio::spawn(async move {
            let (mut conn, _) = console_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut active_ep = 0u64;
            let mut active_req = 0u64;
            while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
                let ep = frame.header.epoch_id;
                let req_id = frame.header.req_id;
                match frame.header.msg_type {
                    MsgType::ExecStart => {
                        let _start = ExecStart::decode(&frame.payload).unwrap();
                        active_ep = ep;
                        active_req = req_id;
                        write_wire_frame(
                            &mut conn,
                            Frame::new(
                                MsgType::ExecStdout,
                                FLAG_NONE,
                                ep,
                                req_id,
                                b"pty-ready\n".to_vec(),
                            )
                            .unwrap(),
                        )
                        .await;
                    }
                    MsgType::ExecStdin => {
                        let stdin = ExecStdin::decode(&frame.payload).unwrap();
                        if !stdin.data.is_empty() {
                            let mut echoed = b"echo:".to_vec();
                            echoed.extend_from_slice(&stdin.data);
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::ExecStdout, FLAG_NONE, ep, req_id, echoed)
                                    .unwrap(),
                            )
                            .await;
                        }
                        if stdin.eof {
                            write_wire_frame(
                                &mut conn,
                                Frame::new(
                                    MsgType::ExecStdout,
                                    FLAG_EOF,
                                    active_ep,
                                    active_req,
                                    vec![],
                                )
                                .unwrap(),
                            )
                            .await;
                            write_wire_frame(
                                &mut conn,
                                Frame::new(
                                    MsgType::ExecStderr,
                                    FLAG_EOF,
                                    active_ep,
                                    active_req,
                                    vec![],
                                )
                                .unwrap(),
                            )
                            .await;
                            let exit = ExecExit {
                                exit_code: 0,
                                signal: 0,
                                status: ExecExitStatus::Exited,
                                duration_ms: 1,
                                error_message: String::new(),
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(
                                    MsgType::ExecExit,
                                    FLAG_NONE,
                                    active_ep,
                                    active_req,
                                    exit.encode().unwrap(),
                                )
                                .unwrap(),
                            )
                            .await;
                        }
                    }
                    _ => {}
                }
            }
        });

        let console = Arc::new(
            ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
                .await
                .unwrap(),
        );
        mgr.register_managed_sandbox("sb-hot-grpc".into(), String::new(), None, Some(console))
            .unwrap();
        {
            let mut guard = mgr.sandboxes.write().unwrap();
            guard
                .get_mut("sb-hot-grpc")
                .unwrap()
                .default_env
                .insert("USER_FIXED_KEY".to_string(), "keep-me".to_string());
        }

        // Start initial proxy (port_a only, no secrets yet).
        let init_net = NetworkConfig {
            enabled: true,
            allowed_hosts: vec![format!("127.0.0.1:{port_a}")],
            ..Default::default()
        };
        let init_spec = mgr
            .proxies()
            .validate_config(&init_net, None)
            .unwrap()
            .unwrap();
        let init_reg = mgr
            .proxies()
            .register("sb-hot-grpc", init_spec)
            .await
            .unwrap();
        mgr.attach_proxy_registration("sb-hot-grpc", init_reg)
            .unwrap();

        // Start an active interactive PTY session -> sandbox transitions to Running.
        let (in_tx, in_rx) = mpsc::channel(16);
        in_tx
            .send(RunInteractiveRequest {
                input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                    sandbox_id: "sb-hot-grpc".into(),
                    argv: vec!["/bin/sh".into()],
                    pty: Some(PtyConfig {
                        enabled: true,
                        rows: 24,
                        cols: 80,
                        session_id: "dev".into(),
                        detach_on_disconnect: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let mut pty_out = client
            .run_interactive(ReceiverStream::new(in_rx))
            .await
            .unwrap()
            .into_inner();
        let first_ev = pty_out.next().await.unwrap().unwrap();
        assert!(matches!(
            first_ev.event,
            Some(run_command_event::Event::Stdout(ref b)) if b == b"pty-ready\n"
        ));

        // 1. Hot-update network while sandbox is Running with active PTY: allow port_b + add API_KEY.
        let update_resp = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-hot-grpc".into(),
                network: Some(NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec![
                        format!("127.0.0.1:{port_a}"),
                        format!("127.0.0.1:{port_b}"),
                    ],
                    secrets: vec![SecretPlaceholderConfig {
                        name: "API_KEY".into(),
                        allowed_hosts: vec!["127.0.0.1".into()],
                        host_file_path: secret_path.clone(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            })
            .await
            .unwrap()
            .into_inner();
        let net_info = update_resp.network.unwrap();
        let placeholder = net_info.secret_placeholders.get("API_KEY").unwrap().clone();
        assert!(placeholder.starts_with("pumice_secret_"));
        assert_ne!(placeholder, "sk-grpc-v1-secret");
        let proxy_addr: SocketAddr = net_info
            .proxy_url
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap();

        // Traffic to port_b now works and injects v1 secret!
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(
            format!(
                "GET http://127.0.0.1:{port_b}/v1 HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let r1 = read_http_response(&mut c1).await;
        assert!(r1.starts_with("HTTP/1.1 200"), "got: {r1}");
        assert!(!r1.contains("sk-grpc-v1-secret"));
        assert!(r1.contains(&placeholder));

        // 2. Rotate secret on host and call ReloadSecrets while PTY is STILL active!
        std::fs::write(secret_file.path(), "sk-grpc-v2-rotated\n").unwrap();
        let reload_resp = client
            .reload_secrets(ReloadSecretsRequest {
                sandbox_id: "sb-hot-grpc".into(),
                secrets: vec![],
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            reload_resp.reloaded_secret_names,
            vec!["API_KEY".to_string()]
        );
        assert_eq!(
            reload_resp
                .network
                .as_ref()
                .unwrap()
                .secret_placeholders
                .get("API_KEY"),
            Some(&placeholder)
        );

        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(
            format!(
                "GET http://127.0.0.1:{port_b}/v2 HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let r2 = read_http_response(&mut c2).await;
        assert!(r2.starts_with("HTTP/1.1 200"), "got: {r2}");
        assert!(!r2.contains("sk-grpc-v2-rotated"));
        assert!(r2.contains(&placeholder));
        {
            let recs = received_b.lock().await;
            assert!(recs[0].contains("sk-grpc-v1-secret"));
            assert!(recs[1].contains("sk-grpc-v2-rotated"));
        }

        // 3. Verify invalid inputs & user env collision are rejected without dropping PTY or proxy!
        let err_bad = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-hot-grpc".into(),
                network: Some(NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec!["*".into()],
                    ..Default::default()
                }),
            })
            .await
            .unwrap_err();
        assert_eq!(err_bad.code(), Code::InvalidArgument);

        let err_collision = client
            .reload_secrets(ReloadSecretsRequest {
                sandbox_id: "sb-hot-grpc".into(),
                secrets: vec![SecretPlaceholderConfig {
                    name: "USER_FIXED_KEY".into(),
                    allowed_hosts: vec!["127.0.0.1".into()],
                    host_file_path: secret_path.clone(),
                    ..Default::default()
                }],
            })
            .await
            .unwrap_err();
        assert_eq!(err_collision.code(), Code::InvalidArgument);

        // 4. Verify the active PTY session was NEVER dropped and still echoes stdin!
        let sessions = client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: "sb-hot-grpc".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions;
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].state, PtySessionState::Attached as i32);

        in_tx
            .send(RunInteractiveRequest {
                input: Some(run_interactive_request::Input::Stdin(b"ping\n".to_vec())),
            })
            .await
            .unwrap();
        let echo_ev = pty_out.next().await.unwrap().unwrap();
        assert!(matches!(
            echo_ev.event,
            Some(run_command_event::Event::Stdout(ref b)) if b == b"echo:ping\n"
        ));

        // 5. Disable network while PTY is active -> proxy revokes, PTY still closes cleanly on EOF.
        let disabled_resp = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-hot-grpc".into(),
                network: Some(NetworkConfig {
                    enabled: false,
                    ..Default::default()
                }),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(disabled_resp.network.is_none());
        let sb_after = client
            .get_sandbox(GetSandboxRequest {
                sandbox_id: "sb-hot-grpc".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();
        assert!(sb_after.network.is_none());

        let reload_after_disable = client
            .reload_secrets(ReloadSecretsRequest {
                sandbox_id: "sb-hot-grpc".into(),
                secrets: vec![],
            })
            .await
            .unwrap_err();
        assert_eq!(reload_after_disable.code(), Code::FailedPrecondition);

        in_tx
            .send(RunInteractiveRequest {
                input: Some(run_interactive_request::Input::StdinEof(true)),
            })
            .await
            .unwrap();
        let mut saw_exit = false;
        while let Some(ev) = pty_out.next().await {
            if let Some(run_command_event::Event::Exit(exit)) = ev.unwrap().event {
                assert_eq!(exit.exit_code, 0);
                saw_exit = true;
                break;
            }
        }
        assert!(saw_exit, "PTY session should exit cleanly after EOF");

        // Error cases: empty sandbox_id, missing network, unknown sandbox_id.
        assert_eq!(
            client
                .update_sandbox_network(UpdateSandboxNetworkRequest {
                    sandbox_id: String::new(),
                    network: Some(NetworkConfig::default()),
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            client
                .update_sandbox_network(UpdateSandboxNetworkRequest {
                    sandbox_id: "sb-hot-grpc".into(),
                    network: None,
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            client
                .update_sandbox_network(UpdateSandboxNetworkRequest {
                    sandbox_id: "sb-missing".into(),
                    network: Some(NetworkConfig::default()),
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            client
                .reload_secrets(ReloadSecretsRequest {
                    sandbox_id: "sb-missing".into(),
                    secrets: vec![],
                })
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );

        mock_guest.abort();
        task_a.abort();
        task_b.abort();
        let _ = spawned.shutdown_tx.send(());
        spawned.task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn grpc_update_sandbox_network_mitm_toggle_and_ca_install_failure_rollback() {
        let tmp = TempDir::new().unwrap();
        let cfg = make_config(&tmp);
        let sock_path = cfg.socket_path.clone();

        let proxies = Arc::new(ProxyManager::with_options(
            DEFAULT_PROXY_BIND_ADDR,
            None,
            PrivateIpPolicy::AllowLoopbackOnly,
            ProxyLimits::default(),
            Arc::new(SystemResolver::default()),
        ));
        let mgr = SandboxManager::with_proxy_manager(cfg.clone(), proxies).unwrap();
        let spawned = DaemonServer::spawn_with_manager(&cfg, Arc::clone(&mgr)).unwrap();
        let mut client = SandboxServiceClient::new(connect_channel(&sock_path).await);

        let fail_ca_copy = Arc::new(AtomicBool::new(false));
        let fail_flag = Arc::clone(&fail_ca_copy);
        let installed_cas = Arc::new(tokio::sync::Mutex::new(Vec::<(String, Vec<u8>)>::new()));
        let installed_bg = Arc::clone(&installed_cas);

        let ctrl_sock = tmp.path().join("ctrl-mitm.sock");
        let console_listener = UnixListener::bind(&ctrl_sock).unwrap();
        let mock_guest = tokio::spawn(async move {
            let (mut conn, _) = console_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
                let ep = frame.header.epoch_id;
                let req_id = frame.header.req_id;
                if frame.header.msg_type == MsgType::CopyStart {
                    let start = CopyStart::decode(&frame.payload).unwrap();
                    if start.direction == CopyDirection::HostToGuest {
                        if fail_flag.load(Ordering::SeqCst) {
                            let err = ErrorPayload {
                                code: ErrorCode::IoError,
                                message: "simulated guest disk full".into(),
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(
                                    MsgType::Error,
                                    FLAG_NONE,
                                    ep,
                                    req_id,
                                    err.encode().unwrap(),
                                )
                                .unwrap(),
                            )
                            .await;
                            continue;
                        }
                        let ack = CopyAck {
                            initial_credit: 65_536,
                            accepted_size: start.total_bytes,
                            mode: start.mode,
                        };
                        write_wire_frame(
                            &mut conn,
                            Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                .unwrap(),
                        )
                        .await;
                        let mut data = Vec::new();
                        while let Some(chunk) = read_wire_frame(&mut conn, &mut buf).await {
                            data.extend_from_slice(&chunk.payload);
                            if chunk.header.is_eof() {
                                break;
                            }
                        }
                        let total = u64::try_from(data.len()).unwrap();
                        installed_bg.lock().await.push((start.guest_path, data));
                        let done = CopyDone {
                            bytes_transferred: total,
                            files_transferred: 1,
                        };
                        write_wire_frame(
                            &mut conn,
                            Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode())
                                .unwrap(),
                        )
                        .await;
                    }
                }
            }
        });

        let console = Arc::new(
            ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
                .await
                .unwrap(),
        );
        mgr.register_managed_sandbox("sb-mitm-grpc".into(), String::new(), None, Some(console))
            .unwrap();

        // 1. Disabled -> MITM with simulated install failure rolls back cleanly (no leaked proxy).
        fail_ca_copy.store(true, Ordering::SeqCst);
        let mitm_req = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["api.openai.com:443".into()],
            enable_mitm: true,
            mitm_hosts: vec!["api.openai.com:443".into()],
            ..Default::default()
        };
        let err_fail = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-mitm-grpc".into(),
                network: Some(mitm_req.clone()),
            })
            .await
            .unwrap_err();
        assert_ne!(err_fail.code(), Code::Ok);
        assert_eq!(mgr.proxies().active_count(), 0);
        assert!(!mgr.proxies().is_registered("sb-mitm-grpc"));

        // 2. Now allow install to succeed: false/disabled -> true installs valid PEM & CA env vars.
        fail_ca_copy.store(false, Ordering::SeqCst);
        let resp1 = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-mitm-grpc".into(),
                network: Some(mitm_req.clone()),
            })
            .await
            .unwrap()
            .into_inner();
        let net1 = resp1.network.unwrap();
        assert!(net1.mitm_enabled);
        assert!(
            net1.mitm_ca_cert_pem
                .contains("-----BEGIN CERTIFICATE-----")
        );
        {
            let guard = mgr.sandboxes.read().unwrap();
            let entry = guard.get("sb-mitm-grpc").unwrap();
            assert_eq!(
                entry.default_env.get("SSL_CERT_FILE").map(String::as_str),
                Some("/etc/pumice/mitm-ca.pem")
            );
        }

        // 3. Disable MITM -> CA env vars removed from default_env.
        let non_mitm_req = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["api.openai.com:443".into()],
            ..Default::default()
        };
        let resp2 = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-mitm-grpc".into(),
                network: Some(non_mitm_req),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!resp2.network.unwrap().mitm_enabled);
        {
            let guard = mgr.sandboxes.read().unwrap();
            let entry = guard.get("sb-mitm-grpc").unwrap();
            assert!(!entry.default_env.contains_key("SSL_CERT_FILE"));
        }

        // 4. Re-enable MITM -> must still install the valid non-empty CA PEM!
        let resp3 = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-mitm-grpc".into(),
                network: Some(mitm_req),
            })
            .await
            .unwrap()
            .into_inner();
        let net3 = resp3.network.unwrap();
        assert!(net3.mitm_enabled);
        assert_eq!(net3.mitm_ca_cert_pem, net1.mitm_ca_cert_pem);

        {
            let cas = installed_cas.lock().await;
            assert_eq!(cas.len(), 2);
            assert_eq!(cas[0].0, "/etc/pumice/mitm-ca.pem");
            assert_eq!(cas[1].0, "/etc/pumice/mitm-ca.pem");
            assert_eq!(cas[0].1, net1.mitm_ca_cert_pem.as_bytes());
            assert_eq!(cas[1].1, net1.mitm_ca_cert_pem.as_bytes());
        }

        // 5. Fail CA install on custom path change -> state rolls back to prior MITM config.
        fail_ca_copy.store(true, Ordering::SeqCst);
        let custom_path_req = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["example.com:443".into()],
            enable_mitm: true,
            mitm_hosts: vec!["example.com:443".into()],
            mitm_ca_guest_path: "/etc/ssl/custom-pumice-ca.pem".into(),
            ..Default::default()
        };
        let _err_rollback = client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-mitm-grpc".into(),
                network: Some(custom_path_req),
            })
            .await
            .unwrap_err();
        let sb_after = client
            .get_sandbox(GetSandboxRequest {
                sandbox_id: "sb-mitm-grpc".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();
        let net_after = sb_after.network.unwrap();
        assert_eq!(
            net_after.allowed_hosts,
            vec!["api.openai.com:443".to_string()]
        );
        assert_eq!(net_after.mitm_ca_guest_path, "/etc/pumice/mitm-ca.pem");
        assert_eq!(
            mgr.proxies()
                .get_info("sb-mitm-grpc")
                .unwrap()
                .allowed_hosts,
            vec!["api.openai.com:443".to_string()]
        );

        mock_guest.abort();
        let _ = spawned.shutdown_tx.send(());
        spawned.task.await.unwrap().unwrap();
    }
}
