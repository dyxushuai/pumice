//! Reusable in-process mock `SandboxService` tonic UDS server for integration tests.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pumice_proto::v1::sandbox_service_server::{SandboxService, SandboxServiceServer};
use pumice_proto::v1::{
    CapabilityFlags, CheckpointInfo, CloneDiskRequest, CloneDiskResponse, CommandExit,
    CommandExitStatus, CopyFormat, CopyFromSandboxHeader, CopyFromSandboxRequest,
    CopyFromSandboxResponse, CopyFromSandboxTrailer, CopyToSandboxRequest, CopyToSandboxResponse,
    CreateCheckpointRequest, CreateCheckpointResponse, CreateDiskRequest, CreateDiskResponse,
    CreateSandboxRequest, CreateSandboxResponse, DeleteDiskRequest, DeleteDiskResponse,
    DeleteWorkspaceBranchRequest, DeleteWorkspaceBranchResponse, DiffWorkspaceRequest,
    DiffWorkspaceResponse, ForkSandboxRequest, ForkSandboxResponse, ForkWorkspaceBranchRequest,
    ForkWorkspaceBranchResponse, GetCapabilitiesRequest, GetCapabilitiesResponse, GetDiskRequest,
    GetDiskResponse, GetSandboxRequest, GetSandboxResponse, ListCheckpointsRequest,
    ListCheckpointsResponse, ListDisksRequest, ListDisksResponse, ListSandboxesRequest,
    ListSandboxesResponse, ListWorkspaceBranchesRequest, ListWorkspaceBranchesResponse,
    MergeBackWorkspaceRequest, MergeBackWorkspaceResponse, RemoveCheckpointRequest,
    RemoveCheckpointResponse, RemoveSandboxRequest, RemoveSandboxResponse, RollbackDiskRequest,
    RollbackDiskResponse, RollbackSandboxRequest, RollbackSandboxResponse, RunCommandEvent,
    RunCommandRequest, RunInteractiveRequest, SandboxInfo, SandboxNetworkInfo, SandboxState,
    SandboxWorkspaceInfo, SnapshotDiskRequest, SnapshotDiskResponse, SnapshotWorkspaceRequest,
    SnapshotWorkspaceResponse, SyncWorkspaceFromSandboxRequest, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxRequest, SyncWorkspaceToSandboxResponse, copy_from_sandbox_response,
    copy_to_sandbox_request, run_command_event,
};
use tempfile::TempDir;
use tokio::net::UnixListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

#[derive(Debug, Clone)]
pub struct StoredEntry {
    pub format: CopyFormat,
    pub mode: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct SandboxRecord {
    info: SandboxInfo,
    files: HashMap<String, StoredEntry>,
}

#[derive(Debug, Clone)]
struct CheckpointRecord {
    info: CheckpointInfo,
    files: HashMap<String, StoredEntry>,
}

#[derive(Debug, Default)]
struct MockDb {
    sandboxes: HashMap<String, SandboxRecord>,
    checkpoints: HashMap<String, CheckpointRecord>,
    next_sandbox_id: u64,
    next_checkpoint_id: u64,
}

#[derive(Debug, Default)]
pub struct MockState {
    db: Mutex<MockDb>,
    pub active_runs: AtomicUsize,
    pub cancelled_runs: AtomicUsize,
    pub run_started_notify: Notify,
    pub run_cancelled_notify: Notify,
    pub last_run_env: Mutex<HashMap<String, String>>,
    pub last_run_cwd: Mutex<String>,
    pub total_rpcs: AtomicU64,
}

impl MockState {
    pub async fn wait_for_cancelled(&self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.cancelled_runs.load(Ordering::SeqCst) == 0 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for mock server to observe gRPC stream cancellation"
            );
            let _ = tokio::time::timeout(
                Duration::from_millis(50),
                self.run_cancelled_notify.notified(),
            )
            .await;
        }
    }

    pub async fn wait_for_active_run(&self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.active_runs.load(Ordering::SeqCst) == 0 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for mock server to observe active RunCommand"
            );
            let _ = tokio::time::timeout(
                Duration::from_millis(50),
                self.run_started_notify.notified(),
            )
            .await;
        }
    }
}

pub struct MockServer {
    _dir: TempDir,
    pub socket_path: PathBuf,
    pub state: Arc<MockState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockServer {
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().expect("create tempdir for mock UDS");
        let socket_path = dir.path().join("pumiced.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind mock UDS listener");
        let incoming = UnixListenerStream::new(listener);

        let state = Arc::new(MockState::default());
        let service = MockSandboxService {
            state: Arc::clone(&state),
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(SandboxServiceServer::new(service))
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        // Give the server task a brief tick to begin accepting connections.
        tokio::task::yield_now().await;

        Self {
            _dir: dir,
            socket_path,
            state,
            shutdown_tx: Some(shutdown_tx),
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct MockSandboxService {
    state: Arc<MockState>,
}

type RunStream = Pin<Box<dyn Stream<Item = Result<RunCommandEvent, Status>> + Send + 'static>>;
type CopyFromStream =
    Pin<Box<dyn Stream<Item = Result<CopyFromSandboxResponse, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl SandboxService for MockSandboxService {
    type RunCommandStream = RunStream;
    type CopyFromSandboxStream = CopyFromStream;
    type RunInteractiveStream = RunStream;

    async fn get_capabilities(
        &self,
        _request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        Ok(Response::new(GetCapabilitiesResponse {
            daemon_version: "0.1.0-mock".to_string(),
            wire_protocol_version: 1,
            api_version: "pumice.v1".to_string(),
            host_arch: std::env::consts::ARCH.to_string(),
            kvm_available: true,
            asset_version: "test-assets-v1".to_string(),
            assets_ready: true,
            default_vcpu_count: 1,
            default_mem_size_mib: 256,
            default_command_timeout_ms: 60_000,
            capabilities: Some(CapabilityFlags {
                warm_base_fork: true,
                in_place_rollback: true,
                virtio_console_shm: true,
                pure_ram_overlay: true,
                file_copy: true,
                mcp_server: true,
                user_space_network: true,
                interactive_pty: false,
                workspace_cow: true,
            }),
        }))
    }

    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        db.next_sandbox_id += 1;
        let id = format!("sb-{}", db.next_sandbox_id);
        let info = SandboxInfo {
            id: id.clone(),
            name: req.name,
            state: SandboxState::Ready as i32,
            parent_checkpoint_id: String::new(),
            epoch_id: 0,
            vcpu_count: if req.vcpu_count == 0 {
                1
            } else {
                req.vcpu_count
            },
            mem_size_mib: if req.mem_size_mib == 0 {
                256
            } else {
                req.mem_size_mib
            },
            created_at_unix_ms: 1_700_000_000_000,
            labels: req.labels,
            vmm_pid: 4242,
            exit_reason: String::new(),
            serial_log_tail: String::new(),
            rollback_count: 0,
            last_rollback_us: 0,
            network: req.network.and_then(|n| {
                n.enabled.then(|| SandboxNetworkInfo {
                    enabled: true,
                    proxy_url: format!("http://127.0.0.1:{}", 30000 + db.next_sandbox_id),
                    allowed_hosts: n.allowed_hosts,
                    secret_names: n.secrets.iter().map(|s| s.name.clone()).collect(),
                    secret_placeholders: n
                        .secrets
                        .iter()
                        .map(|s| {
                            let tok = if s.placeholder.is_empty() {
                                format!("pumice_secret_mock_{}", s.name)
                            } else {
                                s.placeholder.clone()
                            };
                            (s.name.clone(), tok)
                        })
                        .collect(),
                    deny_connect: n.deny_connect,
                    ..Default::default()
                })
            }),
            workspace: req.workspace.and_then(|w| {
                (!w.branch.is_empty() || !w.host_repo_path.is_empty()).then(|| {
                    SandboxWorkspaceInfo {
                        branch: if w.branch.is_empty() {
                            format!("ws-{id}")
                        } else {
                            w.branch
                        },
                        mount_path: if w.mount_path.is_empty() {
                            "/workspace".to_string()
                        } else {
                            w.mount_path
                        },
                        base_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        head_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        tree_id: "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string(),
                        host_repo_path: w.host_repo_path,
                    }
                })
            }),
            ..Default::default()
        };
        db.sandboxes.insert(
            id,
            SandboxRecord {
                info: info.clone(),
                files: HashMap::new(),
            },
        );
        Ok(Response::new(CreateSandboxResponse {
            sandbox: Some(info),
            boot_us: 12_500,
        }))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let id = request.into_inner().sandbox_id;
        let db = self.state.db.lock().unwrap();
        let rec = db
            .sandboxes
            .get(&id)
            .ok_or_else(|| Status::not_found(format!("sandbox {id} not found")))?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(rec.info.clone()),
        }))
    }

    async fn list_sandboxes(
        &self,
        request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let db = self.state.db.lock().unwrap();
        let mut sandboxes: Vec<SandboxInfo> = db
            .sandboxes
            .values()
            .map(|r| r.info.clone())
            .filter(|sb| req.states.is_empty() || req.states.contains(&sb.state))
            .filter(|sb| {
                req.parent_checkpoint_id.is_empty()
                    || sb.parent_checkpoint_id == req.parent_checkpoint_id
            })
            .filter(|sb| {
                req.label_selector
                    .iter()
                    .all(|(k, v)| sb.labels.get(k) == Some(v))
            })
            .collect();
        sandboxes.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Response::new(ListSandboxesResponse { sandboxes }))
    }

    async fn remove_sandbox(
        &self,
        request: Request<RemoveSandboxRequest>,
    ) -> Result<Response<RemoveSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let rec = db
            .sandboxes
            .remove(&req.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", req.sandbox_id)))?;
        if !rec.info.parent_checkpoint_id.is_empty()
            && let Some(cp) = db.checkpoints.get_mut(&rec.info.parent_checkpoint_id)
        {
            cp.info.ref_count = cp.info.ref_count.saturating_sub(1);
            let mut ancestor = cp.info.parent_checkpoint_id.clone();
            while !ancestor.is_empty() {
                if let Some(p) = db.checkpoints.get_mut(&ancestor) {
                    p.info.descendant_ref_count = p.info.descendant_ref_count.saturating_sub(1);
                    ancestor = p.info.parent_checkpoint_id.clone();
                } else {
                    break;
                }
            }
        }
        Ok(Response::new(RemoveSandboxResponse {
            sandbox_id: req.sandbox_id,
        }))
    }

    async fn run_command(
        &self,
        request: Request<RunCommandRequest>,
    ) -> Result<Response<Self::RunCommandStream>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();

        {
            let db = self.state.db.lock().unwrap();
            if !db.sandboxes.contains_key(&req.sandbox_id) {
                return Err(Status::not_found(format!(
                    "sandbox {} not found",
                    req.sandbox_id
                )));
            }
        }
        *self.state.last_run_env.lock().unwrap() = req.env.clone();
        *self.state.last_run_cwd.lock().unwrap() = req.cwd.clone();

        let (tx, rx) = mpsc::channel::<Result<RunCommandEvent, Status>>(32);
        let state = Arc::clone(&self.state);

        tokio::spawn(async move {
            let cmd = req.argv.first().map(String::as_str).unwrap_or("");
            match cmd {
                "echo" => {
                    let msg = format!("{}\n", req.argv[1..].join(" "));
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(msg.into_bytes())),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 4,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "stderr-and-fail" => {
                    let code: i32 = req.argv.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(
                                b"stdout line 1\n".to_vec(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Stderr(
                                b"stderr failure detail\n".to_vec(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 3,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: code,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 9,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "big-output" => {
                    let total: usize = req
                        .argv
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(80 * 1024);
                    let mut seq = 1u64;
                    let mut out = vec![b'A'; total];
                    if total >= 16 {
                        out[..8].copy_from_slice(b"HEADOUT:");
                        let start = total - 8;
                        out[start..].copy_from_slice(b":TAILOUT");
                    }
                    let mut err = vec![b'E'; total];
                    if total >= 16 {
                        err[..8].copy_from_slice(b"HEADERR:");
                        let start = total - 8;
                        err[start..].copy_from_slice(b":TAILERR");
                    }
                    for chunk in out.chunks(4096) {
                        if tx
                            .send(Ok(RunCommandEvent {
                                seq,
                                event: Some(run_command_event::Event::Stdout(chunk.to_vec())),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        seq += 1;
                    }
                    for chunk in err.chunks(4096) {
                        if tx
                            .send(Ok(RunCommandEvent {
                                seq,
                                event: Some(run_command_event::Event::Stderr(chunk.to_vec())),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        seq += 1;
                    }
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 15,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "sleep" => {
                    let ms: u64 = req
                        .argv
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(10_000);
                    state.active_runs.fetch_add(1, Ordering::SeqCst);
                    state.run_started_notify.notify_waiters();

                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(b"sleeping\n".to_vec())),
                        }))
                        .await;

                    tokio::select! {
                        () = tx.closed() => {
                            state.cancelled_runs.fetch_add(1, Ordering::SeqCst);
                            state.run_cancelled_notify.notify_waiters();
                        }
                        () = tokio::time::sleep(Duration::from_millis(ms)) => {
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 2,
                                    event: Some(run_command_event::Event::Exit(CommandExit {
                                        exit_code: 0,
                                        signal: 0,
                                        status: CommandExitStatus::Exited as i32,
                                        duration_ms: ms,
                                        error_message: String::new(),
                                    })),
                                }))
                                .await;
                        }
                    }
                    state.active_runs.fetch_sub(1, Ordering::SeqCst);
                }
                "write-file" => {
                    let path = req.argv.get(1).cloned().unwrap_or_default();
                    let body = req.argv.get(2).cloned().unwrap_or_default();
                    {
                        let mut db = state.db.lock().unwrap();
                        if let Some(sb) = db.sandboxes.get_mut(&req.sandbox_id) {
                            sb.files.insert(
                                path.clone(),
                                StoredEntry {
                                    format: CopyFormat::SingleFile,
                                    mode: 0o644,
                                    data: body.into_bytes(),
                                },
                            );
                        }
                    }
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(
                                format!("wrote {path}\n").into_bytes(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 2,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "read-file" => {
                    let path = req.argv.get(1).cloned().unwrap_or_default();
                    let found = {
                        let db = state.db.lock().unwrap();
                        db.sandboxes
                            .get(&req.sandbox_id)
                            .and_then(|sb| sb.files.get(&path))
                            .map(|e| e.data.clone())
                    };
                    match found {
                        Some(bytes) => {
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 1,
                                    event: Some(run_command_event::Event::Stdout(bytes)),
                                }))
                                .await;
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 2,
                                    event: Some(run_command_event::Event::Exit(CommandExit {
                                        exit_code: 0,
                                        signal: 0,
                                        status: CommandExitStatus::Exited as i32,
                                        duration_ms: 1,
                                        error_message: String::new(),
                                    })),
                                }))
                                .await;
                        }
                        None => {
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 1,
                                    event: Some(run_command_event::Event::Stderr(
                                        format!("missing {path}\n").into_bytes(),
                                    )),
                                }))
                                .await;
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 2,
                                    event: Some(run_command_event::Event::Exit(CommandExit {
                                        exit_code: 1,
                                        signal: 0,
                                        status: CommandExitStatus::Exited as i32,
                                        duration_ms: 1,
                                        error_message: String::new(),
                                    })),
                                }))
                                .await;
                        }
                    }
                }
                _ => {
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(
                                format!("ran: {}\n", req.argv.join(" ")).into_bytes(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 3,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn copy_to_sandbox(
        &self,
        request: Request<Streaming<CopyToSandboxRequest>>,
    ) -> Result<Response<CopyToSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let mut stream = request.into_inner();
        let mut header = None;
        let mut data = Vec::new();

        while let Some(msg) = stream.next().await {
            let msg = msg?;
            match msg.payload {
                Some(copy_to_sandbox_request::Payload::Header(h)) => {
                    header = Some(h);
                }
                Some(copy_to_sandbox_request::Payload::Chunk(c)) => {
                    data.extend_from_slice(&c);
                }
                None => {}
            }
        }

        let hdr = header.ok_or_else(|| Status::invalid_argument("missing CopyToSandbox header"))?;
        let format = CopyFormat::try_from(hdr.format).unwrap_or(CopyFormat::SingleFile);
        let bytes_transferred = u64::try_from(data.len()).unwrap_or(u64::MAX);

        let mut db = self.state.db.lock().unwrap();
        let sb = db
            .sandboxes
            .get_mut(&hdr.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", hdr.sandbox_id)))?;

        sb.files.insert(
            hdr.guest_path,
            StoredEntry {
                format,
                mode: hdr.mode,
                data,
            },
        );

        Ok(Response::new(CopyToSandboxResponse {
            bytes_transferred,
            files_transferred: 1,
        }))
    }

    async fn copy_from_sandbox(
        &self,
        request: Request<CopyFromSandboxRequest>,
    ) -> Result<Response<Self::CopyFromSandboxStream>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let entry = {
            let db = self.state.db.lock().unwrap();
            let sb = db.sandboxes.get(&req.sandbox_id).ok_or_else(|| {
                Status::not_found(format!("sandbox {} not found", req.sandbox_id))
            })?;
            sb.files.get(&req.guest_path).cloned().ok_or_else(|| {
                Status::not_found(format!("guest path {} not found", req.guest_path))
            })?
        };

        let (tx, rx) = mpsc::channel::<Result<CopyFromSandboxResponse, Status>>(16);
        tokio::spawn(async move {
            let total_bytes = u64::try_from(entry.data.len()).unwrap_or(u64::MAX);
            let _ = tx
                .send(Ok(CopyFromSandboxResponse {
                    payload: Some(copy_from_sandbox_response::Payload::Header(
                        CopyFromSandboxHeader {
                            format: entry.format as i32,
                            total_bytes,
                            mode: entry.mode,
                        },
                    )),
                }))
                .await;
            for chunk in entry.data.chunks(4096) {
                if tx
                    .send(Ok(CopyFromSandboxResponse {
                        payload: Some(copy_from_sandbox_response::Payload::Chunk(chunk.to_vec())),
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            let _ = tx
                .send(Ok(CopyFromSandboxResponse {
                    payload: Some(copy_from_sandbox_response::Payload::Trailer(
                        CopyFromSandboxTrailer {
                            bytes_transferred: total_bytes,
                            files_transferred: 1,
                        },
                    )),
                }))
                .await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn create_checkpoint(
        &self,
        request: Request<CreateCheckpointRequest>,
    ) -> Result<Response<CreateCheckpointResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let sb =
            db.sandboxes.get(&req.sandbox_id).cloned().ok_or_else(|| {
                Status::not_found(format!("sandbox {} not found", req.sandbox_id))
            })?;
        db.next_checkpoint_id += 1;
        let id = format!("ckpt-{}", db.next_checkpoint_id);
        let parent_checkpoint_id = sb.info.parent_checkpoint_id.clone();
        let depth = if !parent_checkpoint_id.is_empty() {
            if let Some(parent) = db.checkpoints.get_mut(&parent_checkpoint_id) {
                parent.info.child_count += 1;
                parent.info.depth + 1
            } else {
                0
            }
        } else {
            0
        };
        let info = CheckpointInfo {
            id: id.clone(),
            name: req.name,
            source_sandbox_id: req.sandbox_id,
            vcpu_count: sb.info.vcpu_count,
            mem_size_mib: sb.info.mem_size_mib,
            memory_file_bytes: u64::from(sb.info.mem_size_mib) * 1024 * 1024,
            created_at_unix_ms: 1_700_000_001_000 + db.next_checkpoint_id,
            ref_count: 0,
            labels: req.labels,
            asset_version: "test-assets-v1".to_string(),
            parent_checkpoint_id,
            depth,
            child_count: 0,
            descendant_ref_count: 0,
        };
        db.checkpoints.insert(
            id,
            CheckpointRecord {
                info: info.clone(),
                files: sb.files,
            },
        );
        Ok(Response::new(CreateCheckpointResponse {
            checkpoint: Some(info),
            checkpoint_us: 45_000,
        }))
    }

    async fn list_checkpoints(
        &self,
        request: Request<ListCheckpointsRequest>,
    ) -> Result<Response<ListCheckpointsResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let db = self.state.db.lock().unwrap();

        let subtree: Option<std::collections::HashSet<String>> =
            if !req.ancestor_checkpoint_id.is_empty() {
                let mut set = std::collections::HashSet::new();
                if db.checkpoints.contains_key(&req.ancestor_checkpoint_id) {
                    set.insert(req.ancestor_checkpoint_id.clone());
                    let mut changed = true;
                    while changed {
                        changed = false;
                        for r in db.checkpoints.values() {
                            if set.contains(&r.info.parent_checkpoint_id)
                                && set.insert(r.info.id.clone())
                            {
                                changed = true;
                            }
                        }
                    }
                }
                Some(set)
            } else {
                None
            };

        let mut checkpoints: Vec<CheckpointInfo> = db
            .checkpoints
            .values()
            .map(|r| r.info.clone())
            .filter(|cp| {
                let labels_ok = req
                    .label_selector
                    .iter()
                    .all(|(k, v)| cp.labels.get(k) == Some(v));
                let parent_ok = req.parent_checkpoint_id.is_empty()
                    || cp.parent_checkpoint_id == req.parent_checkpoint_id;
                let ancestor_ok = subtree.as_ref().is_none_or(|s| s.contains(&cp.id));
                labels_ok && parent_ok && ancestor_ok
            })
            .collect();
        checkpoints.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
        Ok(Response::new(ListCheckpointsResponse { checkpoints }))
    }

    async fn remove_checkpoint(
        &self,
        request: Request<RemoveCheckpointRequest>,
    ) -> Result<Response<RemoveCheckpointResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let cp = db.checkpoints.get(&req.checkpoint_id).ok_or_else(|| {
            Status::not_found(format!("checkpoint {} not found", req.checkpoint_id))
        })?;
        if cp.info.ref_count > 0 {
            return Err(Status::failed_precondition(format!(
                "checkpoint {} still referenced by {} active fork(s)",
                req.checkpoint_id, cp.info.ref_count
            )));
        }
        let parent_id = cp.info.parent_checkpoint_id.clone();

        let removed_ids = if req.recursive {
            let mut order = Vec::new();
            let mut queue = std::collections::VecDeque::from([req.checkpoint_id.clone()]);
            let mut seen = std::collections::HashSet::from([req.checkpoint_id.clone()]);
            while let Some(cur) = queue.pop_front() {
                order.push(cur.clone());
                let mut kids: Vec<String> = db
                    .checkpoints
                    .values()
                    .filter(|r| r.info.parent_checkpoint_id == cur)
                    .map(|r| r.info.id.clone())
                    .collect();
                kids.sort();
                for kid in kids {
                    if seen.insert(kid.clone()) {
                        queue.push_back(kid);
                    }
                }
            }
            order.reverse();
            for id in &order {
                if let Some(rec) = db.checkpoints.get(id)
                    && rec.info.ref_count > 0
                {
                    return Err(Status::failed_precondition(format!(
                        "checkpoint {} subtree still referenced by active fork(s)",
                        req.checkpoint_id
                    )));
                }
            }
            for id in &order {
                db.checkpoints.remove(id);
            }
            order
        } else {
            if cp.info.child_count > 0 {
                return Err(Status::failed_precondition(format!(
                    "checkpoint {} has {} child checkpoint(s)",
                    req.checkpoint_id, cp.info.child_count
                )));
            }
            db.checkpoints.remove(&req.checkpoint_id);
            vec![req.checkpoint_id.clone()]
        };

        if !parent_id.is_empty()
            && let Some(parent) = db.checkpoints.get_mut(&parent_id)
        {
            parent.info.child_count = parent.info.child_count.saturating_sub(1);
        }

        Ok(Response::new(RemoveCheckpointResponse {
            checkpoint_id: req.checkpoint_id,
            removed_checkpoint_ids: removed_ids,
        }))
    }

    async fn fork_sandbox(
        &self,
        request: Request<ForkSandboxRequest>,
    ) -> Result<Response<ForkSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let (vcpu_count, mem_size_mib, files, mut ancestor) = {
            let cp = db.checkpoints.get_mut(&req.checkpoint_id).ok_or_else(|| {
                Status::not_found(format!("checkpoint {} not found", req.checkpoint_id))
            })?;
            cp.info.ref_count += 1;
            (
                cp.info.vcpu_count,
                cp.info.mem_size_mib,
                cp.files.clone(),
                cp.info.parent_checkpoint_id.clone(),
            )
        };
        while !ancestor.is_empty() {
            if let Some(p) = db.checkpoints.get_mut(&ancestor) {
                p.info.descendant_ref_count += 1;
                ancestor = p.info.parent_checkpoint_id.clone();
            } else {
                break;
            }
        }
        db.next_sandbox_id += 1;
        let id = format!("sb-{}", db.next_sandbox_id);
        let info = SandboxInfo {
            id: id.clone(),
            name: req.name,
            state: SandboxState::Ready as i32,
            parent_checkpoint_id: req.checkpoint_id,
            epoch_id: 1,
            vcpu_count,
            mem_size_mib,
            created_at_unix_ms: 1_700_000_002_000,
            labels: req.labels,
            vmm_pid: 5151,
            exit_reason: String::new(),
            serial_log_tail: String::new(),
            rollback_count: 0,
            last_rollback_us: 0,
            network: req.network.and_then(|n| {
                n.enabled.then(|| SandboxNetworkInfo {
                    enabled: true,
                    proxy_url: format!("http://127.0.0.1:{}", 30000 + db.next_sandbox_id),
                    allowed_hosts: n.allowed_hosts,
                    secret_names: n.secrets.iter().map(|s| s.name.clone()).collect(),
                    secret_placeholders: n
                        .secrets
                        .iter()
                        .map(|s| {
                            let tok = if s.placeholder.is_empty() {
                                format!("pumice_secret_mock_{}", s.name)
                            } else {
                                s.placeholder.clone()
                            };
                            (s.name.clone(), tok)
                        })
                        .collect(),
                    deny_connect: n.deny_connect,
                    ..Default::default()
                })
            }),
            workspace: req.workspace.and_then(|w| {
                (!w.branch.is_empty() || !w.host_repo_path.is_empty()).then(|| {
                    SandboxWorkspaceInfo {
                        branch: if w.branch.is_empty() {
                            format!("ws-{id}")
                        } else {
                            w.branch
                        },
                        mount_path: if w.mount_path.is_empty() {
                            "/workspace".to_string()
                        } else {
                            w.mount_path
                        },
                        base_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        head_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        tree_id: "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string(),
                        host_repo_path: w.host_repo_path,
                    }
                })
            }),
            ..Default::default()
        };
        db.sandboxes.insert(
            id,
            SandboxRecord {
                info: info.clone(),
                files,
            },
        );
        Ok(Response::new(ForkSandboxResponse {
            sandbox: Some(info),
            fork_us: 8_200,
        }))
    }

    async fn rollback_sandbox(
        &self,
        request: Request<RollbackSandboxRequest>,
    ) -> Result<Response<RollbackSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let parent_ckpt = db
            .sandboxes
            .get(&req.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", req.sandbox_id)))?
            .info
            .parent_checkpoint_id
            .clone();
        if parent_ckpt.is_empty() {
            return Err(Status::failed_precondition(
                "cannot rollback a cold-booted sandbox without a parent checkpoint",
            ));
        }
        let baseline_files = db
            .checkpoints
            .get(&parent_ckpt)
            .ok_or_else(|| Status::not_found(format!("parent checkpoint {parent_ckpt} not found")))?
            .files
            .clone();
        let sb = db.sandboxes.get_mut(&req.sandbox_id).unwrap();
        sb.files = baseline_files;
        sb.info.epoch_id += 1;
        sb.info.rollback_count += 1;
        sb.info.last_rollback_us = 350;
        let epoch_id = sb.info.epoch_id;
        let info = sb.info.clone();
        Ok(Response::new(RollbackSandboxResponse {
            sandbox: Some(info),
            epoch_id,
            dirty_pages_discarded: 128,
            rollback_us: 350,
        }))
    }

    async fn snapshot_workspace(
        &self,
        _request: Request<SnapshotWorkspaceRequest>,
    ) -> Result<Response<SnapshotWorkspaceResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn list_workspace_branches(
        &self,
        _request: Request<ListWorkspaceBranchesRequest>,
    ) -> Result<Response<ListWorkspaceBranchesResponse>, Status> {
        Ok(Response::new(ListWorkspaceBranchesResponse {
            branches: Vec::new(),
        }))
    }

    async fn fork_workspace_branch(
        &self,
        _request: Request<ForkWorkspaceBranchRequest>,
    ) -> Result<Response<ForkWorkspaceBranchResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn delete_workspace_branch(
        &self,
        _request: Request<DeleteWorkspaceBranchRequest>,
    ) -> Result<Response<DeleteWorkspaceBranchResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn diff_workspace(
        &self,
        _request: Request<DiffWorkspaceRequest>,
    ) -> Result<Response<DiffWorkspaceResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn sync_workspace_to_sandbox(
        &self,
        _request: Request<SyncWorkspaceToSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceToSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn sync_workspace_from_sandbox(
        &self,
        _request: Request<SyncWorkspaceFromSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceFromSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn merge_back_workspace(
        &self,
        _request: Request<MergeBackWorkspaceRequest>,
    ) -> Result<Response<MergeBackWorkspaceResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn run_interactive(
        &self,
        _request: Request<tonic::Streaming<RunInteractiveRequest>>,
    ) -> Result<Response<Self::RunInteractiveStream>, Status> {
        Err(Status::unimplemented("mock server does not emulate PTY"))
    }

    async fn create_disk(
        &self,
        _request: Request<CreateDiskRequest>,
    ) -> Result<Response<CreateDiskResponse>, Status> {
        Err(Status::unimplemented("mock server does not emulate disks"))
    }

    async fn get_disk(
        &self,
        _request: Request<GetDiskRequest>,
    ) -> Result<Response<GetDiskResponse>, Status> {
        Err(Status::unimplemented("mock server does not emulate disks"))
    }

    async fn list_disks(
        &self,
        _request: Request<ListDisksRequest>,
    ) -> Result<Response<ListDisksResponse>, Status> {
        Err(Status::unimplemented("mock server does not emulate disks"))
    }

    async fn delete_disk(
        &self,
        _request: Request<DeleteDiskRequest>,
    ) -> Result<Response<DeleteDiskResponse>, Status> {
        Err(Status::unimplemented("mock server does not emulate disks"))
    }

    async fn snapshot_disk(
        &self,
        _request: Request<SnapshotDiskRequest>,
    ) -> Result<Response<SnapshotDiskResponse>, Status> {
        Err(Status::unimplemented("mock server does not emulate disks"))
    }

    async fn clone_disk(
        &self,
        _request: Request<CloneDiskRequest>,
    ) -> Result<Response<CloneDiskResponse>, Status> {
        Err(Status::unimplemented("mock server does not emulate disks"))
    }

    async fn rollback_disk(
        &self,
        _request: Request<RollbackDiskRequest>,
    ) -> Result<Response<RollbackDiskResponse>, Status> {
        Err(Status::unimplemented("mock server does not emulate disks"))
    }
}
