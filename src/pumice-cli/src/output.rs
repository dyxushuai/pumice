//! Human-readable and `--json` / NDJSON output formatting for Pumice CLI.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Write};

use anyhow::Result;
use pumice_proto::v1::{
    CapabilityFlags, CheckpointInfo, CommandExit, CommandExitStatus, CopyFormat,
    CopyToSandboxResponse, CreateCheckpointResponse, CreateSandboxResponse, ForkSandboxResponse,
    GetCapabilitiesResponse, RollbackSandboxResponse, SandboxInfo, SandboxNetworkInfo,
    SandboxState, SandboxWorkspaceInfo,
};
use serde::Serialize;

use crate::archive::CopyFromResult;

/// Print a value as pretty JSON to `stdout` followed by a newline.
pub fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

/// Print a single compact NDJSON line to `stdout` and flush immediately.
pub fn print_ndjson<T: Serialize>(value: &T) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

/// Human-readable string representation of `SandboxState`.
#[must_use]
pub fn sandbox_state_name(state: i32) -> &'static str {
    match SandboxState::try_from(state).unwrap_or(SandboxState::Unspecified) {
        SandboxState::Unspecified => "UNSPECIFIED",
        SandboxState::Starting => "STARTING",
        SandboxState::Ready => "READY",
        SandboxState::Running => "RUNNING",
        SandboxState::Checkpointing => "CHECKPOINTING",
        SandboxState::RollingBack => "ROLLING_BACK",
        SandboxState::Stopping => "STOPPING",
        SandboxState::Stopped => "STOPPED",
        SandboxState::Failed => "FAILED",
    }
}

/// Human-readable string representation of `CommandExitStatus`.
#[must_use]
pub fn exit_status_name(status: i32) -> &'static str {
    match CommandExitStatus::try_from(status).unwrap_or(CommandExitStatus::Unspecified) {
        CommandExitStatus::Unspecified => "UNSPECIFIED",
        CommandExitStatus::Exited => "EXITED",
        CommandExitStatus::Signaled => "SIGNALED",
        CommandExitStatus::Cancelled => "CANCELLED",
        CommandExitStatus::TimedOut => "TIMED_OUT",
        CommandExitStatus::SpawnError => "SPAWN_ERROR",
    }
}

/// Human-readable string representation of `CopyFormat`.
#[must_use]
pub fn copy_format_name(format: CopyFormat) -> &'static str {
    match format {
        CopyFormat::Unspecified => "UNSPECIFIED",
        CopyFormat::SingleFile => "SINGLE_FILE",
        CopyFormat::Tar => "TAR",
        CopyFormat::TarGz => "TAR_GZ",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxNetworkView {
    pub enabled: bool,
    pub proxy_url: String,
    pub allowed_hosts: Vec<String>,
    pub secret_names: Vec<String>,
    pub secret_placeholders: BTreeMap<String, String>,
    pub deny_connect: bool,
}

impl From<&SandboxNetworkInfo> for SandboxNetworkView {
    fn from(n: &SandboxNetworkInfo) -> Self {
        Self {
            enabled: n.enabled,
            proxy_url: n.proxy_url.clone(),
            allowed_hosts: n.allowed_hosts.clone(),
            secret_names: n.secret_names.clone(),
            secret_placeholders: n
                .secret_placeholders
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            deny_connect: n.deny_connect,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxWorkspaceView {
    pub branch: String,
    pub mount_path: String,
    pub base_commit: String,
    pub head_commit: String,
    pub tree_id: String,
    pub host_repo_path: String,
}

impl From<&SandboxWorkspaceInfo> for SandboxWorkspaceView {
    fn from(w: &SandboxWorkspaceInfo) -> Self {
        Self {
            branch: w.branch.clone(),
            mount_path: w.mount_path.clone(),
            base_commit: w.base_commit.clone(),
            head_commit: w.head_commit.clone(),
            tree_id: w.tree_id.clone(),
            host_repo_path: w.host_repo_path.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxView {
    pub id: String,
    pub name: String,
    pub state: &'static str,
    pub parent_checkpoint_id: String,
    pub epoch_id: u64,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub created_at_unix_ms: u64,
    pub labels: BTreeMap<String, String>,
    pub vmm_pid: u32,
    pub exit_reason: String,
    pub serial_log_tail: String,
    pub rollback_count: u64,
    pub last_rollback_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<SandboxNetworkView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<SandboxWorkspaceView>,
}

impl From<&SandboxInfo> for SandboxView {
    fn from(info: &SandboxInfo) -> Self {
        Self {
            id: info.id.clone(),
            name: info.name.clone(),
            state: sandbox_state_name(info.state),
            parent_checkpoint_id: info.parent_checkpoint_id.clone(),
            epoch_id: info.epoch_id,
            vcpu_count: info.vcpu_count,
            mem_size_mib: info.mem_size_mib,
            created_at_unix_ms: info.created_at_unix_ms,
            labels: info
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            vmm_pid: info.vmm_pid,
            exit_reason: info.exit_reason.clone(),
            serial_log_tail: info.serial_log_tail.clone(),
            rollback_count: info.rollback_count,
            last_rollback_us: info.last_rollback_us,
            network: info.network.as_ref().map(SandboxNetworkView::from),
            workspace: info.workspace.as_ref().map(SandboxWorkspaceView::from),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckpointView {
    pub id: String,
    pub name: String,
    pub source_sandbox_id: String,
    pub parent_checkpoint_id: String,
    pub depth: u32,
    pub child_count: u32,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub memory_file_bytes: u64,
    pub created_at_unix_ms: u64,
    pub ref_count: u32,
    pub descendant_ref_count: u32,
    pub labels: BTreeMap<String, String>,
    pub asset_version: String,
}

impl From<&CheckpointInfo> for CheckpointView {
    fn from(info: &CheckpointInfo) -> Self {
        Self {
            id: info.id.clone(),
            name: info.name.clone(),
            source_sandbox_id: info.source_sandbox_id.clone(),
            parent_checkpoint_id: info.parent_checkpoint_id.clone(),
            depth: info.depth,
            child_count: info.child_count,
            vcpu_count: info.vcpu_count,
            mem_size_mib: info.mem_size_mib,
            memory_file_bytes: info.memory_file_bytes,
            created_at_unix_ms: info.created_at_unix_ms,
            ref_count: info.ref_count,
            descendant_ref_count: info.descendant_ref_count,
            labels: info
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            asset_version: info.asset_version.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesFlagsView {
    pub warm_base_fork: bool,
    pub in_place_rollback: bool,
    pub virtio_console_shm: bool,
    pub pure_ram_overlay: bool,
    pub file_copy: bool,
    pub mcp_server: bool,
    pub user_space_network: bool,
    pub interactive_pty: bool,
    pub workspace_cow: bool,
}

impl From<&CapabilityFlags> for CapabilitiesFlagsView {
    fn from(f: &CapabilityFlags) -> Self {
        Self {
            warm_base_fork: f.warm_base_fork,
            in_place_rollback: f.in_place_rollback,
            virtio_console_shm: f.virtio_console_shm,
            pure_ram_overlay: f.pure_ram_overlay,
            file_copy: f.file_copy,
            mcp_server: f.mcp_server,
            user_space_network: f.user_space_network,
            interactive_pty: f.interactive_pty,
            workspace_cow: f.workspace_cow,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesView {
    pub daemon_version: String,
    pub wire_protocol_version: u32,
    pub api_version: String,
    pub host_arch: String,
    pub kvm_available: bool,
    pub asset_version: String,
    pub assets_ready: bool,
    pub default_vcpu_count: u32,
    pub default_mem_size_mib: u32,
    pub default_command_timeout_ms: u64,
    pub capabilities: Option<CapabilitiesFlagsView>,
}

impl From<&GetCapabilitiesResponse> for CapabilitiesView {
    fn from(r: &GetCapabilitiesResponse) -> Self {
        Self {
            daemon_version: r.daemon_version.clone(),
            wire_protocol_version: r.wire_protocol_version,
            api_version: r.api_version.clone(),
            host_arch: r.host_arch.clone(),
            kvm_available: r.kvm_available,
            asset_version: r.asset_version.clone(),
            assets_ready: r.assets_ready,
            default_vcpu_count: r.default_vcpu_count,
            default_mem_size_mib: r.default_mem_size_mib,
            default_command_timeout_ms: r.default_command_timeout_ms,
            capabilities: r.capabilities.as_ref().map(CapabilitiesFlagsView::from),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CreateSandboxView {
    pub sandbox: Option<SandboxView>,
    pub boot_us: u64,
}

impl From<&CreateSandboxResponse> for CreateSandboxView {
    fn from(r: &CreateSandboxResponse) -> Self {
        Self {
            sandbox: r.sandbox.as_ref().map(SandboxView::from),
            boot_us: r.boot_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ForkSandboxView {
    pub sandbox: Option<SandboxView>,
    pub fork_us: u64,
}

impl From<&ForkSandboxResponse> for ForkSandboxView {
    fn from(r: &ForkSandboxResponse) -> Self {
        Self {
            sandbox: r.sandbox.as_ref().map(SandboxView::from),
            fork_us: r.fork_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RollbackSandboxView {
    pub sandbox: Option<SandboxView>,
    pub epoch_id: u64,
    pub dirty_pages_discarded: u64,
    pub rollback_us: u64,
}

impl From<&RollbackSandboxResponse> for RollbackSandboxView {
    fn from(r: &RollbackSandboxResponse) -> Self {
        Self {
            sandbox: r.sandbox.as_ref().map(SandboxView::from),
            epoch_id: r.epoch_id,
            dirty_pages_discarded: r.dirty_pages_discarded,
            rollback_us: r.rollback_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CreateCheckpointView {
    pub checkpoint: Option<CheckpointView>,
    pub checkpoint_us: u64,
}

impl From<&CreateCheckpointResponse> for CreateCheckpointView {
    fn from(r: &CreateCheckpointResponse) -> Self {
        Self {
            checkpoint: r.checkpoint.as_ref().map(CheckpointView::from),
            checkpoint_us: r.checkpoint_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CopyView {
    pub direction: &'static str,
    pub sandbox_id: String,
    pub guest_path: String,
    pub host_path: String,
    pub format: &'static str,
    pub bytes_transferred: u64,
    pub files_transferred: u64,
}

impl CopyView {
    #[must_use]
    pub fn from_upload(
        sandbox_id: &str,
        guest_path: &str,
        host_path: &str,
        resp: &CopyToSandboxResponse,
    ) -> Self {
        Self {
            direction: "to_sandbox",
            sandbox_id: sandbox_id.to_string(),
            guest_path: guest_path.to_string(),
            host_path: host_path.to_string(),
            format: "AUTO",
            bytes_transferred: resp.bytes_transferred,
            files_transferred: resp.files_transferred,
        }
    }

    #[must_use]
    pub fn from_download(sandbox_id: &str, guest_path: &str, res: &CopyFromResult) -> Self {
        Self {
            direction: "from_sandbox",
            sandbox_id: sandbox_id.to_string(),
            guest_path: guest_path.to_string(),
            host_path: res.host_path.display().to_string(),
            format: copy_format_name(res.format),
            bytes_transferred: res.bytes_transferred,
            files_transferred: res.files_transferred,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RunStreamEventView {
    pub event: &'static str,
    pub seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl RunStreamEventView {
    #[must_use]
    pub fn stdout(seq: u64, bytes: &[u8]) -> Self {
        Self {
            event: "stdout",
            seq,
            data: Some(String::from_utf8_lossy(bytes).into_owned()),
            exit_code: None,
            signal: None,
            status: None,
            duration_ms: None,
            error_message: None,
        }
    }

    #[must_use]
    pub fn stderr(seq: u64, bytes: &[u8]) -> Self {
        Self {
            event: "stderr",
            seq,
            data: Some(String::from_utf8_lossy(bytes).into_owned()),
            exit_code: None,
            signal: None,
            status: None,
            duration_ms: None,
            error_message: None,
        }
    }

    #[must_use]
    pub fn exit(seq: u64, exit: &CommandExit) -> Self {
        Self {
            event: "exit",
            seq,
            data: None,
            exit_code: Some(exit.exit_code),
            signal: Some(exit.signal),
            status: Some(exit_status_name(exit.status)),
            duration_ms: Some(exit.duration_ms),
            error_message: Some(exit.error_message.clone()),
        }
    }

    #[must_use]
    pub fn cancelled(seq: u64) -> Self {
        Self {
            event: "exit",
            seq,
            data: None,
            exit_code: Some(130),
            signal: Some(libc::SIGINT),
            status: Some("CANCELLED"),
            duration_ms: Some(0),
            error_message: Some("cancelled by SIGINT".to_string()),
        }
    }
}

/// Format a human-readable table of sandboxes.
pub fn print_sandbox_table(sandboxes: &[SandboxInfo]) {
    if sandboxes.is_empty() {
        println!("No sandboxes.");
        return;
    }
    println!(
        "{:<18} {:<16} {:<13} {:<18} {:<6} {:<8} {:<6}",
        "ID", "NAME", "STATE", "PARENT_CKPT", "EPOCH", "MEM_MIB", "VCPUS"
    );
    for sb in sandboxes {
        let name = if sb.name.is_empty() { "-" } else { &sb.name };
        let parent = if sb.parent_checkpoint_id.is_empty() {
            "-"
        } else {
            &sb.parent_checkpoint_id
        };
        println!(
            "{:<18} {:<16} {:<13} {:<18} {:<6} {:<8} {:<6}",
            sb.id,
            name,
            sandbox_state_name(sb.state),
            parent,
            sb.epoch_id,
            sb.mem_size_mib,
            sb.vcpu_count
        );
    }
}

/// Format a human-readable detail view for one sandbox.
pub fn print_sandbox_detail(sb: &SandboxInfo) {
    println!("ID:            {}", sb.id);
    if !sb.name.is_empty() {
        println!("Name:          {}", sb.name);
    }
    println!("State:         {}", sandbox_state_name(sb.state));
    if !sb.parent_checkpoint_id.is_empty() {
        println!("Parent Ckpt:   {}", sb.parent_checkpoint_id);
    }
    println!("Epoch:         {}", sb.epoch_id);
    println!(
        "Resources:     {} vCPU, {} MiB",
        sb.vcpu_count, sb.mem_size_mib
    );
    if sb.vmm_pid != 0 {
        println!("VMM PID:       {}", sb.vmm_pid);
    }
    if sb.rollback_count > 0 {
        println!(
            "Rollbacks:     {} (last {} us)",
            sb.rollback_count, sb.last_rollback_us
        );
    }
    if let Some(ref net) = sb.network
        && net.enabled
    {
        println!("Proxy URL:     {}", net.proxy_url);
        println!(
            "Allowlist:     {}",
            if net.allowed_hosts.is_empty() {
                "(default-deny)".to_string()
            } else {
                net.allowed_hosts.join(", ")
            }
        );
        if !net.secret_names.is_empty() {
            println!("Secrets:       {}", net.secret_names.join(", "));
        }
    }
    if let Some(ref ws) = sb.workspace {
        println!("Workspace:     {} -> {}", ws.branch, ws.mount_path);
    }
    if !sb.exit_reason.is_empty() {
        println!("Exit Reason:   {}", sb.exit_reason);
    }
    if !sb.serial_log_tail.is_empty() {
        println!("Serial Tail:\n{}", sb.serial_log_tail);
    }
}

/// Format a human-readable table of checkpoints including tree lineage columns.
pub fn print_checkpoint_table(checkpoints: &[CheckpointInfo]) {
    if checkpoints.is_empty() {
        println!("No checkpoints.");
        return;
    }
    println!(
        "{:<18} {:<16} {:<18} {:<18} {:<8} {:<8} {:<10} {:<12}",
        "ID", "NAME", "PARENT", "SOURCE_SANDBOX", "MEM_MIB", "CHILDREN", "REFS", "ASSET_VER"
    );
    for cp in checkpoints {
        let name = if cp.name.is_empty() { "-" } else { &cp.name };
        let parent = if cp.parent_checkpoint_id.is_empty() {
            "-"
        } else {
            &cp.parent_checkpoint_id
        };
        let src = if cp.source_sandbox_id.is_empty() {
            "-"
        } else {
            &cp.source_sandbox_id
        };
        let ver = if cp.asset_version.is_empty() {
            "-"
        } else {
            &cp.asset_version
        };
        let refs = if cp.descendant_ref_count > 0 {
            format!("{} (+{})", cp.ref_count, cp.descendant_ref_count)
        } else {
            cp.ref_count.to_string()
        };
        println!(
            "{:<18} {:<16} {:<18} {:<18} {:<8} {:<8} {:<10} {:<12}",
            cp.id, name, parent, src, cp.mem_size_mib, cp.child_count, refs, ver
        );
    }
}

/// Format checkpoints as an indented Unicode tree (`C0 -> C1 -> C2`).
#[must_use]
pub fn format_checkpoint_tree(checkpoints: &[CheckpointInfo]) -> String {
    if checkpoints.is_empty() {
        return "No checkpoints.\n".to_string();
    }

    let by_id: HashMap<&str, &CheckpointInfo> =
        checkpoints.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut children: HashMap<&str, Vec<&CheckpointInfo>> = HashMap::new();
    let mut roots: Vec<&CheckpointInfo> = Vec::new();

    for cp in checkpoints {
        if !cp.parent_checkpoint_id.is_empty()
            && cp.parent_checkpoint_id != cp.id
            && by_id.contains_key(cp.parent_checkpoint_id.as_str())
        {
            children
                .entry(cp.parent_checkpoint_id.as_str())
                .or_default()
                .push(cp);
        } else {
            roots.push(cp);
        }
    }

    let sort_nodes = |nodes: &mut Vec<&CheckpointInfo>| {
        nodes.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
    };
    sort_nodes(&mut roots);
    for kids in children.values_mut() {
        sort_nodes(kids);
    }

    fn format_node_summary(cp: &CheckpointInfo, show_parent: bool) -> String {
        let mut meta = Vec::new();
        if show_parent && !cp.parent_checkpoint_id.is_empty() {
            meta.push(format!("parent={}", cp.parent_checkpoint_id));
        }
        meta.push(format!("depth={}", cp.depth));
        meta.push(format!("refs={}", cp.ref_count));
        if cp.descendant_ref_count > 0 {
            meta.push(format!("desc_refs={}", cp.descendant_ref_count));
        }
        if cp.child_count > 0 {
            meta.push(format!("children={}", cp.child_count));
        }
        meta.push(format!("{} MiB", cp.mem_size_mib));
        if cp.name.is_empty() || cp.name == cp.id {
            format!("{} [{}]", cp.id, meta.join(", "))
        } else {
            format!("{} ({}) [{}]", cp.id, cp.name, meta.join(", "))
        }
    }

    fn render_children<'a>(
        parent_id: &'a str,
        prefix: &str,
        children: &HashMap<&'a str, Vec<&'a CheckpointInfo>>,
        visited: &mut HashSet<&'a str>,
        out: &mut String,
    ) {
        let Some(kids) = children.get(parent_id) else {
            return;
        };
        for (idx, kid) in kids.iter().enumerate() {
            if !visited.insert(kid.id.as_str()) {
                continue;
            }
            let is_last = idx + 1 == kids.len();
            let branch = if is_last { "└── " } else { "├── " };
            let _ = writeln!(out, "{prefix}{branch}{}", format_node_summary(kid, false));
            let next_prefix = if is_last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}│   ")
            };
            render_children(kid.id.as_str(), &next_prefix, children, visited, out);
        }
    }

    let mut out = String::new();
    let mut visited: HashSet<&str> = HashSet::new();
    for root in roots {
        if !visited.insert(root.id.as_str()) {
            continue;
        }
        let _ = writeln!(out, "{}", format_node_summary(root, true));
        render_children(root.id.as_str(), "", &children, &mut visited, &mut out);
    }

    // Fallback pass so disconnected parent cycles (e.g., corrupted A -> B -> A metadata) are
    // rendered deterministically rather than silently omitted.
    let mut remaining: Vec<&CheckpointInfo> = checkpoints
        .iter()
        .filter(|cp| !visited.contains(cp.id.as_str()))
        .collect();
    sort_nodes(&mut remaining);
    for node in remaining {
        if !visited.insert(node.id.as_str()) {
            continue;
        }
        let _ = writeln!(out, "{}", format_node_summary(node, true));
        render_children(node.id.as_str(), "", &children, &mut visited, &mut out);
    }
    out
}

/// Print checkpoints as an indented Unicode tree (`C0 -> C1 -> C2`).
pub fn print_checkpoint_tree(checkpoints: &[CheckpointInfo]) {
    print!("{}", format_checkpoint_tree(checkpoints));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cp(
        id: &str,
        parent: &str,
        depth: u32,
        child_count: u32,
        refs: (u32, u32),
        ts: u64,
    ) -> CheckpointInfo {
        let name = id.strip_prefix("cp-").unwrap_or(id);
        CheckpointInfo {
            id: id.to_string(),
            name: name.to_string(),
            source_sandbox_id: "sb-1".to_string(),
            vcpu_count: 2,
            mem_size_mib: 256,
            memory_file_bytes: 256 * 1024 * 1024,
            created_at_unix_ms: ts,
            ref_count: refs.0,
            labels: HashMap::new(),
            asset_version: "v1".to_string(),
            parent_checkpoint_id: parent.to_string(),
            depth,
            child_count,
            descendant_ref_count: refs.1,
        }
    }

    #[test]
    fn format_checkpoint_tree_renders_multilevel_hierarchy() {
        let cps = vec![
            make_cp("cp-c0", "", 0, 2, (0, 1), 100),
            make_cp("cp-c1", "cp-c0", 1, 1, (0, 1), 200),
            make_cp("cp-c1b", "cp-c0", 1, 0, (0, 0), 250),
            make_cp("cp-c2", "cp-c1", 2, 0, (1, 0), 300),
        ];
        let rendered = format_checkpoint_tree(&cps);
        let expected = "\
cp-c0 (c0) [depth=0, refs=0, desc_refs=1, children=2, 256 MiB]
├── cp-c1 (c1) [depth=1, refs=0, desc_refs=1, children=1, 256 MiB]
│   └── cp-c2 (c2) [depth=2, refs=1, 256 MiB]
└── cp-c1b (c1b) [depth=1, refs=0, 256 MiB]
";
        assert_eq!(rendered, expected);
    }

    #[test]
    fn format_checkpoint_tree_preserves_cyclic_and_self_parent_nodes() {
        let cps = vec![
            make_cp("cp-self", "cp-self", 0, 0, (0, 0), 100),
            make_cp("cp-a", "cp-b", 1, 1, (0, 0), 200),
            make_cp("cp-b", "cp-a", 1, 1, (0, 0), 210),
        ];
        let rendered = format_checkpoint_tree(&cps);
        assert!(rendered.contains("cp-self"), "rendered={rendered}");
        assert!(rendered.contains("cp-a"), "rendered={rendered}");
        assert!(rendered.contains("cp-b"), "rendered={rendered}");
    }
}
