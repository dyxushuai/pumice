//! Shared protocol definitions for Pumice.
//!
//! - [`wire`]: zero-dependency binary frame & payload encoding used by `pumice-agent`,
//!   Firecracker's `VirtioConsole`, and `pumice-daemon`.
//! - [`v1`] (behind the `grpc` feature): generated `prost` / `tonic` gRPC types and reflection
//!   descriptor set for `pumice.v1.SandboxService`.

pub mod wire;

#[cfg(feature = "grpc")]
#[allow(
    clippy::all,
    clippy::allow_attributes_without_reason,
    missing_debug_implementations,
    unreachable_pub,
    unused_qualifications,
    reason = "prost/tonic generated protobuf code"
)]
pub mod v1 {
    tonic::include_proto!("pumice.v1");

    /// Compiled protobuf `FileDescriptorSet` bytes for `tonic-reflection`.
    pub const FILE_DESCRIPTOR_SET: &[u8] =
        tonic::include_file_descriptor_set!("pumice_v1_descriptor");
}

#[cfg(test)]
mod grpc_tests {
    #[cfg(feature = "grpc")]
    use super::v1;

    #[cfg(feature = "grpc")]
    #[test]
    fn descriptor_set_is_non_empty() {
        assert!(!v1::FILE_DESCRIPTOR_SET.is_empty());
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn forward_compat_submessages_constructible() {
        let req = v1::CreateSandboxRequest {
            name: "demo".to_string(),
            vcpu_count: 2,
            mem_size_mib: 512,
            network: Some(v1::NetworkConfig {
                enabled: false,
                allowed_hosts: vec![],
                ..Default::default()
            }),
            workspace: Some(v1::WorkspaceConfig {
                host_repo_path: String::new(),
                mount_path: String::new(),
                read_only_anchor: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(req.name, "demo");
        assert!(req.network.is_some());
        assert!(req.workspace.is_some());

        let run = v1::RunCommandRequest {
            sandbox_id: "sb-1".to_string(),
            argv: vec!["echo".to_string(), "ok".to_string()],
            pty: Some(v1::PtyConfig {
                enabled: false,
                rows: 24,
                cols: 80,
                term: "xterm-256color".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(run.argv.len(), 2);
        assert!(run.pty.is_some());
    }
}
