//! gRPC `SandboxService` implementation backed by [`SandboxManager`].

mod error;
mod io_stream;
mod network;
mod rpc;
#[cfg(test)]
mod tests;

use std::pin::Pin;
use std::sync::Arc;

use tokio_stream::Stream;
use tonic::Status;

pub(crate) use error::map_sandbox_error;

use crate::sandbox::SandboxManager;

/// Tonic service implementing `pumice.v1.SandboxService`.
#[derive(Debug, Clone)]
pub struct SandboxServiceImpl {
    pub(super) manager: Arc<SandboxManager>,
}

impl SandboxServiceImpl {
    /// Create a new gRPC service wrapper around `manager`.
    #[must_use]
    pub const fn new(manager: Arc<SandboxManager>) -> Self {
        Self { manager }
    }
}

pub(super) type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;
