//! Sandbox lifecycle, streaming command execution, file copy, fork, and rollback commands.

mod args;
mod interactive;
mod lifecycle;
mod specs;
mod terminal;
#[cfg(test)]
mod tests;

use std::process::ExitCode;

use anyhow::Result;

pub use args::{
    AttachArgs, CloseSessionArgs, CpArgs, CreateArgs, ForkArgs, GetArgs, LsArgs,
    ProjectConfigFlagArgs, ReloadSecretsArgs, RmArgs, RollbackArgs, RunArgs, SandboxAction,
    SandboxArgs, SandboxExtensionArgs, SessionsArgs, UpdateNetworkArgs, UpstreamTlsModeArg,
};
pub use interactive::{run_attach, run_close_session, run_exec, run_sessions};
pub use lifecycle::{
    run_cp, run_create, run_fork, run_get, run_ls, run_reload_secrets, run_rm, run_rollback,
    run_update_network,
};
pub use specs::{map_command_exit_code, parse_secret_placeholder_spec};

use crate::commands::CommandContext;
use crate::commands::checkpoint;

pub async fn execute(ctx: &CommandContext, args: SandboxArgs) -> Result<ExitCode> {
    match args.action {
        SandboxAction::Create(a) => run_create(ctx, a).await,
        SandboxAction::Ls(a) => run_ls(ctx, a).await,
        SandboxAction::Get(a) => run_get(ctx, a).await,
        SandboxAction::Run(a) => run_exec(ctx, a).await,
        SandboxAction::Cp(a) => run_cp(ctx, a).await,
        SandboxAction::Rm(a) => run_rm(ctx, a).await,
        SandboxAction::Fork(a) => run_fork(ctx, a).await,
        SandboxAction::Rollback(a) => run_rollback(ctx, a).await,
        SandboxAction::Checkpoint(a) => checkpoint::run_create(ctx, a).await,
        SandboxAction::Attach(a) => run_attach(ctx, a).await,
        SandboxAction::Sessions(a) => run_sessions(ctx, a).await,
        SandboxAction::CloseSession(a) => run_close_session(ctx, a).await,
        SandboxAction::UpdateNetwork(a) => run_update_network(ctx, a).await,
        SandboxAction::ReloadSecrets(a) => run_reload_secrets(ctx, a).await,
    }
}
