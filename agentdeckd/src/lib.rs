//! Daemon library facade — exposes modules to integration tests and to
//! the bin crate `agentdeckd`.
//!
//! v4 protocol only; v1 IPC types were removed in T1.9. The codex
//! module is the only place in the daemon that knows Codex exists
//! (N3); a future ClaudeCodeAdapter will be a sibling under
//! `claude_code/`.

pub mod agent;
pub mod claude_code;
pub mod codex;
pub mod diag;
pub mod hc_locate;
pub mod ipc;
pub(crate) mod platform;
pub(crate) mod process;
pub mod record;
pub mod runtime;
pub mod terminals;
