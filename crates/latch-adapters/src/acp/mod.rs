//! The adapter for agents that speak the Agent Client Protocol (ACP):
//! `latch acp-wrap -- <agent command>`.
//!
//! An ACP editor starts an agent as a child process and talks to it in
//! lines of JSON-RPC on the agent's standard input and output. `acp-wrap`
//! is started by the editor in the agent's place, starts the agent itself,
//! and passes every line through unchanged. It acts on one message: the
//! agent's request for permission to run a tool. That request is also sent
//! to `latchd`, and whoever decides first, the phone or the editor, is the
//! one whose answer the agent gets.
//!
//! - [`run_acp_wrap`] is the whole command: start the agent, run the proxy,
//!   return the exit code.
//! - [`run_proxy`] is the proxy between four streams, for callers that have
//!   the agent's streams already, and for tests.
//! - [`PermissionRequest`] turns a permission request into a `gate` and the
//!   daemon's answer into the response the agent expects.
//! - [`protocol`] lists the messages the adapter reads and writes.
//!
//! When the daemon is absent, slow or answers with an error, nothing
//! changes for the editor and the agent: the request goes to the editor and
//! the editor's own prompt decides.
//!
//! The facts about the protocol this code relies on, with their sources,
//! and what could not be checked against a real editor or agent, are in
//! `docs/acp.md` of this crate.

pub(crate) mod bridge;
pub mod permission;
pub mod protocol;
pub mod proxy;

pub use permission::{Answer, PermissionRequest, Session};
pub use proxy::{run_acp_wrap, run_proxy, ProxyEnd, ProxyEnv, CLIENT_NAME, EXIT_NOT_STARTED};

/// The adapter family reported in events: the protocol bridge.
pub const ADAPTER: &str = "A4";

/// The harness name used until the agent has given its own name.
pub const DEFAULT_HARNESS: &str = "acp";
