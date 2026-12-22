//! The adapter for Model Context Protocol (MCP) servers that run as a child
//! process: `latch mcp-gate -- <server command>`.
//!
//! An MCP client (a coding agent, an editor, a chat application) starts a
//! server as a child process and talks to it in lines of JSON-RPC on the
//! server's standard input and output. `mcp-gate` is started by the client
//! in the server's place, starts the server itself, and passes every line
//! through unchanged, except one kind: a `tools/call` request is held until
//! `latchd` has been asked about it.
//!
//! - [`run_mcp_gate`] is the whole command: start the server, run the gate,
//!   return the exit code.
//! - [`run_gate`] is the gate between four streams, for callers that have
//!   the server's streams already, and for tests.
//! - [`ToolCall`] turns a `tools/call` request into a `gate` and the
//!   daemon's answer into what happens with the call.
//! - [`protocol`] lists the messages the adapter reads and writes.
//!
//! By default a call that gets no decision is sent on: Latch being absent
//! never breaks the user's tools. [`GateEnv::fail_closed`] turns that
//! around for servers where an unapproved call must not run.
//!
//! Only the standard input and output transport is handled. A server that
//! is reached over HTTP is not started by the client as a command, so there
//! is nothing to wrap.
//!
//! The facts about the protocol this code relies on, with their sources,
//! and what could not be checked against a real client or server, are in
//! `docs/mcp.md` of this crate.

pub mod call;
pub mod gate;
pub mod protocol;

pub use call::{Decision, Listing, Peers, ToolCall};
pub use gate::{run_gate, run_mcp_gate, GateEnd, GateEnv, CLIENT_NAME, EXIT_NOT_STARTED};

/// The adapter family reported in events: the protocol bridge.
pub const ADAPTER: &str = "A4";

/// The harness name used until the client has given its own name.
pub const DEFAULT_HARNESS: &str = "mcp";
