//! Pieces shared by the three protocol bridges: `latch acp-wrap`,
//! `latch mcp-gate` and `latch codex-server`.
//!
//! Each sits on a pipe that carries one JSON-RPC message per line, starts
//! the other side as a child process, and asks `latchd` about some of the
//! requests that pass. This module holds what is the same for all three:
//!
//! - [`lines`]: reading and writing lines with bounded memory.
//! - [`rpc`]: telling requests, notifications and responses apart, and
//!   writing the few messages a bridge writes itself.
//! - [`daemon`]: a question to `latchd` that can be taken back.
//! - [`child`]: starting the wrapped command and returning its exit code.
//!
//! Where the three differ on purpose, the difference is an argument and
//! not a copy: each bridge passes its own limit for a line, its own time
//! for the child to exit, and the Codex bridge writes its answers without
//! the `"jsonrpc"` field ([`rpc::bare_result_line`]) and accepts only
//! whole numbers and strings as ids.

pub(crate) mod child;
pub(crate) mod daemon;
pub(crate) mod lines;
pub(crate) mod rpc;
