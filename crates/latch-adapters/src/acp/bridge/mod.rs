//! Pieces shared by the two protocol bridges, `latch acp-wrap` and
//! `latch mcp-gate`.
//!
//! Both sit on a pipe that carries one JSON-RPC 2.0 message per line, start
//! the other side as a child process, and ask `latchd` about some of the
//! requests that pass. This module holds what is the same for both:
//!
//! - [`lines`]: reading and writing lines with bounded memory.
//! - [`rpc`]: telling requests, notifications and responses apart, and
//!   writing the few messages a bridge writes itself.
//! - [`daemon`]: a question to `latchd` that can be taken back.
//! - [`child`]: starting the wrapped command and returning its exit code.
//!
//! It lives under `acp` only because this adapter owns the `acp` and `mcp`
//! module trees. Nothing here is specific to ACP. The Codex app-server proxy
//! has its own copies of the line reader and the child handling; one shared
//! module for all three would be better.

pub(crate) mod child;
pub(crate) mod daemon;
pub(crate) mod lines;
pub(crate) mod rpc;
