//! Codex's app-server protocol, and the proxy built on it.
//!
//! Front ends (IDE extensions, desktop apps, and Codex's own terminal UI)
//! drive Codex by talking to `codex app-server`. When Codex needs approval
//! for an action, the app-server sends the front end a request and waits for
//! the answer.
//!
//! - [`protocol`]: the messages this adapter reads and writes.
//! - [`ApprovalRequest`]: from an approval request to a `gate` for `latchd`,
//!   and from the daemon's answer to the response Codex expects.
//! - [`run_proxy`] and [`run_codex_server`]: the body of
//!   `latch codex-server -- codex app-server`.
//!
//! Use this only for a Codex where the hooks in the parent module cannot be
//! used. With both in place, an action Latch left to the user would be sent
//! to the phone twice: once from the hook, once from the proxy.

mod approval;
pub mod protocol;
mod proxy;

pub use approval::{ApprovalRequest, Session};
pub use proxy::{run_codex_server, run_proxy, ProxyEnd, ProxyEnv, CLIENT_NAME, EXIT_NOT_STARTED};
