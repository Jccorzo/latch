//! The adapter for OpenAI Codex.
//!
//! Codex has two interfaces an outside tool can use to answer approval
//! requests, and this module has a part for each:
//!
//! - **Hooks** (the default). Codex runs configured commands at fixed points
//!   of a session, in the same way Claude Code does. [`run_hook`] is the
//!   body of `latch hook codex`; [`install`] and [`uninstall`] edit Codex's
//!   `hooks.json`; [`detect`] finds Codex. Hooks run inside Codex itself, so
//!   they work the same in the terminal UI, in `codex exec` and under any
//!   front end.
//! - **The app-server protocol** ([`appserver`]). Front ends talk to
//!   `codex app-server` in JSON-RPC. [`appserver::run_codex_server`] is the
//!   body of `latch codex-server`: it sits between a front end and the
//!   app-server and answers approval requests. It is for a Codex where the
//!   hooks cannot be used. Do not use both for the same Codex: an action
//!   Latch left to the user would be asked about twice.
//!
//! What was read in Codex's source, and what is still an assumption, is
//! written down in `docs/codex.md` in this crate. A real Codex binary
//! (0.179.0) was run in two ways. Without an account: its version output,
//! how it loads and trusts `hooks.json`, the app-server handshake and its
//! schemas. With a script in the place of the model
//! (`compat/recipes/openai-codex`): `codex exec` called `latch hook codex`,
//! and the lab's automated scenarios passed once. No turn with a real model
//! was run, the hooks were never approved by a person inside Codex (the
//! runs skip that with a flag), and the proxy has never seen a real
//! approval request.

pub mod appserver;
mod detect;
mod hook;
mod hook_input;
mod hook_output;
mod install;
mod patch;

pub use crate::daemon::GateRequest;
pub use detect::{detect, detect_in, query_version, version_from_output, DetectEnv, Detection};
pub use hook::{run_hook, HookEnv, CLIENT_NAME, EXIT_OK};
pub use hook_input::{Event, HookInput};
pub use hook_output::{permission_request_output, pre_tool_use_output, EDIT_NOT_APPLIED};
pub use install::{
    hook_command, install, install_for, installed_events, uninstall, windows_hook_command, Change, ChangeKind,
    CODEX_EVENTS, GATE_HOOK_TIMEOUT_SECS, HOOK_EVENTS, NOTIFY_HOOK_TIMEOUT_SECS,
};
pub use patch::patch_summary;

/// Value of `adapter` on events raised from a Codex hook. Hooks are the
/// hook-native adapter family, as for Claude Code.
pub const HOOK_ADAPTER: &str = "A1";

/// Value of `adapter` on events raised from the app-server protocol.
pub const RPC_ADAPTER: &str = "A2";

/// Value of `harness` on every event from this module.
pub const HARNESS: &str = "codex";
