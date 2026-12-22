//! The adapter for OpenAI Codex.
//!
//! Codex runs configured commands at fixed points of a session, in the same
//! way Claude Code does. [`run_hook`] is the body of `latch hook codex`;
//! [`install`] and [`uninstall`] edit Codex's `hooks.json`; [`detect`] finds
//! Codex. Hooks run inside Codex itself, so they work the same in the
//! terminal UI, in `codex exec` and under any front end.
//!
//! What was read in Codex's source, and what is still an assumption, is
//! written down in `docs/codex.md` in this crate. Nothing here has been run
//! against a real Codex.

mod daemon;
mod detect;
mod hook;
mod hook_input;
mod hook_output;
mod install;
mod patch;

pub use daemon::GateRequest;
pub use detect::{detect, detect_in, version_from_output, DetectEnv, Detection};
pub use hook::{run_hook, HookEnv, CLIENT_NAME, EXIT_OK};
pub use hook_input::{Event, HookInput};
pub use hook_output::{permission_request_output, pre_tool_use_output, EDIT_NOT_APPLIED};
pub use install::{
    hook_command, install, installed_events, uninstall, Change, ChangeKind, GATE_HOOK_TIMEOUT_SECS, HOOK_EVENTS,
    NOTIFY_HOOK_TIMEOUT_SECS,
};
pub use patch::patch_summary;

/// Value of `adapter` on events raised from a Codex hook. Hooks are the
/// hook-native adapter family, as for Claude Code.
pub const HOOK_ADAPTER: &str = "A1";

/// Value of `adapter` on events raised from the app-server protocol.
pub const RPC_ADAPTER: &str = "A2";

/// Value of `harness` on every event from this module.
pub const HARNESS: &str = "codex";
