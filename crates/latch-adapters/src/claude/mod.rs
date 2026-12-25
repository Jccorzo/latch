//! The hook-native adapter (A1) for Claude Code.
//!
//! Claude Code runs configured commands at fixed points of a session and
//! gives them a JSON description of the event on standard input. This module
//! has the three parts Latch needs for that:
//!
//! - [`run_hook`]: the body of `latch hook claude`. It reads the event, asks
//!   `latchd` for a decision when a tool is about to run, and prints the
//!   answer in the format Claude Code expects. It also reports what the
//!   session does, when it hears of all of it ([`following`]).
//! - [`install`] and [`uninstall`]: add or remove the hook entries in a
//!   Claude Code `settings.json`.
//! - [`detect`]: is Claude Code on this machine, and which version.
//!
//! What was checked against Claude Code's documentation, and what is still
//! an assumption, is written down in `docs/claude-code.md` in this crate.

mod detect;
mod follow;
mod hook;
mod input;
mod install;
mod output;

pub use detect::{
    detect, detect_in, detect_with_version, query_version, version_from_output, DetectEnv, Detection,
    VERSION_QUERY_LIMIT,
};
pub use follow::{caller, following, has_all_events, settings_files, Following, FOLLOW_EVENTS, FOLLOW_SINCE};
pub use hook::{run_hook, Caller, CallerFrom, GateOn, HookEnv, CLIENT_NAME, EXIT_OK};
pub use input::{BackgroundTask, Event, HookInput};
pub use install::{
    events_for, handler_program, hook_command, install, install_in_form, install_with, installed_events, uninstall,
    Change, ChangeKind, CommandForm, GATE_HOOK_TIMEOUT_SECS, HOOK_EVENTS, NOTIFY_HOOK_TIMEOUT_SECS, PERMISSION_EVENT,
};
pub use output::{deny_reason, permission_request_output, pre_tool_use_output};

/// Value of `adapter` on every event from this module.
pub const ADAPTER: &str = "A1";

/// Value of `harness` on every event from this module.
pub const HARNESS: &str = "claude-code";
