//! Factory Droid: the `PreToolUse` hook asks `latchd` before each tool call.
//!
//! Droid's hooks follow Claude Code's closely: the same input fields, the
//! same `hookSpecificOutput.permissionDecision` answer, and an `allow` that
//! skips Droid's own permission prompt. See `docs/droid.md`.

use std::path::{Path, PathBuf};

use latch_proto::event::Capabilities;
use latch_proto::local::{ActionInput, GateOutcome, Verdict};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::hookkit::detect::Program;
use crate::hookkit::install::{EventSpec, Layout, Spec};
use crate::hookkit::{self, Decoded, GateCall, GateRequest, Harness, HookEnv};

/// Value of `harness` on events from this adapter, and the word after
/// `latch hook`.
pub const HARNESS: &str = "droid";

/// The name given to the daemon in `hello`.
pub const CLIENT_NAME: &str = "latch-hook-droid";

/// The `timeout`, in seconds, written for the `PreToolUse` hook.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeout`, in seconds, written for the hooks that only report.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The events Latch installs a hook for.
pub const HOOK_EVENTS: &[&str] = &["PreToolUse", "Notification", "Stop", "SubagentStop"];

/// Droid's tool names and the names Latch policy uses for them. Tools not
/// listed (`Read`, `Edit`, `Grep`, `Glob`, `WebSearch`, `Task`) already have
/// the same name.
pub const TOOL_NAMES: &[(&str, &str)] =
    &[("Execute", "Bash"), ("Create", "Write"), ("FetchUrl", "WebFetch"), ("AskUser", "AskUserQuestion")];

/// Tools that are a question to the user.
const NOT_GATED: &[&str] = &["AskUserQuestion"];

/// What the `PreToolUse` hook can do.
pub const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };

/// How the hooks are written in `hooks.json`.
pub const SPEC: Spec = Spec {
    harness: HARNESS,
    layout: Layout::Groups,
    command_key: "command",
    timeout_key: "timeout",
    events: &[
        EventSpec { name: "PreToolUse", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "Notification", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "Stop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "SubagentStop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
    ],
    entry_fields: &[("type", "command")],
    root_fields: &[],
    guard: false,
    powershell_key: None,
    off_switch: None,
};

/// The program and its configuration directory.
pub const PROGRAM: Program = Program { names: &["droid"], config_dir: &[".factory"], config_vars: &[] };

/// One hook input. Only the event name is required; unknown fields are
/// ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// For example `PreToolUse`.
    pub hook_event_name: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    /// `off`, `spec`, `auto-low`, `auto-medium` or `auto-high`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: Option<Value>,
    /// `Notification`: the text shown to the user.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub message: Option<String>,
}

impl HookInput {
    /// True in the mode where Droid asks about the fewest actions.
    pub fn bypass_mode(&self) -> bool {
        self.permission_mode.as_deref() == Some("auto-high")
    }
}

/// The name Latch policy uses for a Droid tool. MCP tools already have the
/// form `mcp__<server>__<tool>`.
pub fn canonical_tool(native: &str) -> String {
    hookkit::canonical_tool(TOOL_NAMES, native)
}

/// The line printed for a `PreToolUse` verdict, or `None` to let Droid use
/// its own permission prompt.
pub fn pre_tool_use_output(outcome: &GateOutcome) -> Option<String> {
    let deny = |reason: &str| json!({ "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason });
    let specific = match (outcome.verdict, &outcome.edited_args) {
        (Verdict::Deny, _) => deny(&hookkit::deny_reason(outcome)),
        (Verdict::Allow, None) => json!({
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": hookkit::allow_reason(outcome),
        }),
        (Verdict::Allow, Some(args)) if args.is_object() => json!({
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": hookkit::allow_reason(outcome),
            "updatedInput": args,
        }),
        (Verdict::Allow, Some(_)) => deny(hookkit::EDIT_NOT_APPLIED),
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    let mut answer = json!({ "hookSpecificOutput": specific });
    if outcome.stop_run && outcome.verdict == Verdict::Deny {
        // Droid stops working, and shows the reason to the user.
        answer["continue"] = json!(false);
        answer["stopReason"] = json!(hookkit::deny_reason(outcome));
    }
    Some(hookkit::line(&answer))
}

struct Droid;

impl Harness for Droid {
    fn name(&self) -> &'static str {
        HARNESS
    }

    fn client_name(&self) -> &'static str {
        CLIENT_NAME
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn decode(&self, raw: &[u8], env: &HookEnv) -> Result<Decoded, serde_json::Error> {
        let input: HookInput = serde_json::from_slice(raw)?;
        let agent =
            hookkit::agent_info(env, HARNESS, input.session_id.as_deref(), input.cwd.as_deref(), input.bypass_mode());
        let event = input.hook_event_name.clone();
        Ok(match event.as_str() {
            "PreToolUse" => {
                let Some(native) = hookkit::text(&input.tool_name) else { return Ok(Decoded::Ignore { event: None }) };
                let tool = canonical_tool(&native);
                if NOT_GATED.contains(&tool.as_str()) {
                    return Ok(Decoded::Ignore { event: None });
                }
                let command =
                    if tool == "Bash" { hookkit::string_field(input.tool_input.as_ref(), "command") } else { None };
                Decoded::Gate(Box::new(GateCall {
                    event,
                    native_tool: native,
                    request: GateRequest {
                        agent,
                        action: ActionInput { tool, command, args: input.tool_input, cwd: input.cwd },
                        capabilities: CAPABILITIES,
                        diff: None,
                        run: None,
                    },
                }))
            }
            // The input has no text for a finished turn.
            "Stop" => Decoded::Notify { event, agent, notice: hookkit::run_complete("completed", None) },
            // A sub-droid (a Task tool call) finished. The input has the
            // same fields as `Stop`: no name and no text.
            "SubagentStop" => Decoded::Notify { event, agent, notice: hookkit::subagent_complete(None, None) },
            "Notification" => match hookkit::text(&input.message) {
                Some(message) => Decoded::Notify { event, agent, notice: hookkit::attention(&message) },
                None => Decoded::Ignore { event: None },
            },
            _ => Decoded::Ignore { event: Some(event) },
        })
    }

    fn render(&self, _call: &GateCall, outcome: &GateOutcome) -> Option<String> {
        pre_tool_use_output(outcome)
    }
}

/// Hook settings for a Latch home directory, with deadlines that end before
/// the timeouts [`install()`] writes.
pub fn hook_env(latch_home: &Path) -> HookEnv {
    HookEnv::with_timeouts(latch_home, GATE_HOOK_TIMEOUT_SECS, NOTIFY_HOOK_TIMEOUT_SECS)
}

/// The file in a Droid configuration directory that Latch's hooks belong
/// in. Droid reads `hooks.json`; when that file is absent it reads the
/// older `hooks/hooks.json`, and then the `hooks` key of `settings.json`.
/// Writing a new `hooks.json` next to hooks kept in one of the older places
/// would switch those off, so the place already in use is returned.
pub fn settings_path(config_dir: &Path) -> PathBuf {
    let current = config_dir.join("hooks.json");
    if current.is_file() {
        return current;
    }
    let older = config_dir.join("hooks").join("hooks.json");
    if older.is_file() {
        return older;
    }
    let settings = config_dir.join("settings.json");
    let has_hooks = std::fs::read_to_string(&settings)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .is_some_and(|root| root.get("hooks").is_some());
    if has_hooks {
        settings
    } else {
        current
    }
}

hookkit::hook_api!(Droid, "Factory Droid");
hookkit::install_api!("Factory Droid");
