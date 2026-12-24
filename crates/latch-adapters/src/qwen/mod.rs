//! Qwen Code: the `PermissionRequest` hook answers Qwen Code's permission
//! dialog, and the `PreToolUse` hook gates calls when the dialog is turned
//! off (`yolo` mode).
//!
//! Qwen Code started as a fork of Gemini CLI, but its hooks follow Claude
//! Code's event names and output shapes, not Gemini CLI's. See
//! `docs/qwen.md`.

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
pub const HARNESS: &str = "qwen";

/// The name given to the daemon in `hello`.
pub const CLIENT_NAME: &str = "latch-hook-qwen";

/// The `timeout`, in seconds, written for the two gating hooks.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeout`, in seconds, written for the hooks that only report.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The events Latch installs a hook for.
pub const HOOK_EVENTS: &[&str] = &["PermissionRequest", "PreToolUse", "Stop", "SubagentStop", "Notification"];

/// Qwen Code's tool names and the names Latch policy uses for them.
pub const TOOL_NAMES: &[(&str, &str)] = &[
    ("run_shell_command", "Bash"),
    ("edit", "Edit"),
    ("write_file", "Write"),
    ("read_file", "Read"),
    ("list_directory", "LS"),
    ("glob", "Glob"),
    ("grep_search", "Grep"),
    ("web_fetch", "WebFetch"),
    ("web_search", "WebSearch"),
    ("todo_write", "TodoWrite"),
    ("notebook_edit", "NotebookEdit"),
    ("ask_user_question", "AskUserQuestion"),
    ("exit_plan_mode", "ExitPlanMode"),
    ("agent", "Agent"),
    ("skill", "Skill"),
    ("lsp", "LSP"),
];

/// Tools that are a question to the user.
const NOT_GATED: &[&str] = &["AskUserQuestion"];

/// Notification types that need nobody's attention.
const QUIET_NOTIFICATIONS: &[&str] = &["auth_success"];

/// What the `PermissionRequest` hook can do: approve, refuse with a message,
/// and replace the arguments.
pub const PERMISSION_CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };

/// What the `PreToolUse` hook can do. The same, but an `allow` there does
/// not skip Qwen Code's own checks, which is why it is only used in `yolo`
/// mode, where there are none.
pub const PRE_TOOL_CAPABILITIES: Capabilities = PERMISSION_CAPABILITIES;

/// How the hooks are written in `settings.json`.
pub const SPEC: Spec = Spec {
    harness: HARNESS,
    layout: Layout::Groups,
    command_key: "command",
    timeout_key: "timeout",
    events: &[
        EventSpec { name: "PermissionRequest", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "PreToolUse", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "Stop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "SubagentStop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "Notification", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
    ],
    entry_fields: &[("type", "command"), ("name", "latch")],
    root_fields: &[],
    guard: false,
    powershell_key: None,
    off_switch: Some((&["disableAllHooks"], true)),
};

/// The program and its configuration directory.
pub const PROGRAM: Program = Program { names: &["qwen"], config_dir: &[".qwen"], config_vars: &[] };

/// One hook input. Only the event name is required; unknown fields are
/// ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// For example `PermissionRequest`.
    pub hook_event_name: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    /// `default`, `plan`, `auto_edit`, `auto` or `yolo`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: Option<Value>,
    /// `Stop` and `SubagentStop`: the final text of the model or of the
    /// subagent.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub last_assistant_message: Option<String>,
    /// `SubagentStop`: the subagent's id.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_id: Option<String>,
    /// `SubagentStop`: the kind of subagent, for example `Explorer`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_type: Option<String>,
    /// `Notification`: `permission_prompt`, `idle_prompt` or `auth_success`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub notification_type: Option<String>,
    /// `Notification`: the text shown to the user.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub message: Option<String>,
}

impl HookInput {
    /// True when Qwen Code runs every tool without asking.
    pub fn bypass_mode(&self) -> bool {
        self.permission_mode.as_deref() == Some("yolo")
    }
}

/// The name Latch policy uses for a Qwen Code tool. MCP tools already have
/// the form `mcp__<server>__<tool>`.
pub fn canonical_tool(native: &str) -> String {
    hookkit::canonical_tool(TOOL_NAMES, native)
}

/// The line printed for a `PermissionRequest` verdict, or `None` to let
/// Qwen Code show its own dialog.
pub fn permission_request_output(outcome: &GateOutcome) -> Option<String> {
    let decision = match (outcome.verdict, &outcome.edited_args) {
        // `interrupt` ends the turn, not only this call.
        (Verdict::Deny, _) if outcome.stop_run => {
            json!({ "behavior": "deny", "message": hookkit::deny_reason(outcome), "interrupt": true })
        }
        (Verdict::Deny, _) => json!({ "behavior": "deny", "message": hookkit::deny_reason(outcome) }),
        (Verdict::Allow, None) => json!({ "behavior": "allow" }),
        (Verdict::Allow, Some(args)) if args.is_object() => json!({ "behavior": "allow", "updatedInput": args }),
        (Verdict::Allow, Some(_)) => json!({ "behavior": "deny", "message": hookkit::EDIT_NOT_APPLIED }),
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    Some(hookkit::line(&json!({
        "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": decision },
    })))
}

/// The line printed for a `PreToolUse` verdict, or `None` for no opinion.
/// A plain `allow` prints nothing: in `yolo` mode the call runs anyway.
pub fn pre_tool_use_output(outcome: &GateOutcome) -> Option<String> {
    if outcome.stop_run && outcome.verdict == Verdict::Deny {
        // Without a deny next to it: `continue: false` alone stops the call
        // and then ends the turn, and with a deny the turn goes on.
        let answer = json!({ "continue": false, "stopReason": hookkit::deny_reason(outcome) });
        return Some(hookkit::line(&answer));
    }
    let deny = |reason: &str| json!({ "permissionDecision": "deny", "permissionDecisionReason": reason });
    let mut specific = match (outcome.verdict, &outcome.edited_args) {
        (Verdict::Allow, None) => return None,
        (Verdict::Deny, _) => deny(&hookkit::deny_reason(outcome)),
        (Verdict::Allow, Some(args)) if args.is_object() => json!({
            "permissionDecision": "allow",
            "permissionDecisionReason": hookkit::allow_reason(outcome),
            "updatedInput": args,
        }),
        (Verdict::Allow, Some(_)) => deny(hookkit::EDIT_NOT_APPLIED),
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    let mut fields = serde_json::Map::new();
    fields.insert("hookEventName".into(), json!("PreToolUse"));
    fields.append(specific.as_object_mut().expect("built as an object"));
    Some(hookkit::line(&json!({ "hookSpecificOutput": fields })))
}

struct Qwen;

impl Harness for Qwen {
    fn name(&self) -> &'static str {
        HARNESS
    }

    fn client_name(&self) -> &'static str {
        CLIENT_NAME
    }

    fn capabilities(&self) -> Capabilities {
        PERMISSION_CAPABILITIES
    }

    fn decode(&self, raw: &[u8], env: &HookEnv) -> Result<Decoded, serde_json::Error> {
        let input: HookInput = serde_json::from_slice(raw)?;
        let bypass = input.bypass_mode();
        let agent = hookkit::agent_info(env, HARNESS, input.session_id.as_deref(), input.cwd.as_deref(), bypass);
        let agent = hookkit::of_subagent(agent, &input.agent_id, &input.agent_type);
        let event = input.hook_event_name.clone();
        Ok(match event.as_str() {
            // With the dialog on, `PermissionRequest` is the one place to
            // answer; gating `PreToolUse` too would ask twice. In `yolo`
            // mode there is no dialog, and `PreToolUse` is all there is.
            "PermissionRequest" | "PreToolUse" => {
                let pre_tool = event == "PreToolUse";
                if pre_tool && !bypass {
                    return Ok(Decoded::Ignore { event: None });
                }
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
                        capabilities: if pre_tool { PRE_TOOL_CAPABILITIES } else { PERMISSION_CAPABILITIES },
                        diff: None,
                        run: None,
                    },
                }))
            }
            "Stop" => Decoded::Notify {
                event,
                agent,
                notice: hookkit::run_complete("completed", hookkit::text(&input.last_assistant_message)),
            },
            "SubagentStop" => Decoded::Notify {
                event,
                agent,
                notice: hookkit::subagent_complete(
                    input.agent_type.as_deref(),
                    input.last_assistant_message.as_deref(),
                ),
            },
            "Notification" => {
                let quiet = input.notification_type.as_deref().is_some_and(|kind| QUIET_NOTIFICATIONS.contains(&kind));
                match hookkit::text(&input.message).filter(|_| !quiet) {
                    Some(message) => Decoded::Notify { event, agent, notice: hookkit::attention(&message) },
                    None => Decoded::Ignore { event: None },
                }
            }
            _ => Decoded::Ignore { event: Some(event) },
        })
    }

    fn render(&self, call: &GateCall, outcome: &GateOutcome) -> Option<String> {
        if call.event == "PreToolUse" {
            pre_tool_use_output(outcome)
        } else {
            permission_request_output(outcome)
        }
    }
}

/// Hook settings for a Latch home directory, with deadlines that end before
/// the timeouts [`install()`] writes.
pub fn hook_env(latch_home: &Path) -> HookEnv {
    HookEnv::with_timeouts(latch_home, GATE_HOOK_TIMEOUT_SECS, NOTIFY_HOOK_TIMEOUT_SECS)
}

/// The settings file in a Qwen Code configuration directory.
pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join("settings.json")
}

hookkit::hook_api!(Qwen, "Qwen Code");
hookkit::install_api!("Qwen Code");
