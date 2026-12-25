//! Crush: the `PreToolUse` hook asks `latchd` before each tool call.
//!
//! The hook can approve a call (Crush then skips its own permission
//! prompt), refuse it with a reason the model sees, and change fields of
//! the tool's input. See `docs/crush.md`.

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
pub const HARNESS: &str = "crush";

/// The name given to the daemon in `hello`.
pub const CLIENT_NAME: &str = "latch-hook-crush";

/// The `timeout`, in seconds, written for the `PreToolUse` hook.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeout`, in seconds, written for the hooks that only report.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The events Latch installs a hook for.
pub const HOOK_EVENTS: &[&str] = &["PreToolUse", "PermissionRequest", "TurnEnd"];

/// Crush's tool names and the names Latch policy uses for them.
pub const TOOL_NAMES: &[(&str, &str)] = &[
    ("bash", "Bash"),
    ("edit", "Edit"),
    ("multiedit", "MultiEdit"),
    ("write", "Write"),
    ("view", "Read"),
    ("ls", "LS"),
    ("glob", "Glob"),
    ("grep", "Grep"),
    ("fetch", "WebFetch"),
    ("web_fetch", "WebFetch"),
    ("agentic_fetch", "WebFetch"),
    ("web_search", "WebSearch"),
    ("todos", "TodoWrite"),
    ("question", "AskUserQuestion"),
    ("agent", "Agent"),
];

/// Tools that are a question to the user.
const NOT_GATED: &[&str] = &["AskUserQuestion"];

/// What the `PreToolUse` hook can do.
pub const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };

/// How the hooks are written in `crush.json`.
pub const SPEC: Spec = Spec {
    harness: HARNESS,
    layout: Layout::Flat,
    command_key: "command",
    timeout_key: "timeout",
    events: &[
        EventSpec { name: "PreToolUse", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "PermissionRequest", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "TurnEnd", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
    ],
    entry_fields: &[("name", "latch")],
    root_fields: &[],
    guard: false,
    powershell_key: None,
    off_switch: None,
};

/// The program and the directory of its global configuration.
pub const PROGRAM: Program = Program {
    names: &["crush"],
    config_dir: &[".config", "crush"],
    config_vars: &[("CRUSH_GLOBAL_CONFIG", &[]), ("XDG_CONFIG_HOME", &["crush"])],
};

/// One hook input. Only the event name is required; unknown fields are
/// ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// For example `PreToolUse`. Crush sends the name twice, under this key
    /// and under `event`; one of the two must be there.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub hook_event_name: Option<String>,
    /// The same name, under Crush's own key.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub event: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: Option<Value>,
    /// `TurnEnd`: the model's text for the turn.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub last_assistant_message: Option<String>,
}

/// The name Latch policy uses for a Crush tool. MCP tools already have the
/// form `mcp__<server>__<tool>`.
pub fn canonical_tool(native: &str) -> String {
    hookkit::canonical_tool(TOOL_NAMES, native)
}

/// The line printed for a `PreToolUse` verdict, or `None` to let Crush use
/// its own permission prompt.
pub fn pre_tool_use_output(outcome: &GateOutcome) -> Option<String> {
    let deny = |reason: &str| json!({ "version": 1, "decision": "deny", "reason": reason });
    let answer = match (outcome.verdict, &outcome.edited_args) {
        // `halt` ends the turn, not only this call.
        (Verdict::Deny, _) if outcome.stop_run => {
            json!({ "version": 1, "decision": "deny", "reason": hookkit::deny_reason(outcome), "halt": true })
        }
        (Verdict::Deny, _) => deny(&hookkit::deny_reason(outcome)),
        (Verdict::Allow, None) => json!({ "version": 1, "decision": "allow" }),
        (Verdict::Allow, Some(args)) if args.is_object() => {
            json!({ "version": 1, "decision": "allow", "updated_input": args })
        }
        (Verdict::Allow, Some(_)) => deny(hookkit::EDIT_NOT_APPLIED),
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    Some(hookkit::line(&answer))
}

struct Crush;

impl Harness for Crush {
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
        let event = hookkit::event_name(&[&input.hook_event_name, &input.event])?;
        // Crush does not tell the hook whether its prompts are turned off.
        let agent = hookkit::agent_info(env, HARNESS, input.session_id.as_deref(), input.cwd.as_deref(), false);
        // Event names are not case sensitive in Crush's configuration.
        Ok(match event.to_ascii_lowercase().as_str() {
            "pretooluse" => {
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
            // Fires only when Crush shows its own prompt: after Latch gave no
            // answer, the run now waits for someone at the terminal.
            "permissionrequest" => {
                let tool = hookkit::text(&input.tool_name).map(|native| canonical_tool(&native));
                let message = match tool {
                    Some(tool) => format!("Crush is waiting for permission to use {}", hookkit::label(&tool)),
                    None => "Crush is waiting for permission".to_owned(),
                };
                Decoded::Notify { event, agent, notice: hookkit::attention(&message) }
            }
            "turnend" => Decoded::Notify {
                event,
                agent,
                notice: hookkit::run_complete("completed", hookkit::text(&input.last_assistant_message)),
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

/// The global configuration file in Crush's configuration directory.
pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join("crush.json")
}

hookkit::hook_api!(Crush, "Crush");
hookkit::install_api!("Crush");
