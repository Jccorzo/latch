//! Gemini CLI: the `BeforeTool` hook asks `latchd` before each tool call.
//!
//! What the hook can do in Gemini CLI: block a call and give the model the
//! reason, and replace the call's arguments. It cannot approve a call past
//! Gemini CLI's own confirmation: after an `allow`, Gemini CLI still applies
//! its own policy and may still ask at the terminal. See `docs/gemini.md`.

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
pub const HARNESS: &str = "gemini";

/// The name given to the daemon in `hello`.
pub const CLIENT_NAME: &str = "latch-hook-gemini";

/// The `timeout` written for the `BeforeTool` hook. Gemini CLI counts in
/// milliseconds.
pub const GATE_HOOK_TIMEOUT_MS: u64 = 600_000;

/// The `timeout`, in milliseconds, written for the hooks that only report.
pub const NOTIFY_HOOK_TIMEOUT_MS: u64 = 10_000;

/// The events Latch installs a hook for.
pub const HOOK_EVENTS: &[&str] = &["BeforeTool", "AfterAgent", "Notification"];

/// Gemini CLI's tool names and the names Latch policy uses for them.
pub const TOOL_NAMES: &[(&str, &str)] = &[
    ("run_shell_command", "Bash"),
    ("write_file", "Write"),
    ("replace", "Edit"),
    ("read_file", "Read"),
    ("read_many_files", "Read"),
    ("list_directory", "LS"),
    ("glob", "Glob"),
    ("grep_search", "Grep"),
    ("web_fetch", "WebFetch"),
    ("google_web_search", "WebSearch"),
    ("write_todos", "TodoWrite"),
    ("ask_user", "AskUserQuestion"),
    ("enter_plan_mode", "EnterPlanMode"),
    ("exit_plan_mode", "ExitPlanMode"),
    ("invoke_agent", "Agent"),
];

/// Tools that are a question to the user. Asking the phone first would ask
/// twice.
const NOT_GATED: &[&str] = &["ask_user"];

/// What the `BeforeTool` hook can do.
pub const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };

/// How the hooks are written in `settings.json`.
pub const SPEC: Spec = Spec {
    harness: HARNESS,
    layout: Layout::Groups,
    command_key: "command",
    timeout_key: "timeout",
    events: &[
        EventSpec { name: "BeforeTool", timeout: GATE_HOOK_TIMEOUT_MS, matcher: None },
        EventSpec { name: "AfterAgent", timeout: NOTIFY_HOOK_TIMEOUT_MS, matcher: None },
        EventSpec { name: "Notification", timeout: NOTIFY_HOOK_TIMEOUT_MS, matcher: None },
    ],
    entry_fields: &[("type", "command"), ("name", "latch")],
    root_fields: &[],
    guard: false,
    powershell_key: None,
    off_switch: Some((&["hooksConfig", "enabled"], false)),
};

/// The program and its configuration directory.
pub const PROGRAM: Program = Program { names: &["gemini"], config_dir: &[".gemini"], config_vars: &[] };

/// One hook input. Only the event name is required; unknown fields are
/// ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// For example `BeforeTool`.
    pub hook_event_name: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: Option<Value>,
    /// Present for tools of an MCP server.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub mcp_context: Option<McpContext>,
    /// `AfterAgent`: the model's final text.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub prompt_response: Option<String>,
    /// `Notification`: for example `ToolPermission`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub notification_type: Option<String>,
    /// `Notification`: the text shown to the user.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub message: Option<String>,
}

/// Where an MCP tool comes from.
#[derive(Debug, Clone, Deserialize)]
pub struct McpContext {
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub server_name: Option<String>,
    /// The tool's name on the server.
    #[serde(default)]
    pub tool_name: Option<String>,
}

/// The name Latch policy uses for a Gemini CLI tool. MCP tools become
/// `mcp__<server>__<tool>` when the input says which server they are from.
pub fn canonical_tool(native: &str, mcp: Option<&McpContext>) -> String {
    if let Some(McpContext { server_name: Some(server), tool_name: Some(tool) }) = mcp {
        return format!("mcp__{server}__{tool}");
    }
    hookkit::canonical_tool(TOOL_NAMES, native)
}

/// The line printed for a `BeforeTool` verdict, or `None` for no opinion.
pub fn before_tool_output(outcome: &GateOutcome) -> Option<String> {
    match (outcome.verdict, &outcome.edited_args) {
        // `continue: false` ends the agent's loop, not only this call.
        (Verdict::Deny, _) if outcome.stop_run => {
            let reason = hookkit::deny_reason(outcome);
            let answer = json!({ "decision": "deny", "reason": reason, "continue": false, "stopReason": reason });
            Some(hookkit::line(&answer))
        }
        (Verdict::Deny, _) => Some(deny(&hookkit::deny_reason(outcome))),
        (Verdict::Allow, Some(args)) if args.is_object() => Some(hookkit::line(&json!({
            "decision": "allow",
            "hookSpecificOutput": { "hookEventName": "BeforeTool", "tool_input": args },
        }))),
        (Verdict::Allow, Some(_)) => Some(deny(hookkit::EDIT_NOT_APPLIED)),
        // Gemini CLI goes on to its own checks either way. `ask` is never
        // printed: it would force a prompt at a terminal nobody may be at.
        // A verdict this build does not know is no opinion either.
        _ => None,
    }
}

fn deny(reason: &str) -> String {
    hookkit::line(&json!({ "decision": "deny", "reason": reason }))
}

struct Gemini;

impl Harness for Gemini {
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
        // Gemini CLI does not tell the hook which approval mode is on.
        let agent = hookkit::agent_info(env, HARNESS, input.session_id.as_deref(), input.cwd.as_deref(), false);
        let event = input.hook_event_name.clone();
        Ok(match event.as_str() {
            "BeforeTool" => {
                let Some(native) = hookkit::text(&input.tool_name) else { return Ok(Decoded::Ignore { event: None }) };
                if NOT_GATED.contains(&native.as_str()) {
                    return Ok(Decoded::Ignore { event: None });
                }
                let tool = canonical_tool(&native, input.mcp_context.as_ref());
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
            "AfterAgent" => Decoded::Notify {
                event,
                agent,
                notice: hookkit::run_complete("completed", hookkit::text(&input.prompt_response)),
            },
            "Notification" => match hookkit::text(&input.message) {
                Some(message) => Decoded::Notify { event, agent, notice: hookkit::attention(&message) },
                None => Decoded::Ignore { event: None },
            },
            _ => Decoded::Ignore { event: Some(event) },
        })
    }

    fn render(&self, _call: &GateCall, outcome: &GateOutcome) -> Option<String> {
        before_tool_output(outcome)
    }
}

/// Hook settings for a Latch home directory, with deadlines that end before
/// the timeouts [`install()`] writes.
pub fn hook_env(latch_home: &Path) -> HookEnv {
    HookEnv::with_timeouts(latch_home, GATE_HOOK_TIMEOUT_MS / 1000, NOTIFY_HOOK_TIMEOUT_MS / 1000)
}

/// The settings file in a Gemini CLI configuration directory.
pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join("settings.json")
}

hookkit::hook_api!(Gemini, "Gemini CLI");
hookkit::install_api!("Gemini CLI");
