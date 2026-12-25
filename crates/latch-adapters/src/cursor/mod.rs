//! Cursor (the editor's agent and the `cursor-agent` CLI): the
//! `beforeShellExecution` and `beforeMCPExecution` hooks ask `latchd` before
//! a shell command or an MCP tool runs.
//!
//! Cursor's own documentation could not be read when this adapter was
//! written. Every shape here comes from a third party's notes on that
//! documentation and is marked as an assumption in `docs/cursor.md`.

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
pub const HARNESS: &str = "cursor";

/// The name given to the daemon in `hello`.
pub const CLIENT_NAME: &str = "latch-hook-cursor";

/// The `timeout`, in seconds, written for the two gating hooks.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeout`, in seconds, written for the hook that only reports.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The events Latch installs a hook for.
pub const HOOK_EVENTS: &[&str] = &["beforeShellExecution", "beforeMCPExecution", "stop"];

/// The server name used for MCP tools: the hook input names the tool and
/// how the server is reached, but not the server.
pub const UNKNOWN_MCP_SERVER: &str = "unknown";

/// What the two gating hooks can do: refuse with a message for the model.
/// An `allow` is printed too, but Cursor may still ask on its own.
pub const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: false, can_cancel: false };

/// How the hooks are written in `hooks.json`.
pub const SPEC: Spec = Spec {
    harness: HARNESS,
    layout: Layout::Flat,
    command_key: "command",
    timeout_key: "timeout",
    events: &[
        EventSpec { name: "beforeShellExecution", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "beforeMCPExecution", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "stop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
    ],
    entry_fields: &[],
    root_fields: &[("version", 1)],
    guard: false,
    powershell_key: None,
    off_switch: None,
};

/// The programs and the configuration directory.
pub const PROGRAM: Program = Program { names: &["cursor-agent", "cursor"], config_dir: &[".cursor"], config_vars: &[] };

/// One hook input. Only the event name is required; unknown fields are
/// ignored. The input also carries the user's email address; it is not read.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// For example `beforeShellExecution`.
    pub hook_event_name: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub conversation_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cursor_version: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub workspace_roots: Vec<String>,
    /// `beforeShellExecution`: the command line. `beforeMCPExecution`: the
    /// command that starts the server, for a local server.
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    /// `beforeMCPExecution`: the tool's name on its server.
    #[serde(default)]
    pub tool_name: Option<String>,
    /// `beforeMCPExecution`: the arguments, as an object or as a string
    /// holding JSON.
    #[serde(default)]
    pub tool_input: Option<Value>,
    /// `stop`: `completed`, `aborted` or `error`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub status: Option<String>,
}

/// The line printed for a verdict, or `None` to let Cursor decide.
pub fn permission_output(outcome: &GateOutcome) -> Option<String> {
    let deny = |reason: &str| json!({ "permission": "deny", "user_message": reason, "agent_message": reason });
    let answer = match (outcome.verdict, &outcome.edited_args) {
        (Verdict::Deny, _) => deny(&hookkit::deny_reason(outcome)),
        (Verdict::Allow, None) => json!({ "permission": "allow" }),
        // Cursor's hooks cannot change what runs.
        (Verdict::Allow, Some(_)) => deny(hookkit::EDIT_NOT_APPLIED),
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    Some(hookkit::line(&answer))
}

struct Cursor;

impl Harness for Cursor {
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
        // The working directory can arrive empty; the first workspace root
        // stands in for it.
        let cwd = hookkit::text(&input.cwd).or_else(|| input.workspace_roots.first().cloned());
        let mut env = env.clone();
        if env.harness_version.is_none() {
            env.harness_version = hookkit::text(&input.cursor_version);
        }
        // Cursor does not tell the hook whether its prompts are turned off.
        let agent = hookkit::agent_info(&env, HARNESS, input.conversation_id.as_deref(), cwd.as_deref(), false);
        let event = input.hook_event_name.clone();
        let gate = |native: String, action: ActionInput| {
            Decoded::Gate(Box::new(GateCall {
                event: event.clone(),
                native_tool: native,
                request: GateRequest {
                    agent: agent.clone(),
                    action,
                    capabilities: CAPABILITIES,
                    diff: None,
                    run: None,
                },
            }))
        };
        Ok(match event.as_str() {
            "beforeShellExecution" => {
                let Some(command) = hookkit::text(&input.command) else { return Ok(Decoded::Ignore { event: None }) };
                let args = json!({ "command": command });
                gate("Shell".into(), ActionInput { tool: "Bash".into(), command: Some(command), args: Some(args), cwd })
            }
            "beforeMCPExecution" => {
                let Some(native) = hookkit::text(&input.tool_name) else { return Ok(Decoded::Ignore { event: None }) };
                let tool = format!("mcp__{UNKNOWN_MCP_SERVER}__{native}");
                gate(native, ActionInput { tool, command: None, args: hookkit::arguments(input.tool_input), cwd })
            }
            "stop" => {
                let outcome = match input.status.as_deref() {
                    Some("aborted") => "cancelled",
                    Some("error") => "failed",
                    _ => "completed",
                };
                Decoded::Notify { event, agent, notice: hookkit::run_complete(outcome, None) }
            }
            _ => Decoded::Ignore { event: Some(event) },
        })
    }

    fn render(&self, _call: &GateCall, outcome: &GateOutcome) -> Option<String> {
        permission_output(outcome)
    }
}

/// Hook settings for a Latch home directory, with deadlines that end before
/// the timeouts [`install()`] writes.
pub fn hook_env(latch_home: &Path) -> HookEnv {
    HookEnv::with_timeouts(latch_home, GATE_HOOK_TIMEOUT_SECS, NOTIFY_HOOK_TIMEOUT_SECS)
}

/// The user-level hooks file in Cursor's configuration directory.
pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join("hooks.json")
}

hookkit::hook_api!(Cursor, "Cursor");
hookkit::install_api!("Cursor");
