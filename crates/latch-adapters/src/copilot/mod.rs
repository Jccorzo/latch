//! GitHub Copilot CLI: the `PreToolUse` hook asks `latchd` before each tool
//! call.
//!
//! The hook can approve a call (Copilot CLI then skips its own approval
//! prompt), refuse it with a reason the model sees, and replace the
//! arguments. Copilot CLI is the one harness here that reads a failing
//! `preToolUse` hook command as a refusal, so the installed command ends in
//! `|| true`. See `docs/copilot.md`.

use std::path::{Path, PathBuf};

use latch_proto::event::Capabilities;
use latch_proto::local::{ActionInput, GateOutcome, Verdict};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::hookkit::detect::Program;
use crate::hookkit::install::{self, Change, EventSpec, Layout, Spec};
use crate::hookkit::{self, Decoded, GateCall, GateRequest, Harness, HookEnv};
use crate::settings_file::{backup_path, SettingsError};

/// Value of `harness` on events from this adapter, and the word after
/// `latch hook`.
pub const HARNESS: &str = "copilot";

/// The name given to the daemon in `hello`.
pub const CLIENT_NAME: &str = "latch-hook-copilot";

/// The `timeoutSec` written for the `PreToolUse` hook.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeoutSec` written for the hooks that only report.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The events Latch installs a hook for. The first three are written in
/// the spelling that makes Copilot CLI send Claude-Code-style input, with
/// the event's name in it and Claude Code's tool names.
pub const HOOK_EVENTS: &[&str] = &["PreToolUse", "Stop", "SubagentStop", "notification"];

/// The name of Latch's own file in Copilot CLI's `hooks` directory.
pub const HOOKS_FILE_NAME: &str = "latch.json";

/// Copilot CLI's own tool names and the names Latch policy uses for them.
/// With the event spelling Latch installs, Copilot CLI already sends the
/// names on the right; the table is for input in Copilot CLI's own style.
pub const TOOL_NAMES: &[(&str, &str)] = &[
    ("bash", "Bash"),
    ("powershell", "Bash"),
    ("view", "Read"),
    ("create", "Write"),
    ("edit", "Edit"),
    ("str_replace_editor", "Edit"),
    ("apply_patch", "Edit"),
    ("grep", "Grep"),
    ("rg", "Grep"),
    ("glob", "Glob"),
    ("web_fetch", "WebFetch"),
    ("web_search", "WebSearch"),
    ("ask_user", "AskUserQuestion"),
    ("update_todo", "TodoWrite"),
    ("task", "Agent"),
];

/// Tools that are a question to the user.
const NOT_GATED: &[&str] = &["AskUserQuestion"];

/// Notification types that mean someone is needed at the terminal. The
/// others report finished background work.
const ATTENTION_NOTIFICATIONS: &[&str] = &["permission_prompt", "elicitation_dialog", "agent_idle"];

/// What the `PreToolUse` hook can do.
pub const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false };

/// How the hooks are written in Latch's file in the `hooks` directory.
pub const SPEC: Spec = Spec {
    harness: HARNESS,
    layout: Layout::Flat,
    command_key: "bash",
    timeout_key: "timeoutSec",
    events: &[
        EventSpec { name: "PreToolUse", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "Stop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "SubagentStop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "notification", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
    ],
    entry_fields: &[("type", "command")],
    root_fields: &[("version", 1)],
    guard: true,
    powershell_key: Some("powershell"),
    off_switch: Some((&["disableAllHooks"], true)),
};

/// The program and its configuration directory.
pub const PROGRAM: Program =
    Program { names: &["copilot"], config_dir: &[".copilot"], config_vars: &[("COPILOT_HOME", &[])] };

/// One hook input. Only the event name is required; unknown fields are
/// ignored. Both of Copilot CLI's spellings of the other fields are read.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// For example `PreToolUse`. Copilot CLI sends it only for events
    /// configured under their Claude-Code-style names, and for
    /// `notification`.
    pub hook_event_name: String,
    #[serde(default, alias = "sessionId", deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    #[serde(default, alias = "toolName")]
    pub tool_name: Option<String>,
    /// The arguments, as an object or as a string holding JSON.
    #[serde(default, alias = "toolArgs")]
    pub tool_input: Option<Value>,
    /// `SubagentStop`: the subagent's id.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_id: Option<String>,
    /// `SubagentStop`: the kind of subagent.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_type: Option<String>,
    /// `SubagentStop`: the subagent's name, for example `explore`.
    #[serde(default, alias = "agentName", deserialize_with = "crate::lenient::lenient")]
    pub agent_name: Option<String>,
    /// `SubagentStop`: the name shown to the user, when there is one.
    #[serde(default, alias = "agentDisplayName", deserialize_with = "crate::lenient::lenient")]
    pub agent_display_name: Option<String>,
    /// `SubagentStop`: the subagent's final text. `response` in Copilot
    /// CLI's own spelling of the input.
    #[serde(default, alias = "response", deserialize_with = "crate::lenient::lenient")]
    pub last_assistant_message: Option<String>,
    /// `notification`: for example `permission_prompt`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub notification_type: Option<String>,
    /// `notification`: the text shown to the user.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub message: Option<String>,
}

/// The name Latch policy uses for a Copilot CLI tool.
pub fn canonical_tool(native: &str) -> String {
    hookkit::canonical_tool(TOOL_NAMES, native)
}

/// The line printed for a `PreToolUse` verdict, or `None` to let Copilot
/// CLI use its own approval prompt.
pub fn pre_tool_use_output(outcome: &GateOutcome) -> Option<String> {
    let deny = |reason: &str| json!({ "permissionDecision": "deny", "permissionDecisionReason": reason });
    let answer = match (outcome.verdict, &outcome.edited_args) {
        (Verdict::Deny, _) => deny(&hookkit::deny_reason(outcome)),
        (Verdict::Allow, None) => {
            json!({ "permissionDecision": "allow", "permissionDecisionReason": hookkit::allow_reason(outcome) })
        }
        (Verdict::Allow, Some(args)) if args.is_object() => json!({
            "permissionDecision": "allow",
            "permissionDecisionReason": hookkit::allow_reason(outcome),
            "modifiedArgs": args,
        }),
        (Verdict::Allow, Some(_)) => deny(hookkit::EDIT_NOT_APPLIED),
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    Some(hookkit::line(&answer))
}

struct Copilot;

impl Harness for Copilot {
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
        // Copilot CLI does not tell the hook whether it runs without asking.
        let agent = hookkit::agent_info(env, HARNESS, input.session_id.as_deref(), input.cwd.as_deref(), false);
        let agent = hookkit::of_subagent(agent, &input.agent_id, &input.agent_type);
        let event = input.hook_event_name.clone();
        Ok(match event.as_str() {
            "PreToolUse" | "preToolUse" => {
                let Some(native) = hookkit::text(&input.tool_name) else { return Ok(Decoded::Ignore { event: None }) };
                let tool = canonical_tool(&native);
                if NOT_GATED.contains(&tool.as_str()) {
                    return Ok(Decoded::Ignore { event: None });
                }
                let args = hookkit::arguments(input.tool_input);
                let command = if tool == "Bash" { hookkit::string_field(args.as_ref(), "command") } else { None };
                Decoded::Gate(Box::new(GateCall {
                    event,
                    native_tool: native,
                    request: GateRequest {
                        agent,
                        action: ActionInput { tool, command, args, cwd: input.cwd },
                        capabilities: CAPABILITIES,
                        diff: None,
                        run: None,
                    },
                }))
            }
            // The input has no text for a finished turn.
            "Stop" | "agentStop" => Decoded::Notify { event, agent, notice: hookkit::run_complete("completed", None) },
            // Copilot CLI does not send this for its built-in
            // `general-purpose` agent.
            "SubagentStop" | "subagentStop" => Decoded::Notify {
                event,
                agent,
                notice: hookkit::subagent_complete(
                    input.agent_display_name.as_deref().or(input.agent_name.as_deref()),
                    input.last_assistant_message.as_deref(),
                ),
            },
            "Notification" | "notification" => {
                let wanted =
                    input.notification_type.as_deref().is_some_and(|kind| ATTENTION_NOTIFICATIONS.contains(&kind));
                match hookkit::text(&input.message).filter(|_| wanted) {
                    Some(message) => Decoded::Notify { event, agent, notice: hookkit::attention(&message) },
                    None => Decoded::Ignore { event: None },
                }
            }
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

/// Latch's own hooks file in a Copilot CLI configuration directory:
/// `hooks/latch.json`. Copilot CLI reads every `*.json` file in that
/// directory, so the user's files are never edited.
pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join("hooks").join(HOOKS_FILE_NAME)
}

/// The command line written into the hooks file. It ends in `|| true`:
/// Copilot CLI refuses the tool call when a `preToolUse` hook command exits
/// with an error, which is what a missing or broken `latch` binary would do.
pub fn hook_command(latch_binary: &Path) -> Result<String, SettingsError> {
    install::hook_command(&SPEC, latch_binary)
}

/// Writes Latch's hooks file at `path`, or brings it up to date. Installing
/// twice changes nothing the second time. A file that is not valid JSON, or
/// not laid out as documented, is left untouched.
///
/// On Windows each entry also gets `powershell`, the key Copilot CLI reads
/// there in place of `bash`.
pub fn install(path: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    install::install(&SPEC, path, latch_binary)
}

/// Like [`install()`], for a named platform and not the one this was built
/// for.
pub fn install_for(path: &Path, latch_binary: &Path, windows: bool) -> Result<Change, SettingsError> {
    install::install_for(&SPEC, path, latch_binary, windows)
}

/// The command line written under `powershell` on Windows. It ends in
/// `; exit 0` for the same reason [`hook_command`] ends in `|| true`.
pub fn powershell_command(latch_binary: &Path) -> Result<String, SettingsError> {
    install::powershell_command(&SPEC, latch_binary)
}

/// Removes Latch's hooks from the file at `path`, and the file itself when
/// nothing but the version number is left in it.
pub fn uninstall(path: &Path) -> Result<Change, SettingsError> {
    let change = install::uninstall(&SPEC, path)?;
    if install::holds_only_latch_hooks(&SPEC, &change.path) {
        std::fs::remove_file(&change.path)
            .map_err(|source| SettingsError::Write { path: change.path.clone(), source })?;
        // The backup of an earlier version goes too, when that version held
        // nothing of the user's.
        let backup = backup_path(&change.path);
        if install::holds_only_latch_hooks(&SPEC, &backup) {
            let _ = std::fs::remove_file(&backup);
        }
    }
    Ok(change)
}

/// The events that have a Latch hook in the file at `path`.
pub fn installed_events(path: &Path) -> Result<Vec<String>, SettingsError> {
    install::installed_events(&SPEC, path)
}

hookkit::hook_api!(Copilot, "GitHub Copilot CLI");
