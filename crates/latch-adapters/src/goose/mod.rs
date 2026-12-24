//! Goose: the `PreToolUse` hook asks `latchd` before each tool call.
//!
//! The hook can refuse a call with a reason the model sees. It cannot
//! approve a call past Goose's own approval settings, and it cannot change
//! arguments. Goose reads hooks from plugins, so Latch installs a small
//! plugin of its own. See `docs/goose.md`.

use std::path::{Path, PathBuf};

use latch_proto::event::Capabilities;
use latch_proto::local::{ActionInput, GateOutcome, Verdict};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::hookkit::detect::Program;
use crate::hookkit::install::{self, Change, ChangeKind, EventSpec, Layout, Spec};
use crate::hookkit::{self, Decoded, GateCall, GateRequest, Harness, HookEnv};
use crate::ordered_json::Node;
use crate::settings_file::{backup_path, load, save, SettingsError};

/// Value of `harness` on events from this adapter, and the word after
/// `latch hook`.
pub const HARNESS: &str = "goose";

/// The name given to the daemon in `hello`.
pub const CLIENT_NAME: &str = "latch-hook-goose";

/// The `timeout`, in seconds, written for the `PreToolUse` hook.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeout`, in seconds, written for the hook that only reports.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The events Latch installs a hook for.
pub const HOOK_EVENTS: &[&str] = &["PreToolUse", "Stop"];

/// The name of Latch's plugin, and of its directory.
pub const PLUGIN_NAME: &str = "latch";

/// Goose's built-in tool names and the names Latch policy uses for them.
pub const TOOL_NAMES: &[(&str, &str)] =
    &[("shell", "Bash"), ("write", "Write"), ("edit", "Edit"), ("tree", "LS"), ("read_image", "Read")];

/// What the `PreToolUse` hook can do.
pub const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: false, can_cancel: false };

/// How the hooks are written in the plugin's `hooks/hooks.json`.
pub const SPEC: Spec = Spec {
    harness: HARNESS,
    layout: Layout::Groups,
    command_key: "command",
    timeout_key: "timeout",
    events: &[
        EventSpec { name: "PreToolUse", timeout: GATE_HOOK_TIMEOUT_SECS, matcher: None },
        EventSpec { name: "Stop", timeout: NOTIFY_HOOK_TIMEOUT_SECS, matcher: None },
    ],
    entry_fields: &[("type", "command")],
    root_fields: &[],
    guard: false,
    powershell_key: None,
    off_switch: None,
};

/// The program and its configuration directory. Plugins are not kept there;
/// see [`plugin_dir`].
pub const PROGRAM: Program = Program { names: &["goose"], config_dir: &[".config", "goose"], config_vars: &[] };

/// One hook input. Only the event name is required; unknown fields are
/// ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// For example `PreToolUse`. Goose sends the name as `event`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub event: Option<String>,
    /// The same name under the key other harnesses use, accepted in case
    /// Goose adds it.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub hook_event_name: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: Option<Value>,
    /// `Stop`: the model's final text.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub last_assistant_message: Option<String>,
}

/// The name Latch policy uses for a Goose tool. Tools of an extension are
/// named `<extension>__<tool>` and become `mcp__<extension>__<tool>`.
pub fn canonical_tool(native: &str) -> String {
    if native.contains("__") && !native.starts_with("mcp__") {
        return format!("mcp__{native}");
    }
    hookkit::canonical_tool(TOOL_NAMES, native)
}

/// The line printed for a `PreToolUse` verdict, or `None` for no opinion.
/// Goose accepts only an empty answer, `allow` or `block`; anything else
/// counts as a failed hook.
pub fn pre_tool_use_output(outcome: &GateOutcome) -> Option<String> {
    let block = |reason: &str| Some(hookkit::line(&json!({ "decision": "block", "reason": reason })));
    match (outcome.verdict, &outcome.edited_args) {
        (Verdict::Deny, _) => block(&hookkit::deny_reason(outcome)),
        // Goose's hooks cannot change what runs.
        (Verdict::Allow, Some(_)) => block(hookkit::EDIT_NOT_APPLIED),
        // Goose goes on to its own approval settings either way. A verdict
        // this build does not know is no opinion either.
        _ => None,
    }
}

struct Goose;

impl Harness for Goose {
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
        let event = hookkit::event_name(&[&input.event, &input.hook_event_name])?;
        // Goose does not tell the hook which approval mode is on.
        let agent = hookkit::agent_info(env, HARNESS, input.session_id.as_deref(), input.working_dir.as_deref(), false);
        Ok(match event.as_str() {
            "PreToolUse" => {
                let Some(native) = hookkit::text(&input.tool_name) else { return Ok(Decoded::Ignore { event: None }) };
                let tool = canonical_tool(&native);
                let command =
                    if tool == "Bash" { hookkit::string_field(input.tool_input.as_ref(), "command") } else { None };
                Decoded::Gate(Box::new(GateCall {
                    event,
                    native_tool: native,
                    request: GateRequest {
                        agent,
                        action: ActionInput { tool, command, args: input.tool_input, cwd: input.working_dir },
                        capabilities: CAPABILITIES,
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

/// The directory of Latch's plugin for a user whose home directory is
/// `home`: `.agents/plugins/latch`. Goose reads user plugins from
/// `.agents/plugins`, a directory it shares with other tools.
pub fn plugin_dir(home: &Path) -> PathBuf {
    home.join(".agents").join("plugins").join(PLUGIN_NAME)
}

fn manifest_path(plugin_dir: &Path) -> PathBuf {
    plugin_dir.join("plugin.json")
}

/// The hooks file inside the plugin directory.
pub fn hooks_path(plugin_dir: &Path) -> PathBuf {
    plugin_dir.join("hooks").join("hooks.json")
}

/// The command line written into the plugin's hooks file.
pub fn hook_command(latch_binary: &Path) -> Result<String, SettingsError> {
    install::hook_command(&SPEC, latch_binary)
}

/// Writes Latch's plugin into `plugin_dir`: a `plugin.json` that names it,
/// when there is none, and the hooks in `hooks/hooks.json`. Installing twice
/// changes nothing the second time. The returned change describes the hooks
/// file.
pub fn install(plugin_dir: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    // The hooks file first: when it cannot be edited, nothing is written.
    let mut change = install::install(&SPEC, &hooks_path(plugin_dir), latch_binary)?;
    let manifest = load(&manifest_path(plugin_dir))?;
    if manifest.original.is_none() {
        let content = Node::object([
            ("name", Node::string(PLUGIN_NAME)),
            ("version", Node::string("1.0.0")),
            ("description", Node::string("Asks Latch before a tool call runs, so it can be approved from a phone.")),
        ]);
        save(&manifest, &content)?;
        if change.kind == ChangeKind::Unchanged {
            change.kind = ChangeKind::Updated;
        }
    }
    Ok(change)
}

/// Removes Latch's hooks from the plugin in `plugin_dir`. When no hook is
/// left, the hooks file, the `plugin.json` Latch wrote and the directories
/// they leave empty are removed too. Files Latch did not write stay.
pub fn uninstall(plugin_dir: &Path) -> Result<Change, SettingsError> {
    let hooks_file = hooks_path(plugin_dir);
    let change = install::uninstall(&SPEC, &hooks_file)?;
    let no_hooks_left = install::holds_only_latch_hooks(&SPEC, &hooks_file);
    if no_hooks_left {
        let manifest = manifest_path(plugin_dir);
        let ours = load(&manifest)
            .ok()
            .is_some_and(|loaded| loaded.root.get("name").and_then(Node::as_str) == Some(PLUGIN_NAME));
        // Removing is best effort: a file that is already gone, or a
        // directory that still holds something, is left as it is.
        let _ = std::fs::remove_file(&hooks_file);
        // The backup of an earlier version of the file goes too, when that
        // version held nothing of the user's.
        let backup = backup_path(&change.path);
        if install::holds_only_latch_hooks(&SPEC, &backup) {
            let _ = std::fs::remove_file(&backup);
        }
        if ours {
            let _ = std::fs::remove_file(&manifest);
        }
        let _ = std::fs::remove_dir(plugin_dir.join("hooks"));
        let _ = std::fs::remove_dir(plugin_dir);
    }
    Ok(change)
}

/// The events that have a Latch hook in the plugin in `plugin_dir`.
pub fn installed_events(plugin_dir: &Path) -> Result<Vec<String>, SettingsError> {
    install::installed_events(&SPEC, &hooks_path(plugin_dir))
}

hookkit::hook_api!(Goose, "Goose");
