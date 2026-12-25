//! Adding and removing Latch's hooks in a Claude Code `settings.json`.
//!
//! Claude Code keeps hooks under the `hooks` key: one array of "matcher
//! groups" per event, each group holding an array of handlers.
//!
//! ```json
//! {
//!   "hooks": {
//!     "PreToolUse": [
//!       { "hooks": [ { "type": "command", "command": "/usr/local/bin/latch hook claude", "timeout": 600 } ] }
//!     ]
//!   }
//! }
//! ```
//!
//! Latch adds one group with no `matcher` (so it runs for every tool and
//! every notification type) to each event in [`events_for`], after any
//! groups the user already has. Nothing else in the file is changed: other
//! keys, other events and the user's own handlers stay as they are, in the
//! same order.
//!
//! Which events that are depends on the version of Claude Code. One that
//! does not know an event warns about the settings file at every start of a
//! session, so the events that came late are written only for a version that
//! is known to have them ([`has_all_events`]).
//!
//! A command handler has two forms ([`CommandForm`]), and the installer
//! picks by platform:
//!
//! - Away from Windows, the "shell form": a single `command` string,
//!   `<binary> hook claude`, quoted for a POSIX shell. A Claude Code that
//!   does not know `args` would run the bare binary without `hook claude`;
//!   the shell form means the same thing to every version that has command
//!   hooks.
//! - On Windows, the "exec form": `command` is the path of `latch.exe`
//!   and `args` is `["hook", "claude"]`. Claude Code starts the program
//!   directly, so no shell reads the path and nothing has to be quoted.
//!   POSIX quoting, which the shell form uses, is wrong for both `cmd.exe`
//!   and PowerShell. To verify: this was not run on Windows, and it is
//!   not known what a Claude Code too old to know `args` does with such an
//!   entry. If it runs `latch.exe` with no arguments, no hook runs and
//!   every call goes ahead unasked, so `latch` given no arguments must
//!   exit without code 2.
//!
//! A Latch handler is recognised by what it runs, in either form: a
//! program named `latch` with exactly the arguments `hook claude`. That is
//! how a second install finds the first, and how an install from a new
//! location updates the old entry instead of adding another. An entry in
//! the other form is rewritten into the platform's form on install, and
//! removed like any other on uninstall.

use std::path::{Path, PathBuf};

use super::follow::{has_all_events, FOLLOW_EVENTS};
use super::hook::GateOn;
use crate::ordered_json::Node;
use crate::settings_file::{load, save, SettingsError};
use crate::shellwords;

/// The events Latch registers a hook for with every version of Claude Code.
/// A version that has them all gets [`FOLLOW_EVENTS`], which holds these
/// too. `PostToolUse` is left out on purpose; see the hook module.
pub const HOOK_EVENTS: &[&str] = &["PreToolUse", "Notification", "Stop", "SubagentStop"];

/// The event that asks for a decision with [`GateOn::PermissionPrompts`].
/// With [`GateOn::EveryToolCall`] its hook only reports.
pub const PERMISSION_EVENT: &str = "PermissionRequest";

/// The `timeout`, in seconds, written for the hooks that wait for a
/// decision. This is how long Claude Code lets the hook wait for the phone.
/// It is the default Claude Code documents for command hooks, written out so
/// the hook's own deadline can be set just below it.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeout`, in seconds, written for the hooks that only report.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The arguments that follow the binary in the hook command.
const HOOK_ARGS: [&str; 2] = ["hook", "claude"];

/// Whether a call changed the settings file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// The file already had what was asked for. Nothing was written.
    Unchanged,
    /// There was no file; one was written.
    Created,
    /// The file was rewritten.
    Updated,
}

/// What [`install`] or [`uninstall`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
    pub kind: ChangeKind,
    /// The settings file, with symbolic links followed.
    pub path: PathBuf,
    /// The backup written by this call. `None` when nothing was written, when
    /// the file is new, or when a backup from an earlier change exists.
    pub backup: Option<PathBuf>,
    /// The events whose entries were added, changed or removed.
    pub events: Vec<String>,
    /// True when the file sets `disableAllHooks`, which stops Claude Code
    /// from running any hook from it, including Latch's.
    pub hooks_disabled: bool,
}

/// How a command handler names the program and its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandForm {
    /// `"command": "/path/latch hook claude"`: one string, run by a shell.
    Shell,
    /// `"command": "C:\\path\\latch.exe", "args": ["hook", "claude"]`: the
    /// program is started directly.
    Exec,
}

impl CommandForm {
    /// The form [`install`] writes on this platform: [`CommandForm::Exec`]
    /// on Windows, [`CommandForm::Shell`] everywhere else.
    pub fn for_platform() -> CommandForm {
        if cfg!(windows) {
            CommandForm::Exec
        } else {
            CommandForm::Shell
        }
    }
}

fn binary_text(latch_binary: &Path) -> Result<&str, SettingsError> {
    latch_binary
        .to_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| SettingsError::BadArgument("the path of the latch binary is empty or not UTF-8".into()))
}

/// The shell-form command line for `latch_binary`, quoted for a POSIX
/// shell. On Windows the installer writes the exec form and not this.
pub fn hook_command(latch_binary: &Path) -> Result<String, SettingsError> {
    Ok(format!("{} {}", shellwords::quote(binary_text(latch_binary)?), HOOK_ARGS.join(" ")))
}

/// What an install writes into each Latch handler.
#[derive(Debug, Clone)]
struct Wanted {
    /// The value of `command`.
    command: String,
    /// The value of `args`: present in the exec form only.
    args: Option<Node>,
    /// Which events wait for a decision, and so get the longer time.
    gate_on: GateOn,
}

impl Wanted {
    fn new(latch_binary: &Path, gate_on: GateOn, form: CommandForm) -> Result<Wanted, SettingsError> {
        Ok(match form {
            CommandForm::Shell => Wanted { command: hook_command(latch_binary)?, args: None, gate_on },
            CommandForm::Exec => Wanted {
                command: binary_text(latch_binary)?.to_owned(),
                args: Some(Node::Array(HOOK_ARGS.iter().map(|arg| Node::string(*arg)).collect())),
                gate_on,
            },
        })
    }

    fn timeout_secs(&self, event: &str) -> u64 {
        let waits = event == "PreToolUse" || (event == PERMISSION_EVENT && self.gate_on == GateOn::PermissionPrompts);
        if waits {
            GATE_HOOK_TIMEOUT_SECS
        } else {
            NOTIFY_HOOK_TIMEOUT_SECS
        }
    }
}

/// Adds Latch's hooks to the Claude Code settings file at `settings_path`,
/// or brings existing Latch entries up to date. Installing twice changes
/// nothing the second time.
///
/// `version` is the version of the Claude Code that reads the file, when it
/// is known. It decides which events get a hook ([`events_for`]).
///
/// `latch_binary` should be an absolute path: the hook runs with whatever
/// `PATH` Claude Code was started with.
///
/// A file that is not valid JSON, or that has `hooks` in a shape Claude Code
/// does not document, is left untouched and an error is returned.
pub fn install(settings_path: &Path, latch_binary: &Path, version: Option<&str>) -> Result<Change, SettingsError> {
    install_with(settings_path, latch_binary, version, GateOn::EveryToolCall)
}

/// Like [`install`], for a chosen way of asking. The hook has to run with
/// the same choice ([`HookEnv::gate_on`](super::HookEnv)).
pub fn install_with(
    settings_path: &Path,
    latch_binary: &Path,
    version: Option<&str>,
    gate_on: GateOn,
) -> Result<Change, SettingsError> {
    install_in_form(settings_path, latch_binary, version, gate_on, CommandForm::for_platform())
}

/// Like [`install_with`], writing the handlers in the given form and not
/// the platform's. An existing Latch entry in the other form is rewritten.
pub fn install_in_form(
    settings_path: &Path,
    latch_binary: &Path,
    version: Option<&str>,
    gate_on: GateOn,
    form: CommandForm,
) -> Result<Change, SettingsError> {
    let wanted = Wanted::new(latch_binary, gate_on, form)?;
    apply(settings_path, Some((&wanted, events_for(version, gate_on))))
}

/// The events that get a hook, in the order they are written: everything
/// that is needed to follow a session ([`FOLLOW_EVENTS`]) when this
/// `version` of Claude Code has it, and [`HOOK_EVENTS`] when it does not or
/// is not known.
///
/// With [`GateOn::PermissionPrompts`] sessions are not followed:
/// `PermissionRequest` waits for a decision there, and can't report too.
pub fn events_for(version: Option<&str>, gate_on: GateOn) -> Vec<&'static str> {
    match gate_on {
        GateOn::EveryToolCall if version.is_some_and(has_all_events) => FOLLOW_EVENTS.to_vec(),
        GateOn::EveryToolCall => HOOK_EVENTS.to_vec(),
        // Next to `PreToolUse`, the other event that waits for a decision.
        GateOn::PermissionPrompts => {
            HOOK_EVENTS[..1].iter().chain(&[PERMISSION_EVENT]).chain(&HOOK_EVENTS[1..]).copied().collect()
        }
    }
}

/// Removes every Latch hook from the settings file at `settings_path`, and
/// the groups, event lists and `hooks` object that this leaves empty. The
/// user's own hooks and all other settings stay. The backup file is kept.
pub fn uninstall(settings_path: &Path) -> Result<Change, SettingsError> {
    apply(settings_path, None)
}

/// The program a handler runs, when the handler is Latch's: the first
/// word of a shell-form `command`, or the `command` of an exec-form entry.
/// `None` for any other handler. For callers that show or check which
/// `latch` a settings file points at.
pub fn handler_program(handler: &Node) -> Option<String> {
    if !is_latch_handler(handler) {
        return None;
    }
    let command = handler.get("command").and_then(Node::as_str)?;
    match handler.get("args") {
        Some(_) => Some(command.to_owned()),
        None => shellwords::split(command)?.into_iter().next(),
    }
}

/// The events that have a Latch hook in the settings file at
/// `settings_path`, in file order. Empty when the file is missing.
pub fn installed_events(settings_path: &Path) -> Result<Vec<String>, SettingsError> {
    let loaded = load(settings_path)?;
    let mut found = Vec::new();
    let events = loaded.root.get("hooks").and_then(Node::as_object).into_iter().flatten();
    for (event, groups) in events {
        let handlers = groups
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|group| group.get("hooks").and_then(Node::as_array))
            .flatten();
        if handlers.into_iter().any(is_latch_handler) {
            found.push(event.clone());
        }
    }
    Ok(found)
}

fn apply(settings_path: &Path, wanted: Option<(&Wanted, Vec<&'static str>)>) -> Result<Change, SettingsError> {
    let loaded = load(settings_path)?;
    let mut root = loaded.root.clone();
    let (command, on) = match &wanted {
        Some((command, on)) => (Some(*command), on.as_slice()),
        None => (None, &[][..]),
    };
    let events = edit(&mut root, command, on, settings_path)?;
    let hooks_disabled = root.get("disableAllHooks") == Some(&Node::Bool(true));
    if root == loaded.root {
        return Ok(Change {
            kind: ChangeKind::Unchanged,
            path: loaded.real_path,
            backup: None,
            events: Vec::new(),
            hooks_disabled,
        });
    }
    let backup = save(&loaded, &root)?;
    let kind = if loaded.original.is_some() { ChangeKind::Updated } else { ChangeKind::Created };
    Ok(Change { kind, path: loaded.real_path, backup, events, hooks_disabled })
}

/// Changes `root` so that it has exactly one up-to-date Latch handler on
/// each event in `on` (`command` is `Some`), or none anywhere (`command` is
/// `None`). Returns the events that changed.
fn edit(root: &mut Node, command: Option<&Wanted>, on: &[&str], path: &Path) -> Result<Vec<String>, SettingsError> {
    let shape = |what: String| SettingsError::UnexpectedShape { path: path.to_owned(), what };
    let mut touched = Vec::new();
    if root.get("hooks").is_none() {
        if command.is_none() {
            return Ok(touched);
        }
        root.set("hooks", Node::Object(Vec::new()));
    }
    let events = root
        .get_mut("hooks")
        .and_then(Node::as_object_mut)
        .ok_or_else(|| shape("`hooks` is not a JSON object".into()))?;

    for (event, groups) in events.iter_mut() {
        // Events that are not asked for, for example one registered by an
        // older version or for another `GateOn`, are cleaned the same way
        // as on uninstall.
        let wanted = command.filter(|_| on.contains(&event.as_str())).map(|c| handler(event, c));
        let Some(groups) = groups.as_array_mut() else {
            if wanted.is_some() {
                return Err(shape(format!("`hooks.{event}` is not a JSON array")));
            }
            continue;
        };
        let before = groups.clone();
        let mut kept_one = false;
        groups.retain_mut(|group| {
            let Some(handlers) = group.get_mut("hooks").and_then(Node::as_array_mut) else { return true };
            let had_handlers = !handlers.is_empty();
            handlers.retain_mut(|existing| {
                if !is_latch_handler(existing) {
                    return true;
                }
                match &wanted {
                    Some(wanted) if !kept_one => {
                        kept_one = true;
                        bring_up_to_date(existing, wanted);
                        true
                    }
                    // Not wanted on this event, or a second copy.
                    _ => false,
                }
            });
            // Drop a group only when removing Latch's handler emptied it.
            !(had_handlers && handlers.is_empty())
        });
        if let Some(wanted) = wanted {
            if !kept_one {
                groups.push(group_of(wanted));
            }
        }
        if *groups != before {
            touched.push(event.clone());
        }
    }
    events.retain(|(event, groups)| !(touched.contains(event) && groups.as_array().is_some_and(Vec::is_empty)));

    if let Some(command) = command {
        for event in on {
            if !events.iter().any(|(name, _)| name == event) {
                events.push(((*event).to_owned(), Node::Array(vec![group_of(handler(event, command))])));
                touched.push((*event).to_owned());
            }
        }
    } else if events.is_empty() && !touched.is_empty() {
        root.remove("hooks");
    }
    Ok(touched)
}

fn handler(event: &str, wanted: &Wanted) -> Node {
    let mut fields = vec![("type", Node::string("command")), ("command", Node::string(&wanted.command))];
    if let Some(args) = &wanted.args {
        fields.push(("args", args.clone()));
    }
    fields.push(("timeout", Node::integer(wanted.timeout_secs(event))));
    Node::object(fields)
}

fn group_of(handler: Node) -> Node {
    Node::object([("hooks", Node::Array(vec![handler]))])
}

/// Sets the command, arguments and timeout of an existing Latch handler,
/// keeping any other field the user added to it. The entry ends up in the
/// form of `wanted`: `args` is set for the exec form and removed for the
/// shell form, where `command` holds the arguments already. Leaving a
/// stale `args` next to a shell-form command, or dropping `args` from an
/// exec-form one, would each change what Claude Code runs.
fn bring_up_to_date(existing: &mut Node, wanted: &Node) {
    if wanted.get("args").is_none() {
        existing.remove("args");
    }
    for key in ["command", "args", "timeout"] {
        if let Some(value) = wanted.get(key) {
            if existing.get(key) != Some(value) {
                existing.set(key, value.clone());
            }
        }
    }
}

/// True for a command handler that runs `latch hook claude`, in shell form
/// (`"command": "/path/latch hook claude"`) or exec form (`"command":
/// "/path/latch", "args": ["hook", "claude"]`).
fn is_latch_handler(handler: &Node) -> bool {
    if handler.get("type").and_then(Node::as_str) != Some("command") {
        return false;
    }
    let Some(command) = handler.get("command").and_then(Node::as_str) else { return false };
    match handler.get("args") {
        Some(args) => {
            let same_args = args.as_array().is_some_and(|items| {
                items.len() == HOOK_ARGS.len()
                    && items.iter().zip(HOOK_ARGS).all(|(item, want)| item.as_str() == Some(want))
            });
            is_latch_program(command) && same_args
        }
        None => match shellwords::split(command) {
            Some(words) => words.len() == 3 && is_latch_program(&words[0]) && words[1..] == HOOK_ARGS,
            None => false,
        },
    }
}

fn is_latch_program(program: &str) -> bool {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    name == "latch" || name.eq_ignore_ascii_case("latch.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(text: &str) -> Node {
        Node::parse(text).unwrap()
    }

    #[test]
    fn hook_command_quotes_paths_that_need_it() {
        assert_eq!(hook_command(Path::new("/usr/local/bin/latch")).unwrap(), "/usr/local/bin/latch hook claude");
        assert_eq!(
            hook_command(Path::new("/Users/dev/My Tools/latch")).unwrap(),
            "'/Users/dev/My Tools/latch' hook claude"
        );
        assert!(matches!(hook_command(Path::new("")), Err(SettingsError::BadArgument(_))));
    }

    #[test]
    fn latch_handlers_are_recognised_in_both_forms() {
        let yes = [
            r#"{"type":"command","command":"/usr/local/bin/latch hook claude","timeout":600}"#,
            r#"{"type":"command","command":"latch hook claude"}"#,
            r#"{"type":"command","command":"'/My Tools/latch' hook claude"}"#,
            r#"{"type":"command","command":"\"/My Tools/latch\"  hook   claude"}"#,
            r#"{"type":"command","command":"C:\\Tools\\latch.exe","args":["hook","claude"]}"#,
            r#"{"type":"command","command":"/opt/latch/bin/latch","args":["hook","claude"]}"#,
        ];
        for text in yes {
            assert!(is_latch_handler(&node(text)), "not recognised: {text}");
        }
        let no = [
            r#"{"type":"command","command":"/usr/local/bin/latch hook codex"}"#,
            r#"{"type":"command","command":"/usr/local/bin/latch hook claude && notify-send done"}"#,
            r#"{"type":"command","command":"/usr/local/bin/latch hook claude --verbose"}"#,
            r#"{"type":"command","command":"/usr/local/bin/latchkey hook claude"}"#,
            r#"{"type":"command","command":"echo latch hook claude"}"#,
            r#"{"type":"command","command":"'/usr/local/bin/latch hook claude"}"#,
            r#"{"type":"command","command":"/usr/local/bin/latch","args":["hook"]}"#,
            r#"{"type":"command","command":"/usr/local/bin/latch","args":"hook claude"}"#,
            r#"{"type":"command","command":"/usr/local/bin/latch","args":["hook",1,"claude"]}"#,
            r#"{"type":"http","url":"http://localhost:8080/latch hook claude"}"#,
            r#"{"type":"prompt","command":"latch hook claude"}"#,
            r#"{"command":"latch hook claude"}"#,
            r#""latch hook claude""#,
        ];
        for text in no {
            assert!(!is_latch_handler(&node(text)), "wrongly recognised: {text}");
        }
    }

    #[test]
    fn the_program_of_a_latch_handler_is_read_from_either_form() {
        let program = |text: &str| handler_program(&node(text));
        assert_eq!(
            program(r#"{"type":"command","command":"'/My Tools/latch' hook claude"}"#).as_deref(),
            Some("/My Tools/latch")
        );
        assert_eq!(
            program(r#"{"type":"command","command":"C:\\Tools\\latch.exe","args":["hook","claude"]}"#).as_deref(),
            Some("C:\\Tools\\latch.exe")
        );
        assert_eq!(program(r#"{"type":"command","command":"say done"}"#), None);
        assert_eq!(program(r#"{"type":"command","command":"/usr/bin/latch","args":["hook"]}"#), None);
    }

    #[test]
    fn an_update_never_leaves_a_handler_between_the_two_forms() {
        let path = Path::new(r"C:\Users\dev\.latch\bin\latch.exe");
        let exec = handler("Stop", &Wanted::new(path, GateOn::EveryToolCall, CommandForm::Exec).unwrap());
        let shell = handler(
            "Stop",
            &Wanted::new(Path::new("/usr/bin/latch"), GateOn::EveryToolCall, CommandForm::Shell).unwrap(),
        );
        assert_eq!(
            exec,
            node(
                r#"{"type":"command","command":"C:\\Users\\dev\\.latch\\bin\\latch.exe","args":["hook","claude"],"timeout":10}"#
            )
        );

        // Shell form to exec form: `args` is added, the user's field stays.
        let mut entry =
            node(r#"{"type":"command","command":"/old/latch hook claude","timeout":3,"statusMessage":"Latch"}"#);
        bring_up_to_date(&mut entry, &exec);
        assert!(is_latch_handler(&entry), "{entry:?}");
        assert_eq!(entry.get("command"), exec.get("command"));
        assert_eq!(entry.get("args"), exec.get("args"));
        assert_eq!(entry.get("statusMessage"), Some(&Node::string("Latch")));
        // Exec form to exec form, from another path: `args` is not lost.
        let mut entry = node(r#"{"type":"command","command":"D:\\old\\latch.exe","args":["hook","claude"]}"#);
        bring_up_to_date(&mut entry, &exec);
        assert_eq!(entry, exec);
        // Exec form to shell form: `args` goes, or the arguments would be
        // given twice.
        let mut entry = exec.clone();
        bring_up_to_date(&mut entry, &shell);
        assert_eq!(entry, shell);
    }

    #[test]
    fn edit_reports_the_events_it_touched() {
        let mut root =
            node(r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"latch hook claude","timeout":10}]}]}}"#);
        let path = Path::new("settings.json");
        let latch = Wanted::new(Path::new("latch"), GateOn::EveryToolCall, CommandForm::Shell).unwrap();
        let touched = edit(&mut root, Some(&latch), HOOK_EVENTS, path).unwrap();
        assert_eq!(touched, ["PreToolUse", "Notification", "SubagentStop"], "Stop was already up to date");
        let touched = edit(&mut root, Some(&latch), HOOK_EVENTS, path).unwrap();
        assert!(touched.is_empty());
        let touched = edit(&mut root, None, &[], path).unwrap();
        assert_eq!(touched, ["Stop", "PreToolUse", "Notification", "SubagentStop"]);
        assert_eq!(root, node("{}"));
    }

    #[test]
    fn the_permission_event_is_added_and_removed_with_the_way_of_asking() {
        let path = Path::new("settings.json");
        let mut root = node("{}");
        let prompts = events_for(None, GateOn::PermissionPrompts);
        assert_eq!(prompts, ["PreToolUse", "PermissionRequest", "Notification", "Stop", "SubagentStop"]);
        assert_eq!(events_for(None, GateOn::EveryToolCall), HOOK_EVENTS);
        let latch = Wanted::new(Path::new("latch"), GateOn::PermissionPrompts, CommandForm::Shell).unwrap();
        edit(&mut root, Some(&latch), &prompts, path).unwrap();
        let timeout = |root: &Node, event: &str| {
            let handler = &root.get("hooks").unwrap().get(event).unwrap().as_array().unwrap()[0];
            handler.get("hooks").unwrap().as_array().unwrap()[0].get("timeout").cloned()
        };
        assert_eq!(timeout(&root, "PermissionRequest"), Some(Node::integer(GATE_HOOK_TIMEOUT_SECS)));
        assert_eq!(timeout(&root, "PreToolUse"), Some(Node::integer(GATE_HOOK_TIMEOUT_SECS)));
        assert_eq!(timeout(&root, "Stop"), Some(Node::integer(NOTIFY_HOOK_TIMEOUT_SECS)));
        // Going back to the default removes it, and only it.
        let touched = edit(&mut root, Some(&latch), HOOK_EVENTS, path).unwrap();
        assert_eq!(touched, ["PermissionRequest"]);
        assert!(root.get("hooks").unwrap().get("PermissionRequest").is_none());
    }
}
