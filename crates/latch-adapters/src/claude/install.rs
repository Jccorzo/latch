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
//! every notification type) to each event in [`HOOK_EVENTS`], after any
//! groups the user already has. Nothing else in the file is changed: other
//! keys, other events and the user's own handlers stay as they are, in the
//! same order.
//!
//! The handler uses the "shell form", a single `command` string, and not the
//! "exec form" with an `args` list. A Claude Code that does not know `args`
//! would run the bare binary without `hook claude`. The shell form means the
//! same thing to every version that has command hooks.
//!
//! A Latch handler is recognised by what it runs: a program named `latch`
//! with exactly the arguments `hook claude`. That is how a second install
//! finds the first, and how an install from a new location updates the old
//! entry instead of adding another.

use std::path::{Path, PathBuf};

use crate::ordered_json::Node;
use crate::settings_file::{load, save, SettingsError};
use crate::shellwords;

/// The events Latch registers a hook for. `PostToolUse` is left out on
/// purpose; see the hook module.
pub const HOOK_EVENTS: &[&str] = &["PreToolUse", "Notification", "Stop", "SubagentStop"];

/// The `timeout`, in seconds, written for the `PreToolUse` hook. This is how
/// long Claude Code lets the hook wait for a decision from the phone. It is
/// the default Claude Code documents for command hooks, written out so the
/// hook's own deadline can be set just below it.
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

/// The command line written into the settings file for `latch_binary`.
pub fn hook_command(latch_binary: &Path) -> Result<String, SettingsError> {
    let text = latch_binary
        .to_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| SettingsError::BadArgument("the path of the latch binary is empty or not UTF-8".into()))?;
    Ok(format!("{} {}", shellwords::quote(text), HOOK_ARGS.join(" ")))
}

/// Adds Latch's hooks to the Claude Code settings file at `settings_path`,
/// or brings existing Latch entries up to date. Installing twice changes
/// nothing the second time.
///
/// `latch_binary` should be an absolute path: the hook runs with whatever
/// `PATH` Claude Code was started with.
///
/// A file that is not valid JSON, or that has `hooks` in a shape Claude Code
/// does not document, is left untouched and an error is returned.
pub fn install(settings_path: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    let command = hook_command(latch_binary)?;
    apply(settings_path, Some(&command))
}

/// Removes every Latch hook from the settings file at `settings_path`, and
/// the groups, event lists and `hooks` object that this leaves empty. The
/// user's own hooks and all other settings stay. The backup file is kept.
pub fn uninstall(settings_path: &Path) -> Result<Change, SettingsError> {
    apply(settings_path, None)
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

fn apply(settings_path: &Path, command: Option<&str>) -> Result<Change, SettingsError> {
    let loaded = load(settings_path)?;
    let mut root = loaded.root.clone();
    let events = edit(&mut root, command, settings_path)?;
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
/// each event in [`HOOK_EVENTS`] (`command` is `Some`), or none anywhere
/// (`command` is `None`). Returns the events that changed.
fn edit(root: &mut Node, command: Option<&str>, path: &Path) -> Result<Vec<String>, SettingsError> {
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
        // Events Latch no longer uses, for example one registered by an
        // older version, are cleaned the same way as on uninstall.
        let wanted = command.filter(|_| HOOK_EVENTS.contains(&event.as_str())).map(|c| handler(event, c));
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
        for event in HOOK_EVENTS {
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

fn handler(event: &str, command: &str) -> Node {
    let timeout = if event == "PreToolUse" { GATE_HOOK_TIMEOUT_SECS } else { NOTIFY_HOOK_TIMEOUT_SECS };
    Node::object([
        ("type", Node::string("command")),
        ("command", Node::string(command)),
        ("timeout", Node::integer(timeout)),
    ])
}

fn group_of(handler: Node) -> Node {
    Node::object([("hooks", Node::Array(vec![handler]))])
}

/// Sets the command and timeout of an existing Latch handler, keeping any
/// other field the user added to it.
fn bring_up_to_date(existing: &mut Node, wanted: &Node) {
    // An exec-form entry becomes shell form; see the module text.
    existing.remove("args");
    for key in ["command", "timeout"] {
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
    fn edit_reports_the_events_it_touched() {
        let mut root =
            node(r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"latch hook claude","timeout":10}]}]}}"#);
        let touched = edit(&mut root, Some("latch hook claude"), Path::new("settings.json")).unwrap();
        assert_eq!(touched, ["PreToolUse", "Notification", "SubagentStop"], "Stop was already up to date");
        let touched = edit(&mut root, Some("latch hook claude"), Path::new("settings.json")).unwrap();
        assert!(touched.is_empty());
        let touched = edit(&mut root, None, Path::new("settings.json")).unwrap();
        assert_eq!(touched, ["Stop", "PreToolUse", "Notification", "SubagentStop"]);
        assert_eq!(root, node("{}"));
    }
}
