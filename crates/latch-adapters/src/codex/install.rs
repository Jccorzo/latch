//! Adding and removing Latch's hooks in a Codex `hooks.json`.
//!
//! Codex reads hooks from `hooks.json` in its configuration directory
//! (`~/.codex`, or `$CODEX_HOME`), and from a `[hooks]` table in
//! `config.toml`. This installer writes `hooks.json` only. The file has the
//! same layout as a Claude Code settings file: one array of "matcher groups"
//! per event, each group holding an array of handlers.
//!
//! ```json
//! {
//!   "hooks": {
//!     "PermissionRequest": [
//!       { "hooks": [ { "type": "command", "command": "/usr/local/bin/latch hook codex", "timeout": 600 } ] }
//!     ]
//!   }
//! }
//! ```
//!
//! Latch adds one group with no `matcher` to each event in [`HOOK_EVENTS`],
//! after any groups the user already has. Adding it last matters: Codex
//! names each handler by its position in the file when it records which
//! hooks the user has reviewed, so the user's own entries keep their names.
//! Nothing else in the file is changed.
//!
//! **Codex does not run a new hook until the user has reviewed it.** A
//! handler from a user file runs only when its hash is recorded as trusted
//! in the user's `config.toml`. Latch does not write that record: it is the
//! user's decision. After [`install`] reports a change, tell the user to
//! open Codex and approve the hooks there.
//!
//! A Latch handler is recognised by what it runs: a program named `latch`
//! with exactly the arguments `hook codex`.

use std::path::{Path, PathBuf};

use crate::ordered_json::Node;
use crate::settings_file::{load, save, SettingsError};
use crate::shellwords;

pub use crate::claude::ChangeKind;

/// The events Latch registers a hook for.
pub const HOOK_EVENTS: &[&str] = &["PermissionRequest", "PreToolUse", "Stop", "SubagentStop"];

/// The events whose hook waits for a decision.
const GATE_EVENTS: &[&str] = &["PermissionRequest", "PreToolUse"];

/// The `timeout`, in seconds, written for the hooks that wait for a
/// decision. It is the default Codex uses for command hooks, written out so
/// the hook's own deadline can be set just below it.
pub const GATE_HOOK_TIMEOUT_SECS: u64 = 600;

/// The `timeout`, in seconds, written for the hooks that only report.
pub const NOTIFY_HOOK_TIMEOUT_SECS: u64 = 10;

/// The arguments that follow the binary in the hook command.
const HOOK_ARGS: [&str; 2] = ["hook", "codex"];

/// What [`install`] or [`uninstall`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
    /// Whether the file was written.
    pub kind: ChangeKind,
    /// The hooks file, with symbolic links followed.
    pub path: PathBuf,
    /// The backup written by this call. `None` when nothing was written, when
    /// the file is new, or when a backup from an earlier change exists.
    pub backup: Option<PathBuf>,
    /// The events whose entries were added, changed or removed.
    pub events: Vec<String>,
    /// True when this call added or changed a Latch handler. Codex treats
    /// such a handler as not reviewed and skips it until the user approves
    /// it in Codex.
    pub needs_review: bool,
}

/// The command line written into the hooks file for `latch_binary`. Codex
/// runs it with the user's shell.
pub fn hook_command(latch_binary: &Path) -> Result<String, SettingsError> {
    let text = latch_binary
        .to_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| SettingsError::BadArgument("the path of the latch binary is empty or not UTF-8".into()))?;
    Ok(format!("{} {}", shellwords::quote(text), HOOK_ARGS.join(" ")))
}

/// Adds Latch's hooks to the Codex hooks file at `hooks_path`, or brings
/// existing Latch entries up to date. Installing twice changes nothing the
/// second time.
///
/// `latch_binary` should be an absolute path: the hook runs with whatever
/// `PATH` Codex was started with.
///
/// A file that is not valid JSON, or that has `hooks` in a shape Codex does
/// not use, is left untouched and an error is returned.
pub fn install(hooks_path: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    let command = hook_command(latch_binary)?;
    apply(hooks_path, Some(&command))
}

/// Removes every Latch hook from the hooks file at `hooks_path`, and the
/// groups, event lists and `hooks` object that this leaves empty. The user's
/// own hooks stay. The backup file is kept.
pub fn uninstall(hooks_path: &Path) -> Result<Change, SettingsError> {
    apply(hooks_path, None)
}

/// The events that have a Latch hook in the hooks file at `hooks_path`, in
/// file order. Empty when the file is missing. This says what is written in
/// the file, not whether the user has approved the hooks in Codex.
pub fn installed_events(hooks_path: &Path) -> Result<Vec<String>, SettingsError> {
    let loaded = load(hooks_path)?;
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

fn apply(hooks_path: &Path, command: Option<&str>) -> Result<Change, SettingsError> {
    let loaded = load(hooks_path)?;
    let mut root = loaded.root.clone();
    let events = edit(&mut root, command, hooks_path)?;
    if root == loaded.root {
        return Ok(Change {
            kind: ChangeKind::Unchanged,
            path: loaded.real_path,
            backup: None,
            events: Vec::new(),
            needs_review: false,
        });
    }
    let backup = save(&loaded, &root)?;
    let kind = if loaded.original.is_some() { ChangeKind::Updated } else { ChangeKind::Created };
    Ok(Change { kind, path: loaded.real_path, backup, events, needs_review: command.is_some() })
}

/// Makes the Latch entries in `root` match `command`, or removes them when
/// it is `None`. Returns the events that changed.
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
                    // Keep the first Latch entry and drop any others.
                    Some(wanted) if !kept_one => {
                        kept_one = true;
                        bring_up_to_date(existing, wanted);
                        true
                    }
                    _ => false,
                }
            });
            // A group that held only Latch handlers goes with them.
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
    let timeout = if GATE_EVENTS.contains(&event) { GATE_HOOK_TIMEOUT_SECS } else { NOTIFY_HOOK_TIMEOUT_SECS };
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
/// other keys the user added to it.
fn bring_up_to_date(existing: &mut Node, wanted: &Node) {
    for key in ["command", "timeout"] {
        if let Some(value) = wanted.get(key) {
            if existing.get(key) != Some(value) {
                existing.set(key, value.clone());
            }
        }
    }
}

fn is_latch_handler(handler: &Node) -> bool {
    if handler.get("type").and_then(Node::as_str) != Some("command") {
        return false;
    }
    let Some(command) = handler.get("command").and_then(Node::as_str) else { return false };
    match shellwords::split(command) {
        Some(words) => words.len() == 3 && is_latch_program(&words[0]) && words[1..] == HOOK_ARGS,
        None => false,
    }
}

fn is_latch_program(program: &str) -> bool {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    name == "latch" || name.eq_ignore_ascii_case("latch.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command_handler(command: &str) -> Node {
        Node::object([("type", Node::string("command")), ("command", Node::string(command))])
    }

    #[test]
    fn latch_handlers_are_recognised_by_program_and_arguments() {
        for command in ["latch hook codex", "/usr/local/bin/latch hook codex", "'/opt/my tools/latch' hook codex"] {
            assert!(is_latch_handler(&command_handler(command)), "{command}");
        }
        for command in [
            "latch hook claude",
            "latch hook codex --verbose",
            "notlatch hook codex",
            "/usr/bin/env latch hook codex",
            "latch hook codex; rm -rf /",
            "latch",
            "",
        ] {
            assert!(!is_latch_handler(&command_handler(command)), "{command}");
        }
        let other_type =
            Node::object([("type", Node::string("mcp_tool")), ("command", Node::string("latch hook codex"))]);
        assert!(!is_latch_handler(&other_type));
    }

    #[test]
    fn the_command_quotes_paths_that_need_it() {
        assert_eq!(hook_command(Path::new("/usr/local/bin/latch")).unwrap(), "/usr/local/bin/latch hook codex");
        assert_eq!(hook_command(Path::new("/opt/my tools/latch")).unwrap(), "'/opt/my tools/latch' hook codex");
        assert!(matches!(hook_command(Path::new("")), Err(SettingsError::BadArgument(_))));
    }

    #[test]
    fn gate_events_get_the_long_timeout() {
        assert_eq!(handler("PermissionRequest", "latch hook codex").get("timeout"), Some(&Node::integer(600)));
        assert_eq!(handler("PreToolUse", "latch hook codex").get("timeout"), Some(&Node::integer(600)));
        assert_eq!(handler("Stop", "latch hook codex").get("timeout"), Some(&Node::integer(10)));
        assert!(GATE_EVENTS.iter().all(|event| HOOK_EVENTS.contains(event)));
    }
}
