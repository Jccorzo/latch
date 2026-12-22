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
//! after any groups the user already has. Nothing else in the file is
//! changed.
//!
//! **Position matters.** Codex records which hooks the user has reviewed
//! under a key made of the file's path, the event, the group's index in the
//! event and the handler's index in the group (checked with Codex 0.179.0).
//! A handler whose position changes has to be reviewed again. So:
//!
//! - Latch's group is added last, which leaves every key of the user's
//!   groups as it was.
//! - An existing Latch entry is brought up to date where it is. It is
//!   never moved, not even to the end.
//! - Uninstalling removes Latch's entries and nothing else, and never
//!   reorders what stays.
//!
//! One case is left: hooks the user added *after* Latch's group, in the
//! same event. Taking Latch's group out moves them up by one, and Codex
//! will ask the user to review them again. Nothing Latch could write
//! avoids that short of leaving an empty group behind. [`Change`] names
//! the events where it happened in `moved_user_hooks`, so the caller can
//! say so.
//!
//! **The file must stay one Codex can load.** Codex 0.179.0 loads no hook
//! at all from a `hooks.json` with a top-level key other than `description`
//! and `hooks`, and it ignores an event name it does not have without a
//! word. The installer writes no top-level key but `hooks`, and only events
//! from [`CODEX_EVENTS`]. A file that already has another top-level key is
//! not edited by [`install`]: Latch's hooks would not run, and removing the
//! key is the user's decision. [`uninstall`] still takes Latch's entries
//! out of such a file, and leaves the key.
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

/// Every event name Codex has, from `HookEvents` in
/// `codex-rs/config/src/hook_config.rs` at the commit named in
/// `docs/codex.md`. Codex ignores any other name in the file without a
/// warning, so the installer must never write one.
pub const CODEX_EVENTS: &[&str] = &[
    "PreModelRequest",
    "PostModelRequest",
    "PreToolUse",
    "PermissionRequest",
    "PostToolUse",
    "PreCompact",
    "PostCompact",
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "SubagentStart",
    "SubagentStop",
    "Stop",
    "Interrupt",
];

/// The top-level keys Codex accepts in `hooks.json`. With any other key it
/// loads no hook from the file.
const TOP_LEVEL_KEYS: &[&str] = &["description", "hooks"];

/// The key of a handler's command for Windows. Codex on Windows runs this
/// one when it is there, and `command` otherwise.
const WINDOWS_COMMAND_KEY: &str = "commandWindows";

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
    /// Events in which a hook that is not Latch's now sits at another
    /// position than before. Codex ties its record of reviewed hooks to
    /// the position, so it will ask the user to review those hooks again.
    /// This happens when Latch's entry is removed and the user had added
    /// hooks after it.
    pub moved_user_hooks: Vec<String>,
}

fn binary_text(latch_binary: &Path) -> Result<&str, SettingsError> {
    latch_binary
        .to_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| SettingsError::BadArgument("the path of the latch binary is empty or not UTF-8".into()))
}

/// The command line written into the hooks file as `command` for
/// `latch_binary`, quoted for a POSIX shell. Away from Windows, Codex runs
/// it with the user's shell.
pub fn hook_command(latch_binary: &Path) -> Result<String, SettingsError> {
    Ok(format!("{} {}", shellwords::quote(binary_text(latch_binary)?), HOOK_ARGS.join(" ")))
}

/// The command line written as `commandWindows` when installing on
/// Windows: the path in double quotes, then the arguments.
///
/// In the source read for `docs/codex.md`, Codex on Windows runs a hook's
/// command line with `cmd.exe /C`, and takes `commandWindows` before
/// `command`. To verify: this was read, not run; no Windows machine was
/// used.
///
/// `cmd.exe` has no way to quote a `"` or a `%` inside double quotes, so a
/// path that holds one, or a control character, is refused.
pub fn windows_hook_command(latch_binary: &Path) -> Result<String, SettingsError> {
    let text = binary_text(latch_binary)?;
    if text.chars().any(|c| c == '"' || c == '%' || c.is_control()) {
        return Err(SettingsError::BadArgument(
            "the path of the latch binary holds a character that cannot be quoted for cmd.exe (`\"`, `%` or a control \
             character)"
                .into(),
        ));
    }
    Ok(format!("\"{text}\" {}", HOOK_ARGS.join(" ")))
}

/// The commands of one install.
struct Commands {
    posix: String,
    windows: Option<String>,
}

impl Commands {
    fn for_binary(latch_binary: &Path, windows: bool) -> Result<Commands, SettingsError> {
        Ok(Commands {
            posix: hook_command(latch_binary)?,
            windows: if windows { Some(windows_hook_command(latch_binary)?) } else { None },
        })
    }
}

/// Adds Latch's hooks to the Codex hooks file at `hooks_path`, or brings
/// existing Latch entries up to date. Installing twice changes nothing the
/// second time.
///
/// `latch_binary` should be an absolute path: the hook runs with whatever
/// `PATH` Codex was started with.
///
/// On Windows the handler also gets `commandWindows`
/// ([`windows_hook_command`]).
///
/// A file that is not valid JSON, that has `hooks` in a shape Codex does
/// not use, or that has a top-level key Codex does not accept, is left
/// untouched and an error is returned.
pub fn install(hooks_path: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    install_for(hooks_path, latch_binary, cfg!(windows))
}

/// Like [`install`], for a named platform and not the one this was built
/// for: with `windows`, the handlers get `commandWindows` as well.
pub fn install_for(hooks_path: &Path, latch_binary: &Path, windows: bool) -> Result<Change, SettingsError> {
    let commands = Commands::for_binary(latch_binary, windows)?;
    apply(hooks_path, Some(&commands))
}

/// Removes every Latch hook from the hooks file at `hooks_path`, and the
/// groups, event lists and `hooks` object that this leaves empty. The user's
/// own hooks stay, in the order they were in. The backup file is kept.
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

fn apply(hooks_path: &Path, commands: Option<&Commands>) -> Result<Change, SettingsError> {
    let loaded = load(hooks_path)?;
    let shape = |what: String| SettingsError::UnexpectedShape { path: hooks_path.to_owned(), what };
    if commands.is_some() {
        if let Some(key) = unknown_top_level_key(&loaded.root) {
            return Err(shape(format!(
                "the top-level key `{key}` is not one Codex accepts in this file (it accepts `description` and \
                 `hooks`), and Codex loads no hooks from a file that has one. Nothing was changed. Remove `{key}` \
                 from the file, then install again"
            )));
        }
    }
    let mut root = loaded.root.clone();
    let events = edit(&mut root, commands, hooks_path)?;
    if root == loaded.root {
        return Ok(Change {
            kind: ChangeKind::Unchanged,
            path: loaded.real_path,
            backup: None,
            events: Vec::new(),
            needs_review: false,
            moved_user_hooks: Vec::new(),
        });
    }
    // The last check before anything is written: what goes to disk is a
    // file Codex loads, or at least no worse than the one that was there.
    if let Some(problem) = written_by_mistake(&loaded.root, &root) {
        return Err(shape(format!("the installer was about to write {problem}; nothing was changed")));
    }
    let moved_user_hooks = moved_user_hooks(&loaded.root, &root);
    let backup = save(&loaded, &root)?;
    let kind = if loaded.original.is_some() { ChangeKind::Updated } else { ChangeKind::Created };
    Ok(Change { kind, path: loaded.real_path, backup, events, needs_review: commands.is_some(), moved_user_hooks })
}

/// The first top-level key of `root` that Codex does not accept.
fn unknown_top_level_key(root: &Node) -> Option<&str> {
    let keys = root.as_object()?.iter().map(|(key, _)| key.as_str());
    keys.into_iter().find(|key| !TOP_LEVEL_KEYS.contains(key))
}

/// What `after` has that the installer must never add: a top-level key
/// Codex does not accept, or an event Codex does not have. Keys and events
/// that were in `before` already are the user's and do not count.
fn written_by_mistake(before: &Node, after: &Node) -> Option<String> {
    let keys =
        |node: &Node| -> Vec<String> { node.as_object().into_iter().flatten().map(|(key, _)| key.clone()).collect() };
    let events = |node: &Node| node.get("hooks").map(&keys).unwrap_or_default();
    let (old_keys, old_events) = (keys(before), events(before));
    if let Some(key) =
        keys(after).into_iter().find(|key| !TOP_LEVEL_KEYS.contains(&key.as_str()) && !old_keys.contains(key))
    {
        return Some(format!("the top-level key `{key}`"));
    }
    events(after)
        .into_iter()
        .find(|event| !CODEX_EVENTS.contains(&event.as_str()) && !old_events.contains(event))
        .map(|event| format!("the event `{event}`, which Codex does not have"))
}

/// Where each handler that is not Latch's sits in an event: group index
/// and handler index, in file order.
fn user_positions(groups: &Node) -> Vec<(usize, usize)> {
    let mut positions = Vec::new();
    for (group_index, group) in groups.as_array().into_iter().flatten().enumerate() {
        let handlers = group.get("hooks").and_then(Node::as_array).into_iter().flatten();
        for (handler_index, handler) in handlers.enumerate() {
            if !is_latch_handler(handler) {
                positions.push((group_index, handler_index));
            }
        }
    }
    positions
}

/// The events in which a handler that is not Latch's changed position. The
/// installer never reorders, so the handlers of `before` and `after` pair
/// up in order.
fn moved_user_hooks(before: &Node, after: &Node) -> Vec<String> {
    let mut moved = Vec::new();
    for (event, groups) in before.get("hooks").and_then(Node::as_object).into_iter().flatten() {
        let old = user_positions(groups);
        let new = after.get("hooks").and_then(|hooks| hooks.get(event)).map(user_positions).unwrap_or_default();
        if old != new {
            moved.push(event.clone());
        }
    }
    moved
}

/// Makes the Latch entries in `root` match `commands`, or removes them when
/// it is `None`. Returns the events that changed.
///
/// Nothing is reordered. An existing Latch entry is changed where it is,
/// a new one goes last in its event, and removing one leaves what is around
/// it in the same order.
fn edit(root: &mut Node, commands: Option<&Commands>, path: &Path) -> Result<Vec<String>, SettingsError> {
    let shape = |what: String| SettingsError::UnexpectedShape { path: path.to_owned(), what };
    let mut touched = Vec::new();
    if root.get("hooks").is_none() {
        if commands.is_none() {
            return Ok(touched);
        }
        root.set("hooks", Node::Object(Vec::new()));
    }
    let events = root
        .get_mut("hooks")
        .and_then(Node::as_object_mut)
        .ok_or_else(|| shape("`hooks` is not a JSON object".into()))?;

    for (event, groups) in events.iter_mut() {
        let wanted = commands.filter(|_| HOOK_EVENTS.contains(&event.as_str())).map(|c| handler(event, c));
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
                    // Keep the first Latch entry, where it is, and drop any
                    // others.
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
                // Last, so that no group of the user changes its index.
                groups.push(group_of(wanted));
            }
        }
        if *groups != before {
            touched.push(event.clone());
        }
    }
    events.retain(|(event, groups)| !(touched.contains(event) && groups.as_array().is_some_and(Vec::is_empty)));

    if let Some(commands) = commands {
        for event in HOOK_EVENTS {
            if !events.iter().any(|(name, _)| name == event) {
                events.push(((*event).to_owned(), Node::Array(vec![group_of(handler(event, commands))])));
                touched.push((*event).to_owned());
            }
        }
    } else if events.is_empty() && !touched.is_empty() {
        root.remove("hooks");
    }
    Ok(touched)
}

fn handler(event: &str, commands: &Commands) -> Node {
    let timeout = if GATE_EVENTS.contains(&event) { GATE_HOOK_TIMEOUT_SECS } else { NOTIFY_HOOK_TIMEOUT_SECS };
    let mut fields = vec![("type", Node::string("command")), ("command", Node::string(&commands.posix))];
    if let Some(windows) = &commands.windows {
        fields.push((WINDOWS_COMMAND_KEY, Node::string(windows)));
    }
    fields.push(("timeout", Node::integer(timeout)));
    Node::object(fields)
}

fn group_of(handler: Node) -> Node {
    Node::object([("hooks", Node::Array(vec![handler]))])
}

/// Sets the commands and timeout of an existing Latch handler, keeping any
/// other keys the user added to it. A `commandWindows` that is there is
/// left alone when this install has none to write.
fn bring_up_to_date(existing: &mut Node, wanted: &Node) {
    for key in ["command", WINDOWS_COMMAND_KEY, "timeout"] {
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

    fn posix(command: &str) -> Commands {
        Commands { posix: command.into(), windows: None }
    }

    #[test]
    fn gate_events_get_the_long_timeout() {
        let commands = posix("latch hook codex");
        assert_eq!(handler("PermissionRequest", &commands).get("timeout"), Some(&Node::integer(600)));
        assert_eq!(handler("PreToolUse", &commands).get("timeout"), Some(&Node::integer(600)));
        assert_eq!(handler("Stop", &commands).get("timeout"), Some(&Node::integer(10)));
        assert!(GATE_EVENTS.iter().all(|event| HOOK_EVENTS.contains(event)));
    }

    #[test]
    fn every_event_latch_uses_is_one_codex_has() {
        for event in HOOK_EVENTS {
            assert!(CODEX_EVENTS.contains(event), "{event}");
        }
        assert_eq!(CODEX_EVENTS.len(), 14);
    }

    #[test]
    fn a_key_or_event_codex_does_not_have_is_caught_before_it_is_written() {
        let parse = |text: &str| Node::parse(text).unwrap();
        let before = parse(r#"{"version":1,"hooks":{"Notification":[]}}"#);
        // What was there before is the user's.
        assert_eq!(written_by_mistake(&before, &before), None);
        let clean = parse(r#"{"description":"d","hooks":{"Stop":[]}}"#);
        assert_eq!(written_by_mistake(&parse("{}"), &clean), None);
        let extra_key = parse(r#"{"hooks":{},"version":1}"#);
        assert!(written_by_mistake(&parse("{}"), &extra_key).unwrap().contains("`version`"));
        let extra_event = parse(r#"{"hooks":{"Stop":[],"Notification":[]}}"#);
        assert!(written_by_mistake(&clean, &extra_event).unwrap().contains("`Notification`"));
    }

    #[test]
    fn on_windows_the_handler_carries_both_commands_and_an_update_keeps_what_the_user_added() {
        let commands = Commands::for_binary(Path::new(r"C:\Users\dev\.latch\bin\latch.exe"), true).unwrap();
        let wanted = handler("PermissionRequest", &commands);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&wanted.to_pretty_string()).unwrap(),
            serde_json::json!({
                "type": "command",
                "command": r"'C:\Users\dev\.latch\bin\latch.exe' hook codex",
                "commandWindows": r#""C:\Users\dev\.latch\bin\latch.exe" hook codex"#,
                "timeout": 600
            })
        );
        // Both forms are recognised as Latch's by the POSIX command.
        assert!(is_latch_handler(&wanted));

        // An entry written by an older Latch, with a key the user added.
        let mut existing = Node::object([
            ("type", Node::string("command")),
            ("command", Node::string("/old/latch hook codex")),
            ("timeout", Node::integer(5)),
            ("statusMessage", Node::string("Latch")),
        ]);
        bring_up_to_date(&mut existing, &wanted);
        assert_eq!(existing.get("commandWindows"), wanted.get("commandWindows"));
        assert_eq!(existing.get("statusMessage"), Some(&Node::string("Latch")));
        // Installing away from Windows later leaves the Windows command.
        bring_up_to_date(&mut existing, &handler("PermissionRequest", &posix("/usr/bin/latch hook codex")));
        assert_eq!(existing.get("command"), Some(&Node::string("/usr/bin/latch hook codex")));
        assert_eq!(existing.get("commandWindows"), wanted.get("commandWindows"));
    }
}
