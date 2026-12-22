//! Adds and removes Latch's entries in a harness's JSON hook configuration.
//!
//! Harnesses use one of two layouts under a `hooks` object:
//!
//! ```text
//! Groups:  "hooks": { "Event": [ { "matcher": "...", "hooks": [ { "type": "command", "command": "..." } ] } ] }
//! Flat:    "hooks": { "Event": [ { "command": "...", "timeout": 30 } ] }
//! ```
//!
//! A [`Spec`] says which layout a harness uses, how its keys are named and
//! which events Latch wants. The editing rules are the same for all:
//!
//! - Everything the user wrote stays, in the order they wrote it. Latch's
//!   entry is added after the user's entries on the same event.
//! - An entry is Latch's when its command is `<path>/latch hook <harness>`,
//!   with or without the `|| true` guard. Nothing else is touched.
//! - Installing twice changes nothing the second time. An older Latch entry
//!   is brought up to date in place; extra copies are removed.
//! - Uninstalling removes Latch's entries and whatever that leaves empty.
//! - A file that is not valid JSON, or not laid out as the harness
//!   documents, is left untouched and an error is returned.
//! - The file is replaced in one step, and the first change keeps a backup
//!   (see [`crate::settings_file`]).

use std::path::{Path, PathBuf};

pub use crate::claude::ChangeKind;
use crate::ordered_json::Node;
use crate::settings_file::{load, save, SettingsError};
use crate::shellwords;

/// How hook entries are arranged under an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Groups with an optional `matcher` and a `hooks` list, as in Claude
    /// Code.
    Groups,
    /// A plain list of entries.
    Flat,
}

/// One event Latch wants a hook on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventSpec {
    /// The event's name in the configuration file.
    pub name: &'static str,
    /// The timeout written for the entry, in the harness's unit.
    pub timeout: u64,
    /// The `matcher` written for the entry, when the harness needs one to
    /// match every tool.
    pub matcher: Option<&'static str>,
}

/// How one harness lays out its hook configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    /// The word after `latch hook` in the command.
    pub harness: &'static str,
    /// How entries are arranged.
    pub layout: Layout,
    /// The key that holds the command line, for example `command` or `bash`.
    pub command_key: &'static str,
    /// The key that holds the timeout, for example `timeout` or `timeoutSec`.
    pub timeout_key: &'static str,
    /// The events Latch installs, in the order they are written.
    pub events: &'static [EventSpec],
    /// Text fields written at the start of a new entry, for example
    /// `("type", "command")`. An existing Latch entry gets the ones it lacks.
    pub entry_fields: &'static [(&'static str, &'static str)],
    /// Number fields the file must have at the top level, for example
    /// `("version", 1)`. Added when missing; never changed.
    pub root_fields: &'static [(&'static str, u64)],
    /// Whether ` || true` is added to the command. Needed where the harness
    /// blocks the tool call when the hook command cannot be started.
    pub guard: bool,
    /// A second key for the command line on Windows, written in
    /// PowerShell's syntax, where the harness has one (`powershell` in
    /// Copilot CLI). It is written only when installing on Windows.
    pub powershell_key: Option<&'static str>,
    /// Where the file can turn all hooks off: the path of a true-or-false
    /// setting, and the value that means "off".
    pub off_switch: Option<(&'static [&'static str], bool)>,
}

/// What [`install`] or [`uninstall`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
    /// Whether the file was written.
    pub kind: ChangeKind,
    /// The configuration file, with symbolic links followed.
    pub path: PathBuf,
    /// The backup written by this call. `None` when nothing was written, when
    /// the file is new, or when a backup from an earlier change exists.
    pub backup: Option<PathBuf>,
    /// The events whose entries were added, changed or removed.
    pub events: Vec<String>,
    /// True when the file turns all hooks off, Latch's included.
    pub hooks_disabled: bool,
}

fn binary_text(latch_binary: &Path) -> Result<&str, SettingsError> {
    latch_binary
        .to_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| SettingsError::BadArgument("the path of the latch binary is empty or not UTF-8".into()))
}

/// The command line written into the configuration file for `latch_binary`,
/// quoted for a POSIX shell.
pub fn hook_command(spec: &Spec, latch_binary: &Path) -> Result<String, SettingsError> {
    let guard = if spec.guard { " || true" } else { "" };
    Ok(format!("{} hook {}{guard}", shellwords::quote(binary_text(latch_binary)?), spec.harness))
}

/// The command line for PowerShell, written under
/// [`Spec::powershell_key`] on Windows: `& '<path>' hook <harness>`, with
/// `; exit 0` where the POSIX command has `|| true`.
///
/// The path is in single quotes, where PowerShell expands nothing; a `'`
/// in it is doubled. `&` is PowerShell's way to run a quoted path.
///
/// To verify: this follows PowerShell's documented quoting and was not
/// run. In particular it is assumed, not checked, that the hook's
/// standard input reaches a program started this way.
pub fn powershell_command(spec: &Spec, latch_binary: &Path) -> Result<String, SettingsError> {
    let text = binary_text(latch_binary)?;
    if text.chars().any(char::is_control) {
        return Err(SettingsError::BadArgument("the path of the latch binary holds a control character".into()));
    }
    let guard = if spec.guard { "; exit 0" } else { "" };
    Ok(format!("& '{}' hook {}{guard}", text.replace('\'', "''"), spec.harness))
}

/// The command lines of one install.
#[derive(Debug, Clone, Copy)]
struct Commands<'a> {
    /// For the main command key.
    line: &'a str,
    /// For the PowerShell key, when there is one to write.
    powershell: Option<(&'static str, &'a str)>,
}

/// Adds Latch's hooks to the file at `path`, or brings existing Latch
/// entries up to date.
///
/// `latch_binary` should be an absolute path: the hook runs with whatever
/// `PATH` the harness was started with.
pub fn install(spec: &Spec, path: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    install_for(spec, path, latch_binary, cfg!(windows))
}

/// Like [`install`], for a named platform and not the one this was built
/// for. With `windows`, a harness that has a key for a PowerShell command
/// gets that as well ([`powershell_command`]).
pub fn install_for(spec: &Spec, path: &Path, latch_binary: &Path, windows: bool) -> Result<Change, SettingsError> {
    let line = hook_command(spec, latch_binary)?;
    let powershell = match spec.powershell_key.filter(|_| windows) {
        Some(key) => Some((key, powershell_command(spec, latch_binary)?)),
        None => None,
    };
    let commands = Commands { line: &line, powershell: powershell.as_ref().map(|(key, text)| (*key, text.as_str())) };
    apply(spec, path, Some(commands))
}

/// Removes every Latch hook from the file at `path`, and the groups, event
/// lists and `hooks` object that this leaves empty. The backup is kept.
pub fn uninstall(spec: &Spec, path: &Path) -> Result<Change, SettingsError> {
    apply(spec, path, None)
}

/// The events that have a Latch hook in the file at `path`, in file order.
/// Empty when the file is missing.
pub fn installed_events(spec: &Spec, path: &Path) -> Result<Vec<String>, SettingsError> {
    let loaded = load(path)?;
    let mut found = Vec::new();
    for (event, list) in loaded.root.get("hooks").and_then(Node::as_object).into_iter().flatten() {
        let Some(items) = list.as_array() else { continue };
        let has = match spec.layout {
            Layout::Flat => items.iter().any(|entry| is_latch_entry(spec, entry)),
            Layout::Groups => items
                .iter()
                .filter_map(|group| group.get("hooks").and_then(Node::as_array))
                .flatten()
                .any(|entry| is_latch_entry(spec, entry)),
        };
        if has {
            found.push(event.clone());
        }
    }
    Ok(found)
}

/// True when the file at `path` can be read and holds nothing but Latch's
/// hooks and the fields the installer itself adds at the top level:
/// removing them would leave an empty object. For installers that own a
/// whole file and delete it when uninstalling.
pub fn holds_only_latch_hooks(spec: &Spec, path: &Path) -> bool {
    let Ok(loaded) = load(path) else { return false };
    if loaded.original.is_none() {
        return false;
    }
    let mut root = loaded.root;
    if edit(spec, &mut root, None, path).is_err() {
        return false;
    }
    for (key, _) in spec.root_fields {
        root.remove(key);
    }
    root.as_object().is_some_and(Vec::is_empty)
}

/// Whether `command` is a Latch hook command for `harness`:
/// `<program named latch> hook <harness>`, with or without `|| true`.
pub fn is_latch_command(harness: &str, command: &str) -> bool {
    let Some(words) = shellwords::split(command) else { return false };
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let (program, rest) = match words.as_slice() {
        [program, rest @ ..] => (*program, rest),
        [] => return false,
    };
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    if name != "latch" && !name.eq_ignore_ascii_case("latch.exe") {
        return false;
    }
    rest == ["hook", harness] || rest == ["hook", harness, "||", "true"]
}

fn is_latch_entry(spec: &Spec, entry: &Node) -> bool {
    entry.get(spec.command_key).and_then(Node::as_str).is_some_and(|command| is_latch_command(spec.harness, command))
}

fn apply(spec: &Spec, path: &Path, command: Option<Commands<'_>>) -> Result<Change, SettingsError> {
    let loaded = load(path)?;
    let mut root = loaded.root.clone();
    let events = edit(spec, &mut root, command, path)?;
    let hooks_disabled = spec.off_switch.is_some_and(|(keys, off)| {
        let mut node = Some(&root);
        for key in keys {
            node = node.and_then(|n| n.get(key));
        }
        matches!(node, Some(Node::Bool(value)) if *value == off)
    });
    if root == loaded.root && (loaded.original.is_some() || command.is_none()) {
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

/// Edits `root` in place and returns the events that were touched.
fn edit(
    spec: &Spec,
    root: &mut Node,
    command: Option<Commands<'_>>,
    path: &Path,
) -> Result<Vec<String>, SettingsError> {
    let shape = |what: &str| SettingsError::UnexpectedShape { path: path.to_owned(), what: what.to_owned() };
    if root.as_object().is_none() {
        return Err(shape("the top level is not a JSON object"));
    }
    match root.get("hooks") {
        None if command.is_none() => return Ok(Vec::new()),
        None => {}
        Some(hooks) if hooks.as_object().is_some() => {}
        Some(_) => return Err(shape("`hooks` is not a JSON object")),
    }
    let mut touched: Vec<String> = Vec::new();
    let mut hooks = root.get("hooks").cloned().unwrap_or_else(|| Node::object::<String>([]));
    let wanted = |event: &str| command.and_then(|_| spec.events.iter().find(|e| e.name == event));

    // First pass: every event list already in the file.
    let entries = hooks.as_object_mut().expect("checked above");
    for (event, list) in entries.iter_mut() {
        let want = wanted(event);
        let Some(items) = list.as_array_mut() else {
            if want.is_some() {
                return Err(shape(&format!("`hooks.{event}` is not a list")));
            }
            continue;
        };
        let mut kept_one = false;
        let mut changed = false;
        match spec.layout {
            Layout::Flat => {
                changed |= sweep(spec, items, want, command, &mut kept_one);
            }
            Layout::Groups => {
                let mut emptied = Vec::new();
                for (position, group) in items.iter_mut().enumerate() {
                    let Some(handlers) = group.get_mut("hooks") else { continue };
                    let Some(handlers) = handlers.as_array_mut() else {
                        if want.is_some() {
                            return Err(shape(&format!("a group in `hooks.{event}` has `hooks` that is not a list")));
                        }
                        continue;
                    };
                    let group_changed = sweep(spec, handlers, want, command, &mut kept_one);
                    changed |= group_changed;
                    if group_changed && handlers.is_empty() {
                        emptied.push(position);
                    }
                }
                for position in emptied.into_iter().rev() {
                    items.remove(position);
                }
            }
        }
        if let (Some(want), false) = (want, kept_one) {
            items.push(new_item(spec, want, command.expect("wanted implies install")));
            changed = true;
        }
        if changed {
            touched.push(event.clone());
        }
    }
    // Event lists emptied by removing Latch's entries go away.
    entries.retain(|(event, list)| !(touched.contains(event) && list.as_array().is_some_and(Vec::is_empty)));

    // Second pass: wanted events the file does not have yet.
    if let Some(command) = command {
        for want in spec.events {
            if !entries.iter().any(|(event, _)| event == want.name) {
                entries.push((want.name.to_owned(), Node::Array(vec![new_item(spec, want, command)])));
                touched.push(want.name.to_owned());
            }
        }
    }

    if entries.is_empty() && !touched.is_empty() {
        root.remove("hooks");
    } else if command.is_some() || !touched.is_empty() {
        root.set("hooks", hooks);
    }
    if command.is_some() {
        for (key, value) in spec.root_fields {
            if root.get(key).is_none() {
                let object = root.as_object_mut().expect("checked above");
                object.insert(0, ((*key).to_owned(), Node::integer(*value)));
            }
        }
    }
    Ok(touched)
}

/// Goes through one list of entries. Keeps and updates the first Latch entry
/// when the event is wanted, removes every other Latch entry. Returns
/// whether the list changed.
fn sweep(
    spec: &Spec,
    entries: &mut Vec<Node>,
    want: Option<&EventSpec>,
    command: Option<Commands<'_>>,
    kept_one: &mut bool,
) -> bool {
    let mut changed = false;
    let mut index = 0;
    while index < entries.len() {
        if !is_latch_entry(spec, &entries[index]) {
            index += 1;
            continue;
        }
        match (want, command) {
            (Some(want), Some(command)) if !*kept_one => {
                *kept_one = true;
                changed |= bring_up_to_date(spec, &mut entries[index], want, command);
                index += 1;
            }
            _ => {
                entries.remove(index);
                changed = true;
            }
        }
    }
    changed
}

/// Brings an existing Latch entry up to date. A PowerShell command that is
/// there is left alone when this install has none to write.
fn bring_up_to_date(spec: &Spec, entry: &mut Node, want: &EventSpec, command: Commands<'_>) -> bool {
    let before = entry.clone();
    for (key, value) in spec.entry_fields {
        if entry.get(key).is_none() {
            entry.set(key, Node::string(*value));
        }
    }
    entry.set(spec.command_key, Node::string(command.line));
    if let Some((key, powershell)) = command.powershell {
        entry.set(key, Node::string(powershell));
    }
    entry.set(spec.timeout_key, Node::integer(want.timeout));
    *entry != before
}

fn new_entry(spec: &Spec, want: &EventSpec, command: Commands<'_>) -> Node {
    let mut fields: Vec<(String, Node)> =
        spec.entry_fields.iter().map(|(key, value)| ((*key).to_owned(), Node::string(*value))).collect();
    fields.push((spec.command_key.to_owned(), Node::string(command.line)));
    if let Some((key, powershell)) = command.powershell {
        fields.push((key.to_owned(), Node::string(powershell)));
    }
    fields.push((spec.timeout_key.to_owned(), Node::integer(want.timeout)));
    Node::Object(fields)
}

/// A new item for an event's list: the entry itself, or a group around it.
fn new_item(spec: &Spec, want: &EventSpec, command: Commands<'_>) -> Node {
    let entry = new_entry(spec, want, command);
    match spec.layout {
        Layout::Flat => match want.matcher {
            Some(matcher) => {
                let mut fields = vec![("matcher".to_owned(), Node::string(matcher))];
                fields.extend(entry.as_object().cloned().unwrap_or_default());
                Node::Object(fields)
            }
            None => entry,
        },
        Layout::Groups => {
            let mut fields = Vec::new();
            if let Some(matcher) = want.matcher {
                fields.push(("matcher".to_owned(), Node::string(matcher)));
            }
            fields.push(("hooks".to_owned(), Node::Array(vec![entry])));
            Node::Object(fields)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUPS: Spec = Spec {
        harness: "example",
        layout: Layout::Groups,
        command_key: "command",
        timeout_key: "timeout",
        events: &[
            EventSpec { name: "PreToolUse", timeout: 600, matcher: Some("*") },
            EventSpec { name: "Stop", timeout: 10, matcher: None },
        ],
        entry_fields: &[("type", "command")],
        root_fields: &[],
        guard: false,
        powershell_key: None,
        off_switch: Some((&["disableAllHooks"], true)),
    };

    const FLAT: Spec = Spec {
        harness: "flat",
        layout: Layout::Flat,
        command_key: "bash",
        timeout_key: "timeoutSec",
        events: &[EventSpec { name: "preToolUse", timeout: 600, matcher: None }],
        entry_fields: &[("type", "command")],
        root_fields: &[("version", 1)],
        guard: true,
        powershell_key: Some("powershell"),
        off_switch: None,
    };

    fn edited(spec: &Spec, text: &str, command: Option<&str>) -> (String, Vec<String>) {
        let mut root = Node::parse(text).unwrap();
        let command = command.map(|line| Commands { line, powershell: None });
        let events = edit(spec, &mut root, command, Path::new("settings.json")).unwrap();
        (root.to_pretty_string(), events)
    }

    #[test]
    fn commands_are_recognised_exactly() {
        for yes in [
            "/usr/local/bin/latch hook example",
            "'/home/a b/latch' hook example",
            "latch hook example",
            "C:\\\\tools\\\\latch.exe hook example",
            "/opt/latch hook example || true",
        ] {
            assert!(is_latch_command("example", yes), "{yes}");
        }
        for no in [
            "",
            "/usr/local/bin/latch hook other",
            "/usr/local/bin/latch hook example --flag",
            "/usr/local/bin/latch-wrapper hook example",
            "sh -c 'latch hook example'",
            "/usr/local/bin/latch hook example || false",
            "/usr/local/bin/latch hook example && rm -rf x",
            "echo latch hook example",
            "'unterminated",
        ] {
            assert!(!is_latch_command("example", no), "{no}");
        }
    }

    #[test]
    fn the_powershell_command_quotes_the_path_and_cannot_fail_where_guarded() {
        let path = Path::new(r"C:\Users\dev\AppData\Local\Latch\latch.exe");
        assert_eq!(
            powershell_command(&FLAT, path).unwrap(),
            r"& 'C:\Users\dev\AppData\Local\Latch\latch.exe' hook flat; exit 0"
        );
        assert_eq!(
            powershell_command(&GROUPS, Path::new(r"C:\Users\O'Brien\my tools\latch.exe")).unwrap(),
            r"& 'C:\Users\O''Brien\my tools\latch.exe' hook example"
        );
        // Inside single quotes PowerShell expands nothing, so these are safe.
        assert_eq!(
            powershell_command(&GROUPS, Path::new(r"C:\$env:TEMP\`a\latch.exe")).unwrap(),
            r"& 'C:\$env:TEMP\`a\latch.exe' hook example"
        );
        let broken = Path::new("C:\\a\nb\\latch.exe");
        assert!(matches!(powershell_command(&FLAT, broken), Err(SettingsError::BadArgument(_))));
        assert!(matches!(powershell_command(&FLAT, Path::new("")), Err(SettingsError::BadArgument(_))));
    }

    #[test]
    fn the_powershell_key_is_written_on_windows_only_and_kept_afterwards() {
        let line = "'C:\\Tools\\latch.exe' hook flat || true";
        let powershell = "& 'C:\\Tools\\latch.exe' hook flat; exit 0";
        let on_windows = Commands { line, powershell: Some(("powershell", powershell)) };
        let elsewhere = Commands { line: "/usr/bin/latch hook flat || true", powershell: None };
        let path = Path::new("latch.json");

        let mut root = Node::parse("{}").unwrap();
        edit(&FLAT, &mut root, Some(on_windows), path).unwrap();
        let entry = |root: &Node| root.get("hooks").unwrap().get("preToolUse").unwrap().as_array().unwrap()[0].clone();
        let written = entry(&root);
        assert_eq!(written.get("bash"), Some(&Node::string(line)));
        assert_eq!(written.get("powershell"), Some(&Node::string(powershell)));
        assert_eq!(written.get("timeoutSec"), Some(&Node::integer(600)));
        assert_eq!(written.as_object().unwrap().len(), 4, "{written:?}");
        // The same again changes nothing.
        assert!(edit(&FLAT, &mut root, Some(on_windows), path).unwrap().is_empty());
        // An install without a PowerShell command leaves the one there.
        edit(&FLAT, &mut root, Some(elsewhere), path).unwrap();
        assert_eq!(entry(&root).get("bash"), Some(&Node::string("/usr/bin/latch hook flat || true")));
        assert_eq!(entry(&root).get("powershell"), Some(&Node::string(powershell)));
        // An entry from before the key existed gets it.
        let mut old = Node::parse(
            r#"{"hooks":{"preToolUse":[{"type":"command","bash":"/old/latch hook flat","timeoutSec":5}]}}"#,
        )
        .unwrap();
        edit(&FLAT, &mut old, Some(on_windows), path).unwrap();
        assert_eq!(entry(&old).get("powershell"), Some(&Node::string(powershell)));
        // Uninstall removes the entry, both commands with it.
        edit(&FLAT, &mut root, None, path).unwrap();
        assert!(root.get("hooks").is_none());
    }

    #[test]
    fn the_command_is_quoted_and_guarded() {
        assert_eq!(hook_command(&GROUPS, Path::new("/opt/latch")).unwrap(), "/opt/latch hook example");
        assert_eq!(hook_command(&FLAT, Path::new("/home/a b/latch")).unwrap(), "'/home/a b/latch' hook flat || true");
        assert!(is_latch_command("flat", &hook_command(&FLAT, Path::new("/home/a b/latch")).unwrap()));
        assert!(matches!(hook_command(&FLAT, Path::new("")), Err(SettingsError::BadArgument(_))));
    }

    #[test]
    fn groups_are_added_after_the_users_own() {
        let before = r#"{"model":"x","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"mine.sh"}]}]}}"#;
        let (after, events) = edited(&GROUPS, before, Some("/opt/latch hook example"));
        assert_eq!(events, ["PreToolUse", "Stop"]);
        let root = Node::parse(&after).unwrap();
        let groups = root.get("hooks").unwrap().get("PreToolUse").unwrap().as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].get("matcher").unwrap().as_str(), Some("Bash"));
        assert_eq!(groups[1].get("matcher").unwrap().as_str(), Some("*"));
        let ours = &groups[1].get("hooks").unwrap().as_array().unwrap()[0];
        assert_eq!(
            ours.to_pretty_string(),
            Node::parse(r#"{"type":"command","command":"/opt/latch hook example","timeout":600}"#)
                .unwrap()
                .to_pretty_string()
        );
        let stop = root.get("hooks").unwrap().get("Stop").unwrap().as_array().unwrap();
        assert!(stop[0].get("matcher").is_none());
        // A second run changes nothing.
        let (again, events) = edited(&GROUPS, &after, Some("/opt/latch hook example"));
        assert_eq!(again, after);
        assert!(events.is_empty());
        // Removing gives back what the user had.
        let (removed, events) = edited(&GROUPS, &after, None);
        assert_eq!(removed, Node::parse(before).unwrap().to_pretty_string());
        assert_eq!(events, ["PreToolUse", "Stop"]);
    }

    #[test]
    fn an_old_entry_is_updated_in_place_and_copies_are_removed() {
        let before = r#"{"hooks":{"PreToolUse":[
            {"hooks":[{"type":"command","command":"/old/latch hook example","timeout":5,"note":"keep"},{"type":"command","command":"mine.sh"}]},
            {"hooks":[{"type":"command","command":"/older/latch hook example"}]}
        ],"Other":[{"hooks":[{"type":"command","command":"/old/latch hook example"}]}],"disabled":["x"]}}"#;
        let (after, events) = edited(&GROUPS, before, Some("/new/latch hook example"));
        assert_eq!(events, ["PreToolUse", "Other", "Stop"]);
        let root = Node::parse(&after).unwrap();
        let hooks = root.get("hooks").unwrap();
        let groups = hooks.get("PreToolUse").unwrap().as_array().unwrap();
        assert_eq!(groups.len(), 1);
        let handlers = groups[0].get("hooks").unwrap().as_array().unwrap();
        assert_eq!(handlers[0].get("command").unwrap().as_str(), Some("/new/latch hook example"));
        assert_eq!(handlers[0].get("note").unwrap().as_str(), Some("keep"));
        assert_eq!(handlers[0].get("timeout").unwrap().to_pretty_string().trim(), "600");
        assert_eq!(handlers[1].get("command").unwrap().as_str(), Some("mine.sh"));
        assert!(hooks.get("Other").is_none());
        // A key under `hooks` that is not an event list is left alone.
        assert!(hooks.get("disabled").is_some());
    }

    #[test]
    fn flat_entries_carry_the_root_fields_and_guard() {
        let command = hook_command(&FLAT, Path::new("/opt/latch")).unwrap();
        let (after, events) = edited(&FLAT, "{}", Some(&command));
        assert_eq!(events, ["preToolUse"]);
        assert_eq!(
            after,
            Node::parse(
                r#"{"version":1,"hooks":{"preToolUse":[{"type":"command","bash":"/opt/latch hook flat || true","timeoutSec":600}]}}"#
            )
            .unwrap()
            .to_pretty_string()
        );
        let (removed, _) = edited(&FLAT, &after, None);
        assert_eq!(removed, Node::parse(r#"{"version":1}"#).unwrap().to_pretty_string());
        // The user's version number is never changed.
        let (kept, _) = edited(&FLAT, r#"{"version":2,"hooks":{}}"#, Some(&command));
        assert_eq!(Node::parse(&kept).unwrap().get("version").unwrap().to_pretty_string().trim(), "2");
    }

    #[test]
    fn wrong_shapes_are_refused() {
        for bad in
            ["[]", r#"{"hooks":[]}"#, r#"{"hooks":{"PreToolUse":{}}}"#, r#"{"hooks":{"PreToolUse":[{"hooks":"x"}]}}"#]
        {
            let mut root = Node::parse(bad).unwrap();
            let command = Commands { line: "/opt/latch hook example", powershell: None };
            let result = edit(&GROUPS, &mut root, Some(command), Path::new("s.json"));
            assert!(matches!(result, Err(SettingsError::UnexpectedShape { .. })), "{bad}");
        }
        // Uninstalling from a file without hooks does nothing.
        let (after, events) = edited(&GROUPS, r#"{"a":1}"#, None);
        assert_eq!(after, Node::parse(r#"{"a":1}"#).unwrap().to_pretty_string());
        assert!(events.is_empty());
    }
}
