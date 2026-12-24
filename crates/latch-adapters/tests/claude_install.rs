//! `claude::install`, `claude::uninstall` and `claude::detect_in` on files in
//! temporary directories. Nothing here reads or writes the real `~/.claude`.

mod common;

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use common::Scratch;
use latch_adapters::claude::{
    detect_in, events_for, following, install_in_form, installed_events, settings_files, uninstall, Change, ChangeKind,
    CommandForm, DetectEnv, Detection, Following, GateOn, FOLLOW_EVENTS, GATE_HOOK_TIMEOUT_SECS, HOOK_EVENTS,
    NOTIFY_HOOK_TIMEOUT_SECS, PERMISSION_EVENT,
};
use latch_adapters::ordered_json::Node;
use latch_adapters::settings_file::SettingsError;
use serde_json::{json, Value};

const LATCH: &str = "/usr/local/bin/latch";

/// `claude::install` in the shell form, whatever the platform. The tests
/// below compare whole files, so they name the form; the exec form and the
/// choice by platform have tests of their own.
fn install(settings_path: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    install_with(settings_path, latch_binary, GateOn::EveryToolCall)
}

/// A version of Claude Code from before some of the events, and one that has
/// them all.
const OLD: Option<&str> = Some("2.1.334");
const NEW: Option<&str> = Some("2.1.335");

/// `claude::install_with` in the shell form.
fn install_with(settings_path: &Path, latch_binary: &Path, gate_on: GateOn) -> Result<Change, SettingsError> {
    install_in_form(settings_path, latch_binary, OLD, gate_on, CommandForm::Shell)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&read(path)).unwrap()
}

/// What install writes into an empty settings file.
const FRESH: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/usr/local/bin/latch hook claude",
            "timeout": 600
          }
        ]
      }
    ],
    "Notification": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/usr/local/bin/latch hook claude",
            "timeout": 10
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/usr/local/bin/latch hook claude",
            "timeout": 10
          }
        ]
      }
    ],
    "SubagentStop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/usr/local/bin/latch hook claude",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
"#;

/// A settings file with many unrelated keys, in an order that sorting would
/// change.
const UNRELATED: &str = r#"{
  "$schema": "https://json.schemastore.org/claude-code-settings.json",
  "permissions": {
    "allow": ["Bash(npm run lint)", "Bash(npm run test *)"],
    "deny": ["Read(./.env)", "Read(./.env.*)"],
    "defaultMode": "acceptEdits"
  },
  "model": "opus",
  "env": { "NODE_ENV": "development", "API_TIMEOUT_MS": "120000" },
  "cleanupPeriodDays": 20,
  "statusLine": { "type": "command", "command": "~/.claude/statusline.sh", "padding": 0 },
  "alwaysThinkingEnabled": false,
  "ratio": 0.75,
  "nothing": null
}
"#;

/// A settings file where the user already has hooks, some on the same events.
const USER_HOOKS: &str = r#"{
  "permissions": { "allow": ["Bash(cargo test *)"] },
  "hooks": {
    "PostToolUse": [
      { "matcher": "Edit|Write", "hooks": [{ "type": "command", "command": "~/.claude/hooks/format.sh" }] }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "if": "Bash(rm *)", "command": "~/.claude/hooks/block-rm.sh", "args": [] },
          { "type": "http", "url": "http://localhost:8080/hooks/pre-tool-use", "timeout": 30 }
        ]
      }
    ],
    "Stop": [
      { "hooks": [{ "type": "command", "command": "afplay /System/Library/Sounds/Glass.aiff", "async": true }] }
    ],
    "SessionStart": [
      { "matcher": "startup", "hooks": [{ "type": "command", "command": "echo 'latch hook claude is not this'" }] }
    ]
  },
  "model": "sonnet"
}
"#;

fn latch_entry(timeout: u64) -> Value {
    json!({ "hooks": [{ "type": "command", "command": format!("{LATCH} hook claude"), "timeout": timeout }] })
}

// ---------------------------------------------------------------------------
// install
// ---------------------------------------------------------------------------

#[test]
fn installing_where_there_is_no_file_creates_one() {
    let scratch = Scratch::new();
    let path = scratch.path.join(".claude").join("settings.json");
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.path, path);
    assert_eq!(change.backup, None);
    assert_eq!(change.events, HOOK_EVENTS);
    assert!(!change.hooks_disabled);
    assert_eq!(read(&path), FRESH);
    assert_eq!(scratch.names(".claude"), ["settings.json"]);
    assert_eq!((GATE_HOOK_TIMEOUT_SECS, NOTIFY_HOOK_TIMEOUT_SECS), (600, 10), "FRESH above assumes these");
}

#[test]
fn installing_into_an_empty_file_or_empty_object_gives_the_same_result() {
    for original in ["", "\n", "{}", "{ }\n"] {
        let scratch = Scratch::new();
        let path = scratch.write("settings.json", original);
        let change = install(&path, Path::new(LATCH)).unwrap();
        assert_eq!(change.kind, ChangeKind::Updated, "original {original:?}");
        assert_eq!(read(&path), FRESH);
        let backup = change.backup.expect("a backup of the original");
        assert_eq!(backup, scratch.path.join("settings.json.latch-backup"));
        assert_eq!(read(&backup), original);
    }
}

#[test]
fn the_permission_request_hook_is_installed_only_when_asked_for() {
    let scratch = Scratch::new();
    let path = scratch.write(".claude/settings.json", r#"{"model": "opus"}"#);

    // The default leaves the event alone.
    install(&path, Path::new(LATCH)).unwrap();
    assert!(read_json(&path)["hooks"].get(PERMISSION_EVENT).is_none());
    assert_eq!(installed_events(&path).unwrap(), HOOK_EVENTS);

    // Asking on permission prompts adds it, with the long timeout.
    let change = install_with(&path, Path::new(LATCH), GateOn::PermissionPrompts).unwrap();
    assert_eq!(change.kind, ChangeKind::Updated);
    assert_eq!(change.events, [PERMISSION_EVENT]);
    let after = read_json(&path);
    assert_eq!(after["hooks"][PERMISSION_EVENT], json!([latch_entry(GATE_HOOK_TIMEOUT_SECS)]));
    assert_eq!(after["hooks"]["PreToolUse"], json!([latch_entry(GATE_HOOK_TIMEOUT_SECS)]), "kept for bypass mode");
    let mut installed = installed_events(&path).unwrap();
    installed.sort_unstable();
    let mut expected = events_for(OLD, GateOn::PermissionPrompts);
    expected.sort_unstable();
    assert_eq!(installed, expected);
    let again = install_with(&path, Path::new(LATCH), GateOn::PermissionPrompts).unwrap();
    assert_eq!(again.kind, ChangeKind::Unchanged);

    // The user's own hook on that event is never touched, in either direction.
    let mut with_own = read_json(&path);
    with_own["hooks"][PERMISSION_EVENT]
        .as_array_mut()
        .unwrap()
        .insert(0, json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/own/ask.sh"}]}));
    std::fs::write(&path, serde_json::to_string_pretty(&with_own).unwrap()).unwrap();
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(change.events, [PERMISSION_EVENT]);
    let after = read_json(&path);
    assert_eq!(
        after["hooks"][PERMISSION_EVENT],
        json!([{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/own/ask.sh"}]}])
    );
    assert!(!installed_events(&path).unwrap().iter().any(|event| event == PERMISSION_EVENT));
    assert_eq!(installed_events(&path).unwrap().len(), HOOK_EVENTS.len());

    // Uninstall removes Latch from every event, this one included.
    install_with(&path, Path::new(LATCH), GateOn::PermissionPrompts).unwrap();
    uninstall(&path).unwrap();
    let after = read_json(&path);
    assert_eq!(after["model"], "opus");
    assert_eq!(
        after["hooks"],
        json!({ PERMISSION_EVENT: [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/own/ask.sh"}]}] })
    );
}

/// A session is followed only with a hook on every event, and a Claude Code
/// that does not know one of them warns at each start.
#[test]
fn the_version_of_claude_code_decides_which_events_get_a_hook() {
    let scratch = Scratch::new();
    let path = scratch.write(".claude/settings.json", USER_HOOKS);
    let install =
        |version| install_in_form(&path, Path::new(LATCH), version, GateOn::EveryToolCall, CommandForm::Shell).unwrap();
    let sorted = |mut events: Vec<String>| {
        events.sort_unstable();
        events
    };
    let has = |events: &[&str]| {
        let wanted = sorted(events.iter().map(|event| (*event).to_owned()).collect());
        assert_eq!(sorted(installed_events(&path).unwrap()), wanted);
    };
    install(OLD);
    let old = read(&path);
    has(HOOK_EVENTS);
    install(NEW);
    has(FOLLOW_EVENTS);
    assert_eq!(following(std::slice::from_ref(&path), NEW), Following::Yes);
    let hooks = read_json(&path)["hooks"].clone();
    let last = |event: &str| hooks[event].as_array().unwrap().last().unwrap().clone();
    for event in FOLLOW_EVENTS {
        // Only one hook waits for a decision.
        let timeout = if *event == "PreToolUse" { GATE_HOOK_TIMEOUT_SECS } else { NOTIFY_HOOK_TIMEOUT_SECS };
        assert_eq!(last(event), latch_entry(timeout), "{event}");
    }
    assert_eq!(install(NEW).kind, ChangeKind::Unchanged);
    // Back to an older Claude Code, or one whose version is not known: the
    // events it may not know go, and nothing else.
    for version in [OLD, None] {
        install(NEW);
        install(version);
        assert_eq!(read_json(&path), serde_json::from_str::<Value>(&old).unwrap());
        assert_ne!(following(std::slice::from_ref(&path), version), Following::Yes);
    }
}

#[test]
fn hooks_of_the_user_and_of_the_project_count_together() {
    let scratch = Scratch::new();
    let env = DetectEnv { config_dir: Some(scratch.path.join("user")), ..DetectEnv::default() };
    let project = scratch.path.join("project");
    let files = settings_files(&env, Some(&project));
    let write = |file: &Path, events: &[&str]| {
        let hook = serde_json::json!([{"hooks": [{"type": "command", "command": "/opt/latch hook claude"}]}]);
        let hooks: serde_json::Map<_, _> = events.iter().map(|event| ((*event).to_owned(), hook.clone())).collect();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, serde_json::json!({ "hooks": hooks }).to_string()).unwrap();
    };
    let version = Some("2.1.358");
    assert_eq!(following(&files, version), Following::HooksMissing, "no file at all");
    write(&files[0], &FOLLOW_EVENTS[..4]);
    assert_eq!(following(&files, version), Following::HooksMissing);
    write(&files[2], &FOLLOW_EVENTS[4..]);
    assert_eq!(following(&files, version), Following::Yes);
    assert_eq!(following(&files, Some("2.1.334")), Following::ClaudeTooOld);
    assert_eq!(following(&files, None), Following::VersionUnknown);
    // Without one of them an end can be missed.
    for missing in FOLLOW_EVENTS {
        let others: Vec<&str> = FOLLOW_EVENTS.iter().copied().filter(|event| event != missing).collect();
        write(&files[0], &others);
        write(&files[2], &[]);
        assert_eq!(following(&files, version), Following::HooksMissing, "{missing}");
    }
    // Somebody else's hook is not Latch's.
    std::fs::write(&files[2], r#"{"hooks": {"SessionEnd": [{"hooks": [{"type": "command", "command": "say bye"}]}]}}"#)
        .unwrap();
    assert_eq!(following(&files, version), Following::HooksMissing);
}

#[test]
fn installing_twice_changes_nothing_the_second_time() {
    for original in ["{}", UNRELATED, USER_HOOKS] {
        let scratch = Scratch::new();
        let path = scratch.write("settings.json", original);
        install(&path, Path::new(LATCH)).unwrap();
        let after_first = read(&path);
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();

        let change = install(&path, Path::new(LATCH)).unwrap();
        assert_eq!(change.kind, ChangeKind::Unchanged);
        assert_eq!(change.backup, None);
        assert!(change.events.is_empty());
        assert_eq!(read(&path), after_first);
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), modified, "the file was rewritten");
        assert_eq!(read(&scratch.path.join("settings.json.latch-backup")), original);
        assert_eq!(scratch.names(""), ["settings.json", "settings.json.latch-backup"]);
    }
}

#[test]
fn unrelated_settings_are_kept_in_their_order() {
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", UNRELATED);
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(change.kind, ChangeKind::Updated);

    let before: Value = serde_json::from_str(UNRELATED).unwrap();
    let mut after = read_json(&path);
    let hooks = after.as_object_mut().unwrap().remove("hooks").expect("hooks were added");
    assert_eq!(after, before, "every other key must be unchanged");
    assert_eq!(hooks["PreToolUse"], json!([latch_entry(600)]));

    // Key order as written by the user, with `hooks` added at the end.
    let text = read(&path);
    let position = |key: &str| text.find(&format!("\n  \"{key}\":")).unwrap_or_else(|| panic!("{key} is missing"));
    let order = [
        "$schema",
        "permissions",
        "model",
        "env",
        "cleanupPeriodDays",
        "statusLine",
        "alwaysThinkingEnabled",
        "ratio",
        "nothing",
        "hooks",
    ];
    for pair in order.windows(2) {
        assert!(position(pair[0]) < position(pair[1]), "{} must come before {}", pair[0], pair[1]);
    }
    assert!(text.contains("\"ratio\": 0.75"));
    assert!(text.find("\"NODE_ENV\"").unwrap() < text.find("\"API_TIMEOUT_MS\"").unwrap());
}

#[test]
fn the_users_own_hooks_on_the_same_events_are_kept() {
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", USER_HOOKS);
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(change.events, ["PreToolUse", "Stop", "Notification", "SubagentStop"]);

    let before: Value = serde_json::from_str(USER_HOOKS).unwrap();
    let after = read_json(&path);
    assert_eq!(after["permissions"], before["permissions"]);
    assert_eq!(after["model"], before["model"]);
    // Events Latch does not use are untouched.
    assert_eq!(after["hooks"]["PostToolUse"], before["hooks"]["PostToolUse"]);
    assert_eq!(after["hooks"]["SessionStart"], before["hooks"]["SessionStart"]);
    // On shared events the user's groups come first, unchanged, then Latch's.
    assert_eq!(after["hooks"]["PreToolUse"], json!([before["hooks"]["PreToolUse"][0], latch_entry(600)]));
    assert_eq!(after["hooks"]["Stop"], json!([before["hooks"]["Stop"][0], latch_entry(10)]));
    assert_eq!(after["hooks"]["Notification"], json!([latch_entry(10)]));
    assert_eq!(after["hooks"]["SubagentStop"], json!([latch_entry(10)]));
    // Existing events keep their place; new ones are added after them.
    let events: Vec<&String> = after["hooks"].as_object().unwrap().keys().collect();
    assert_eq!(events.len(), 6);
    let text = read(&path);
    let position = |key: &str| text.find(&format!("\"{key}\": [")).unwrap();
    assert!(position("PostToolUse") < position("PreToolUse"));
    assert!(position("SessionStart") < position("Notification"));
    assert!(text.find("\"hooks\": {").unwrap() < text.find("\"model\"").unwrap(), "`hooks` must stay before `model`");
}

#[test]
fn a_binary_path_with_spaces_is_quoted_and_found_again() {
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", "{}");
    let binary = Path::new("/Users/dev/My Tools/latch");
    install(&path, binary).unwrap();
    assert_eq!(
        read_json(&path)["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "'/Users/dev/My Tools/latch' hook claude"
    );
    assert_eq!(install(&path, binary).unwrap().kind, ChangeKind::Unchanged);
    assert_eq!(installed_events(&path).unwrap(), HOOK_EVENTS);
}

#[test]
fn installing_from_a_new_location_updates_the_entries_in_place() {
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", USER_HOOKS);
    install(&path, Path::new("/opt/old/latch")).unwrap();
    // The user adds a field to Latch's handler; it must survive the update.
    let mut edited = read_json(&path);
    edited["hooks"]["PreToolUse"][1]["hooks"][0]["statusMessage"] = json!("Waiting for approval");
    std::fs::write(&path, serde_json::to_string_pretty(&edited).unwrap()).unwrap();

    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(change.kind, ChangeKind::Updated);
    assert_eq!(change.backup, None, "the first backup is kept");
    // The edit above went through `serde_json`, which sorts keys, so the
    // events are now in alphabetical order in the file.
    assert_eq!(change.events, ["Notification", "PreToolUse", "Stop", "SubagentStop"]);
    let after = read_json(&path);
    assert_eq!(
        after["hooks"]["PreToolUse"][1]["hooks"][0],
        json!({
            "type": "command",
            "command": "/usr/local/bin/latch hook claude",
            "timeout": 600,
            "statusMessage": "Waiting for approval"
        })
    );
    assert!(!read(&path).contains("/opt/old/latch"));
    for event in HOOK_EVENTS {
        let groups = after["hooks"][*event].as_array().unwrap();
        let latch_handlers = groups
            .iter()
            .flat_map(|group| group["hooks"].as_array().unwrap())
            .filter(|handler| handler["command"].as_str().is_some_and(|c| c.ends_with("latch hook claude")))
            .count();
        assert_eq!(latch_handlers, 1, "{event} must have exactly one Latch handler");
    }
    assert_eq!(read(&scratch.path.join("settings.json.latch-backup")), USER_HOOKS);
}

#[test]
fn old_shapes_of_the_latch_entry_are_cleaned_up() {
    // A duplicate on PreToolUse, an exec-form entry sharing a group with the
    // user's handler on Stop, and an entry on PostToolUse, which Latch does
    // not register.
    let original = json!({
        "hooks": {
            "PreToolUse": [
                { "hooks": [{ "type": "command", "command": "/opt/old/latch hook claude", "timeout": 60 }] },
                { "matcher": "Bash", "hooks": [{ "type": "command", "command": "/opt/old/latch hook claude" }] }
            ],
            "Stop": [
                { "hooks": [
                    { "type": "command", "command": "say done" },
                    { "type": "command", "command": "/opt/old/latch", "args": ["hook", "claude"] }
                ] }
            ],
            "PostToolUse": [
                { "hooks": [{ "type": "command", "command": "/opt/old/latch hook claude" }] }
            ]
        }
    });
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", &original.to_string());
    install(&path, Path::new(LATCH)).unwrap();
    let after = read_json(&path);
    assert_eq!(after["hooks"]["PreToolUse"], json!([latch_entry(600)]));
    assert_eq!(
        after["hooks"]["Stop"],
        json!([{ "hooks": [
            { "type": "command", "command": "say done" },
            { "type": "command", "command": "/usr/local/bin/latch hook claude", "timeout": 10 }
        ] }])
    );
    assert!(after["hooks"].get("PostToolUse").is_none(), "{after}");
    assert_eq!(installed_events(&path).unwrap(), ["PreToolUse", "Stop", "Notification", "SubagentStop"]);
}

/// A path as `latch init` would pass it on Windows.
const WINDOWS_LATCH: &str = r"C:\Users\dev\AppData\Local\Latch\latch.exe";

fn exec_entry(timeout: u64) -> Value {
    json!({ "hooks": [{ "type": "command", "command": WINDOWS_LATCH, "args": ["hook", "claude"], "timeout": timeout }] })
}

#[test]
fn the_exec_form_is_written_with_the_bare_path_and_the_arguments_apart() {
    let scratch = Scratch::new();
    let path = scratch.path.join("settings.json");
    let change =
        install_in_form(&path, Path::new(WINDOWS_LATCH), OLD, GateOn::EveryToolCall, CommandForm::Exec).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(
        read_json(&path),
        json!({"hooks": {
            "PreToolUse": [exec_entry(600)],
            "Notification": [exec_entry(10)],
            "Stop": [exec_entry(10)],
            "SubagentStop": [exec_entry(10)],
        }})
    );
    // No quoting of any kind: nothing but the path is in `command`.
    assert!(
        read(&path).contains(r#""command": "C:\\Users\\dev\\AppData\\Local\\Latch\\latch.exe""#),
        "{}",
        read(&path)
    );
    assert_eq!(installed_events(&path).unwrap(), HOOK_EVENTS);

    // A second install changes nothing, and `args` is still there.
    let again =
        install_in_form(&path, Path::new(WINDOWS_LATCH), OLD, GateOn::EveryToolCall, CommandForm::Exec).unwrap();
    assert_eq!(again.kind, ChangeKind::Unchanged);
    assert_eq!(read_json(&path)["hooks"]["Stop"], json!([exec_entry(10)]));

    // From another place: the path changes, the arguments stay.
    let moved = r"D:\Tools\latch.exe";
    install_in_form(&path, Path::new(moved), OLD, GateOn::EveryToolCall, CommandForm::Exec).unwrap();
    assert_eq!(
        read_json(&path)["hooks"]["PreToolUse"],
        json!([{ "hooks": [{ "type": "command", "command": moved, "args": ["hook", "claude"], "timeout": 600 }] }])
    );

    // Uninstall finds the exec form and removes all of it.
    assert_eq!(uninstall(&path).unwrap().kind, ChangeKind::Updated);
    assert_eq!(read_json(&path), json!({}));
}

#[test]
fn an_entry_in_the_other_form_is_rewritten_whole_and_the_users_hooks_are_kept() {
    let original = json!({
        "hooks": {
            "PreToolUse": [
                { "matcher": "Bash", "hooks": [{ "type": "command", "command": "~/.claude/hooks/audit.sh", "args": [] }] },
                { "hooks": [{ "type": "command", "command": "/opt/old/latch hook claude", "timeout": 600, "statusMessage": "Latch" }] }
            ]
        }
    });
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", &original.to_string());

    // Shell form to exec form, as on a Windows machine with an old entry.
    install_in_form(&path, Path::new(WINDOWS_LATCH), OLD, GateOn::EveryToolCall, CommandForm::Exec).unwrap();
    let after = read_json(&path);
    assert_eq!(
        after["hooks"]["PreToolUse"][0], original["hooks"]["PreToolUse"][0],
        "the user's own hook, args and all"
    );
    assert_eq!(
        after["hooks"]["PreToolUse"][1],
        json!({ "hooks": [{
            "type": "command", "command": WINDOWS_LATCH, "timeout": 600, "statusMessage": "Latch", "args": ["hook", "claude"]
        }] })
    );

    // And back: the arguments must not end up in both places.
    install_in_form(&path, Path::new(LATCH), OLD, GateOn::EveryToolCall, CommandForm::Shell).unwrap();
    let after = read_json(&path);
    assert_eq!(
        after["hooks"]["PreToolUse"][1],
        json!({ "hooks": [{
            "type": "command", "command": "/usr/local/bin/latch hook claude", "timeout": 600, "statusMessage": "Latch"
        }] })
    );
    assert_eq!(after["hooks"]["PreToolUse"][0], original["hooks"]["PreToolUse"][0]);

    uninstall(&path).unwrap();
    assert_eq!(read_json(&path), json!({"hooks": {"PreToolUse": [original["hooks"]["PreToolUse"][0].clone()]}}));
}

#[test]
fn install_writes_the_form_of_the_platform() {
    let scratch = Scratch::new();
    let path = scratch.path.join("settings.json");
    latch_adapters::claude::install(&path, Path::new(LATCH), OLD).unwrap();
    let handler = read_json(&path)["hooks"]["PreToolUse"][0]["hooks"][0].clone();
    if cfg!(windows) {
        assert_eq!(CommandForm::for_platform(), CommandForm::Exec);
        assert_eq!(handler, json!({"type": "command", "command": LATCH, "args": ["hook", "claude"], "timeout": 600}));
    } else {
        assert_eq!(CommandForm::for_platform(), CommandForm::Shell);
        assert_eq!(handler, json!({"type": "command", "command": "/usr/local/bin/latch hook claude", "timeout": 600}));
    }
}

#[test]
fn disabled_hooks_are_reported() {
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", r#"{"disableAllHooks": true}"#);
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert!(change.hooks_disabled);
    assert_eq!(read_json(&path)["disableAllHooks"], true);
    assert!(install(&path, Path::new(LATCH)).unwrap().hooks_disabled);
}

// ---------------------------------------------------------------------------
// Files that must not be touched
// ---------------------------------------------------------------------------

#[test]
fn a_file_that_is_not_valid_json_is_never_overwritten() {
    let broken = [
        "{ \"model\": \"opus\", ",
        "{ \"model\": \"opus\", }",
        "// my settings\n{ \"model\": \"opus\" }",
        "model = opus",
        "{\"a\":1}{\"b\":2}",
    ];
    for original in broken {
        let scratch = Scratch::new();
        let path = scratch.write("settings.json", original);
        for result in [install(&path, Path::new(LATCH)), uninstall(&path)] {
            assert!(matches!(result, Err(SettingsError::InvalidJson { .. })), "{original:?}: {result:?}");
        }
        assert!(installed_events(&path).is_err());
        assert_eq!(read(&path), original);
        assert_eq!(scratch.names(""), ["settings.json"], "no backup or temporary file may be left");
    }
}

#[test]
fn a_file_with_an_unexpected_layout_is_never_overwritten() {
    let odd = [
        "[]",
        "\"just a string\"",
        "{\"hooks\": []}",
        "{\"hooks\": \"none\"}",
        "{\"hooks\": {\"PreToolUse\": {\"hooks\": []}}}",
        "{\"hooks\": {\"Stop\": \"say done\"}}",
    ];
    for original in odd {
        let scratch = Scratch::new();
        let path = scratch.write("settings.json", original);
        let result = install(&path, Path::new(LATCH));
        assert!(matches!(result, Err(SettingsError::UnexpectedShape { .. })), "{original:?}: {result:?}");
        assert_eq!(read(&path), original);
        assert_eq!(scratch.names(""), ["settings.json"]);
    }
}

#[test]
fn odd_entries_next_to_valid_ones_are_left_alone() {
    // Things Claude Code would ignore or reject, in places Latch does not
    // need to change. They must come through as they are.
    let original = json!({
        "hooks": {
            "PreToolUse": ["not a group", { "matcher": "Bash" }, { "hooks": "not a list" }, { "hooks": [] }],
            "PostToolUse": "not a list",
            "Stop": []
        }
    });
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", &original.to_string());
    install(&path, Path::new(LATCH)).unwrap();
    let after = read_json(&path);
    let mut expected = original["hooks"]["PreToolUse"].as_array().unwrap().clone();
    expected.push(latch_entry(600));
    assert_eq!(after["hooks"]["PreToolUse"], Value::Array(expected));
    assert_eq!(after["hooks"]["PostToolUse"], "not a list");
    assert_eq!(after["hooks"]["Stop"], json!([latch_entry(10)]));

    uninstall(&path).unwrap();
    assert_eq!(read_json(&path)["hooks"]["PreToolUse"], original["hooks"]["PreToolUse"]);
    assert_eq!(read_json(&path)["hooks"]["PostToolUse"], "not a list");
}

// ---------------------------------------------------------------------------
// uninstall
// ---------------------------------------------------------------------------

#[test]
fn install_then_uninstall_gives_back_the_original_settings() {
    for original in ["{}", UNRELATED, USER_HOOKS] {
        let scratch = Scratch::new();
        let path = scratch.write("settings.json", original);
        install(&path, Path::new(LATCH)).unwrap();
        let change = uninstall(&path).unwrap();
        assert_eq!(change.kind, ChangeKind::Updated);
        assert_eq!(change.backup, None, "the backup from install is kept, not replaced");

        let before: Value = serde_json::from_str(original).unwrap();
        assert_eq!(read_json(&path), before);
        // Same content and same key order: the file is the original, with
        // only the white space normalised.
        assert_eq!(read(&path), Node::parse(original).unwrap().to_pretty_string());
        assert_eq!(read(&scratch.path.join("settings.json.latch-backup")), original);

        let again = uninstall(&path).unwrap();
        assert_eq!(again.kind, ChangeKind::Unchanged);
    }
}

#[test]
fn uninstall_keeps_key_order_and_the_users_hooks() {
    let scratch = Scratch::new();
    let path = scratch.write("settings.json", USER_HOOKS);
    install(&path, Path::new(LATCH)).unwrap();
    let change = uninstall(&path).unwrap();
    assert_eq!(change.events, ["PreToolUse", "Stop", "Notification", "SubagentStop"]);
    let text = read(&path);
    let position = |needle: &str| text.find(needle).unwrap_or_else(|| panic!("{needle} is missing"));
    assert!(position("\"permissions\"") < position("\"hooks\""));
    assert!(position("\"hooks\": {") < position("\"model\""));
    assert!(position("\"PostToolUse\"") < position("\"PreToolUse\""));
    assert!(position("\"PreToolUse\"") < position("\"Stop\""));
    assert!(position("\"Stop\"") < position("\"SessionStart\""));
    assert!(text.contains("echo 'latch hook claude is not this'"), "a command that only mentions latch is the user's");
    assert!(!text.contains("Notification") && !text.contains("SubagentStop"));
}

#[test]
fn uninstall_where_latch_was_never_installed_changes_nothing() {
    let scratch = Scratch::new();
    let missing = scratch.path.join("missing").join("settings.json");
    let change = uninstall(&missing).unwrap();
    assert_eq!(change.kind, ChangeKind::Unchanged);
    assert!(!missing.exists() && !missing.parent().unwrap().exists(), "uninstall must not create anything");
    assert_eq!(installed_events(&missing).unwrap(), Vec::<String>::new());

    for original in ["{}", UNRELATED, USER_HOOKS, "", "{\"hooks\": {}}"] {
        let path = scratch.write("settings.json", original);
        let change = uninstall(&path).unwrap();
        assert_eq!(change.kind, ChangeKind::Unchanged, "{original:?}");
        assert_eq!(read(&path), original);
        assert_eq!(scratch.names(""), ["settings.json"]);
    }
}

#[cfg(unix)]
#[test]
fn a_linked_settings_file_keeps_its_link_and_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    let target = scratch.write("dotfiles/claude/settings.json", UNRELATED);
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::create_dir_all(scratch.path.join("home/.claude")).unwrap();
    let link = scratch.path.join("home/.claude/settings.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let change = install(&link, Path::new(LATCH)).unwrap();
    assert_eq!(change.path, target);
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "the link was replaced by a file");
    assert_eq!(installed_events(&link).unwrap(), HOOK_EVENTS);
    assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
    let backup = change.backup.unwrap();
    assert_eq!(backup, scratch.path.join("dotfiles/claude/settings.json.latch-backup"));
    assert_eq!(std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(scratch.names("home/.claude"), ["settings.json"]);
}

// ---------------------------------------------------------------------------
// detect
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn executable(scratch: &Scratch, relative: &str, content: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = scratch.write(relative, content);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn nothing_installed_is_reported_as_not_installed() {
    let scratch = Scratch::new();
    std::fs::create_dir_all(scratch.path.join("bin")).unwrap();
    let env = DetectEnv {
        path: Some(scratch.path.join("bin").into_os_string()),
        home: Some(scratch.path.join("home")),
        config_dir: None,
    };
    let found = detect_in(&env);
    assert_eq!(found, Detection::default());
    assert!(!found.installed());
    assert_eq!(found.settings_path(), None);
    assert!(!detect_in(&DetectEnv::default()).installed());
}

#[test]
fn a_config_directory_alone_counts_as_installed() {
    let scratch = Scratch::new();
    std::fs::create_dir_all(scratch.path.join("home/.claude")).unwrap();
    let env = DetectEnv { path: None, home: Some(scratch.path.join("home")), config_dir: None };
    let found = detect_in(&env);
    assert!(found.installed());
    assert_eq!(found.binary, None);
    assert_eq!(found.settings_path(), Some(scratch.path.join("home/.claude/settings.json")));

    // CLAUDE_CONFIG_DIR moves it.
    std::fs::create_dir_all(scratch.path.join("work-config")).unwrap();
    let env = DetectEnv {
        path: None,
        home: Some(scratch.path.join("home")),
        config_dir: Some(scratch.path.join("work-config")),
    };
    assert_eq!(detect_in(&env).config_dir, Some(scratch.path.join("work-config")));
    // An override that does not exist hides the default directory too.
    let env =
        DetectEnv { path: None, home: Some(scratch.path.join("home")), config_dir: Some(scratch.path.join("missing")) };
    assert!(!detect_in(&env).installed());
}

#[cfg(unix)]
#[test]
fn a_native_install_is_found_on_path_with_its_version() {
    let scratch = Scratch::new();
    let real = executable(&scratch, "home/.local/share/claude/versions/2.1.89", "#!/bin/sh\n");
    std::fs::create_dir_all(scratch.path.join("home/.local/bin")).unwrap();
    let launcher = scratch.path.join("home/.local/bin/claude");
    std::os::unix::fs::symlink(&real, &launcher).unwrap();
    std::fs::create_dir_all(scratch.path.join("empty")).unwrap();
    // A file named `claude` that is not executable, earlier on PATH, is skipped.
    scratch.write("notes/claude", "not a program");
    let path = std::env::join_paths([
        scratch.path.join("empty"),
        scratch.path.join("notes"),
        scratch.path.join("home/.local/bin"),
    ])
    .unwrap();
    let found = detect_in(&DetectEnv { path: Some(path), home: Some(scratch.path.join("home")), config_dir: None });
    assert!(found.installed());
    assert_eq!(found.binary, Some(launcher));
    assert_eq!(found.version.as_deref(), Some("2.1.89"));
    assert_eq!(found.config_dir, None, "no ~/.claude was created in this test");
}

#[cfg(unix)]
#[test]
fn an_npm_install_reads_the_version_from_its_package_file() {
    let scratch = Scratch::new();
    let package = "lib/node_modules/@anthropic-ai/claude-code";
    let script = executable(&scratch, &format!("{package}/cli.js"), "#!/usr/bin/env node\n");
    scratch.write(&format!("{package}/package.json"), r#"{"name":"@anthropic-ai/claude-code","version":"2.1.90"}"#);
    std::fs::create_dir_all(scratch.path.join("bin")).unwrap();
    std::os::unix::fs::symlink(&script, scratch.path.join("bin/claude")).unwrap();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into_os_string()), home: None, config_dir: None };
    assert_eq!(detect_in(&env).version.as_deref(), Some("2.1.90"));

    // Another package's file is not trusted for the version.
    scratch.write(&format!("{package}/package.json"), r#"{"name":"some-other-tool","version":"9.9.9"}"#);
    let found = detect_in(&env);
    assert!(found.installed());
    assert_eq!(found.version, None);
}

#[cfg(unix)]
#[test]
fn the_version_can_be_asked_from_the_program_with_a_time_limit() {
    use latch_adapters::claude::query_version;
    use std::time::{Duration, Instant};
    let scratch = Scratch::new();
    let good = executable(&scratch, "good/claude", "#!/bin/sh\necho '2.1.355 (Claude Code)'\n");
    assert_eq!(query_version(&good, Duration::from_secs(10)).as_deref(), Some("2.1.355"));
    // Found on PATH, but in a layout that does not give the version away.
    let env = DetectEnv { path: Some(scratch.path.join("good").into_os_string()), home: None, config_dir: None };
    assert_eq!(detect_in(&env), Detection { binary: Some(good), config_dir: None, version: None });

    let odd = executable(&scratch, "odd/claude", "#!/bin/sh\necho 'usage: claude [options]'\nexit 3\n");
    assert_eq!(query_version(&odd, Duration::from_secs(10)), None);
    assert_eq!(query_version(&scratch.path.join("missing/claude"), Duration::from_secs(10)), None);

    let slow = executable(&scratch, "slow/claude", "#!/bin/sh\nexec sleep 30\n");
    let started = Instant::now();
    assert_eq!(query_version(&slow, Duration::from_millis(200)), None);
    assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
}

/// A `claude` that prints `version` the way Claude Code 2.1.355 does, after
/// a warning on standard error, and adds a line to `calls` each time it is
/// started.
#[cfg(unix)]
fn counting_claude(scratch: &Scratch, relative: &str, version: &str) -> PathBuf {
    let calls = scratch.path.join("calls");
    let script = format!(
        "#!/bin/sh\necho started >> '{}'\necho 'warning: 9.9.9 is not the version' >&2\necho '{version} (Claude Code)'\n",
        calls.display()
    );
    executable(scratch, relative, &script)
}

#[cfg(unix)]
fn calls(scratch: &Scratch) -> usize {
    std::fs::read_to_string(scratch.path.join("calls")).unwrap_or_default().lines().count()
}

#[cfg(unix)]
#[test]
fn a_layout_that_hides_the_version_is_asked_once_and_the_answer_is_remembered() {
    use latch_adapters::claude::detect_with_version;
    use std::time::Duration;
    // The layout of a real 2.1.355 install: `claude` on PATH is a link to
    // `<dir>/bin/claude`, with no `versions` directory and no package file.
    let scratch = Scratch::new();
    let real = counting_claude(&scratch, "opt/claude-code/bin/claude", "2.1.355");
    std::fs::create_dir_all(scratch.path.join("bin")).unwrap();
    let launcher = scratch.path.join("bin/claude");
    std::os::unix::fs::symlink(&real, &launcher).unwrap();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into_os_string()), home: None, config_dir: None };
    let cache = scratch.path.join("latch-home/cache");
    let limit = Duration::from_secs(10);

    assert_eq!(detect_in(&env).version, None, "the file system alone does not say");
    assert_eq!(calls(&scratch), 0, "and looking there starts nothing");

    let found = detect_with_version(&env, Some(&cache), limit);
    assert_eq!(found, Detection { binary: Some(launcher), config_dir: None, version: Some("2.1.355".into()) });
    assert_eq!(calls(&scratch), 1);
    // The hook asks on every event. The program is not started again.
    for _ in 0..3 {
        assert_eq!(detect_with_version(&env, Some(&cache), limit).version.as_deref(), Some("2.1.355"));
    }
    assert_eq!(calls(&scratch), 1);

    // An update replaces the program: it is asked again.
    counting_claude(&scratch, "opt/claude-code/bin/claude", "2.1.3560");
    assert_eq!(detect_with_version(&env, Some(&cache), limit).version.as_deref(), Some("2.1.3560"));
    assert_eq!(calls(&scratch), 2);

    // Without a place to remember, it is asked every time.
    assert_eq!(detect_with_version(&env, None, limit).version.as_deref(), Some("2.1.3560"));
    assert_eq!(detect_with_version(&env, None, limit).version.as_deref(), Some("2.1.3560"));
    assert_eq!(calls(&scratch), 4);
    // A cache directory that cannot be made is the same.
    scratch.write("a-file", "");
    let impossible = scratch.path.join("a-file/cache");
    assert_eq!(detect_with_version(&env, Some(&impossible), limit).version.as_deref(), Some("2.1.3560"));
    assert_eq!(calls(&scratch), 5);
}

#[cfg(unix)]
#[test]
fn a_program_that_gives_no_version_is_not_asked_on_every_call() {
    use latch_adapters::claude::detect_with_version;
    use std::time::{Duration, Instant};
    let scratch = Scratch::new();
    let calls_file = scratch.path.join("calls");
    let script = format!("#!/bin/sh\necho started >> '{}'\nexec sleep 30\n", calls_file.display());
    executable(&scratch, "bin/claude", &script);
    let env = DetectEnv { path: Some(scratch.path.join("bin").into_os_string()), home: None, config_dir: None };
    let cache = scratch.path.join("cache");

    let started = Instant::now();
    let found = detect_with_version(&env, Some(&cache), Duration::from_millis(300));
    assert!(found.installed() && found.version.is_none());
    assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
    assert_eq!(calls(&scratch), 1);

    let started = Instant::now();
    assert_eq!(detect_with_version(&env, Some(&cache), Duration::from_millis(300)).version, None);
    assert_eq!(calls(&scratch), 1, "the slow program was started again");
    assert!(started.elapsed() < Duration::from_millis(250), "waited {:?}", started.elapsed());
}

#[cfg(unix)]
#[test]
fn a_version_found_in_the_layout_is_never_asked_for() {
    use latch_adapters::claude::detect_with_version;
    let scratch = Scratch::new();
    let real = counting_claude(&scratch, "share/claude/versions/2.1.89", "9.9.9");
    std::fs::create_dir_all(scratch.path.join("bin")).unwrap();
    std::os::unix::fs::symlink(&real, scratch.path.join("bin/claude")).unwrap();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into_os_string()), home: None, config_dir: None };
    let found = detect_with_version(&env, Some(&scratch.path.join("cache")), std::time::Duration::from_secs(10));
    assert_eq!(found.version.as_deref(), Some("2.1.89"));
    assert_eq!(calls(&scratch), 0);
    assert!(!scratch.path.join("cache").exists());
}
