//! `codex::install`, `uninstall` and `detect` on temporary directories. No
//! test reads or writes the real `~/.codex`.

mod common;

use std::path::{Path, PathBuf};

use common::Scratch;
use latch_adapters::codex::{
    detect_in, hook_command, install_for, installed_events, uninstall, Change, ChangeKind, DetectEnv, CODEX_EVENTS,
    HOOK_EVENTS,
};
use latch_adapters::settings_file::SettingsError;
use serde_json::{json, Value};

const LATCH: &str = "/usr/local/bin/latch";

/// `codex::install` as it writes away from Windows, whatever the platform.
/// The tests below compare whole handlers; the Windows command has a test
/// of its own.
fn install(hooks_path: &Path, latch_binary: &Path) -> Result<Change, SettingsError> {
    install_for(hooks_path, latch_binary, false)
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn latch_group(timeout: u64) -> Value {
    json!({"hooks": [{"type": "command", "command": "/usr/local/bin/latch hook codex", "timeout": timeout}]})
}

/// A hooks file a user might already have: a description, hooks of their own
/// on one event Latch uses and one it does not.
const USER_FILE: &str = r#"{
  "description": "my hooks",
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [ { "type": "command", "command": "~/bin/audit.sh", "timeout": 5 } ] }
    ],
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "echo hello" } ] }
    ]
  }
}
"#;

#[test]
fn install_creates_the_file_with_one_group_per_event() {
    let scratch = Scratch::new();
    let path = scratch.path.join("codex/hooks.json");
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.backup, None, "a new file has nothing to back up");
    assert_eq!(change.events, HOOK_EVENTS);
    assert!(change.needs_review);
    assert_eq!(
        read(&path),
        json!({"hooks": {
            "PermissionRequest": [latch_group(600)],
            "PreToolUse": [latch_group(600)],
            "Stop": [latch_group(10)],
            "SubagentStop": [latch_group(10)],
        }})
    );
    assert_eq!(installed_events(&path).unwrap(), HOOK_EVENTS);
}

#[cfg(unix)]
#[test]
fn a_new_file_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    let path = scratch.path.join("hooks.json");
    install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn installing_twice_changes_nothing_the_second_time() {
    let scratch = Scratch::new();
    let path = scratch.write("hooks.json", USER_FILE);
    install(&path, Path::new(LATCH)).unwrap();
    let after_first = std::fs::read(&path).unwrap();
    let second = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(second.kind, ChangeKind::Unchanged);
    assert!(second.events.is_empty());
    assert!(!second.needs_review, "an unchanged hook keeps the user's review");
    assert_eq!(std::fs::read(&path).unwrap(), after_first);
}

#[test]
fn the_users_hooks_keep_their_place_and_latch_is_added_last() {
    let scratch = Scratch::new();
    let path = scratch.write("hooks.json", USER_FILE);
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(change.kind, ChangeKind::Updated);
    assert_eq!(change.events, ["PreToolUse", "PermissionRequest", "Stop", "SubagentStop"]);

    let value = read(&path);
    assert_eq!(value["description"], "my hooks");
    // Codex names a hook by its position in the file. The user's group stays
    // first, so its recorded review still applies.
    assert_eq!(
        value["hooks"]["PreToolUse"],
        json!([
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "~/bin/audit.sh", "timeout": 5}]},
            latch_group(600)
        ])
    );
    assert_eq!(value["hooks"]["SessionStart"], json!([{"hooks": [{"type": "command", "command": "echo hello"}]}]));
    // Key order in the file is kept, with new events after the user's.
    let text = std::fs::read_to_string(&path).unwrap();
    let position = |needle: &str| text.find(needle).unwrap_or_else(|| panic!("{needle} is missing"));
    assert!(position("\"description\"") < position("\"PreToolUse\""));
    assert!(position("\"PreToolUse\"") < position("\"SessionStart\""));
    assert!(position("\"SessionStart\"") < position("\"PermissionRequest\""));
}

#[test]
fn the_backup_holds_the_file_as_it_was_before_latch() {
    let scratch = Scratch::new();
    let path = scratch.write("hooks.json", USER_FILE);
    let change = install(&path, Path::new(LATCH)).unwrap();
    let backup = change.backup.expect("the first change writes a backup");
    assert_eq!(backup, PathBuf::from(format!("{}.latch-backup", path.display())));
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), USER_FILE);

    // A later change keeps the first backup.
    let moved = install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(moved.kind, ChangeKind::Updated);
    assert_eq!(moved.backup, None);
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), USER_FILE);
    // No temporary file is left behind.
    assert_eq!(scratch.names(""), ["hooks.json", "hooks.json.latch-backup"]);
}

#[test]
fn a_new_binary_path_updates_the_entry_in_place() {
    let scratch = Scratch::new();
    let path = scratch.write("hooks.json", USER_FILE);
    install(&path, Path::new(LATCH)).unwrap();
    let change = install(&path, Path::new("/opt/my tools/latch")).unwrap();
    assert_eq!(change.events.len(), HOOK_EVENTS.len(), "every Latch entry changes: {:?}", change.events);
    assert!(change.needs_review, "a changed command must be reviewed again in Codex");
    let value = read(&path);
    let groups = value["hooks"]["PermissionRequest"].as_array().unwrap();
    assert_eq!(groups.len(), 1, "the old entry is replaced, not kept beside the new one");
    assert_eq!(groups[0]["hooks"][0]["command"], hook_command(Path::new("/opt/my tools/latch")).unwrap());
    assert_eq!(groups[0]["hooks"][0]["command"], "'/opt/my tools/latch' hook codex");
}

#[test]
fn uninstall_removes_only_what_latch_added() {
    let scratch = Scratch::new();
    let path = scratch.write("hooks.json", USER_FILE);
    let original = read(&path);
    install(&path, Path::new(LATCH)).unwrap();
    let change = uninstall(&path).unwrap();
    assert_eq!(change.kind, ChangeKind::Updated);
    assert!(!change.needs_review);
    assert_eq!(read(&path), original);
    assert!(installed_events(&path).unwrap().is_empty());
    assert_eq!(uninstall(&path).unwrap().kind, ChangeKind::Unchanged);
}

#[test]
fn uninstall_of_a_file_latch_created_leaves_an_empty_object() {
    let scratch = Scratch::new();
    let path = scratch.path.join("hooks.json");
    install(&path, Path::new(LATCH)).unwrap();
    uninstall(&path).unwrap();
    assert_eq!(read(&path), json!({}));
    // And a file that never existed is not created by uninstall.
    let missing = scratch.path.join("other/hooks.json");
    assert_eq!(uninstall(&missing).unwrap().kind, ChangeKind::Unchanged);
    assert!(!missing.exists());
    assert!(installed_events(&missing).unwrap().is_empty());
}

#[test]
fn a_latch_handler_inside_a_users_group_is_handled_without_touching_its_neighbours() {
    let scratch = Scratch::new();
    let path = scratch.write(
        "hooks.json",
        r#"{"hooks": {"Stop": [{"hooks": [
            {"type": "command", "command": "~/bin/bell.sh"},
            {"type": "command", "command": "/old/latch hook codex", "timeout": 3, "statusMessage": "Latch"}
        ]}]}}"#,
    );
    install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(
        read(&path)["hooks"]["Stop"],
        json!([{"hooks": [
            {"type": "command", "command": "~/bin/bell.sh"},
            {"type": "command", "command": "/usr/local/bin/latch hook codex", "timeout": 10, "statusMessage": "Latch"}
        ]}])
    );
    uninstall(&path).unwrap();
    assert_eq!(read(&path), json!({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "~/bin/bell.sh"}]}]}}));
}

#[test]
fn a_file_that_cannot_be_understood_is_left_untouched() {
    let scratch = Scratch::new();
    for (name, content) in [
        ("broken.json", "{\"hooks\": {"),
        ("array.json", "[]"),
        ("hooks-array.json", r#"{"hooks": []}"#),
        ("event-object.json", r#"{"hooks": {"PermissionRequest": {"hooks": []}}}"#),
    ] {
        let path = scratch.write(name, content);
        let error = install(&path, Path::new(LATCH)).unwrap_err();
        assert!(
            matches!(error, SettingsError::InvalidJson { .. } | SettingsError::UnexpectedShape { .. }),
            "{name}: {error}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content, "{name} was changed");
        assert!(!Path::new(&format!("{}.latch-backup", path.display())).exists(), "{name} got a backup");
    }
}

#[test]
fn a_file_with_a_top_level_key_codex_does_not_know_is_refused_and_not_repaired() {
    // Checked with Codex 0.179.0: one unknown top-level key and Codex loads
    // no hook from the file. Adding Latch's hooks to such a file would look
    // like a working install; removing the key is not Latch's call.
    let scratch = Scratch::new();
    for (name, content, key) in [
        ("version.json", r#"{"version": 1, "hooks": {"Stop": []}}"#, "version"),
        ("schema.json", r#"{"$schema": "https://example.com/hooks.json"}"#, "$schema"),
        ("typo.json", r#"{"description": "mine", "hook": {}}"#, "hook"),
    ] {
        let path = scratch.write(name, content);
        let error = install(&path, Path::new(LATCH)).unwrap_err();
        let SettingsError::UnexpectedShape { what, .. } = &error else { panic!("{name}: {error}") };
        assert!(what.contains(&format!("`{key}`")), "{name}: the message does not name the key: {what}");
        assert!(what.contains("Codex") && what.contains("`description`") && what.contains("`hooks`"), "{what}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content, "{name} was changed");
        assert!(!Path::new(&format!("{}.latch-backup", path.display())).exists(), "{name} got a backup");
        assert!(installed_events(&path).unwrap().is_empty());
    }
    // The two keys Codex has are fine, in any order.
    let path = scratch.write("fine.json", r#"{"hooks": {}, "description": "mine"}"#);
    assert_eq!(install(&path, Path::new(LATCH)).unwrap().kind, ChangeKind::Updated);
}

#[test]
fn uninstall_takes_latch_out_of_a_file_with_an_unknown_key_and_leaves_the_key() {
    // A file Latch was installed in before the user added the key. Taking
    // Latch's entries out is what the user asked for; the key stays theirs.
    let scratch = Scratch::new();
    let path = scratch.path.join("hooks.json");
    install(&path, Path::new(LATCH)).unwrap();
    let mut value = read(&path);
    value["version"] = json!(1);
    std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    assert_eq!(uninstall(&path).unwrap().kind, ChangeKind::Updated);
    assert_eq!(read(&path), json!({"version": 1}));
}

#[test]
fn only_keys_and_events_codex_has_are_ever_written() {
    let scratch = Scratch::new();
    for (name, content) in [("new.json", None), ("user.json", Some(USER_FILE)), ("empty.json", Some("{}"))] {
        let path = scratch.path.join(name);
        let mut before: Vec<String> = Vec::new();
        if let Some(content) = content {
            std::fs::write(&path, content).unwrap();
            before =
                read(&path)["hooks"].as_object().map(|events| events.keys().cloned().collect()).unwrap_or_default();
        }
        install(&path, Path::new(LATCH)).unwrap();
        let value = read(&path);
        for key in value.as_object().unwrap().keys() {
            assert!(["description", "hooks"].contains(&key.as_str()), "{name}: top-level key {key}");
        }
        for event in value["hooks"].as_object().unwrap().keys() {
            assert!(
                CODEX_EVENTS.contains(&event.as_str()) || before.contains(event),
                "{name}: Latch wrote the event {event}, which Codex does not have"
            );
        }
    }
    for event in HOOK_EVENTS {
        assert!(CODEX_EVENTS.contains(event), "{event}");
    }
}

/// Where each handler that is not Latch's sits: event, group index, handler
/// index and command. Codex's record of reviewed hooks goes by exactly this.
fn user_positions(path: &Path) -> Vec<(String, usize, usize, String)> {
    let mut found = Vec::new();
    for (event, groups) in read(path)["hooks"].as_object().into_iter().flatten() {
        for (group_index, group) in groups.as_array().unwrap().iter().enumerate() {
            for (handler_index, handler) in group["hooks"].as_array().into_iter().flatten().enumerate() {
                let command = handler["command"].as_str().unwrap_or_default().to_owned();
                if !command.ends_with("latch hook codex") {
                    found.push((event.clone(), group_index, handler_index, command));
                }
            }
        }
    }
    found
}

#[test]
fn install_and_uninstall_leave_every_hook_of_the_user_where_it_was() {
    let scratch = Scratch::new();
    let path = scratch.write("hooks.json", USER_FILE);
    let before = user_positions(&path);
    assert_eq!(before.len(), 2);
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(user_positions(&path), before);
    assert!(change.moved_user_hooks.is_empty());
    // A new path for the binary changes Latch's entry where it is.
    install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(user_positions(&path), before);
    let change = uninstall(&path).unwrap();
    assert_eq!(user_positions(&path), before);
    assert!(change.moved_user_hooks.is_empty());
}

#[test]
fn hooks_the_user_added_after_latch_are_not_reordered_and_the_move_is_reported() {
    // The case that cannot be avoided: the user put groups after Latch's.
    let scratch = Scratch::new();
    let path = scratch.write(
        "hooks.json",
        r#"{"hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "first.sh"}]},
                {"hooks": [{"type": "command", "command": "/old/latch hook codex", "timeout": 600}]},
                {"hooks": [{"type": "command", "command": "second.sh"}, {"type": "command", "command": "third.sh"}]}
            ],
            "Stop": [
                {"hooks": [{"type": "command", "command": "/old/latch hook codex", "timeout": 10}]}
            ]
        }}"#,
    );
    let before = user_positions(&path);

    // Installing again updates Latch's entry in place. Moving it to the end
    // would change the position of the user's later group.
    let change = install(&path, Path::new(LATCH)).unwrap();
    assert_eq!(user_positions(&path), before);
    assert!(change.moved_user_hooks.is_empty());
    assert_eq!(read(&path)["hooks"]["PreToolUse"][1], latch_group(600));

    // Uninstalling takes Latch's group out. The groups after it move up by
    // one, in the same order, and the caller is told which event that is.
    let change = uninstall(&path).unwrap();
    assert_eq!(change.moved_user_hooks, ["PreToolUse"]);
    assert_eq!(
        user_positions(&path),
        [
            ("PreToolUse".to_owned(), 0, 0, "first.sh".to_owned()),
            ("PreToolUse".to_owned(), 1, 0, "second.sh".to_owned()),
            ("PreToolUse".to_owned(), 1, 1, "third.sh".to_owned()),
        ]
    );
    assert!(read(&path)["hooks"].get("Stop").is_none());
}

#[test]
fn on_windows_the_handler_also_gets_a_command_for_cmd() {
    use latch_adapters::codex::windows_hook_command;
    let command = windows_hook_command(Path::new(r"C:\Program Files\Latch\latch.exe")).unwrap();
    assert_eq!(command, r#""C:\Program Files\Latch\latch.exe" hook codex"#);
    // What `cmd.exe` would expand or cut short cannot be quoted for it.
    for bad in [r"C:\100%\latch.exe", "C:\\a\"b\\latch.exe", "C:\\a\nb\\latch.exe", ""] {
        assert!(matches!(windows_hook_command(Path::new(bad)), Err(SettingsError::BadArgument(_))), "{bad:?}");
    }

    // On Windows the handler carries both. Everything else is as before.
    let windows_latch = r"C:\Users\dev\AppData\Local\Latch\latch.exe";
    let scratch = Scratch::new();
    let path = scratch.write("hooks.json", USER_FILE);
    let before = user_positions(&path);
    let change = install_for(&path, Path::new(windows_latch), true).unwrap();
    assert!(change.needs_review);
    assert_eq!(
        read(&path)["hooks"]["PermissionRequest"],
        json!([{"hooks": [{
            "type": "command",
            "command": hook_command(Path::new(windows_latch)).unwrap(),
            "commandWindows": r#""C:\Users\dev\AppData\Local\Latch\latch.exe" hook codex"#,
            "timeout": 600
        }]}])
    );
    assert_eq!(installed_events(&path).unwrap(), ["PreToolUse", "PermissionRequest", "Stop", "SubagentStop"]);
    assert_eq!(install_for(&path, Path::new(windows_latch), true).unwrap().kind, ChangeKind::Unchanged);
    uninstall(&path).unwrap();
    assert_eq!(user_positions(&path), before);
    assert_eq!(read(&path), serde_json::from_str::<Value>(USER_FILE).unwrap());

    // `install` itself goes by the platform it was built for.
    let path = scratch.path.join("platform/hooks.json");
    latch_adapters::codex::install(&path, Path::new(LATCH)).unwrap();
    let handler = read(&path)["hooks"]["PermissionRequest"][0]["hooks"][0].clone();
    assert_eq!(handler.get("commandWindows").is_some(), cfg!(windows), "{handler}");
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_stays_a_link() {
    let scratch = Scratch::new();
    let real = scratch.write("dotfiles/codex-hooks.json", USER_FILE);
    std::fs::create_dir_all(scratch.path.join("codex")).unwrap();
    let link = scratch.path.join("codex/hooks.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let change = install(&link, Path::new(LATCH)).unwrap();
    assert_eq!(change.path, real);
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(installed_events(&real).unwrap().len(), 4);
}

#[test]
fn detect_finds_the_configuration_directory_and_the_hooks_file() {
    let scratch = Scratch::new();
    let home = scratch.path.join("home");
    let env = DetectEnv { path: None, home: Some(home.clone()), codex_home: None };
    let nothing = detect_in(&env);
    assert!(!nothing.installed());
    assert_eq!(nothing.hooks_path(), None);

    scratch.write(
        "home/.codex/config.toml",
        "model = \"gpt-5.1-codex\"\n\n[hooks.state.\"x:stop:0:0\"]\nenabled = true\n",
    );
    let found = detect_in(&env);
    assert!(found.installed());
    assert_eq!(found.config_dir, Some(home.join(".codex")));
    assert_eq!(found.hooks_path(), Some(home.join(".codex/hooks.json")));
    assert!(!found.toml_hooks, "the record of reviewed hooks is not a hook definition");

    // `CODEX_HOME` wins over the home directory.
    scratch.write("elsewhere/config.toml", "# mine\n[[hooks.PreToolUse]]\nmatcher = \"Bash\"\n");
    let moved = detect_in(&DetectEnv { codex_home: Some(scratch.path.join("elsewhere")), ..env });
    assert_eq!(moved.hooks_path(), Some(scratch.path.join("elsewhere/hooks.json")));
    assert!(moved.toml_hooks);
}

#[cfg(unix)]
#[test]
fn detect_finds_an_executable_named_codex_on_the_path() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    scratch.write("a/codex", "not executable");
    let binary = scratch.write("b/codex", "#!/bin/sh\n");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths([scratch.path.join("a"), scratch.path.join("b")]).unwrap();
    let found = detect_in(&DetectEnv { path: Some(path), home: None, codex_home: None });
    assert_eq!(found.binary, Some(binary));
    assert!(found.installed());
    assert_eq!(found.config_dir, None);
}

#[cfg(unix)]
#[test]
fn the_version_is_read_from_standard_output_only() {
    use latch_adapters::codex::query_version;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};
    let scratch = Scratch::new();
    let program = |name: &str, script: &str| {
        let path = scratch.write(&format!("{name}/codex"), script);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    // What Codex 0.179.0 does when its home directory is in a temporary
    // directory: a warning on standard error first, then the version.
    let warns = program(
        "warns",
        "#!/bin/sh\necho 'WARNING: proceeding, even though we could not update PATH: 1.2.3 x' >&2\necho 'codex-cli 0.179.0'\n",
    );
    assert_eq!(query_version(&warns, Duration::from_secs(10)).as_deref(), Some("0.179.0"));

    // A version on standard error alone is not an answer.
    let only_stderr = program("stderr", "#!/bin/sh\necho 'codex-cli 0.179.0' >&2\n");
    assert_eq!(query_version(&only_stderr, Duration::from_secs(10)), None);
    assert_eq!(query_version(&scratch.path.join("missing/codex"), Duration::from_secs(10)), None);

    let slow = program("slow", "#!/bin/sh\nexec sleep 30\n");
    let started = Instant::now();
    assert_eq!(query_version(&slow, Duration::from_millis(200)), None);
    assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
}
