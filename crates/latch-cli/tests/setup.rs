//! `latch init` and `latch doctor`, on scratch home directories only.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::{device, status, FakeDaemon, Reply, Scratch};
use latch_adapters::claude::{installed_events, HOOK_EVENTS};
use latch_proto::local::{LocalErrorCode, Operation, Outcome};

const SETTINGS: &str = "home/.claude/settings.json";

fn paired(scratch: &Scratch) -> FakeDaemon {
    FakeDaemon::start(scratch, |operation| match operation {
        Operation::Status => Some(Reply::Send(Outcome::Status { status: Box::new(status(vec![device()], vec![])) })),
        _ => None,
    })
}

fn install_fake_claude(scratch: &Scratch) {
    scratch.write("bin/claude", "#!/bin/sh\nexit 1\n");
    scratch.chmod("bin/claude", 0o755);
}

fn has_all_hooks(settings: &Path) -> bool {
    let installed = installed_events(settings).unwrap();
    HOOK_EVENTS.iter().all(|event| installed.iter().any(|i| i == event))
}

/// Every file under the home directory.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn init_shows_the_change_and_makes_it_after_a_yes() {
    let scratch = Scratch::new();
    let before = "{\n  \"model\": \"opus\"\n}\n";
    let settings = scratch.write(SETTINGS, before);
    let _daemon = paired(&scratch);

    let ran = scratch.run_with_input(&["init"], "n\n").exits(0);
    assert!(ran.stdout.contains(&format!("Change {}", settings.display())), "{}", ran.stdout);
    assert!(ran.stdout.contains("add hooks for PreToolUse, Notification, Stop, SubagentStop"), "{}", ran.stdout);
    assert!(ran.stdout.contains(&format!("{} hook claude", env!("CARGO_BIN_EXE_latch"))), "{}", ran.stdout);
    assert!(ran.stdout.contains("Nothing was changed."), "{}", ran.stdout);
    assert_eq!(scratch.read(SETTINGS), before);
    assert_eq!(files(&scratch.path.join("home")), std::slice::from_ref(&settings), "no backup or other file");

    let ran = scratch.run_with_input(&["init"], "y\n").exits(0);
    assert!(ran.stdout.contains("Phones: 1 paired."), "{}", ran.stdout);
    assert!(has_all_hooks(&settings));
    let after: serde_json::Value = serde_json::from_str(&scratch.read(SETTINGS)).unwrap();
    assert_eq!(after["model"], "opus");
    assert_eq!(scratch.read("home/.claude/settings.json.latch-backup"), before);

    // Now there is nothing to ask.
    let ran = scratch.run(&["init"]).exits(0);
    assert!(ran.stdout.contains("already in"), "{}", ran.stdout);
}

#[test]
fn init_changes_nothing_without_an_answer() {
    let scratch = Scratch::new();
    scratch.write(SETTINGS, "{}");
    let ran = scratch.run(&["init"]).exits(1);
    assert!(ran.stderr.contains("latch init --yes"), "{}", ran.stderr);
    assert_eq!(scratch.read(SETTINGS), "{}");
}

#[test]
fn init_installs_nothing_when_no_harness_is_found() {
    let scratch = Scratch::new();
    let ran = scratch.run(&["init", "--yes"]).exits(1);
    assert!(ran.stderr.contains("no supported agent harness was found"), "{}", ran.stderr);
    assert!(files(&scratch.path.join("home")).is_empty());
}

#[test]
fn init_creates_the_settings_of_a_claude_that_never_ran() {
    let scratch = Scratch::new();
    install_fake_claude(&scratch);
    let ran = scratch.run(&["init", "--yes"]).exits(0);
    assert!(ran.stdout.contains("Create "), "{}", ran.stdout);
    assert!(has_all_hooks(&scratch.path.join(SETTINGS)));
    // No daemon: that is the next step, not a failure.
    assert!(ran.stdout.contains("the daemon is not running.\nStart it with `latchd`."), "{}", ran.stdout);
}

#[test]
fn init_follows_the_configured_settings_directory() {
    let scratch = Scratch::new();
    let elsewhere = scratch.write("work/settings.json", "{}");
    let output =
        scratch.latch(&["init", "--yes"]).env("CLAUDE_CONFIG_DIR", scratch.path.join("work")).output().unwrap();
    common::Ran::from(output).exits(0);
    assert!(has_all_hooks(&elsewhere));
    assert!(files(&scratch.path.join("home")).is_empty());
}

#[test]
fn init_leaves_a_broken_settings_file_alone() {
    let scratch = Scratch::new();
    scratch.write(SETTINGS, "{ \"token\": \"made-up-value\", oops");
    let ran = scratch.run(&["init", "--yes"]).exits(1);
    assert!(ran.stderr.contains("not valid JSON"), "{}", ran.stderr);
    assert!(!format!("{ran:?}").contains("made-up-value"));
    assert_eq!(scratch.read(SETTINGS), "{ \"token\": \"made-up-value\", oops");
}

#[test]
fn init_updates_hooks_that_run_another_program() {
    let scratch = Scratch::new();
    let settings = scratch.write(
        SETTINGS,
        r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/old/latch hook claude","timeout":10}]}]}}"#,
    );
    let ran = scratch.run(&["init", "--yes"]).exits(0);
    assert!(ran.stdout.contains("update hooks for"), "{}", ran.stdout);
    assert!(has_all_hooks(&settings));
    assert!(!scratch.read(SETTINGS).contains("/old/latch"));
}

#[test]
fn init_prefers_the_path_the_user_runs_latch_from() {
    let scratch = Scratch::new();
    scratch.write(SETTINGS, "{}");
    // As a package manager does it: a stable link to a versioned directory.
    let link = scratch.path.join("bin/latch");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_latch"), &link).unwrap();
    scratch.run(&["init", "--yes"]).exits(0);
    let settings = scratch.read(SETTINGS);
    assert!(settings.contains(&format!("{} hook claude", link.display())), "{settings}");
}

#[test]
fn init_offers_pairing_when_no_phone_is_paired() {
    let scratch = Scratch::new();
    scratch.write(SETTINGS, "{}");
    let daemon = FakeDaemon::start(&scratch, |operation| match operation {
        Operation::Status => Some(Reply::Send(Outcome::Status { status: Box::new(status(vec![], vec![])) })),
        Operation::PairStart { .. } => common::error(LocalErrorCode::RelayUnavailable, "the relay cannot be reached"),
        _ => None,
    });
    // `--yes` answers the question about hooks. Pairing needs a person.
    let ran = scratch.run(&["init", "--yes"]).exits(0);
    assert!(ran.stdout.contains("Pair a phone with `latch pair`."), "{}", ran.stdout);
    assert_eq!(daemon.operations(), [Operation::Status]);
    let ran = scratch.run_with_input(&["init"], "y\n").exits(1);
    assert!(ran.stderr.contains("the relay cannot be reached"), "{}", ran.stderr);
    assert_eq!(daemon.operations().last(), Some(&Operation::PairStart { referrer: None }));
}

#[test]
fn doctor_is_content_with_a_complete_setup() {
    let scratch = Scratch::new();
    install_fake_claude(&scratch);
    scratch.write("latch/config.toml", "[general]\nafk_threshold_sec = 60\n");
    let _daemon = paired(&scratch);
    scratch.run(&["init", "--yes"]).exits(0);
    let ran = scratch.run(&["doctor"]).exits(0);
    assert!(ran.stdout.lines().all(|line| line.starts_with("ok    ")), "{}", ran.stdout);
    let report = scratch.run(&["doctor", "--json"]).exits(0).json();
    assert_eq!(report["ok"], true);
    let names: Vec<&str> = report["checks"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["directory", "config", "record", "daemon", "protocol", "relay", "phones", "claude"]);
}

/// Runs `latch doctor --json` and gives the names and details of what failed.
#[track_caller]
fn failures(scratch: &Scratch) -> Vec<(String, String)> {
    let report = scratch.run(&["doctor", "--json"]).exits(1).json();
    assert_eq!(report["ok"], false);
    let checks = report["checks"].as_array().unwrap();
    let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
    checks.iter().filter(|c| c["state"] == "fail").map(|c| (text(&c["name"]), text(&c["detail"]))).collect()
}

#[test]
fn doctor_finds_what_is_broken() {
    let scratch = Scratch::new();
    install_fake_claude(&scratch);
    scratch.chmod("latch", 0o755);
    scratch.write("latch/config.toml", "[general]\nafk_threshold_sec = \"made-up-value\"\n");
    let found = failures(&scratch);
    let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["directory", "config", "daemon", "claude"], "{found:?}");
    assert!(found[0].1.contains("mode 755"), "{found:?}");
    assert!(found[1].1.contains("line 2"), "{found:?}");
    assert!(!found[1].1.contains("made-up-value"), "{found:?}");
    assert!(found[2].1.contains("Start it with `latchd`"), "{found:?}");
    assert!(found[3].1.contains("Run `latch init`"), "{found:?}");
    let ran = scratch.run(&["doctor"]).exits(1);
    assert_eq!(ran.stderr, "error: 4 checks failed\n");
    assert_eq!(ran.stdout.lines().filter(|line| line.starts_with("FAIL  ")).count(), 4, "{}", ran.stdout);
}

#[test]
fn doctor_finds_hooks_that_cannot_work() {
    let scratch = Scratch::new();
    let hook = r#"[{"hooks":[{"type":"command","command":"/no/such/latch hook claude"}]}]"#;
    scratch.write(SETTINGS, &format!(r#"{{"disableAllHooks":true,"hooks":{{"PreToolUse":{hook},"Stop":{hook}}}}}"#));
    let _daemon = paired(&scratch);
    let details: Vec<String> = failures(&scratch).into_iter().map(|(_, detail)| detail).collect();
    assert_eq!(details.len(), 3, "{details:?}");
    assert!(details[0].contains("no hook for Notification, SubagentStop"), "{details:?}");
    assert!(details[1].contains("/no/such/latch, which does not exist"), "{details:?}");
    assert!(details[2].contains("disableAllHooks"), "{details:?}");
}

#[test]
fn doctor_tells_a_version_mismatch_from_a_missing_daemon() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch, |operation| match operation {
        Operation::Hello { .. } => {
            Some(Reply::Send(Outcome::Hello { daemon_version: "9".into(), local_protocol_version: 7 }))
        }
        _ => None,
    });
    let found = failures(&scratch);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "protocol");
}

#[test]
fn doctor_changes_nothing() {
    let scratch = Scratch::new();
    std::fs::remove_dir(scratch.latch_home()).unwrap();
    scratch.write(SETTINGS, "{}");
    scratch.run(&["doctor"]).exits(1);
    assert!(!scratch.latch_home().exists());
    assert_eq!(files(&scratch.path.join("home")).len(), 1);
}

#[test]
fn doctor_checks_the_decision_record() {
    let record = |scratch: &Scratch| -> (String, String) {
        let report = scratch.run(&["doctor", "--json"]).json();
        let check =
            report["checks"].as_array().unwrap().iter().find(|check| check["name"] == "record").unwrap().clone();
        (check["state"].as_str().unwrap().to_owned(), check["detail"].as_str().unwrap().to_owned())
    };
    let scratch = Scratch::new();
    assert_eq!(record(&scratch), ("ok".to_owned(), "no decision is recorded yet".to_owned()));
    scratch.write("latch/decisions/decisions.jsonl", "{}\n");
    scratch.write("latch/decisions/decisions-1798020903000.jsonl", &"x".repeat(4096));
    scratch.chmod("latch/decisions", 0o700);
    scratch.chmod("latch/decisions/decisions.jsonl", 0o600);
    let (state, detail) = record(&scratch);
    assert_eq!(state, "ok", "{detail}");
    assert!(detail.starts_with("2 files, 4 KiB, in ") && detail.ends_with("Read it with `latch log`"), "{detail}");
    // The file is left as it was.
    assert_eq!(scratch.read("latch/decisions/decisions.jsonl"), "{}\n");

    scratch.chmod("latch/decisions/decisions.jsonl", 0o644);
    let (state, detail) = record(&scratch);
    assert_eq!(state, "fail");
    assert!(detail.contains("open to other users (mode 644)") && detail.contains("chmod 600"), "{detail}");

    // Something that is not a file of its own stands where the record goes.
    std::fs::remove_file(scratch.latch_home().join("decisions/decisions.jsonl")).unwrap();
    std::os::unix::fs::symlink("/dev/null", scratch.latch_home().join("decisions/decisions.jsonl")).unwrap();
    let (state, detail) = record(&scratch);
    assert_eq!(state, "fail");
    assert!(detail.contains("is not a regular file") && detail.contains("lets nothing through"), "{detail}");

    let scratch = Scratch::new();
    scratch.write("latch/decisions", "");
    let (state, detail) = record(&scratch);
    assert_eq!(state, "fail");
    assert!(detail.contains("is not a directory"), "{detail}");
}
