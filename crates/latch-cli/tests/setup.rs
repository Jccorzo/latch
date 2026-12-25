//! `latch init` and `latch doctor`, on scratch home directories only.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::{device, status, FakeDaemon, Reply, Scratch};
use latch_adapters::claude::{installed_events, FOLLOW_EVENTS, HOOK_EVENTS};
use latch_proto::local::{LocalErrorCode, Operation, Outcome};

const SETTINGS: &str = "home/.claude/settings.json";

fn paired(scratch: &Scratch) -> FakeDaemon {
    FakeDaemon::start(scratch, |operation| match operation {
        Operation::Status => Some(Reply::Send(Outcome::Status { status: Box::new(status(vec![device()], vec![])) })),
        _ => None,
    })
}

/// A Claude Code that says nothing about its version.
fn install_fake_claude(scratch: &Scratch) {
    install_claude(scratch, "exit 1");
}

fn install_claude(scratch: &Scratch, script: &str) {
    scratch.write("bin/claude", &format!("#!/bin/sh\n{script}\n"));
    scratch.chmod("bin/claude", 0o755);
}

fn has_hooks(settings: &Path, events: &[&str]) -> bool {
    let mut installed = installed_events(settings).unwrap();
    installed.sort();
    let mut events = events.to_vec();
    events.sort();
    installed == events
}

/// The hooks for a Claude Code whose version is not known.
fn has_all_hooks(settings: &Path) -> bool {
    has_hooks(settings, HOOK_EVENTS)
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

/// An event that Claude Code does not know makes it warn about the settings
/// at every start, so only a version that has the later ones gets them.
#[test]
fn init_writes_the_events_this_claude_code_has() {
    let scratch = Scratch::new();
    let settings = scratch.write(SETTINGS, "{}");
    let doctor = |scratch: &Scratch| scratch.run(&["doctor"]).stdout;
    install_claude(&scratch, "echo '2.1.334 (Claude Code)'");
    scratch.run(&["init", "--yes"]).exits(0);
    assert!(has_hooks(&settings, HOOK_EVENTS));
    assert!(doctor(&scratch).contains("only version 2.1.335 and later report every end"), "{}", doctor(&scratch));

    // It was updated: the same command brings the hooks up to date.
    install_claude(&scratch, "echo '2.1.335 (Claude Code)'");
    let text = doctor(&scratch);
    assert!(text.contains("ok    claude       Claude Code 2.1.335 has the Latch hooks that requests need"), "{text}");
    assert!(text.contains("some of Latch's hooks are missing. Run `latch init`"), "{text}");
    let ran = scratch.run(&["init", "--yes"]).exits(0);
    assert!(ran.stdout.contains("update hooks for UserPromptSubmit, PreToolUse, "), "{}", ran.stdout);
    assert!(has_hooks(&settings, FOLLOW_EVENTS));
    let text = doctor(&scratch);
    assert!(text.contains("has all 11 Latch hooks") && !text.contains("can't show"), "{text}");
    assert!(scratch.run(&["init"]).exits(0).stdout.contains("already in"));

    // And back again.
    install_claude(&scratch, "echo '2.1.334 (Claude Code)'");
    scratch.run(&["init", "--yes"]).exits(0);
    assert!(has_hooks(&settings, HOOK_EVENTS));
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
    install_claude(&scratch, "echo '2.1.358 (Claude Code)'");
    scratch.write("latch/config.toml", "[general]\nafk_threshold_sec = 60\n");
    let _daemon = paired(&scratch);
    scratch.run(&["init", "--yes"]).exits(0);
    let ran = scratch.run(&["doctor"]).exits(0);
    assert!(ran.stdout.lines().all(|line| line.starts_with("ok    ")), "{}", ran.stdout);
    let report = scratch.run(&["doctor", "--json"]).exits(0).json();
    assert_eq!(report["ok"], true);
    let names: Vec<&str> = report["checks"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["directory", "settings", "config", "record", "daemon", "protocol", "relay", "phones", "claude"]);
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

/// Every check of `latch doctor --json` with the given name, as (state, detail).
fn checks(report: &serde_json::Value, name: &str) -> Vec<(String, String)> {
    let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
    let all = report["checks"].as_array().unwrap();
    all.iter().filter(|c| c["name"] == name).map(|c| (text(&c["state"]), text(&c["detail"]))).collect()
}

#[test]
fn doctor_names_the_settings_that_do_nothing() {
    let scratch = Scratch::new();
    let _daemon = paired(&scratch);
    let config = "[general]\nlocal_grace_sec = 10\napproval_timeout_min = 40\n\n[loop_detection]\nenabled = true\n";
    scratch.write("latch/config.toml", config);
    let report = scratch.run(&["doctor", "--json"]).json();
    let found = checks(&report, "config");
    let details: Vec<&str> = found.iter().map(|(_, detail)| detail.as_str()).collect();
    assert_eq!(found.len(), 4, "{found:?}");
    assert_eq!(found[0].0, "ok");
    assert!(found[1..].iter().all(|(state, _)| state == "note"), "they are notes, not failures: {found:?}");
    assert!(details[1].contains("line 2: `local_grace_sec`: the grace period is not built yet"), "{details:?}");
    assert!(details[2].contains("line 6: `enabled`: loop detection is not built yet"), "{details:?}");
    assert!(details[3].contains("`approval_timeout_min = 40`") && details[3].contains("has no effect"), "{details:?}");
    assert!(details[3].contains("The longest limit that works is 9."), "{details:?}");
    assert_eq!(report["ok"], true, "a note fails nothing");

    // The defaults are not the user's settings: nothing is said of them.
    scratch.write("latch/config.toml", "[general]\nafk_threshold_sec = 60\n");
    assert_eq!(checks(&scratch.run(&["doctor", "--json"]).json(), "config").len(), 1);
}

#[test]
fn doctor_checks_the_policy_file_of_the_repository_it_is_run_in() {
    let scratch = Scratch::new();
    let _daemon = paired(&scratch);
    let doctor = |dir: &Path| -> serde_json::Value {
        let ran: common::Ran = scratch.latch(&["doctor", "--json"]).current_dir(dir).output().unwrap().into();
        ran.json()
    };
    let repo = scratch.path.join("work/orders-api");
    let inside = repo.join("src/deep");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(&inside).unwrap();
    // Outside a repository, and in one without the file: nothing to check.
    assert!(checks(&doctor(&scratch.path), "repository").is_empty());
    assert!(checks(&doctor(&inside), "repository").is_empty());

    // A file that is in order, with a setting that a repository cannot make
    // and one that does nothing.
    let file =
        "[general]\nask_threshold = \"low\"\nlocal_grace_sec = 5\n\n[rules]\nauto_allow_bash_prefixes = [\"rm\"]\n";
    std::fs::write(repo.join(".latch.toml"), file).unwrap();
    let found = checks(&doctor(&inside), "repository");
    assert_eq!(found[0].0, "ok", "{found:?}");
    assert!(found[0].1.contains("orders-api") && found[0].1.contains(".latch.toml is valid"), "{found:?}");
    let notes: Vec<&str> = found[1..].iter().map(|(_, detail)| detail.as_str()).collect();
    assert!(found[1..].iter().all(|(state, _)| state == "note"), "{found:?}");
    assert!(notes.iter().any(|note| note.contains("`auto_allow_bash_prefixes` is ignored")), "{notes:?}");
    assert!(
        notes.iter().any(|note| note.contains("`local_grace_sec`: the grace period is not built yet")),
        "{notes:?}"
    );

    // A file that cannot be used, and a value from it that is not printed.
    std::fs::write(repo.join(".latch.toml"), "[general]\nask_threshold = \"hunter2\"\n").unwrap();
    let report = doctor(&inside);
    let found = checks(&report, "repository");
    assert_eq!((found.len(), found[0].0.as_str()), (1, "fail"), "{found:?}");
    assert!(found[0].1.contains("line 2") && !found[0].1.contains("hunter2"), "{found:?}");
    assert!(found[0].1.contains("every action in this repository is asked about"), "{found:?}");
    assert_eq!(report["ok"], false);
}

#[test]
fn doctor_finds_a_phone_whose_pairing_is_broken() {
    use latch_proto::local::DeviceSummary;
    let scratch = Scratch::new();
    let broken = DeviceSummary {
        device_id: "dev_2".into(),
        label: "Old phone".into(),
        broken_since_unix_ms: Some(1_800_000_000_000),
        ..device()
    };
    let _daemon = FakeDaemon::start(&scratch, move |operation| match operation {
        Operation::Status => {
            let devices = vec![device(), broken.clone()];
            Some(Reply::Send(Outcome::Status { status: Box::new(status(devices, vec![])) }))
        }
        _ => None,
    });
    let report = scratch.run(&["doctor", "--json"]).exits(1).json();
    let found = checks(&report, "phones");
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!((found[0].0.as_str(), found[0].1.as_str()), ("ok", "2 paired"));
    assert_eq!(found[1].0, "fail");
    assert!(found[1].1.contains("Old phone (dev_2)") && found[1].1.contains("since 2027-01-15"), "{found:?}");
    assert!(found[1].1.contains("`latch pair`"), "{found:?}");
}

#[test]
fn doctor_checks_the_codex_hooks() {
    const HOOKS: &str = "home/.codex/hooks.json";
    let scratch = Scratch::new();
    let _daemon = paired(&scratch);
    let codex = |scratch: &Scratch| checks(&scratch.run(&["doctor", "--json"]).json(), "codex");
    // Codex is not on this computer: nothing is said.
    assert!(codex(&scratch).is_empty());

    // Codex is there and Latch is not set up for it: worth knowing, and
    // not a failure, because `latch init` does not set Codex up.
    std::fs::create_dir_all(scratch.path.join("home/.codex")).unwrap();
    let found = codex(&scratch);
    assert_eq!((found.len(), found[0].0.as_str()), (1, "note"), "{found:?}");
    assert!(found[0].1.contains("has no Latch hooks") && found[0].1.contains("adapters.md"), "{found:?}");

    let handler = |program: &str, timeout: u32| {
        format!(r#"[{{"hooks":[{{"type":"command","command":"{program} hook codex","timeout":{timeout}}}]}}]"#)
    };
    let latch = env!("CARGO_BIN_EXE_latch");
    let all = |program: &str| {
        format!(
            r#"{{"hooks":{{"PermissionRequest":{gate},"PreToolUse":{gate},"Stop":{tell},"SubagentStop":{tell}}}}}"#,
            gate = handler(program, 600),
            tell = handler(program, 10)
        )
    };
    scratch.write(HOOKS, &all(latch));
    let found = codex(&scratch);
    assert_eq!((found.len(), found[0].0.as_str()), (1, "ok"), "{found:?}");
    assert!(found[0].1.contains("all 4 Latch hooks") && found[0].1.contains("approve"), "{found:?}");

    // Half a set-up guards nothing where it is missing.
    scratch.write(HOOKS, &format!(r#"{{"hooks":{{"Stop":{}}}}}"#, handler(latch, 10)));
    let found = codex(&scratch);
    assert_eq!(found[0].0, "fail", "{found:?}");
    assert!(found[0].1.contains("no hook for PermissionRequest, PreToolUse, SubagentStop"), "{found:?}");
    // A hook that runs a program that is not there.
    scratch.write(HOOKS, &all("/no/such/latch"));
    let found = codex(&scratch);
    assert_eq!(found[0].0, "fail", "{found:?}");
    assert!(found[0].1.contains("/no/such/latch, which does not exist"), "{found:?}");
    // A key that makes Codex load no hook from the file.
    scratch.write(HOOKS, &all(latch).replacen('{', r#"{"version":1,"#, 1));
    let found = codex(&scratch);
    assert_eq!(found[0].0, "fail", "{found:?}");
    assert!(found[0].1.contains("`version`") && found[0].1.contains("loads no hook"), "{found:?}");
    // A file that is not JSON.
    scratch.write(HOOKS, "{");
    assert_eq!(codex(&scratch)[0].0, "fail");
}

/// What `doctor` says of a relay that is not connected depends on why:
/// only two of the reasons are about the network.
#[test]
fn doctor_says_why_the_relay_is_not_connected() {
    use latch_proto::local::RelayDisconnectReason as Reason;
    let relay = |reason: Option<Reason>| {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch, move |operation| match operation {
            Operation::Status => {
                let mut status = status(vec![device()], vec![]);
                status.relay_connected = false;
                status.relay_disconnect_reason = reason;
                if reason == Some(Reason::NotConfigured) {
                    status.relay = String::new();
                }
                Some(Reply::Send(Outcome::Status { status: Box::new(status) }))
            }
            _ => None,
        });
        checks(&scratch.run(&["doctor", "--json"]).json(), "relay").remove(0)
    };
    let (state, detail) = relay(Some(Reason::NotConfigured));
    assert_eq!(state, "fail");
    assert!(detail.starts_with("no relay is set") && detail.contains("daemon.toml"), "{detail}");
    assert!(!detail.contains("network") && !detail.contains("not connected to"), "{detail}");
    let (state, detail) = relay(Some(Reason::LoginRefused));
    assert_eq!(state, "fail");
    assert!(detail.contains("refused") && detail.contains("latchd.log") && !detail.contains("network"), "{detail}");
    let (state, detail) = relay(Some(Reason::Connecting));
    assert_eq!(state, "note", "a daemon that has just started is not broken: {detail}");
    for reason in [Some(Reason::Unreachable), Some(Reason::Lost), None] {
        let (state, detail) = relay(reason);
        assert_eq!(state, "fail");
        assert!(detail.contains("https://relay.example") && detail.contains("Check the network"), "{detail}");
    }
}
