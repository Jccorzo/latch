//! `latch hook` always exits with 0 and prints nothing but a decision. The
//! last part of this file covers what needs no daemon at all.

mod common;

use common::Scratch;

#[test]
fn bad_hook_arguments_exit_with_0_and_print_nothing() {
    let calls: &[&[&str]] = &[
        &["hook"],
        &["hook", ""],
        &["hook", "nope"],
        &["hook", "--help"],
        &["hook", "--version"],
        &["hook", "-x"],
        &["hook", "claude", "extra"],
        &["hook", "claude", "--verbose"],
        &["hook", "--", "claude"],
        &["--no-such-option", "hook", "claude", "--json"],
    ];
    for args in calls {
        let scratch = Scratch::new();
        let ran = scratch.run_with_input(args, "{\"hook_event_name\":\"PreToolUse\"}").exits(0);
        assert_eq!((ran.stdout.as_str(), ran.stderr.as_str()), ("", ""), "{args:?}");
        let log = scratch.read("latch/logs/hooks.log");
        assert_eq!(log.lines().count(), 1, "{args:?}: {log}");
        assert!(log.contains("WARN hook: no decision: "), "{args:?}: {log}");
    }
}

#[test]
fn the_log_does_not_hold_the_arguments() {
    let scratch = Scratch::new();
    scratch.run(&["hook", "claude", "private-text"]).exits(0);
    scratch.run(&["hook", "private text"]).exits(0);
    let log = scratch.read("latch/logs/hooks.log");
    assert_eq!(log.lines().count(), 2);
    assert!(!log.contains("private"), "{log}");
}

#[cfg(unix)]
#[test]
fn hook_arguments_that_are_not_text_exit_with_0() {
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new();
    let output = scratch.latch(&["hook"]).arg(std::ffi::OsStr::from_bytes(b"\xff\xfe")).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
}

#[test]
fn a_hook_without_a_daemon_gives_no_decision() {
    let scratch = Scratch::new();
    for input in [
        r#"{"session_id":"s","cwd":"/","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        "not json",
        "",
    ] {
        let ran = scratch.run_with_input(&["hook", "claude"], input).exits(0);
        assert_eq!(ran.stdout, "", "{input}");
    }
}

#[cfg(unix)]
#[test]
fn a_hook_asks_the_daemon_and_prints_its_decision() {
    use common::{FakeDaemon, Reply};
    use latch_proto::local::{DecidedBy, GateOutcome, Operation, Outcome, Verdict};

    let scratch = Scratch::new();
    // Claude Code's native layout, for the version.
    let binary = scratch.write("versions/2.1.89", "#!/bin/sh\n");
    scratch.chmod("versions/2.1.89", 0o755);
    std::os::unix::fs::symlink(binary, scratch.path.join("bin/claude")).unwrap();
    let daemon = FakeDaemon::start(&scratch, |operation| match operation {
        Operation::Gate { .. } => Some(Reply::Send(Outcome::Gate {
            outcome: GateOutcome {
                verdict: Verdict::Deny,
                decided_by: DecidedBy::Phone,
                reason: Some("use a transaction".into()),
                edited_args: None,
                event_id: None,
                stop_run: false,
            },
        })),
        _ => None,
    });
    let input = r#"{"session_id":"s","cwd":"/","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    let ran = scratch.run_with_input(&["hook", "claude"], input).exits(0);
    let answer = &ran.json()["hookSpecificOutput"];
    assert_eq!(answer["permissionDecision"], "deny");
    assert!(answer["permissionDecisionReason"].as_str().unwrap().contains("use a transaction"));
    match &daemon.operations()[..] {
        [Operation::Gate { agent, action, .. }] => {
            assert_eq!(agent.version.as_deref(), Some("2.1.89"));
            assert_eq!(action.command.as_deref(), Some("ls"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn commands_that_are_not_built_say_so_and_fail() {
    let scratch = Scratch::new();
    let calls: &[&[&str]] = &[
        &["codex-server"],
        &["acp-wrap", "--", "agent", "--flag"],
        &["mcp-gate", "--anything"],
        &["run", "--", "aider", "--model", "x"],
        &["shim", "install"],
        &["login"],
        &["upgrade"],
    ];
    for args in calls {
        let ran = scratch.run(args).exits(1);
        assert_eq!(ran.stdout, "", "{args:?}");
        assert_eq!(ran.stderr, format!("error: `latch {}` is not built yet\n", args[0]));
    }
}

#[test]
fn help_shows_every_command_and_the_exit_codes() {
    let scratch = Scratch::new();
    for args in [&["--help"][..], &["help"]] {
        let help = scratch.run(args).exits(0).stdout;
        for command in [
            "init",
            "pair",
            "devices",
            "status",
            "away",
            "approve",
            "deny",
            "doctor",
            "hook",
            "completions",
            "codex-server",
            "acp-wrap",
            "mcp-gate",
            "run",
            "shim",
            "login",
            "upgrade",
        ] {
            assert!(help.lines().any(|line| line.trim_start().starts_with(command)), "{command} is not in:\n{help}");
        }
        assert!(help.contains("Exit codes:"));
    }
    assert_eq!(scratch.run(&["--version"]).exits(0).stdout, format!("latch {}\n", env!("CARGO_PKG_VERSION")));
    assert!(scratch.run(&["completions", "bash"]).exits(0).stdout.contains("mcp-gate"));
}

#[test]
fn a_command_line_that_is_not_understood_exits_with_2() {
    let scratch = Scratch::new();
    let calls: &[&[&str]] = &[
        &[],
        &["nope"],
        &["status", "--nope"],
        &["away", "sometimes"],
        &["away", "on", "--for", "30"],
        &["devices", "revoke"],
        // Nobody could answer the question.
        &["pair", "--json"],
    ];
    for args in calls {
        let ran = scratch.run(args).exits(2);
        assert_eq!(ran.stdout, "", "{args:?}");
        assert!(!ran.stderr.is_empty(), "{args:?}");
    }
}
