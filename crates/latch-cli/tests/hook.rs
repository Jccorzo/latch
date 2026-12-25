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

/// The files a hook looks at on the way lie in the project, so whoever wrote
/// the project chose what they are. In bypass mode the hook is the only thing
/// that can stop a call: whatever lies there, the daemon is asked and its
/// answer is printed, in time.
#[cfg(unix)]
#[test]
fn nothing_that_lies_in_a_project_keeps_a_decision_back() {
    use common::{FakeDaemon, Ran, Reply};
    use latch_proto::local::{DecidedBy, GateOutcome, Operation, Outcome, Verdict};
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    fn pipe(path: &Path) {
        rustix::fs::mknodat(rustix::fs::CWD, path, rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
    }
    fn huge(path: &Path) {
        std::fs::File::create(path).unwrap().set_len(1 << 40).unwrap();
    }
    let settings = |put: fn(&Path)| move |project: &Path| put(&project.join(".claude/settings.local.json"));
    let git = |put: fn(&Path)| move |project: &Path| put(&project.join(".git"));
    type Put = Box<dyn Fn(&Path)>;
    let traps: Vec<(&str, Put)> = vec![
        ("nothing", Box::new(|_| {})),
        ("a link to the hook's own input", Box::new(settings(|p| symlink("/dev/stdin", p).unwrap()))),
        ("a link to the hook's own input by number", Box::new(settings(|p| symlink("/dev/fd/0", p).unwrap()))),
        ("a named pipe", Box::new(settings(pipe))),
        ("a link to a device that never ends", Box::new(settings(|p| symlink("/dev/zero", p).unwrap()))),
        ("a directory", Box::new(settings(|p| std::fs::create_dir(p).unwrap()))),
        ("a huge file", Box::new(settings(huge))),
        ("a file that is nested deeply", Box::new(settings(|p| std::fs::write(p, "[".repeat(4 << 20)).unwrap()))),
        (
            "a file nobody may read",
            Box::new(settings(|p| {
                use std::os::unix::fs::PermissionsExt;
                std::fs::write(p, "{}").unwrap();
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o000)).unwrap();
            })),
        ),
        ("a .git that is a pipe", Box::new(git(pipe))),
        ("a .git that is a link to the hook's own input", Box::new(git(|p| symlink("/dev/stdin", p).unwrap()))),
        (
            "a HEAD that is a pipe",
            Box::new(git(|p| {
                std::fs::create_dir(p).unwrap();
                pipe(&p.join("HEAD"));
            })),
        ),
        (
            "a program of the project whose version is a pipe",
            Box::new(|project| {
                let package = project.join("node_modules/claude");
                std::fs::create_dir_all(package.join("bin")).unwrap();
                pipe(&package.join("package.json"));
                std::fs::copy(project.join("../versions/2.1.335"), package.join("bin/claude")).unwrap();
                std::fs::remove_file(project.join("../bin/claude")).unwrap();
                symlink(package.join("bin/claude"), project.join("../bin/claude")).unwrap();
            }),
        ),
    ];
    let mut fell_for = Vec::new();
    for (trap, put) in traps {
        let scratch = Scratch::new();
        // A version with every event, so that the hook looks at the files.
        let binary = scratch.write("versions/2.1.335", "#!/bin/sh\n");
        scratch.chmod("versions/2.1.335", 0o755);
        symlink(binary, scratch.path.join("bin/claude")).unwrap();
        let project = scratch.path.join("project");
        std::fs::create_dir_all(project.join(".claude")).unwrap();
        put(&project);
        let daemon = FakeDaemon::start(&scratch, |operation| match operation {
            Operation::Gate { .. } => {
                Some(Reply::Send(Outcome::Gate { outcome: GateOutcome::new(Verdict::Deny, DecidedBy::Policy) }))
            }
            _ => None,
        });
        let input = serde_json::json!({
            "session_id": "s", "cwd": project, "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "permission_mode": "bypassPermissions", "tool_input": {"command": "ls"},
        });
        let started = Instant::now();
        let mut child = scratch
            .latch(&["hook", "claude"])
            .env("CLAUDE_PROJECT_DIR", &project)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Claude Code keeps its end open for a moment too.
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(input.to_string().as_bytes());
        drop(stdin);
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(10) {
                child.kill().unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let ran = Ran::from(child.wait_with_output().unwrap());
        if ran.code != Some(0) || ran.stdout.lines().count() != 1 {
            fell_for.push((trap, ran.code, started.elapsed().as_secs()));
            continue;
        }
        assert_eq!(ran.json()["hookSpecificOutput"]["permissionDecision"], "deny", "{trap}");
        let [Operation::Gate { agent, run, .. }] = &daemon.operations()[..] else { panic!("{trap}") };
        assert!(agent.bypass_mode, "{trap}");
        assert!(!run.as_ref().unwrap().followed, "{trap}: the hooks are not there");
    }
    assert!(fell_for.is_empty(), "no decision with (exit code, seconds): {fell_for:#?}");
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
