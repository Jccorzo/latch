//! Real shims in front of real programs.

#![cfg(unix)]

mod common;

use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{daemon, gates, script, Answer, Place, CLOSED, GUARD, OBSERVE};
use latch_proto::local::{GateMode, Operation, Verdict};

const PRINT_ARGUMENTS: &str = r#"printf '%s\0' "$@""#;

#[test]
fn arguments_streams_process_and_status_are_those_of_the_real_program() {
    let place = Place::new(GUARD);
    daemon(&place.socket(), Answer::Give(Verdict::Allow));
    place.script("tool", r#"echo "$$"; printf '%s\0' "$@"; cat; echo problem >&2; exit 37"#);
    let mut child = place
        .command("tool")
        .args(["", " a  b ", "it's", "\"$HOME\" `x`", "*", "-n", "a\nb"])
        .arg(OsStr::from_bytes(b"\xff\xfe\x01"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"input \x00\xff").unwrap();
    // The real program took the shim's place: it is the process we started.
    let mut expected = format!("{}\n", child.id()).into_bytes();
    expected.extend_from_slice(b"\0 a  b \0it's\0\"$HOME\" `x`\0*\0-n\0a\nb\0\xff\xfe\x01\0input \x00\xff");
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.stdout, expected);
    assert_eq!(out.stderr, b"problem\n");
    assert_eq!(out.status.code(), Some(37));

    place.script("tool", "kill -TERM $$; sleep 5");
    assert_eq!(place.command("tool").status().unwrap().signal(), Some(15));
}

#[test]
fn the_environment_is_unchanged() {
    let place = Place::new(OBSERVE);
    let env = std::env::split_paths(&std::env::var_os("PATH").unwrap()).map(|d| d.join("env")).find(|p| p.exists());
    let env = env.unwrap();
    // Where `env` is its own program it is the real program, so nothing in
    // between adds to the environment. Where it is one name of a program
    // that goes by many names, it does not know itself as `tool`, so a
    // script starts it, both through the shim and directly.
    let real = place.path("bin/tool");
    std::os::unix::fs::symlink(&env, &real).unwrap();
    let probe = Command::new(&real).env_clear().env("PROBE", "1").output();
    let own_program = probe.is_ok_and(|out| out.stdout == b"PROBE=1\n");
    if !own_program {
        std::fs::remove_file(&real).unwrap();
        place.script("tool", &format!("exec '{}'", env.display()));
    }
    let odd = OsStr::from_bytes(b"\xff = x\ny");
    let through = place.command("tool").env("ODD", odd).output().unwrap().stdout;
    let mut direct = Command::new(if own_program { &env } else { &real });
    direct.env_clear().env("ODD", odd).current_dir(place.path("work"));
    for (key, value) in place.command("tool").get_envs() {
        direct.env(key, value.unwrap());
    }
    assert!(!through.is_empty());
    assert_eq!(through, direct.output().unwrap().stdout);
}

#[test]
fn argv0_is_kept_when_the_command_was_run_by_name() {
    let place = Place::new(OBSERVE);
    // A shell shows `argv[0]` as `$0` when it is started without a script.
    std::os::unix::fs::symlink("/bin/sh", place.path("bin/tool")).unwrap();
    let shown =
        |command: &mut Command| String::from_utf8(command.args(["-c", "echo $0"]).output().unwrap().stdout).unwrap();
    assert_eq!(shown(&mut place.command("tool")), "tool\n");
    let mut by_path = place.command("tool");
    by_path.arg0(place.shims().join("tool"));
    assert_eq!(shown(&mut by_path), format!("{}\n", place.path("bin/tool").display()));
}

#[test]
fn a_shim_never_starts_a_shim() {
    let place = Place::new(OBSERVE);
    place.script("tool", "echo real");
    // The same directory again, spelled differently and through a link, and a
    // second set of shims that are copies, not links to the same file.
    let link = place.path("link");
    std::os::unix::fs::symlink(place.shims(), &link).unwrap();
    let second = place.path("second");
    latch_shim::install(&second, &place.binary(), &latch_shim::ShimConfig::for_commands(["tool"], OBSERVE)).unwrap();
    std::fs::remove_file(second.join("tool")).unwrap();
    std::fs::copy(place.binary(), second.join("tool")).unwrap();
    let dirs = [place.shims(), place.shims().join("."), link, second, place.shims(), place.path("bin")];
    let path = std::env::join_paths(dirs.iter()).unwrap();
    let out = place.command("tool").env("PATH", &path).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "real\n");

    // With only shims in `PATH` it ends, as a shell does for no command.
    let path = std::env::join_paths(&dirs[..5]).unwrap();
    let out = place.command("tool").env("PATH", path).output().unwrap();
    assert_eq!(out.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&out.stderr).contains("command not found"));
}

#[test]
fn files_that_cannot_run_are_passed_over() {
    let place = Place::new(OBSERVE);
    let first = place.path("first");
    std::fs::create_dir_all(first.join("tool")).unwrap();
    let plain = place.path("plain");
    std::fs::create_dir(&plain).unwrap();
    std::fs::write(plain.join("tool"), "not a program").unwrap();
    place.script("tool", "echo real");
    let path = std::env::join_paths([place.shims(), first, plain, place.path("bin")]).unwrap();
    assert_eq!(place.command("tool").env("PATH", path).output().unwrap().stdout, b"real\n");
}

#[test]
fn without_the_marker_the_daemon_hears_nothing() {
    let place = Place::new(CLOSED);
    let seen = daemon(&place.socket(), Answer::Give(Verdict::Deny));
    place.script("tool", "echo ran");
    for empty in [false, true] {
        let mut command = place.command("tool");
        if empty {
            command.env("LATCH_AGENT_SESSION", "");
        } else {
            command.env_remove("LATCH_AGENT_SESSION");
        }
        assert_eq!(command.output().unwrap().stdout, b"ran\n");
    }
    std::thread::sleep(Duration::from_millis(100));
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn observe_runs_the_command_whatever_the_daemon_says_and_reports_it() {
    for answer in [Answer::Give(Verdict::Deny), Answer::Silent, Answer::Error] {
        let place = Place::new(OBSERVE);
        let seen = daemon(&place.socket(), answer);
        place.script("tool", "echo ran");
        let started = Instant::now();
        let out = place.command("tool").args(["--force", "a b"]).output().unwrap();
        assert_eq!((out.stdout.as_slice(), out.stderr.as_slice()), (b"ran\n".as_slice(), b"".as_slice()));
        assert!(started.elapsed() < Duration::from_secs(1));
        let Operation::Gate { agent, action, capabilities, mode, .. } = gates(&seen).remove(0) else { unreachable!() };
        assert_eq!(action.command.as_deref(), Some("tool --force 'a b'"));
        assert_eq!(action.cwd.as_deref(), place.path("work").canonicalize().unwrap().to_str());
        assert_eq!((agent.harness.as_str(), agent.session_id.as_str()), ("aider", "s-1"));
        assert_eq!(mode, GateMode::ObserveOnly, "a report must not look like something that waits");
        assert!(!capabilities.can_block);
    }
}

#[test]
fn guard_stops_on_deny_and_on_nothing_else() {
    let cases = [
        (Some(Answer::Give(Verdict::Allow)), true),
        (Some(Answer::Give(Verdict::Ask)), true),
        (Some(Answer::Give(Verdict::Deny)), false),
        (Some(Answer::Error), true),
        (Some(Answer::Silent), true),
        (Some(Answer::NoDecision), true),
        (None, true),
    ];
    for (n, (answer, runs)) in cases.into_iter().enumerate() {
        let place = Place::new(GUARD);
        let seen = answer.map(|answer| daemon(&place.socket(), answer));
        place.script("tool", "echo ran; touch done");
        let started = Instant::now();
        let out = place.command("tool").arg("x").output().unwrap();
        assert_eq!(place.path("work/done").exists(), runs, "case {n}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        if runs {
            assert_eq!((out.stdout.as_slice(), stderr.as_str(), out.status.code()), (b"ran\n".as_slice(), "", Some(0)));
        } else {
            assert_eq!((out.stdout.as_slice(), out.status.code()), (b"".as_slice(), Some(126)));
            assert!(stderr.contains("`tool` was not run: denied by the user, on the phone. It said: not today"));
            let Operation::Gate { capabilities, mode, .. } = gates(&seen.unwrap()).remove(0) else { unreachable!() };
            assert_eq!(mode, GateMode::Decide);
            assert!(capabilities.can_block);
        }
        // A stuck daemon is noticed long before the wait for a person ends
        // (1.5 seconds here, minutes by default).
        if matches!(answer, Some(Answer::Silent)) {
            assert!(started.elapsed() < Duration::from_millis(1400), "{:?}", started.elapsed());
        }
        assert!(started.elapsed() < Duration::from_secs(5), "case {n}");
    }
}

#[test]
fn fail_closed_runs_only_on_allow() {
    let cases = [
        (Some(Answer::Give(Verdict::Allow)), true),
        (Some(Answer::Give(Verdict::Ask)), false),
        (Some(Answer::Give(Verdict::Deny)), false),
        (Some(Answer::Silent), false),
        (Some(Answer::NoDecision), false),
        (None, false),
    ];
    for (n, (answer, runs)) in cases.into_iter().enumerate() {
        let place = Place::new(CLOSED);
        if let Some(answer) = answer {
            daemon(&place.socket(), answer);
        }
        place.script("tool", "touch done");
        let out = place.command("tool").output().unwrap();
        assert_eq!(place.path("work/done").exists(), runs, "case {n}");
        assert_eq!(out.status.code(), Some(if runs { 0 } else { 126 }), "case {n}");
        assert_eq!(out.stderr.is_empty(), runs, "case {n}");
    }
}

/// A daemon that is stopped does not take connections off its queue. Once the
/// queue is full an ordinary `connect` would block for ever.
#[test]
fn a_full_connection_queue_does_not_hold_a_command_up() {
    use rustix::net::{bind, listen, socket, AddressFamily, SocketAddrUnix, SocketType};
    let place = Place::new(GUARD);
    place.script("tool", "echo ran");
    let listener = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    bind(&listener, &SocketAddrUnix::new(place.socket()).unwrap()).unwrap();
    listen(&listener, 1).unwrap();
    let mut waiting = Vec::new();
    while let Ok(connection) = latch_shim::request::Connection::open(&place.socket()) {
        waiting.push(connection);
        assert!(waiting.len() < 10_000, "the queue never fills");
    }
    let started = Instant::now();
    assert_eq!(place.command("tool").output().unwrap().stdout, b"ran\n");
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
}

#[test]
fn harmless_forms_skip_the_daemon_unless_a_policy_file_could_say_otherwise() {
    let place = Place::new(CLOSED);
    let seen = daemon(&place.socket(), Answer::Give(Verdict::Deny));
    place.script("git", PRINT_ARGUMENTS);
    let run = |arguments: &[&str]| place.command("git").args(arguments).output().unwrap();
    assert_eq!(run(&["status", "--short"]).stdout, b"status\0--short\0");
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(run(&["status", ".env"]).status.code(), Some(126));
    std::fs::write(place.path("work/.latch.toml"), "").unwrap();
    assert_eq!(run(&["status", "--short"]).status.code(), Some(126));
}

/// The gate carries exactly the arguments, quoted so that they are safe to
/// show, and the scrubber the daemon uses still finds a secret in them.
#[test]
fn odd_arguments_are_quoted_in_the_gate_and_scrubbed_when_shown() {
    let place = Place::new(GUARD);
    let seen = daemon(&place.socket(), Answer::Give(Verdict::Allow));
    place.script("tool", PRINT_ARGUMENTS);
    let secret = ["ghp", "_", &"aB3dE5fG7h".repeat(4)[..36]].concat();
    let arguments: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"a b".to_vec(),
        b"it's; rm -rf /".to_vec(),
        b"\xff\x1b[2J\n".to_vec(),
        format!("Authorization: token {secret}").into_bytes(),
        b"PASSWORD=correct horse battery".to_vec(),
    ];
    let out = place.command("tool").args(arguments.iter().map(|a| OsStr::from_bytes(a))).output().unwrap();
    assert_eq!(out.stdout, arguments.iter().flat_map(|a| [a.as_slice(), b"\0"].concat()).collect::<Vec<u8>>());

    let Operation::Gate { action, .. } = gates(&seen).remove(0) else { unreachable!() };
    let command = action.command.as_deref().unwrap();
    assert!(command.starts_with(r"tool '' 'a b' 'it'\''s; rm -rf /' $'\377\033[2J\n' 'Authorization: "), "{command}");
    assert!(!command.chars().any(char::is_control));
    let shown = latch_daemon::display::show_action(&action, Some(&Default::default())).unwrap();
    let shown = shown.command.unwrap();
    assert!(!shown.contains(&secret) && !shown.contains("horse"), "{shown}");
    assert!(shown.starts_with(r"tool '' 'a b' 'it'\''s; rm -rf /'"), "{shown}");
}

#[test]
fn a_program_that_calls_the_command_by_name_again_ends() {
    // A wrapper of the user's own that removes itself from PATH and goes on.
    let place = Place::new(OBSERVE);
    let wrapper = place.path("wrapper");
    std::fs::create_dir(&wrapper).unwrap();
    let rest = std::env::join_paths([place.shims(), place.path("bin")]).unwrap();
    script(&wrapper.join("tool"), &format!("PATH='{}' exec tool wrapped", rest.to_str().unwrap()));
    place.script("tool", PRINT_ARGUMENTS);
    let path = std::env::join_paths([place.shims(), wrapper, place.path("bin")]).unwrap();
    assert_eq!(place.command("tool").env("PATH", path).output().unwrap().stdout, b"wrapped\0");
}

/// Prints what a shim costs. The limits are far above what was measured, so
/// that a busy machine does not fail the test.
#[test]
fn the_added_time_is_small() {
    const RUNS: usize = 60;
    let median = |mut run: Box<dyn FnMut() -> Command>| {
        let mut times: Vec<Duration> = (0..RUNS)
            .map(|_| {
                let mut command = run();
                let started = Instant::now();
                assert!(command.status().unwrap().success());
                started.elapsed()
            })
            .collect();
        times.sort();
        times[RUNS / 2]
    };
    let place = std::rc::Rc::new(Place::new(GUARD));
    let truth = std::env::split_paths(&std::env::var_os("PATH").unwrap()).map(|d| d.join("true")).find(|p| p.exists());
    std::os::unix::fs::symlink(truth.unwrap(), place.path("bin/tool")).unwrap();
    std::os::unix::fs::symlink(place.path("bin/tool"), place.path("bin/git")).unwrap();
    let make = |name: &'static str, arguments: &'static [&'static str]| {
        let place = place.clone();
        Box::new(move || {
            let mut command = place.command(name);
            command.args(arguments);
            command
        })
    };
    let real = place.path("bin/tool");
    let direct = median(Box::new(move || Command::new(&real)));
    let shimmed = make("tool", &[]);
    let unmarked = median(Box::new(move || {
        let mut command = shimmed();
        command.env_remove("LATCH_AGENT_SESSION");
        command
    }));
    let down = median(make("tool", &["push"]));
    let skipped = median(make("git", &["status"]));
    daemon(&place.socket(), Answer::Give(Verdict::Allow));
    let up = median(make("tool", &["push"]));
    println!("median of {RUNS} runs: real program {direct:?}; through a shim: no marker {unmarked:?}, skipped {skipped:?}, daemon down {down:?}, allowed by the daemon {up:?}");
    for time in [unmarked, skipped, down, up] {
        assert!(time < direct + Duration::from_millis(100), "{time:?}");
    }
}
