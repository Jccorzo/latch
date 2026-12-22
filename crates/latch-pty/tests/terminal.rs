//! The wrapper is a transparent terminal.

#![cfg(unix)]

mod common;

use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{ends, Daemon, User, RUNNER, STEP};
use latch_pty::{pty, ExitKind};
use rustix::process::{kill_process, Pid, Signal};
use rustix::termios::{tcgetattr, LocalModes};

/// Bytes that are not text, the same on every run.
fn noise(length: usize) -> Vec<u8> {
    let mut state = 1u64;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

#[test]
fn a_large_burst_of_binary_output_arrives_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let data = noise(8 * 1024 * 1024);
    std::fs::write(dir.path().join("data"), &data).unwrap();
    let user = User::new();
    let running = user.runs("stty raw -echo; cat data; exit 4", |o| o.cwd = Some(dir.path().into()));
    assert_eq!(running.ends(), ExitKind::Code(4));
    // Everything was passed on before the wrapper returned. The test's own
    // reader may need a moment more.
    assert!(user.waits(|seen| seen.len() >= data.len(), STEP), "only {} bytes came", user.sees().len());
    assert!(user.sees() == data, "the bytes differ");
}

#[test]
fn every_byte_the_user_types_reaches_the_program() {
    let dir = tempfile::tempdir().unwrap();
    let mut keys: Vec<u8> = (0..=255).collect();
    keys.extend(noise(200_000));
    let user = User::new();
    let script = format!("stty raw -echo; echo ready; head -c {} > keys; echo done", keys.len());
    let running = user.runs(&script, |o| o.cwd = Some(dir.path().into()));
    user.waits_for("ready");
    user.types(&keys);
    user.waits_for("done");
    assert_eq!(running.ends(), ExitKind::Code(0));
    assert!(std::fs::read(dir.path().join("keys")).unwrap() == keys, "the bytes differ");
}

#[test]
fn the_program_has_the_settings_and_the_size_of_the_users_terminal() {
    let user = User::new();
    user.resizes(33, 101);
    // The program sees the terminal as it was, not in raw mode.
    let pid =
        user.starts("trap 'stty size' WINCH; stty size; stty -a | grep -c ' icanon'; while :; do sleep 0.05; done");
    user.waits_for("33 101\r\n1\r\n");
    user.resizes(40, 120);
    user.waits_for("40 120");
    kill_process(pid, Signal::TERM).unwrap();
    assert_eq!(ends(pid), ExitKind::Signal(15));
}

#[test]
fn the_users_terminal_is_raw_during_the_run_and_restored_after_it() {
    let user = User::new();
    let lines = |user: &User| tcgetattr(&user.terminal).unwrap().local_modes.contains(LocalModes::ICANON);
    assert!(lines(&user));
    let running = user.runs("echo up; read x; exit 0", |_| {});
    user.waits_for("up");
    assert!(!lines(&user));
    user.types("\r");
    running.ends();
    assert!(lines(&user));
}

#[test]
fn the_exit_status_is_the_programs() {
    for (script, expected) in [
        ("exit 0", ExitKind::Code(0)),
        ("exit 37", ExitKind::Code(37)),
        ("kill -TERM $$", ExitKind::Signal(15)),
        ("kill -INT $$", ExitKind::Signal(2)),
        // Not repeated on the wrapper itself; reported as a shell does.
        ("kill -KILL $$", ExitKind::Code(137)),
    ] {
        let user = User::new();
        assert_eq!(ends(user.starts(script)), expected, "{script}");
    }
    let missing = Command::new(RUNNER).args(["--", "/no/such/program"]).stderr(Stdio::null()).status().unwrap();
    assert_eq!(missing.code(), Some(127));
}

#[test]
fn signals_and_ctrl_c_reach_the_program() {
    let user = User::new();
    let script = "trap 'echo got term; exit 5' TERM; trap 'echo got int' INT; echo ready; while :; do sleep 0.05; done";
    let pid = user.starts(script);
    user.waits_for("ready");
    user.types("\x03");
    user.waits_for("got int");
    kill_process(pid, Signal::TERM).unwrap();
    user.waits_for("got term");
    assert_eq!(ends(pid), ExitKind::Code(5));
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "known fault: a program that stops itself is not noticed on macOS")]
fn a_program_that_stops_gives_the_shell_control_and_goes_on_later() {
    if Command::new("bash").arg("-c").arg(":").status().is_err() {
        return eprintln!("skipped, no bash");
    }
    let user = User::new();
    let mut shell = Command::new("bash");
    shell.env("RUNNER", RUNNER).env("LATCH_HOME", "/nonexistent").arg("-c").arg(
        r#"set -m
        "$RUNNER" -- sh -c 'echo one; kill -STOP $$; echo two; exit 6'
        echo "back in the shell: $?"
        stty -a | grep -c ' icanon'
        fg > /dev/null
        echo "after fg: $?""#,
    );
    let pid = pty::spawn(shell, user.terminal.try_clone().unwrap(), false).unwrap();
    user.waits_for("after fg: 6");
    let text = user.text();
    // 128 and the number of SIGSTOP, which differs between systems.
    let stopped = format!("back in the shell: {}\r\n1\r\n", 128 + Signal::STOP.as_raw());
    let order = ["one", &stopped, "\r\ntwo\r\n", "after fg: 6"]
        .map(|part| text.find(part).unwrap_or_else(|| panic!("{text:?}")));
    assert!(order.is_sorted(), "{text:?}");
    ends(pid);
}

#[test]
fn a_redirected_standard_error_stays_redirected() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("errors");
    let user = User::new();
    let mut shell = Command::new("sh");
    shell.env("RUNNER", RUNNER).env("LATCH_HOME", "/nonexistent").env("FILE", &file);
    shell.arg("-c").arg(r#""$RUNNER" -- sh -c 'echo out; echo err >&2' 2> "$FILE""#);
    ends(pty::spawn(shell, user.terminal.try_clone().unwrap(), false).unwrap());
    user.waits_for("out");
    assert_eq!(std::fs::read(&file).unwrap(), b"err\n");
    assert!(!user.text().contains("err"));
}

#[test]
fn without_a_terminal_the_program_gets_the_streams_themselves() {
    let data = noise(300_000);
    let mut child = Command::new(RUNNER)
        .args(["--", "sh", "-c", "test -t 0 || echo no terminal >&2; echo $LATCH_AGENT_HARNESS >&2; cat; exit 9"])
        .env("LATCH_HOME", "/nonexistent")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = data.clone();
    let writer = std::thread::spawn(move || stdin.write_all(&input).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(out.stdout == data);
    assert_eq!(out.stderr, b"no terminal\nsh\n");
    assert_eq!(out.status.code(), Some(9));

    // A signal to the wrapper alone reaches the program here too.
    let mut child = Command::new(RUNNER)
        .args(["--", "sh", "-c", "trap 'exit 8' TERM; echo ready; while :; do sleep 0.05; done"])
        .env("LATCH_HOME", "/nonexistent")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = [0; 6];
    std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut ready).unwrap();
    kill_process(Pid::from_raw(child.id() as i32).unwrap(), Signal::TERM).unwrap();
    let status = child.wait().unwrap();
    assert_eq!((status.code(), status.signal()), (Some(8), None));
}

#[test]
fn no_process_is_left_and_one_in_the_background_does_not_hold_the_end_up() {
    let user = User::new();
    let started = Instant::now();
    // The background process ignores the hang-up and keeps the terminal.
    let running = user.runs("(trap '' HUP; exec sleep 6) & echo pid=$$.; exit 3", |_| {});
    assert_eq!(running.ends(), ExitKind::Code(3));
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    user.waits_for(".");
    let text = user.text();
    let pid = text.split("pid=").nth(1).unwrap().split('.').next().unwrap();
    // A zombie could still be signalled.
    let gone = rustix::process::test_kill_process(Pid::from_raw(pid.parse().unwrap()).unwrap());
    assert_eq!(gone, Err(rustix::io::Errno::SRCH));
}

#[test]
fn the_program_is_marked_as_an_agent_session_and_finds_the_shims_first() {
    let dir = tempfile::tempdir().unwrap();
    let shims = dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    let script = "echo \"[$LATCH_AGENT_SESSION|$LATCH_AGENT_HARNESS|${PATH%%:*}]\"";
    let run = |expected: &str| {
        let user = User::new();
        let running = user.runs(script, |o| {
            o.session_id = Some("s-7".into());
            o.harness = Some("aider".into());
            o.shim_dir = Some(shims.clone());
        });
        user.waits_for(expected);
        running.ends();
    };
    // A directory without installed shims is not put into `PATH`.
    let first = std::env::split_paths(&std::env::var_os("PATH").unwrap()).next().unwrap();
    run(&format!("[s-7|aider|{}]", first.display()));
    std::fs::write(shims.join(latch_shim::config::FILE_NAME), "{}").unwrap();
    let shown = shims.to_str().unwrap();
    run(&format!("[s-7|aider|{shown}]"));
}

/// How long a key takes to come back from a program that echoes it: the
/// median and the longest.
fn round_trips(user: &User, count: usize) -> (Duration, Duration) {
    let echoes = |screen: &[u8]| screen.iter().filter(|b| **b == b'~').count();
    let mut times: Vec<Duration> = (1..=count)
        .map(|n| {
            let started = Instant::now();
            user.types("~");
            assert!(user.waits(|seen| echoes(seen) >= n, STEP));
            started.elapsed()
        })
        .collect();
    times.sort();
    (times[count / 2], times[count - 1])
}

/// Neither a missing nor a stuck daemon may be noticed at the keyboard. The
/// limits are far above what was measured, for busy machines.
#[test]
fn keys_and_output_do_not_wait_for_the_daemon() {
    const KEYS: usize = 300;
    // The program shows a new prompt all the time, so there is always
    // something to announce.
    let script = "stty raw -echo; (while :; do printf '\\r\\nOverwrite? [Y/n] '; sleep 0.02; done) & cat";
    let quiet = Duration::from_millis(1);
    {
        let user = User::new();
        let mut program = Command::new("sh");
        program.arg("-c").arg(script);
        let pid = pty::spawn(program, user.terminal.try_clone().unwrap(), false).unwrap();
        user.waits_for("Overwrite?");
        let (median, worst) = round_trips(&user, KEYS);
        println!("no wrapper: median {median:?}, worst {worst:?} for {KEYS} keys");
        rustix::process::kill_process_group(pid, Signal::KILL).unwrap();
        ends(pid);
    }
    let measure = |name: &str, socket: Option<&Daemon>, answers: bool| {
        let user = User::new();
        let controller = latch_pty::Controller::default();
        let running = user.runs(script, |o| {
            o.quiet = quiet;
            o.recheck = quiet;
            o.controller = controller.clone();
            if let Some(daemon) = socket {
                o.socket = daemon.socket.clone();
            }
        });
        user.waits_for("Overwrite?");
        let (median, worst) = round_trips(&user, KEYS);
        println!("{name}: median {median:?}, worst {worst:?} for {KEYS} keys");
        if let Some(daemon) = socket.filter(|_| answers) {
            // The keys can keep the screen from being quiet until they end.
            assert!(!daemon.notices(1).is_empty());
        }
        controller.request(latch_pty::Control::Stop);
        running.ends();
        assert!(median < Duration::from_millis(50) && worst < Duration::from_millis(400), "{name}");
    };
    measure("daemon absent", None, false);
    measure("daemon answering", Some(&Daemon::start(true)), true);
    measure("daemon stuck", Some(&Daemon::silent()), false);
}
