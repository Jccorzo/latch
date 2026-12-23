//! The daemon on Windows: the named pipe, the access rules on the home
//! directory, and starting in the background. The tests in the other files
//! are about what the daemon decides, and use Unix sockets directly.

#![cfg(windows)]

mod common;

use std::io::{BufRead, BufReader, Cursor, Write};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::{blocking, Conn, Gate, World, STEP};
use latch_adapters::claude::{run_hook, HookEnv};
use latch_client::windows::{access, make_private};
use latch_client::{Access, Client, ClientError};
use latch_daemon::Daemon;
use latch_proto::local::{AwayMode, DecidedBy, Operation, Outcome, Verdict};

/// A command that policy lets through.
const LOW: &str = "ls -la";
/// A command that needs a person.
const MEDIUM: &str = "npm install left-pad";

/// Whether connecting failed the way it does when no daemon runs.
fn is_not_running(result: Result<Client, ClientError>) -> bool {
    matches!(result, Err(ClientError::Unreachable { source, .. }) if source.kind() == std::io::ErrorKind::NotFound)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_greets_and_policy_answers_a_gate() {
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), None)).await.unwrap();
    let socket = daemon.socket_path().to_owned();
    assert_eq!(socket, home.path().join("latchd.sock"));

    // `open` exchanges `hello`.
    let conn = Conn::open(&socket).await;
    match conn.call(Gate::bash(LOW).operation()).await {
        Outcome::Gate { outcome } => {
            assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Allow, DecidedBy::Policy))
        }
        other => panic!("{other:?}"),
    }
    // Everything the daemon keeps is private to the user.
    for name in ["", "identity.json", "devices", "logs", "latchd.sock"] {
        assert_eq!(access(&home.path().join(name)).unwrap(), Access::Private, "{name:?}");
    }

    assert_eq!(conn.call(Operation::Shutdown).await, Outcome::Ok);
    tokio::time::timeout(STEP, daemon.stop_requested()).await.expect("the stop request is seen");
    daemon.shutdown().await;
    assert!(!socket.exists());
    assert!(is_not_running(Client::connect(&socket)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_callers_at_once_are_served_by_the_right_daemon() {
    let homes = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let mut daemons = Vec::new();
    for home in &homes {
        daemons.push(Daemon::start(common::settings(home.path(), None)).await.unwrap());
    }
    // Two connections stay open while others come and go.
    let (first, second) = (Conn::open(daemons[0].socket_path()).await, Conn::open(daemons[0].socket_path()).await);
    let mut callers = Vec::new();
    for n in 0..40 {
        let daemon = &daemons[n % 2];
        let (socket, expected) = (daemon.socket_path().to_owned(), daemon.workstation_id().to_owned());
        callers.push(tokio::spawn(async move {
            match common::call(&socket, Operation::Status).await {
                Outcome::Status { status } => assert_eq!(status.workstation_id, expected),
                other => panic!("{other:?}"),
            }
        }));
    }
    for caller in callers {
        caller.await.unwrap();
    }
    assert_eq!(second.call(Operation::Away { mode: AwayMode::On, duration_ms: None }).await, Outcome::Ok);
    assert!(matches!(first.call(Operation::Status).await, Outcome::Status { status } if status.away));
    for daemon in daemons {
        daemon.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_goes_away_takes_its_request_with_it() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    let socket = world.socket();
    let caller = tokio::task::spawn_blocking(move || {
        let mut client = Client::connect(&socket).unwrap();
        let gave_up = client.call(Gate::bash(MEDIUM).operation(), Duration::from_secs(3));
        assert!(matches!(gave_up, Err(ClientError::Timeout)), "{gave_up:?}");
        // Dropping the client closes its end, as the end of a hook process
        // does.
    });
    let event = phone.next_event().await;
    caller.await.unwrap();
    phone.wait_resolved(&event.event_id).await;
    world.wait_for_log(&["gate.abandoned", &event.event_id]).await;
    assert!(world.status().await.pending.is_empty());

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_breaks_the_rules_hurts_only_itself() {
    let home = tempfile::tempdir().unwrap();
    let mut settings = common::settings(home.path(), None);
    settings.max_request_bytes = 4096;
    let daemon = Daemon::start(settings).await.unwrap();
    let socket = daemon.socket_path().to_owned();

    let path = socket.clone();
    blocking(move || {
        // Every instance can be taken for a moment. The real client asks
        // again too.
        let give_up = Instant::now() + STEP;
        let open = || loop {
            const PIPE_BUSY: i32 = 231;
            let name = latch_client::pipe_file::read_name(&path).unwrap();
            match std::fs::OpenOptions::new().read(true).write(true).open(name) {
                Ok(pipe) => return BufReader::new(pipe),
                Err(e) if e.raw_os_error() == Some(PIPE_BUSY) && Instant::now() < give_up => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        };
        // Gone at once, and gone in the middle of a line.
        drop(open());
        let mut pipe = open();
        pipe.get_mut().write_all(b"{\"id\":\"1\",\"op\"").unwrap();
        drop(pipe);

        // Over the limit: a `gate` too large to judge is denied, by its
        // identifier, and the connection is still usable.
        let mut pipe = open();
        let huge = format!("{{\"id\":\"big\",\"op\":\"gate\",\"pad\":\"{}\"}}\n", "x".repeat(200_000));
        let mut answer = |line: &[u8]| {
            pipe.get_mut().write_all(line).unwrap();
            let mut answer = String::new();
            pipe.read_line(&mut answer).unwrap();
            serde_json::from_str::<serde_json::Value>(&answer).unwrap()
        };
        let refused = answer(huge.as_bytes());
        assert_eq!((refused["id"].as_str(), refused["outcome"]["verdict"].as_str()), (Some("big"), Some("deny")));
        assert_eq!(answer(b"{\"id\":\"2\",\"op\":\"devices.list\"}\n")["result"], "devices");
    })
    .await;
    assert!(matches!(common::call(&socket, Operation::Status).await, Outcome::Status { .. }));
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_waits_on_the_pipe_and_gets_the_phones_answer() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    let input =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../latch-adapters/tests/fixtures/claude/pre_tool_use_bash.json");
    let input = std::fs::read(input).unwrap();
    let env = HookEnv::for_home(world.home.path());
    let hook = tokio::task::spawn_blocking(move || {
        let mut printed = Vec::new();
        let code = run_hook(Cursor::new(input), &mut printed, &env);
        (code, serde_json::from_slice::<serde_json::Value>(&printed).expect("the hook printed an answer"))
    });
    let event = phone.next_event().await;
    // Another caller is answered while the hook waits.
    assert_eq!(world.status().await.pending.len(), 1);
    phone.decide(&event, latch_proto::decision::DecisionKind::Deny, Default::default()).await.unwrap();
    let (code, printed) = tokio::time::timeout(STEP, hook).await.unwrap().unwrap();
    assert_eq!(code, 0);
    assert_eq!(printed["hookSpecificOutput"]["permissionDecision"], "deny");

    world.stop().await;
}

/// `latchd` without `--foreground` returns once the background process
/// answers, and lets go of its caller's output.
#[test]
fn latchd_starts_in_the_background() {
    let home = tempfile::tempdir().unwrap();
    make_private(home.path()).unwrap();
    let socket = home.path().join("latchd.sock");
    // Left by a daemon that crashed.
    std::fs::write(&socket, latch_client::pipe_file::new_name()).unwrap();
    assert!(is_not_running(Client::connect(&socket)));

    let started = Instant::now();
    let latchd = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_latchd"));
        command.arg("--home").arg(home.path());
        // Reads the output to its end, which comes only when no process
        // holds it any more.
        command.output().unwrap()
    };
    let output = latchd();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    let mut client = Client::connect_and_greet(&socket, "test", STEP).unwrap();
    // The daemon is still there, so the output did not end with it.
    assert!(matches!(client.call(Operation::Status, STEP).unwrap(), Outcome::Status { .. }));
    assert!(started.elapsed() < STEP);

    let second = latchd();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already running"));

    assert_eq!(client.call(Operation::Shutdown, STEP).unwrap(), Outcome::Ok);
    let give_up = Instant::now() + STEP;
    // The home directory is free when a new daemon could take it.
    while let Err(e) = latch_daemon::store::Store::open(home.path()) {
        assert!(Instant::now() < give_up, "the background process does not end: {e}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!socket.exists());
}
