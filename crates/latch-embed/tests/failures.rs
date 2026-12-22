//! What the blocking flavour does when the daemon is missing, old, stuck or
//! gone.

#![cfg(unix)]

mod support;

use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

use latch_embed::{Latch, Source, Unavailable, Verdict};
use serde_json::json;
use support::*;

fn latch(home: &std::path::Path) -> Latch {
    Latch::new(embedder()).with_home(home).with_call_limit(Duration::from_millis(300))
}

#[test]
fn a_missing_daemon_is_told_apart_from_a_missing_installation() {
    let dir = tempfile::tempdir().unwrap();
    // The home directory exists, so Latch was here.
    assert_eq!(latch(dir.path()).check(), Err(Unavailable::NotRunning));
    // A socket file that a daemon left behind.
    drop(UnixListener::bind(dir.path().join("latchd.sock")).unwrap());
    assert_eq!(latch(dir.path()).status(), Err(Unavailable::NotRunning));

    let path = std::env::var_os("PATH").unwrap_or_default();
    let on_path = std::env::split_paths(&path).any(|d| d.join("latch").is_file() || d.join("latchd").is_file());
    let expected = if on_path { Unavailable::NotRunning } else { Unavailable::NotInstalled };
    let decision = latch(&dir.path().join("nothing")).request_approval(request()).wait();
    assert_eq!(decision.verdict, Verdict::NoOpinion);
    assert_eq!(decision.source, Source::Unavailable(expected));
}

#[test]
fn a_daemon_of_another_version_is_incompatible() {
    let dir = tempfile::tempdir().unwrap();
    let served = daemon(dir.path(), |caller| {
        while let Some(hello) = caller.read() {
            assert_eq!(hello["op"], "hello", "nothing else may be sent before a version is agreed");
            let message = "this daemon speaks local protocol version 99";
            caller.answer(&hello, json!({"result": "error", "code": "unsupported_version", "message": message}));
        }
    });
    let decision = latch(dir.path()).request_approval(request()).wait();
    let Source::Unavailable(Unavailable::Incompatible(why)) = decision.source else { panic!("{decision:?}") };
    assert!(why.contains("version 99"));
    served.join().unwrap();
}

#[test]
fn a_silent_daemon_does_not_hold_anything_up() {
    let dir = tempfile::tempdir().unwrap();
    let served = daemon(dir.path(), |caller| while caller.read().is_some() {});
    let started = Instant::now();
    assert_eq!(latch(dir.path()).check(), Err(Unavailable::NotResponding));
    served.join().unwrap();

    // The wait for a person does not apply to a daemon that does not even
    // say hello.
    let served = daemon(dir.path(), |caller| while caller.read().is_some() {});
    let decision = latch(dir.path()).request_approval(request()).wait();
    assert_eq!(decision.source, Source::Unavailable(Unavailable::NotResponding));
    served.join().unwrap();

    // It says hello, takes the request, and never answers.
    let served = daemon(dir.path(), |caller| {
        let gate = caller.greet().unwrap();
        assert!(caller.read().is_none(), "the caller hangs up at the end of its wait");
        gate["max_wait_ms"].as_u64().unwrap()
    });
    let handle = latch(dir.path()).request_approval(request().wait_at_most(Duration::from_millis(200)));
    assert_eq!(handle.wait_timeout(Duration::from_millis(20)), None);
    let decision = handle.wait();
    assert_eq!((&decision.verdict, &decision.source), (&Verdict::NoOpinion, &Source::Timeout));
    // The answer does not change afterwards.
    assert_eq!(handle.try_decision(), Some(decision));
    assert!(served.join().unwrap() <= 200, "the daemon is told how long the caller waits");
    assert!(started.elapsed() < SOON);
}

/// A stopped daemon whose queue of connections is full: `connect` blocks.
#[test]
fn a_daemon_that_accepts_nobody_does_not_hold_anything_up() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("latchd.sock");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let _in_runtime = runtime.enter();
    let listening = tokio::net::UnixSocket::new_stream().unwrap();
    listening.bind(&socket).unwrap();
    let _listener = listening.listen(1).unwrap();
    // Fill the queue. The ones that do not fit stay blocked on their own
    // threads until the test ends.
    for _ in 0..8 {
        let socket = socket.clone();
        std::thread::spawn(move || {
            let _held = std::os::unix::net::UnixStream::connect(socket);
            std::thread::sleep(SOON);
        });
    }
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    // Linux makes the caller wait when the queue is full; macOS refuses the
    // connection at once. Either way the caller gets an answer quickly.
    let status = latch(dir.path()).status();
    assert!(
        matches!(status, Err(Unavailable::NotResponding | Unavailable::NotRunning)),
        "unexpected status: {status:?}"
    );
    let decision = latch(dir.path()).request_approval(request().wait_at_most(Duration::from_millis(300))).wait();
    assert_eq!(decision.verdict, Verdict::NoOpinion);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn answers_that_make_no_sense_are_no_opinion() {
    let half = |bytes: &'static [u8]| {
        let dir = tempfile::tempdir().unwrap();
        let served = daemon(dir.path(), move |caller| {
            caller.greet().unwrap();
            caller.send(bytes);
        });
        let decision = latch(dir.path()).request_approval(request().wait_at_most(SOON)).wait();
        served.join().unwrap();
        assert_eq!(decision.verdict, Verdict::NoOpinion);
        assert!(matches!(decision.source, Source::Unavailable(Unavailable::Failed(_))), "{decision:?}");
    };
    half(b"");
    half(b"not json\n");
    half(b"\xff\xfe\n");
    // The daemon went away in the middle of a yes.
    half(br#"{"id":"2","result":"gate","outcome":{"verdict":"allow","decided_by":"pho"#);
    half(b"{\"id\":\"2\",\"result\":\"ok\"}\n");
}

#[test]
fn an_answer_that_arrives_in_pieces_after_other_lines_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let served = daemon(dir.path(), |caller| {
        let gate = caller.greet().unwrap();
        caller.send(b"{\"id\":\"1\",\"result\":\"ok\"}\n{\"id\":\"2\",\"result\":\"gate\",\"out");
        std::thread::sleep(Duration::from_millis(50));
        caller.send(r#"come":{"verdict":"deny","decided_by":"phone","reason":"use é"}}"#.as_bytes());
        std::thread::sleep(Duration::from_millis(50));
        caller.send(b"\n");
        gate
    });
    let decision = latch(dir.path()).request_approval(request()).wait();
    assert_eq!(decision.verdict, Verdict::Deny { message: Some("use é".into()) });
    let gate = served.join().unwrap();
    assert_eq!(gate["action"]["command"], "npm publish");
    assert_eq!(gate["agent"]["adapter"], "embed");
    assert_eq!(gate["agent"]["launched_by"], "example-ade (left pane)");
}

#[test]
fn cancelling_and_dropping_close_the_connection() {
    type End = fn(latch_embed::ApprovalHandle);
    let ends: [End; 2] = [|handle| assert_eq!(handle.cancel(), None), drop];
    for end in ends {
        let dir = tempfile::tempdir().unwrap();
        let (asked, was_asked) = std::sync::mpsc::channel();
        let served = daemon(dir.path(), move |caller| {
            caller.greet().unwrap();
            asked.send(()).unwrap();
            let started = Instant::now();
            assert!(caller.read().is_none());
            started.elapsed()
        });
        let handle = latch(dir.path()).request_approval(request());
        was_asked.recv_timeout(SOON).unwrap();
        end(handle);
        assert!(served.join().unwrap() < Duration::from_secs(2));
    }
}

#[test]
fn a_waiting_thread_wakes_up_when_another_one_cancels() {
    let dir = tempfile::tempdir().unwrap();
    let served = daemon(dir.path(), |caller| {
        caller.greet().unwrap();
        assert!(caller.read().is_none());
    });
    let handle = latch(dir.path()).request_approval(request());
    let canceller = handle.canceller();
    let waiting = std::thread::spawn(move || handle.wait());
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(canceller.cancel(), None);
    let decision = waiting.join().unwrap();
    assert_eq!((decision.verdict, decision.source), (Verdict::NoOpinion, Source::Cancelled));
    served.join().unwrap();
}

#[test]
fn a_decision_that_arrived_first_wins_over_the_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let served = daemon(dir.path(), |caller| {
        let gate = caller.greet().unwrap();
        caller.answer(&gate, gate_answer("deny"));
    });
    let handle = latch(dir.path()).request_approval(request());
    let started = Instant::now();
    while handle.try_decision().is_none() {
        assert!(started.elapsed() < SOON);
        std::thread::sleep(Duration::from_millis(5));
    }
    let decision = handle.cancel().expect("the phone's answer was there");
    assert_eq!(decision.verdict, Verdict::Deny { message: None });
    assert_eq!(decision.event_id.as_deref(), Some("evt_1"));
    served.join().unwrap();
}
