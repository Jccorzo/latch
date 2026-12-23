//! What another program of the same user, a revoked phone or an oversized
//! request must not be able to do. The daemon, the reference relay and the
//! test phone are real and run in this process.
//!
//! The requests that matter here are written as raw lines on the socket, the
//! way a program that is not one of ours would send them.

#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use common::{blocking, Gate, World, STEP};
use latch_proto::decision::DecisionKind;
use latch_proto::local::Request;
use latch_testphone::DecideOptions;
use serde_json::{json, Value};

/// High risk with the default policy.
const HIGH: &str = "git push origin main";

/// A connection that sends raw lines.
struct Raw {
    stream: BufReader<UnixStream>,
    /// Answers that were read while waiting for another one.
    read: Vec<Value>,
}

impl Raw {
    fn open(socket: &Path) -> Raw {
        let stream = UnixStream::connect(socket).expect("the daemon's socket");
        stream.set_read_timeout(Some(STEP)).unwrap();
        Raw { stream: BufReader::new(stream), read: Vec::new() }
    }

    fn send(&mut self, line: &Value) {
        let mut bytes = serde_json::to_vec(line).unwrap();
        bytes.push(b'\n');
        self.stream.get_mut().write_all(&bytes).unwrap();
    }

    /// The answer with `id`. Answers come in any order.
    fn answer(&mut self, id: &str) -> Value {
        loop {
            if let Some(at) = self.read.iter().position(|answer| answer["id"] == id) {
                return self.read.remove(at);
            }
            let mut line = String::new();
            assert!(self.stream.read_line(&mut line).unwrap() > 0, "the daemon closed the connection");
            self.read.push(serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}")));
        }
    }

    fn call(&mut self, line: Value) -> Value {
        let id = line["id"].as_str().expect("the line has an id").to_owned();
        self.send(&line);
        self.answer(&id)
    }
}

/// The `gate` line for `gate`, as JSON, with a withdraw key when one is given.
fn gate_line(id: &str, gate: &Gate, withdraw_key: Option<&str>) -> Value {
    let mut line = serde_json::to_value(Request { id: id.into(), operation: gate.operation() }).unwrap();
    if let Some(key) = withdraw_key {
        line["withdraw_key"] = json!(key);
    }
    line
}

fn error_code(answer: &Value) -> Option<&str> {
    (answer["result"] == "error").then(|| answer["code"].as_str().unwrap_or_default())
}

/// A key as an adapter makes one: random, never written anywhere.
fn key() -> String {
    let random = [latch_proto::ids::new_id(""), latch_proto::ids::new_id("")].concat();
    random.chars().filter(char::is_ascii_alphanumeric).collect()
}

/// A waiting request in a session without permission prompts is listed by
/// `status` for every program of the user. Another program must not be able
/// to end it with "no decision", which such a harness reads as "run it".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_caller_that_raised_a_request_can_take_it_back() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let socket = world.socket();
    let secret = key();

    // The adapter raises a request and keeps its connection open.
    let (mut adapter, line) = (Raw::open(&socket), gate_line("g1", &Gate::bash(HIGH).bypass(), Some(&secret)));
    let mut adapter = blocking(move || {
        adapter.send(&line);
        adapter
    })
    .await;
    let event = phone.next_event().await;
    let event_id = event.event_id.clone();
    // Any program can learn the identifier.
    assert_eq!(world.status().await.pending[0].event_id, event_id);

    // Another program names the event: refused, and the request still waits.
    let (path, id, wrong) = (socket.clone(), event_id.clone(), key());
    blocking(move || {
        let mut other = Raw::open(&path);
        let by_id = other.call(json!({"id": "w1", "op": "withdraw", "event_id": id}));
        assert_eq!(error_code(&by_id), Some("not_allowed"), "{by_id}");
        // A key that is not the request's is no better, with or without the
        // identifier, and the answer does not say which keys exist.
        let wrong_key = other.call(json!({"id": "w2", "op": "withdraw", "event_id": id, "withdraw_key": wrong}));
        assert_eq!(error_code(&wrong_key), Some("not_allowed"), "{wrong_key}");
        let only_wrong_key = other.call(json!({"id": "w3", "op": "withdraw", "withdraw_key": wrong}));
        assert_eq!(error_code(&only_wrong_key), Some("not_found"), "{only_wrong_key}");
        // Neither field, or a key of the wrong form, is not a request.
        for line in [
            json!({"id": "w4", "op": "withdraw"}),
            json!({"id": "w4", "op": "withdraw", "withdraw_key": "short"}),
            json!({"id": "w4", "op": "withdraw", "event_id": id, "withdraw_key": "has a space in it, and is long"}),
        ] {
            let answer = other.call(line);
            assert_eq!(error_code(&answer), Some("bad_request"), "{answer}");
        }
    })
    .await;
    assert_eq!(world.status().await.pending.len(), 1);

    // The person decides, and the adapter gets that answer.
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    let (mut adapter, answer) = blocking(move || {
        let answer = adapter.answer("g1");
        (adapter, answer)
    })
    .await;
    assert_eq!(answer["outcome"]["verdict"], "deny", "{answer}");
    assert_eq!(answer["outcome"]["decided_by"], "phone", "{answer}");

    // The key never shows: not in `status`, not in the log, not in an error.
    let status = serde_json::to_string(&world.status().await).unwrap();
    world.wait_for_log(&["event.ended", &event_id]).await;
    assert!(!status.contains(&secret) && !world.log().contains(&secret));

    // The adapter itself takes a request back on another connection, with
    // the key, while its `gate` still waits and it does not know the event.
    let second = key();
    let line = gate_line("g2", &Gate::bash(HIGH).bypass(), Some(&second));
    let mut adapter = blocking(move || {
        adapter.send(&line);
        adapter
    })
    .await;
    let event = phone.next_event().await;
    let (path, with_key) = (socket.clone(), second.clone());
    blocking(move || {
        let taken = Raw::open(&path).call(json!({"id": "w5", "op": "withdraw", "withdraw_key": with_key}));
        assert_eq!(taken["result"], "ok", "{taken}");
    })
    .await;
    let (mut adapter, answer) = blocking(move || {
        let answer = adapter.answer("g2");
        (adapter, answer)
    })
    .await;
    assert_eq!(answer["outcome"]["verdict"], "ask", "{answer}");
    assert_eq!(answer["outcome"]["decided_by"], "withdrawn", "{answer}");
    phone.wait_resolved(&event.event_id).await;

    // Without a key, the connection that raised the request can still name
    // its event.
    let line = gate_line("g3", &Gate::bash(HIGH), None);
    let mut adapter = blocking(move || {
        adapter.send(&line);
        adapter
    })
    .await;
    let event = phone.next_event().await;
    let id = event.event_id.clone();
    blocking(move || {
        let taken = adapter.call(json!({"id": "w6", "op": "withdraw", "event_id": id}));
        assert_eq!(taken["result"], "ok", "{taken}");
        let answer = adapter.answer("g3");
        assert_eq!(answer["outcome"]["decided_by"], "withdrawn", "{answer}");
        // It is gone now, for everybody.
        let again = adapter.call(json!({"id": "w7", "op": "withdraw", "event_id": id}));
        assert_eq!(error_code(&again), Some("not_found"), "{again}");
    })
    .await;
    phone.wait_resolved(&event.event_id).await;
    assert!(!world.log().contains(&second));

    world.stop().await;
}
