//! A stand-in for a daemon that misbehaves. What a healthy daemon does is
//! tested against the real one, in `real.rs`.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread::JoinHandle;
use std::time::Duration;

use latch_embed::{Agent, ApprovalRequest, Embedder};
use serde_json::{json, Value};

/// More than any step should take, less than a person's patience.
pub const SOON: Duration = Duration::from_secs(5);

pub fn embedder() -> Embedder {
    Embedder::new("example-ade", "1.4.0")
}

pub fn request() -> ApprovalRequest {
    ApprovalRequest::new(&Agent::new("ses_1").label("left pane"), "bash").command("npm publish")
}

/// One accepted connection.
pub struct Caller {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl Caller {
    /// The next request, or `None` when the caller has gone.
    pub fn read(&mut self) -> Option<Value> {
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(serde_json::from_str(&line).unwrap()),
        }
    }

    pub fn send(&mut self, bytes: &[u8]) {
        let _ = self.writer.write_all(bytes);
    }

    /// Answers `request` with the given fields.
    pub fn answer(&mut self, request: &Value, mut fields: Value) {
        fields["id"] = request["id"].clone();
        self.send(format!("{fields}\n").as_bytes());
    }

    /// Answers `hello` as a healthy daemon, then returns the next request.
    pub fn greet(&mut self) -> Option<Value> {
        let hello = self.read()?;
        assert_eq!(hello["op"], "hello");
        self.answer(
            &hello,
            json!({"result": "hello", "daemon_version": "9.9", "local_protocol_version": hello["local_protocol_version"]}),
        );
        self.read()
    }
}

/// Serves the first connection with `serve`.
pub fn daemon<T: Send + 'static>(home: &Path, serve: impl FnOnce(&mut Caller) -> T + Send + 'static) -> JoinHandle<T> {
    let _ = std::fs::remove_file(home.join("latchd.sock"));
    let listener = UnixListener::bind(home.join("latchd.sock")).unwrap();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(SOON * 2)).unwrap();
        let writer = stream.try_clone().unwrap();
        serve(&mut Caller { reader: BufReader::new(stream), writer })
    })
}

pub fn gate_answer(verdict: &str) -> Value {
    json!({"result": "gate", "outcome": {"verdict": verdict, "decided_by": "phone", "event_id": "evt_1"}})
}
