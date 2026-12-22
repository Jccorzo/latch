//! Helpers for the tests of the protocol bridges (`acp_wrap.rs` and
//! `mcp_gate.rs`): a rig that holds both far ends of a running bridge.
//!
//! The stand-in for `latchd` is the one in `tests/common/mod.rs`, as for
//! every other test.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, PipeReader, PipeWriter, Read, Write};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use latch_proto::local::{DecidedBy, GateOutcome, Verdict};
use serde_json::Value;

/// How long a test waits for something that should happen.
pub const WAIT: Duration = Duration::from_secs(5);

/// How long a test waits to see that something does not happen.
pub const QUIET: Duration = Duration::from_millis(150);

/// One fixture from `tests/fixtures/<kind>/` as a single line of JSON
/// ending in a line break.
pub fn fixture_line(kind: &str, name: &str) -> Vec<u8> {
    line(&fixture(kind, name))
}

/// One fixture, parsed.
pub fn fixture(kind: &str, name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(kind).join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()))
}

/// A value as one line of JSON ending in a line break.
pub fn line(value: &Value) -> Vec<u8> {
    let mut line = serde_json::to_vec(value).unwrap();
    line.push(b'\n');
    line
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A line the bridge wrote, parsed. It must be one line.
pub fn parsed(line: &[u8]) -> Value {
    assert_eq!(line.last(), Some(&b'\n'), "a written line must end with a line break");
    assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1, "one message per line: {}", text(line));
    serde_json::from_slice(line).unwrap_or_else(|e| panic!("not JSON: {e}: {}", text(line)))
}

pub fn outcome(verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>) -> GateOutcome {
    GateOutcome {
        verdict,
        decided_by,
        reason: reason.map(str::to_owned),
        edited_args: None,
        event_id: None,
        stop_run: false,
    }
}

/// Sends every line read from `reader` down a channel, with its line break.
/// The channel closes when the stream ends.
pub fn lines_of(reader: impl Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = Vec::new();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if sender.send(line).is_err() {
                        return;
                    }
                }
            }
        }
    });
    receiver
}

/// A running bridge with the test holding both far ends. "Client" is the
/// side that started the bridge (the editor, the MCP client); "server" is
/// the wrapped command (the agent, the MCP server).
pub struct Rig<End> {
    pub client: Option<PipeWriter>,
    pub client_hears: Receiver<Vec<u8>>,
    pub server: Option<PipeWriter>,
    pub server_hears: Receiver<Vec<u8>>,
    pub end: Receiver<End>,
}

impl<End: Send + 'static> Rig<End> {
    /// Starts `run` on a thread, with pipes for its four streams: from the
    /// client, to the client, from the server, to the server.
    pub fn start(run: impl FnOnce(PipeReader, PipeWriter, PipeReader, PipeWriter) -> End + Send + 'static) -> Rig<End> {
        let (from_client, client) = std::io::pipe().unwrap();
        let (client_side, to_client) = std::io::pipe().unwrap();
        let (from_server, server) = std::io::pipe().unwrap();
        let (server_side, to_server) = std::io::pipe().unwrap();
        let (ended, end) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(run(from_client, to_client, from_server, to_server));
        });
        Rig {
            client: Some(client),
            client_hears: lines_of(client_side),
            server: Some(server),
            server_hears: lines_of(server_side),
            end,
        }
    }

    pub fn client_says(&mut self, line: &[u8]) {
        self.client.as_mut().unwrap().write_all(line).unwrap();
    }

    pub fn server_says(&mut self, line: &[u8]) {
        self.server.as_mut().unwrap().write_all(line).unwrap();
    }

    pub fn client_hears(&self) -> Vec<u8> {
        self.client_hears.recv_timeout(WAIT).expect("the client was sent nothing")
    }

    pub fn server_hears(&self) -> Vec<u8> {
        self.server_hears.recv_timeout(WAIT).expect("the server was sent nothing")
    }

    /// Sends a marker from the client and checks it is the next thing the
    /// server gets: nothing else was sent to it before.
    pub fn nothing_more_for_server(&mut self) {
        let marker = b"{\"jsonrpc\":\"2.0\",\"method\":\"test/markerFromClient\"}\n";
        self.client_says(marker);
        assert_eq!(text(&self.server_hears()), text(marker));
    }

    /// The same in the other direction.
    pub fn nothing_more_for_client(&mut self) {
        let marker = b"{\"jsonrpc\":\"2.0\",\"method\":\"test/markerFromServer\"}\n";
        self.server_says(marker);
        assert_eq!(text(&self.client_hears()), text(marker));
    }

    /// Checks that the client is sent nothing for a short while.
    pub fn client_hears_nothing(&self) {
        match self.client_hears.recv_timeout(QUIET) {
            Err(RecvTimeoutError::Timeout) => {}
            other => panic!("the client was sent something: {:?}", other.map(|line| text(&line))),
        }
    }

    /// Checks that the server is sent nothing for a short while.
    pub fn server_hears_nothing(&self) {
        match self.server_hears.recv_timeout(QUIET) {
            Err(RecvTimeoutError::Timeout) => {}
            other => panic!("the server was sent something: {:?}", other.map(|line| text(&line))),
        }
    }

    /// Waits for the bridge to end.
    pub fn ended(&self) -> End {
        self.end.recv_timeout(WAIT).expect("the bridge did not end")
    }
}

/// Waits until `seen` returns `count` items.
pub fn wait_for<T: std::fmt::Debug>(count: usize, seen: impl Fn() -> Vec<T>) -> Vec<T> {
    let started = Instant::now();
    loop {
        let items = seen();
        if items.len() >= count || started.elapsed() > WAIT {
            assert_eq!(items.len(), count, "{items:?}");
            return items;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
