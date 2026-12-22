//! Helpers for the tests of the two protocol bridges (`acp_wrap.rs` and
//! `mcp_gate.rs`): a rig that holds both far ends of a running bridge, and
//! a second stand-in for `latchd`.
//!
//! The stand-in in `tests/common/mod.rs` serves one connection at a time
//! and does not notice a caller hanging up while it waits. The bridges ask
//! several questions at once and take questions back by closing the
//! connection, so the tests of those two things use [`Desk`] from here.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, PipeReader, PipeWriter, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use latch_proto::local::{
    DecidedBy, GateOutcome, Operation, Outcome, Request, Response, Verdict, LOCAL_PROTOCOL_VERSION,
};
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
    GateOutcome { verdict, decided_by, reason: reason.map(str::to_owned), edited_args: None, event_id: None }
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

/// What became of one `gate` the desk received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Still waiting for the test to answer it.
    Waiting,
    /// The test answered and the answer was written.
    Answered,
    /// The caller closed the connection before an answer: the question was
    /// taken back. The real daemon withdraws the event when this happens.
    HungUp,
}

struct Asked {
    operation: Operation,
    answer: Sender<GateOutcome>,
    fate: Arc<Mutex<Fate>>,
}

/// A stand-in for `latchd` that serves every connection on its own thread,
/// holds each `gate` until the test answers it, and notices when a caller
/// hangs up while its `gate` waits. Other operations are answered `ok`.
pub struct Desk {
    pub socket: PathBuf,
    asked: Arc<Mutex<Vec<Asked>>>,
    others: Arc<Mutex<Vec<Operation>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Desk {
    /// Starts a desk on `<dir>/latchd.sock`.
    pub fn start(dir: &Path) -> Desk {
        let socket = dir.join("latchd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let others = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (for_asked, for_others, stopping) = (Arc::clone(&asked), Arc::clone(&others), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            let mut servers = Vec::new();
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (asked, others, stopping) =
                            (Arc::clone(&for_asked), Arc::clone(&for_others), Arc::clone(&stopping));
                        servers.push(std::thread::spawn(move || serve(stream, &asked, &others, &stopping)));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
            for server in servers {
                let _ = server.join();
            }
        });
        Desk { socket, asked, others, stop, thread: Some(thread) }
    }

    /// Waits until `count` gates have been received and returns them in the
    /// order they arrived.
    pub fn gates(&self, count: usize) -> Vec<Operation> {
        wait_for(count, || self.asked.lock().unwrap().iter().map(|asked| asked.operation.clone()).collect())
    }

    /// Waits until gate number `index` has arrived.
    fn arrived(&self, index: usize) {
        let started = Instant::now();
        while self.asked.lock().unwrap().len() <= index {
            assert!(started.elapsed() < WAIT, "gate {index} never arrived");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Answers the gate that arrived as number `index`, counting from 0.
    pub fn answer(&self, index: usize, outcome: GateOutcome) {
        self.arrived(index);
        let _ = self.asked.lock().unwrap()[index].answer.send(outcome);
        self.wait_for_fate(index, Fate::Answered);
    }

    /// What became of gate number `index`.
    pub fn fate(&self, index: usize) -> Fate {
        *self.asked.lock().unwrap()[index].fate.lock().unwrap()
    }

    /// Waits until gate number `index` has the given fate.
    pub fn wait_for_fate(&self, index: usize, fate: Fate) {
        self.arrived(index);
        let started = Instant::now();
        while self.fate(index) != fate {
            assert!(started.elapsed() < WAIT, "gate {index} is {:?}, not {fate:?}", self.fate(index));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits until `count` operations other than `hello` and `gate` have
    /// been received.
    pub fn others(&self, count: usize) -> Vec<Operation> {
        wait_for(count, || self.others.lock().unwrap().clone())
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(stream: UnixStream, asked: &Mutex<Vec<Asked>>, others: &Mutex<Vec<Operation>>, stopping: &AtomicBool) {
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let send = |writer: &mut UnixStream, id: &str, outcome: Outcome| {
        let mut text = serde_json::to_string(&Response { id: id.to_owned(), outcome }).unwrap();
        text.push('\n');
        let _ = writer.write_all(text.as_bytes());
    };
    // The gate this connection waits on: its request id, the test's answer
    // when it comes, and where its fate is written.
    let mut waiting: Option<(String, Receiver<GateOutcome>, Arc<Mutex<Fate>>)> = None;
    while !stopping.load(Ordering::SeqCst) {
        if let Some((id, answer, fate)) = &waiting {
            if let Ok(outcome) = answer.try_recv() {
                send(&mut writer, id, Outcome::Gate { outcome });
                *fate.lock().unwrap() = Fate::Answered;
                waiting = None;
                continue;
            }
        }
        match reader.read_line(&mut line) {
            Ok(0) => {
                if let Some((_, _, fate)) = &waiting {
                    *fate.lock().unwrap() = Fate::HungUp;
                }
                return;
            }
            Ok(_) if line.ends_with('\n') => {}
            Ok(_) => continue,
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                continue
            }
            Err(_) => {
                if let Some((_, _, fate)) = &waiting {
                    *fate.lock().unwrap() = Fate::HungUp;
                }
                return;
            }
        }
        let request: Request = serde_json::from_str(line.trim_end()).expect("the bridge sent an invalid request");
        line.clear();
        match request.operation {
            Operation::Hello { .. } => {
                let hello = Outcome::Hello {
                    daemon_version: "0.0.1-test".into(),
                    local_protocol_version: LOCAL_PROTOCOL_VERSION,
                };
                send(&mut writer, &request.id, hello);
            }
            operation @ Operation::Gate { .. } => {
                let (answer, answers) = mpsc::channel();
                let fate = Arc::new(Mutex::new(Fate::Waiting));
                asked.lock().unwrap().push(Asked { operation, answer, fate: Arc::clone(&fate) });
                waiting = Some((request.id, answers, fate));
            }
            operation => {
                others.lock().unwrap().push(operation);
                send(&mut writer, &request.id, Outcome::Ok);
            }
        }
    }
}
