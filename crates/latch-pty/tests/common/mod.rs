//! A user at a terminal: the tests hold the outer side of a real
//! pseudo-terminal, and the wrapper runs on the inner side.

#![allow(dead_code)]

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use latch_adapters::hooklog::HookLog;
use latch_proto::event::Capabilities;
use latch_proto::local::{
    AwayMode, AwayReason, DaemonStatus, DecidedBy, GateOutcome, Operation, Outcome, Request, Response, Verdict,
    LOCAL_PROTOCOL_VERSION,
};
use latch_pty::{pty, run, Ended, ExitKind, RunOptions, Terminal};
use rustix::process::{Pid, WaitOptions};
use rustix::termios::Winsize;

/// The longest any single step may take on a busy machine.
pub const STEP: Duration = Duration::from_secs(20);
pub const RUNNER: &str = env!("CARGO_BIN_EXE_latch-pty-run");

pub struct User {
    keyboard: OwnedFd,
    /// The wrapper's side, kept open so that settings can be looked at.
    pub terminal: OwnedFd,
    screen: Arc<(Mutex<Vec<u8>>, Condvar)>,
}

impl User {
    pub fn new() -> User {
        let (ours, theirs) = pty::open().unwrap();
        rustix::termios::tcsetwinsize(&ours, window(24, 80)).unwrap();
        let screen = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
        let (reader, seen) = (ours.try_clone().unwrap(), screen.clone());
        std::thread::spawn(move || {
            let mut buffer = vec![0; 65536];
            loop {
                match rustix::io::read(&reader, &mut buffer) {
                    Ok(0) | Err(rustix::io::Errno::IO) => return,
                    Ok(read) => seen.0.lock().unwrap().extend_from_slice(&buffer[..read]),
                    Err(_) => {}
                }
                seen.1.notify_all();
            }
        });
        User { keyboard: ours, terminal: theirs, screen }
    }

    pub fn types(&self, keys: impl AsRef<[u8]>) {
        let mut keys = keys.as_ref();
        while !keys.is_empty() {
            keys = &keys[rustix::io::write(&self.keyboard, keys).unwrap()..];
        }
    }

    pub fn resizes(&self, rows: u16, columns: u16) {
        rustix::termios::tcsetwinsize(&self.keyboard, window(rows, columns)).unwrap();
    }

    pub fn sees(&self) -> Vec<u8> {
        self.screen.0.lock().unwrap().clone()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.sees()).into_owned()
    }

    /// Waits until the output so far passes `wanted`.
    pub fn waits(&self, wanted: impl Fn(&[u8]) -> bool, limit: Duration) -> bool {
        let screen = self.screen.0.lock().unwrap();
        !self.screen.1.wait_timeout_while(screen, limit, |screen| !wanted(screen)).unwrap().1.timed_out()
    }

    pub fn waits_for(&self, text: &str) {
        self.waits_for_times(text, 1);
    }

    pub fn waits_for_times(&self, text: &str, times: usize) {
        let there = |screen: &[u8]| String::from_utf8_lossy(screen).matches(text).count() >= times;
        assert!(self.waits(there, STEP), "never saw {text:?} {times} times in {:?}", self.text());
    }

    /// The wrapper in this process, on this terminal. For everything that
    /// does not need signals.
    pub fn runs(&self, script: &str, change: impl FnOnce(&mut RunOptions)) -> Running {
        let mut options = RunOptions::new(Path::new("/nonexistent"));
        options.log = HookLog::disabled();
        options.terminal =
            Terminal::Given { input: self.terminal.try_clone().unwrap(), output: self.terminal.try_clone().unwrap() };
        change(&mut options);
        let command: Vec<OsString> = ["sh", "-c", script].map(OsString::from).to_vec();
        Running(std::thread::spawn(move || run(&command, options).unwrap()))
    }

    /// The wrapper as a process of its own, with this as its terminal.
    pub fn starts(&self, script: &str) -> Pid {
        let mut command = Command::new(RUNNER);
        command.args(["--", "sh", "-c", script]).env("LATCH_HOME", "/nonexistent");
        pty::spawn(command, self.terminal.try_clone().unwrap(), false).unwrap()
    }
}

fn window(rows: u16, columns: u16) -> Winsize {
    Winsize { ws_row: rows, ws_col: columns, ws_xpixel: 0, ws_ypixel: 0 }
}

pub struct Running(std::thread::JoinHandle<Ended>);

impl Running {
    pub fn ends(self) -> ExitKind {
        let give_up = Instant::now() + STEP;
        while !self.0.is_finished() {
            assert!(Instant::now() < give_up, "the program never ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        self.0.join().unwrap().kind
    }
}

/// Waits for a process started with [`User::starts`].
pub fn ends(pid: Pid) -> ExitKind {
    let give_up = Instant::now() + STEP;
    loop {
        if let Some((_, status)) = rustix::process::waitpid(Some(pid), WaitOptions::NOHANG).unwrap() {
            return match status.terminating_signal() {
                Some(signal) => ExitKind::Signal(signal),
                None => ExitKind::Code(status.exit_status().unwrap()),
            };
        }
        assert!(Instant::now() < give_up, "the wrapper never ended");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A short socket path: they are limited to about 100 bytes.
pub fn socket_path() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!("latch-pty-{}-{}.sock", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst));
    let path = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&path);
    path
}

/// Stands in for the daemon, so that a test can choose the moment and the
/// content of an answer. The real daemon is used in `tests/daemon.rs`.
pub struct Daemon {
    pub socket: PathBuf,
    state: Arc<(Mutex<State>, Condvar)>,
}

#[derive(Default)]
struct State {
    away: bool,
    silent: bool,
    operations: Vec<Operation>,
    /// Open questions, and where to answer them.
    gates: Vec<(String, std::os::unix::net::UnixStream)>,
    /// How many questions were taken back.
    closed: usize,
}

impl Daemon {
    pub fn start(away: bool) -> Daemon {
        let socket = socket_path();
        let listener = UnixListener::bind(&socket).unwrap();
        let state = Arc::new((Mutex::new(State { away, ..State::default() }), Condvar::new()));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (stream, state) = (stream.unwrap(), shared.clone());
                std::thread::spawn(move || serve(stream, &state));
            }
        });
        Daemon { socket, state }
    }

    /// Reads requests and never answers.
    pub fn silent() -> Daemon {
        let daemon = Daemon::start(true);
        daemon.state.0.lock().unwrap().silent = true;
        daemon
    }

    pub fn set_away(&self, away: bool) {
        self.state.0.lock().unwrap().away = away;
    }

    fn wait(&self, wanted: impl Fn(&State) -> bool, what: &str) {
        let state = self.state.0.lock().unwrap();
        let late = self.state.1.wait_timeout_while(state, STEP, |state| !wanted(state)).unwrap().1;
        assert!(!late.timed_out(), "{what}");
    }

    /// Waits for the `count`th question and returns it.
    pub fn question(&self, count: usize) -> Operation {
        self.wait(|state| gates(state).len() >= count, "no question came");
        gates(&self.state.0.lock().unwrap())[count - 1].clone()
    }

    pub fn questions(&self) -> usize {
        gates(&self.state.0.lock().unwrap()).len()
    }

    pub fn waits_for_withdrawal(&self, count: usize) {
        self.wait(|state| state.closed >= count, "the question was not taken back");
    }

    /// Answers the newest question, also when it was taken back.
    pub fn answers(&self, verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>) {
        self.answers_with(GateOutcome { reason: reason.map(str::to_owned), ..GateOutcome::new(verdict, decided_by) });
    }

    /// The same, with every part of the answer.
    pub fn answers_with(&self, outcome: GateOutcome) {
        let (id, mut stream) = self.state.0.lock().unwrap().gates.pop().unwrap();
        let outcome = Outcome::Gate { outcome };
        let _ = writeln!(stream, "{}", serde_json::to_string(&Response { id, outcome }).unwrap());
    }

    /// The capabilities that came with each notice so far.
    pub fn notice_capabilities(&self) -> Vec<Capabilities> {
        let of = |o: &Operation| match o {
            Operation::Notify { capabilities, .. } => Some(*capabilities),
            _ => None,
        };
        self.state.0.lock().unwrap().operations.iter().filter_map(of).collect()
    }

    /// The notices received so far, once there are at least `count`.
    pub fn notices(&self, count: usize) -> Vec<latch_proto::local::Notice> {
        let of = |state: &State| -> Vec<_> {
            let notice = |o: &Operation| match o {
                Operation::Notify { notice, .. } => Some(notice.clone()),
                _ => None,
            };
            state.operations.iter().filter_map(notice).collect()
        };
        self.wait(|state| of(state).len() >= count, "no notice came");
        of(&self.state.0.lock().unwrap())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn gates(state: &State) -> Vec<Operation> {
    state.operations.iter().filter(|o| matches!(o, Operation::Gate { .. })).cloned().collect()
}

fn serve(stream: std::os::unix::net::UnixStream, state: &Arc<(Mutex<State>, Condvar)>) {
    let arrived = &state.1;
    let mut asked = false;
    for line in BufReader::new(stream.try_clone().unwrap()).lines() {
        let Ok(line) = line else { break };
        let Request { id, operation } = serde_json::from_str(&line).unwrap();
        let outcome = {
            let mut state = state.0.lock().unwrap();
            state.operations.push(operation.clone());
            if state.silent {
                continue;
            }
            match operation {
                Operation::Hello { .. } => {
                    Outcome::Hello { daemon_version: "0".into(), local_protocol_version: LOCAL_PROTOCOL_VERSION }
                }
                Operation::Status => Outcome::Status { status: Box::new(status(state.away)) },
                Operation::Gate { .. } => {
                    asked = true;
                    state.gates.push((id, stream.try_clone().unwrap()));
                    arrived.notify_all();
                    continue;
                }
                _ => Outcome::Ok,
            }
        };
        let _ = writeln!(&stream, "{}", serde_json::to_string(&Response { id, outcome }).unwrap());
        arrived.notify_all();
    }
    state.0.lock().unwrap().closed += usize::from(asked);
    arrived.notify_all();
}

fn status(away: bool) -> DaemonStatus {
    DaemonStatus {
        daemon_version: "0".into(),
        workstation_id: "ws".into(),
        relay: "none".into(),
        relay_connected: true,
        relay_disconnect_reason: None,
        relay_disconnected_since_unix_ms: None,
        relay_problems: Vec::new(),
        away_mode: AwayMode::Auto,
        away,
        away_reason: if away { AwayReason::Idle } else { AwayReason::Active },
        away_until_unix_ms: None,
        quota: None,
        config_problem: None,
        devices: Vec::new(),
        pending: Vec::new(),
        agents: None,
        not_followed: Vec::new(),
    }
}
