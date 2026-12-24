//! A directory with real shims, stand-in programs behind them, and a socket
//! that answers like the daemon.

#![allow(dead_code)]

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latch_proto::local::{
    DecidedBy, GateOutcome, Operation, Outcome, Request, Response, Verdict, LOCAL_PROTOCOL_VERSION,
};
use latch_shim::{CommandRule, Mode, ShimConfig};

pub const BINARY: &str = env!("CARGO_BIN_EXE_latch-shim");
pub const GUARD: CommandRule = CommandRule { mode: Mode::Guard, fail_closed: false };
pub const CLOSED: CommandRule = CommandRule { mode: Mode::Guard, fail_closed: true };
pub const OBSERVE: CommandRule = CommandRule { mode: Mode::Observe, fail_closed: false };

pub struct Place {
    pub root: tempfile::TempDir,
}

/// A copy of the shim binary in `dir`, for one test alone. Shims are more names
/// for one file, and macOS now and then kills a program that starts while names
/// of its file come and go (see [`latch_shim::install`]). Tests run side by side
/// and would do that to each other all the time.
pub fn own_binary(dir: &Path) -> PathBuf {
    let own = dir.join("latch-shim");
    std::fs::copy(BINARY, &own).unwrap();
    own
}

impl Place {
    /// Shims for `tool` and `git` with this rule, and a wait of 1.5 seconds.
    pub fn new(rule: CommandRule) -> Place {
        let place = Place { root: tempfile::tempdir().unwrap() };
        for dir in ["bin", "home", "work"] {
            std::fs::create_dir(place.path(dir)).unwrap();
        }
        let mut config = ShimConfig::for_commands(["tool", "git"], rule);
        config.wait_ms = 1500;
        latch_shim::install(&place.shims(), &own_binary(place.root.path()), &config).unwrap();
        place
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    /// What the shims are links to.
    pub fn binary(&self) -> PathBuf {
        self.path("latch-shim")
    }

    pub fn shims(&self) -> PathBuf {
        self.path("shims")
    }

    pub fn socket(&self) -> PathBuf {
        self.path("home/latchd.sock")
    }

    /// Writes a shell script as the real program `name`.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        script(&self.path("bin").join(name), body)
    }

    /// `PATH` with the shims first, then the real programs, then the system.
    pub fn search_path(&self) -> OsString {
        let system = std::env::var_os("PATH").unwrap_or_default();
        let own = [self.shims(), self.path("bin")];
        std::env::join_paths(own.into_iter().chain(std::env::split_paths(&system))).unwrap()
    }

    /// Runs `name` as an agent would, through `PATH`, in a marked session.
    pub fn command(&self, name: &str) -> Command {
        let mut command = Command::new(self.shims().join(name));
        std::os::unix::process::CommandExt::arg0(&mut command, name);
        command
            .env_clear()
            .env("PATH", self.search_path())
            .env("LATCH_HOME", self.path("home"))
            .env("LATCH_AGENT_SESSION", "s-1")
            .env("LATCH_AGENT_HARNESS", "aider")
            .current_dir(self.path("work"));
        command
    }
}

pub fn script(path: &Path, body: &str) -> PathBuf {
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_owned()
}

/// What the stand-in daemon does with a `gate`.
#[derive(Clone, Copy)]
pub enum Answer {
    Give(Verdict),
    Error,
    /// Accept connections and never answer anything.
    Silent,
    /// Answer the greeting, but never the gate.
    NoDecision,
}

/// Listens where the daemon would and records the operations it is sent.
pub fn daemon(socket: &Path, answer: Answer) -> Arc<Mutex<Vec<Operation>>> {
    let listener = UnixListener::bind(socket).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (stream, log) = (stream.unwrap(), log.clone());
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { return };
                    let request: Request = serde_json::from_str(&line).unwrap();
                    log.lock().unwrap().push(request.operation.clone());
                    let outcome = match (&request.operation, answer) {
                        (_, Answer::Silent) => continue,
                        (Operation::Hello { .. }, _) => Outcome::Hello {
                            daemon_version: "0".into(),
                            local_protocol_version: LOCAL_PROTOCOL_VERSION,
                        },
                        (Operation::Gate { .. }, Answer::Give(verdict)) => Outcome::Gate {
                            outcome: GateOutcome {
                                verdict,
                                decided_by: DecidedBy::Phone,
                                reason: Some("not today".into()),
                                edited_args: None,
                                event_id: None,
                                stop_run: false,
                            },
                        },
                        (Operation::Gate { .. }, Answer::NoDecision) => continue,
                        _ => Outcome::Error {
                            code: latch_proto::local::LocalErrorCode::Internal,
                            message: "broken".into(),
                        },
                    };
                    let reply = serde_json::to_string(&Response { id: request.id, outcome }).unwrap();
                    let _ = writeln!(writer, "{reply}");
                }
            });
        }
    });
    seen
}

/// The gates among the recorded operations, waiting a moment for the first:
/// a report is sent without waiting for it to be read.
pub fn gates(seen: &Arc<Mutex<Vec<Operation>>>) -> Vec<Operation> {
    for _ in 0..200 {
        let gates: Vec<Operation> =
            seen.lock().unwrap().iter().filter(|o| matches!(o, Operation::Gate { .. })).cloned().collect();
        if !gates.is_empty() {
            return gates;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Vec::new()
}
