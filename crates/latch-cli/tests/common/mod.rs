//! Shared test helpers: a scratch home directory, a way to run the built
//! program in it, and a stand-in for `latchd` that uses the real protocol
//! types over a real socket.

#![allow(dead_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

/// A temporary directory with a home directory, an empty `bin` for `PATH`,
/// and a private Latch directory. Removed when the test ends. The name is
/// short, because a Unix socket path has a small length limit.
pub struct Scratch {
    pub path: PathBuf,
}

impl Scratch {
    pub fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let number = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!("lc-{}-{number}-{nanos:x}", std::process::id()));
        for dir in ["home", "bin", "latch"] {
            std::fs::create_dir_all(path.join(dir)).unwrap();
        }
        let scratch = Scratch { path: std::fs::canonicalize(&path).unwrap() };
        scratch.chmod("latch", 0o700);
        scratch
    }

    pub fn latch_home(&self) -> PathBuf {
        self.path.join("latch")
    }

    /// Writes a file, creating parent directories.
    pub fn write(&self, relative: &str, content: &str) -> PathBuf {
        let path = self.path.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        path
    }

    pub fn read(&self, relative: &str) -> String {
        std::fs::read_to_string(self.path.join(relative)).unwrap()
    }

    pub fn chmod(&self, relative: &str, mode: u32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.path.join(relative), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = (relative, mode);
    }

    /// The built program, seeing only this directory: never the real home
    /// directory, `PATH` or Claude Code settings.
    pub fn latch(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_latch"));
        command
            .args(args)
            .current_dir(&self.path)
            .env("HOME", self.path.join("home"))
            .env("USERPROFILE", self.path.join("home"))
            .env("PATH", self.path.join("bin"))
            .env("LATCH_HOME", self.latch_home())
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("NO_COLOR")
            .env("TERM", "xterm");
        command
    }

    /// Runs the program with nothing on standard input.
    pub fn run(&self, args: &[&str]) -> Ran {
        self.run_with_input(args, "")
    }

    /// Runs the program with `input` on standard input.
    pub fn run_with_input(&self, args: &[&str], input: &str) -> Ran {
        let mut child =
            self.latch(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        // The program may end without reading its input.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap().into()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// What a finished program left behind.
#[derive(Debug)]
pub struct Ran {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl From<Output> for Ran {
    fn from(output: Output) -> Self {
        Ran {
            code: output.status.code(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

impl Ran {
    /// Checks the exit code and that nothing panicked.
    #[track_caller]
    pub fn exits(self, code: i32) -> Self {
        assert_eq!(self.code, Some(code), "{self:#?}");
        assert!(!self.stderr.contains("panicked"), "{self:#?}");
        self
    }

    /// Standard output as JSON, one value per line.
    #[track_caller]
    pub fn json_lines(&self) -> Vec<serde_json::Value> {
        self.stdout.lines().map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"))).collect()
    }

    /// Standard output as one JSON value.
    #[track_caller]
    pub fn json(&self) -> serde_json::Value {
        let mut lines = self.json_lines();
        assert_eq!(lines.len(), 1, "{self:#?}");
        lines.remove(0)
    }
}

#[cfg(unix)]
#[allow(unused_imports)]
pub use daemon::{device, error, pending, status, FakeDaemon, Reply};

#[cfg(unix)]
mod daemon {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use latch_proto::event::RiskLevel;
    use latch_proto::local::{
        AwayMode, AwayReason, DaemonStatus, DeviceSummary, LocalErrorCode, Operation, Outcome, PendingSummary, Request,
        Response, LOCAL_PROTOCOL_VERSION,
    };
    use latch_proto::pairing::DevicePlatform;

    use super::Scratch;

    /// What the stand-in does with one request.
    pub enum Reply {
        Send(Outcome),
        /// Write this text as the reply line, whatever it is.
        Raw(String),
        /// Close the connection without answering.
        Close,
        /// Keep the connection open and never answer.
        Silent,
    }

    /// Listens on `latchd.sock` in the scratch Latch directory. It answers
    /// `hello` itself unless the script does, and records what it is asked
    /// and on which connection.
    pub struct FakeDaemon {
        requests: Arc<Mutex<Vec<(usize, Operation)>>>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl FakeDaemon {
        /// `script` gives the reply to a request, or `None` for the usual
        /// one: a greeting for `hello`, and `ok` for the rest.
        pub fn start(
            scratch: &Scratch,
            mut script: impl FnMut(&Operation) -> Option<Reply> + Send + 'static,
        ) -> FakeDaemon {
            let listener = UnixListener::bind(scratch.latch_home().join("latchd.sock")).unwrap();
            scratch.chmod("latch/latchd.sock", 0o600);
            listener.set_nonblocking(true).unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (seen, stopping) = (Arc::clone(&requests), Arc::clone(&stop));
            let thread = std::thread::spawn(move || {
                let mut connection = 0;
                while !stopping.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            connection += 1;
                            serve(stream, connection, &mut script, &seen, &stopping);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(2)),
                    }
                }
            });
            FakeDaemon { requests, stop, thread: Some(thread) }
        }

        /// The operations received so far other than `hello`.
        pub fn operations(&self) -> Vec<Operation> {
            self.with_connections().into_iter().map(|(_, operation)| operation).collect()
        }

        /// The same, with the number of the connection each came in on.
        pub fn with_connections(&self) -> Vec<(usize, Operation)> {
            let seen = self.requests.lock().unwrap();
            seen.iter().filter(|(_, operation)| !matches!(operation, Operation::Hello { .. })).cloned().collect()
        }
    }

    impl Drop for FakeDaemon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn usual(operation: &Operation) -> Reply {
        Reply::Send(match operation {
            Operation::Hello { .. } => {
                Outcome::Hello { daemon_version: "0.0.1-test".into(), local_protocol_version: LOCAL_PROTOCOL_VERSION }
            }
            _ => Outcome::Ok,
        })
    }

    fn serve(
        stream: UnixStream,
        connection: usize,
        script: &mut dyn FnMut(&Operation) -> Option<Reply>,
        seen: &Mutex<Vec<(usize, Operation)>>,
        stopping: &AtomicBool,
    ) {
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        while !stopping.load(Ordering::SeqCst) {
            match reader.read_line(&mut line) {
                Ok(0) => return,
                Ok(_) if line.ends_with('\n') => {}
                Ok(_) => continue,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    continue
                }
                Err(_) => return,
            }
            let request: Request = serde_json::from_str(line.trim_end()).expect("the program sent an invalid request");
            line.clear();
            seen.lock().unwrap().push((connection, request.operation.clone()));
            match script(&request.operation).unwrap_or_else(|| usual(&request.operation)) {
                Reply::Send(outcome) => {
                    let text = serde_json::to_string(&Response { id: request.id, outcome }).unwrap();
                    let _ = writer.write_all(format!("{text}\n").as_bytes());
                }
                Reply::Raw(text) => {
                    let _ = writer.write_all(format!("{text}\n").as_bytes());
                }
                Reply::Close => return,
                Reply::Silent => {
                    while !stopping.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    return;
                }
            }
        }
    }

    pub fn device() -> DeviceSummary {
        DeviceSummary {
            device_id: "dev_1".into(),
            label: "Test phone".into(),
            platform: DevicePlatform::Ios,
            paired_at_unix_ms: 1_799_913_600_000,
            broken_since_unix_ms: None,
            card_needs_pairing: false,
        }
    }

    /// A pending event that has a little over half an hour left.
    pub fn pending(event_id: &str, command: &str) -> PendingSummary {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        PendingSummary {
            event_id: event_id.into(),
            harness: "claude-code".into(),
            tool: "Bash".into(),
            command: Some(command.into()),
            risk_level: RiskLevel::High,
            expires_at_unix_ms: now + 1_830_000,
            repository: None,
            cwd: None,
        }
    }

    pub fn status(devices: Vec<DeviceSummary>, pending: Vec<PendingSummary>) -> DaemonStatus {
        DaemonStatus {
            daemon_version: "0.0.1-test".into(),
            workstation_id: "wks_1".into(),
            relay: "https://relay.example".into(),
            relay_connected: true,
            relay_disconnect_reason: None,
            relay_disconnected_since_unix_ms: None,
            relay_problems: Vec::new(),
            away_mode: AwayMode::Auto,
            away: false,
            away_reason: AwayReason::Active,
            away_until_unix_ms: None,
            quota: None,
            config_problem: None,
            devices,
            pending,
            agents: None,
            not_followed: Vec::new(),
        }
    }

    pub fn error(code: LocalErrorCode, message: &str) -> Option<Reply> {
        Some(Reply::Send(Outcome::Error { code, message: message.into() }))
    }
}
