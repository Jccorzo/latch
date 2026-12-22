//! Shared test helpers: scratch directories, hook payload fixtures, and a
//! stand-in for `latchd` that speaks the local protocol over a real socket.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// A temporary directory removed when the test ends. The name is short,
/// because a Unix socket path has a small length limit.
pub struct Scratch {
    pub path: PathBuf,
}

impl Scratch {
    pub fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let number = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!("lt-{}-{number}-{nanos:x}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        // Tests compare against real paths, and the temporary directory may
        // be reached through a symbolic link.
        Scratch { path: std::fs::canonicalize(&path).unwrap() }
    }

    /// Writes a file under the directory, creating parent directories.
    pub fn write(&self, relative: &str, content: &str) -> PathBuf {
        let path = self.path.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        path
    }

    /// The names of the entries directly inside `relative`, sorted.
    pub fn names(&self, relative: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.path.join(relative))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The directory with sample Claude Code hook payloads.
pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("claude")
}

/// One sample payload, parsed.
pub fn fixture(name: &str) -> serde_json::Value {
    let path = fixture_dir().join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()))
}

/// A sample payload with `cwd` replaced, as bytes ready to feed to the hook.
pub fn fixture_in(name: &str, cwd: &Path) -> Vec<u8> {
    let mut value = fixture(name);
    value["cwd"] = serde_json::Value::String(cwd.to_str().unwrap().to_owned());
    serde_json::to_vec(&value).unwrap()
}

#[cfg(unix)]
#[allow(unused_imports)]
pub use daemon::{hello, FakeDaemon, Reply};

#[cfg(unix)]
mod daemon {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use latch_proto::local::{Operation, Outcome, Request, Response, LOCAL_PROTOCOL_VERSION};

    /// What the stand-in daemon does with one request.
    pub enum Reply {
        /// Answer with this outcome.
        Send(Outcome),
        /// Wait, then answer.
        SendAfter(Duration, Outcome),
        /// Write this text as the reply line, whatever it is.
        Raw(String),
        /// Close the connection without answering.
        Close,
        /// Keep the connection open and never answer.
        Silent,
    }

    /// A stand-in for `latchd`: listens on `<dir>/latchd.sock`, reads
    /// requests with the real protocol types, records them, and answers as
    /// the given script says.
    pub struct FakeDaemon {
        pub socket: PathBuf,
        requests: Arc<Mutex<Vec<Request>>>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl FakeDaemon {
        /// Starts a daemon whose answers come from `script`.
        pub fn start(dir: &Path, script: impl Fn(&Request) -> Reply + Send + 'static) -> FakeDaemon {
            let socket = dir.join("latchd.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (seen, stopping) = (Arc::clone(&requests), Arc::clone(&stop));
            let thread = std::thread::spawn(move || {
                while !stopping.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => serve(stream, &script, &seen, &stopping),
                        Err(_) => std::thread::sleep(Duration::from_millis(2)),
                    }
                }
            });
            FakeDaemon { socket, requests, stop, thread: Some(thread) }
        }

        /// A daemon that greets, answers every `gate` with `outcome` and
        /// every `notify` with `ok`.
        pub fn answering(dir: &Path, outcome: latch_proto::local::GateOutcome) -> FakeDaemon {
            Self::start(dir, move |request| match &request.operation {
                Operation::Hello { .. } => Reply::Send(hello()),
                Operation::Gate { .. } => Reply::Send(Outcome::Gate { outcome: outcome.clone() }),
                _ => Reply::Send(Outcome::Ok),
            })
        }

        /// Every request received so far, in order.
        pub fn requests(&self) -> Vec<Request> {
            self.requests.lock().unwrap().clone()
        }

        /// The requests other than `hello`.
        pub fn operations(&self) -> Vec<Operation> {
            self.requests()
                .into_iter()
                .map(|request| request.operation)
                .filter(|operation| !matches!(operation, Operation::Hello { .. }))
                .collect()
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

    /// The normal reply to `hello`.
    pub fn hello() -> Outcome {
        Outcome::Hello { daemon_version: "0.0.1-test".into(), local_protocol_version: LOCAL_PROTOCOL_VERSION }
    }

    fn serve(
        stream: UnixStream,
        script: &dyn Fn(&Request) -> Reply,
        seen: &Mutex<Vec<Request>>,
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
                // A timeout: keep what was read so far and try again.
                Ok(_) => continue,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    continue
                }
                Err(_) => return,
            }
            let request: Request = serde_json::from_str(line.trim_end()).expect("the hook sent an invalid request");
            line.clear();
            seen.lock().unwrap().push(request.clone());
            let reply = script(&request);
            let send = |writer: &mut UnixStream, outcome: Outcome| {
                let mut text = serde_json::to_string(&Response { id: request.id.clone(), outcome }).unwrap();
                text.push('\n');
                // The hook may have stopped waiting; that is not an error here.
                let _ = writer.write_all(text.as_bytes());
            };
            match reply {
                Reply::Send(outcome) => send(&mut writer, outcome),
                Reply::SendAfter(delay, outcome) => {
                    std::thread::sleep(delay);
                    send(&mut writer, outcome);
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
}
