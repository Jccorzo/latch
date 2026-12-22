//! Shared test helpers: scratch directories, hook payload fixtures, and the
//! one stand-in for `latchd` every test in this crate uses. It speaks the
//! local protocol over a real socket.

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
pub use daemon::{hello, FakeDaemon, Fate, Reply};

#[cfg(unix)]
mod daemon {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use latch_proto::local::{GateOutcome, Operation, Outcome, Request, Response, LOCAL_PROTOCOL_VERSION};

    /// How long a test waits for something the daemon should see.
    const WAIT: Duration = Duration::from_secs(5);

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
        /// Keep the request waiting until the test answers it with
        /// [`FakeDaemon::answer`]. For `gate` requests only.
        Hold,
    }

    /// What became of one `gate` the daemon received.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fate {
        /// No answer was written yet, and the caller is still there.
        Waiting,
        /// An answer was written.
        Answered,
        /// The caller closed the connection before an answer: the question
        /// was taken back, or the caller gave up. The real daemon withdraws
        /// the event when this happens.
        HungUp,
    }

    struct Asked {
        operation: Operation,
        /// Where the test's answer goes, for a held gate.
        answer: Sender<GateOutcome>,
        fate: Arc<Mutex<Fate>>,
    }

    type Script = dyn Fn(&Request) -> Reply + Send;

    struct Shared {
        script: Mutex<Box<Script>>,
        requests: Mutex<Vec<Request>>,
        asked: Mutex<Vec<Asked>>,
        stop: AtomicBool,
    }

    /// A stand-in for `latchd`: listens on `<dir>/latchd.sock`, reads
    /// requests with the real protocol types, records them, and answers as
    /// the given script says.
    ///
    /// Like the real daemon it serves every connection at the same time,
    /// each on a thread of its own, and it notices a caller that hangs up
    /// while its `gate` waits ([`Fate::HungUp`]).
    pub struct FakeDaemon {
        pub socket: PathBuf,
        shared: Arc<Shared>,
        thread: Option<JoinHandle<()>>,
    }

    impl FakeDaemon {
        /// Starts a daemon whose answers come from `script`. The script is
        /// called for one request at a time.
        pub fn start(dir: &Path, script: impl Fn(&Request) -> Reply + Send + 'static) -> FakeDaemon {
            let socket = dir.join("latchd.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let shared = Arc::new(Shared {
                script: Mutex::new(Box::new(script)),
                requests: Mutex::new(Vec::new()),
                asked: Mutex::new(Vec::new()),
                stop: AtomicBool::new(false),
            });
            let accepting = Arc::clone(&shared);
            let thread = std::thread::spawn(move || {
                let mut connections = Vec::new();
                while !accepting.stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let serving = Arc::clone(&accepting);
                            connections.push(std::thread::spawn(move || serve(stream, &serving)));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(2)),
                    }
                }
                for connection in connections {
                    let _ = connection.join();
                }
            });
            FakeDaemon { socket, shared, thread: Some(thread) }
        }

        /// A daemon that greets, answers every `gate` with `outcome` and
        /// every `notify` with `ok`.
        pub fn answering(dir: &Path, outcome: GateOutcome) -> FakeDaemon {
            Self::start(dir, move |request| match &request.operation {
                Operation::Hello { .. } => Reply::Send(hello()),
                Operation::Gate { .. } => Reply::Send(Outcome::Gate { outcome: outcome.clone() }),
                _ => Reply::Send(Outcome::Ok),
            })
        }

        /// A daemon that greets, holds every `gate` until the test answers
        /// it with [`FakeDaemon::answer`], and answers everything else with
        /// `ok`.
        pub fn holding(dir: &Path) -> FakeDaemon {
            Self::start(dir, |request| match &request.operation {
                Operation::Hello { .. } => Reply::Send(hello()),
                Operation::Gate { .. } => Reply::Hold,
                _ => Reply::Send(Outcome::Ok),
            })
        }

        /// Every request received so far, in the order it arrived.
        pub fn requests(&self) -> Vec<Request> {
            self.shared.requests.lock().unwrap().clone()
        }

        /// The requests other than `hello`.
        pub fn operations(&self) -> Vec<Operation> {
            self.requests()
                .into_iter()
                .map(|request| request.operation)
                .filter(|operation| !matches!(operation, Operation::Hello { .. }))
                .collect()
        }

        /// Waits until `count` gates have been received and returns them in
        /// the order they arrived. Fails when there are more or fewer.
        pub fn gates(&self, count: usize) -> Vec<Operation> {
            wait_for(count, || self.shared.asked.lock().unwrap().iter().map(|asked| asked.operation.clone()).collect())
        }

        /// Waits until `count` operations other than `hello` and `gate` have
        /// been received. Fails when there are more or fewer.
        pub fn others(&self, count: usize) -> Vec<Operation> {
            wait_for(count, || {
                self.operations().into_iter().filter(|operation| !matches!(operation, Operation::Gate { .. })).collect()
            })
        }

        /// Waits until gate number `index` has arrived.
        fn arrived(&self, index: usize) {
            let started = Instant::now();
            while self.shared.asked.lock().unwrap().len() <= index {
                assert!(started.elapsed() < WAIT, "gate {index} never arrived");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// Answers the held gate that arrived as number `index`, counting
        /// from 0, and waits until the answer is written.
        pub fn answer(&self, index: usize, outcome: GateOutcome) {
            self.arrived(index);
            let _ = self.shared.asked.lock().unwrap()[index].answer.send(outcome);
            self.wait_for_fate(index, Fate::Answered);
        }

        /// What became of gate number `index`.
        pub fn fate(&self, index: usize) -> Fate {
            *self.shared.asked.lock().unwrap()[index].fate.lock().unwrap()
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
    }

    impl Drop for FakeDaemon {
        fn drop(&mut self) {
            self.shared.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// The normal reply to `hello`.
    pub fn hello() -> Outcome {
        Outcome::Hello { daemon_version: "0.0.1-test".into(), local_protocol_version: LOCAL_PROTOCOL_VERSION }
    }

    /// Waits until `seen` returns `count` items.
    fn wait_for<T: std::fmt::Debug>(count: usize, seen: impl Fn() -> Vec<T>) -> Vec<T> {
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

    /// The gate a connection has not answered: where its fate is written,
    /// and, for a held gate, the request id and where the answer comes from.
    struct Open {
        fate: Arc<Mutex<Fate>>,
        held: Option<(String, Receiver<GateOutcome>)>,
    }

    /// Serves one connection until the caller closes it or the daemon stops.
    fn serve(stream: UnixStream, shared: &Shared) {
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let send = |writer: &mut UnixStream, id: &str, outcome: Outcome| {
            let mut text = serde_json::to_string(&Response { id: id.to_owned(), outcome }).unwrap();
            text.push('\n');
            // The caller may have stopped waiting; that is not an error here.
            let _ = writer.write_all(text.as_bytes());
        };
        let mut open: Option<Open> = None;
        let hung_up = |open: &Option<Open>| {
            if let Some(open) = open {
                *open.fate.lock().unwrap() = Fate::HungUp;
            }
        };
        while !shared.stop.load(Ordering::SeqCst) {
            if let Some(Open { fate, held: Some((id, answers)) }) = &open {
                if let Ok(outcome) = answers.try_recv() {
                    send(&mut writer, id, Outcome::Gate { outcome });
                    *fate.lock().unwrap() = Fate::Answered;
                    open = None;
                    continue;
                }
            }
            match reader.read_line(&mut line) {
                Ok(0) => return hung_up(&open),
                Ok(_) if line.ends_with('\n') => {}
                // A timeout: keep what was read so far and try again.
                Ok(_) => continue,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    continue
                }
                Err(_) => return hung_up(&open),
            }
            let request: Request = serde_json::from_str(line.trim_end()).expect("the adapter sent an invalid request");
            line.clear();
            shared.requests.lock().unwrap().push(request.clone());
            let reply = (shared.script.lock().unwrap())(&request);
            // Every gate is listed, whatever the script does with it.
            let (answer, answers) = mpsc::channel();
            let fate = Arc::new(Mutex::new(Fate::Waiting));
            if matches!(request.operation, Operation::Gate { .. }) {
                let asked = Asked { operation: request.operation.clone(), answer, fate: Arc::clone(&fate) };
                shared.asked.lock().unwrap().push(asked);
            }
            match reply {
                Reply::Send(outcome) => {
                    send(&mut writer, &request.id, outcome);
                    *fate.lock().unwrap() = Fate::Answered;
                }
                Reply::SendAfter(delay, outcome) => {
                    std::thread::sleep(delay);
                    send(&mut writer, &request.id, outcome);
                    *fate.lock().unwrap() = Fate::Answered;
                }
                Reply::Raw(text) => {
                    let _ = writer.write_all(format!("{text}\n").as_bytes());
                    *fate.lock().unwrap() = Fate::Answered;
                }
                Reply::Close => return,
                // Nothing is written. The loop goes on reading, which is
                // how the caller hanging up is noticed.
                Reply::Silent => open = Some(Open { fate, held: None }),
                Reply::Hold => {
                    assert!(matches!(request.operation, Operation::Gate { .. }), "only a gate can be held");
                    open = Some(Open { fate, held: Some((request.id, answers)) });
                }
            }
        }
    }
}
