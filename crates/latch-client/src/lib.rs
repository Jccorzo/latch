//! A small blocking client for the `latchd` socket.
//!
//! Hooks are short-lived processes that must start fast and must never hang
//! the harness that called them, so this client uses only the standard
//! library and puts a deadline on every call.

#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use latch_proto::local::{Operation, Outcome, LOCAL_PROTOCOL_VERSION};
#[cfg(unix)]
use latch_proto::local::{Request, Response};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The daemon is not running, or its socket cannot be reached.
    #[error("latchd is not reachable at {path}: {source}")]
    Unreachable { path: PathBuf, source: std::io::Error },
    #[error("latchd did not answer in time")]
    Timeout,
    #[error("connection to latchd failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("latchd sent a reply that could not be read: {0}")]
    Protocol(String),
    #[error("local sockets are not supported on this platform yet")]
    Unsupported,
}

/// The directory that holds Latch's state: `$LATCH_HOME`, or `~/.latch`.
pub fn latch_home() -> PathBuf {
    if let Some(home) = std::env::var_os("LATCH_HOME") {
        return PathBuf::from(home);
    }
    let base = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".latch")
}

/// Where the daemon listens by default.
pub fn default_socket_path() -> PathBuf {
    latch_home().join("latchd.sock")
}

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;

/// One connection to the daemon.
///
/// Only Unix has a local transport so far. On other systems
/// [`Client::connect`] answers [`ClientError::Unsupported`], so no `Client`
/// exists there.
pub struct Client {
    #[cfg(unix)]
    reader: BufReader<Stream>,
    #[cfg(unix)]
    writer: Stream,
    #[cfg(unix)]
    next_id: u64,
    /// Keeps the type from being built outside this crate where it has no
    /// other field.
    #[cfg(not(unix))]
    _no_transport: (),
}

impl Client {
    /// Connects to the daemon's socket.
    #[cfg(unix)]
    pub fn connect(path: &Path) -> Result<Self, ClientError> {
        let stream =
            Stream::connect(path).map_err(|source| ClientError::Unreachable { path: path.to_owned(), source })?;
        let writer = stream.try_clone()?;
        Ok(Client { reader: BufReader::new(stream), writer, next_id: 1 })
    }

    /// Connects to the daemon's socket. Not supported on this system yet.
    #[cfg(not(unix))]
    pub fn connect(_path: &Path) -> Result<Self, ClientError> {
        Err(ClientError::Unsupported)
    }

    /// Connects and exchanges `hello`.
    pub fn connect_and_greet(path: &Path, client_name: &str, wait: Duration) -> Result<Self, ClientError> {
        let mut client = Self::connect(path)?;
        let hello = Operation::Hello { client: client_name.to_owned(), local_protocol_version: LOCAL_PROTOCOL_VERSION };
        match client.call(hello, wait)? {
            Outcome::Hello { .. } => Ok(client),
            Outcome::Error { message, .. } => Err(ClientError::Protocol(message)),
            other => Err(ClientError::Protocol(format!("unexpected reply to hello: {other:?}"))),
        }
    }

    /// Sends one operation and waits up to `wait` for its reply.
    #[cfg(unix)]
    pub fn call(&mut self, operation: Operation, wait: Duration) -> Result<Outcome, ClientError> {
        let deadline = Instant::now() + wait;
        let id = self.next_id.to_string();
        self.next_id += 1;
        let mut line = serde_json::to_string(&Request { id: id.clone(), operation })
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        line.push('\n');
        // Setting a timeout can fail once the daemon has closed its end (macOS
        // answers "invalid argument"). The write or read that follows reports
        // the closed socket properly, so the failure here is not an error.
        let _ = self.writer.set_write_timeout(Some(remaining(deadline)?));
        self.writer.write_all(line.as_bytes()).map_err(timeout_or_io)?;

        loop {
            let _ = self.reader.get_ref().set_read_timeout(Some(remaining(deadline)?));
            let mut reply = String::new();
            let read = self.reader.read_line(&mut reply).map_err(timeout_or_io)?;
            if read == 0 {
                return Err(ClientError::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
            let response: Response =
                serde_json::from_str(reply.trim_end()).map_err(|e| ClientError::Protocol(e.to_string()))?;
            if response.id == id {
                return Ok(response.outcome);
            }
            // A reply to an earlier request on this connection: skip it.
        }
    }

    /// Sends one operation. Not supported on this system yet.
    #[cfg(not(unix))]
    pub fn call(&mut self, _operation: Operation, _wait: Duration) -> Result<Outcome, ClientError> {
        Err(ClientError::Unsupported)
    }
}

#[cfg(unix)]
fn remaining(deadline: Instant) -> Result<Duration, ClientError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(ClientError::Timeout)
    } else {
        Ok(left)
    }
}

#[cfg(unix)]
fn timeout_or_io(error: std::io::Error) -> ClientError {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ClientError::Timeout,
        _ => ClientError::Io(error),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::net::UnixListener;

    use latch_proto::local::{AwayMode, Outcome};

    use super::*;

    fn socket_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("latch-client-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("d.sock");
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn call_returns_the_matching_reply() {
        let path = socket_path("ok");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let request: Request = serde_json::from_str(line.trim_end()).unwrap();
            // An unrelated reply first, then the real one.
            writeln!(writer, r#"{{"id":"other","result":"ok"}}"#).unwrap();
            writeln!(writer, r#"{{"id":"{}","result":"ok"}}"#, request.id).unwrap();
            request
        });
        let mut client = Client::connect(&path).unwrap();
        let outcome =
            client.call(Operation::Away { mode: AwayMode::On, duration_ms: None }, Duration::from_secs(5)).unwrap();
        assert_eq!(outcome, Outcome::Ok);
        assert_eq!(server.join().unwrap().operation, Operation::Away { mode: AwayMode::On, duration_ms: None });
    }

    #[test]
    fn missing_daemon_is_reported_as_unreachable() {
        let path = socket_path("missing");
        assert!(matches!(Client::connect(&path), Err(ClientError::Unreachable { .. })));
    }

    #[test]
    fn silent_daemon_times_out() {
        let path = socket_path("silent");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(400));
            drop(stream);
        });
        let mut client = Client::connect(&path).unwrap();
        let started = Instant::now();
        let result = client.call(Operation::Status, Duration::from_millis(100));
        assert!(matches!(result, Err(ClientError::Timeout)));
        assert!(started.elapsed() < Duration::from_millis(350));
        server.join().unwrap();
    }
}
