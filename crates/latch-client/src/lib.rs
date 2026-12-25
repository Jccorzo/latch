//! A small blocking client for `latchd`, the workstation daemon.
//!
//! Hooks are short-lived processes that must start fast and must never hang
//! the harness that called them, so this client has no async runtime and
//! puts a deadline on every call.
//!
//! # Transport
//!
//! On Unix the daemon listens on a Unix domain socket, `latchd.sock` in the
//! Latch home. On Windows it listens on a named pipe, and `latchd.sock` is a
//! small text file that holds the pipe's name. Callers pass the same path on
//! both.
//!
//! How the Windows side is kept to one user:
//!
//! - The daemon makes a new random name (`\\.\pipe\latchd-...`) at every
//!   start, and refuses to start if a pipe with that name exists. Daemons with
//!   different homes have different names and different files.
//! - The pipe's access rules let only the current user open it, and it takes
//!   no connections from other computers. These rules do the work of the
//!   check of the peer's user on Unix.
//! - The client checks that the pipe belongs to the current user before it
//!   sends anything, and does not let the other end act in its name. So a
//!   name left in the file by a daemon that crashed is harmless: normally no
//!   such pipe exists and the daemon counts as not running, and a pipe that
//!   another user made under the old name is refused.
//!
//! Not covered, as on Unix: other programs of the same user, and
//! administrators.
//!
//! To verify: when this was written, the Windows side had been run under Wine
//! only, never on Windows.

#[cfg(any(unix, windows))]
mod connection;
pub mod files;
pub mod pipe_file;
#[cfg_attr(not(windows), allow(dead_code))]
mod sddl;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
pub mod windows;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(any(unix, windows))]
use std::time::Instant;

use latch_proto::local::{Operation, Outcome, LOCAL_PROTOCOL_VERSION};

pub use sddl::Access;
#[cfg(unix)]
use unix as transport;
#[cfg(windows)]
use windows as transport;

/// Longest [`Client::connect`] waits for a daemon that is busy. Used on
/// Windows only.
#[cfg(any(unix, windows))]
const CONNECT_LIMIT: Duration = Duration::from_secs(2);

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

/// The directory that holds Latch's state: `$LATCH_HOME`, or `.latch` in the
/// user's home directory.
///
/// The home directory is `$HOME`, and on Windows `%USERPROFILE%`. There
/// `HOME` is only a fallback: Git Bash sets it and other shells do not, so a
/// hook and a daemon that went by it could look in different places.
pub fn latch_home() -> PathBuf {
    home_from(cfg!(windows), |name| std::env::var_os(name))
}

fn home_from(windows: bool, var: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    if let Some(home) = var("LATCH_HOME") {
        return PathBuf::from(home);
    }
    let names = if windows { ["USERPROFILE", "HOME"] } else { ["HOME", "USERPROFILE"] };
    let base = names.into_iter().find_map(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join(".latch")
}

/// Where the daemon listens by default. On Windows this is the file that
/// names the daemon's pipe.
pub fn default_socket_path() -> PathBuf {
    latch_home().join("latchd.sock")
}

/// One connection to the daemon.
///
/// On a system that is neither Unix nor Windows, [`Client::connect`] answers
/// [`ClientError::Unsupported`], so no `Client` exists there.
pub struct Client {
    #[cfg(unix)]
    connection: connection::Connection<std::os::unix::net::UnixStream>,
    #[cfg(windows)]
    connection: connection::Connection<windows::Pipe>,
    /// Keeps the type from being built outside this crate where it has no
    /// other field.
    #[cfg(not(any(unix, windows)))]
    _no_transport: (),
}

impl Client {
    /// Connects to the daemon that listens at `path`: `latchd.sock` in its
    /// home directory.
    pub fn connect(path: &Path) -> Result<Self, ClientError> {
        #[cfg(any(unix, windows))]
        return Self::connect_within(path, CONNECT_LIMIT);
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Err(ClientError::Unsupported)
        }
    }

    #[cfg(any(unix, windows))]
    fn connect_within(path: &Path, limit: Duration) -> Result<Self, ClientError> {
        match transport::connect(path, limit) {
            Ok(stream) => Ok(Client { connection: connection::Connection::new(stream) }),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Err(ClientError::Timeout),
            Err(source) => Err(ClientError::Unreachable { path: path.to_owned(), source }),
        }
    }

    /// Connects and exchanges `hello`. On Windows `wait` covers both; on Unix
    /// it covers the exchange, because connecting has no limit there.
    pub fn connect_and_greet(path: &Path, client_name: &str, wait: Duration) -> Result<Self, ClientError> {
        #[cfg(windows)]
        let (mut client, wait) = {
            let deadline = Instant::now() + wait;
            (Self::connect_within(path, wait.min(CONNECT_LIMIT))?, deadline.saturating_duration_since(Instant::now()))
        };
        #[cfg(not(windows))]
        let mut client = Self::connect(path)?;
        let hello = Operation::Hello { client: client_name.to_owned(), local_protocol_version: LOCAL_PROTOCOL_VERSION };
        match client.call(hello, wait)? {
            Outcome::Hello { .. } => Ok(client),
            Outcome::Error { message, .. } => Err(ClientError::Protocol(message)),
            other => Err(ClientError::Protocol(format!("unexpected reply to hello: {other:?}"))),
        }
    }

    /// Sends one operation and waits up to `wait` for its reply.
    pub fn call(&mut self, operation: Operation, wait: Duration) -> Result<Outcome, ClientError> {
        #[cfg(any(unix, windows))]
        return self.connection.call(operation, Instant::now() + wait);
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (operation, wait);
            Err(ClientError::Unsupported)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(windows: bool, vars: &[(&str, &str)]) -> PathBuf {
        home_from(windows, |name| vars.iter().find(|(n, _)| *n == name).map(|(_, v)| OsString::from(v)))
    }

    #[test]
    fn the_home_directory_follows_the_system() {
        let both = [("HOME", "/h"), ("USERPROFILE", "/u")];
        assert_eq!(home(false, &both), Path::new("/h").join(".latch"));
        assert_eq!(home(true, &both), Path::new("/u").join(".latch"));
        assert_eq!(home(true, &both[..1]), Path::new("/h").join(".latch"));
        assert_eq!(home(false, &both[1..]), Path::new("/u").join(".latch"));
        assert_eq!(home(true, &[("LATCH_HOME", "/l"), both[1]]), Path::new("/l"));
        assert_eq!(home(false, &[]), Path::new("./.latch"));
    }
}

#[cfg(all(test, unix))]
mod socket_tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    use latch_proto::local::{AwayMode, Outcome, Request};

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
