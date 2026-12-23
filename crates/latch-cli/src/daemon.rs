//! The connection to `latchd`, with errors a person can act on.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latch_adapters::failopen::{run_with_deadline, Guarded};
use latch_client::{default_socket_path, Client, ClientError};
use latch_proto::local::{DaemonStatus, LocalErrorCode, Operation, Outcome, LOCAL_PROTOCOL_VERSION};

use crate::ui::{safe_short, wire_name, Failure};

/// The name this program gives in `hello`.
const CLIENT_NAME: &str = concat!("latch-cli/", env!("CARGO_PKG_VERSION"));

/// Longest wait for a connection and for the greeting.
const HELLO_WAIT: Duration = Duration::from_secs(2);

/// Longest wait for an answer the daemon can give by itself.
pub const LOCAL_WAIT: Duration = Duration::from_secs(5);

/// Longest wait for an answer that may need the relay.
pub const RELAY_WAIT: Duration = Duration::from_secs(15);

/// A connection that has been greeted.
pub struct Daemon {
    client: Client,
    pub version: String,
}

impl Daemon {
    pub fn connect() -> Result<Self, Failure> {
        Self::connect_to(&default_socket_path())
    }

    pub fn connect_to(path: &Path) -> Result<Self, Failure> {
        // Connecting has no time limit of its own, and it waits when the
        // daemon has stopped accepting.
        let target = path.to_owned();
        let connected = match run_with_deadline(HELLO_WAIT, move || Client::connect(&target)) {
            Guarded::Done(result) => result,
            Guarded::TimedOut => Err(ClientError::Timeout),
            Guarded::Failed(problem) => return Err(Failure::new("internal", problem)),
        };
        let mut client = connected.map_err(|error| describe(error, HELLO_WAIT))?;
        let hello = Operation::Hello { client: CLIENT_NAME.to_owned(), local_protocol_version: LOCAL_PROTOCOL_VERSION };
        match client.call(hello, HELLO_WAIT).map_err(|error| describe(error, HELLO_WAIT))? {
            Outcome::Hello { daemon_version, local_protocol_version }
                if local_protocol_version == LOCAL_PROTOCOL_VERSION =>
            {
                Ok(Daemon { client, version: daemon_version })
            }
            Outcome::Hello { daemon_version, local_protocol_version } => Err(version_mismatch(&format!(
                "latchd {} speaks version {local_protocol_version}",
                safe_short(&daemon_version, 40)
            ))),
            Outcome::Error { code: LocalErrorCode::UnsupportedVersion, message } => {
                Err(version_mismatch(&format!("latchd says: {}", safe_short(&message, 200))))
            }
            Outcome::Error { code, message } => Err(refused(code, &message)),
            _ => Err(unexpected("hello")),
        }
    }

    /// Sends one operation. An `error` answer becomes a [`Failure`] whose code
    /// is the name of the daemon's error code.
    pub fn call(&mut self, operation: Operation, wait: Duration) -> Result<Outcome, Failure> {
        match self.client.call(operation, wait).map_err(|error| describe(error, wait))? {
            Outcome::Error { code, message } => Err(refused(code, &message)),
            outcome => Ok(outcome),
        }
    }

    /// Sends an operation whose answer is `ok`.
    pub fn call_ok(&mut self, operation: Operation, wait: Duration) -> Result<(), Failure> {
        match self.call(operation, wait)? {
            Outcome::Ok => Ok(()),
            _ => Err(unexpected("the request")),
        }
    }

    pub fn status(&mut self) -> Result<DaemonStatus, Failure> {
        match self.call(Operation::Status, LOCAL_WAIT)? {
            Outcome::Status { status } => Ok(*status),
            _ => Err(unexpected("status")),
        }
    }
}

/// The daemon answered with something that does not belong to the request.
pub fn unexpected(request: &str) -> Failure {
    Failure::new("bad_reply", format!("the daemon gave an answer that does not fit {request}"))
        .hint("Check that latch and latchd are the same version.")
}

fn version_mismatch(detail: &str) -> Failure {
    Failure::new(
        "unsupported_version",
        format!("latch and latchd do not match: this latch speaks local protocol version {LOCAL_PROTOCOL_VERSION}; {detail}"),
    )
    .hint("Update both to the same version, then restart latchd.")
}

fn refused(code: LocalErrorCode, message: &str) -> Failure {
    let failure = Failure::new(wire_name(&code), safe_short(message, 500));
    match code {
        // The daemon's words for a relay that was never set. The network
        // is not what to check then.
        LocalErrorCode::RelayUnavailable if failure.message.contains("no relay is configured") => {
            failure.hint("Set `relay` in daemon.toml, or start `latchd --relay URL`. Then try again.")
        }
        LocalErrorCode::RelayUnavailable => failure.hint("Check the network connection, then try again."),
        LocalErrorCode::PairingRefused => failure.hint("No device was paired. Run `latch pair` again."),
        LocalErrorCode::Internal => failure.hint("Run `latch doctor`, and look at the daemon's output."),
        _ => failure,
    }
}

fn describe(error: ClientError, wait: Duration) -> Failure {
    use std::io::ErrorKind;
    match error {
        ClientError::Unreachable { source, .. }
            if matches!(source.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) =>
        {
            Failure::new("daemon_not_running", "the daemon is not running").hint("Start it with `latchd`.")
        }
        ClientError::Unreachable { path, source } => {
            Failure::new("daemon_unreachable", format!("cannot connect to {}: {source}", path.display()))
                .hint("Run `latch doctor` to find out why.")
        }
        ClientError::Timeout => {
            Failure::new("daemon_timeout", format!("the daemon did not answer within {} seconds", wait.as_secs()))
                .hint("Try again. If it keeps happening, restart latchd.")
        }
        ClientError::Io(source) if source.kind() == ErrorKind::UnexpectedEof => {
            Failure::new("connection_lost", "the daemon closed the connection without an answer")
                .hint("Check that latchd is still running, then try again.")
        }
        ClientError::Io(source) => {
            Failure::new("connection_lost", format!("the connection to the daemon failed: {source}"))
        }
        // The detail can quote the reply, and a reply can hold a pairing link.
        ClientError::Protocol(_) => Failure::new("bad_reply", "the daemon's answer could not be read")
            .hint("Check that latch and latchd are the same version."),
        ClientError::Unsupported => Failure::new("unsupported_platform", "Latch is not supported on this platform yet"),
    }
}

/// How long until a time the daemon gave. Zero when it has passed.
/// How long ago a time was. Zero for a time that is still to come.
pub fn since_then(unix_ms: u64) -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    now.saturating_sub(Duration::from_millis(unix_ms))
}

pub fn until(unix_ms: u64) -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    Duration::from_millis(unix_ms).saturating_sub(now)
}
