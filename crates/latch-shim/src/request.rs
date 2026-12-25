//! One short conversation with the daemon that cannot hang the caller.
//!
//! `latch-client` is the usual way to talk to the daemon. It cannot be used
//! here for two reasons: its `connect` blocks when the daemon is stuck and
//! its queue of connections is full, and a call that waits for a phone cannot
//! be given up from another thread. `latch-pty` needs the second one too and
//! uses this module.

use std::io::{BufRead, BufReader, Error, ErrorKind, Result, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use latch_proto::event::{AgentInfo, Capabilities};
use latch_proto::local::{
    ActionInput, GateMode, GateOutcome, Operation, Outcome, Request, Response, LOCAL_PROTOCOL_VERSION,
};
use rustix::net::{connect, socket, AddressFamily, SocketAddrUnix, SocketType};

/// Longest a healthy daemon takes to answer something that needs no person.
pub const PROMPT_ANSWER: Duration = Duration::from_millis(500);

/// A connection to the daemon.
pub struct Connection {
    reader: BufReader<UnixStream>,
    next_id: u64,
}

/// Ends a [`Connection`] from another thread. The daemon withdraws a `gate`
/// whose caller is gone.
#[derive(Debug)]
pub struct Canceller(UnixStream);

impl Canceller {
    /// Closes the connection. A call in progress on it returns an error.
    pub fn cancel(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

impl Connection {
    /// Connects without waiting: when the daemon cannot take the connection
    /// at once, this fails.
    pub fn open(path: &Path) -> Result<Connection> {
        let address = SocketAddrUnix::new(path)?;
        // The flags that would do this in one step do not exist on macOS.
        let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        rustix::io::ioctl_fionbio(&fd, true)?;
        connect(&fd, &address)?;
        rustix::io::ioctl_fionbio(&fd, false)?;
        Ok(Connection { reader: BufReader::new(UnixStream::from(fd)), next_id: 1 })
    }

    /// A handle that can end this connection from another thread.
    pub fn canceller(&self) -> Result<Canceller> {
        self.reader.get_ref().try_clone().map(Canceller)
    }

    /// Sends operations in one write and returns their identifiers.
    pub fn send(&mut self, operations: Vec<Operation>, limit: Duration) -> Result<Vec<String>> {
        let mut text = Vec::new();
        let mut ids = Vec::new();
        for operation in operations {
            let id = self.next_id.to_string();
            self.next_id += 1;
            serde_json::to_writer(&mut text, &Request { id: id.clone(), operation })?;
            text.push(b'\n');
            ids.push(id);
        }
        let mut stream = self.reader.get_ref();
        let deadline = Instant::now() + limit;
        let mut rest = text.as_slice();
        while !rest.is_empty() {
            // The timeout is for one system call, so it is set again for each.
            stream.set_write_timeout(Some(left(deadline)?))?;
            match stream.write(rest) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(written) => rest = &rest[written..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(ids)
    }

    /// Waits for the reply to `id`. Replies to other requests are dropped.
    pub fn receive(&mut self, id: &str, limit: Duration) -> Result<Outcome> {
        let deadline = Instant::now() + limit;
        loop {
            let response = self.receive_any(left(deadline)?)?;
            if response.id == id {
                return Ok(response.outcome);
            }
        }
    }

    /// Sends one operation and waits for its reply.
    pub fn call(&mut self, operation: Operation, limit: Duration) -> Result<Outcome> {
        let ids = self.send(vec![operation], limit)?;
        self.receive(&ids[0], limit)
    }

    /// Asks for a decision and waits up to `wait` for it.
    ///
    /// A greeting goes out in the same write. A daemon that does not answer
    /// that within [`PROMPT_ANSWER`] is stuck, and the caller learns so
    /// without waiting as long as for a person.
    pub fn gate(&mut self, gate: Operation, client: &str, wait: Duration) -> Result<GateOutcome> {
        let hello = Operation::Hello { client: client.to_owned(), local_protocol_version: LOCAL_PROTOCOL_VERSION };
        let ids = self.send(vec![hello, gate], PROMPT_ANSWER)?;
        // The daemon may answer the two in any order, and a gate that policy
        // decides can win. So take whichever line comes first.
        let first = self.receive_any(PROMPT_ANSWER)?;
        let outcome = if first.id == ids[1] { first.outcome } else { self.after_greeting(first, &ids[1], wait)? };
        match outcome {
            Outcome::Gate { outcome } => Ok(outcome),
            Outcome::Error { message, .. } => Err(Error::other(message)),
            _ => Err(Error::new(ErrorKind::InvalidData, "unexpected reply to gate")),
        }
    }

    fn after_greeting(&mut self, greeting: Response, gate_id: &str, wait: Duration) -> Result<Outcome> {
        match greeting.outcome {
            // The daemon answers a little before `wait` ends. The extra time
            // is for that answer to arrive.
            Outcome::Hello { .. } => self.receive(gate_id, wait + PROMPT_ANSWER),
            Outcome::Error { message, .. } => Err(Error::other(message)),
            _ => Err(Error::new(ErrorKind::InvalidData, "unexpected reply to hello")),
        }
    }

    fn receive_any(&mut self, limit: Duration) -> Result<Response> {
        let deadline = Instant::now() + limit;
        let mut line = Vec::new();
        while line.last() != Some(&b'\n') {
            self.reader.get_ref().set_read_timeout(Some(left(deadline)?))?;
            match self.reader.fill_buf() {
                Ok([]) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(chunk) => {
                    let taken = chunk.iter().position(|b| *b == b'\n').map_or(chunk.len(), |at| at + 1);
                    line.extend_from_slice(&chunk[..taken]);
                    self.reader.consume(taken);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(serde_json::from_slice(&line)?)
    }
}

fn left(deadline: Instant) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

/// What a gate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The caller will do what the answer says.
    Decide {
        /// The caller can pass text back to the agent.
        can_steer: bool,
    },
    /// The caller only reports. The action runs whatever the answer is.
    ObserveOnly,
}

/// Builds a `gate`. This is the only place in this crate and in `latch-pty`
/// that does, so that a new field of the operation needs one change.
///
/// Observing is a gate in the protocol's observe-only mode: the daemon
/// scores the command, checks it against policy and logs it, but never sends
/// it to a phone and never waits.
pub fn gate_operation(agent: AgentInfo, action: ActionInput, purpose: Purpose, wait: Duration) -> Operation {
    let (capabilities, mode) = match purpose {
        Purpose::Decide { can_steer } => {
            (Capabilities { can_block: true, can_steer, ..Capabilities::default() }, GateMode::Decide)
        }
        Purpose::ObserveOnly => (Capabilities::default(), GateMode::ObserveOnly),
    };
    Operation::Gate {
        agent,
        action,
        capabilities,
        diff: None,
        max_wait_ms: Some(wait.as_millis() as u64),
        mode,
        withdraw_key: None,
        run: None,
    }
}
