//! Requests and replies over any byte stream: framing, identifiers and
//! deadlines. The same code runs on every system; only the [`Transport`]
//! differs.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use latch_proto::local::{Operation, Outcome, Request, Response};

use crate::ClientError;

/// A connected byte stream whose reads and writes can be given up on.
pub(crate) trait Transport {
    /// Reads what is there, waiting at most `limit` for the first byte.
    /// `Ok(0)` means the daemon closed the connection. When the limit passes,
    /// the error is `TimedOut` or `WouldBlock` and nothing was read.
    fn read(&mut self, buf: &mut [u8], limit: Duration) -> std::io::Result<usize>;

    /// Writes some of `buf`, waiting at most `limit`, and says how much.
    fn write(&mut self, buf: &[u8], limit: Duration) -> std::io::Result<usize>;
}

/// The state of one connection.
pub(crate) struct Connection<T> {
    transport: T,
    /// What arrived and was not used yet. Bytes of a reply that was cut off
    /// by a deadline stay here, so the next call still finds whole lines.
    received: Vec<u8>,
    /// How much of `received` is known to hold no line feed.
    scanned: usize,
    next_id: u64,
}

impl<T: Transport> Connection<T> {
    pub(crate) fn new(transport: T) -> Self {
        Connection { transport, received: Vec::new(), scanned: 0, next_id: 1 }
    }

    /// Sends one operation and waits for its reply until `deadline`.
    pub(crate) fn call(&mut self, operation: Operation, deadline: Instant) -> Result<Outcome, ClientError> {
        let id = self.next_id.to_string();
        self.next_id += 1;
        let mut line = serde_json::to_vec(&Request { id: id.clone(), operation })
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        line.push(b'\n');
        self.send(&line, deadline)?;
        loop {
            let reply = self.next_line(deadline)?;
            let response: Response =
                serde_json::from_slice(&reply).map_err(|e| ClientError::Protocol(e.to_string()))?;
            if response.id == id {
                return Ok(response.outcome);
            }
            // A reply to an earlier request on this connection: skip it.
        }
    }

    fn send(&mut self, mut bytes: &[u8], deadline: Instant) -> Result<(), ClientError> {
        while !bytes.is_empty() {
            match self.transport.write(bytes, remaining(deadline)?) {
                Ok(0) => return Err(ClientError::Io(ErrorKind::WriteZero.into())),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(timeout_or_io(e)),
            }
        }
        Ok(())
    }

    /// The next line, without its line feed. A last line that the daemon did
    /// not end before it closed the connection counts as a line.
    fn next_line(&mut self, deadline: Instant) -> Result<Vec<u8>, ClientError> {
        let mut chunk = [0u8; 8 * 1024];
        loop {
            if let Some(at) = self.received[self.scanned..].iter().position(|b| *b == b'\n') {
                let end = self.scanned + at;
                let mut line: Vec<u8> = self.received.drain(..=end).collect();
                line.pop();
                self.scanned = 0;
                return Ok(line);
            }
            self.scanned = self.received.len();
            match self.transport.read(&mut chunk, remaining(deadline)?) {
                Ok(0) if self.received.is_empty() => return Err(ClientError::Io(ErrorKind::UnexpectedEof.into())),
                Ok(0) => {
                    self.scanned = 0;
                    return Ok(std::mem::take(&mut self.received));
                }
                Ok(n) => self.received.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(timeout_or_io(e)),
            }
        }
    }
}

/// Time left until `deadline`, or [`ClientError::Timeout`]. Never zero.
pub(crate) fn remaining(deadline: Instant) -> Result<Duration, ClientError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(ClientError::Timeout)
    } else {
        Ok(left)
    }
}

fn timeout_or_io(error: std::io::Error) -> ClientError {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => ClientError::Timeout,
        _ => ClientError::Io(error),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// What a scripted stream does on one read.
    enum Step {
        Give(&'static [u8]),
        Fail(ErrorKind),
        /// Gives these bytes after this long.
        Late(Duration, &'static [u8]),
    }

    /// A stream that plays back a script, writes at most 5 bytes at a time
    /// and keeps what was written.
    #[derive(Default)]
    struct Script {
        steps: VecDeque<Step>,
        written: Vec<u8>,
    }

    impl Transport for Script {
        fn read(&mut self, buf: &mut [u8], limit: Duration) -> std::io::Result<usize> {
            let bytes = match self.steps.pop_front() {
                None => return Ok(0),
                Some(Step::Fail(kind)) => return Err(kind.into()),
                Some(Step::Give(bytes)) => bytes,
                Some(Step::Late(after, bytes)) => {
                    std::thread::sleep(after.min(limit));
                    if after > limit {
                        self.steps.push_front(Step::Late(after - limit, bytes));
                        return Err(ErrorKind::TimedOut.into());
                    }
                    bytes
                }
            };
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }

        fn write(&mut self, buf: &[u8], _: Duration) -> std::io::Result<usize> {
            let n = buf.len().min(5);
            self.written.extend_from_slice(&buf[..n]);
            Ok(n)
        }
    }

    fn connection(steps: impl IntoIterator<Item = Step>) -> Connection<Script> {
        Connection::new(Script { steps: steps.into_iter().collect(), written: Vec::new() })
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn a_reply_in_pieces_is_put_together_and_other_replies_are_skipped() {
        let mut c = connection([
            Step::Give(b"{\"id\":\"zz\",\"result\":\"ok\"}\n{\"id\":"),
            Step::Fail(ErrorKind::Interrupted),
            Step::Give(b"\"1\",\"result\":\"gate\",\"outcome\":{\"verdict\":\"allow\",\"decided_by\":\"policy\"}"),
            Step::Give(b"}\n{\"id\":\"2\",\"result\":\"ok\"}\n"),
        ]);
        assert!(matches!(c.call(Operation::Status, soon()).unwrap(), Outcome::Gate { .. }));
        // The second reply was already read; no further read is needed.
        assert_eq!(c.call(Operation::Shutdown, soon()).unwrap(), Outcome::Ok);
        let sent = String::from_utf8(c.transport.written).unwrap();
        assert_eq!(sent, "{\"id\":\"1\",\"op\":\"status\"}\n{\"id\":\"2\",\"op\":\"shutdown\"}\n");
    }

    #[test]
    fn a_reply_cut_off_by_the_deadline_does_not_spoil_the_next_call() {
        let mut c = connection([
            Step::Give(b"{\"id\":\"1\",\"res"),
            Step::Fail(ErrorKind::WouldBlock),
            Step::Give(b"ult\":\"ok\"}\n{\"id\":\"2\",\"result\":\"ok\"}\n"),
        ]);
        assert!(matches!(c.call(Operation::Status, soon()), Err(ClientError::Timeout)));
        assert_eq!(c.call(Operation::Status, soon()).unwrap(), Outcome::Ok);
    }

    #[test]
    fn a_daemon_that_drips_bytes_cannot_stretch_the_deadline() {
        let drip = || Step::Late(Duration::from_millis(40), b"x");
        let mut c = connection(std::iter::repeat_with(drip).take(100));
        let started = Instant::now();
        let result = c.call(Operation::Status, started + Duration::from_millis(150));
        assert!(matches!(result, Err(ClientError::Timeout)));
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    }

    #[test]
    fn a_closed_connection_and_an_unreadable_reply_are_told_apart() {
        let closed = connection([]).call(Operation::Status, soon());
        assert!(matches!(closed, Err(ClientError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof));
        let garbage = connection([Step::Give(b"\xff\n")]).call(Operation::Status, soon());
        assert!(matches!(garbage, Err(ClientError::Protocol(_))));
        let late = connection([]).call(Operation::Status, Instant::now());
        assert!(matches!(late, Err(ClientError::Timeout)));
    }
}
