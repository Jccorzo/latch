//! The local socket: one JSON object per line in, one per line out.
//!
//! Each connection gets a task. Each request on a connection gets a task of
//! its own, so a `gate` that waits for a phone does not hold up a `status`
//! sent after it; answers carry the request's `id` and may come in any
//! order. A panic while handling one request is answered with an `internal`
//! error and touches nothing else.
//!
//! Limits, all of them fixed at start: the number of connections, the number
//! of requests in progress on one connection, and the size of one request
//! line. A line over the limit is read to its end and thrown away.
//!
//! A line that cannot be used, because it is over the limit or cannot be
//! parsed, is answered in one of two ways. A `gate` is answered with the
//! verdict `deny` and a reason for the agent: the daemon cannot judge an
//! action it cannot read, and the agent chooses how large its action is and
//! what its arguments hold. An error would not do: callers treat any error
//! as "no decision", and in a session without permission prompts "no
//! decision" runs the action. Every other request asks for no verdict and
//! is answered with `bad_request`.
//!
//! Which request a line is, is read from its start: callers write `id` and
//! `op` first.
//!
//! Only the user the daemon runs as may connect: the socket file has mode
//! `0600`, its directory `0700`, and the peer's user is checked again on
//! every connection. On Windows the socket is a named pipe whose access rules
//! do this; see `server_windows.rs`.
//!
//! When a caller goes away, the requests it was waiting on are cancelled. A
//! `gate` that is cancelled withdraws its event, so the phones stop showing
//! it. A caller that only closes its sending side still gets its answers.
//!
//! To verify: telling "the peer closed its sending side" from "the peer is
//! gone" relies on the socket reporting a hang-up, which was checked on
//! Linux only.

#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use latch_proto::local::{LocalErrorCode, Outcome, Request, Response};
use serde_json::json;
#[cfg(unix)]
use tokio::io::Interest;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{
    unix::{OwnedReadHalf, OwnedWriteHalf as WriteHalf},
    UnixListener as Listener, UnixStream as Stream,
};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::task::JoinSet;

use crate::engine::Engine;
#[cfg(windows)]
pub(crate) use crate::server_windows::{bind, split, Listener, Stream, WriteHalf};

/// How much of an oversized line is kept to find its `id`.
const PREFIX_BYTES: usize = 256;
/// How long writing one answer may take.
const WRITE_LIMIT: Duration = Duration::from_secs(5);
/// How often a connection that stopped sending is checked for being gone.
const GONE_CHECK: Duration = Duration::from_millis(100);

/// Counts requests in progress, so that stopping can wait for their answers.
#[derive(Default)]
pub(crate) struct InFlight {
    count: AtomicUsize,
    idle: Notify,
}

struct Entered(Arc<InFlight>);

impl Drop for Entered {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl InFlight {
    fn enter(self: &Arc<Self>) -> Entered {
        self.count.fetch_add(1, Ordering::SeqCst);
        Entered(self.clone())
    }

    /// Returns once no request is in progress.
    pub(crate) async fn wait_idle(&self) {
        loop {
            let idle = self.idle.notified();
            tokio::pin!(idle);
            // Listen first, then look, so that a change in between is seen.
            idle.as_mut().enable();
            if self.count.load(Ordering::SeqCst) == 0 {
                return;
            }
            idle.await;
        }
    }
}

/// Creates the socket. A file left at `path` by an earlier daemon is
/// removed: the caller holds the home directory's lock, so no other daemon
/// is using it.
#[cfg(unix)]
pub(crate) fn bind(path: &Path) -> std::io::Result<Listener> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = Listener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(unix)]
fn split(stream: Stream) -> (OwnedReadHalf, WriteHalf) {
    stream.into_split()
}

/// Whether the caller is the user the daemon runs as.
#[cfg(unix)]
fn is_own_user(stream: &Stream, engine: &Engine) -> bool {
    stream.peer_cred().is_ok_and(|peer| peer.uid() == engine.store.owner_uid())
}

/// The pipe's access rules have refused every other user already.
#[cfg(windows)]
fn is_own_user(_: &Stream, _: &Engine) -> bool {
    true
}

/// Accepts connections until `stop` becomes true, then ends every
/// connection.
pub(crate) async fn serve(
    #[cfg_attr(unix, allow(unused_mut))] mut listener: Listener,
    engine: Arc<Engine>,
    in_flight: Arc<InFlight>,
    mut stop: watch::Receiver<bool>,
) {
    let room = Arc::new(Semaphore::new(engine.settings.max_connections));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => match room.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let (engine, in_flight) = (engine.clone(), in_flight.clone());
                        connections.spawn(async move {
                            connection(stream, engine, in_flight).await;
                            drop(permit);
                        });
                    }
                    Err(_) => engine.log.warn("socket.too_many_connections", &[]),
                },
                Err(e) => {
                    engine.log.warn("socket.accept_failed", &[("error", json!(e.to_string()))]);
                    // Out of file descriptors, most likely. Do not spin.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            () = crate::relay::wait_stop(&mut stop) => break,
        }
    }
    // Stop every connection, and wait until each has let go of the engine.
    connections.shutdown().await;
}

/// One line from a caller.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// A whole line, without its newline.
    Full(Vec<u8>),
    /// A line over the limit. Only its first bytes were kept.
    TooLong(Vec<u8>),
    /// The caller will send nothing more.
    Eof,
}

/// Reads lines with a size limit. The memory used is bounded by the limit,
/// whatever the caller sends.
struct LineReader<R> {
    reader: BufReader<R>,
    line: Vec<u8>,
    too_long: bool,
    max: usize,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    fn new(reader: R, max: usize) -> Self {
        LineReader { reader: BufReader::with_capacity(64 * 1024, reader), line: Vec::new(), too_long: false, max }
    }

    async fn next(&mut self) -> std::io::Result<Line> {
        loop {
            let chunk = self.reader.fill_buf().await?;
            if chunk.is_empty() {
                // A last line without a newline still counts.
                if self.line.is_empty() && !self.too_long {
                    return Ok(Line::Eof);
                }
                return Ok(self.take());
            }
            let newline = chunk.iter().position(|b| *b == b'\n');
            let body = newline.unwrap_or(chunk.len());
            if !self.too_long && self.line.len() + body > self.max {
                self.too_long = true;
                self.line.truncate(PREFIX_BYTES);
            }
            let room = if self.too_long { PREFIX_BYTES.saturating_sub(self.line.len()) } else { body };
            self.line.extend_from_slice(&chunk[..body.min(room)]);
            self.reader.consume(newline.map_or(body, |at| at + 1));
            if newline.is_some() {
                return Ok(self.take());
            }
        }
    }

    fn take(&mut self) -> Line {
        let line = std::mem::take(&mut self.line);
        if std::mem::take(&mut self.too_long) {
            Line::TooLong(line)
        } else {
            Line::Full(line)
        }
    }
}

/// What a `gate` is told when its line is over the size limit.
const GATE_TOO_LARGE: &str = "this call is too large for Latch to check. Make it smaller, or ask the user.";

/// The `id` and the `op` of a request line that could not be read as a
/// whole.
#[derive(Debug, Default, PartialEq, Eq)]
struct Head {
    id: Option<String>,
    op: Option<String>,
}

impl Head {
    /// Reads the head from the start of a line: `{"id":"7","op":"gate",...`.
    /// Callers put `id` and `op` first, in either order, as plain strings.
    /// A member that comes later, or is written another way, is not found:
    /// such a caller gets its error without an `id`.
    fn from_prefix(prefix: &[u8]) -> Head {
        let text = String::from_utf8_lossy(prefix);
        let mut head = Head::default();
        let Some(mut rest) = text.trim_start().strip_prefix('{') else { return head };
        for _ in 0..2 {
            let Some((key, value, after)) = plain_member(rest) else { break };
            match key {
                "id" if head.id.is_none() => head.id = Some(value.to_owned()),
                "op" if head.op.is_none() => head.op = Some(value.to_owned()),
                _ => break,
            }
            let Some(next) = after.trim_start().strip_prefix(',') else { break };
            rest = next;
        }
        head
    }

    /// Reads the head from a whole line. The line is tried as JSON first,
    /// so that members in any place are found, then by its start.
    fn from_line(line: &[u8]) -> Head {
        if let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice(line) {
            let text = |key: &str| fields.get(key).and_then(|value| value.as_str()).map(str::to_owned);
            return Head { id: text("id"), op: text("op") };
        }
        Head::from_prefix(&line[..line.len().min(PREFIX_BYTES)])
    }

    fn is_gate(&self) -> bool {
        self.op.as_deref() == Some("gate")
    }
}

/// One `"key":"value"` at the start of `text`, both without escapes and at
/// most 128 bytes long, and what follows it.
fn plain_member(text: &str) -> Option<(&str, &str, &str)> {
    fn plain(text: &str) -> Option<(&str, &str)> {
        let (word, rest) = text.trim_start().strip_prefix('"')?.split_once('"')?;
        (!word.contains('\\') && word.len() <= 128).then_some((word, rest))
    }
    let (key, rest) = plain(text)?;
    let (value, rest) = plain(rest.trim_start().strip_prefix(':')?)?;
    Some((key, value, rest))
}

/// The line of the decision record for a `gate` that could not be read.
/// Nothing is known of who asked and for what.
fn unread_entry() -> crate::record::Entry {
    use latch_proto::local::{DecidedBy, Verdict};
    crate::record::Entry {
        t: latch_proto::ids::unix_ms(),
        verdict: Verdict::Deny,
        decided_by: DecidedBy::Policy,
        how: "unreadable".to_owned(),
        ..crate::record::Entry::unread()
    }
}

/// The answer to a `gate` that could not be read: `deny`, in every mode.
fn unread_gate(reason: String) -> Outcome {
    use latch_proto::local::{DecidedBy, GateOutcome, Verdict};
    Outcome::Gate {
        outcome: GateOutcome { reason: Some(reason), ..GateOutcome::new(Verdict::Deny, DecidedBy::Policy) },
    }
}

fn bad_request(message: impl Into<String>) -> Outcome {
    Outcome::Error { code: LocalErrorCode::BadRequest, message: message.into() }
}

async fn respond(writer: &tokio::sync::Mutex<WriteHalf>, id: String, outcome: Outcome) {
    let mut line = serde_json::to_vec(&Response { id, outcome }).expect("responses serialise");
    line.push(b'\n');
    let mut writer = writer.lock().await;
    // A caller that stopped reading must not hold the task for ever.
    let _ = tokio::time::timeout(WRITE_LIMIT, writer.write_all(&line)).await;
}

/// Whether the caller has closed the connection altogether, not only its
/// sending side.
#[cfg(unix)]
async fn peer_gone(writer: &tokio::sync::Mutex<WriteHalf>) -> bool {
    let writer = writer.lock().await;
    // A caller that is there but not reading is not "writable" either; that
    // is not the same as gone, so do not wait for it.
    match tokio::time::timeout(Duration::from_millis(20), writer.ready(Interest::WRITABLE)).await {
        Ok(Ok(ready)) => ready.is_write_closed(),
        Ok(Err(_)) => true,
        Err(_) => false,
    }
}

/// A pipe has no closing of one side, and this is asked only once reading has
/// ended.
#[cfg(windows)]
async fn peer_gone(_: &tokio::sync::Mutex<WriteHalf>) -> bool {
    true
}

/// Gives every connection a number of its own. A number is never used twice
/// while the daemon runs, so an event is tied to the one connection that
/// raised it.
static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

async fn connection(stream: Stream, engine: Arc<Engine>, in_flight: Arc<InFlight>) {
    if !is_own_user(&stream, &engine) {
        return engine.log.warn("socket.peer_refused", &[]);
    }
    let number = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed);
    let (read, write) = split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(write));
    let max = engine.settings.max_request_bytes;
    let mut lines = LineReader::new(read, max);
    let room = Arc::new(Semaphore::new(engine.settings.max_requests_per_connection));
    let mut requests = JoinSet::new();
    // Pairing attempts started on this connection. They end with it.
    let started_slots = Arc::new(std::sync::Mutex::new(Vec::new()));
    loop {
        let line = match lines.next().await {
            Ok(Line::Eof) | Err(_) => break,
            Ok(Line::TooLong(prefix)) => {
                let head = Head::from_prefix(&prefix);
                let outcome = if head.is_gate() {
                    engine.log.warn("gate.unreadable", &[("why", json!("too large")), ("limit", json!(max))]);
                    unread_gate(GATE_TOO_LARGE.to_owned())
                } else {
                    engine.log.warn("socket.request_too_large", &[("limit", json!(max))]);
                    bad_request(format!("the request is larger than {max} bytes"))
                };
                if head.is_gate() {
                    engine.record(unread_entry()).await;
                }
                respond(&writer, head.id.unwrap_or_default(), outcome).await;
                continue;
            }
            Ok(Line::Full(line)) => line,
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let request: Request = match serde_json::from_slice(&line) {
            Ok(request) => request,
            Err(e) => {
                let head = Head::from_line(&line);
                // The parser's words go back to the caller that sent the
                // line. They are not logged: they can quote the request.
                let outcome = if head.is_gate() {
                    engine.log.warn("gate.unreadable", &[("why", json!("not parsed"))]);
                    unread_gate(format!("Latch cannot read this call ({e}). Change it, or ask the user."))
                } else {
                    bad_request(format!("the request could not be read: {e}"))
                };
                if head.is_gate() {
                    engine.record(unread_entry()).await;
                }
                respond(&writer, head.id.unwrap_or_default(), outcome).await;
                continue;
            }
        };
        drop(line);
        while requests.try_join_next().is_some() {}
        // Waiting here stops reading from a caller that has too many
        // requests in progress.
        let Ok(permit) = room.clone().acquire_owned().await else { break };
        let (engine, writer, entered) = (engine.clone(), writer.clone(), in_flight.enter());
        let started_slots = started_slots.clone();
        requests.spawn(async move {
            let Request { id, operation } = request;
            let handled = std::panic::AssertUnwindSafe(engine.handle(operation, number)).catch_unwind().await;
            let outcome = handled.unwrap_or_else(|_| {
                engine.log.error("request.panicked", &[]);
                Outcome::Error { code: LocalErrorCode::Internal, message: "the daemon failed on this request".into() }
            });
            if let Outcome::PairStarted { slot_id, .. } = &outcome {
                started_slots.lock().unwrap_or_else(|e| e.into_inner()).push(slot_id.clone());
            }
            respond(&writer, id, outcome).await;
            drop((permit, entered));
        });
    }
    // The caller sends nothing more. It may still be waiting for answers.
    while !requests.is_empty() {
        tokio::select! {
            _ = requests.join_next() => {}
            _ = tokio::time::sleep(GONE_CHECK) => {
                if peer_gone(&writer).await {
                    break;
                }
            }
        }
    }
    // Cancel what is still in progress, and drop the pairing attempts this
    // caller started and did not finish: nobody is left to compare codes.
    requests.shutdown().await;
    let slots = std::mem::take(&mut *started_slots.lock().unwrap_or_else(|e| e.into_inner()));
    for slot_id in slots {
        engine.pair_abandon(&slot_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives out its bytes seven at a time, so that lines arrive in pieces.
    struct Drip<'a>(&'a [u8]);

    impl AsyncRead for Drip<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let n = self.0.len().min(7).min(buf.remaining());
            buf.put_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn lines(input: &[u8], max: usize) -> Vec<Line> {
        let mut lines = LineReader::new(Drip(input), max);
        let mut out = Vec::new();
        loop {
            match lines.next().await.unwrap() {
                Line::Eof => return out,
                line => out.push(line),
            }
        }
    }

    fn full(text: &str) -> Line {
        Line::Full(text.as_bytes().to_vec())
    }

    #[tokio::test]
    async fn lines_are_split_at_newlines() {
        assert_eq!(lines(b"", 100).await, []);
        assert_eq!(lines(b"one\ntwo\n\nlast", 100).await, [full("one"), full("two"), full(""), full("last")]);
        assert_eq!(lines(b"exactly ten\n", 11).await, [full("exactly ten")]);
    }

    #[tokio::test]
    async fn a_line_over_the_limit_is_dropped_and_the_next_one_is_read() {
        let long = format!("{{\"id\":\"42\",\"op\":\"gate\",\"pad\":\"{}\"}}", "x".repeat(5000));
        let input = format!("{long}\n{{\"id\":\"43\"}}\n{long}");
        let got = lines(input.as_bytes(), 1000).await;
        assert_eq!(got.len(), 3);
        let Line::TooLong(prefix) = &got[0] else { panic!("{:?}", got[0]) };
        assert_eq!(prefix.len(), PREFIX_BYTES);
        assert_eq!(Head::from_prefix(prefix), Head { id: Some("42".into()), op: Some("gate".into()) });
        assert_eq!(got[1], full("{\"id\":\"43\"}"));
        assert!(matches!(&got[2], Line::TooLong(_)));
    }

    #[test]
    fn the_id_and_the_operation_are_found_only_where_they_are_plain() {
        let head = |id: Option<&str>, op: Option<&str>| Head { id: id.map(str::to_owned), op: op.map(str::to_owned) };
        assert_eq!(Head::from_prefix(br#"{"id":"7","op":"status"#), head(Some("7"), None));
        assert_eq!(Head::from_prefix(br#"{"id":"7","op":"gate","agent":{"#), head(Some("7"), Some("gate")));
        assert_eq!(Head::from_prefix(br#"  { "id" : "abc-1" , "op" : "gate" , "#), head(Some("abc-1"), Some("gate")));
        assert_eq!(Head::from_prefix(br#"{"op":"gate","id":"7","action""#), head(Some("7"), Some("gate")));
        assert!(Head::from_prefix(br#"{"id":"7","op":"gate","#).is_gate());
        // Another member first, an escape, another type, a string that
        // does not end: nothing is guessed.
        assert_eq!(Head::from_prefix(br#"{"agent":{},"id":"7","op":"gate"}"#), head(None, None));
        assert_eq!(Head::from_prefix(br#"{"id":"a\"b","op":"gate""#), head(None, None));
        assert_eq!(Head::from_prefix(br#"{"id":7,"op":"gate"}"#), head(None, None));
        assert_eq!(Head::from_prefix(br#"{"id":"never closed"#), head(None, None));
        assert_eq!(Head::from_prefix(br#"{"id":"7","op":"ga"#), head(Some("7"), None));
        assert_eq!(Head::from_prefix(br#"{"id":"7","id":"8","op":"gate"}"#), head(Some("7"), None));
        assert_eq!(Head::from_prefix(b""), head(None, None));
        assert!(!Head::from_prefix(br#"{"id":"7","op":"gate.more","#).is_gate());
        // A whole line is read as JSON when it is JSON, wherever the
        // members are, and by its start when it is not.
        assert_eq!(Head::from_line(br#"{"agent":{},"op":"gate","id":"7"}"#), head(Some("7"), Some("gate")));
        assert_eq!(
            Head::from_line(br#"{"id":"7","op":"gate","action":{"command":"\ud800"}}"#),
            head(Some("7"), Some("gate"))
        );
        assert_eq!(Head::from_line(b"not json"), head(None, None));
    }

    #[tokio::test]
    async fn waiting_for_idle_returns_when_the_last_request_ends() {
        let in_flight = Arc::new(InFlight::default());
        in_flight.wait_idle().await;
        let first = in_flight.enter();
        let second = in_flight.enter();
        let waiter = tokio::spawn({
            let in_flight = in_flight.clone();
            async move { in_flight.wait_idle().await }
        });
        drop(first);
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(second);
        tokio::time::timeout(Duration::from_secs(5), waiter).await.unwrap().unwrap();
    }
}
