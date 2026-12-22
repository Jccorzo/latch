//! Asking `latchd` from a bridge, with a way to take the question back.
//!
//! A bridge asks about an action while someone else may decide it first: the
//! user answers the editor's own prompt, or the client cancels the call. The
//! question to the daemon must then end, so that the phone stops showing it
//! and the thread that waits for the answer is freed. [`withdraw`] does that.
//!
//! `latch_client::Client` cannot be interrupted while it waits, so the
//! `gate` call here is written directly on the socket, with the request and
//! response types of [`latch_proto::local`]. Reports that need no decision
//! go through `latch_client` as everywhere else.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use latch_client::Client;
use latch_proto::event::AgentInfo;
use latch_proto::local::{GateOutcome, Notice, Operation, Outcome};

use crate::codex::GateRequest;
use crate::failopen::Deadline;

/// Longest wait for the daemon's reply to `hello`.
const HELLO_WAIT: Duration = Duration::from_secs(2);

/// Time kept between the daemon's latest possible answer and the caller's
/// own deadline, for the reply to travel and be written out.
#[cfg(unix)]
const REPLY_MARGIN: Duration = Duration::from_secs(2);

/// Longest reply line read from the daemon.
#[cfg(unix)]
const MAX_REPLY_BYTES: u64 = 1024 * 1024;

/// Why a question got no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AskError {
    /// The question was taken back with [`withdraw`].
    Withdrawn,
    /// The daemon is not running, was too slow, or answered something else.
    Failed(String),
}

/// One question to the daemon that may be taken back from another thread.
#[derive(Debug, Clone, Default)]
pub(crate) struct Question {
    inner: Arc<QuestionInner>,
}

#[derive(Debug, Default)]
struct QuestionInner {
    withdrawn: AtomicBool,
    /// The connection the question is on, while it is waiting.
    #[cfg(unix)]
    stream: std::sync::Mutex<Option<std::os::unix::net::UnixStream>>,
}

impl Question {
    /// A question that has not been asked yet.
    pub(crate) fn new() -> Self {
        Question::default()
    }

    /// True once [`withdraw`] was called for this question.
    pub(crate) fn is_withdrawn(&self) -> bool {
        self.inner.withdrawn.load(Ordering::SeqCst)
    }
}

/// Takes back a question that may still be with the daemon. The thread in
/// [`ask`] returns [`AskError::Withdrawn`] at once.
///
/// This is the one place a bridge withdraws a pending event. Today it closes
/// the connection the `gate` is on: the daemon withdraws the event of a
/// `gate` whose caller went away, so the phone stops showing it. When the
/// local protocol has a `withdraw` operation, it is sent from here.
pub(crate) fn withdraw(question: &Question) {
    question.inner.withdrawn.store(true, Ordering::SeqCst);
    #[cfg(unix)]
    if let Some(stream) = super::lines::lock(&question.inner.stream).take() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}

/// Connects, greets, and asks the daemon about one action. The daemon is
/// told to answer before `deadline`.
#[cfg(unix)]
pub(crate) fn ask(
    socket: &Path,
    client_name: &str,
    request: GateRequest,
    deadline: Deadline,
    question: &Question,
) -> Result<GateOutcome, AskError> {
    let result = ask_on_socket(socket, client_name, request, deadline, question);
    // The connection is closed when this returns. Nothing is left to shut down.
    super::lines::lock(&question.inner.stream).take();
    match result {
        Err(_) if question.is_withdrawn() => Err(AskError::Withdrawn),
        Err(problem) => Err(AskError::Failed(problem)),
        Ok(outcome) => Ok(outcome),
    }
}

/// Asks the daemon about one action. Local sockets are not supported on this
/// system yet, so there is never an answer.
#[cfg(not(unix))]
pub(crate) fn ask(
    _socket: &Path,
    _client_name: &str,
    _request: GateRequest,
    _deadline: Deadline,
    question: &Question,
) -> Result<GateOutcome, AskError> {
    if question.is_withdrawn() {
        return Err(AskError::Withdrawn);
    }
    Err(AskError::Failed(latch_client::ClientError::Unsupported.to_string()))
}

#[cfg(unix)]
fn ask_on_socket(
    socket: &Path,
    client_name: &str,
    request: GateRequest,
    deadline: Deadline,
    question: &Question,
) -> Result<GateOutcome, String> {
    use std::io::BufReader;
    use std::os::unix::net::UnixStream;

    use latch_proto::local::LOCAL_PROTOCOL_VERSION;

    if question.is_withdrawn() {
        return Err("withdrawn before it was asked".into());
    }
    // Connect first: when the daemon is not running, which is the common
    // failure, nothing else is done.
    let stream =
        UnixStream::connect(socket).map_err(|e| format!("latchd is not reachable at {}: {e}", socket.display()))?;
    let handle = stream.try_clone().map_err(|e| format!("connection to latchd failed: {e}"))?;
    *super::lines::lock(&question.inner.stream) = Some(handle);
    if question.is_withdrawn() {
        // `withdraw` ran between the first check and storing the handle.
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return Err("withdrawn while connecting".into());
    }
    let reader = BufReader::new(stream.try_clone().map_err(|e| format!("connection to latchd failed: {e}"))?);
    let mut connection = Connection { reader, writer: stream, next_id: 1 };

    let hello = Operation::Hello { client: client_name.to_owned(), local_protocol_version: LOCAL_PROTOCOL_VERSION };
    match connection.call(hello, HELLO_WAIT.min(deadline.remaining()))? {
        Outcome::Hello { .. } => {}
        Outcome::Error { message, .. } => return Err(format!("latchd refused the greeting: {message}")),
        _ => return Err("latchd sent a reply of the wrong kind".into()),
    }
    let left = deadline.remaining();
    let max_wait = left.saturating_sub(REPLY_MARGIN.min(left / 4));
    if max_wait.is_zero() {
        return Err("no time left to ask latchd".into());
    }
    let operation = Operation::Gate {
        agent: request.agent,
        action: request.action,
        capabilities: request.capabilities,
        diff: request.diff,
        max_wait_ms: Some(max_wait.as_millis() as u64),
    };
    match connection.call(operation, left)? {
        Outcome::Gate { outcome } => Ok(outcome),
        Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
        _ => Err("latchd sent a reply of the wrong kind".into()),
    }
}

#[cfg(unix)]
struct Connection {
    reader: std::io::BufReader<std::os::unix::net::UnixStream>,
    writer: std::os::unix::net::UnixStream,
    next_id: u64,
}

#[cfg(unix)]
impl Connection {
    /// Sends one operation and waits up to `wait` for its reply. The same
    /// exchange as `latch_client::Client::call`.
    fn call(&mut self, operation: Operation, wait: Duration) -> Result<Outcome, String> {
        use std::io::{BufRead, Read, Write};
        use std::time::Instant;

        use latch_proto::local::{Request, Response};

        const TIMED_OUT: &str = "latchd did not answer in time";
        let failed = |error: std::io::Error| match error.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => TIMED_OUT.to_owned(),
            _ => format!("connection to latchd failed: {error}"),
        };
        let end = Instant::now() + wait;
        let remaining = || {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                Err(TIMED_OUT.to_owned())
            } else {
                Ok(left)
            }
        };
        let id = self.next_id.to_string();
        self.next_id += 1;
        let mut line = serde_json::to_string(&Request { id: id.clone(), operation }).map_err(|e| e.to_string())?;
        line.push('\n');
        // Setting a timeout can fail on a socket the daemon already closed.
        // The write or read that follows reports that properly.
        let _ = self.writer.set_write_timeout(Some(remaining()?));
        self.writer.write_all(line.as_bytes()).map_err(failed)?;
        loop {
            let _ = self.reader.get_ref().set_read_timeout(Some(remaining()?));
            let mut reply = String::new();
            let read = (&mut self.reader).take(MAX_REPLY_BYTES).read_line(&mut reply).map_err(failed)?;
            if read == 0 {
                return Err("latchd closed the connection".into());
            }
            let response: Response = serde_json::from_str(reply.trim_end())
                .map_err(|e| format!("latchd sent a reply that could not be read: {e}"))?;
            if response.id == id {
                return Ok(response.outcome);
            }
            // A reply to an earlier request on this connection: skip it.
        }
    }
}

/// Connects, greets, and reports something that needs no decision.
pub(crate) fn tell(
    socket: &Path,
    client_name: &str,
    agent: AgentInfo,
    notice: Notice,
    deadline: Deadline,
) -> Result<(), String> {
    let mut client = Client::connect_and_greet(socket, client_name, HELLO_WAIT.min(deadline.remaining()))
        .map_err(|e| e.to_string())?;
    match client.call(Operation::Notify { agent, notice }, deadline.remaining()).map_err(|e| e.to_string())? {
        Outcome::Ok => Ok(()),
        Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
        _ => Err("latchd sent a reply of the wrong kind".into()),
    }
}

/// Longest text sent in a notice, in characters. The daemon may cut further.
pub(crate) const MAX_NOTICE_CHARS: usize = 2000;

/// Cuts text to [`MAX_NOTICE_CHARS`] characters.
pub(crate) fn shorten(text: &str) -> String {
    match text.char_indices().nth(MAX_NOTICE_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// A name from the other side made safe for the log and for use as an
/// identifier: letters, digits, `_`, `-`, `.`, `:` and `/` only, and at most
/// 64 characters. Tool, method and program names fit; anything else is not
/// worth writing down.
pub(crate) fn label(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "_-.:/".contains(*c)).take(64).collect();
    if cleaned.is_empty() {
        "(unnamed)".to_owned()
    } else {
        cleaned
    }
}

/// The verdict as a word for the log.
pub(crate) fn verdict_word(outcome: &GateOutcome) -> &'static str {
    match outcome.verdict {
        latch_proto::local::Verdict::Allow => "allow",
        latch_proto::local::Verdict::Deny => "deny",
        latch_proto::local::Verdict::Ask => "ask",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        let cut = shorten(&"é".repeat(MAX_NOTICE_CHARS + 10));
        assert_eq!(cut.chars().count(), MAX_NOTICE_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert_eq!(shorten("short"), "short");
    }

    #[test]
    fn labels_keep_only_safe_characters() {
        assert_eq!(label("session/request_permission"), "session/request_permission");
        assert_eq!(label("Bash; rm -rf /\n"), "Bashrm-rf/");
        assert_eq!(label("\n"), "(unnamed)");
        assert_eq!(label(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn a_question_withdrawn_before_it_is_asked_is_never_sent() {
        let question = Question::new();
        assert!(!question.is_withdrawn());
        withdraw(&question);
        assert!(question.is_withdrawn());
        let request = GateRequest {
            agent: AgentInfo {
                adapter: "A4".into(),
                harness: "test".into(),
                version: None,
                session_id: "s".into(),
                repo_name: None,
                worktree: None,
                launched_by: None,
                bypass_mode: false,
            },
            action: latch_proto::local::ActionInput { tool: "t".into(), command: None, args: None, cwd: None },
            capabilities: Default::default(),
            diff: None,
        };
        let deadline = Deadline::after(std::time::Instant::now(), Duration::from_secs(5));
        let answer = ask(Path::new("/nonexistent/latchd.sock"), "test", request, deadline, &question);
        assert_eq!(answer, Err(AskError::Withdrawn));
    }
}
