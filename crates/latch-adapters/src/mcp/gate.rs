//! The body of `latch mcp-gate`: a pass-through between an MCP client and
//! one MCP server on standard input and output, that asks `latchd` before
//! a tool call reaches the server.
//!
//! ```text
//! client  <-- lines of JSON -->  gate  <-- lines of JSON -->  server
//! ```
//!
//! Rules the gate keeps:
//!
//! - Every line except a `tools/call` request is passed on as the bytes
//!   that were read, in the order they were read. That includes methods
//!   the gate does not know.
//! - A `tools/call` request waits for the daemon on its own thread. Other
//!   traffic, in both directions, goes on while it waits, so answers can
//!   come back in any order.
//! - `allow` sends the request on, as the bytes that were read, or with
//!   changed arguments when the approval carries them. `deny` answers the
//!   client with a tool result that is marked as an error and carries the
//!   reason. `ask`, no daemon, an error or the deadline send the request
//!   on, unless [`GateEnv::fail_closed`] is set.
//! - A `tools/call` that is one whole JSON object and that the parser
//!   refuses for what its arguments hold is answered like a denied call.
//! - A `notifications/cancelled` for a call that is waiting ends the wait:
//!   the question is withdrawn, the call is never sent, no response is
//!   written, and the server never hears of either message.
//! - Memory is bounded: lines longer than [`GateEnv::max_inspect_bytes`]
//!   are not kept, and at most [`GateEnv::max_pending_calls`] calls wait.
//!   A `tools/call` that long is answered like a denied call, with or
//!   without [`GateEnv::fail_closed`]: nobody judged it, and the agent
//!   chooses how large its calls are. Any other message that long is
//!   passed on unread.
//! - When the server closes, the gate ends. When the client closes, the
//!   server's input is closed, waiting calls are dropped, and what the
//!   server still writes is passed on until it closes too or
//!   [`GateEnv::drain_grace`] has passed.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{BufReader, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::IgnoredAny;
use serde::Deserialize;

use super::call::{with_arguments, Decision, Listing, Peers, ToolCall, TOO_MANY};
use super::protocol::{
    implementation_name, refused_result, CancelledParams, ListToolsResult, ToolAnnotations, CANCELLED, INITIALIZE,
    INVALID_PARAMS, INVALID_REQUEST, META_SERVER_INFO, SERVER_DISCOVER, TOOLS_CALL, TOOLS_LIST,
};
use crate::bridge::child::run_child;
use crate::bridge::daemon::{ask, withdraw, AskError, Question};
use crate::bridge::lines::{
    close, discard_long_line, lock, pass_long_line, read_frame, skim_long_line, write_line, writer, Frame, Writer,
};
use crate::bridge::rpc::{error_line, params_of, result_line, result_of, Head, Id};
use crate::daemon::{label, shorten, verdict_word, GateRequest};
use crate::failopen::{panic_message, Deadline};
use crate::hookkit::{TOO_LARGE_REASON, UNREADABLE_REASON};
use crate::hooklog::{default_log_path, HookLog};
use crate::repo::repo_info;
use crate::skim::Skimmer;

/// The name this adapter gives in `hello`.
pub const CLIENT_NAME: &str = concat!("latch-mcp-gate/", env!("CARGO_PKG_VERSION"));

/// Exit code of [`run_mcp_gate`] when the server could not be started.
pub const EXIT_NOT_STARTED: i32 = crate::bridge::child::EXIT_NOT_STARTED;

/// Tools whose hints are remembered from `tools/list`.
const MAX_REMEMBERED_TOOLS: usize = 4096;

/// Longest tool name remembered, in bytes.
const MAX_TOOL_NAME_BYTES: usize = 256;

/// Requests from the client whose response the gate waits to look at.
const MAX_TRACKED_REQUESTS: usize = 1024;

/// Lines that are not JSON-RPC messages are logged this many times.
const MAX_ODD_LINE_WARNINGS: u32 = 5;

/// JSON-RPC error code: the message is not JSON.
const PARSE_ERROR: i64 = -32700;

/// Where the gate finds the daemon and what its limits are. Build one with
/// [`GateEnv::for_home`] or [`GateEnv::from_process`], then change fields.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GateEnv {
    /// The daemon's socket.
    pub socket_path: PathBuf,
    /// The diagnostics log. `None` turns logging off.
    pub log_path: Option<PathBuf>,
    /// Longest a tool call waits for a decision. After it the call is
    /// treated as having no decision.
    pub gate_deadline: Duration,
    /// Lines longer than this are not looked at. From the client they are
    /// passed on, or thrown away under [`GateEnv::fail_closed`]. From the
    /// server they are always passed on.
    pub max_inspect_bytes: usize,
    /// Most tool calls waiting for a decision at once. Further ones are
    /// treated as having no decision.
    pub max_pending_calls: usize,
    /// After the client closed: how long the server's remaining output is
    /// still passed on.
    pub drain_grace: Duration,
    /// How long [`run_mcp_gate`] waits for the server to exit by itself
    /// before stopping it.
    pub child_grace: Duration,
    /// The `--fail-closed` switch. When false (the default), a call with no
    /// decision is sent to the server, so that Latch being absent never
    /// breaks the user's tools. When true, only a call the daemon answered
    /// `allow` for is sent, and client messages the gate cannot read are
    /// refused.
    pub fail_closed: bool,
    /// The server's name, as it appears in tool names
    /// (`mcp__<server>__<tool>`). When `None`, the name the server gives
    /// about itself is used, and `unknown` before that. Policy rules that
    /// name the server should not depend on what the server says, so the
    /// command line should always set this.
    pub server_name: Option<String>,
    /// The MCP client's name for events. When `None`, the name the client
    /// gives about itself is used, and `mcp` before that.
    pub harness: Option<String>,
    /// The directory the gate runs in, for the repository shown with an
    /// event. `None` leaves it out.
    pub cwd: Option<PathBuf>,
    /// The session id reported in events. When `None`, one is made up for
    /// this run.
    pub session_id: Option<String>,
}

impl GateEnv {
    /// Settings for a given Latch home directory, with the default limits.
    pub fn for_home(latch_home: &Path) -> Self {
        GateEnv {
            socket_path: latch_home.join("latchd.sock"),
            log_path: Some(default_log_path(latch_home)),
            gate_deadline: Duration::from_secs(600),
            max_inspect_bytes: 4 * 1024 * 1024,
            max_pending_calls: 32,
            drain_grace: Duration::from_secs(5),
            child_grace: Duration::from_secs(10),
            fail_closed: false,
            server_name: None,
            harness: None,
            cwd: None,
            session_id: None,
        }
    }

    /// Settings for this process: `$LATCH_HOME` or `~/.latch`, and the
    /// current directory.
    pub fn from_process() -> Self {
        let mut env = Self::for_home(&latch_client::latch_home());
        env.cwd = std::env::current_dir().ok();
        env
    }
}

/// Why the gate ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateEnd {
    /// The client closed its side, or could not be written to.
    ClientClosed,
    /// The server closed its side, or could not be written to.
    ServerClosed,
    /// Reading from the client failed.
    ClientFailed(String),
    /// Reading from the server failed.
    ServerFailed(String),
}

/// Runs the gate until the server closes, or the client closed and the
/// server's remaining output was passed on.
///
/// `from_client` and `to_client` are the MCP client's side (normally this
/// process's standard input and output). `from_server` and `to_server` are
/// the server's standard output and input.
///
/// Both writers are closed before this returns, and every question still
/// with the daemon is withdrawn. The thread that reads the side that is
/// still open may stay blocked in its read; the caller should end the
/// process, or close that side, after this returns.
pub fn run_gate<CR, CW, SR, SW>(
    from_client: CR,
    to_client: CW,
    from_server: SR,
    to_server: SW,
    env: &GateEnv,
) -> GateEnd
where
    CR: Read + Send + 'static,
    CW: Write + Send + 'static,
    SR: Read + Send + 'static,
    SW: Write + Send + 'static,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, "mcp-gate"),
        None => HookLog::disabled(),
    };
    let repo = env.cwd.as_deref().filter(|dir| dir.is_absolute()).map(repo_info).unwrap_or_default();
    let peers = Peers {
        server: env.server_name.clone(),
        harness: env.harness.as_deref().map(label),
        harness_version: None,
        session_id: env.session_id.clone().unwrap_or_else(new_session_id),
        cwd: env.cwd.as_deref().map(|dir| dir.to_string_lossy().into_owned()),
        repo_name: repo.repo_name.clone(),
        worktree: repo.worktree_label(),
    };
    let shared = Arc::new(Shared {
        to_client: writer(to_client),
        to_server: writer(to_server),
        calls: Mutex::new(HashMap::new()),
        known: Mutex::new(Known { peers, ..Known::default() }),
        env: env.clone(),
        log,
    });
    let (ended, wait) = mpsc::channel();

    let (for_client, client_ended) = (Arc::clone(&shared), ended.clone());
    let client_pump = std::thread::Builder::new().name("latch-mcp-client".into()).spawn(move || {
        let _ = client_ended.send(pump_client(&for_client, from_client));
    });
    let (for_server, server_ended) = (Arc::clone(&shared), ended);
    let server_pump = std::thread::Builder::new().name("latch-mcp-server".into()).spawn(move || {
        let _ = server_ended.send(pump_server(&for_server, from_server));
    });
    let end = match (client_pump, server_pump) {
        (Ok(_), Ok(_)) => wait.recv().unwrap_or(GateEnd::ServerFailed("the gate threads ended".into())),
        (Err(error), _) | (_, Err(error)) => GateEnd::ServerFailed(format!("could not start a thread: {error}")),
    };
    // Nobody is left to use a decision: either the caller or the server is
    // gone. Closing the server's input is what tells it to finish.
    let waiting: Vec<Question> = lock(&shared.calls).drain().map(|(_, question)| question).collect();
    close(&shared.to_server);
    for question in &waiting {
        withdraw(question);
    }
    if matches!(end, GateEnd::ClientClosed | GateEnd::ClientFailed(_)) {
        // The server may still be writing answers to what it was sent.
        let _ = wait.recv_timeout(env.drain_grace);
    }
    close(&shared.to_client);
    shared.log.info(&format!("ended: {end:?}"));
    end
}

/// Starts `command` (an MCP server that speaks on standard input and
/// output) and runs the gate between the given client streams and it.
/// Returns the exit code for the `latch mcp-gate` process: the server's
/// own exit code when it has one, [`EXIT_NOT_STARTED`] when it could not
/// be started, 1 otherwise.
///
/// The server's standard error is passed through untouched. Nothing but
/// protocol lines is written to `to_client`.
pub fn run_mcp_gate<R, W>(from_client: R, to_client: W, command: &[OsString], env: &GateEnv) -> i32
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, "mcp-gate"),
        None => HookLog::disabled(),
    };
    run_child(command, &log, env.child_grace, |server_out, server_in| {
        run_gate(from_client, to_client, server_out, server_in, env);
    })
}

/// An id for one run of the gate. It only has to tell runs apart.
fn new_session_id() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_millis()).unwrap_or_default();
    format!("mcp-{}-{now:x}", std::process::id())
}

struct Shared {
    to_client: Writer,
    to_server: Writer,
    /// Calls that wait for a decision. The thread that reads from the
    /// server never takes this lock, so a slow decision cannot hold back
    /// the server's output.
    calls: Mutex<HashMap<Id, Question>>,
    known: Mutex<Known>,
    env: GateEnv,
    log: HookLog,
}

/// What the gate learned from the traffic.
#[derive(Default)]
struct Known {
    peers: Peers,
    /// Requests from the client whose response is looked at.
    tracked: HashMap<Id, Tracked>,
    /// The tools of the server's last list, with the hints it gave.
    tools: HashMap<String, Option<ToolAnnotations>>,
    /// True once a list result has passed.
    list_seen: bool,
}

/// A request from the client whose response is looked at.
enum Tracked {
    /// `initialize` or `server/discover`: the response may name the server.
    Describe,
    /// `tools/list`. `first_page` is false when the request has a cursor.
    List { first_page: bool },
}

// ---------------------------------------------------------------------------
// Client to server
// ---------------------------------------------------------------------------

fn pump_client<R: Read>(shared: &Arc<Shared>, from_client: R) -> GateEnd {
    let mut reader = BufReader::new(from_client);
    let mut line = Vec::new();
    let mut odd_lines = 0;
    loop {
        match read_frame(&mut reader, shared.env.max_inspect_bytes, &mut line) {
            Ok(Frame::End) => return GateEnd::ClientClosed,
            Ok(Frame::Line) => {
                let step = catch_unwind(AssertUnwindSafe(|| inspect_client_line(shared, &line, &mut odd_lines)))
                    .unwrap_or_else(|payload| {
                        let problem = panic_message(payload.as_ref());
                        shared.log.error(&format!("a line was not looked at: panic: {problem}"));
                        if shared.env.fail_closed {
                            Step::Answer(error_line(
                                None,
                                INVALID_REQUEST,
                                "latch mcp-gate could not read this message",
                            ))
                        } else {
                            Step::Pass
                        }
                    });
                match step {
                    Step::Pass => {
                        if !write_line(&shared.to_server, &line) {
                            return GateEnd::ServerClosed;
                        }
                    }
                    Step::Taken => {}
                    Step::Answer(answer) => {
                        if !write_line(&shared.to_client, &answer) {
                            return GateEnd::ClientClosed;
                        }
                    }
                }
            }
            Ok(Frame::TooLong) if shared.env.fail_closed => {
                shared.log.warn("a line from the client was too long to look at and was refused (--fail-closed)");
                if let Err(error) = discard_long_line(&mut reader, &line) {
                    return GateEnd::ClientFailed(error.to_string());
                }
                let answer = error_line(None, INVALID_REQUEST, "the message is longer than latch mcp-gate accepts");
                if !write_line(&shared.to_client, &answer) {
                    return GateEnd::ClientClosed;
                }
            }
            Ok(Frame::TooLong) => {
                // What the start of the line says it is. A message that is
                // plainly not a tool call is passed on unread, as before.
                let mut skimmer = Skimmer::new();
                skimmer.feed(&line);
                let start = skimmer.skim();
                let method = start.fields.get("method").and_then(serde_json::Value::as_str);
                let is_response = start.fields.contains_key("result") || start.fields.contains_key("error");
                if method.is_some_and(|method| method != TOOLS_CALL) || (method.is_none() && is_response) {
                    shared.log.warn("a line from the client was too long to look at and was passed on");
                    if !pass_long_line(&mut reader, &line, &shared.to_server) {
                        return GateEnd::ServerClosed;
                    }
                    continue;
                }
                // A tool call, or a line that does not say what it is in
                // the part that can be looked at. A call that cannot be
                // judged is not run: the agent chooses how large it is.
                if let Err(error) = skim_long_line(&mut reader, &line, &mut skimmer) {
                    return GateEnd::ClientFailed(error.to_string());
                }
                let whole = skimmer.skim();
                let id = whole.fields.get("id").and_then(Id::from_value);
                let is_call = whole.fields.get("method").and_then(serde_json::Value::as_str) == Some(TOOLS_CALL);
                let answer = match (is_call, id) {
                    (true, Some(id)) => {
                        shared.log.warn("tools/call: denied: the call is too long to look at");
                        let text =
                            crate::claude::deny_reason(latch_proto::local::DecidedBy::Policy, Some(TOO_LARGE_REASON));
                        result_line(&id, &refused_result(&text, false))
                    }
                    (true, None) => {
                        shared.log.warn("a tools/call notification too long to look at was dropped");
                        continue;
                    }
                    (false, id) => {
                        shared.log.warn("a line from the client was too long to say what it is and was refused");
                        error_line(id.as_ref(), INVALID_REQUEST, "the message is longer than latch mcp-gate accepts")
                    }
                };
                if !write_line(&shared.to_client, &answer) {
                    return GateEnd::ClientClosed;
                }
            }
            Err(error) => return GateEnd::ClientFailed(error.to_string()),
        }
    }
}

/// What to do with a line from the client.
enum Step {
    /// Send it to the server.
    Pass,
    /// Nothing: it is dealt with, now or later.
    Taken,
    /// Do not send it. Write this line to the client.
    Answer(Vec<u8>),
}

fn inspect_client_line(shared: &Arc<Shared>, line: &[u8], odd_lines: &mut u32) -> Step {
    let fail_closed = shared.env.fail_closed;
    match Head::parse(line) {
        Some(Head::Request { id, method }) => {
            // A new request under an id that was kept track of before: what
            // was remembered belongs to the old request, and the answer to
            // this one must not be read as an answer to that.
            lock(&shared.known).tracked.remove(&id);
            match method.as_str() {
                TOOLS_CALL => take_call(shared, id, line),
                INITIALIZE => {
                    let params = params_of(line);
                    let mut known = lock(&shared.known);
                    if known.peers.harness.is_none() {
                        known.peers.harness =
                            implementation_name(params.as_ref(), "clientInfo").map(|name| label(&name));
                        let version =
                            params.as_ref().and_then(|params| params.get("clientInfo")?.get("version")?.as_str());
                        known.peers.harness_version = version.map(shorten);
                    }
                    track(&mut known, id, Tracked::Describe);
                    Step::Pass
                }
                SERVER_DISCOVER => {
                    track(&mut lock(&shared.known), id, Tracked::Describe);
                    Step::Pass
                }
                TOOLS_LIST => {
                    let cursor = params_of(line).and_then(|params| params.get("cursor").cloned());
                    let first_page = cursor.is_none_or(|cursor| cursor.is_null());
                    track(&mut lock(&shared.known), id, Tracked::List { first_page });
                    Step::Pass
                }
                _ => Step::Pass,
            }
        }
        Some(Head::Notification { method }) if method == CANCELLED => {
            let id = params_of(line)
                .and_then(|params| CancelledParams::deserialize(params).ok())
                .and_then(|params| params.request_id)
                .and_then(|id| Id::from_value(&id));
            match id.and_then(|id| lock(&shared.calls).remove(&id)) {
                // The server never saw the call, so it is not told either.
                Some(question) => {
                    withdraw(&question);
                    shared.log.info("tools/call: cancelled by the client while waiting; not run");
                    Step::Taken
                }
                None => Step::Pass,
            }
        }
        Some(Head::Notification { method }) if method == TOOLS_CALL => {
            // A call nobody waits for an answer to. No protocol revision
            // has it, and a server could still run it.
            if fail_closed {
                shared.log.warn("a tools/call notification was dropped (--fail-closed)");
                Step::Taken
            } else {
                shared.log.warn("a tools/call notification was passed on without a decision");
                Step::Pass
            }
        }
        Some(_) => Step::Pass,
        None if line.iter().all(u8::is_ascii_whitespace) => Step::Pass,
        None => {
            let is_json = serde_json::from_slice::<IgnoredAny>(line).is_ok();
            if let Some(id) = unparsed_call(line) {
                return refuse_unparsed(shared, &id);
            }
            if *odd_lines < MAX_ODD_LINE_WARNINGS {
                *odd_lines += 1;
                // Only the length: the content can hold anything.
                shared.log.warn(&format!(
                    "a line from the client that is not one protocol message was {} ({} bytes)",
                    if fail_closed { "refused (--fail-closed)" } else { "passed on" },
                    line.len()
                ));
            }
            match (fail_closed, is_json) {
                (false, _) => Step::Pass,
                // A batch, or a message whose id or method cannot be read.
                (true, true) => Step::Answer(error_line(
                    None,
                    INVALID_REQUEST,
                    "latch mcp-gate --fail-closed accepts one readable JSON-RPC message per line, and no batches",
                )),
                (true, false) => Step::Answer(error_line(None, PARSE_ERROR, "the message is not JSON")),
            }
        }
    }
}

/// The id of a `tools/call` request that is one whole JSON object and that
/// the parser refuses all the same: the fault is in what a value holds
/// (nested too deeply, text that is not valid), and the agent fills the
/// arguments of a call. `None` for anything else, a line that is cut off
/// included.
fn unparsed_call(line: &[u8]) -> Option<Id> {
    if serde_json::from_slice::<serde_json::Value>(line).is_ok() {
        return None;
    }
    let seen = crate::skim::skim(line);
    let is_call = seen.whole && seen.fields.get("method").and_then(serde_json::Value::as_str) == Some(TOOLS_CALL);
    seen.fields.get("id").filter(|_| is_call).and_then(Id::from_value)
}

/// Answers a call that could not be parsed like a denied call.
fn refuse_unparsed(shared: &Shared, id: &Id) -> Step {
    shared.log.warn("tools/call: denied: the call cannot be parsed");
    let text = crate::claude::deny_reason(latch_proto::local::DecidedBy::Policy, Some(UNREADABLE_REASON));
    Step::Answer(result_line(id, &refused_result(&text, false)))
}

fn track(known: &mut Known, id: Id, tracked: Tracked) {
    // Forgetting is harmless: a server name or a list of hints is missed.
    if known.tracked.len() >= MAX_TRACKED_REQUESTS && !known.tracked.contains_key(&id) {
        known.tracked.clear();
    }
    known.tracked.insert(id, tracked);
}

/// Registers a `tools/call` request as waiting and asks the daemon about
/// it on a new thread.
fn take_call(shared: &Arc<Shared>, id: Id, line: &[u8]) -> Step {
    let fail_closed = shared.env.fail_closed;
    let Some(call) = ToolCall::parse(line) else {
        // Not the shape of the message, which the client writes, but what
        // the arguments hold, which the agent writes.
        if unparsed_call(line).is_some() {
            return refuse_unparsed(shared, &id);
        }
        if fail_closed {
            shared.log.warn("tools/call: refused: the request could not be read (--fail-closed)");
            return Step::Answer(error_line(
                Some(&id),
                INVALID_PARAMS,
                "latch mcp-gate could not read this tools/call",
            ));
        }
        shared.log.warn("tools/call: passed on without a decision: the request could not be read");
        return Step::Pass;
    };
    let gate = {
        let mut known = lock(&shared.known);
        if known.peers.harness.is_none() {
            known.peers.harness = call.client_name().map(label);
        }
        let listing = match (known.list_seen, known.tools.get(call.name())) {
            (false, _) => Listing::NotSeen,
            (true, None) => Listing::NotListed,
            (true, Some(annotations)) => Listing::Listed(*annotations),
        };
        call.gate(&known.peers, listing)
    };
    let question = Question::new();
    {
        let mut calls = lock(&shared.calls);
        let problem = if calls.len() >= shared.env.max_pending_calls {
            Some("too many calls are waiting")
        } else if calls.contains_key(&id) {
            Some("a call with the same id is waiting")
        } else {
            None
        };
        if let Some(problem) = problem {
            drop(calls);
            if fail_closed {
                shared.log.warn(&format!("tools/call: refused: {problem} (--fail-closed)"));
                return Step::Answer(result_line(&id, &refused_result(TOO_MANY, call.is_versioned())));
            }
            shared.log.warn(&format!("tools/call: passed on without a decision: {problem}"));
            return Step::Pass;
        }
        calls.insert(id.clone(), question.clone());
    }
    let waiting = Waiting { id, line: line.to_vec(), call, question };
    let worker = Arc::clone(shared);
    // The thread takes the request from this slot. If the thread cannot be
    // started, the request is still here and is decided at once.
    let slot = Arc::new(Mutex::new(Some((waiting, gate))));
    let for_thread = Arc::clone(&slot);
    let spawned = std::thread::Builder::new().name("latch-mcp-call".into()).spawn(move || {
        let taken = lock(&for_thread).take();
        if let Some((waiting, gate)) = taken {
            decide_call(&worker, waiting, gate);
        }
    });
    if let Err(error) = spawned {
        shared.log.warn(&format!("tools/call: no decision: could not start a thread: {error}"));
        let taken = lock(&slot).take();
        if let Some((waiting, _)) = taken {
            finish_call(shared, waiting, None, "");
        }
    }
    Step::Taken
}

/// A `tools/call` request that waits for a decision.
struct Waiting {
    id: Id,
    /// The request as it was read.
    line: Vec<u8>,
    call: ToolCall,
    question: Question,
}

/// Asks the daemon about one call and carries the decision out.
fn decide_call(shared: &Shared, waiting: Waiting, gate: GateRequest) {
    let deadline = Deadline::after(Instant::now(), shared.env.gate_deadline);
    let asked = Instant::now();
    let tool = label(&gate.action.tool);
    let question = waiting.question.clone();
    let answer =
        catch_unwind(AssertUnwindSafe(|| ask(&shared.env.socket_path, CLIENT_NAME, gate, deadline, &question)));
    match answer {
        Ok(Ok(outcome)) => {
            let note = format!(
                "{tool}: {} (decided by {:?}) after {} ms",
                verdict_word(&outcome),
                outcome.decided_by,
                asked.elapsed().as_millis()
            );
            finish_call(shared, waiting, Some(&outcome), &note);
        }
        // Cancelled by the client, or the gate is ending.
        Ok(Err(AskError::Withdrawn)) => {
            lock(&shared.calls).remove(&waiting.id);
        }
        Ok(Err(AskError::Failed(problem))) => {
            shared.log.warn(&format!("tools/call: {tool}: no decision: {problem}"));
            finish_call(shared, waiting, None, "");
        }
        Err(payload) => {
            shared.log.error(&format!("tools/call: {tool}: no decision: panic: {}", panic_message(payload.as_ref())));
            finish_call(shared, waiting, None, "");
        }
    }
}

/// Sends a call on or refuses it, if it is still wanted.
fn finish_call(shared: &Shared, waiting: Waiting, outcome: Option<&latch_proto::local::GateOutcome>, note: &str) {
    let Waiting { id, line, call, .. } = waiting;
    let decision = match call.decide(outcome, shared.env.fail_closed) {
        Decision::ForwardEdited(arguments) => match with_arguments(&line, arguments) {
            Some(edited) => Ok(edited),
            None => Err(super::call::BAD_EDIT.to_owned()),
        },
        Decision::Forward => Ok(line),
        Decision::Refuse(text) => Err(text),
    };
    let info = |what: &str| {
        if !note.is_empty() {
            shared.log.info(&format!("tools/call: {note}{what}"));
        }
    };
    let mut calls = lock(&shared.calls);
    if calls.remove(&id).is_none() {
        drop(calls);
        return info("; not used: the call was cancelled");
    }
    match decision {
        Ok(request) => {
            // The server's writer is taken before the list of waiting calls
            // is let go. A cancellation for this call that the client sends
            // from now on is passed to the server, and it must arrive there
            // after the request.
            let mut to_server = lock(&shared.to_server);
            drop(calls);
            let sent = match to_server.as_mut() {
                Some(out) => out.write_all(&request).and_then(|()| out.flush()).is_ok(),
                None => false,
            };
            drop(to_server);
            if sent {
                info("; sent to the server");
            } else {
                shared.log.warn("tools/call: not sent: the server is gone");
            }
        }
        Err(text) => {
            drop(calls);
            let refusal = result_line(&id, &refused_result(&text, call.is_versioned()));
            if write_line(&shared.to_client, &refusal) {
                info("; refused");
            } else {
                shared.log.warn("tools/call: the refusal was not delivered: the client is gone");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Server to client
// ---------------------------------------------------------------------------

fn pump_server<R: Read>(shared: &Shared, from_server: R) -> GateEnd {
    let mut reader = BufReader::new(from_server);
    let mut line = Vec::new();
    loop {
        match read_frame(&mut reader, shared.env.max_inspect_bytes, &mut line) {
            Ok(Frame::End) => return GateEnd::ServerClosed,
            Ok(Frame::Line) => {
                // Looking at a line must not stop the traffic.
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| inspect_server_line(shared, &line))) {
                    let problem = panic_message(payload.as_ref());
                    shared.log.error(&format!("a line from the server was not looked at: panic: {problem}"));
                }
                if !write_line(&shared.to_client, &line) {
                    return GateEnd::ClientClosed;
                }
            }
            Ok(Frame::TooLong) => {
                if !pass_long_line(&mut reader, &line, &shared.to_client) {
                    return GateEnd::ClientClosed;
                }
            }
            Err(error) => return GateEnd::ServerFailed(error.to_string()),
        }
    }
}

/// Learns the server's name and its tools' hints from the responses the
/// gate kept track of. Every line is passed on whatever this finds.
fn inspect_server_line(shared: &Shared, line: &[u8]) {
    let Some(Head::Response { id }) = Head::parse(line) else { return };
    let Some(tracked) = lock(&shared.known).tracked.remove(&id) else { return };
    let Some(result) = result_of(line) else { return };
    let named = implementation_name(Some(&result), "serverInfo")
        .or_else(|| implementation_name(result.get("_meta"), META_SERVER_INFO));
    let tools = match tracked {
        Tracked::List { first_page } => {
            ListToolsResult::deserialize(&result).ok().map(|list| (first_page, list.tools()))
        }
        Tracked::Describe => None,
    };
    let mut known = lock(&shared.known);
    if let (None, Some(name)) = (&known.peers.server, named) {
        // The first name the server gives is kept, so that the tool names
        // rules see do not change during a run.
        shared.log.info(&format!("the server calls itself {}", label(&name)));
        known.peers.server = Some(name);
    }
    if let Some((first_page, tools)) = tools {
        if first_page {
            known.tools.clear();
        }
        known.list_seen = true;
        for tool in tools {
            if known.tools.len() >= MAX_REMEMBERED_TOOLS || tool.name.len() > MAX_TOOL_NAME_BYTES {
                continue;
            }
            known.tools.insert(tool.name, tool.annotations);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn the_default_limits_are_sane() {
        let env = GateEnv::for_home(Path::new("/latch-home"));
        assert_eq!(env.socket_path, Path::new("/latch-home/latchd.sock"));
        assert!(!env.fail_closed, "a missing daemon must not break the user's tools by default");
        assert!(env.max_inspect_bytes >= 1024 * 1024);
        assert!(env.max_pending_calls > 0);
        assert_eq!(env.server_name, None);
    }

    #[test]
    fn session_ids_name_the_run() {
        let id = new_session_id();
        assert!(id.starts_with(&format!("mcp-{}-", std::process::id())), "{id}");
    }

    #[test]
    fn tracking_is_bounded() {
        let mut known = Known::default();
        for number in 0..(MAX_TRACKED_REQUESTS as u64 + 10) {
            track(&mut known, Id::from_value(&Value::from(number)).unwrap(), Tracked::Describe);
        }
        assert!(known.tracked.len() <= MAX_TRACKED_REQUESTS);
    }
}
