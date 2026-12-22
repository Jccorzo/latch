//! The body of `latch acp-wrap`: a pass-through between an ACP client (an
//! editor) and an ACP agent that answers permission requests.
//!
//! ```text
//! editor  <-- lines of JSON -->  proxy  <-- lines of JSON -->  agent
//! ```
//!
//! Rules the proxy keeps:
//!
//! - Every line is passed on as the bytes that were read, in the order they
//!   were read. Lines are looked at, never rewritten. A line that is not
//!   JSON, or uses a method the proxy does not know, passes like any other.
//! - Memory is bounded. A line longer than [`ProxyEnv::max_inspect_bytes`]
//!   is passed on in pieces without being looked at.
//! - A permission request from the agent is sent to `latchd`. The proxy
//!   holds the request back for [`ProxyEnv::early_answer_window`]. When
//!   Latch decides in that time, the proxy answers the agent and the editor
//!   is never asked. Otherwise the request is passed on, and whoever answers
//!   first decides.
//! - When Latch decides after the editor was asked, the proxy answers the
//!   agent, tells the editor to drop its prompt with `$/cancel_request`, and
//!   drops the editor's own answer to that request if one still comes.
//! - When the editor answers first, the question to `latchd` is withdrawn.
//! - After `session/cancel`, Latch answers nothing more for that session.
//! - When the user stops the run on the phone, the proxy sends the agent
//!   `session/cancel` itself.
//! - Traffic never waits for `latchd` longer than the window above. Each
//!   question to it runs on its own thread.
//! - When the agent closes, the proxy ends. When the editor closes, the
//!   agent's input is closed and what it still writes is passed on until it
//!   closes too, or [`ProxyEnv::drain_grace`] has passed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io::{BufReader, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use latch_proto::event::{AgentInfo, RunSummary};
use latch_proto::local::{Notice, Verdict};
use serde::Deserialize;
use serde_json::json;

use super::permission::{Answer, PermissionRequest, Session};
use super::protocol::{
    self, CancelRequestParams, InitializeParams, InitializeResult, NewSessionResult, PromptResult, SessionParams,
    StateUpdateNotification, CANCEL_REQUEST, HIGHEST_KNOWN_VERSION, INITIALIZE, REQUEST_PERMISSION, SESSION_CANCEL,
    SESSION_CLOSE, SESSION_LOAD, SESSION_NEW, SESSION_PROMPT, SESSION_RESUME, SESSION_UPDATE, STATE_UPDATE,
};
use super::{ADAPTER, DEFAULT_HARNESS};
use crate::bridge::child::run_child;
use crate::bridge::daemon::{ask, withdraw, AskError, Question};
use crate::bridge::lines::{close, lock, pass_long_line, read_frame, write_line, writer, Frame, Writer};
use crate::bridge::rpc::{error_message_of, notification_line, params_of, result_line, result_of, Head, Id};
use crate::daemon::{label, shorten, tell, verdict_word, GateRequest};
use crate::failopen::{panic_message, Deadline};
use crate::hooklog::{default_log_path, HookLog};
use crate::repo::repo_info;

/// The name this adapter gives in `hello`.
pub const CLIENT_NAME: &str = concat!("latch-acp-wrap/", env!("CARGO_PKG_VERSION"));

/// Exit code of [`run_acp_wrap`] when the agent could not be started.
pub const EXIT_NOT_STARTED: i32 = crate::bridge::child::EXIT_NOT_STARTED;

/// Answers by Latch that are remembered so the editor's late answer to the
/// same request can be dropped.
const MAX_REMEMBERED_ANSWERS: usize = 1024;

/// Sessions whose directory is remembered.
const MAX_REMEMBERED_SESSIONS: usize = 256;

/// Requests from the editor whose response the proxy waits to look at.
const MAX_TRACKED_REQUESTS: usize = 1024;

/// Lines that are not JSON-RPC messages are logged this many times per
/// direction.
const MAX_ODD_LINE_WARNINGS: u32 = 5;

/// Where the proxy finds the daemon and what its limits are. Build one with
/// [`ProxyEnv::for_home`] or [`ProxyEnv::from_process`], then change fields.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProxyEnv {
    /// The daemon's socket.
    pub socket_path: PathBuf,
    /// The diagnostics log. `None` turns logging off.
    pub log_path: Option<PathBuf>,
    /// Longest Latch waits for a decision on one permission request. After
    /// it, only the editor can answer.
    pub gate_deadline: Duration,
    /// Longest a report to the daemon may take.
    pub notify_deadline: Duration,
    /// How long a permission request is held back from the editor while the
    /// daemon is asked. A decision in this time is used without the editor
    /// showing a prompt. Zero passes every request on at once.
    pub early_answer_window: Duration,
    /// Lines longer than this are passed on without being looked at.
    pub max_inspect_bytes: usize,
    /// Most permission requests waiting for the daemon at once. Further
    /// ones are left to the editor.
    pub max_pending_gates: usize,
    /// After the editor closed: how long the agent's remaining output is
    /// still passed on.
    pub drain_grace: Duration,
    /// How long [`run_acp_wrap`] waits for the agent to exit by itself
    /// before stopping it.
    pub child_grace: Duration,
    /// The agent's name for events. When `None`, the name the agent gives
    /// in its `initialize` response is used, and `acp` before that.
    pub harness: Option<String>,
    /// The agent's version. When `None`, the version from `initialize`.
    pub harness_version: Option<String>,
    /// The editor's name. When `None`, the name the editor gives in
    /// `initialize` is used.
    pub launched_by: Option<String>,
}

impl ProxyEnv {
    /// Settings for a given Latch home directory, with the default limits.
    pub fn for_home(latch_home: &Path) -> Self {
        ProxyEnv {
            socket_path: latch_home.join("latchd.sock"),
            log_path: Some(default_log_path(latch_home)),
            gate_deadline: Duration::from_secs(600),
            notify_deadline: Duration::from_secs(6),
            early_answer_window: Duration::from_millis(250),
            max_inspect_bytes: 4 * 1024 * 1024,
            max_pending_gates: 32,
            drain_grace: Duration::from_secs(5),
            child_grace: Duration::from_secs(10),
            harness: None,
            harness_version: None,
            launched_by: None,
        }
    }

    /// Settings for this process: `$LATCH_HOME`, or `~/.latch`.
    pub fn from_process() -> Self {
        Self::for_home(&latch_client::latch_home())
    }
}

/// Why the proxy ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyEnd {
    /// The editor closed its side, or could not be written to.
    ClientClosed,
    /// The agent closed its side, or could not be written to.
    AgentClosed,
    /// Reading from the editor failed.
    ClientFailed(String),
    /// Reading from the agent failed.
    AgentFailed(String),
}

/// Runs the proxy until the agent closes, or the editor closed and the
/// agent's remaining output was passed on.
///
/// `from_client` and `to_client` are the editor's side (normally this
/// process's standard input and output). `from_agent` and `to_agent` are
/// the agent's standard output and input.
///
/// Both writers are closed before this returns, and every question still
/// with the daemon is withdrawn. The thread that reads the side that is
/// still open may stay blocked in its read; the caller should end the
/// process, or close that side, after this returns.
pub fn run_proxy<CR, CW, AR, AW>(
    from_client: CR,
    to_client: CW,
    from_agent: AR,
    to_agent: AW,
    env: &ProxyEnv,
) -> ProxyEnd
where
    CR: Read + Send + 'static,
    CW: Write + Send + 'static,
    AR: Read + Send + 'static,
    AW: Write + Send + 'static,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, "acp-wrap"),
        None => HookLog::disabled(),
    };
    let session = Session {
        harness: env.harness.as_deref().map(label),
        harness_version: env.harness_version.clone(),
        launched_by: env.launched_by.clone(),
    };
    let shared = Arc::new(Shared {
        to_client: writer(to_client),
        to_agent: writer(to_agent),
        state: Mutex::new(State { session, ..State::default() }),
        held: Condvar::new(),
        env: env.clone(),
        log,
    });
    let (ended, wait) = mpsc::channel();

    let (for_client, client_ended) = (Arc::clone(&shared), ended.clone());
    let client_pump = std::thread::Builder::new().name("latch-acp-client".into()).spawn(move || {
        let _ = client_ended.send(pump_client(&for_client, from_client));
    });
    let (for_agent, agent_ended) = (Arc::clone(&shared), ended);
    let agent_pump = std::thread::Builder::new().name("latch-acp-agent".into()).spawn(move || {
        let _ = agent_ended.send(pump_agent(&for_agent, from_agent));
    });
    let end = match (client_pump, agent_pump) {
        (Ok(_), Ok(_)) => wait.recv().unwrap_or(ProxyEnd::AgentFailed("the proxy threads ended".into())),
        (Err(error), _) | (_, Err(error)) => ProxyEnd::AgentFailed(format!("could not start a thread: {error}")),
    };
    // Nobody is left to use an answer: the agent is gone, or its input is
    // about to be closed. The phone need not show the questions any more.
    let open: Vec<Gate> = {
        let mut state = lock(&shared.state);
        state.closing = true;
        state.gates.drain().map(|(_, gate)| gate).collect()
    };
    for gate in &open {
        withdraw(&gate.question);
    }
    shared.held.notify_all();
    // Closing the writers is what tells each side that the other is gone.
    close(&shared.to_agent);
    if matches!(end, ProxyEnd::ClientClosed | ProxyEnd::ClientFailed(_)) {
        // The agent may still be writing answers to what it was sent.
        let _ = wait.recv_timeout(env.drain_grace);
    }
    close(&shared.to_client);
    shared.log.info(&format!("ended: {end:?}"));
    end
}

/// Starts `command` (for example `my-agent acp`) and runs the proxy between
/// the given editor streams and it. Returns the exit code for the
/// `latch acp-wrap` process: the agent's own exit code when it has one,
/// [`EXIT_NOT_STARTED`] when it could not be started, 1 otherwise.
///
/// The agent's standard error is passed through untouched. Nothing but
/// protocol lines is written to `to_client`.
pub fn run_acp_wrap<R, W>(from_client: R, to_client: W, command: &[OsString], env: &ProxyEnv) -> i32
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, "acp-wrap"),
        None => HookLog::disabled(),
    };
    run_child(command, &log, env.child_grace, |agent_out, agent_in| {
        run_proxy(from_client, to_client, agent_out, agent_in, env);
    })
}

struct Shared {
    to_client: Writer,
    to_agent: Writer,
    state: Mutex<State>,
    /// Signalled when a permission request that is held back was decided.
    held: Condvar,
    env: ProxyEnv,
    log: HookLog,
}

#[derive(Default)]
struct State {
    session: Session,
    /// The version from the agent's `initialize` response.
    protocol_version: Option<u64>,
    /// Permission requests sent to the daemon and not answered by anyone yet.
    gates: HashMap<Id, Gate>,
    /// How a request ended while it was held back from the editor.
    ended_early: HashMap<Id, Early>,
    /// Requests Latch answered while they were being written to the editor.
    /// The editor is told to drop its prompt once the request is written.
    cancel_owed: HashSet<Id>,
    /// Requests Latch answered after the editor was asked. The editor's
    /// answer to one of these is dropped.
    latch_answered: VecDeque<Id>,
    /// Questions to the daemon that are still running.
    gates_running: usize,
    /// Requests from the editor whose response the proxy looks at.
    tracked: HashMap<Id, Tracked>,
    /// The directory each session was started in.
    session_cwd: HashMap<String, String>,
    /// Sessions that reported foreground work (protocol version 2), and when.
    running: HashMap<String, Instant>,
    warned_version: bool,
    /// True once one side has closed. No new question is asked after that.
    closing: bool,
}

struct Gate {
    phase: Phase,
    session_id: String,
    question: Question,
}

/// Where a permission request is on its way to the editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Held back. The editor has not been sent it.
    Held,
    /// Being written to the editor.
    Forwarding,
    /// The editor has it.
    Forwarded,
}

/// How a request ended while it was held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Early {
    /// Latch answered the agent. The editor is not asked.
    Answered,
    /// Latch has no answer. The editor is asked.
    NoAnswer,
    /// The turn was cancelled and the agent was told so.
    Cancelled,
}

/// A request from the editor whose response is looked at.
enum Tracked {
    Initialize,
    NewSession { cwd: Option<String> },
    Prompt { session_id: String, started: Instant },
}

fn remember<K: std::hash::Hash + Eq, V>(map: &mut HashMap<K, V>, limit: usize, key: K, value: V) {
    // Forgetting everything is rare and costs only a repository name or a
    // turn report.
    if map.len() >= limit && !map.contains_key(&key) {
        map.clear();
    }
    map.insert(key, value);
}

/// What to do with a line.
enum Step {
    /// Pass it on.
    Pass,
    /// Do not pass it on.
    Drop,
    /// Pass it on, then write these lines to the agent.
    PassThenTellAgent(Vec<Vec<u8>>),
    /// Pass it on, then report the end of a turn.
    PassThenReport(Box<Turn>),
    /// A permission request that was registered as waiting.
    Permission(Box<Pending>),
}

/// A permission request that is registered and not yet sent to the daemon.
struct Pending {
    id: Id,
    request: PermissionRequest,
    gate: GateRequest,
    question: Question,
}

/// The end of a turn, to report.
struct Turn {
    session_id: String,
    summary: RunSummary,
}

fn warn_odd_line(shared: &Shared, side: &str, line: &[u8], count: &mut u32) {
    if line.iter().all(u8::is_ascii_whitespace) {
        return;
    }
    if *count < MAX_ODD_LINE_WARNINGS {
        *count += 1;
        // Only the length: the content can hold anything.
        shared.log.warn(&format!(
            "a line from the {side} that is not a protocol message was passed on ({} bytes)",
            line.len()
        ));
    }
}

/// Runs `look` on a line. A bug in looking at a line must not stop the
/// traffic, so a panic passes the line on.
fn guarded(shared: &Shared, look: impl FnOnce() -> Step) -> Step {
    catch_unwind(AssertUnwindSafe(look)).unwrap_or_else(|payload| {
        shared.log.error(&format!("a line was not looked at: panic: {}", panic_message(payload.as_ref())));
        Step::Pass
    })
}

// ---------------------------------------------------------------------------
// Editor to agent
// ---------------------------------------------------------------------------

fn pump_client<R: Read>(shared: &Shared, from_client: R) -> ProxyEnd {
    let mut reader = BufReader::new(from_client);
    let mut line = Vec::new();
    let mut odd_lines = 0;
    loop {
        match read_frame(&mut reader, shared.env.max_inspect_bytes, &mut line) {
            Ok(Frame::End) => return ProxyEnd::ClientClosed,
            Ok(Frame::Line) => {
                let after = match guarded(shared, || inspect_client_line(shared, &line, &mut odd_lines)) {
                    Step::Drop => continue,
                    Step::PassThenTellAgent(lines) => lines,
                    _ => Vec::new(),
                };
                if !write_line(&shared.to_agent, &line) {
                    return ProxyEnd::AgentClosed;
                }
                for answer in after {
                    if !write_line(&shared.to_agent, &answer) {
                        return ProxyEnd::AgentClosed;
                    }
                }
            }
            Ok(Frame::TooLong) => {
                if !pass_long_line(&mut reader, &line, &shared.to_agent) {
                    return ProxyEnd::AgentClosed;
                }
            }
            Err(error) => return ProxyEnd::ClientFailed(error.to_string()),
        }
    }
}

fn inspect_client_line(shared: &Shared, line: &[u8], odd_lines: &mut u32) -> Step {
    fn read<T: serde::de::DeserializeOwned>(line: &[u8]) -> Option<T> {
        params_of(line).and_then(|params| T::deserialize(params).ok())
    }
    match Head::parse(line) {
        Some(Head::Response { id }) => {
            let mut state = lock(&shared.state);
            if let Some(position) = state.latch_answered.iter().position(|answered| *answered == id) {
                state.latch_answered.remove(position);
                shared.log.info("the editor's answer to a request Latch already answered was dropped");
                return Step::Drop;
            }
            // The editor decided first. The daemon is told to stop asking.
            if let Some(gate) = state.gates.remove(&id) {
                drop(state);
                withdraw(&gate.question);
                shared
                    .log
                    .info("session/request_permission: answered in the editor; the question to latchd was withdrawn");
            }
            Step::Pass
        }
        Some(Head::Request { id, method }) => {
            // A new request under an id that was kept track of before: what
            // was remembered belongs to the old request, and the answer to
            // this one must not be read as an answer to that.
            lock(&shared.state).tracked.remove(&id);
            match method.as_str() {
                INITIALIZE => {
                    let client = read::<InitializeParams>(line).and_then(|params| params.client_info.or(params.info));
                    let mut state = lock(&shared.state);
                    if let (None, Some(client)) = (&state.session.launched_by, client) {
                        state.session.launched_by = Some(shorten(&client.name));
                    }
                    remember(&mut state.tracked, MAX_TRACKED_REQUESTS, id, Tracked::Initialize);
                }
                SESSION_NEW => {
                    let cwd = read::<SessionParams>(line).and_then(|params| params.cwd);
                    let mut state = lock(&shared.state);
                    remember(&mut state.tracked, MAX_TRACKED_REQUESTS, id, Tracked::NewSession { cwd });
                }
                SESSION_LOAD | SESSION_RESUME => {
                    if let Some(SessionParams { session_id: Some(session_id), cwd: Some(cwd) }) = read(line) {
                        remember(&mut lock(&shared.state).session_cwd, MAX_REMEMBERED_SESSIONS, session_id, cwd);
                    }
                }
                SESSION_PROMPT => {
                    if let Some(SessionParams { session_id: Some(session_id), .. }) = read(line) {
                        let prompt = Tracked::Prompt { session_id, started: Instant::now() };
                        remember(&mut lock(&shared.state).tracked, MAX_TRACKED_REQUESTS, id, prompt);
                    }
                }
                SESSION_CLOSE => return end_session_gates(shared, read::<SessionParams>(line)),
                _ => {}
            }
            Step::Pass
        }
        Some(Head::Notification { method }) if method == SESSION_CANCEL => {
            end_session_gates(shared, read::<SessionParams>(line))
        }
        Some(_) => Step::Pass,
        None => {
            warn_odd_line(shared, "editor", line, odd_lines);
            Step::Pass
        }
    }
}

/// Ends Latch's part in every open permission request of a session whose
/// turn is being cancelled: an approval that arrived later must not start
/// anything. A request the editor has is left for the editor to answer, as
/// the protocol asks of it. A request that is still held back is answered
/// `cancelled` here, because the editor does not know about it.
fn end_session_gates(shared: &Shared, params: Option<SessionParams>) -> Step {
    let Some(session_id) = params.and_then(|params| params.session_id) else { return Step::Pass };
    let mut state = lock(&shared.state);
    let ids: Vec<Id> =
        state.gates.iter().filter(|(_, gate)| gate.session_id == session_id).map(|(id, _)| id.clone()).collect();
    let mut answers = Vec::new();
    for id in ids {
        let Some(gate) = state.gates.remove(&id) else { continue };
        withdraw(&gate.question);
        if gate.phase == Phase::Held {
            answers.push(result_line(&id, &protocol::cancelled_result()));
            state.ended_early.insert(id, Early::Cancelled);
        }
    }
    drop(state);
    shared.held.notify_all();
    if answers.is_empty() {
        Step::Pass
    } else {
        Step::PassThenTellAgent(answers)
    }
}

// ---------------------------------------------------------------------------
// Agent to editor
// ---------------------------------------------------------------------------

fn pump_agent<R: Read>(shared: &Arc<Shared>, from_agent: R) -> ProxyEnd {
    let mut reader = BufReader::new(from_agent);
    let mut line = Vec::new();
    let mut odd_lines = 0;
    loop {
        match read_frame(&mut reader, shared.env.max_inspect_bytes, &mut line) {
            Ok(Frame::End) => return ProxyEnd::AgentClosed,
            Ok(Frame::Line) => {
                let delivered = match guarded(shared, || inspect_agent_line(shared, &line, &mut odd_lines)) {
                    Step::Permission(pending) => deliver_permission_request(shared, &line, *pending),
                    Step::PassThenReport(turn) => {
                        let delivered = write_line(&shared.to_client, &line);
                        report_turn(shared, *turn);
                        delivered
                    }
                    _ => write_line(&shared.to_client, &line),
                };
                if !delivered {
                    return ProxyEnd::ClientClosed;
                }
            }
            Ok(Frame::TooLong) => {
                if !pass_long_line(&mut reader, &line, &shared.to_client) {
                    return ProxyEnd::ClientClosed;
                }
            }
            Err(error) => return ProxyEnd::AgentFailed(error.to_string()),
        }
    }
}

fn inspect_agent_line(shared: &Shared, line: &[u8], odd_lines: &mut u32) -> Step {
    match Head::parse(line) {
        Some(Head::Request { id, method }) => {
            // A new request under an id Latch answered before: the editor's
            // answer to this one must not be dropped.
            lock(&shared.state).latch_answered.retain(|answered| *answered != id);
            if method != REQUEST_PERMISSION {
                return Step::Pass;
            }
            match params_of(line).and_then(|params| PermissionRequest::parse(&params)) {
                Some(request) => {
                    register_gate(shared, id, request).map_or(Step::Pass, |p| Step::Permission(Box::new(p)))
                }
                None => {
                    shared.log.info("session/request_permission: left to the editor: the request could not be read");
                    Step::Pass
                }
            }
        }
        Some(Head::Response { id }) => {
            let tracked = lock(&shared.state).tracked.remove(&id);
            match tracked {
                Some(tracked) => inspect_tracked_response(shared, line, tracked),
                None => Step::Pass,
            }
        }
        Some(Head::Notification { method }) if method == SESSION_UPDATE => inspect_session_update(shared, line),
        Some(Head::Notification { method }) if method == CANCEL_REQUEST => {
            // The agent took one of its own requests back.
            let id = params_of(line)
                .and_then(|params| CancelRequestParams::deserialize(params).ok())
                .and_then(|params| Id::from_value(&params.request_id));
            if let Some(gate) = id.and_then(|id| lock(&shared.state).gates.remove(&id)) {
                withdraw(&gate.question);
            }
            Step::Pass
        }
        Some(_) => Step::Pass,
        None => {
            warn_odd_line(shared, "agent", line, odd_lines);
            Step::Pass
        }
    }
}

/// Looks at the agent's response to a request from the editor that the
/// proxy kept track of.
fn inspect_tracked_response(shared: &Shared, line: &[u8], tracked: Tracked) -> Step {
    fn read<T: serde::de::DeserializeOwned>(line: &[u8]) -> Option<T> {
        result_of(line).and_then(|result| T::deserialize(result).ok())
    }
    match tracked {
        Tracked::Initialize => {
            if let Some(result) = read::<InitializeResult>(line) {
                let mut state = lock(&shared.state);
                state.protocol_version = result.protocol_version;
                if let Some(agent) = result.agent_info.or(result.info) {
                    if state.session.harness.is_none() {
                        state.session.harness = Some(label(&agent.name));
                    }
                    if state.session.harness_version.is_none() {
                        state.session.harness_version = agent.version.as_deref().map(shorten);
                    }
                }
            }
            Step::Pass
        }
        Tracked::NewSession { cwd } => {
            if let (Some(result), Some(cwd)) = (read::<NewSessionResult>(line), cwd) {
                remember(&mut lock(&shared.state).session_cwd, MAX_REMEMBERED_SESSIONS, result.session_id, cwd);
            }
            Step::Pass
        }
        Tracked::Prompt { session_id, started } => {
            let duration_ms = Some(started.elapsed().as_millis() as u64);
            let summary = match (read::<PromptResult>(line), error_message_of(line)) {
                (Some(result), _) => Some(turn_summary(Some(&result.stop_reason), duration_ms)),
                (None, Some(message)) => {
                    let message = Some(shorten(&message)).filter(|text| !text.is_empty());
                    Some(RunSummary { outcome: "failed".into(), message, duration_ms })
                }
                // Protocol version 2: the response only says the prompt was
                // taken. The end of the work is a state update.
                (None, None) => None,
            };
            summary.map_or(Step::Pass, |summary| Step::PassThenReport(Box::new(Turn { session_id, summary })))
        }
    }
}

/// The report for a turn that ended with `stop_reason`.
fn turn_summary(stop_reason: Option<&str>, duration_ms: Option<u64>) -> RunSummary {
    let (outcome, message) = match stop_reason {
        None | Some("end_turn") => ("completed", None),
        Some("cancelled") => ("cancelled", None),
        // The limits, a refusal, an error, or a reason added later: the turn
        // stopped before the work was done.
        Some(other) => ("failed", Some(format!("the agent stopped: {}", label(other)))),
    };
    RunSummary { outcome: outcome.into(), message, duration_ms }
}

/// Protocol version 2 reports the end of foreground work as a state update.
fn inspect_session_update(shared: &Shared, line: &[u8]) -> Step {
    // Most updates are streamed text. Only one kind is read.
    let needle = STATE_UPDATE.as_bytes();
    if !line.windows(needle.len()).any(|window| window == needle) {
        return Step::Pass;
    }
    let Ok(notification) = serde_json::from_slice::<StateUpdateNotification>(line) else { return Step::Pass };
    let (session_id, update) = (notification.params.session_id, notification.params.update);
    if update.session_update != STATE_UPDATE {
        return Step::Pass;
    }
    let mut state = lock(&shared.state);
    match update.state.as_deref() {
        Some("running" | "requires_action") => {
            if !state.running.contains_key(&session_id) {
                remember(&mut state.running, MAX_REMEMBERED_SESSIONS, session_id, Instant::now());
            }
            Step::Pass
        }
        // A repeated `idle` is a snapshot, not an end: only the first counts.
        Some("idle") => match state.running.remove(&session_id) {
            Some(started) => {
                let summary = turn_summary(update.stop_reason.as_deref(), Some(started.elapsed().as_millis() as u64));
                Step::PassThenReport(Box::new(Turn { session_id, summary }))
            }
            None => Step::Pass,
        },
        _ => Step::Pass,
    }
}

/// Records a permission request as waiting for an answer. `None` when it is
/// left to the editor.
fn register_gate(shared: &Shared, id: Id, request: PermissionRequest) -> Option<Pending> {
    let mut state = lock(&shared.state);
    if state.closing {
        return None;
    }
    if state.protocol_version.is_some_and(|version| version > HIGHEST_KNOWN_VERSION) {
        if !state.warned_version {
            state.warned_version = true;
            shared.log.warn(&format!(
                "protocol version {} is newer than this adapter knows; permission requests are left to the editor",
                state.protocol_version.unwrap_or_default()
            ));
        }
        return None;
    }
    if state.gates_running >= shared.env.max_pending_gates {
        shared.log.warn("session/request_permission: left to the editor: too many requests are waiting");
        return None;
    }
    if state.gates.contains_key(&id) {
        // Two open requests with one id cannot be told apart by their answers.
        shared.log.warn("session/request_permission: left to the editor: a request with the same id is waiting");
        return None;
    }
    let gate = request.gate(&state.session, state.session_cwd.get(request.session_id()).map(String::as_str));
    let question = Question::new();
    state.gates_running += 1;
    // A request under an id that ended early before and was never collected.
    state.ended_early.remove(&id);
    state.cancel_owed.remove(&id);
    let entry = Gate { phase: Phase::Held, session_id: request.session_id().to_owned(), question: question.clone() };
    state.gates.insert(id.clone(), entry);
    Some(Pending { id, request, gate, question })
}

/// Asks the daemon about a registered permission request and passes the
/// request on to the editor, unless Latch decides first. `false` when the
/// editor is gone.
fn deliver_permission_request(shared: &Arc<Shared>, line: &[u8], pending: Pending) -> bool {
    let id = pending.id.clone();
    let replay = pending.request.replay_update();
    spawn_gate(shared, pending);

    // Hold the request back for a moment: a rule usually decides at once,
    // and then the editor has nothing to ask.
    let give_up = Instant::now() + shared.env.early_answer_window;
    let mut state = lock(&shared.state);
    loop {
        if let Some(early) = state.ended_early.remove(&id) {
            drop(state);
            return match (early, replay) {
                (Early::NoAnswer, _) => write_line(&shared.to_client, line),
                // The editor never saw the request, so it is told what the
                // request said about the tool call.
                (Early::Answered, Some(params)) => {
                    write_line(&shared.to_client, &notification_line(SESSION_UPDATE, &params))
                }
                (Early::Answered, None) | (Early::Cancelled, _) => true,
            };
        }
        let left = give_up.saturating_duration_since(Instant::now());
        match state.gates.get_mut(&id) {
            Some(gate) if gate.phase == Phase::Held && !left.is_zero() => {
                state = match shared.held.wait_timeout(state, left) {
                    Ok((state, _)) => state,
                    Err(poisoned) => poisoned.into_inner().0,
                };
            }
            Some(gate) => {
                gate.phase = Phase::Forwarding;
                break;
            }
            // Ended by something that left no note. Ask the editor.
            None => break,
        }
    }
    drop(state);
    if !write_line(&shared.to_client, line) {
        return false;
    }
    let mut state = lock(&shared.state);
    if state.cancel_owed.remove(&id) {
        // Latch answered while the request was being written.
        drop(state);
        return write_line(&shared.to_client, &cancel_request_line(&id));
    }
    if let Some(gate) = state.gates.get_mut(&id) {
        gate.phase = Phase::Forwarded;
    }
    true
}

/// The notification that tells the editor to stop asking about a request.
fn cancel_request_line(id: &Id) -> Vec<u8> {
    notification_line(CANCEL_REQUEST, &json!({"requestId": id.to_value()}))
}

/// Sends a registered permission request to the daemon on a new thread.
fn spawn_gate(shared: &Arc<Shared>, pending: Pending) {
    let Pending { id, request, gate, question } = pending;
    let worker = Arc::clone(shared);
    let worker_id = id.clone();
    let spawned = std::thread::Builder::new().name("latch-acp-gate".into()).spawn(move || {
        let deadline = Deadline::after(Instant::now(), worker.env.gate_deadline);
        let asked = Instant::now();
        let socket = worker.env.socket_path.clone();
        let answer = catch_unwind(AssertUnwindSafe(|| ask(&socket, CLIENT_NAME, gate, deadline, &question)));
        if matches!(&answer, Ok(Ok(outcome)) if outcome.stop_run && outcome.verdict == Verdict::Deny) {
            return stop_turn(&worker, request.session_id());
        }
        let (decision, note) = match answer {
            Ok(Ok(outcome)) => {
                let decision = request.answer(&outcome);
                let note = format!(
                    "{} (decided by {:?}) after {} ms{}",
                    verdict_word(&outcome),
                    outcome.decided_by,
                    asked.elapsed().as_millis(),
                    if decision.is_none() { "; left to the editor" } else { "" }
                );
                (decision, note)
            }
            Ok(Err(AskError::Withdrawn)) => (None, "withdrawn".to_owned()),
            Ok(Err(AskError::Failed(problem))) => {
                worker.log.warn(&format!("session/request_permission: left to the editor: {problem}"));
                (None, String::new())
            }
            Err(payload) => {
                let problem = panic_message(payload.as_ref());
                worker.log.error(&format!("session/request_permission: left to the editor: panic: {problem}"));
                (None, String::new())
            }
        };
        finish_gate(&worker, &worker_id, decision, &note);
    });
    if let Err(error) = spawned {
        shared.log.warn(&format!("session/request_permission: left to the editor: could not start a thread: {error}"));
        finish_gate(shared, &id, None, "");
    }
}

/// Stops the turn of a session, because the user asked for that on the
/// phone. The agent is sent `session/cancel`, as the editor would send it,
/// and every open permission request of the session is then answered
/// `cancelled`, as the protocol asks of whoever cancels. The editor did not
/// cancel anything, so the prompts it shows are taken back.
fn stop_turn(shared: &Shared, session_id: &str) {
    let mut state = lock(&shared.state);
    state.gates_running = state.gates_running.saturating_sub(1);
    let ids: Vec<Id> =
        state.gates.iter().filter(|(_, gate)| gate.session_id == session_id).map(|(id, _)| id.clone()).collect();
    let mut prompts = Vec::new();
    for id in &ids {
        let Some(gate) = state.gates.remove(id) else { continue };
        withdraw(&gate.question);
        if claim_answer(&mut state, id, gate.phase) {
            prompts.push(cancel_request_line(id));
        }
    }
    drop(state);
    shared.held.notify_all();
    let mut delivered =
        write_line(&shared.to_agent, &notification_line(SESSION_CANCEL, &json!({"sessionId": session_id})));
    for id in &ids {
        delivered &= write_line(&shared.to_agent, &result_line(id, &protocol::cancelled_result()));
    }
    for line in prompts {
        write_line(&shared.to_client, &line);
    }
    if delivered {
        shared.log.info("session/request_permission: the user stopped the run; the turn was cancelled");
    } else {
        shared.log.warn("session/request_permission: the user stopped the run: not delivered: the agent is gone");
    }
}

/// Notes that Latch, and not the editor, answers a request that was taken
/// out of `gates`. True when the editor shows a prompt that must be taken
/// back once the agent has the answer.
fn claim_answer(state: &mut State, id: &Id, phase: Phase) -> bool {
    match phase {
        Phase::Held => {
            state.ended_early.insert(id.clone(), Early::Answered);
        }
        // From here on the editor's answer to this request is dropped, so
        // exactly one answer reaches the agent.
        Phase::Forwarding | Phase::Forwarded => {
            if state.latch_answered.len() >= MAX_REMEMBERED_ANSWERS {
                state.latch_answered.pop_front();
            }
            state.latch_answered.push_back(id.clone());
            if phase == Phase::Forwarding {
                state.cancel_owed.insert(id.clone());
            }
        }
    }
    phase == Phase::Forwarded
}

/// Uses the daemon's answer, if it is still wanted.
fn finish_gate(shared: &Shared, id: &Id, decision: Option<Answer>, note: &str) {
    let info = |what: &str| {
        if !note.is_empty() {
            shared.log.info(&format!("session/request_permission: {note}{what}"));
        }
    };
    let mut state = lock(&shared.state);
    state.gates_running = state.gates_running.saturating_sub(1);
    let Some(gate) = state.gates.remove(id) else {
        drop(state);
        return info("; not used: the request was already answered");
    };
    let Some(answer) = decision else {
        if gate.phase == Phase::Held {
            state.ended_early.insert(id.clone(), Early::NoAnswer);
            shared.held.notify_all();
        }
        drop(state);
        return info("");
    };
    let prompt_shown = claim_answer(&mut state, id, gate.phase);
    drop(state);
    shared.held.notify_all();
    if !write_line(&shared.to_agent, &result_line(id, &answer.result())) {
        shared.log.warn("session/request_permission: not delivered: the agent is gone");
        return;
    }
    if prompt_shown {
        // The editor is showing a prompt nobody needs any more.
        write_line(&shared.to_client, &cancel_request_line(id));
    }
    info(if gate.phase == Phase::Held { "; the editor was not asked" } else { "" });
}

/// Reports the end of a turn on a new thread.
fn report_turn(shared: &Arc<Shared>, turn: Turn) {
    let agent = {
        let state = lock(&shared.state);
        let cwd = state.session_cwd.get(&turn.session_id);
        let repo = cwd.map(Path::new).filter(|dir| dir.is_absolute()).map(repo_info).unwrap_or_default();
        AgentInfo {
            adapter: ADAPTER.into(),
            harness: state.session.harness.clone().unwrap_or_else(|| DEFAULT_HARNESS.to_owned()),
            version: state.session.harness_version.clone(),
            session_id: turn.session_id,
            repo_name: repo.repo_name.clone(),
            worktree: repo.worktree_label(),
            launched_by: state.session.launched_by.clone(),
            bypass_mode: false,
            agent_id: None,
            agent_type: None,
        }
    };
    let worker = Arc::clone(shared);
    let _ = std::thread::Builder::new().name("latch-acp-notify".into()).spawn(move || {
        let deadline = Deadline::after(Instant::now(), worker.env.notify_deadline);
        let notice = Notice::RunComplete { summary: turn.summary };
        let (socket, capabilities) = (&worker.env.socket_path, PermissionRequest::capabilities());
        match catch_unwind(AssertUnwindSafe(|| tell(socket, CLIENT_NAME, agent, notice, capabilities, deadline))) {
            Ok(Ok(())) => worker.log.info("end of turn: sent"),
            Ok(Err(problem)) => worker.log.warn(&format!("end of turn: not sent: {problem}")),
            Err(payload) => {
                worker.log.error(&format!("end of turn: not sent: panic: {}", panic_message(payload.as_ref())))
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_limits_are_sane() {
        let env = ProxyEnv::for_home(Path::new("/latch-home"));
        assert_eq!(env.socket_path, Path::new("/latch-home/latchd.sock"));
        assert!(env.notify_deadline < env.gate_deadline);
        assert!(env.early_answer_window < Duration::from_secs(1), "a prompt must not be held back for long");
        assert!(env.max_inspect_bytes >= 1024 * 1024);
        assert!(env.max_pending_gates > 0);
    }

    #[test]
    fn stop_reasons_become_outcomes() {
        let outcome = |reason| {
            let summary = turn_summary(reason, Some(5));
            (summary.outcome, summary.message)
        };
        assert_eq!(outcome(Some("end_turn")), ("completed".to_owned(), None));
        assert_eq!(outcome(None), ("completed".to_owned(), None));
        assert_eq!(outcome(Some("cancelled")), ("cancelled".to_owned(), None));
        for reason in ["max_tokens", "max_turn_requests", "refusal", "error"] {
            assert_eq!(outcome(Some(reason)), ("failed".to_owned(), Some(format!("the agent stopped: {reason}"))));
        }
        assert_eq!(turn_summary(Some("end_turn"), Some(5)).duration_ms, Some(5));
    }

    #[test]
    fn remembering_is_bounded() {
        let mut map = HashMap::new();
        for key in 0..10 {
            remember(&mut map, 4, key, ());
        }
        assert!(map.len() <= 4);
        assert!(map.contains_key(&9));
    }
}
