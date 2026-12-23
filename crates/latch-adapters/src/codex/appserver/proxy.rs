//! The body of `latch codex-server`: a pass-through between a Codex front
//! end and `codex app-server` that answers approval requests.
//!
//! ```text
//! front end  <-- lines of JSON -->  proxy  <-- lines of JSON -->  codex app-server
//! ```
//!
//! Rules the proxy keeps:
//!
//! - Every line is passed on as the bytes that were read, in the order they
//!   were read. Lines are looked at, never rewritten. A line that is not
//!   JSON, or uses a method the proxy does not know, passes like any other.
//! - Memory is bounded. A line longer than [`ProxyEnv::max_inspect_bytes`]
//!   is passed on in pieces without being looked at.
//! - An approval request from the server is passed on to the front end and,
//!   at the same time, sent to `latchd`. Whoever answers first decides. When
//!   Latch decides, the proxy answers the server and drops the front end's
//!   own answer if one still comes. When Latch has no answer (`ask`, no
//!   daemon, a slow or broken daemon), nothing happens and the front end's
//!   prompt decides. When the front end or another client answers first,
//!   the proxy takes its question back from `latchd` with the withdraw key
//!   it sent along, so that the phone stops showing it.
//! - The only line the proxy writes itself is that answer, to the server.
//!   It writes nothing of its own to the front end. The front end learns
//!   that its prompt is no longer needed from the `serverRequest/resolved`
//!   notification that Codex sends after any answer, which passes through
//!   like every other line.
//! - Traffic never waits for `latchd`. Each question to it runs on its own
//!   thread.
//! - When the app-server closes, the proxy ends. When the front end closes,
//!   the app-server's input is closed and what it still writes is passed on
//!   until it closes too, or [`ProxyEnv::drain_grace`] has passed.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{BufReader, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use latch_proto::event::{AgentInfo, RunSummary};
use latch_proto::local::{new_withdraw_key, Notice};

use super::approval::{ApprovalRequest, Session, CAPABILITIES};
use super::protocol::{
    InitializeParams, ServerRequestResolvedParams, TurnCompletedParams, INITIALIZE, SERVER_REQUEST_RESOLVED,
    TURN_COMPLETED,
};
use crate::bridge::child::run_child;
use crate::bridge::lines::{close, lock, pass_long_line, read_frame, write_line, writer, Frame, Writer};
use crate::bridge::rpc::{bare_result_line, params_of, Head, Id};
use crate::codex::{HARNESS, RPC_ADAPTER};
use crate::daemon::{ask_with_key, decision_summary, label, shorten, take_back, tell};
use crate::failopen::{panic_message, Deadline};
use crate::hooklog::{default_log_path, HookLog};
use crate::repo::repo_info;

/// The name this adapter gives in `hello`.
pub const CLIENT_NAME: &str = concat!("latch-codex-server/", env!("CARGO_PKG_VERSION"));

/// Exit code of [`run_codex_server`] when the app-server could not be started.
pub const EXIT_NOT_STARTED: i32 = crate::bridge::child::EXIT_NOT_STARTED;

/// Answers by Latch that are remembered so the front end's late answer to
/// the same request can be dropped.
const MAX_REMEMBERED_ANSWERS: usize = 1024;

/// Threads whose last known directory is remembered.
const MAX_REMEMBERED_THREADS: usize = 256;

/// Lines that are not JSON objects are logged this many times per direction.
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
    /// Longest Latch waits for a decision on one approval. After it, only
    /// the front end can answer.
    pub gate_deadline: Duration,
    /// Longest a report to the daemon may take.
    pub notify_deadline: Duration,
    /// Lines longer than this are passed on without being looked at.
    pub max_inspect_bytes: usize,
    /// Most approvals waiting for the daemon at once. Further ones are left
    /// to the front end.
    pub max_pending_gates: usize,
    /// After the front end closed: how long the app-server's remaining
    /// output is still passed on.
    pub drain_grace: Duration,
    /// How long [`run_codex_server`] waits for the app-server to exit by
    /// itself before stopping it.
    pub child_grace: Duration,
    /// Codex's version, when the caller knows it.
    pub harness_version: Option<String>,
    /// The front end's name. When `None`, the name the front end gives in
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
            max_inspect_bytes: 4 * 1024 * 1024,
            max_pending_gates: 32,
            drain_grace: Duration::from_secs(5),
            child_grace: Duration::from_secs(10),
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
    /// The front end closed its side, or could not be written to.
    ClientClosed,
    /// The app-server closed its side, or could not be written to.
    ServerClosed,
    /// Reading from the front end failed.
    ClientFailed(String),
    /// Reading from the app-server failed.
    ServerFailed(String),
}

/// Runs the proxy until the app-server closes, or the front end closed and
/// the app-server's remaining output was passed on.
///
/// `from_client` and `to_client` are the front end's side (normally this
/// process's standard input and output). `from_server` and `to_server` are
/// the app-server's standard output and input.
///
/// Both writers are closed before this returns. The thread that reads the
/// side that is still open may stay blocked in its read; the caller should
/// end the process, or close that side, after this returns.
pub fn run_proxy<CR, CW, SR, SW>(
    from_client: CR,
    to_client: CW,
    from_server: SR,
    to_server: SW,
    env: &ProxyEnv,
) -> ProxyEnd
where
    CR: Read + Send + 'static,
    CW: Write + Send + 'static,
    SR: Read + Send + 'static,
    SW: Write + Send + 'static,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, "codex-server"),
        None => HookLog::disabled(),
    };
    let session = Session { harness_version: env.harness_version.clone(), launched_by: env.launched_by.clone() };
    let shared = Arc::new(Shared {
        to_client: writer(to_client),
        to_server: writer(to_server),
        state: Mutex::new(State { session, ..State::default() }),
        env: env.clone(),
        log,
    });
    let (ended, wait) = mpsc::channel();

    let (for_client, client_ended) = (Arc::clone(&shared), ended.clone());
    let client_pump = std::thread::Builder::new().name("latch-codex-client".into()).spawn(move || {
        let _ = client_ended.send(pump_client(&for_client, from_client));
    });
    let (for_server, server_ended) = (Arc::clone(&shared), ended);
    let server_pump = std::thread::Builder::new().name("latch-codex-server".into()).spawn(move || {
        let _ = server_ended.send(pump_server(&for_server, from_server));
    });
    let end = match (client_pump, server_pump) {
        (Ok(_), Ok(_)) => wait.recv().unwrap_or(ProxyEnd::ServerFailed("the proxy threads ended".into())),
        (Err(error), _) | (_, Err(error)) => ProxyEnd::ServerFailed(format!("could not start a thread: {error}")),
    };
    // Closing the writers is what tells each side that the other is gone.
    close(&shared.to_server);
    if matches!(end, ProxyEnd::ClientClosed | ProxyEnd::ClientFailed(_)) {
        // The app-server may still be writing answers to what it was sent.
        let _ = wait.recv_timeout(env.drain_grace);
    }
    close(&shared.to_client);
    shared.log.info(&format!("ended: {end:?}"));
    end
}

/// Starts `command` (for example `codex app-server`) and runs the proxy
/// between the given front end streams and it. Returns the exit code for
/// the `latch codex-server` process: the app-server's own exit code when it
/// has one, [`EXIT_NOT_STARTED`] when it could not be started, 1 otherwise.
///
/// The app-server's standard error is passed through untouched. Nothing but
/// protocol lines is written to `to_client`.
pub fn run_codex_server<R, W>(from_client: R, to_client: W, command: &[OsString], env: &ProxyEnv) -> i32
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, "codex-server"),
        None => HookLog::disabled(),
    };
    let proxy_env = env.clone();
    run_child(command, &log, env.child_grace, move |server_out, server_in| {
        run_proxy(from_client, to_client, server_out, server_in, &proxy_env);
    })
}

struct Shared {
    to_client: Writer,
    to_server: Writer,
    state: Mutex<State>,
    env: ProxyEnv,
    log: HookLog,
}

#[derive(Default)]
struct State {
    /// Approval requests sent to the daemon and not answered by anyone yet.
    pending: HashMap<Id, Waiting>,
    /// Requests Latch answered. The front end's answer to one of these is
    /// dropped.
    latch_answered: VecDeque<Id>,
    /// Questions to the daemon that are still running.
    gates_running: usize,
    session: Session,
    /// The last directory seen for a thread, for events that carry none.
    thread_cwd: HashMap<String, String>,
}

/// What the proxy keeps for an approval request that is with the daemon.
struct Waiting {
    /// The secret sent with the question, with which it can be taken back.
    /// It is never logged.
    withdraw_key: String,
    /// Set when the daemon has answered the question, or could not be asked.
    over: Arc<AtomicBool>,
}

/// How often a question that the daemon does not know yet is taken back
/// again, and how long to wait in between: the answer from somewhere else
/// can come before the question has reached the daemon.
const TAKE_BACK_TRIES: u32 = 10;
const TAKE_BACK_PAUSE: Duration = Duration::from_millis(200);

/// Somebody else answered request `id`: forgets it, and takes the question
/// back from the daemon on a thread of its own, so that the phones stop
/// showing it. Latch's own answer, if one still comes, is dropped.
fn answered_elsewhere(shared: &Arc<Shared>, id: &Id) {
    let Some(waiting) = lock(&shared.state).pending.remove(id) else { return };
    let worker = Arc::clone(shared);
    let spawned = std::thread::Builder::new().name("latch-codex-withdraw".into()).spawn(move || {
        for _ in 0..TAKE_BACK_TRIES {
            if waiting.over.load(Ordering::SeqCst) {
                return;
            }
            let deadline = Deadline::after(Instant::now(), worker.env.notify_deadline);
            match take_back(&worker.env.socket_path, CLIENT_NAME, &waiting.withdraw_key, deadline) {
                Ok(true) => return worker.log.info("an approval that was answered elsewhere was taken back"),
                // Not with the daemon yet, or already over.
                Ok(false) => std::thread::sleep(TAKE_BACK_PAUSE),
                Err(problem) => {
                    return worker.log.warn(&format!("an approval answered elsewhere was not taken back: {problem}"))
                }
            }
        }
    });
    if let Err(error) = spawned {
        shared.log.warn(&format!("an approval answered elsewhere was not taken back: no thread: {error}"));
    }
}

/// What kind of message a line is, for the Codex protocol: an `id` is a
/// string or an integer. A line whose id is another kind of number is not
/// a message of this protocol, and is passed on like any line that cannot
/// be read.
fn head(line: &[u8]) -> Option<Head> {
    let head = Head::parse(line)?;
    match &head {
        Head::Request { id, .. } | Head::Response { id } if !is_codex_id(id) => None,
        _ => Some(head),
    }
}

fn is_codex_id(id: &Id) -> bool {
    let value = id.to_value();
    value.is_string() || value.is_i64() || value.is_u64()
}

/// Front end to app-server.
fn pump_client<R: Read>(shared: &Arc<Shared>, from_client: R) -> ProxyEnd {
    let mut reader = BufReader::new(from_client);
    let mut line = Vec::new();
    let mut odd_lines = 0;
    loop {
        match read_frame(&mut reader, shared.env.max_inspect_bytes, &mut line) {
            Ok(Frame::End) => return ProxyEnd::ClientClosed,
            Ok(Frame::Line) => {
                if !client_line_passes(shared, &line, &mut odd_lines) {
                    continue;
                }
                if !write_line(&shared.to_server, &line) {
                    return ProxyEnd::ServerClosed;
                }
            }
            Ok(Frame::TooLong) => {
                if !pass_long_line(&mut reader, &line, &shared.to_server) {
                    return ProxyEnd::ServerClosed;
                }
            }
            Err(error) => return ProxyEnd::ClientFailed(error.to_string()),
        }
    }
}

/// Looks at a line from the front end. `false` means the line is dropped:
/// it answers a request that Latch already answered.
fn client_line_passes(shared: &Arc<Shared>, line: &[u8], odd_lines: &mut u32) -> bool {
    match head(line) {
        Some(Head::Response { id }) => {
            {
                let mut state = lock(&shared.state);
                if let Some(position) = state.latch_answered.iter().position(|answered| *answered == id) {
                    state.latch_answered.remove(position);
                    shared.log.info("the front end's answer to a request Latch already answered was dropped");
                    return false;
                }
            }
            // The front end decided first. Latch's answer, if one comes, is
            // dropped, and the phones are told the question is over.
            answered_elsewhere(shared, &id);
        }
        Some(Head::Request { method, .. }) if method == INITIALIZE => {
            let client = params_of(line).and_then(|params| serde_json::from_value::<InitializeParams>(params).ok());
            if let Some(params) = client {
                let mut state = lock(&shared.state);
                if state.session.launched_by.is_none() {
                    state.session.launched_by = Some(shorten(&params.client_info.name));
                }
            }
        }
        Some(_) => {}
        None => warn_odd_line(shared, "front end", line, odd_lines),
    }
    true
}

/// App-server to front end.
fn pump_server<R: Read>(shared: &Arc<Shared>, from_server: R) -> ProxyEnd {
    let mut reader = BufReader::new(from_server);
    let mut line = Vec::new();
    let mut odd_lines = 0;
    loop {
        match read_frame(&mut reader, shared.env.max_inspect_bytes, &mut line) {
            Ok(Frame::End) => return ProxyEnd::ServerClosed,
            Ok(Frame::Line) => {
                // A bug in looking at the line must not stop the traffic.
                let looked = catch_unwind(AssertUnwindSafe(|| inspect_server_line(shared, &line, &mut odd_lines)));
                let follow_up = looked.unwrap_or_else(|payload| {
                    shared.log.error(&format!("a line was not looked at: panic: {}", panic_message(payload.as_ref())));
                    FollowUp::Nothing
                });
                // The line is passed on before Latch starts asking, so the
                // front end sees a request before anything Latch says about it.
                if !write_line(&shared.to_client, &line) {
                    return ProxyEnd::ClientClosed;
                }
                match follow_up {
                    FollowUp::Nothing => {}
                    FollowUp::Gate(gate) => spawn_gate(shared, *gate),
                    FollowUp::Turn(params) => report_turn(shared, params),
                }
            }
            Ok(Frame::TooLong) => {
                if !pass_long_line(&mut reader, &line, &shared.to_client) {
                    return ProxyEnd::ClientClosed;
                }
            }
            Err(error) => return ProxyEnd::ServerFailed(error.to_string()),
        }
    }
}

/// What to do once a line from the app-server has been passed on.
enum FollowUp {
    Nothing,
    /// Ask the daemon about this approval request.
    Gate(Box<PendingGate>),
    /// Report the end of this turn.
    Turn(TurnCompletedParams),
}

/// An approval request that is registered as waiting and not yet sent to
/// the daemon.
struct PendingGate {
    id: Id,
    request: ApprovalRequest,
    gate: crate::daemon::GateRequest,
    method: String,
    /// The secret with which the question can be taken back.
    withdraw_key: String,
    /// Set when the daemon has answered, or could not be asked.
    over: Arc<AtomicBool>,
}

/// Looks at a line from the app-server before it is passed on. An approval
/// request is registered here, so that an answer from the front end, however
/// fast, is seen as "the front end decided first".
fn inspect_server_line(shared: &Arc<Shared>, line: &[u8], odd_lines: &mut u32) -> FollowUp {
    let params = || params_of(line);
    match head(line) {
        Some(Head::Request { id, method }) => {
            // A new request under an id Latch answered before: the front
            // end's answer to this one must not be dropped, whatever the
            // request is.
            lock(&shared.state).latch_answered.retain(|answered| *answered != id);
            if !ApprovalRequest::is_approval_method(&method) {
                return FollowUp::Nothing;
            }
            match params().and_then(|params| ApprovalRequest::parse(&method, &params)) {
                Some(request) => register_gate(shared, id, request, &method)
                    .map_or(FollowUp::Nothing, |gate| FollowUp::Gate(Box::new(gate))),
                None => {
                    shared.log.info(&format!("{}: left to the front end", label(&method)));
                    FollowUp::Nothing
                }
            }
        }
        Some(Head::Notification { method }) if method == TURN_COMPLETED => {
            match params().and_then(|p| serde_json::from_value::<TurnCompletedParams>(p).ok()) {
                Some(params) => FollowUp::Turn(params),
                None => FollowUp::Nothing,
            }
        }
        Some(Head::Notification { method }) if method == SERVER_REQUEST_RESOLVED => {
            // Answered by another client of the same app-server, or withdrawn.
            let resolved = params()
                .and_then(|p| serde_json::from_value::<ServerRequestResolvedParams>(p).ok())
                .and_then(|params| Id::from_value(&params.request_id));
            if let Some(id) = resolved {
                answered_elsewhere(shared, &id);
            }
            FollowUp::Nothing
        }
        Some(_) => FollowUp::Nothing,
        None => {
            warn_odd_line(shared, "app-server", line, odd_lines);
            FollowUp::Nothing
        }
    }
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

/// Records an approval request as waiting for an answer. `None` when too
/// many are waiting already.
fn register_gate(shared: &Shared, id: Id, request: ApprovalRequest, method: &str) -> Option<PendingGate> {
    let method = label(method);
    let mut state = lock(&shared.state);
    if state.gates_running >= shared.env.max_pending_gates {
        shared.log.warn(&format!("{method}: left to the front end: too many approvals are waiting"));
        return None;
    }
    let thread = request.thread_id().to_owned();
    if let Some(cwd) = request.cwd() {
        if state.thread_cwd.len() >= MAX_REMEMBERED_THREADS && !state.thread_cwd.contains_key(&thread) {
            state.thread_cwd.clear();
        }
        state.thread_cwd.insert(thread.clone(), cwd.to_owned());
    }
    let gate = request.gate(&state.session, state.thread_cwd.get(&thread).map(String::as_str));
    state.gates_running += 1;
    let waiting = Waiting { withdraw_key: new_withdraw_key(), over: Arc::new(AtomicBool::new(false)) };
    let (withdraw_key, over) = (waiting.withdraw_key.clone(), Arc::clone(&waiting.over));
    state.pending.insert(id.clone(), waiting);
    Some(PendingGate { id, request, gate, method, withdraw_key, over })
}

/// Sends a registered approval request to the daemon on a new thread.
fn spawn_gate(shared: &Arc<Shared>, pending: PendingGate) {
    let PendingGate { id, request, gate, method, withdraw_key, over } = pending;
    let worker = Arc::clone(shared);
    let worker_id = id.clone();
    let spawned = std::thread::Builder::new().name("latch-codex-gate".into()).spawn(move || {
        let deadline = Deadline::after(Instant::now(), worker.env.gate_deadline);
        let asked = Instant::now();
        let answer = catch_unwind(AssertUnwindSafe(|| {
            ask_with_key(&worker.env.socket_path, CLIENT_NAME, gate, deadline, Some(withdraw_key))
        }));
        over.store(true, Ordering::SeqCst);
        lock(&worker.state).gates_running -= 1;
        let outcome = match answer {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(problem)) => {
                lock(&worker.state).pending.remove(&worker_id);
                worker.log.warn(&format!("{method}: left to the front end: {problem}"));
                return;
            }
            Err(payload) => {
                lock(&worker.state).pending.remove(&worker_id);
                worker
                    .log
                    .error(&format!("{method}: left to the front end: panic: {}", panic_message(payload.as_ref())));
                return;
            }
        };
        let summary = format!("{method}: {}", decision_summary(&outcome, asked));
        let Some(result) = request.response(&outcome) else {
            lock(&worker.state).pending.remove(&worker_id);
            worker.log.info(&format!("{summary}; left to the front end"));
            return;
        };
        {
            let mut state = lock(&worker.state);
            if state.pending.remove(&worker_id).is_none() {
                worker.log.info(&format!("{summary}; not used: the request was already answered"));
                return;
            }
            // From here on the front end's answer to this request is dropped,
            // so exactly one answer reaches the app-server.
            if state.latch_answered.len() >= MAX_REMEMBERED_ANSWERS {
                state.latch_answered.pop_front();
            }
            state.latch_answered.push_back(worker_id.clone());
        }
        if !write_line(&worker.to_server, &bare_result_line(&worker_id, &result)) {
            worker.log.warn(&format!("{summary}; not delivered: the app-server is gone"));
            return;
        }
        worker.log.info(&summary);
    });
    if let Err(error) = spawned {
        let mut state = lock(&shared.state);
        state.gates_running -= 1;
        state.pending.remove(&id);
        shared.log.warn(&format!("left to the front end: could not start a thread: {error}"));
    }
}

/// Reports the end of a turn on a new thread.
fn report_turn(shared: &Arc<Shared>, params: TurnCompletedParams) {
    let outcome = match params.turn.status.as_str() {
        "completed" => "completed",
        "interrupted" => "cancelled",
        "failed" => "failed",
        _ => return,
    };
    let message = params.turn.error.as_ref().and_then(|error| error.get("message")).and_then(|m| m.as_str());
    let summary =
        RunSummary { outcome: outcome.into(), message: message.map(shorten), duration_ms: params.turn.duration_ms };
    let agent = {
        let state = lock(&shared.state);
        let repo = state
            .thread_cwd
            .get(&params.thread_id)
            .map(Path::new)
            .filter(|dir| dir.is_absolute())
            .map(repo_info)
            .unwrap_or_default();
        AgentInfo {
            adapter: RPC_ADAPTER.into(),
            harness: HARNESS.into(),
            version: state.session.harness_version.clone(),
            session_id: params.thread_id,
            repo_name: repo.repo_name.clone(),
            worktree: repo.worktree_label(),
            launched_by: state.session.launched_by.clone(),
            bypass_mode: false,
            agent_id: None,
            agent_type: None,
        }
    };
    let worker = Arc::clone(shared);
    let _ = std::thread::Builder::new().name("latch-codex-notify".into()).spawn(move || {
        let deadline = Deadline::after(Instant::now(), worker.env.notify_deadline);
        let notice = Notice::RunComplete { summary };
        let socket = &worker.env.socket_path;
        match catch_unwind(AssertUnwindSafe(|| tell(socket, CLIENT_NAME, agent, notice, CAPABILITIES, deadline))) {
            Ok(Ok(())) => worker.log.info("turn/completed: sent"),
            Ok(Err(problem)) => worker.log.warn(&format!("turn/completed: not sent: {problem}")),
            Err(payload) => {
                worker.log.error(&format!("turn/completed: not sent: panic: {}", panic_message(payload.as_ref())))
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_kind_of_a_message_is_read_from_its_keys() {
        let id = |value: serde_json::Value| Id::from_value(&value).unwrap();
        let request = br#"{"id":7,"method":"item/tool/call","params":{"deep":[1,{"x":null}]},"trace":{"a":"b"}}"#;
        assert_eq!(head(request), Some(Head::Request { id: id(json!(7)), method: "item/tool/call".into() }));
        assert_eq!(
            head(br#"{"method":"turn/completed","params":{}}"#),
            Some(Head::Notification { method: "turn/completed".into() })
        );
        assert_eq!(
            head(br#"{"id":"abc","result":{"decision":"accept"}}"#),
            Some(Head::Response { id: id(json!("abc")) })
        );
        assert_eq!(
            head(br#"{"id":3,"error":{"code":-32601,"message":"no"}}"#),
            Some(Head::Response { id: id(json!(3)) })
        );
        assert_eq!(head(br#"{"id":3}"#), Some(Head::Other));
        assert_eq!(head(br#"{"id":null,"method":"x"}"#), Some(Head::Notification { method: "x".into() }));
        assert_eq!(head(b"{}"), Some(Head::Other));
        for bad in
            [&b"[1,2]"[..], b"", b"not json", br#"{"id":1.5,"method":"x"}"#, br#"{"id":1,"method":2}"#, b"{\"id\":1"]
        {
            assert_eq!(head(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        // An id that is not a whole number is not an id of this protocol.
        assert_eq!(head(br#"{"id":1.5,"result":{}}"#), None);
        assert_eq!(head(br#"{"id":-4,"result":{}}"#), Some(Head::Response { id: id(json!(-4)) }));
    }

    #[test]
    fn ids_keep_their_type() {
        let id = |value: serde_json::Value| Id::from_value(&value).unwrap();
        assert_ne!(id(json!(1)), id(json!("1")));
        assert_eq!(id(json!("1")).json(), "\"1\"");
        assert_eq!(id(json!(1)).json(), "1");
    }

    #[test]
    fn the_default_limits_are_sane() {
        let env = ProxyEnv::for_home(Path::new("/latch-home"));
        assert_eq!(env.socket_path, Path::new("/latch-home/latchd.sock"));
        assert!(env.notify_deadline < env.gate_deadline);
        assert!(env.max_inspect_bytes >= 1024 * 1024);
        assert!(env.max_pending_gates > 0);
    }
}
