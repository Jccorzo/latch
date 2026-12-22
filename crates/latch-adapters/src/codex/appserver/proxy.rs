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
//!   prompt decides.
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

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use latch_proto::event::{AgentInfo, RunSummary};
use latch_proto::local::{Notice, Verdict};

use super::approval::{ApprovalRequest, Session};
use super::protocol::{
    response_line, Head, Incoming, InitializeParams, RequestId, ServerRequestResolvedParams, TurnCompletedParams,
    INITIALIZE, SERVER_REQUEST_RESOLVED, TURN_COMPLETED,
};
use crate::codex::daemon::{ask, label, shorten, tell};
use crate::codex::{HARNESS, RPC_ADAPTER};
use crate::failopen::{panic_message, Deadline};
use crate::hooklog::{default_log_path, HookLog};
use crate::repo::repo_info;

/// The name this adapter gives in `hello`.
pub const CLIENT_NAME: &str = concat!("latch-codex-server/", env!("CARGO_PKG_VERSION"));

/// Exit code of [`run_codex_server`] when the app-server could not be started.
pub const EXIT_NOT_STARTED: i32 = 127;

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
        to_client: Mutex::new(Some(Box::new(to_client) as Box<dyn Write + Send>)),
        to_server: Mutex::new(Some(Box::new(to_server) as Box<dyn Write + Send>)),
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
    drop(lock(&shared.to_server).take());
    if matches!(end, ProxyEnd::ClientClosed | ProxyEnd::ClientFailed(_)) {
        // The app-server may still be writing answers to what it was sent.
        let _ = wait.recv_timeout(env.drain_grace);
    }
    drop(lock(&shared.to_client).take());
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
    let Some((program, arguments)) = command.split_first() else {
        log.error("not started: no app-server command was given");
        return EXIT_NOT_STARTED;
    };
    let spawned = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            log.error(&format!("not started: the app-server command could not be run: {error}"));
            return EXIT_NOT_STARTED;
        }
    };
    let (Some(server_in), Some(server_out)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return EXIT_NOT_STARTED;
    };
    run_proxy(from_client, to_client, server_out, server_in, env);

    // Its input is closed now. Give it time to finish, then stop it.
    let waited = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) if waited.elapsed() < env.child_grace => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return 1;
            }
        }
    }
}

type Writer = Mutex<Option<Box<dyn Write + Send>>>;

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
    pending: HashSet<RequestId>,
    /// Requests Latch answered. The front end's answer to one of these is
    /// dropped.
    latch_answered: VecDeque<RequestId>,
    /// Questions to the daemon that are still running.
    gates_running: usize,
    session: Session,
    /// The last directory seen for a thread, for events that carry none.
    thread_cwd: HashMap<String, String>,
}

/// Locks a mutex, also after a thread panicked while holding it. The data
/// behind these locks stays usable: at worst one answer is lost.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One step of reading.
enum Frame {
    /// A whole line, with its line break when it had one.
    Line,
    /// The start of a line longer than the limit. The rest is unread.
    TooLong,
    /// The stream ended.
    End,
}

fn read_frame<R: BufRead>(reader: &mut R, limit: usize, line: &mut Vec<u8>) -> std::io::Result<Frame> {
    line.clear();
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(if line.is_empty() { Frame::End } else { Frame::Line });
        }
        match available.iter().position(|byte| *byte == b'\n') {
            Some(index) => {
                line.extend_from_slice(&available[..=index]);
                reader.consume(index + 1);
                return Ok(if line.len() > limit + 1 { Frame::TooLong } else { Frame::Line });
            }
            None => {
                let count = available.len();
                line.extend_from_slice(available);
                reader.consume(count);
                if line.len() > limit {
                    return Ok(Frame::TooLong);
                }
            }
        }
    }
}

/// Writes the start of a long line and copies the rest of it, up to and
/// including its line break, without keeping it in memory.
fn copy_long_line<R: BufRead>(reader: &mut R, start: &[u8], writer: &mut dyn Write) -> std::io::Result<()> {
    writer.write_all(start)?;
    if start.last() != Some(&b'\n') {
        loop {
            let available = match reader.fill_buf() {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if available.is_empty() {
                break;
            }
            let (count, done) = match available.iter().position(|byte| *byte == b'\n') {
                Some(index) => (index + 1, true),
                None => (available.len(), false),
            };
            writer.write_all(&available[..count])?;
            reader.consume(count);
            if done {
                break;
            }
        }
    }
    writer.flush()
}

/// Writes one whole line. `false` when the other side is gone.
fn write_line(writer: &Writer, line: &[u8]) -> bool {
    match lock(writer).as_mut() {
        Some(out) => out.write_all(line).and_then(|()| out.flush()).is_ok(),
        None => false,
    }
}

/// Front end to app-server.
fn pump_client<R: Read>(shared: &Shared, from_client: R) -> ProxyEnd {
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
                let copied = match lock(&shared.to_server).as_mut() {
                    Some(out) => copy_long_line(&mut reader, &line, out.as_mut()).is_ok(),
                    None => false,
                };
                if !copied {
                    return ProxyEnd::ServerClosed;
                }
            }
            Err(error) => return ProxyEnd::ClientFailed(error.to_string()),
        }
    }
}

/// Looks at a line from the front end. `false` means the line is dropped:
/// it answers a request that Latch already answered.
fn client_line_passes(shared: &Shared, line: &[u8], odd_lines: &mut u32) -> bool {
    match Head::parse(line) {
        Some(Head::Response { id }) => {
            let mut state = lock(&shared.state);
            if let Some(position) = state.latch_answered.iter().position(|answered| *answered == id) {
                state.latch_answered.remove(position);
                shared.log.info("the front end's answer to a request Latch already answered was dropped");
                return false;
            }
            // The front end decided first. Latch's answer, if one comes, is dropped.
            state.pending.remove(&id);
        }
        Some(Head::Request { method, .. }) if method == INITIALIZE => {
            let client = serde_json::from_slice::<Incoming>(line)
                .ok()
                .and_then(|message| serde_json::from_value::<InitializeParams>(message.params).ok());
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
                let copied = match lock(&shared.to_client).as_mut() {
                    Some(out) => copy_long_line(&mut reader, &line, out.as_mut()).is_ok(),
                    None => false,
                };
                if !copied {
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
    id: RequestId,
    request: ApprovalRequest,
    gate: crate::codex::daemon::GateRequest,
    method: String,
}

/// Looks at a line from the app-server before it is passed on. An approval
/// request is registered here, so that an answer from the front end, however
/// fast, is seen as "the front end decided first".
fn inspect_server_line(shared: &Shared, line: &[u8], odd_lines: &mut u32) -> FollowUp {
    let params = || serde_json::from_slice::<Incoming>(line).ok().map(|message| message.params);
    match Head::parse(line) {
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
            if let Some(params) = params().and_then(|p| serde_json::from_value::<ServerRequestResolvedParams>(p).ok()) {
                lock(&shared.state).pending.remove(&params.request_id);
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
fn register_gate(shared: &Shared, id: RequestId, request: ApprovalRequest, method: &str) -> Option<PendingGate> {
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
    state.pending.insert(id.clone());
    Some(PendingGate { id, request, gate, method })
}

/// Sends a registered approval request to the daemon on a new thread.
fn spawn_gate(shared: &Arc<Shared>, pending: PendingGate) {
    let PendingGate { id, request, gate, method } = pending;
    let worker = Arc::clone(shared);
    let worker_id = id.clone();
    let spawned = std::thread::Builder::new().name("latch-codex-gate".into()).spawn(move || {
        let deadline = Deadline::after(Instant::now(), worker.env.gate_deadline);
        let asked = Instant::now();
        let answer = catch_unwind(AssertUnwindSafe(|| ask(&worker.env.socket_path, CLIENT_NAME, gate, deadline)));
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
        let verdict = match outcome.verdict {
            Verdict::Allow => "allow",
            Verdict::Deny => "deny",
            Verdict::Ask => "ask",
        };
        let summary = format!(
            "{method}: {verdict} (decided by {:?}) after {} ms",
            outcome.decided_by,
            asked.elapsed().as_millis()
        );
        let Some(result) = request.response(&outcome) else {
            lock(&worker.state).pending.remove(&worker_id);
            worker.log.info(&format!("{summary}; left to the front end"));
            return;
        };
        {
            let mut state = lock(&worker.state);
            if !state.pending.remove(&worker_id) {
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
        let mut line = response_line(&worker_id, &result);
        line.push('\n');
        if !write_line(&worker.to_server, line.as_bytes()) {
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
        }
    };
    let worker = Arc::clone(shared);
    let _ = std::thread::Builder::new().name("latch-codex-notify".into()).spawn(move || {
        let deadline = Deadline::after(Instant::now(), worker.env.notify_deadline);
        let notice = Notice::RunComplete { summary };
        match catch_unwind(AssertUnwindSafe(|| tell(&worker.env.socket_path, CLIENT_NAME, agent, notice, deadline))) {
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
    use std::io::Cursor;

    use super::*;

    fn frames(input: &[u8], limit: usize) -> Vec<(String, &'static str)> {
        // A small buffer, so lines span several reads.
        let mut reader = BufReader::with_capacity(4, Cursor::new(input.to_vec()));
        let mut line = Vec::new();
        let mut seen = Vec::new();
        loop {
            match read_frame(&mut reader, limit, &mut line).unwrap() {
                Frame::End => return seen,
                Frame::Line => seen.push((String::from_utf8(line.clone()).unwrap(), "line")),
                Frame::TooLong => {
                    let mut whole = Vec::new();
                    copy_long_line(&mut reader, &line, &mut whole).unwrap();
                    seen.push((String::from_utf8(whole).unwrap(), "long"));
                }
            }
        }
    }

    #[test]
    fn lines_are_split_at_line_breaks_and_keep_them() {
        assert_eq!(
            frames(b"{\"a\":1}\n\n{\"b\":2}\r\nlast", 100),
            vec![
                ("{\"a\":1}\n".to_owned(), "line"),
                ("\n".to_owned(), "line"),
                ("{\"b\":2}\r\n".to_owned(), "line"),
                ("last".to_owned(), "line"),
            ]
        );
        assert!(frames(b"", 100).is_empty());
    }

    #[test]
    fn a_long_line_is_copied_whole_and_the_next_line_is_not_lost() {
        let long = "x".repeat(50);
        let input = format!("short\n{long}\nnext\n{long}");
        assert_eq!(
            frames(input.as_bytes(), 10),
            vec![
                ("short\n".to_owned(), "line"),
                (format!("{long}\n"), "long"),
                ("next\n".to_owned(), "line"),
                (long.clone(), "long"),
            ]
        );
        // Exactly at the limit is still a line.
        assert_eq!(frames(b"0123456789\n", 10), vec![("0123456789\n".to_owned(), "line")]);
        assert_eq!(frames(b"0123456789a\n", 10), vec![("0123456789a\n".to_owned(), "long")]);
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
