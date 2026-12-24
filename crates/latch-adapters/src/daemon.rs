//! Talking to `latchd`: the one place where adapters build requests of the
//! local protocol and read its replies.
//!
//! Every adapter asks the same two things. [`ask`] sends a `gate` (may this
//! action run?) and returns the daemon's decision. [`tell`] sends a `notify`
//! (something happened) and returns once the daemon has taken it; for an
//! adapter that reports what its runs do, [`tell_of_run`] sends a `run` as
//! well. All open
//! their own connection through [`latch_client::Client`], greet, make one
//! call and close. Both are given a [`Deadline`] and never wait past it.
//!
//! The protocol bridges need a question they can take back while it waits;
//! that variant is built on the pieces here and lives with the bridges.
//!
//! Also here: the small text helpers every adapter needs before something
//! goes into a notice or into the log.

use std::path::Path;
use std::time::Duration;

use latch_client::Client;
use latch_proto::event::{AgentInfo, Capabilities, DiffSummary};
use latch_proto::local::{
    ActionInput, DecidedBy, GateMode, GateOutcome, Notice, Operation, Outcome, RunRef, RunReport, Verdict,
};

use crate::failopen::Deadline;

/// Longest wait for the daemon's reply to `hello`.
pub(crate) const HELLO_WAIT: Duration = Duration::from_secs(2);

/// Time kept between the daemon's latest possible answer and the caller's
/// own deadline, for the reply to travel and be written out.
const REPLY_MARGIN: Duration = Duration::from_secs(2);

/// Longest text sent in a notice, in characters. The daemon may cut further.
pub const MAX_NOTICE_CHARS: usize = 2000;

/// Everything in one `gate` request except the time limit.
#[derive(Debug, Clone, PartialEq)]
pub struct GateRequest {
    /// Who is asking.
    pub agent: AgentInfo,
    /// What they want to do, with the tool under the name Latch policy uses.
    pub action: ActionInput,
    /// What this adapter can carry out for the action.
    pub capabilities: Capabilities,
    /// Size of the change, for file edits, when the adapter can count it.
    pub diff: Option<DiffSummary>,
    /// The run it belongs to, from an adapter that reports runs.
    pub run: Option<RunRef>,
}

/// Connects, greets, and asks the daemon about one action. The daemon is
/// told to answer before `deadline`.
pub fn ask(socket: &Path, client_name: &str, request: GateRequest, deadline: Deadline) -> Result<GateOutcome, String> {
    ask_with_key(socket, client_name, request, deadline, None)
}

/// As [`ask`], with a withdraw key (`latch_proto::local::new_withdraw_key`)
/// that lets the caller take the question back from another thread with
/// [`take_back`] while this call still waits.
pub fn ask_with_key(
    socket: &Path,
    client_name: &str,
    request: GateRequest,
    deadline: Deadline,
    withdraw_key: Option<String>,
) -> Result<GateOutcome, String> {
    // Connect first: when the daemon is not running, which is the common
    // failure, nothing else is done.
    let mut client = connect(socket, client_name, deadline)?;
    let mut operation = gate_operation(request, deadline)?;
    if let Operation::Gate { withdraw_key: key, .. } = &mut operation {
        *key = withdraw_key;
    }
    gate_outcome(client.call(operation, deadline.remaining()).map_err(|e| e.to_string())?)
}

/// Takes back the question that was asked with `withdraw_key`, on a
/// connection of its own: the phones stop showing it, and the call that
/// waits for it is answered "no decision". `Ok(false)` when the daemon has
/// no such question waiting any more.
///
/// The key is never part of an error text.
pub fn take_back(socket: &Path, client_name: &str, withdraw_key: &str, deadline: Deadline) -> Result<bool, String> {
    let mut client = connect(socket, client_name, deadline)?;
    let operation = Operation::Withdraw { event_id: None, withdraw_key: Some(withdraw_key.to_owned()) };
    match client.call(operation, deadline.remaining()).map_err(|e| e.to_string())? {
        Outcome::Ok => Ok(true),
        Outcome::Error { code: latch_proto::local::LocalErrorCode::NotFound, .. } => Ok(false),
        other => Err(unexpected(other)),
    }
}

/// Connects, greets, and reports something that needs no decision.
/// `capabilities` say what the caller does with later `gate` answers.
pub fn tell(
    socket: &Path,
    client_name: &str,
    agent: AgentInfo,
    notice: Notice,
    capabilities: Capabilities,
    deadline: Deadline,
) -> Result<(), String> {
    let mut client = connect(socket, client_name, deadline)?;
    match client
        .call(Operation::Notify { agent, notice, capabilities, run: None }, deadline.remaining())
        .map_err(|e| e.to_string())?
    {
        Outcome::Ok => Ok(()),
        other => Err(unexpected(other)),
    }
}

/// What a hook of a harness that reports its runs has to tell.
#[derive(Debug, Clone, PartialEq)]
pub struct Telling {
    pub agent: AgentInfo,
    pub run: RunRef,
    /// What happened to the run.
    pub report: Option<RunReport>,
    /// What the phones may be told.
    pub notice: Option<Notice>,
}

/// Connects, greets, and sends what happened to a run, then the notice.
///
/// Nothing hangs on the report: a daemon from before it answers with an
/// error, and the notice goes out all the same.
pub fn tell_of_run(
    socket: &Path,
    client_name: &str,
    telling: Telling,
    capabilities: Capabilities,
    deadline: Deadline,
) -> Result<(), String> {
    let mut client = connect(socket, client_name, deadline)?;
    let mut send = |operation| match client.call(operation, deadline.remaining()) {
        Ok(Outcome::Ok) => Ok(()),
        Ok(other) => Err(unexpected(other)),
        Err(error) => Err(error.to_string()),
    };
    let Telling { agent, run, report, notice } = telling;
    let reported = report.map_or(Ok(()), |report| {
        send(Operation::Run { agent: agent.clone(), run: run.clone(), report })
            .map_err(|problem| format!("the state of the run: {problem}"))
    });
    let noticed =
        notice.map_or(Ok(()), |notice| send(Operation::Notify { agent, notice, capabilities, run: Some(run) }));
    noticed.and(reported)
}

fn connect(socket: &Path, client_name: &str, deadline: Deadline) -> Result<Client, String> {
    Client::connect_and_greet(socket, client_name, HELLO_WAIT.min(deadline.remaining())).map_err(|e| e.to_string())
}

/// The `gate` operation for `request`, with the longest wait the daemon is
/// allowed: what is left until `deadline`, less a margin for the reply.
pub(crate) fn gate_operation(request: GateRequest, deadline: Deadline) -> Result<Operation, String> {
    let left = deadline.remaining();
    let max_wait = left.saturating_sub(REPLY_MARGIN.min(left / 4));
    if max_wait.is_zero() {
        return Err("no time left to ask latchd".into());
    }
    Ok(Operation::Gate {
        agent: request.agent,
        action: request.action,
        capabilities: request.capabilities,
        diff: request.diff,
        max_wait_ms: Some(max_wait.as_millis() as u64),
        mode: GateMode::Decide,
        withdraw_key: None,
        run: request.run,
    })
}

/// The decision in the daemon's reply to a `gate`.
pub(crate) fn gate_outcome(reply: Outcome) -> Result<GateOutcome, String> {
    match reply {
        Outcome::Gate { outcome } => Ok(outcome),
        other => Err(unexpected(other)),
    }
}

/// Why a reply is not the one that was expected.
fn unexpected(reply: Outcome) -> String {
    match reply {
        Outcome::Error { code, message } => format!("latchd answered with an error ({code:?}): {message}"),
        _ => "latchd sent a reply of the wrong kind".into(),
    }
}

/// Cuts text to [`MAX_NOTICE_CHARS`] characters.
pub fn shorten(text: &str) -> String {
    match text.char_indices().nth(MAX_NOTICE_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// A name from the other side made safe for the log and for use as an
/// identifier: letters, digits, `_`, `-`, `.`, `:` and `/` only, and at
/// most 64 characters. Tool, event, method and program names fit; anything
/// else is not worth writing down.
pub fn label(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "_-.:/".contains(*c)).take(64).collect();
    if cleaned.is_empty() {
        "(unnamed)".to_owned()
    } else {
        cleaned
    }
}

/// The verdict as a word for the log. A verdict this build does not know
/// is `ask`: the adapters treat it as "no decision", which leaves the
/// action to the harness.
pub fn verdict_word(outcome: &GateOutcome) -> &'static str {
    match outcome.verdict {
        Verdict::Allow => "allow",
        Verdict::Deny => "deny",
        _ => "ask",
    }
}

/// Who decided, as the word the protocol uses on the wire (`phone`,
/// `policy`, ...). Read from the value's own wire form, so a value added to
/// the protocol later needs no change here.
pub fn decided_by_word(decided_by: DecidedBy) -> String {
    match serde_json::to_value(decided_by) {
        Ok(serde_json::Value::String(word)) => word,
        _ => "unknown".to_owned(),
    }
}

/// The line every adapter logs for a decision: verdict, who decided, and
/// how long the daemon took.
pub(crate) fn decision_summary(outcome: &GateOutcome, asked: std::time::Instant) -> String {
    format!("{} (decided by {:?}) after {} ms", verdict_word(outcome), outcome.decided_by, asked.elapsed().as_millis())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn request() -> GateRequest {
        GateRequest {
            agent: AgentInfo {
                adapter: "A1".into(),
                harness: "test".into(),
                version: None,
                session_id: "s".into(),
                repo_name: None,
                worktree: None,
                launched_by: None,
                bypass_mode: false,
                agent_id: None,
                agent_type: None,
            },
            action: ActionInput { tool: "Bash".into(), command: Some("ls".into()), args: None, cwd: None },
            capabilities: Capabilities::default(),
            diff: None,
            run: None,
        }
    }

    #[test]
    fn the_daemon_is_told_to_answer_before_the_callers_deadline() {
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(600));
        let Ok(Operation::Gate { max_wait_ms: Some(wait), action, .. }) = gate_operation(request(), deadline) else {
            panic!("not a gate")
        };
        assert_eq!(action.command.as_deref(), Some("ls"));
        // Two seconds are kept for the reply.
        assert!((597_000..=598_000).contains(&wait), "{wait}");
        // A short deadline keeps a quarter of what is left.
        let deadline = Deadline::after(Instant::now(), Duration::from_millis(400));
        let Ok(Operation::Gate { max_wait_ms: Some(wait), .. }) = gate_operation(request(), deadline) else {
            panic!("not a gate")
        };
        assert!(wait > 0 && wait <= 300, "{wait}");
        // No time left: nothing is asked.
        let passed = Deadline::after(Instant::now() - Duration::from_secs(2), Duration::from_secs(1));
        assert_eq!(gate_operation(request(), passed), Err("no time left to ask latchd".to_owned()));
    }

    #[test]
    fn only_a_gate_reply_is_a_decision() {
        let outcome = GateOutcome {
            verdict: Verdict::Deny,
            decided_by: DecidedBy::Phone,
            reason: Some("no".into()),
            edited_args: None,
            event_id: None,
            stop_run: false,
        };
        assert_eq!(gate_outcome(Outcome::Gate { outcome: outcome.clone() }), Ok(outcome));
        assert_eq!(gate_outcome(Outcome::Ok), Err("latchd sent a reply of the wrong kind".to_owned()));
    }

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        let cut = shorten(&"é".repeat(MAX_NOTICE_CHARS + 10));
        assert_eq!(cut.chars().count(), MAX_NOTICE_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert_eq!(shorten("short"), "short");
    }

    #[test]
    fn labels_keep_only_safe_characters() {
        assert_eq!(label("item/commandExecution/requestApproval"), "item/commandExecution/requestApproval");
        assert_eq!(label("session/request_permission"), "session/request_permission");
        assert_eq!(label("mcp__github__create_issue"), "mcp__github__create_issue");
        assert_eq!(label("Bash; rm -rf /\n"), "Bashrm-rf/");
        assert_eq!(label("\n"), "(unnamed)");
        assert_eq!(label(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn who_decided_is_the_protocols_own_word() {
        assert_eq!(decided_by_word(DecidedBy::Phone), "phone");
        assert_eq!(decided_by_word(DecidedBy::Policy), "policy");
        assert_eq!(decided_by_word(DecidedBy::Timeout), "timeout");
    }
}
