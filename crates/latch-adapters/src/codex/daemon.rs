//! Asking `latchd` on behalf of Codex. Shared by the hook and the
//! app-server proxy.

use std::path::Path;
use std::time::Duration;

use latch_client::Client;
use latch_proto::event::{AgentInfo, Capabilities, DiffSummary};
use latch_proto::local::{ActionInput, GateOutcome, Notice, Operation, Outcome};

use crate::failopen::Deadline;

/// Longest wait for the daemon's reply to `hello`.
const HELLO_WAIT: Duration = Duration::from_secs(2);

/// Time kept between the daemon's latest possible answer and the caller's
/// own deadline, for the reply to travel and be written out.
const REPLY_MARGIN: Duration = Duration::from_secs(2);

/// Everything in one `gate` request except the time limit.
#[derive(Debug, Clone, PartialEq)]
pub struct GateRequest {
    /// Who is asking.
    pub agent: AgentInfo,
    /// What they want to do.
    pub action: ActionInput,
    /// What this adapter can carry out for the action.
    pub capabilities: Capabilities,
    /// Size of the change, for file edits.
    pub diff: Option<DiffSummary>,
}

/// Connects, greets, and asks the daemon about one action. The daemon is
/// told to answer before `deadline`.
pub(crate) fn ask(
    socket: &Path,
    client_name: &str,
    request: GateRequest,
    deadline: Deadline,
) -> Result<GateOutcome, String> {
    // Connect first: when the daemon is not running, which is the common
    // failure, nothing else is done.
    let mut client = connect(socket, client_name, deadline)?;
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
        mode: Default::default(),
    };
    match client.call(operation, left).map_err(|e| e.to_string())? {
        Outcome::Gate { outcome } => Ok(outcome),
        Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
        _ => Err("latchd sent a reply of the wrong kind".into()),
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
    let mut client = connect(socket, client_name, deadline)?;
    match client
        .call(Operation::Notify { agent, notice, capabilities: Default::default() }, deadline.remaining())
        .map_err(|e| e.to_string())?
    {
        Outcome::Ok => Ok(()),
        Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
        _ => Err("latchd sent a reply of the wrong kind".into()),
    }
}

fn connect(socket: &Path, client_name: &str, deadline: Deadline) -> Result<Client, String> {
    Client::connect_and_greet(socket, client_name, HELLO_WAIT.min(deadline.remaining())).map_err(|e| e.to_string())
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

/// A name from Codex made safe for the log: letters, digits, `_`, `-`, `.`,
/// `:` and `/` only, and at most 64 characters. Tool, event and method names
/// fit; anything else is not worth writing down.
pub(crate) fn label(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "_-.:/".contains(*c)).take(64).collect();
    if cleaned.is_empty() {
        "(unnamed)".to_owned()
    } else {
        cleaned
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
        assert_eq!(label("item/commandExecution/requestApproval"), "item/commandExecution/requestApproval");
        assert_eq!(label("Bash; rm -rf /\n"), "Bashrm-rf/");
        assert_eq!(label("\n"), "(unnamed)");
        assert_eq!(label(&"x".repeat(200)).len(), 64);
    }
}
