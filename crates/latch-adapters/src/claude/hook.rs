//! The body of `latch hook claude`.
//!
//! Claude Code starts this once per hook event, writes the event as JSON to
//! standard input, and reads the answer from standard output and the exit
//! code. What each event does:
//!
//! - `PreToolUse`: ask `latchd` whether the tool call may run, and print the
//!   decision. `allow` and `deny` are printed; `ask` prints nothing, so
//!   Claude Code uses its own permission prompt.
//! - `PermissionRequest`: Claude Code is about to ask the user, or to refuse
//!   the call because nobody can be asked. Handled like `PreToolUse`, with
//!   the answer in the format of this event. The installer does not register
//!   it by default; see [`GateOn`].
//! - `Notification`, `Stop`, `SubagentStop`: tell `latchd`, print nothing.
//! - `PostToolUse`: nothing. The local protocol has no message for a finished
//!   tool call, and `latchd` already sees every call through `PreToolUse`,
//!   which is what repeat detection needs. The installer does not register
//!   this event, so no process is started for it.
//! - Anything else: nothing.
//!
//! Failing open: whatever goes wrong (no daemon, a slow daemon, input that
//! cannot be read or understood, a bug in this code), the hook prints nothing
//! and exits with 0. Claude Code then behaves as if Latch were not installed.
//! The hook never exits with 2, which Claude Code reads as "block".

use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use latch_client::Client;
use latch_proto::event::{AgentInfo, Capabilities, RunSummary};
use latch_proto::local::{ActionInput, GateOutcome, Notice, Operation, Outcome, Verdict};

use super::input::{Event, HookInput};
use super::install::{GATE_HOOK_TIMEOUT_SECS, NOTIFY_HOOK_TIMEOUT_SECS};
use super::output::{permission_request_output, pre_tool_use_output};
use super::{ADAPTER, HARNESS};
use crate::failopen::{panic_message, run_with_deadline, Deadline, Guarded};
use crate::hooklog::{default_log_path, HookLog};
use crate::repo::repo_info;

/// The exit code of the hook. It is the same on every path.
pub const EXIT_OK: i32 = 0;

/// The name this adapter gives in `hello`.
pub const CLIENT_NAME: &str = concat!("latch-hook-claude/", env!("CARGO_PKG_VERSION"));

/// Longest wait for the daemon's reply to `hello`.
const HELLO_WAIT: Duration = Duration::from_secs(2);

/// Time kept between the daemon's latest possible answer and the hook's own
/// deadline, for the reply to travel and be printed.
const REPLY_MARGIN: Duration = Duration::from_secs(2);

/// Tools whose command line is copied into `ActionInput::command`.
const SHELL_TOOLS: &[&str] = &["Bash", "PowerShell"];

/// Tools that are never sent for a decision. `AskUserQuestion` is a question
/// to the user, not an action: an `allow` cannot answer it.
const NOT_GATED: &[&str] = &["AskUserQuestion"];

/// Notification types that only confirm something the user just did, or that
/// need nothing from them. They are not forwarded.
const QUIET_NOTIFICATIONS: &[&str] =
    &["auth_success", "elicitation_complete", "elicitation_response", "quota_auto_resume_fired"];

/// Longest text sent in a notice, in characters. The daemon may cut further.
const MAX_NOTICE_CHARS: usize = 2000;

/// What this adapter can carry out for a pending tool call. It cannot stop a
/// running session from outside a hook call, so `can_cancel` is false.
const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false };

/// Which hook events ask `latchd` for a decision.
///
/// Claude Code has two events a hook can answer. `PreToolUse` fires before
/// every tool call, in every permission mode. `PermissionRequest` fires only
/// when Claude Code itself would ask the user (or, with nobody to ask, would
/// refuse). Why [`GateOn::EveryToolCall`] is the default is written in
/// `docs/claude-code.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GateOn {
    /// Every `PreToolUse` is sent to the daemon. A `PermissionRequest`, if
    /// the user registered that event too, is sent as well: it only fires
    /// for a call the daemon left to Claude Code.
    #[default]
    EveryToolCall,
    /// `PermissionRequest` is sent to the daemon. `PreToolUse` is sent only
    /// in `bypassPermissions` mode, where Claude Code asks nothing and that
    /// event is the one place a call can be stopped. In the other modes the
    /// same call would otherwise reach the phone twice.
    ///
    /// To verify: that `PermissionRequest` stays silent in
    /// `bypassPermissions` mode was not seen in a real run. If it fired
    /// there too, a call the daemon left open would be asked about twice.
    PermissionPrompts,
}

/// Where the hook finds the daemon and how long it may take. Build one with
/// [`HookEnv::for_home`] or [`HookEnv::from_process`], then change fields.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HookEnv {
    /// The daemon's socket.
    pub socket_path: PathBuf,
    /// The diagnostics log. `None` turns logging off.
    pub log_path: Option<PathBuf>,
    /// Longest a `PreToolUse` or `PermissionRequest` call may take from start
    /// to finish. Must be shorter than the `timeout` the installer writes
    /// for those hooks.
    pub gate_deadline: Duration,
    /// Longest any other event may take from start to finish.
    pub notify_deadline: Duration,
    /// Longest wait for Claude Code to finish writing the input.
    pub input_deadline: Duration,
    /// Input larger than this is not read, and the hook gives no answer.
    pub max_input_bytes: usize,
    /// Claude Code's version, when the caller knows it. The hook input does
    /// not carry it.
    pub harness_version: Option<String>,
    /// The tool that started Claude Code, when the caller knows it.
    pub launched_by: Option<String>,
    /// Which events ask the daemon. Must match what was installed.
    pub gate_on: GateOn,
}

impl HookEnv {
    /// Settings for a given Latch home directory, with the default limits.
    pub fn for_home(latch_home: &Path) -> Self {
        HookEnv {
            socket_path: latch_home.join("latchd.sock"),
            log_path: Some(default_log_path(latch_home)),
            gate_deadline: Duration::from_secs(GATE_HOOK_TIMEOUT_SECS - 10),
            notify_deadline: Duration::from_secs(NOTIFY_HOOK_TIMEOUT_SECS - 4),
            input_deadline: Duration::from_secs(5),
            max_input_bytes: 16 * 1024 * 1024,
            harness_version: None,
            launched_by: None,
            gate_on: GateOn::default(),
        }
    }

    /// Settings for this process: `$LATCH_HOME`, or `~/.latch`.
    pub fn from_process() -> Self {
        Self::for_home(&latch_client::latch_home())
    }
}

/// Handles one hook call. Reads the event from `stdin`, prints at most one
/// line of JSON to `stdout`, and returns the process's exit code, which is
/// always [`EXIT_OK`].
///
/// Nothing but the answer is ever written to `stdout`. Diagnostics go to the
/// log file named in `env`.
pub fn run_hook<R, W>(stdin: R, mut stdout: W, env: &HookEnv) -> i32
where
    R: Read + Send + 'static,
    W: Write,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, "claude"),
        None => HookLog::disabled(),
    };
    let started = Instant::now();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if let Some(mut line) = decide(stdin, env, &log, started) {
            line.push('\n');
            if let Err(error) = stdout.write_all(line.as_bytes()).and_then(|()| stdout.flush()) {
                log.warn(&format!("the answer could not be written to standard output: {error}"));
            }
        }
    }));
    if let Err(payload) = outcome {
        log.error(&format!("no decision: panic: {}", panic_message(payload.as_ref())));
    }
    EXIT_OK
}

/// Returns the line to print, or `None` for no answer.
fn decide<R>(stdin: R, env: &HookEnv, log: &HookLog, started: Instant) -> Option<String>
where
    R: Read + Send + 'static,
{
    let max_bytes = env.max_input_bytes;
    let raw = match run_with_deadline(env.input_deadline, move || read_capped(stdin, max_bytes)) {
        Guarded::Done(Ok(bytes)) => bytes,
        Guarded::Done(Err(problem)) => {
            log.warn(&format!("no decision: the hook input could not be read: {problem}"));
            return None;
        }
        Guarded::TimedOut => {
            log.warn("no decision: the hook input did not arrive in time");
            return None;
        }
        Guarded::Failed(problem) => {
            log.error(&format!("no decision: reading the hook input failed: {problem}"));
            return None;
        }
    };
    let input = match HookInput::parse(&raw) {
        Ok(input) => input,
        Err(error) => {
            // Not the error's own text: it can quote parts of the input.
            log.warn(&format!(
                "no decision: the hook input is not understood ({:?} error at line {} column {})",
                error.classify(),
                error.line(),
                error.column()
            ));
            return None;
        }
    };
    match input.event() {
        Some(event @ (Event::PreToolUse | Event::PermissionRequest)) => {
            if event == Event::PreToolUse && env.gate_on == GateOn::PermissionPrompts && !input.bypass_mode() {
                // Claude Code decides whether to ask; if it does, the
                // `PermissionRequest` hook is called for the same call.
                return None;
            }
            gate(event, input, env, log, Deadline::after(started, env.gate_deadline))
        }
        Some(event @ (Event::Notification | Event::Stop | Event::SubagentStop)) => {
            notify(event, input, env, log, Deadline::after(started, env.notify_deadline));
            None
        }
        Some(Event::PostToolUse) => None,
        None => {
            log.info(&format!("ignored event {}", label(&input.hook_event_name)));
            None
        }
    }
}

fn read_capped<R: Read>(stdin: R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    stdin.take(max_bytes as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > max_bytes {
        return Err(format!("it is larger than {max_bytes} bytes"));
    }
    Ok(bytes)
}

/// Asks the daemon about a tool call and builds the line to print.
fn gate(event: Event, input: HookInput, env: &HookEnv, log: &HookLog, deadline: Deadline) -> Option<String> {
    let event_name = if event == Event::PermissionRequest { "PermissionRequest" } else { "PreToolUse" };
    let tool = input.tool_name.clone().filter(|name| !name.is_empty());
    let Some(tool) = tool else {
        log.warn(&format!("{event_name}: no decision: the input names no tool"));
        return None;
    };
    if NOT_GATED.contains(&tool.as_str()) {
        return None;
    }
    let tool_input = input.tool_input.clone();
    let worker_env = env.clone();
    let asked = Instant::now();
    let answer = run_with_deadline(deadline.remaining(), move || ask_daemon(&worker_env, &input, deadline));
    let tool_label = label(&tool);
    match answer {
        Guarded::Done(Ok(outcome)) => {
            let verdict = match outcome.verdict {
                Verdict::Allow => "allow",
                Verdict::Deny => "deny",
                Verdict::Ask => "ask",
            };
            log.info(&format!(
                "{event_name} {tool_label}: {verdict} (decided by {:?}) after {} ms",
                outcome.decided_by,
                asked.elapsed().as_millis()
            ));
            if event == Event::PermissionRequest {
                permission_request_output(&tool, tool_input.as_ref(), &outcome)
            } else {
                pre_tool_use_output(&tool, tool_input.as_ref(), &outcome)
            }
        }
        Guarded::Done(Err(problem)) => {
            log.warn(&format!("{event_name} {tool_label}: no decision: {problem}"));
            None
        }
        Guarded::TimedOut => {
            log.warn(&format!(
                "{event_name} {tool_label}: no decision: latchd did not answer before the hook's deadline"
            ));
            None
        }
        Guarded::Failed(problem) => {
            log.error(&format!("{event_name} {tool_label}: no decision: {problem}"));
            None
        }
    }
}

fn ask_daemon(env: &HookEnv, input: &HookInput, deadline: Deadline) -> Result<GateOutcome, String> {
    // Connect first: when the daemon is not running, which is the common
    // failure, nothing else is done.
    let mut client = connect(env, deadline)?;
    let agent = agent_info(env, input);
    let tool_input = input.tool_input.as_ref();
    let tool = input.tool_name.clone().unwrap_or_default();
    let command = if SHELL_TOOLS.contains(&tool.as_str()) {
        tool_input.and_then(|args| args.get("command")).and_then(|c| c.as_str()).map(str::to_owned)
    } else {
        None
    };
    let action = ActionInput { tool, command, args: input.tool_input.clone(), cwd: input.cwd.clone() };

    let left = deadline.remaining();
    let max_wait = left.saturating_sub(REPLY_MARGIN.min(left / 4));
    if max_wait.is_zero() {
        return Err("no time left to ask latchd".into());
    }
    let operation = Operation::Gate {
        agent,
        action,
        capabilities: CAPABILITIES,
        diff: None,
        max_wait_ms: Some(max_wait.as_millis() as u64),
    };
    match client.call(operation, left).map_err(|e| e.to_string())? {
        Outcome::Gate { outcome } => Ok(outcome),
        Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
        _ => Err("latchd sent a reply of the wrong kind".into()),
    }
}

/// Tells the daemon about an event that needs no decision.
fn notify(event: Event, input: HookInput, env: &HookEnv, log: &HookLog, deadline: Deadline) {
    let Some(notice) = notice_for(event, &input) else { return };
    let name = label(&input.hook_event_name);
    let worker_env = env.clone();
    let sent = run_with_deadline(deadline.remaining(), move || {
        let mut client = connect(&worker_env, deadline)?;
        let operation = Operation::Notify { agent: agent_info(&worker_env, &input), notice };
        match client.call(operation, deadline.remaining()).map_err(|e| e.to_string())? {
            Outcome::Ok => Ok(()),
            Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
            _ => Err("latchd sent a reply of the wrong kind".to_owned()),
        }
    });
    match sent {
        Guarded::Done(Ok(())) => log.info(&format!("{name}: sent")),
        Guarded::Done(Err(problem)) => log.warn(&format!("{name}: not sent: {problem}")),
        Guarded::TimedOut => log.warn(&format!("{name}: not sent: latchd did not answer before the hook's deadline")),
        Guarded::Failed(problem) => log.error(&format!("{name}: not sent: {problem}")),
    }
}

fn notice_for(event: Event, input: &HookInput) -> Option<Notice> {
    let text = |value: &Option<String>| value.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned);
    match event {
        Event::Notification => {
            if input.notification_type.as_deref().is_some_and(|kind| QUIET_NOTIFICATIONS.contains(&kind)) {
                return None;
            }
            let message = text(&input.message).unwrap_or_else(|| "Claude Code is waiting for you.".to_owned());
            let message = match text(&input.title) {
                Some(title) => format!("{title}: {message}"),
                None => message,
            };
            Some(Notice::Attention { message: shorten(&message) })
        }
        Event::Stop => Some(Notice::RunComplete {
            summary: RunSummary {
                outcome: "completed".into(),
                message: text(&input.last_assistant_message).map(|m| shorten(&m)),
                duration_ms: None,
            },
        }),
        Event::SubagentStop => {
            // Claude Code also fires this for agents it runs for its own
            // features, with an empty type. Those are not the user's work.
            let agent_type = text(&input.agent_type)?;
            let message = match text(&input.last_assistant_message) {
                Some(last) => format!("Subagent {agent_type} finished: {last}"),
                None => format!("Subagent {agent_type} finished"),
            };
            Some(Notice::RunComplete {
                summary: RunSummary {
                    outcome: "completed".into(),
                    message: Some(shorten(&message)),
                    duration_ms: None,
                },
            })
        }
        Event::PreToolUse | Event::PermissionRequest | Event::PostToolUse => None,
    }
}

fn connect(env: &HookEnv, deadline: Deadline) -> Result<Client, String> {
    Client::connect_and_greet(&env.socket_path, CLIENT_NAME, HELLO_WAIT.min(deadline.remaining()))
        .map_err(|e| e.to_string())
}

fn agent_info(env: &HookEnv, input: &HookInput) -> AgentInfo {
    let repo = input.cwd.as_deref().map(Path::new).filter(|dir| dir.is_absolute()).map(repo_info).unwrap_or_default();
    AgentInfo {
        adapter: ADAPTER.into(),
        harness: HARNESS.into(),
        version: env.harness_version.clone(),
        session_id: input.session_id.clone().filter(|id| !id.is_empty()).unwrap_or_else(|| "unknown".into()),
        repo_name: repo.repo_name.clone(),
        worktree: repo.worktree_label(),
        launched_by: env.launched_by.clone(),
        bypass_mode: input.bypass_mode(),
    }
}

/// Cuts text to [`MAX_NOTICE_CHARS`] characters.
fn shorten(text: &str) -> String {
    match text.char_indices().nth(MAX_NOTICE_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// A name from the input made safe for the log: letters, digits, `_`, `-`,
/// `.` and `:` only, and at most 64 characters. Tool and event names fit;
/// anything else is not worth writing down.
fn label(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "_-.:".contains(*c)).take(64).collect();
    if cleaned.is_empty() {
        "(unnamed)".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(json: &str) -> HookInput {
        HookInput::parse(json.as_bytes()).unwrap()
    }

    #[test]
    fn default_deadlines_end_before_claude_codes_hook_timeouts() {
        let env = HookEnv::for_home(Path::new("/latch-home"));
        assert!(env.gate_deadline < Duration::from_secs(GATE_HOOK_TIMEOUT_SECS));
        assert!(env.notify_deadline < Duration::from_secs(NOTIFY_HOOK_TIMEOUT_SECS));
        assert!(env.input_deadline < env.notify_deadline);
        assert_eq!(env.socket_path, Path::new("/latch-home/latchd.sock"));
        assert_eq!(env.log_path.as_deref(), Some(Path::new("/latch-home/logs/hooks.log")));
    }

    #[test]
    fn quiet_notifications_are_dropped_and_others_forwarded() {
        let quiet =
            input(r#"{"hook_event_name":"Notification","message":"Signed in","notification_type":"auth_success"}"#);
        assert_eq!(notice_for(Event::Notification, &quiet), None);
        let prompt = input(
            r#"{"hook_event_name":"Notification","message":"Claude needs your permission","notification_type":"permission_prompt"}"#,
        );
        assert_eq!(
            notice_for(Event::Notification, &prompt),
            Some(Notice::Attention { message: "Claude needs your permission".into() })
        );
        let titled =
            input(r#"{"hook_event_name":"Notification","message":"Build done","title":"CI","notification_type":"x"}"#);
        assert_eq!(
            notice_for(Event::Notification, &titled),
            Some(Notice::Attention { message: "CI: Build done".into() })
        );
        let bare = input(r#"{"hook_event_name":"Notification"}"#);
        assert_eq!(
            notice_for(Event::Notification, &bare),
            Some(Notice::Attention { message: "Claude Code is waiting for you.".into() })
        );
    }

    #[test]
    fn subagent_stop_without_a_type_is_not_reported() {
        let internal = input(r#"{"hook_event_name":"SubagentStop","agent_type":"","last_assistant_message":"x"}"#);
        assert_eq!(notice_for(Event::SubagentStop, &internal), None);
        let missing = input(r#"{"hook_event_name":"SubagentStop"}"#);
        assert_eq!(notice_for(Event::SubagentStop, &missing), None);
    }

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_NOTICE_CHARS + 10);
        let cut = shorten(&long);
        assert_eq!(cut.chars().count(), MAX_NOTICE_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert_eq!(shorten("short"), "short");
        assert_eq!(shorten(&"a".repeat(MAX_NOTICE_CHARS)), "a".repeat(MAX_NOTICE_CHARS));
    }

    #[test]
    fn labels_keep_only_safe_characters() {
        assert_eq!(label("mcp__github__create_issue"), "mcp__github__create_issue");
        assert_eq!(label("Bash; rm -rf /\n"), "Bashrm-rf");
        assert_eq!(label("\n"), "(unnamed)");
        assert_eq!(label(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn missing_session_and_relative_directory_still_give_agent_info() {
        let env = HookEnv::for_home(Path::new("/latch-home"));
        let agent = agent_info(&env, &input(r#"{"hook_event_name":"PreToolUse","cwd":"relative/dir"}"#));
        assert_eq!(agent.session_id, "unknown");
        assert_eq!(agent.repo_name, None);
        assert_eq!(agent.worktree, None);
        assert_eq!((agent.adapter.as_str(), agent.harness.as_str()), ("A1", "claude-code"));
    }
}
