//! The body of `latch hook codex`.
//!
//! Codex starts this once per hook event, writes the event as JSON to
//! standard input, and reads the answer from standard output and the exit
//! code. What each event does:
//!
//! - `PermissionRequest`: Codex is about to ask for approval. Ask `latchd`
//!   and print `allow` or `deny`; for `ask` print nothing, so Codex shows its
//!   own approval prompt.
//! - `PreToolUse`: only when Codex runs with approvals turned off
//!   (`permission_mode` is `bypassPermissions`). Codex raises no
//!   `PermissionRequest` in that mode, so this is the one place a call can
//!   be stopped. In every other mode the event is ignored: the same call
//!   would otherwise be sent to the phone twice.
//! - `Stop`, `SubagentStop`: tell `latchd`, print nothing.
//! - Anything else: nothing.
//!
//! Failing open: whatever goes wrong (no daemon, a slow daemon, input that
//! cannot be read or understood, a bug in this code), the hook prints nothing
//! and exits with 0. Codex then behaves as if Latch were not installed. The
//! hook never exits with 2, which Codex reads as "deny".

use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use latch_proto::event::{AgentInfo, Capabilities, RunSummary};
use latch_proto::local::{ActionInput, GateOutcome, Notice, Verdict};

use super::daemon::{ask, label, shorten, tell, GateRequest};
use super::hook_input::{Event, HookInput};
use super::hook_output::{permission_request_output, pre_tool_use_output};
use super::install::{GATE_HOOK_TIMEOUT_SECS, NOTIFY_HOOK_TIMEOUT_SECS};
use super::patch::patch_summary;
use super::{HARNESS, HOOK_ADAPTER};
use crate::failopen::{panic_message, run_with_deadline, Deadline, Guarded};
use crate::hooklog::{default_log_path, HookLog};
use crate::repo::repo_info;

/// The exit code of the hook. It is the same on every path.
pub const EXIT_OK: i32 = 0;

/// The name this adapter gives in `hello`.
pub const CLIENT_NAME: &str = concat!("latch-hook-codex/", env!("CARGO_PKG_VERSION"));

/// The tool name Codex gives shell commands in hook input.
const SHELL_TOOL: &str = "Bash";

/// The tool name Codex gives file edits in hook input.
const PATCH_TOOL: &str = "apply_patch";

/// What the adapter can carry out when Codex asks for approval. Codex
/// refuses changed input and `interrupt` from a `PermissionRequest` hook.
const PERMISSION_CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: false, can_cancel: false };

/// What the adapter can carry out from `PreToolUse`: stop the call with a
/// reason, or replace its input.
const PRE_TOOL_CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false };

/// Where the hook finds the daemon and how long it may take. Build one with
/// [`HookEnv::for_home`] or [`HookEnv::from_process`], then change fields.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HookEnv {
    /// The daemon's socket.
    pub socket_path: PathBuf,
    /// The diagnostics log. `None` turns logging off.
    pub log_path: Option<PathBuf>,
    /// Longest a gated call may take from start to finish. Must be shorter
    /// than the `timeout` the installer writes for that hook.
    pub gate_deadline: Duration,
    /// Longest any other event may take from start to finish.
    pub notify_deadline: Duration,
    /// Longest wait for Codex to finish writing the input.
    pub input_deadline: Duration,
    /// Input larger than this is not read, and the hook gives no answer.
    pub max_input_bytes: usize,
    /// Codex's version, when the caller knows it. The hook input does not
    /// carry it.
    pub harness_version: Option<String>,
    /// The tool that started Codex, when the caller knows it.
    pub launched_by: Option<String>,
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
        Some(path) => HookLog::new(path, "codex"),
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
        Some(event @ Event::PermissionRequest) => {
            gate(event, input, env, log, Deadline::after(started, env.gate_deadline))
        }
        Some(event @ Event::PreToolUse) => {
            if !input.bypass_mode() || input.review_only == Some(true) {
                return None;
            }
            gate(event, input, env, log, Deadline::after(started, env.gate_deadline))
        }
        Some(event @ (Event::Stop | Event::SubagentStop)) => {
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

/// Asks the daemon about an action and builds the line to print.
fn gate(event: Event, input: HookInput, env: &HookEnv, log: &HookLog, deadline: Deadline) -> Option<String> {
    let event_name = label(&input.hook_event_name);
    let Some(request) = gate_request(event, &input, env) else {
        log.warn(&format!("{event_name}: no decision: the input names no tool"));
        return None;
    };
    let tool_label = label(&request.action.tool);
    let socket = env.socket_path.clone();
    let asked = Instant::now();
    let answer = run_with_deadline(deadline.remaining(), move || ask(&socket, CLIENT_NAME, request, deadline));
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
            output_for(event, &outcome)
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

fn output_for(event: Event, outcome: &GateOutcome) -> Option<String> {
    match event {
        Event::PermissionRequest => permission_request_output(outcome),
        Event::PreToolUse => pre_tool_use_output(outcome),
        Event::PostToolUse | Event::Stop | Event::SubagentStop => None,
    }
}

/// The `gate` request for a hook call. `None` when the input names no tool.
fn gate_request(event: Event, input: &HookInput, env: &HookEnv) -> Option<GateRequest> {
    let tool = input.tool_name.clone().filter(|name| !name.is_empty())?;
    let text = input.tool_input.as_ref().and_then(|args| args.get("command")).and_then(|c| c.as_str());
    let command = if tool == SHELL_TOOL { text.map(str::to_owned) } else { None };
    let diff = if tool == PATCH_TOOL { text.and_then(patch_summary) } else { None };
    Some(GateRequest {
        agent: agent_info(env, input),
        action: ActionInput { tool, command, args: input.tool_input.clone(), cwd: input.cwd.clone() },
        capabilities: if event == Event::PreToolUse { PRE_TOOL_CAPABILITIES } else { PERMISSION_CAPABILITIES },
        diff,
    })
}

/// Tells the daemon about an event that needs no decision.
fn notify(event: Event, input: HookInput, env: &HookEnv, log: &HookLog, deadline: Deadline) {
    let Some(notice) = notice_for(event, &input) else { return };
    let name = label(&input.hook_event_name);
    let socket = env.socket_path.clone();
    let agent = agent_info(env, &input);
    let sent = run_with_deadline(deadline.remaining(), move || tell(&socket, CLIENT_NAME, agent, notice, deadline));
    match sent {
        Guarded::Done(Ok(())) => log.info(&format!("{name}: sent")),
        Guarded::Done(Err(problem)) => log.warn(&format!("{name}: not sent: {problem}")),
        Guarded::TimedOut => log.warn(&format!("{name}: not sent: latchd did not answer before the hook's deadline")),
        Guarded::Failed(problem) => log.error(&format!("{name}: not sent: {problem}")),
    }
}

fn notice_for(event: Event, input: &HookInput) -> Option<Notice> {
    let text = |value: &Option<String>| value.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned);
    let message = match event {
        Event::Stop => text(&input.last_assistant_message),
        Event::SubagentStop => {
            let agent_type = text(&input.agent_type)?;
            Some(match text(&input.last_assistant_message) {
                Some(last) => format!("Subagent {agent_type} finished: {last}"),
                None => format!("Subagent {agent_type} finished"),
            })
        }
        Event::PermissionRequest | Event::PreToolUse | Event::PostToolUse => return None,
    };
    Some(Notice::RunComplete {
        summary: RunSummary { outcome: "completed".into(), message: message.map(|m| shorten(&m)), duration_ms: None },
    })
}

fn agent_info(env: &HookEnv, input: &HookInput) -> AgentInfo {
    let repo = input.cwd.as_deref().map(Path::new).filter(|dir| dir.is_absolute()).map(repo_info).unwrap_or_default();
    AgentInfo {
        adapter: HOOK_ADAPTER.into(),
        harness: HARNESS.into(),
        version: env.harness_version.clone(),
        session_id: input.session_id.clone().filter(|id| !id.is_empty()).unwrap_or_else(|| "unknown".into()),
        repo_name: repo.repo_name.clone(),
        worktree: repo.worktree_label(),
        launched_by: env.launched_by.clone(),
        bypass_mode: input.bypass_mode(),
        agent_id: None,
        agent_type: None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn input(json: &str) -> HookInput {
        HookInput::parse(json.as_bytes()).unwrap()
    }

    fn env() -> HookEnv {
        HookEnv::for_home(Path::new("/latch-home"))
    }

    #[test]
    fn default_deadlines_end_before_the_installed_hook_timeouts() {
        let env = env();
        assert!(env.gate_deadline < Duration::from_secs(GATE_HOOK_TIMEOUT_SECS));
        assert!(env.notify_deadline < Duration::from_secs(NOTIFY_HOOK_TIMEOUT_SECS));
        assert!(env.input_deadline < env.notify_deadline);
        assert_eq!(env.socket_path, Path::new("/latch-home/latchd.sock"));
    }

    #[test]
    fn shell_commands_fill_the_command_and_patches_fill_the_diff() {
        let shell = input(
            r#"{"hook_event_name":"PermissionRequest","tool_name":"Bash","cwd":"relative",
                "tool_input":{"command":"cargo test","description":"run the tests"}}"#,
        );
        let request = gate_request(Event::PermissionRequest, &shell, &env()).unwrap();
        assert_eq!(request.action.tool, "Bash");
        assert_eq!(request.action.command.as_deref(), Some("cargo test"));
        assert_eq!(request.action.args, Some(json!({"command": "cargo test", "description": "run the tests"})));
        assert_eq!(request.diff, None);
        assert_eq!(request.capabilities, PERMISSION_CAPABILITIES);
        assert_eq!(request.agent.session_id, "unknown");
        assert_eq!((request.agent.adapter.as_str(), request.agent.harness.as_str()), ("A1", "codex"));

        let patch = input(
            r#"{"hook_event_name":"PermissionRequest","tool_name":"apply_patch",
                "tool_input":{"command":"*** Begin Patch\n*** Add File: a.txt\n+one\n*** End Patch\n"}}"#,
        );
        let request = gate_request(Event::PermissionRequest, &patch, &env()).unwrap();
        // A patch is not a command line.
        assert_eq!(request.action.command, None);
        let diff = request.diff.unwrap();
        assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (1, 1, 0));

        let mcp =
            input(r#"{"hook_event_name":"PreToolUse","tool_name":"mcp__db__query","tool_input":{"command":"x"}}"#);
        let request = gate_request(Event::PreToolUse, &mcp, &env()).unwrap();
        assert_eq!(request.action.command, None);
        assert_eq!(request.capabilities, PRE_TOOL_CAPABILITIES);

        let unnamed = input(r#"{"hook_event_name":"PermissionRequest","tool_name":""}"#);
        assert_eq!(gate_request(Event::PermissionRequest, &unnamed, &env()), None);
    }

    #[test]
    fn stop_events_become_run_complete() {
        let stop = input(r#"{"hook_event_name":"Stop","last_assistant_message":"  All tests pass.  "}"#);
        assert_eq!(
            notice_for(Event::Stop, &stop),
            Some(Notice::RunComplete {
                summary: RunSummary {
                    outcome: "completed".into(),
                    message: Some("All tests pass.".into()),
                    duration_ms: None
                }
            })
        );
        let quiet = input(r#"{"hook_event_name":"Stop","last_assistant_message":null}"#);
        assert!(matches!(
            notice_for(Event::Stop, &quiet),
            Some(Notice::RunComplete { summary: RunSummary { message: None, .. } })
        ));
        let sub = input(r#"{"hook_event_name":"SubagentStop","agent_type":"reviewer","last_assistant_message":"ok"}"#);
        assert!(matches!(
            notice_for(Event::SubagentStop, &sub),
            Some(Notice::RunComplete { summary: RunSummary { message: Some(m), .. } }) if m == "Subagent reviewer finished: ok"
        ));
        let untyped = input(r#"{"hook_event_name":"SubagentStop","agent_type":""}"#);
        assert_eq!(notice_for(Event::SubagentStop, &untyped), None);
    }
}
