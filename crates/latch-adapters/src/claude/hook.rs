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
//!   the call because nobody can be asked. The hook reports the question and
//!   ends at once, without an answer. Only with [`GateOn::PermissionPrompts`]
//!   is it handled like `PreToolUse`.
//! - `Notification`, `Stop`, `SubagentStop`: tell `latchd`, print nothing.
//! - `UserPromptSubmit`, `PostToolBatch`, `SubagentStart`, `StopFailure`,
//!   `Interrupt`, `SessionEnd`: report what the session does, print nothing.
//!   These reports, and those of the events above, are sent only when Latch
//!   hears of everything in the session ([`Caller::followed`]).
//! - `PostToolUse`: nothing. `PostToolBatch` says once for all calls of a
//!   step that they are over, and `latchd` sees every call through
//!   `PreToolUse`, which is what repeat detection needs. The installer does
//!   not register this event, so no process is started for it.
//! - Anything else: nothing.
//!
//! Failing open: whatever goes wrong (no daemon, a slow daemon, input that
//! cannot be read or understood, a bug in this code), the hook prints nothing
//! and exits with 0. Claude Code then behaves as if Latch were not installed.
//! The hook never exits with 2, which Claude Code reads as "block".

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use latch_proto::event::{Capabilities, RunSummary};
use latch_proto::local::{ActionInput, AnswerSign, GateOutcome, Notice, RunRef, RunReport, TurnEnd};

use super::detect::VERSION_QUERY_LIMIT;
use super::input::{Event, HookInput};
use super::install::{GATE_HOOK_TIMEOUT_SECS, NOTIFY_HOOK_TIMEOUT_SECS};
use super::output::{permission_request_output, pre_tool_use_output};
use super::HARNESS;
use crate::daemon::shorten;
use crate::hookkit::{self, Decoded, GateCall, GateRequest, Harness, Telling};
use crate::hooklog::default_log_path;

/// The exit code of the hook. It is the same on every path.
pub const EXIT_OK: i32 = 0;

/// The name this adapter gives in `hello`.
pub const CLIENT_NAME: &str = concat!("latch-hook-claude/", env!("CARGO_PKG_VERSION"));

/// Tools whose command line is copied into `ActionInput::command`.
const SHELL_TOOLS: &[&str] = &["Bash", "PowerShell"];

/// Tools that are never sent for a decision. `AskUserQuestion` is a question
/// to the user, not an action: an `allow` cannot answer it.
const NOT_GATED: &[&str] = &["AskUserQuestion"];

/// Notification types that only confirm something the user just did, or that
/// need nothing from them. They are not forwarded.
const QUIET_NOTIFICATIONS: &[&str] =
    &["auth_success", "elicitation_complete", "elicitation_response", "quota_auto_resume_fired"];

/// Tools that end the moment the user has answered, and of which only one is
/// asked about at a time. The agent's next call shows the answer.
const ANSWERED_BY_NEXT_CALL: &[&str] = &["Edit", "Write", "NotebookEdit", "ExitPlanMode"];

/// The same, when several can be open side by side: only the end of the step
/// shows that all were answered.
const ANSWERED_BY_STEP_END: &[&str] = &["AskUserQuestion", "Read"];

/// Background tasks that are not agents: nothing works on the user's prompt
/// while only they run.
const NOT_AGENTS: &[&str] = &["shell", "monitor", "MCP task"];

/// A subagent Claude Code runs for a feature of its own. It calls the hooks
/// of a managed settings file only, so its end would not be reported.
const UNREPORTED_AGENT: &str = "web-fetch";

/// What this adapter can carry out for a pending tool call. It can end the
/// turn with the answer to a hook call, not between two of them.
const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };

/// Which hook events ask `latchd` for a decision.
///
/// Claude Code has two events a hook can answer. `PreToolUse` fires before
/// every tool call, in every permission mode. `PermissionRequest` fires only
/// when Claude Code itself would ask the user (or, with nobody to ask, would
/// refuse). Why [`GateOn::EveryToolCall`] is the default is written in
/// `docs/claude-code.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GateOn {
    /// Every `PreToolUse` is sent to the daemon. A `PermissionRequest` only
    /// fires for a call the daemon left to Claude Code, and is reported.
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
    /// What is known of the Claude Code that called.
    pub caller: CallerFrom,
    /// The tool that started Claude Code, when the caller knows it.
    pub launched_by: Option<String>,
    /// Which events ask the daemon. Must match what was installed.
    pub gate_on: GateOn,
}

/// What the hook knows of the Claude Code that called it, beside the input.
/// The default is that nothing is known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    /// Its version. The hook input does not carry it.
    pub version: Option<String>,
    /// Whether Latch hears of everything that can end a turn
    /// ([`following`](super::following)). When not, nothing is reported about
    /// what the session does.
    pub followed: bool,
}

/// Where a [`Caller`] comes from.
#[derive(Debug, Clone)]
pub enum CallerFrom {
    /// It is known already.
    Known(Caller),
    /// It is looked up, for example with [`caller`](super::caller). That
    /// reads files which a project controls. So it is done after the input
    /// was read, for [`CALLER_LIMIT`] at the most, and when anything goes
    /// wrong with it nothing is known. **No decision depends on it.**
    Lookup(fn() -> Caller),
}

impl CallerFrom {
    fn get(&self) -> Caller {
        match self {
            CallerFrom::Known(caller) => caller.clone(),
            CallerFrom::Lookup(look_up) => hookkit::look(CALLER_LIMIT, *look_up),
        }
    }
}

/// Longest look for what is known of the caller. Asking Claude Code for its
/// version is a part of it.
const CALLER_LIMIT: Duration = VERSION_QUERY_LIMIT.saturating_add(Duration::from_millis(500));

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
            caller: CallerFrom::Known(Caller::default()),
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
///
/// The reading, the deadlines, the call to the daemon and the log lines are
/// [`hookkit::run`], shared with every other hook adapter. What is Claude
/// Code's own stays in this module: which events ask, and how an answer is
/// printed.
pub fn run_hook<R, W>(stdin: R, stdout: W, env: &HookEnv) -> i32
where
    R: Read + Send + 'static,
    W: Write,
{
    hookkit::run(stdin, stdout, &env.shared(), ClaudeCode { gate_on: env.gate_on, caller: env.caller.clone() })
}

impl HookEnv {
    /// The part of these settings the shared runner uses.
    fn shared(&self) -> hookkit::HookEnv {
        hookkit::HookEnv {
            socket_path: self.socket_path.clone(),
            log_path: self.log_path.clone(),
            gate_deadline: self.gate_deadline,
            notify_deadline: self.notify_deadline,
            input_deadline: self.input_deadline,
            max_input_bytes: self.max_input_bytes,
            harness_version: None,
            launched_by: self.launched_by.clone(),
        }
    }
}

/// Claude Code's side of a hook call.
struct ClaudeCode {
    gate_on: GateOn,
    caller: CallerFrom,
}

impl Harness for ClaudeCode {
    fn name(&self) -> &'static str {
        "claude"
    }

    fn client_name(&self) -> &'static str {
        CLIENT_NAME
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn decode(&self, raw: &[u8], env: &hookkit::HookEnv) -> Result<Decoded, serde_json::Error> {
        let input = HookInput::parse(raw)?;
        let Some(event) = input.event() else {
            return Ok(Decoded::Ignore { event: Some(input.hook_event_name) });
        };
        let asks = match event {
            Event::PreToolUse => true,
            Event::PermissionRequest => self.gate_on == GateOn::PermissionPrompts,
            _ => false,
        };
        if asks {
            return Ok(self.gate(event, input, env));
        }
        let (notice, report) = (notice_for(event, &input), report_for(event, &input));
        if notice.is_none() && report.is_none() {
            return Ok(Decoded::Ignore { event: None });
        }
        let caller = self.caller.get();
        let run = self.run(&input, &caller);
        let report = report.filter(|_| run.followed);
        if notice.is_none() && report.is_none() {
            return Ok(Decoded::Ignore { event: None });
        }
        let telling = Telling { agent: agent_info(env, &input, caller), run, report, notice };
        Ok(Decoded::Run { event: input.hook_event_name, telling: Box::new(telling) })
    }

    fn render(&self, call: &GateCall, outcome: &GateOutcome) -> Option<String> {
        let tool_input = call.request.action.args.as_ref();
        if call.event == PERMISSION_REQUEST {
            permission_request_output(&call.native_tool, tool_input, outcome)
        } else {
            pre_tool_use_output(&call.native_tool, tool_input, outcome)
        }
    }
}

const PERMISSION_REQUEST: &str = "PermissionRequest";
const PRE_TOOL_USE: &str = "PreToolUse";

impl ClaudeCode {
    /// The run an event belongs to, and whether what it does is reported.
    /// With [`GateOn::PermissionPrompts`] nobody hears of a question that
    /// Claude Code asks.
    fn run(&self, input: &HookInput, caller: &Caller) -> RunRef {
        let followed = caller.followed && self.gate_on == GateOn::EveryToolCall;
        RunRef { turn_id: hookkit::text(&input.prompt_id), followed }
    }

    /// What a `PreToolUse` or `PermissionRequest` call turns into.
    fn gate(&self, event: Event, input: HookInput, env: &hookkit::HookEnv) -> Decoded {
        if event == Event::PreToolUse && self.gate_on == GateOn::PermissionPrompts && !input.bypass_mode() {
            // Claude Code decides whether to ask; if it does, the
            // `PermissionRequest` hook is called for the same call.
            return Decoded::Ignore { event: None };
        }
        let event_name = if event == Event::PermissionRequest { PERMISSION_REQUEST } else { PRE_TOOL_USE };
        let Some(tool) = input.tool_name.clone().filter(|name| !name.is_empty()) else {
            return Decoded::NoDecision { event: event_name.to_owned(), why: "the input names no tool" };
        };
        if NOT_GATED.contains(&tool.as_str()) {
            return Decoded::Ignore { event: None };
        }
        let caller = self.caller.get();
        let run = self.run(&input, &caller);
        let agent = agent_info(env, &input, caller);
        let command = if SHELL_TOOLS.contains(&tool.as_str()) {
            hookkit::string_field(input.tool_input.as_ref(), "command")
        } else {
            None
        };
        Decoded::Gate(Box::new(GateCall {
            event: event_name.to_owned(),
            native_tool: tool.clone(),
            request: GateRequest {
                agent,
                action: ActionInput { tool, command, args: input.tool_input, cwd: input.cwd },
                capabilities: CAPABILITIES,
                diff: None,
                run: Some(run),
            },
        }))
    }
}

fn agent_info(env: &hookkit::HookEnv, input: &HookInput, caller: Caller) -> latch_proto::event::AgentInfo {
    let session =
        hookkit::agent_info(env, HARNESS, input.session_id.as_deref(), input.cwd.as_deref(), input.bypass_mode());
    let session = latch_proto::event::AgentInfo { version: caller.version, ..session };
    hookkit::of_subagent(session, &input.agent_id, &input.agent_type)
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
        _ => None,
    }
}

/// What an event says about the run it belongs to.
fn report_for(event: Event, input: &HookInput) -> Option<RunReport> {
    match event {
        Event::UserPromptSubmit => Some(RunReport::TurnStarted),
        Event::PermissionRequest => {
            let tool = input.tool_name.as_deref().unwrap_or_default();
            let answered_by = if ANSWERED_BY_NEXT_CALL.contains(&tool) {
                AnswerSign::NextCall
            } else if ANSWERED_BY_STEP_END.contains(&tool) {
                AnswerSign::StepEnd
            } else {
                // The next event comes when the command has run.
                AnswerSign::None
            };
            Some(RunReport::QuestionShown { answered_by })
        }
        Event::PostToolBatch => Some(RunReport::StepEnded),
        Event::Notification => (input.notification_type.as_deref() == Some("idle_prompt")).then_some(RunReport::Idle),
        Event::SubagentStart => is_users_subagent(input).then_some(RunReport::SubagentStarted),
        Event::SubagentStop => {
            is_users_subagent(input).then(|| RunReport::SubagentEnded { still_working: still_working(input) })
        }
        Event::Stop => Some(RunReport::TurnEnded { how: TurnEnd::Completed, still_working: still_working(input) }),
        Event::StopFailure => Some(RunReport::TurnEnded { how: TurnEnd::Failed, still_working: None }),
        Event::Interrupt => Some(RunReport::TurnEnded { how: TurnEnd::Interrupted, still_working: None }),
        Event::SessionEnd => Some(RunReport::SessionEnded),
        Event::PreToolUse | Event::PostToolUse => None,
    }
}

/// Whether a subagent event is about one that works for the user. Claude
/// Code runs some for its own features, with an empty type.
fn is_users_subagent(input: &HookInput) -> bool {
    hookkit::text(&input.agent_id).is_some()
        && hookkit::text(&input.agent_type).is_some_and(|agent_type| agent_type != UNREPORTED_AGENT)
}

/// The agents that go on in the background, without the one that stops.
fn still_working(input: &HookInput) -> Option<Vec<String>> {
    let tasks = input.background_tasks.as_ref()?;
    let works = tasks.iter().filter(|task| {
        !task.kind.as_deref().is_some_and(|kind| NOT_AGENTS.contains(&kind))
            && task.agent_type.as_deref() != Some(UNREPORTED_AGENT)
            && task.id != input.agent_id
    });
    Some(works.filter_map(|task| task.id.clone()).collect())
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
        use crate::daemon::MAX_NOTICE_CHARS;
        let long = "é".repeat(MAX_NOTICE_CHARS + 10);
        let cut = shorten(&long);
        assert_eq!(cut.chars().count(), MAX_NOTICE_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert_eq!(shorten("short"), "short");
        assert_eq!(shorten(&"a".repeat(MAX_NOTICE_CHARS)), "a".repeat(MAX_NOTICE_CHARS));
    }

    #[test]
    fn labels_keep_only_safe_characters() {
        // The log label is the one every adapter shares. It keeps `/`,
        // which method names of the protocol bridges need; this adapter's
        // own label used to drop it.
        use crate::daemon::label;
        assert_eq!(label("mcp__github__create_issue"), "mcp__github__create_issue");
        assert_eq!(label("Bash; rm -rf /\n"), "Bashrm-rf/");
        assert_eq!(label("\n"), "(unnamed)");
        assert_eq!(label(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn what_a_call_turns_into_depends_on_the_event_the_tool_and_the_setting() {
        let env = HookEnv::for_home(Path::new("/latch-home")).shared();
        let decode = |gate_on: GateOn, json: &str| {
            let caller = CallerFrom::Known(Caller { version: None, followed: true });
            ClaudeCode { gate_on, caller }.decode(json.as_bytes(), &env).unwrap()
        };
        let bash = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
        let Decoded::Gate(call) = decode(GateOn::EveryToolCall, bash) else { panic!("not a gate") };
        assert_eq!((call.event.as_str(), call.native_tool.as_str()), ("PreToolUse", "Bash"));
        assert_eq!(call.request.action.command.as_deref(), Some("ls"));
        assert_eq!(call.request.capabilities, CAPABILITIES);
        // With permission prompts gated, PreToolUse asks only in bypass mode.
        assert_eq!(decode(GateOn::PermissionPrompts, bash), Decoded::Ignore { event: None });
        let bypass = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","permission_mode":"bypassPermissions"}"#;
        assert!(matches!(decode(GateOn::PermissionPrompts, bypass), Decoded::Gate(_)));
        // A call that names no tool cannot be asked about, and that is logged.
        assert_eq!(
            decode(GateOn::PermissionPrompts, r#"{"hook_event_name":"PermissionRequest","tool_name":""}"#),
            Decoded::NoDecision { event: "PermissionRequest".into(), why: "the input names no tool" }
        );
        // A question to the user is not an action.
        assert_eq!(
            decode(GateOn::EveryToolCall, r#"{"hook_event_name":"PreToolUse","tool_name":"AskUserQuestion"}"#),
            Decoded::Ignore { event: None }
        );
        // A command line is copied only for the shell tools.
        let edit = r#"{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"command":"x"}}"#;
        let Decoded::Gate(call) = decode(GateOn::EveryToolCall, edit) else { panic!("not a gate") };
        assert_eq!(call.request.action.command, None);
        assert_eq!(
            decode(GateOn::EveryToolCall, r#"{"hook_event_name":"PostToolUse"}"#),
            Decoded::Ignore { event: None }
        );
        assert_eq!(
            decode(GateOn::EveryToolCall, r#"{"hook_event_name":"SessionStart"}"#),
            Decoded::Ignore { event: Some("SessionStart".into()) }
        );
    }

    #[test]
    fn missing_session_and_relative_directory_still_give_agent_info() {
        let env = HookEnv::for_home(Path::new("/latch-home")).shared();
        let agent =
            agent_info(&env, &input(r#"{"hook_event_name":"PreToolUse","cwd":"relative/dir"}"#), Caller::default());
        assert_eq!(agent.session_id, "unknown");
        assert_eq!(agent.repo_name, None);
        assert_eq!(agent.worktree, None);
        assert_eq!((agent.adapter.as_str(), agent.harness.as_str()), ("A1", "claude-code"));
    }
}
