//! The parts every command-hook adapter shares.
//!
//! Many harnesses copied the idea of Claude Code's hooks: run a command at
//! fixed points, give it the event as JSON on standard input, read an answer
//! from standard output. The field names, the answer format and the meaning
//! of exit codes differ per harness; the work around them does not. This
//! module holds that work once:
//!
//! - [`run`]: read the input under a size limit and a deadline, ask `latchd`
//!   under a deadline, print at most one line, and **fail open** on every
//!   problem: nothing printed, exit code 0.
//! - [`install`]: add and remove hook entries in a JSON configuration file,
//!   for the two layouts harnesses use.
//! - [`detect`]: find a harness's program and configuration directory.
//!
//! A harness adapter supplies only what is its own: an implementation of
//! [`Harness`] (how to read an event, how to print a verdict) and a small
//! table describing its configuration file.
//!
//! The Claude Code and Codex adapters were written before this module and do
//! not use it.

pub mod detect;
pub mod install;

use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use latch_client::Client;
use latch_proto::event::{AgentInfo, Capabilities, DiffSummary, RunSummary};
use latch_proto::local::{ActionInput, GateOutcome, Notice, Operation, Outcome, Verdict};
use serde_json::Value;

use crate::failopen::{panic_message, run_with_deadline, Deadline, Guarded};
use crate::hooklog::{default_log_path, HookLog};
use crate::repo::repo_info;

/// Writes the functions every adapter in this family has around its
/// [`Harness`] type and its `PROGRAM`: `run_hook`, `detect`, `detect_in`.
macro_rules! hook_api {
    ($harness:expr, $title:literal) => {
        #[doc = concat!("Handles one ", $title, " hook call: reads the event from `stdin`, prints at")]
        /// most one line of JSON to `stdout`, and returns the exit code, which is
        /// always 0. Whatever goes wrong, nothing is printed, which the harness
        /// reads as "no opinion".
        pub fn run_hook<R: std::io::Read + Send + 'static, W: std::io::Write>(
            stdin: R,
            stdout: W,
            env: &$crate::hookkit::HookEnv,
        ) -> i32 {
            $crate::hookkit::run(stdin, stdout, env, &$harness)
        }

        #[doc = concat!("Looks for ", $title, " on this machine. Nothing is run.")]
        pub fn detect() -> $crate::hookkit::detect::Detection {
            $crate::hookkit::detect::detect(&PROGRAM)
        }

        #[doc = concat!("Looks for ", $title, " using `env`.")]
        pub fn detect_in(env: &$crate::hookkit::detect::DetectEnv) -> $crate::hookkit::detect::Detection {
            $crate::hookkit::detect::detect_in(&PROGRAM, env)
        }
    };
}
pub(crate) use hook_api;

/// Writes the installer functions for an adapter whose hooks live in one
/// JSON file described by its `SPEC`.
macro_rules! install_api {
    ($title:literal) => {
        #[doc = concat!("The command line written into the ", $title, " configuration.")]
        pub fn hook_command(latch_binary: &std::path::Path) -> Result<String, $crate::settings_file::SettingsError> {
            $crate::hookkit::install::hook_command(&SPEC, latch_binary)
        }

        #[doc = concat!("Adds Latch's hooks to the ", $title, " configuration file at `path`, or brings")]
        /// them up to date. Installing twice changes nothing the second time.
        /// The user's own hooks and settings stay. A file that is not valid
        /// JSON, or not laid out as documented, is left untouched.
        pub fn install(
            path: &std::path::Path,
            latch_binary: &std::path::Path,
        ) -> Result<$crate::hookkit::install::Change, $crate::settings_file::SettingsError> {
            $crate::hookkit::install::install(&SPEC, path, latch_binary)
        }

        #[doc = concat!("Removes Latch's hooks from the ", $title, " configuration file at `path`.")]
        pub fn uninstall(
            path: &std::path::Path,
        ) -> Result<$crate::hookkit::install::Change, $crate::settings_file::SettingsError> {
            $crate::hookkit::install::uninstall(&SPEC, path)
        }

        /// The events that have a Latch hook in the file at `path`.
        pub fn installed_events(path: &std::path::Path) -> Result<Vec<String>, $crate::settings_file::SettingsError> {
            $crate::hookkit::install::installed_events(&SPEC, path)
        }
    };
}
pub(crate) use install_api;

/// The exit code of every hook in this family, on every path. Several
/// harnesses read a non-zero exit code as "block", so it is never used.
pub const EXIT_OK: i32 = 0;

/// Value of `adapter` on every event raised from a command hook.
pub const ADAPTER: &str = "A1";

/// Longest wait for the daemon's reply to `hello`.
const HELLO_WAIT: Duration = Duration::from_secs(2);

/// Time kept between the daemon's latest possible answer and the hook's own
/// deadline, for the reply to travel and be printed.
const REPLY_MARGIN: Duration = Duration::from_secs(2);

/// Longest text sent in a notice, in characters. The daemon may cut further.
pub const MAX_NOTICE_CHARS: usize = 2000;

/// Where the hook finds the daemon and how long it may take. Each adapter
/// has a function that builds one with limits that fit its harness.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HookEnv {
    /// The daemon's socket.
    pub socket_path: PathBuf,
    /// The diagnostics log. `None` turns logging off.
    pub log_path: Option<PathBuf>,
    /// Longest a gated call may take from start to finish. Must be shorter
    /// than the timeout the installer writes for that hook.
    pub gate_deadline: Duration,
    /// Longest any other event may take from start to finish.
    pub notify_deadline: Duration,
    /// Longest wait for the harness to finish writing the input.
    pub input_deadline: Duration,
    /// Input larger than this is not read, and the hook gives no answer.
    pub max_input_bytes: usize,
    /// The harness's version, when the caller knows it.
    pub harness_version: Option<String>,
    /// The tool that started the harness, when the caller knows it.
    pub launched_by: Option<String>,
}

impl HookEnv {
    /// Settings for a Latch home directory and the two timeouts, in seconds,
    /// that the harness applies to the hook. The hook's own deadlines are set
    /// a little below them, so the hook always ends first.
    pub fn with_timeouts(latch_home: &Path, gate_timeout_secs: u64, notify_timeout_secs: u64) -> Self {
        HookEnv {
            socket_path: latch_home.join("latchd.sock"),
            log_path: Some(default_log_path(latch_home)),
            gate_deadline: below(gate_timeout_secs, 10),
            notify_deadline: below(notify_timeout_secs, 4),
            input_deadline: Duration::from_secs(5),
            max_input_bytes: 16 * 1024 * 1024,
            harness_version: None,
            launched_by: None,
        }
    }
}

/// `timeout_secs` minus `margin_secs`, but never less than four fifths of
/// the timeout.
fn below(timeout_secs: u64, margin_secs: u64) -> Duration {
    let timeout = Duration::from_secs(timeout_secs);
    timeout.saturating_sub(Duration::from_secs(margin_secs)).max(timeout * 4 / 5)
}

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
}

/// A tool call the harness is asking about.
#[derive(Debug, Clone, PartialEq)]
pub struct GateCall {
    /// The harness's name for the event, for example `BeforeTool`.
    pub event: String,
    /// The tool's name as the harness sent it.
    pub native_tool: String,
    /// What is sent to the daemon.
    pub request: GateRequest,
}

/// What one hook call turned out to be.
// One value exists per process, so the size of the variants does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum Decoded {
    /// Ask the daemon and print its verdict.
    Gate(Box<GateCall>),
    /// Tell the daemon and print nothing.
    Notify {
        /// The harness's name for the event.
        event: String,
        /// Who the notice is from.
        agent: AgentInfo,
        /// What to report.
        notice: Notice,
    },
    /// Do nothing. `event` is `Some` for an event the adapter does not know,
    /// which is worth a line in the log; `None` for a known event that needs
    /// nothing.
    Ignore {
        /// The unknown event's name.
        event: Option<String>,
    },
}

/// What a harness adapter supplies.
pub trait Harness {
    /// The short name: the log component, and the word after `latch hook`.
    fn name(&self) -> &'static str;

    /// The name given to the daemon in `hello`.
    fn client_name(&self) -> &'static str;

    /// Reads one hook input. An error means the bytes are not a hook input
    /// of this harness; the hook then gives no answer.
    fn decode(&self, raw: &[u8], env: &HookEnv) -> Result<Decoded, serde_json::Error>;

    /// The line to print for the daemon's answer, or `None` to print
    /// nothing, which every harness reads as "no opinion".
    fn render(&self, call: &GateCall, outcome: &GateOutcome) -> Option<String>;
}

/// Handles one hook call for `harness`. Reads the event from `stdin`, prints
/// at most one line of JSON to `stdout`, and returns the process's exit code,
/// which is always [`EXIT_OK`].
///
/// Nothing but the answer is ever written to `stdout`. Diagnostics go to the
/// log file named in `env`.
pub fn run<R, W>(stdin: R, mut stdout: W, env: &HookEnv, harness: &dyn Harness) -> i32
where
    R: Read + Send + 'static,
    W: Write,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, harness.name()),
        None => HookLog::disabled(),
    };
    let started = Instant::now();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if let Some(mut line) = decide(stdin, env, harness, &log, started) {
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
fn decide<R>(stdin: R, env: &HookEnv, harness: &dyn Harness, log: &HookLog, started: Instant) -> Option<String>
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
    let decoded = match harness.decode(&raw, env) {
        Ok(decoded) => decoded,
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
    match decoded {
        Decoded::Gate(call) => gate(*call, env, harness, log, Deadline::after(started, env.gate_deadline)),
        Decoded::Notify { event, agent, notice } => {
            notify(&event, agent, notice, env, harness, log, Deadline::after(started, env.notify_deadline));
            None
        }
        Decoded::Ignore { event: Some(event) } => {
            log.info(&format!("ignored event {}", label(&event)));
            None
        }
        Decoded::Ignore { event: None } => None,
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
fn gate(call: GateCall, env: &HookEnv, harness: &dyn Harness, log: &HookLog, deadline: Deadline) -> Option<String> {
    let event = label(&call.event);
    let tool = label(&call.native_tool);
    let socket = env.socket_path.clone();
    let client_name = harness.client_name();
    let request = call.request.clone();
    let asked = Instant::now();
    let answer = run_with_deadline(deadline.remaining(), move || ask(&socket, client_name, request, deadline));
    match answer {
        Guarded::Done(Ok(outcome)) => {
            let verdict = match outcome.verdict {
                Verdict::Allow => "allow",
                Verdict::Deny => "deny",
                Verdict::Ask => "ask",
            };
            log.info(&format!(
                "{event} {tool}: {verdict} (decided by {:?}) after {} ms",
                outcome.decided_by,
                asked.elapsed().as_millis()
            ));
            harness.render(&call, &outcome)
        }
        Guarded::Done(Err(problem)) => {
            log.warn(&format!("{event} {tool}: no decision: {problem}"));
            None
        }
        Guarded::TimedOut => {
            log.warn(&format!("{event} {tool}: no decision: latchd did not answer before the hook's deadline"));
            None
        }
        Guarded::Failed(problem) => {
            log.error(&format!("{event} {tool}: no decision: {problem}"));
            None
        }
    }
}

/// Tells the daemon about an event that needs no decision.
fn notify(
    event: &str,
    agent: AgentInfo,
    notice: Notice,
    env: &HookEnv,
    harness: &dyn Harness,
    log: &HookLog,
    deadline: Deadline,
) {
    let name = label(event);
    let socket = env.socket_path.clone();
    let client_name = harness.client_name();
    let sent = run_with_deadline(deadline.remaining(), move || tell(&socket, client_name, agent, notice, deadline));
    match sent {
        Guarded::Done(Ok(())) => log.info(&format!("{name}: sent")),
        Guarded::Done(Err(problem)) => log.warn(&format!("{name}: not sent: {problem}")),
        Guarded::TimedOut => log.warn(&format!("{name}: not sent: latchd did not answer before the hook's deadline")),
        Guarded::Failed(problem) => log.error(&format!("{name}: not sent: {problem}")),
    }
}

/// Connects, greets, and asks the daemon about one action. The daemon is
/// told to answer before `deadline`.
fn ask(socket: &Path, client_name: &str, request: GateRequest, deadline: Deadline) -> Result<GateOutcome, String> {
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
    };
    match client.call(operation, left).map_err(|e| e.to_string())? {
        Outcome::Gate { outcome } => Ok(outcome),
        Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
        _ => Err("latchd sent a reply of the wrong kind".into()),
    }
}

/// Connects, greets, and reports something that needs no decision.
fn tell(socket: &Path, client_name: &str, agent: AgentInfo, notice: Notice, deadline: Deadline) -> Result<(), String> {
    let mut client = connect(socket, client_name, deadline)?;
    match client.call(Operation::Notify { agent, notice }, deadline.remaining()).map_err(|e| e.to_string())? {
        Outcome::Ok => Ok(()),
        Outcome::Error { code, message } => Err(format!("latchd answered with an error ({code:?}): {message}")),
        _ => Err("latchd sent a reply of the wrong kind".into()),
    }
}

fn connect(socket: &Path, client_name: &str, deadline: Deadline) -> Result<Client, String> {
    Client::connect_and_greet(socket, client_name, HELLO_WAIT.min(deadline.remaining())).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Helpers for adapters
// ---------------------------------------------------------------------------

/// Builds the `agent` part of a request. `cwd` is used to find the
/// repository name and branch, when it is an absolute path.
pub fn agent_info(
    env: &HookEnv,
    harness: &str,
    session_id: Option<&str>,
    cwd: Option<&str>,
    bypass_mode: bool,
) -> AgentInfo {
    let repo = cwd.map(Path::new).filter(|dir| dir.is_absolute()).map(repo_info).unwrap_or_default();
    AgentInfo {
        adapter: ADAPTER.into(),
        harness: harness.into(),
        version: env.harness_version.clone(),
        session_id: session_id.filter(|id| !id.is_empty()).unwrap_or("unknown").to_owned(),
        repo_name: repo.repo_name.clone(),
        worktree: repo.worktree_label(),
        launched_by: env.launched_by.clone(),
        bypass_mode,
    }
}

/// The name Latch policy uses for a harness's tool. `table` holds pairs of
/// the harness's name and the policy name. A tool that is not in the table
/// keeps its own name.
pub fn canonical_tool(table: &[(&str, &str)], native: &str) -> String {
    table.iter().find(|(from, _)| *from == native).map_or(native, |(_, to)| to).to_owned()
}

/// A `run_complete` notice for a finished turn.
pub fn run_complete(outcome: &str, message: Option<String>) -> Notice {
    Notice::RunComplete {
        summary: RunSummary { outcome: outcome.into(), message: message.map(|m| shorten(&m)), duration_ms: None },
    }
}

/// A `run_complete` notice for a sub-agent that finished: `Subagent <name>
/// finished: <its last words>`, with the name and the words left out when
/// the harness does not give them. The Claude Code and Codex adapters use
/// the same wording.
pub fn subagent_complete(name: Option<&str>, last_words: Option<&str>) -> Notice {
    let name = name.map(str::trim).filter(|name| !name.is_empty());
    let last_words = last_words.map(str::trim).filter(|words| !words.is_empty());
    let mut message = match name {
        Some(name) => format!("Subagent {name} finished"),
        None => "Subagent finished".to_owned(),
    };
    if let Some(words) = last_words {
        message.push_str(": ");
        message.push_str(words);
    }
    run_complete("completed", Some(message))
}

/// An `attention` notice.
pub fn attention(message: &str) -> Notice {
    Notice::Attention { message: shorten(message) }
}

/// The event name of a hook input that may carry it under more than one
/// key: the first of `candidates` that is set. When none is, the error is
/// the one a missing required field gives.
pub fn event_name(candidates: &[&Option<String>]) -> Result<String, serde_json::Error> {
    candidates
        .iter()
        .find_map(|candidate| text(candidate))
        .ok_or_else(|| <serde_json::Error as serde::de::Error>::missing_field("hook_event_name"))
}

/// The trimmed text of an optional field, when it is not empty.
pub fn text(value: &Option<String>) -> Option<String> {
    value.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned)
}

/// Tool arguments as a JSON object. Some harnesses send the arguments as a
/// string holding JSON; that string is parsed. Anything that is not an
/// object, or a string holding one, is returned unchanged.
pub fn arguments(value: Option<Value>) -> Option<Value> {
    match value {
        Some(Value::String(text)) => match serde_json::from_str::<Value>(&text) {
            Ok(parsed) if parsed.is_object() => Some(parsed),
            _ => Some(Value::String(text)),
        },
        other => other,
    }
}

/// The string under `key` in a JSON object.
pub fn string_field(args: Option<&Value>, key: &str) -> Option<String> {
    args.and_then(|args| args.get(key)).and_then(Value::as_str).map(str::to_owned)
}

/// One line of JSON.
pub fn line(value: &Value) -> String {
    serde_json::to_string(value).expect("hook output always serialises")
}

/// Cuts text to [`MAX_NOTICE_CHARS`] characters.
pub fn shorten(text: &str) -> String {
    match text.char_indices().nth(MAX_NOTICE_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// A name from the input made safe for the log: letters, digits, `_`, `-`,
/// `.`, `:` and `/` only, and at most 64 characters. Tool and event names
/// fit; anything else is not worth writing down.
pub fn label(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "_-.:/".contains(*c)).take(64).collect();
    if cleaned.is_empty() {
        "(unnamed)".to_owned()
    } else {
        cleaned
    }
}

/// The label a daemon decision carries in an `allow` reason.
pub fn decided_by_label(decided_by: latch_proto::local::DecidedBy) -> &'static str {
    use latch_proto::local::DecidedBy;
    match decided_by {
        DecidedBy::Policy => "policy",
        DecidedBy::Phone => "phone",
        DecidedBy::Local => "local",
        DecidedBy::Present => "present",
        DecidedBy::Timeout => "timeout",
        DecidedBy::Offline => "offline",
        DecidedBy::Quota => "quota",
    }
}

/// The text shown for an allowed call, in harnesses that take a reason.
pub fn allow_reason(outcome: &GateOutcome) -> String {
    format!("Latch: allowed (decided by: {})", decided_by_label(outcome.decided_by))
}

/// The text shown to the model for a denied call. The same wording as the
/// Claude Code adapter, so steering reads the same in every harness.
pub fn deny_reason(outcome: &GateOutcome) -> String {
    crate::claude::deny_reason(outcome.decided_by, outcome.reason.as_deref())
}

/// Shown to the model when the phone approved changed arguments that the
/// harness cannot take. Running the unchanged call would run something the
/// user did not approve, so the call is denied instead.
pub const EDIT_NOT_APPLIED: &str = crate::codex::EDIT_NOT_APPLIED;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn deadlines_end_before_the_harness_timeouts() {
        let env = HookEnv::with_timeouts(Path::new("/latch-home"), 600, 10);
        assert_eq!(env.gate_deadline, Duration::from_secs(590));
        assert_eq!(env.notify_deadline, Duration::from_secs(8));
        assert!(env.input_deadline < env.notify_deadline);
        assert_eq!(env.socket_path, Path::new("/latch-home/latchd.sock"));
        assert_eq!(env.log_path.as_deref(), Some(Path::new("/latch-home/logs/hooks.log")));
        // A short harness timeout still leaves most of it to the hook.
        let short = HookEnv::with_timeouts(Path::new("/h"), 30, 5);
        assert_eq!(short.gate_deadline, Duration::from_secs(24));
        assert_eq!(short.notify_deadline, Duration::from_secs(4));
    }

    #[test]
    fn tools_are_renamed_from_a_table_and_unknown_ones_kept() {
        let table = [("run_shell_command", "Bash"), ("replace", "Edit")];
        assert_eq!(canonical_tool(&table, "run_shell_command"), "Bash");
        assert_eq!(canonical_tool(&table, "replace"), "Edit");
        assert_eq!(canonical_tool(&table, "save_memory"), "save_memory");
        assert_eq!(canonical_tool(&table, "Run_Shell_Command"), "Run_Shell_Command");
    }

    #[test]
    fn arguments_given_as_a_json_string_are_parsed() {
        assert_eq!(arguments(Some(json!("{\"command\":\"ls\"}"))), Some(json!({"command": "ls"})));
        assert_eq!(arguments(Some(json!({"command": "ls"}))), Some(json!({"command": "ls"})));
        assert_eq!(arguments(Some(json!("not json"))), Some(json!("not json")));
        assert_eq!(arguments(Some(json!("[1]"))), Some(json!("[1]")));
        assert_eq!(arguments(None), None);
    }

    #[test]
    fn long_text_is_cut_and_labels_are_cleaned() {
        let cut = shorten(&"é".repeat(MAX_NOTICE_CHARS + 10));
        assert_eq!(cut.chars().count(), MAX_NOTICE_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert_eq!(shorten("short"), "short");
        assert_eq!(label("mcp__github__create_issue"), "mcp__github__create_issue");
        assert_eq!(label("Bash; rm -rf /\n"), "Bashrm-rf/");
        assert_eq!(label("\n"), "(unnamed)");
        assert_eq!(label(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn agent_info_has_safe_defaults() {
        let env = HookEnv::with_timeouts(Path::new("/latch-home"), 600, 10);
        let agent = agent_info(&env, "example", Some(""), Some("relative/dir"), false);
        assert_eq!(agent.session_id, "unknown");
        assert_eq!((agent.adapter.as_str(), agent.harness.as_str()), ("A1", "example"));
        assert_eq!((agent.repo_name, agent.worktree), (None, None));
    }
}
