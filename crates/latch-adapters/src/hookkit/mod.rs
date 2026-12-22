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
//! Every hook adapter in this crate runs on [`run`], the Claude Code and
//! Codex adapters included. Those two keep installers of their own, because
//! their settings files have rules the table in [`install`] does not cover.

pub mod detect;
pub mod install;

use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latch_proto::event::{AgentInfo, Capabilities, RunSummary};
use latch_proto::local::{GateOutcome, Notice};
use serde_json::Value;

use crate::daemon::{ask, decision_summary, tell};
pub use crate::daemon::{label, shorten, GateRequest, MAX_NOTICE_CHARS};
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
            $crate::hookkit::run(stdin, stdout, env, $harness)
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
    /// A call that should have been asked about and cannot be: something
    /// the request needs is missing. Nothing is sent and nothing is printed;
    /// the log gets a warning.
    NoDecision {
        /// The harness's name for the event.
        event: String,
        /// What is missing, for the log. Never text from the input.
        why: &'static str,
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

    /// What this adapter does with a `gate` answer, sent along with every
    /// notice. `can_cancel` says that it acts on `stop_run`.
    fn capabilities(&self) -> Capabilities;

    /// Reads one hook input. An error means the bytes are not a hook input
    /// of this harness; the hook then gives no answer.
    ///
    /// This runs under the deadline for reading the input, on another
    /// thread. It may look at the file system (the repository of the
    /// working directory); if that hangs, the hook gives up on time.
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
pub fn run<R, W, H>(stdin: R, mut stdout: W, env: &HookEnv, harness: H) -> i32
where
    R: Read + Send + 'static,
    W: Write,
    H: Harness + Send + Sync + 'static,
{
    let log = match &env.log_path {
        Some(path) => HookLog::new(path, harness.name()),
        None => HookLog::disabled(),
    };
    let started = Instant::now();
    let harness: Arc<dyn Harness + Send + Sync> = Arc::new(harness);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if let Some(mut line) = decide(stdin, env, &harness, &log, started) {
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

/// Why the input gave nothing to act on.
enum InputProblem {
    /// It could not be read.
    Read(String),
    /// It was read and is not a hook input of this harness.
    Decode(serde_json::Error),
}

/// Returns the line to print, or `None` for no answer.
fn decide<R>(
    stdin: R,
    env: &HookEnv,
    harness: &Arc<dyn Harness + Send + Sync>,
    log: &HookLog,
    started: Instant,
) -> Option<String>
where
    R: Read + Send + 'static,
{
    // Reading and decoding run together under one deadline, off this
    // thread: a harness that never closes the input, or a directory that
    // never answers, must not keep the hook alive.
    let max_bytes = env.max_input_bytes;
    let arrived = Arc::new(AtomicBool::new(false));
    let (worker, worker_env, worker_arrived) = (Arc::clone(harness), env.clone(), Arc::clone(&arrived));
    let decoded = run_with_deadline(env.input_deadline, move || {
        let raw = read_capped(stdin, max_bytes).map_err(InputProblem::Read)?;
        worker_arrived.store(true, Ordering::SeqCst);
        worker.decode(&raw, &worker_env).map_err(InputProblem::Decode)
    });
    let decoded = match decoded {
        Guarded::Done(Ok(decoded)) => decoded,
        Guarded::Done(Err(InputProblem::Read(problem))) => {
            log.warn(&format!("no decision: the hook input could not be read: {problem}"));
            return None;
        }
        Guarded::Done(Err(InputProblem::Decode(error))) => {
            // Not the error's own text: it can quote parts of the input.
            log.warn(&format!(
                "no decision: the hook input is not understood ({:?} error at line {} column {})",
                error.classify(),
                error.line(),
                error.column()
            ));
            return None;
        }
        Guarded::TimedOut if arrived.load(Ordering::SeqCst) => {
            log.warn("no decision: looking at the hook input took too long");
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
    match decoded {
        Decoded::Gate(call) => gate(*call, env, harness.as_ref(), log, Deadline::after(started, env.gate_deadline)),
        Decoded::Notify { event, agent, notice } => {
            let deadline = Deadline::after(started, env.notify_deadline);
            notify(&event, agent, notice, env, harness.as_ref(), log, deadline);
            None
        }
        Decoded::NoDecision { event, why } => {
            log.warn(&format!("{}: no decision: {why}", label(&event)));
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
            log.info(&format!("{event} {tool}: {}", decision_summary(&outcome, asked)));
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
    let capabilities = harness.capabilities();
    let sent = run_with_deadline(deadline.remaining(), move || {
        tell(&socket, client_name, agent, notice, capabilities, deadline)
    });
    match sent {
        Guarded::Done(Ok(())) => log.info(&format!("{name}: sent")),
        Guarded::Done(Err(problem)) => log.warn(&format!("{name}: not sent: {problem}")),
        Guarded::TimedOut => log.warn(&format!("{name}: not sent: latchd did not answer before the hook's deadline")),
        Guarded::Failed(problem) => log.error(&format!("{name}: not sent: {problem}")),
    }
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
        agent_id: None,
        agent_type: None,
    }
}

/// `agent`, marked as the sub-agent that raised the event. A harness may name
/// a type for the session itself too, so the type counts only with an id.
pub fn of_subagent(agent: AgentInfo, agent_id: &Option<String>, agent_type: &Option<String>) -> AgentInfo {
    match text(agent_id) {
        Some(id) => AgentInfo { agent_id: Some(id), agent_type: text(agent_type), ..agent },
        None => agent,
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

/// The label a daemon decision carries in an `allow` reason: the word the
/// protocol itself uses, for example `phone`.
pub fn decided_by_label(decided_by: latch_proto::local::DecidedBy) -> String {
    crate::daemon::decided_by_word(decided_by)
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

    /// A harness whose `decode` does what the test says.
    struct Scripted(fn() -> Result<Decoded, serde_json::Error>);

    impl Harness for Scripted {
        fn name(&self) -> &'static str {
            "scripted"
        }
        fn client_name(&self) -> &'static str {
            "latch-test"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        fn decode(&self, _raw: &[u8], _env: &HookEnv) -> Result<Decoded, serde_json::Error> {
            (self.0)()
        }
        fn render(&self, _call: &GateCall, _outcome: &GateOutcome) -> Option<String> {
            Some("{\"never\":\"printed\"}".to_owned())
        }
    }

    /// Runs one hook call in a new directory and returns what was printed,
    /// how long it took and the log.
    fn run_scripted(name: &str, harness: Scripted, change: fn(&mut HookEnv)) -> (String, Duration, String) {
        let dir = std::env::temp_dir().join(format!("latch-hookkit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut env = HookEnv::with_timeouts(&dir, 600, 10);
        change(&mut env);
        let mut printed = Vec::new();
        let started = Instant::now();
        assert_eq!(run(&b"{}"[..], &mut printed, &env, harness), EXIT_OK);
        let took = started.elapsed();
        let log = std::fs::read_to_string(dir.join("logs").join("hooks.log")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        (String::from_utf8(printed).unwrap(), took, log)
    }

    #[test]
    fn a_harness_that_hangs_while_looking_at_the_input_is_given_up_on() {
        // For example a working directory on a file system that never
        // answers, while the repository is looked up.
        let stuck = Scripted(|| {
            std::thread::sleep(Duration::from_secs(5));
            Ok(Decoded::Ignore { event: None })
        });
        let (printed, took, log) = run_scripted("stuck", stuck, |env| env.input_deadline = Duration::from_millis(200));
        assert_eq!(printed, "");
        assert!(took < Duration::from_secs(3), "the hook waited {took:?}");
        assert!(log.contains("no decision: looking at the hook input took too long"), "{log}");
        assert!(!log.contains("did not arrive in time"), "the input did arrive: {log}");
    }

    #[test]
    fn a_harness_that_panics_while_looking_at_the_input_gives_no_answer() {
        let (printed, _, log) = run_scripted("panic", Scripted(|| panic!("simulated bug in decode")), |_| {});
        assert_eq!(printed, "");
        assert!(log.contains("ERROR scripted: no decision"), "{log}");
        assert!(log.contains("panic: simulated bug in decode"), "{log}");
    }

    #[test]
    fn a_call_that_cannot_be_asked_about_is_logged_and_gives_no_answer() {
        let unusable =
            Scripted(|| Ok(Decoded::NoDecision { event: "PreToolUse; x".into(), why: "the input names no tool" }));
        let (printed, _, log) = run_scripted("unusable", unusable, |_| {});
        assert_eq!(printed, "");
        assert!(log.contains("WARN scripted: PreToolUsex: no decision: the input names no tool"), "{log}");
    }

    #[test]
    fn agent_info_has_safe_defaults() {
        let env = HookEnv::with_timeouts(Path::new("/latch-home"), 600, 10);
        let agent = agent_info(&env, "example", Some(""), Some("relative/dir"), false);
        assert_eq!(agent.session_id, "unknown");
        assert_eq!((agent.adapter.as_str(), agent.harness.as_str()), ("A1", "example"));
        assert_eq!((agent.repo_name, agent.worktree), (None, None));
    }

    #[test]
    fn a_type_without_an_id_does_not_make_a_sub_agent() {
        let env = HookEnv::with_timeouts(Path::new("/latch-home"), 600, 10);
        let named = |id: Option<&str>, kind: Option<&str>| {
            let agent = agent_info(&env, "example", Some("s"), None, false);
            let agent = of_subagent(agent, &id.map(str::to_owned), &kind.map(str::to_owned));
            (agent.agent_id, agent.agent_type)
        };
        assert_eq!(named(Some("a-1"), Some("explore")), (Some("a-1".into()), Some("explore".into())));
        assert_eq!(named(Some("a-1"), Some("")), (Some("a-1".into()), None));
        assert_eq!(named(Some(" "), Some("explore")), (None, None));
        assert_eq!(named(None, Some("reviewer")), (None, None));
    }
}
