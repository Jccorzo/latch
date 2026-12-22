//! What happens when a shim is started.

use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use latch_proto::event::AgentInfo;
use latch_proto::local::{ActionInput, DecidedBy, GateOutcome, Verdict};

use crate::marker::Session;
use crate::request::{gate_operation, Connection, Purpose, PROMPT_ANSWER};
use crate::{prefilter, quote, CommandRule, Mode, ShimConfig, BLOCKED_STATUS, NOT_FOUND_STATUS};

/// Largest command line that is sent to the daemon. A longer one counts as
/// one that could not be asked about.
const MAX_COMMAND_LINE: usize = 1024 * 1024;

/// The `main` of the `latch-shim` binary. Under the name of a command it is
/// that command's shim. Under its own name it manages shims.
///
/// Returns only when the real program was not started.
pub fn main_entry() -> ExitCode {
    let mut arguments = std::env::args_os();
    let argv0 = arguments.next().unwrap_or_default();
    let arguments: Vec<OsString> = arguments.collect();
    // The path of the running file tells which shim this is. `argv[0]` is
    // whatever the caller chose.
    let own = std::env::current_exe().ok();
    let file_name = |path: &Path| path.file_name().map(OsStr::to_owned);
    let name = own.as_deref().and_then(file_name).or_else(|| file_name(Path::new(&argv0))).unwrap_or_default();
    if name.to_string_lossy().starts_with("latch-shim") {
        return manage(own.as_deref(), &arguments);
    }

    let real = std::env::var_os("PATH").and_then(|path| crate::find_real_program(&name, &path, own.as_deref()));
    let Some(real) = real else {
        eprintln!("latch: {}: command not found (only its Latch shim is in PATH)", name.to_string_lossy());
        return ExitCode::from(NOT_FOUND_STATUS);
    };
    if let Some(session) = Session::from_env() {
        let dir = own.as_deref().and_then(Path::parent);
        if let Err(why) = check(&session, dir, &name, &arguments) {
            eprintln!("latch: `{}` was not run: {why}", name.to_string_lossy());
            return ExitCode::from(BLOCKED_STATUS);
        }
    }
    let shown_as = if argv0.as_bytes().contains(&b'/') || argv0.is_empty() { real.as_os_str() } else { &argv0 };
    let error = Command::new(&real).arg0(shown_as).args(&arguments).exec();
    eprintln!("latch: {}: {error}", real.display());
    ExitCode::from(if error.kind() == ErrorKind::NotFound { NOT_FOUND_STATUS } else { BLOCKED_STATUS })
}

/// Tells or asks the daemon. An error means: do not run the command.
fn check(session: &Session, dir: Option<&Path>, name: &OsStr, arguments: &[OsString]) -> Result<(), String> {
    let config = dir.and_then(|dir| ShimConfig::load(dir).ok()).unwrap_or_default();
    // A shim that is not in the settings only observes.
    let rule = name.to_str().and_then(|name| config.commands.get(name)).copied().unwrap_or_default();
    let home = latch_client::latch_home();
    let cwd = std::env::current_dir().ok();

    let bytes: Vec<&[u8]> = arguments.iter().map(|a| a.as_bytes()).collect();
    if name.to_str().is_some_and(|name| prefilter::is_harmless(name, &bytes)) {
        let decided =
            rule.mode == Mode::Observe || cwd.as_deref().is_some_and(|cwd| prefilter::has_no_policy_file(&home, cwd));
        if decided {
            return Ok(());
        }
    }

    let agent = AgentInfo {
        // The protocol knows adapters by number and has none for the shim.
        // The terminal wrapper is the nearest: both are fallbacks.
        adapter: "A6".into(),
        harness: session.harness.clone(),
        version: None,
        session_id: session.session_id.clone(),
        repo_name: None,
        worktree: None,
        launched_by: Some("latch-shim".into()),
        bypass_mode: false,
        agent_id: None,
        agent_type: None,
    };
    let command = quote::command_line([name.as_bytes()].into_iter().chain(bytes));
    let action = ActionInput {
        tool: "shell".into(),
        cwd: cwd.map(|cwd| cwd.to_string_lossy().into_owned()),
        command: (command.len() <= MAX_COMMAND_LINE).then_some(command),
        args: None,
    };
    let socket = latch_client::default_socket_path();
    match rule.mode {
        Mode::Observe => {
            if action.command.is_some() {
                let _ = report(&socket, agent, action);
            }
            Ok(())
        }
        Mode::Guard => {
            let answer = if action.command.is_some() {
                let wait = Duration::from_millis(config.wait_ms);
                let gate = gate_operation(agent, action, Purpose::Decide { can_steer: true }, wait);
                Connection::open(&socket).and_then(|mut c| c.gate(gate, "latch-shim", wait)).map_err(|e| e.to_string())
            } else {
                Err("the command line is too long to check".to_owned())
            };
            judge(answer, rule)
        }
    }
}

/// Sends the report. On Linux it does not wait for the reply: `exec` closes
/// the connection, and the daemon still handles a request it has read when
/// the caller is gone, for about a tenth of a second; scoring needs far less.
///
/// Elsewhere it waits a moment for the reply. macOS can no longer tell the
/// daemon who the caller was once the caller has closed the connection, and
/// the daemon refuses a caller it cannot identify, so a report that did not
/// wait would be lost.
fn report(socket: &Path, agent: AgentInfo, action: ActionInput) -> std::io::Result<()> {
    let gate = gate_operation(agent, action, Purpose::ObserveOnly, PROMPT_ANSWER);
    // A daemon that does not read or answer must not hold the command up
    // for long.
    let limit = Duration::from_millis(50);
    let mut connection = Connection::open(socket)?;
    let ids = connection.send(vec![gate], limit)?;
    if cfg!(not(target_os = "linux")) {
        let _ = connection.receive(&ids[0], limit);
    }
    Ok(())
}

/// What a guarded command may do with the daemon's answer.
fn judge(answer: Result<GateOutcome, String>, rule: CommandRule) -> Result<(), String> {
    match answer {
        Ok(outcome) if outcome.verdict == Verdict::Allow => Ok(()),
        Ok(outcome) if outcome.verdict == Verdict::Deny => {
            let who = match outcome.decided_by {
                DecidedBy::Policy => "a policy rule",
                DecidedBy::Phone => "the user, on the phone",
                DecidedBy::Local => "the user, at the workstation",
                DecidedBy::Timeout => "the configured action for when nobody answers",
                _ => "Latch",
            };
            let reason = outcome.reason.map(|r| format!(" It said: {}", one_line(&r))).unwrap_or_default();
            Err(format!("denied by {who}.{reason} Do not look for another way to run it; ask the user."))
        }
        _ if !rule.fail_closed => Ok(()),
        Ok(outcome) => Err(format!(
            "it runs only when Latch allows it, and there is no decision ({}).",
            one_line(outcome.reason.as_deref().unwrap_or("nobody decided"))
        )),
        Err(why) => {
            Err(format!("it runs only when Latch allows it, and Latch could not be asked ({}).", one_line(&why)))
        }
    }
}

/// Text for a terminal: no control characters, so no escape sequences.
fn one_line(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

const USAGE: &str = "\
latch-shim: PATH shims for coding agents. The `latch shim` command is the usual way in.

usage:
  latch-shim install [--guard] [--fail-closed] [--dir DIR] [COMMAND...]
  latch-shim status [--dir DIR]
  latch-shim uninstall [--dir DIR]";

/// The small command line for managing shims without the `latch` command.
fn manage(own: Option<&Path>, arguments: &[OsString]) -> ExitCode {
    let mut words = arguments.iter().map(|a| a.to_string_lossy().into_owned());
    let action = words.next().unwrap_or_default();
    let mut dir = crate::default_dir();
    let mut rule = CommandRule::default();
    let mut commands = Vec::new();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--guard" => rule.mode = Mode::Guard,
            "--fail-closed" => rule = CommandRule { mode: Mode::Guard, fail_closed: true },
            "--dir" => match words.next() {
                Some(value) => dir = PathBuf::from(value),
                None => return usage(),
            },
            other if other.starts_with('-') => return usage(),
            _ => commands.push(word),
        }
    }
    if commands.is_empty() {
        commands = crate::SUGGESTED_COMMANDS.iter().map(|c| (*c).to_owned()).collect();
    }
    let result = match (action.as_str(), own) {
        ("install", Some(own)) => crate::install(&dir, own, &ShimConfig::for_commands(commands, rule)).map(|done| {
            println!("Shims in {}: {}", dir.display(), [done.written, done.unchanged].concat().join(", "));
            println!("Nothing else was changed. To use them, start an agent with this in its environment:");
            println!("  {}", done.path_line);
            println!("They act only when {} is also set.", crate::marker::SESSION_VARIABLE);
        }),
        ("status", own) => crate::status(&dir, own, std::env::var_os("PATH").as_deref()).map(|status| {
            println!("installed: {}, in PATH: {}", status.installed, status.dir_in_path);
            for c in status.commands {
                let mode = if c.rule.mode == Mode::Guard { "guard" } else { "observe" };
                let closed = if c.rule.fail_closed { ", fails closed" } else { "" };
                println!("  {}: {mode}{closed}, {:?}, first in PATH: {}", c.name, c.state, c.first_in_path);
            }
        }),
        ("uninstall", _) => crate::uninstall(&dir)
            .map(|removed| println!("removed: {}. Your PATH was not changed.", removed.join(", "))),
        _ => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("latch-shim: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(verdict: Verdict, decided_by: DecidedBy) -> Result<GateOutcome, String> {
        Ok(GateOutcome {
            verdict,
            decided_by,
            reason: Some("a\x1b[2Jb".into()),
            edited_args: None,
            event_id: None,
            stop_run: false,
        })
    }

    #[test]
    fn only_fail_closed_stops_a_command_without_a_deny() {
        let open = CommandRule { mode: Mode::Guard, fail_closed: false };
        let closed = CommandRule { fail_closed: true, ..open };
        for rule in [open, closed] {
            assert!(judge(outcome(Verdict::Allow, DecidedBy::Policy), rule).is_ok());
            let why = judge(outcome(Verdict::Deny, DecidedBy::Phone), rule).unwrap_err();
            assert!(why.contains("on the phone") && why.contains("a [2Jb") && !why.contains('\x1b'), "{why}");
        }
        assert!(judge(outcome(Verdict::Ask, DecidedBy::Present), open).is_ok());
        assert!(judge(outcome(Verdict::Ask, DecidedBy::Present), closed).is_err());
        assert!(judge(Err("gone".into()), open).is_ok());
        assert!(judge(Err("gone".into()), closed).unwrap_err().contains("gone"));
    }
}
