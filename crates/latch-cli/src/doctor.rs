//! `latch doctor`: is everything in place?
//!
//! It only looks. It changes nothing, and it does not print the content of
//! any file, because settings files can hold secrets.

use std::path::Path;

use latch_adapters::claude::HOOK_EVENTS;
use latch_client::{default_socket_path, latch_home};
use latch_policy::{Config, ConfigError};
use serde::Serialize;
use serde_json::json;

use crate::daemon::Daemon;
use crate::harness::{find_claude, read_hooks};
use crate::ui::{safe, safe_short, Failure, Tone, Ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Ok,
    /// Worth knowing, but nothing is broken.
    Note,
    Fail,
}

#[derive(Debug, Serialize)]
struct Check {
    name: &'static str,
    state: State,
    detail: String,
}

pub fn run(ui: &Ui, as_json: bool) -> Result<(), Failure> {
    let mut checks = Vec::new();
    check_home(&latch_home(), &mut checks);
    check_config(&latch_home().join("config.toml"), &mut checks);
    check_record(&latch_home().join("decisions"), &mut checks);
    check_daemon(&default_socket_path(), &mut checks);
    check_claude(&mut checks);

    let failed = checks.iter().filter(|check| check.state == State::Fail).count();
    if as_json {
        ui.json(&json!({ "ok": failed == 0, "checks": checks }));
        if failed > 0 {
            // The report above is the answer; a second JSON object would only
            // make it harder to read.
            std::process::exit(1);
        }
        return Ok(());
    }
    for check in &checks {
        let label = match check.state {
            State::Ok => ui.paint(Tone::Good, "ok  "),
            State::Note => ui.paint(Tone::Warn, "note"),
            State::Fail => ui.paint(Tone::Bad, "FAIL"),
        };
        ui.line(format!("{label}  {:<12} {}", check.name, check.detail));
    }
    match failed {
        0 => Ok(()),
        1 => Err(Failure::new("checks_failed", "1 check failed")),
        _ => Err(Failure::new("checks_failed", format!("{failed} checks failed"))),
    }
}

fn push(checks: &mut Vec<Check>, name: &'static str, state: State, detail: impl Into<String>) {
    checks.push(Check { name, state, detail: detail.into() });
}

fn check_home(home: &Path, checks: &mut Vec<Check>) {
    let name = "directory";
    let shown = safe(&home.display().to_string());
    match std::fs::metadata(home) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            push(checks, name, State::Note, format!("{shown} does not exist yet; latchd creates it"));
        }
        Err(error) => push(checks, name, State::Fail, format!("cannot look at {shown}: {error}")),
        Ok(found) if !found.is_dir() => push(checks, name, State::Fail, format!("{shown} is not a directory")),
        Ok(found) => match access_problem(&found) {
            Some(problem) => {
                push(checks, name, State::Fail, format!("{shown} {problem}; run `chmod 700` on it"));
            }
            None => push(checks, name, State::Ok, format!("{shown} is private to you")),
        },
    }
}

/// Why other users could get at a file or directory, or `None`.
#[cfg(unix)]
fn access_problem(found: &std::fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    if found.uid() != rustix::process::getuid().as_raw() {
        return Some("belongs to another user".into());
    }
    let mode = found.mode() & 0o777;
    (mode & 0o077 != 0).then(|| format!("is open to other users (mode {mode:03o})"))
}

#[cfg(not(unix))]
fn access_problem(_found: &std::fs::Metadata) -> Option<String> {
    None
}

fn check_config(path: &Path, checks: &mut Vec<Check>) {
    let name = "config";
    let shown = safe(&path.display().to_string());
    match Config::load(Some(path), None) {
        Ok(_) if !path.exists() => push(checks, name, State::Ok, format!("no {shown}; the defaults apply")),
        Ok(_) => push(checks, name, State::Ok, format!("{shown} is valid")),
        Err(ConfigError::Invalid { line, column, message, .. }) => push(
            checks,
            name,
            State::Fail,
            format!("{shown}, line {line}, column {column}: {}", safe_short(&without_strings(&message), 300)),
        ),
        Err(error) => push(checks, name, State::Fail, safe(&error.to_string())),
    }
}

/// The decision record: the daemon lets nothing through while it cannot
/// write it, so a record that cannot be written is a failure.
fn check_record(dir: &Path, checks: &mut Vec<Check>) {
    let name = "record";
    let shown = safe(&dir.display().to_string());
    let found = match std::fs::symlink_metadata(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            push(checks, name, State::Ok, "no decision is recorded yet");
            return;
        }
        Err(error) => return push(checks, name, State::Fail, format!("cannot look at {shown}: {error}")),
        Ok(found) => found,
    };
    let stops = "latchd lets nothing through while it cannot write its record";
    if !found.is_dir() {
        return push(checks, name, State::Fail, format!("{shown} is not a directory; {stops}. Move it away"));
    }
    if let Some(problem) = access_problem(&found) {
        return push(checks, name, State::Fail, format!("{shown} {problem}; run `chmod 700` on it"));
    }
    let file = dir.join("decisions.jsonl");
    match std::fs::symlink_metadata(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return push(checks, name, State::Fail, format!("cannot look at the record in {shown}: {error}")),
        Ok(found) if !found.is_file() => {
            let what = format!("decisions.jsonl in {shown} is not a regular file; {stops}. Move it away");
            return push(checks, name, State::Fail, what);
        }
        Ok(found) => {
            if let Some(problem) = access_problem(&found) {
                let what = format!("decisions.jsonl in {shown} {problem}; run `chmod 600` on it");
                return push(checks, name, State::Fail, what);
            }
            // Opened and closed again: nothing is written.
            if let Err(error) = std::fs::OpenOptions::new().append(true).open(&file) {
                let what = format!("decisions.jsonl in {shown} cannot be written ({error}); {stops}");
                return push(checks, name, State::Fail, what);
            }
        }
    }
    let (mut files, mut bytes) = (0u64, 0u64);
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().ends_with(".jsonl") {
            files += 1;
            bytes += entry.metadata().map(|found| found.len()).unwrap_or(0);
        }
    }
    let size = match bytes {
        0..=1023 => format!("{bytes} bytes"),
        1024..=1_048_575 => format!("{} KiB", bytes / 1024),
        _ => format!("{} MiB", bytes / 1_048_576),
    };
    push(checks, name, State::Ok, format!("{files} files, {size}, in {shown}. Read it with `latch log`"));
}

/// Leaves out what stands between double quotes. That is how the parser
/// quotes a value from the file; names it does not know come in backticks.
fn without_strings(message: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    let mut escaped = false;
    for c in message.chars() {
        if inside {
            if c == '"' && !escaped {
                inside = false;
                out.push_str("…\"");
            }
            escaped = c == '\\' && !escaped;
        } else {
            inside = c == '"';
            out.push(c);
        }
    }
    out
}

fn check_daemon(socket: &Path, checks: &mut Vec<Check>) {
    if let Ok(found) = std::fs::metadata(socket) {
        if let Some(problem) = access_problem(&found) {
            push(checks, "socket", State::Fail, format!("the daemon's socket {problem}; restart latchd"));
        }
    }
    // Connecting includes the protocol version.
    let mut daemon = match Daemon::connect_to(socket) {
        Ok(daemon) => daemon,
        Err(failure) => {
            let name = if failure.code == "unsupported_version" { "protocol" } else { "daemon" };
            let hint = failure.hint.map(|hint| format!(". {hint}")).unwrap_or_default();
            push(checks, name, State::Fail, format!("{}{hint}", failure.message));
            return;
        }
    };
    push(checks, "daemon", State::Ok, format!("running, version {}", safe(&daemon.version)));
    push(checks, "protocol", State::Ok, "latch and latchd speak the same version");
    match daemon.status() {
        Err(failure) => push(checks, "status", State::Fail, failure.message),
        Ok(status) => {
            let relay = safe(&status.relay);
            match status.relay_connected {
                true => push(checks, "relay", State::Ok, format!("connected to {relay}")),
                false => push(
                    checks,
                    "relay",
                    State::Fail,
                    format!("not connected to {relay}; requests stay on this computer. Check the network"),
                ),
            }
            match status.devices.len() {
                0 => push(checks, "phones", State::Note, "none paired. Run `latch pair`"),
                count => push(checks, "phones", State::Ok, format!("{count} paired")),
            }
        }
    }
}

fn check_claude(checks: &mut Vec<Check>) {
    let name = "claude";
    let claude = find_claude();
    if !claude.found.installed() {
        push(checks, name, State::Note, "Claude Code was not found on this computer");
        return;
    }
    let Some(settings) = claude.settings.as_deref() else {
        push(checks, name, State::Fail, "the home directory is not known, so neither is the settings file");
        return;
    };
    let who = claude.name();
    let hooks = match read_hooks(settings) {
        Ok(hooks) => hooks,
        Err(error) => {
            push(checks, name, State::Fail, format!("{who}: {}", safe(&error.to_string())));
            return;
        }
    };
    if hooks.none() {
        push(checks, name, State::Fail, format!("{who} has no Latch hooks. Run `latch init`"));
        return;
    }
    let mut problems = Vec::new();
    if !hooks.missing.is_empty() {
        problems.push(format!("no hook for {}. Run `latch init`", hooks.missing.join(", ")));
    }
    for program in &hooks.programs {
        // A bare name is looked up on the PATH Claude Code was started with,
        // which is not known here.
        let path = Path::new(program);
        if path.is_absolute() && !path.is_file() {
            problems.push(format!("the hooks run {}, which does not exist. Run `latch init`", safe(program)));
        }
    }
    if hooks.disabled {
        problems.push("its settings have `disableAllHooks`, so no hook runs".into());
    }
    if problems.is_empty() {
        push(checks, name, State::Ok, format!("{who} has all {} Latch hooks", HOOK_EVENTS.len()));
    }
    for problem in problems {
        push(checks, name, State::Fail, format!("{who}: {problem}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_from_the_file_are_left_out_of_messages() {
        assert_eq!(
            without_strings(r#"invalid type: string "hun\"ter2", expected u64"#),
            r#"invalid type: string "…", expected u64"#
        );
        assert_eq!(without_strings("unknown field `foo`"), "unknown field `foo`");
        assert_eq!(without_strings(r#"cut off "secret"#), "cut off \"");
    }
}
