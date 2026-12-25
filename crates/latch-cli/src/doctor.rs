//! `latch doctor`: is everything in place?
//!
//! It only looks. It changes nothing, and it does not print the content of
//! any file, because settings files can hold secrets.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use latch_adapters::failopen::{run_with_deadline, Guarded};
use latch_adapters::hooklog::format_utc;
use latch_client::{default_socket_path, latch_home};
use latch_policy::{Config, ConfigError, Feature, General};
use latch_proto::local::RelayDisconnectReason;
use serde::Serialize;
use serde_json::json;

use crate::daemon::Daemon;
use crate::harness::{find_claude, find_codex, read_codex_hooks, read_hooks, Hooks};
use crate::ui::{safe, safe_short, Failure, Tone, Ui};

/// The parts of Latch that have settings in the policy files and that this
/// release has the code for. None yet; `latchd` has the same list.
const BUILT_FEATURES: &[Feature] = &[];
/// How long `latchd --check-config` may take.
const CHECK_WAIT: Duration = Duration::from_secs(5);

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
    let home = latch_home();
    check_home(&home, &mut checks);
    check_settings(&home, &mut checks);
    let user_file = home.join("config.toml");
    check_config(&user_file, &home, &mut checks);
    if let Some(repo_file) = std::env::current_dir().ok().and_then(|dir| repository_file(&dir)) {
        check_repository(&user_file, &repo_file, &mut checks);
    }
    check_record(&home.join("decisions"), &mut checks);
    check_daemon(&default_socket_path(), &mut checks);
    check_claude(&mut checks);
    check_codex(&mut checks);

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

/// `daemon.toml`. Only `latchd` knows its keys, so `latchd` is asked: it
/// reads the file, starts nothing, and says what is wrong.
fn check_settings(home: &Path, checks: &mut Vec<Check>) {
    let name = "settings";
    let file = home.join("daemon.toml");
    let shown = safe(&file.display().to_string());
    match std::fs::symlink_metadata(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return push(checks, name, State::Ok, format!("no {shown}; the defaults apply"));
        }
        Err(error) => return push(checks, name, State::Fail, format!("cannot look at {shown}: {error}")),
        Ok(_) => {}
    }
    let Some(latchd) = latchd_program() else {
        let why = "`latchd` was not found next to `latch` or on PATH";
        return push(checks, name, State::Note, format!("{shown} was not checked: {why}"));
    };
    let home = home.to_owned();
    let ran = run_with_deadline(CHECK_WAIT, move || {
        let mut command = Command::new(latchd);
        command.arg("--check-config").arg("--home").arg(home);
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output()
    });
    match ran {
        Guarded::Done(Ok(output)) if output.status.success() => {
            push(checks, name, State::Ok, format!("{shown} is valid"))
        }
        Guarded::Done(Ok(output)) if output.status.code() == Some(1) => {
            // The message can quote a value from the file.
            let said = String::from_utf8_lossy(&output.stderr);
            let said = said.trim().trim_start_matches("latchd: ");
            let what = format!("{}. latchd does not start with this file", safe_short(&without_strings(said), 400));
            push(checks, name, State::Fail, what);
        }
        // An older `latchd` does not have the option.
        _ => push(checks, name, State::Note, format!("{shown} was not checked: `latchd --check-config` did not work")),
    }
}

/// The `latchd` to ask: the one next to this program, or else the one on
/// `PATH`.
fn latchd_program() -> Option<PathBuf> {
    let name = if cfg!(windows) { "latchd.exe" } else { "latchd" };
    let beside = std::env::current_exe().ok().and_then(|own| Some(own.parent()?.join(name)));
    if let Some(beside) = beside.filter(|path| path.is_file()) {
        return Some(beside);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).filter(|dir| dir.is_absolute()).map(|dir| dir.join(name)).find(|path| path.is_file())
}

/// What a policy file that cannot be used says, without the values in it.
fn config_error(shown: &str, error: &ConfigError) -> String {
    match error {
        ConfigError::Invalid { line, column, message, .. } => {
            format!("{shown}, line {line}, column {column}: {}", safe_short(&without_strings(message), 300))
        }
        other => safe(&other.to_string()),
    }
}

/// The accepted settings that do nothing, as notes. A setting that is
/// there and has no effect is a guard the user thinks is there.
fn note_settings_without_effect(
    name: &'static str,
    config: &Config,
    only_file: Option<&Path>,
    checks: &mut Vec<Check>,
) {
    for setting in config.settings_without_effect(BUILT_FEATURES) {
        if only_file.is_none_or(|file| Path::new(&setting.file) == file) {
            push(checks, name, State::Note, safe(&setting.to_string()));
        }
    }
}

/// Says when the user's time limit for approvals is never reached, because
/// the hooks stop waiting first. Nothing is said of the defaults: they are
/// not a setting of the user's, and the documentation says what they do.
fn note_unreachable_timeout(name: &'static str, general: &General, home: &Path, checks: &mut Vec<Check>) {
    let default = General::default();
    if general.approval_timeout_min == default.approval_timeout_min
        && general.default_timeout_action == default.default_timeout_action
    {
        return;
    }
    // The hooks of Claude Code and of Codex wait the same time.
    let hook_wait = latch_adapters::claude::HookEnv::for_home(home).gate_deadline;
    if let Some(found) = general.unreachable_timeout(hook_wait) {
        push(checks, name, State::Note, format!("for the hooks: {found}"));
    }
}

fn check_config(path: &Path, home: &Path, checks: &mut Vec<Check>) {
    let name = "config";
    let shown = safe(&path.display().to_string());
    match Config::load(Some(path), None) {
        Ok(_) if !path.exists() => push(checks, name, State::Ok, format!("no {shown}; the defaults apply")),
        Ok(config) => {
            push(checks, name, State::Ok, format!("{shown} is valid"));
            note_settings_without_effect(name, &config, None, checks);
            note_unreachable_timeout(name, &config.general, home, checks);
        }
        Err(error) => push(checks, name, State::Fail, config_error(&shown, &error)),
    }
}

/// The policy file of the repository that `dir` is in: `.latch.toml` next to
/// the nearest `.git`, going up. `latchd` looks for it the same way, from
/// the directory an action runs in.
fn repository_file(dir: &Path) -> Option<PathBuf> {
    let root = dir.ancestors().find(|dir| dir.join(".git").exists())?;
    let file = root.join(".latch.toml");
    file.symlink_metadata().is_ok().then_some(file)
}

/// A repository's `.latch.toml`, read together with the user's file as
/// `latchd` reads them.
fn check_repository(user_file: &Path, repo_file: &Path, checks: &mut Vec<Check>) {
    let name = "repository";
    let shown = safe(&repo_file.display().to_string());
    // A mistake in the user's own file is reported by the `config` check.
    let user_file = Config::load(Some(user_file), None).is_ok().then_some(user_file);
    match Config::load(user_file, Some(repo_file)) {
        Ok(config) => {
            push(checks, name, State::Ok, format!("{shown} is valid"));
            // What a repository may not set: it can only tighten.
            for ignored in &config.ignored {
                push(checks, name, State::Note, safe(&ignored.to_string()));
            }
            note_settings_without_effect(name, &config, Some(repo_file), checks);
        }
        Err(error) => {
            let what = config_error(&shown, &error);
            let effect = "Until it is fixed, every action in this repository is asked about, except what a deny \
                          rule of yours denies";
            push(checks, name, State::Fail, format!("{what}. {effect}"));
        }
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

/// Leaves out the values a parser's message quotes from the file: what
/// stands between double quotes, and the value in "unknown variant `...`".
/// Names of keys, which come in backticks too, stay: the message is about
/// them.
fn without_strings(message: &str) -> String {
    const VARIANT: &str = "unknown variant `";
    let message = match message.split_once(VARIANT) {
        Some((before, rest)) => match rest.split_once('`') {
            Some((_value, after)) => format!("{before}{VARIANT}…`{after}"),
            None => format!("{before}{VARIANT}…"),
        },
        None => message.to_owned(),
    };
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
            // Only some of the reasons are about the network.
            let (state, detail) = match (status.relay_connected, status.relay_disconnect_reason) {
                (true, _) => (State::Ok, format!("connected to {relay}")),
                (false, Some(RelayDisconnectReason::NotConfigured)) => (
                    State::Fail,
                    "no relay is set, so no request reaches a phone. Set `relay` in daemon.toml, or start `latchd \
                     --relay URL`"
                        .to_owned(),
                ),
                (false, Some(RelayDisconnectReason::Connecting)) => (
                    State::Note,
                    format!("still connecting to {relay}: the daemon has just started. Run `latch doctor` again"),
                ),
                (false, Some(RelayDisconnectReason::LoginRefused)) => (
                    State::Fail,
                    format!(
                        "{relay} refused this workstation's login; no request reaches a phone. logs/latchd.log in \
                         Latch's directory says why"
                    ),
                ),
                (false, _) => {
                    (State::Fail, format!("not connected to {relay}; no request reaches a phone. Check the network"))
                }
            };
            push(checks, "relay", state, detail);
            for problem in &status.relay_problems {
                push(checks, "relay", State::Fail, crate::commands::relay_problem(problem));
            }
            match status.devices.len() {
                0 => push(checks, "phones", State::Note, "none paired. Run `latch pair`"),
                count => push(checks, "phones", State::Ok, format!("{count} paired")),
            }
            // A phone that said it can no longer use its keys gets requests
            // it cannot read.
            for device in &status.devices {
                let Some(since) = device.broken_since_unix_ms else { continue };
                let who = format!("{} ({})", safe_short(&device.label, 60), safe_short(&device.device_id, 64));
                let day = format_utc(since);
                let day = day.split('T').next().unwrap_or_default();
                let what = format!(
                    "{who} cannot use its pairing any more, since {day}: requests do not reach it. Pair it again \
                     with `latch pair`"
                );
                push(checks, "phones", State::Fail, what);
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
    let hooks = match read_hooks(settings, claude.events()) {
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
    let mut problems = hook_problems(&hooks, &hooks.missing_for_requests(), "Run `latch init`");
    if hooks.disabled {
        problems.push("its settings have `disableAllHooks`, so no hook runs".into());
    }
    if problems.is_empty() {
        let what = match hooks.missing.is_empty() {
            true => format!("all {} Latch hooks", hooks.wanted.len()),
            false => "the Latch hooks that requests need".into(),
        };
        push(checks, name, State::Ok, format!("{who} has {what}"));
    }
    for problem in problems {
        push(checks, name, State::Fail, format!("{who}: {problem}"));
    }
    if let Some(problem) = claude.follow_problem() {
        let what = format!("{who}: phones can't show whether its agents work: {problem}");
        push(checks, name, State::Note, what);
    }
}

/// The problems of a set of hooks that is partly there.
fn hook_problems(hooks: &Hooks, missing: &[&str], again: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if !missing.is_empty() {
        problems.push(format!("no hook for {}. {again}", missing.join(", ")));
    }
    for program in &hooks.programs {
        // A bare name is looked up on the PATH the harness was started
        // with, which is not known here.
        let path = Path::new(program);
        if path.is_absolute() && !path.is_file() {
            problems.push(format!("the hooks run {}, which does not exist. {again}", safe(program)));
        }
    }
    problems
}

/// Codex's hooks. `latch init` does not write them, so a Codex without
/// them is worth knowing and not a failure. Codex that is not there is not
/// mentioned.
fn check_codex(checks: &mut Vec<Check>) {
    let name = "codex";
    let codex = find_codex();
    if !codex.installed() {
        return;
    }
    let how = "docs/adapters.md says how to add them to hooks.json";
    let Some(file) = codex.hooks_path() else {
        return push(checks, name, State::Note, format!("Codex has no Latch hooks; {how}"));
    };
    let hooks = match read_codex_hooks(&file) {
        Ok(hooks) => hooks,
        Err(error) => return push(checks, name, State::Fail, format!("Codex: {}", safe(&error.to_string()))),
    };
    if hooks.none() {
        return push(checks, name, State::Note, format!("Codex has no Latch hooks; {how}"));
    }
    let mut problems = hook_problems(&hooks, &hooks.missing, "Fix hooks.json");
    // With a top-level key it does not know, Codex loads no hook from the
    // file (seen with Codex 0.179.0).
    if let Some(key) = hooks.top_level_keys.iter().find(|key| !["description", "hooks"].contains(&key.as_str())) {
        let key = safe_short(key, 60);
        problems.push(format!("hooks.json has the top-level key `{key}`, and Codex loads no hook from such a file"));
    }
    if codex.toml_hooks {
        problems.push("config.toml has hooks as well as hooks.json, and Codex warns about that".into());
    }
    if problems.is_empty() {
        let count = hooks.wanted.len();
        let what = format!(
            "hooks.json has all {count} Latch hooks. Codex runs a new hook only after you approve it inside Codex"
        );
        push(checks, name, State::Ok, what);
    }
    for problem in problems {
        push(checks, name, State::Fail, format!("Codex: {problem}"));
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
        assert_eq!(
            without_strings("unknown variant `hunter2`, expected one of `low`, `high`"),
            "unknown variant `…`, expected one of `low`, `high`"
        );
        assert_eq!(without_strings("unknown variant `cut off"), "unknown variant `…");
        assert_eq!(without_strings(r#"cut off "secret"#), "cut off \"");
    }
}
