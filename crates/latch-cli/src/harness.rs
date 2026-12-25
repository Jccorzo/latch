//! What `latch init` and `latch doctor` need to know about a harness: Claude
//! Code, which both handle, and Codex, which only `latch doctor` looks at.

use std::path::{Path, PathBuf};

use latch_adapters::claude::{
    detect_with_version, events_for, following, installed_events, DetectEnv, Detection, Following, GateOn,
    FOLLOW_SINCE, HOOK_EVENTS, VERSION_QUERY_LIMIT,
};
use latch_adapters::ordered_json::Node;
use latch_adapters::settings_file::{load, SettingsError};
use latch_adapters::shellwords;

/// Claude Code as found on this machine.
pub struct Claude {
    pub found: Detection,
    /// The settings file to install into, whether or not it exists. `None`
    /// when Claude Code was not found, or there is no home directory.
    pub settings: Option<PathBuf>,
}

/// Looks for Claude Code. When its files do not say the version, the program
/// is asked. The answer is not kept: `latch doctor` writes nothing.
pub fn find_claude() -> Claude {
    let env = DetectEnv::from_process();
    let found = detect_with_version(&env, None, VERSION_QUERY_LIMIT);
    // The program can be there before its directory is: Claude Code makes the
    // directory when it first runs. The install then creates it.
    let settings = found.settings_path().or_else(|| {
        found.binary.as_ref()?;
        env.config_dir().map(|dir| dir.join("settings.json"))
    });
    Claude { found, settings }
}

impl Claude {
    /// `Claude Code 2.1.89`, or without the version when it is not known.
    pub fn name(&self) -> String {
        match &self.found.version {
            Some(version) => format!("Claude Code {version}"),
            None => "Claude Code".into(),
        }
    }

    /// The events that should have a hook.
    pub fn events(&self) -> Vec<&'static str> {
        events_for(self.found.version.as_deref(), GateOn::EveryToolCall)
    }

    /// Why phones can't show whether its agents work, and what to do about
    /// it. `None`: they can.
    pub fn follow_problem(&self) -> Option<String> {
        let settings: Vec<PathBuf> = self.settings.iter().cloned().collect();
        match following(&settings, self.found.version.as_deref()) {
            Following::Yes => None,
            Following::HooksMissing => {
                Some("some of Latch's hooks are missing. Run `latch init`, then restart its sessions".into())
            }
            Following::ClaudeTooOld => {
                let since = FOLLOW_SINCE.map(|number| number.to_string()).join(".");
                Some(format!("only version {since} and later report every end. Update it, then run `latch init`"))
            }
            Following::VersionUnknown => {
                Some("its version is not known, because `claude --version` gave no answer".into())
            }
        }
    }
}

/// Latch's hooks in a settings file.
pub struct Hooks {
    /// The events that should have a hook and have none.
    pub missing: Vec<&'static str>,
    /// The events that should have a hook.
    pub wanted: Vec<&'static str>,
    /// The programs the hooks run, each once.
    pub programs: Vec<String>,
    /// The settings file turns every hook off.
    pub disabled: bool,
    /// The top-level keys of the file.
    pub top_level_keys: Vec<String>,
    commands: Vec<(String, String)>,
}

impl Hooks {
    /// True when every event that should have a hook has one that runs
    /// exactly `command`, and no other event has a hook of Latch: an older
    /// Claude Code warns about an event it does not know at every start.
    pub fn all_run(&self, command: &str) -> bool {
        self.wanted.iter().all(|event| self.commands.iter().any(|(e, c)| e == event && c == command))
            && self.commands.iter().all(|(event, _)| self.wanted.iter().any(|wanted| wanted == event))
    }

    /// True when there is no Latch hook at all.
    pub fn none(&self) -> bool {
        self.missing.len() == self.wanted.len()
    }

    /// The missing events without which a request does not reach a phone, or
    /// a phone is not told that a run ended.
    pub fn missing_for_requests(&self) -> Vec<&'static str> {
        self.missing.iter().copied().filter(|event| HOOK_EVENTS.contains(event)).collect()
    }
}

/// Latch's hooks in Claude Code's settings file. `events` are the ones that
/// should have a hook ([`Claude::events`]).
pub fn read_hooks(settings: &Path, events: Vec<&'static str>) -> Result<Hooks, SettingsError> {
    read_hooks_of(settings, "claude", events, installed_events(settings)?)
}

/// Codex as found on this machine.
pub fn find_codex() -> latch_adapters::codex::Detection {
    latch_adapters::codex::detect()
}

/// Latch's hooks in Codex's `hooks.json`.
pub fn read_codex_hooks(hooks_file: &Path) -> Result<Hooks, SettingsError> {
    use latch_adapters::codex;
    read_hooks_of(hooks_file, "codex", codex::HOOK_EVENTS.to_vec(), codex::installed_events(hooks_file)?)
}

/// Reads the hooks that run `latch hook <harness>` from a file laid out
/// like Claude Code's settings. `installed` are the events that have one.
fn read_hooks_of(
    settings: &Path,
    harness: &str,
    events: Vec<&'static str>,
    installed: Vec<String>,
) -> Result<Hooks, SettingsError> {
    let missing = events.iter().copied().filter(|event| !installed.iter().any(|i| i == event)).collect();
    let root = load(settings)?.root;
    let mut hooks = Hooks {
        missing,
        programs: Vec::new(),
        disabled: root.get("disableAllHooks") == Some(&Node::Bool(true)),
        top_level_keys: root.as_object().into_iter().flatten().map(|(key, _)| key.clone()).collect(),
        wanted: events,
        commands: Vec::new(),
    };
    for (event, groups) in root.get("hooks").and_then(Node::as_object).into_iter().flatten() {
        let handlers = groups
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|group| group.get("hooks").and_then(Node::as_array))
            .flatten();
        for command in handlers.filter_map(|handler| handler.get("command").and_then(Node::as_str)) {
            let Some(program) = latch_program(command, harness) else { continue };
            hooks.commands.push((event.clone(), command.to_owned()));
            if !hooks.programs.contains(&program) {
                hooks.programs.push(program);
            }
        }
    }
    Ok(hooks)
}

/// The program in `<program> hook <harness>`, when it is named `latch`.
fn latch_program(command: &str, harness: &str) -> Option<String> {
    let mut words = shellwords::split(command)?;
    let is_hook = words.len() == 3 && words[1] == "hook" && words[2] == harness && is_named_latch(Path::new(&words[0]));
    is_hook.then(|| words.swap_remove(0))
}

/// The installer finds its own hooks by this name.
pub fn is_named_latch(program: &Path) -> bool {
    program.file_name().is_some_and(|name| name == "latch" || name.eq_ignore_ascii_case("latch.exe"))
}

/// The path to write into a harness's settings for this program.
///
/// A package manager often puts a link on `PATH` and the program in a
/// directory named after the version, which goes away with the next update.
/// So when `latch` on `PATH` is this program, its path there is used.
pub fn own_program() -> std::io::Result<PathBuf> {
    let running = std::env::current_exe()?;
    let real = std::fs::canonicalize(&running)?;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let name = if cfg!(windows) { "latch.exe" } else { "latch" };
    let on_path = std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| std::fs::canonicalize(candidate).is_ok_and(|target| target == real));
    Ok(on_path.unwrap_or(running))
}
