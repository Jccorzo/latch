//! Whether Latch hears of everything a Claude Code session does.
//!
//! Silence and an end look the same from outside. So the daemon says that a
//! run works, or that it stopped, only when it would also hear of the end
//! ([`RunRef::followed`](latch_proto::local::RunRef)). That needs a hook on
//! each event of [`FOLLOW_EVENTS`], and a Claude Code that has them all.
//!
//! [`following`] is the one place that decides it. The hook asks it at every
//! call; `latch status` and `latch doctor` ask it to say what is missing.

use std::path::{Path, PathBuf};

use super::detect::{detect, DetectEnv};
use super::hook::Caller;
use super::install::installed_events;
use crate::system::env_var;

/// The first Claude Code with every event of [`FOLLOW_EVENTS`]. `Interrupt`
/// was the last one to come. An older one does not know it: it shows a
/// warning about the settings file at each start and reports no stop by the
/// user.
pub const FOLLOW_SINCE: [u32; 3] = [2, 1, 335];

/// The events that need a hook before a session can be followed.
pub const FOLLOW_EVENTS: &[&str] = &[
    "UserPromptSubmit",
    "PreToolUse",
    "PermissionRequest",
    "PostToolBatch",
    "Notification",
    "SubagentStart",
    "SubagentStop",
    "Stop",
    "StopFailure",
    "Interrupt",
    "SessionEnd",
];

/// Whether sessions can be followed, and if not, what is in the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Following {
    /// Every end is reported.
    Yes,
    /// Claude Code has all the events, and some have no hook of Latch.
    /// `latch init` adds them.
    HooksMissing,
    /// This Claude Code is older than [`FOLLOW_SINCE`].
    ClaudeTooOld,
    /// Its version could not be found out.
    VersionUnknown,
}

/// Whether the hooks in `settings_files` together hear of everything in a
/// session of this version of Claude Code. A file that is missing or can't
/// be read has no hooks.
pub fn following(settings_files: &[PathBuf], version: Option<&str>) -> Following {
    match version.map(has_all_events) {
        None => return Following::VersionUnknown,
        Some(false) => return Following::ClaudeTooOld,
        Some(true) => {}
    }
    let found: Vec<String> =
        settings_files.iter().flat_map(|file| installed_events(file).unwrap_or_default()).collect();
    if FOLLOW_EVENTS.iter().all(|event| found.iter().any(|name| name == event)) {
        Following::Yes
    } else {
        Following::HooksMissing
    }
}

/// Whether this version of Claude Code knows every event of
/// [`FOLLOW_EVENTS`]. A version that can't be read does not.
pub fn has_all_events(version: &str) -> bool {
    let mut parts = version.split(['.', '-', '+']).map(|part| part.parse::<u32>().ok());
    let numbers = [parts.next().flatten(), parts.next().flatten(), parts.next().flatten()];
    matches!(numbers, [Some(major), Some(minor), Some(patch)] if [major, minor, patch] >= FOLLOW_SINCE)
}

/// The settings files Claude Code reads hooks from: the user's own, and the
/// two of the project when there is one. Hooks from anywhere else (a
/// managed file, a plugin, `--settings`) are not looked at. A session whose
/// hooks come from there counts as one that can't be followed.
pub fn settings_files(env: &DetectEnv, project: Option<&Path>) -> Vec<PathBuf> {
    let user = env.config_dir().map(|dir| dir.join("settings.json"));
    let project = project.map(|dir| dir.join(".claude"));
    let of_project = project.iter().flat_map(|dir| ["settings.json", "settings.local.json"].map(|name| dir.join(name)));
    user.into_iter().chain(of_project).collect()
}

/// What this process can find out about the Claude Code that called it as a
/// hook: the `claude` on `PATH`, which is normally the one, and the settings
/// files, those of the project in `CLAUDE_PROJECT_DIR` among them.
///
/// The project chose what lies there. Give this to the hook as
/// [`CallerFrom::Lookup`](super::CallerFrom::Lookup), which keeps it away from
/// the decision.
pub fn caller() -> Caller {
    let version = detect().version;
    let project = env_var("CLAUDE_PROJECT_DIR").map(PathBuf::from);
    let settings = settings_files(&DetectEnv::from_process(), project.as_deref());
    let followed = following(&settings, version.as_deref()) == Following::Yes;
    Caller { version, followed }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        for new in ["2.1.335", "2.1.358", "2.2.0", "3.0.0", "2.1.1000", "2.1.335-beta.1"] {
            assert!(has_all_events(new), "{new}");
        }
        for old in ["2.1.334", "2.1.99", "2.0.999", "1.9.900", "2.1", "", "latest", "2.1.x"] {
            assert!(!has_all_events(old), "{old}");
        }
    }
}
