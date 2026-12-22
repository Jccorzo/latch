//! PATH shims: small executables that stand in front of chosen commands.
//!
//! A directory of shims is placed first in an agent's `PATH`. Each shim is
//! this crate's one binary under the name of a command, such as `git` or
//! `rm`. When the agent runs that command by name, the shim starts instead,
//! finds the real program further along `PATH`, tells or asks the Latch
//! daemon, and then replaces itself with the real program.
//!
//! **This is a tripwire for cooperative or careless agents, not a sandbox.**
//! An agent can remove the shim directory from its `PATH`, call the real
//! program by its absolute path, unset the marker variable, or do the same
//! work with a program that has no shim. Nothing here prevents that, and
//! nothing here should be relied on to.
//!
//! # When a shim does something
//!
//! Only inside an agent session that Latch knows about. The marker is the
//! environment variable [`marker::SESSION_VARIABLE`], `LATCH_AGENT_SESSION`,
//! with the session's identifier as its value. Without it the shim runs the
//! real program at once, so a user whose own shell has the same `PATH` is not
//! slowed down or asked. See [`marker`] for who sets it.
//!
//! # Modes
//!
//! Each command has a [`Mode`]:
//!
//! - **Observe** (the default) never blocks and never waits for an answer. It
//!   reports the command line, so that the daemon can score and log it.
//! - **Guard** waits for the daemon's verdict. `deny` stops the command: the
//!   shim prints why on standard error and exits with [`BLOCKED_STATUS`].
//!   `allow` runs it. Everything else, which is `ask`, no daemon, a daemon
//!   that is stuck, an error or no answer in time, also runs it, unless the
//!   command is set to fail closed. Then everything but `allow` stops it.
//!
//! In guard mode `ask` often means "the user is at the workstation". The shim
//! has no prompt of its own to fall back on, so by default the command runs.
//!
//! An agent whose own hooks already report to Latch does not need guard mode:
//! the same command would be asked about twice.
//!
//! # What the shim skips
//!
//! A round trip to the daemon is skipped only when its answer is known
//! beforehand; see [`prefilter`] for the rule and why it cannot approve
//! something the daemon would deny.
//!
//! # What the daemon is sent
//!
//! The whole argument vector as one shell-quoted command line ([`quote`]),
//! and the working directory. It is not scrubbed here: the daemon's policy
//! has to see the real command, and the daemon scrubs it before anything
//! leaves the workstation. The shim itself never prints or logs arguments.
//!
//! # Limits
//!
//! - Unix only. On other systems the crate compiles, and every entry point
//!   answers that it is not supported.
//! - The real program receives its arguments, environment and standard
//!   streams unchanged. `argv[0]` is also unchanged when the command was run
//!   by name. When it was run as a path to the shim, `argv[0]` is the real
//!   program's path. Two details come from Rust's standard library: `SIGPIPE`
//!   and the signal mask are set to their defaults, even if the caller had
//!   changed them.
//! - A program that finds its own files by searching `PATH` for its name can
//!   find the shim instead. To verify: Python virtual environments may do
//!   this, so do not wrap `python` without trying it.
//! - Shell start-up files of the agent's shells can change the order of
//!   `PATH`. [`status`] shows whether a shim is what a name resolves to.

pub mod config;
pub mod marker;
pub mod prefilter;
pub mod quote;

#[cfg(unix)]
mod find;
#[cfg(unix)]
mod install;
#[cfg(unix)]
pub mod request;
#[cfg(unix)]
mod run;
#[cfg(not(unix))]
mod unsupported;

pub use config::{CommandRule, Mode, ShimConfig};
#[cfg(unix)]
pub use find::find_real_program;
#[cfg(unix)]
pub use install::{install, path_line, status, uninstall};
#[cfg(unix)]
pub use run::main_entry;
#[cfg(not(unix))]
pub use unsupported::{install, main_entry, path_line, status, uninstall};

use std::path::PathBuf;

/// Exit status of a command that was stopped. Shells use 126 for "found, but
/// could not be run".
pub const BLOCKED_STATUS: u8 = 126;

/// Exit status when no real program was found, as in shells.
pub const NOT_FOUND_STATUS: u8 = 127;

/// Commands worth wrapping when the user names none.
pub const SUGGESTED_COMMANDS: &[&str] = &["git", "rm", "curl", "npm", "kubectl", "terraform", "docker"];

/// Where shims live unless the user chooses another place:
/// `~/.latch/shims`.
pub fn default_dir() -> PathBuf {
    latch_client::latch_home().join("shims")
}

/// What [`install`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Commands whose shim was created or replaced.
    pub written: Vec<String>,
    /// Commands whose shim was already right.
    pub unchanged: Vec<String>,
    /// Commands whose shim was removed, because they are no longer listed.
    pub removed: Vec<String>,
    /// The line the user can add to a shell start-up file. Nothing here ever
    /// edits such a file.
    pub path_line: String,
}

/// The state of one shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimState {
    /// In place, and the same as the given binary.
    Ready,
    /// In place, but made from another version of the binary. Installing
    /// again replaces it.
    Outdated,
    /// Listed, but the file is gone.
    Missing,
    /// A file with this name exists and is not a shim. It is left alone.
    NotOurs,
}

/// One command in [`Status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandStatus {
    /// Name of the command.
    pub name: String,
    /// How it is handled.
    pub rule: CommandRule,
    /// State of its file.
    pub state: ShimState,
    /// Whether the name resolves to the shim with the `PATH` that was given.
    pub first_in_path: bool,
    /// The real program behind it, when there is one.
    pub real_program: Option<PathBuf>,
}

/// What [`status`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Whether shims are installed in the directory at all.
    pub installed: bool,
    /// Whether the directory is in the `PATH` that was given.
    pub dir_in_path: bool,
    /// The commands, by name.
    pub commands: Vec<CommandStatus>,
}
