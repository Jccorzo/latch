//! Runs a terminal program inside a pseudo-terminal that Latch owns.
//!
//! This is the adapter of last resort, for agents with no hooks and no
//! protocol to connect to. `latch run -- <command>` is [`run`]. When an agent
//! has a structured adapter, use that: a program that reads a screen can
//! misread it.
//!
//! The user sees and types exactly as without the wrapper: every byte is
//! passed on unchanged in both directions, the program has a real terminal
//! with the settings and size of the user's, and the exit status is the
//! program's. The passing on never waits for anything else in this crate.
//! When the daemon is missing, slow or stuck, or when following the screen
//! fails, what is left is a transparent terminal.
//!
//! # What it notices
//!
//! It keeps a model of the screen. When nothing on the screen has changed for
//! [`RunOptions::quiet`] and the end of it matches a prompt from a table
//! ([`patterns`]), the user is told that the program waits, with the last
//! lines of the screen, scrubbed. It also reports a long time without output
//! and input, and the same block of lines printed again and again. It never
//! stops a program for any of these by itself. When it may type answers, the
//! user can stop the run from the phone: the daemon says so in the answer to
//! the next question, and the program is ended as [`Control::Stop`] does. A
//! program that never asks again is not reached that way.
//!
//! A notice reaches a phone only when the user is away. The daemon does not
//! say whether it dropped one, so the wrapper asks for the daemon's status
//! first and tries again later while the prompt is still there.
//!
//! # Typing an answer
//!
//! Off unless [`RunOptions::type_answers`] is set. Then a prompt whose table
//! entry is `answerable` becomes a question on the phone, and the entry's
//! keys for yes or no are typed. This is the risky part, and all of these
//! must hold:
//!
//! - A person decided, on the phone or with `latch approve`. What a policy
//!   rule or a timeout decides is never typed. The policy engine cannot know
//!   what a prompt on a screen is about.
//! - The screen is still exactly the one that was asked about: the same text
//!   everywhere and the same cursor. Any change takes the question back.
//! - The user has not typed since the prompt appeared, also not something
//!   that was deleted again.
//! - All output has been looked at, and none is waiting, at the moment of
//!   typing. If output was ever dropped because it came too fast, nothing is
//!   typed for the rest of the run.
//!
//! The program can still print something in the microseconds between the last
//! check and the key. A terminal has no way to answer one particular
//! question, so this gap cannot be closed.
//!
//! Text from the phone is typed only into prompts of the kind `text`, as one
//! line without control characters, and never when it starts with `/`, `!` or
//! `@`. When an answer cannot be typed any more, the user gets a notice.
//!
//! The phone shows the risk that the policy engine gives an unknown tool,
//! which is medium, whatever the question is. The user has to read the
//! excerpt.
//!
//! In the built-in table only the prompts of aider are answerable.
//!
//! # The agent session marker
//!
//! The program gets the variables of [`latch_shim::marker`], and with
//! [`RunOptions::shim_dir`] a `PATH` that starts with the PATH shims.
//!
//! # Limits
//!
//! - Unix only. On other systems [`run`] answers that it is not supported.
//!   On macOS the tests run in CI and pass, except one: a program that
//!   stops itself (Ctrl-Z in most full-screen programs) is not noticed there,
//!   so the shell does not get the terminal back. Known fault, not yet fixed;
//!   its test is ignored on macOS.
//! - When standard input or output is not a terminal, the program gets the
//!   standard streams directly and nothing is watched. Only the marker, the
//!   exit status and [`Controller`] remain. When only standard error is
//!   redirected, it goes where the user sent it.
//! - Ctrl-Z works for programs that stop themselves, as most full-screen ones
//!   do, and for a shell's jobs inside the wrapper. A simple program that
//!   leaves Ctrl-Z to the system ignores it: the system does not stop the
//!   only process group of a session. `script` behaves the same way.
//! - When the program ends, programs it left running in the background lose
//!   the terminal. In a normal terminal they would keep it.
//! - A secret that a program wraps inside a box on the screen is in two
//!   pieces there and may not be recognised by the scrubber.
//! - Changing the terminal is undone at the end, but not when this process
//!   is killed with a signal that cannot be caught. `reset` helps then.

pub mod patterns;

mod control;
#[cfg_attr(not(unix), allow(dead_code))]
mod keys;
#[cfg(unix)]
mod link;
#[cfg(unix)]
pub mod pty;
#[cfg_attr(not(unix), allow(dead_code))]
mod repeat;
#[cfg_attr(not(unix), allow(dead_code))]
mod screen;
#[cfg(unix)]
mod session;
#[cfg(unix)]
mod tap;
#[cfg_attr(not(unix), allow(dead_code))]
mod tracker;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use latch_adapters::hooklog::{default_log_path, HookLog};
use latch_shim::marker::Session;

pub use control::{Control, Controller};
use patterns::PatternTable;

/// The user's terminal.
#[derive(Debug, Default)]
pub enum Terminal {
    /// Standard input and output of this process. Its signals are handled
    /// too, so use this once per process.
    #[default]
    Standard,
    /// Another terminal. Signals of this process are left alone, so a change
    /// of the window's size is not noticed.
    #[cfg(unix)]
    Given {
        /// Where the user's keys come from.
        input: std::os::fd::OwnedFd,
        /// Where the program's output goes.
        output: std::os::fd::OwnedFd,
    },
}

/// How to run a program. [`RunOptions::new`] has the defaults.
#[derive(Debug)]
pub struct RunOptions {
    /// Name of the agent. `None`: the file name of the command. Set it when
    /// the command is a launcher such as `python` or `npx`, because the
    /// entries of the prompt table are chosen by it.
    pub harness: Option<String>,
    /// Identifier of the session. `None`: a random one.
    pub session_id: Option<String>,
    /// Where the program runs. `None`: here.
    pub cwd: Option<PathBuf>,
    /// The daemon's socket.
    pub socket: PathBuf,
    /// The prompts to look for.
    pub patterns: PatternTable,
    /// Type answers that were given on the phone. Off by default.
    pub type_answers: bool,
    /// How long the screen must not change before a prompt counts.
    pub quiet: Duration,
    /// How long without output and input is reported as a hang.
    pub hang_after: Duration,
    /// How often in a row a block of lines must be printed to be reported.
    pub repeat_limit: usize,
    /// How long to wait before telling the user again when the first try did
    /// not reach a phone.
    pub recheck: Duration,
    /// How long a question on the phone stays open.
    pub answer_wait: Duration,
    /// Pause between the signals that stop the program.
    pub stop_delay: Duration,
    /// A directory of PATH shims to put first in the program's `PATH`. It is
    /// used only if shims are installed there.
    pub shim_dir: Option<PathBuf>,
    /// Stops or pauses the program from outside.
    pub controller: Controller,
    /// Where problems are noted. Never the terminal.
    pub log: HookLog,
    /// The user's terminal.
    pub terminal: Terminal,
}

impl RunOptions {
    /// The defaults, with the daemon and the files of `latch_home`. The
    /// user's prompt table is not read here; see [`PatternTable::load`].
    pub fn new(latch_home: &Path) -> RunOptions {
        RunOptions {
            harness: None,
            session_id: None,
            cwd: None,
            socket: latch_home.join("latchd.sock"),
            patterns: PatternTable::built_in(),
            type_answers: false,
            quiet: Duration::from_millis(1500),
            hang_after: Duration::from_secs(300),
            repeat_limit: 3,
            recheck: Duration::from_secs(15),
            answer_wait: Duration::from_secs(30 * 60),
            stop_delay: Duration::from_secs(5),
            shim_dir: None,
            controller: Controller::default(),
            log: HookLog::new(default_log_path(latch_home), "run"),
            terminal: Terminal::Standard,
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn session_for(&self, program: &OsStr) -> Session {
        let file_name = || Path::new(program).file_name().unwrap_or(program).to_string_lossy().into_owned();
        Session {
            harness: self.harness.clone().unwrap_or_else(file_name),
            session_id: self.session_id.clone().unwrap_or_else(random_id),
        }
    }

    /// The program's `PATH`, if it differs from this process's.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn search_path(&self) -> Option<OsString> {
        let dir = self.shim_dir.as_ref().filter(|dir| dir.join(latch_shim::config::FILE_NAME).exists())?;
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::join_paths(std::iter::once(dir.clone()).chain(std::env::split_paths(&path))).ok()
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn random_id() -> String {
    let mut bytes = [0; 16];
    match getrandom::fill(&mut bytes) {
        Ok(()) => format!("run_{}", hex::encode(bytes)),
        // Only a name for display and grouping, so this is good enough.
        Err(_) => format!("run_{}", std::process::id()),
    }
}

/// How the program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    /// It exited with this status.
    Code(i32),
    /// This signal ended it.
    Signal(i32),
}

impl ExitKind {
    /// The status a shell would report: 128 and the number for a signal.
    pub fn status(self) -> i32 {
        match self {
            ExitKind::Code(code) => code,
            ExitKind::Signal(signal) => 128 + signal,
        }
    }

    /// Ends this process the way the program ended, by the same signal if it
    /// was one. The caller of `latch run` then sees what it would have seen
    /// without it.
    pub fn exit(self) -> ! {
        #[cfg(unix)]
        if let ExitKind::Signal(signal) = self {
            use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
            // Not for signals that write a core file: the file would be of
            // this process.
            if [SIGHUP, SIGINT, SIGTERM].contains(&signal) {
                let _ = signal_hook::low_level::emulate_default_handler(signal);
            }
        }
        std::process::exit(self.status())
    }
}

/// The end of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// How the program ended.
    pub kind: ExitKind,
    /// How long it ran.
    pub duration: Duration,
}

/// Runs `command`, a program and its arguments, and returns when it has
/// ended.
///
/// Fails when the program cannot be started. After it has started, nothing
/// that goes wrong with Latch is an error.
#[cfg(unix)]
pub fn run(command: &[OsString], options: RunOptions) -> std::io::Result<Ended> {
    session::run(command, options)
}

/// Runs `command`. Not supported on this system.
#[cfg(not(unix))]
pub fn run(_command: &[OsString], _options: RunOptions) -> std::io::Result<Ended> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "running in a terminal wrapper is not supported here"))
}
