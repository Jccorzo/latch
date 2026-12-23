//! The command line.

use std::ffi::OsString;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use latch_proto::local::AwayMode;

const EXIT_CODES: &str = "\
Exit codes:
  0  the command did what was asked
  1  it did not; the reason is printed
  2  the command line could not be understood
  `latch hook` always exits with 0.

Environment:
  LATCH_HOME  Latch's directory (default: ~/.latch)
  NO_COLOR    set to anything to turn colour off";

/// Approve, deny or redirect your local coding agents from your phone.
#[derive(Debug, Parser)]
#[command(name = "latch", version, after_help = EXIT_CODES)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Set Latch up: install the hooks for Claude Code, offer pairing
    Init {
        /// Install without asking. Does not start pairing
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Pair a phone: show a QR code, then compare a six-digit code
    Pair {
        /// Print one JSON object per line and ask nothing
        #[arg(long, requires = "accept_code")]
        json: bool,
        /// Accept only if the code is this one; ask nothing. `-` reads the
        /// expected code from standard input after the code is known
        #[arg(long, value_name = "CODE")]
        accept_code: Option<String>,
    },
    /// List paired devices, or revoke one
    #[command(args_conflicts_with_subcommands = false)]
    Devices {
        #[command(subcommand)]
        command: Option<DevicesCommand>,
        /// Print JSON
        #[arg(long, global = true)]
        json: bool,
    },
    /// Show the daemon, the relay connection, devices and pending events
    Status {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Set when requests go to the phone
    Away {
        /// on: always. off: never. auto: as `presence` in daemon.toml says,
        /// which is always unless you changed it
        #[arg(value_enum, default_value = "on")]
        mode: Mode,
        /// Keep `on` or `off` for this long, for example 30m, 2h or 1h30m,
        /// then go back to auto. Without it the daemon's configured time is
        /// used. The daemon keeps the time; the command returns at once
        #[arg(long = "for", value_name = "DURATION", value_parser = crate::duration::parse)]
        duration: Option<Duration>,
    },
    /// Allow a pending event
    Approve {
        /// The event, from `latch status`. May be left out when only one is
        /// pending
        event_id: Option<String>,
    },
    /// Deny a pending event
    Deny {
        /// The event, from `latch status`. May be left out when only one is
        /// pending
        event_id: Option<String>,
        /// Text for the agent: why, or what to do instead
        #[arg(long)]
        reason: Option<String>,
    },
    /// Show the decision record: what was asked for and who decided
    Log {
        /// How many of the last decisions to show
        #[arg(long, short = 'n', value_name = "COUNT", default_value_t = 20)]
        lines: usize,
        /// Show every decision that is kept
        #[arg(long, conflicts_with = "lines")]
        all: bool,
        /// Print the lines as they are in the record, one JSON object each
        #[arg(long)]
        json: bool,
    },
    /// Check that everything is in place
    Doctor {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Called by a harness's hook, for example `latch hook claude`. Reads the
    /// event from standard input. Always exits with 0
    Hook(Rest),
    /// Print a shell completion script
    Completions { shell: Shell },
    /// Not built yet: middleware for the Codex app server
    CodexServer(Rest),
    /// Not built yet: proxy between an ACP editor and an agent
    AcpWrap(Rest),
    /// Not built yet: approval gate for MCP servers
    McpGate(Rest),
    /// Not built yet: run a command-line agent in a terminal wrapper
    Run(Rest),
    /// Not built yet: manage the PATH shims
    Shim(Rest),
    /// Not built yet: attach an account
    Login(Rest),
    /// Not built yet: change the plan of the account
    Upgrade(Rest),
}

impl Command {
    /// Whether the answer, errors included, must be JSON.
    pub fn json(&self) -> bool {
        match self {
            Command::Pair { json, .. }
            | Command::Devices { json, .. }
            | Command::Status { json }
            | Command::Log { json, .. }
            | Command::Doctor { json } => *json,
            _ => false,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum DevicesCommand {
    /// List paired devices (the default)
    List,
    /// Remove a device. It can no longer read or decide anything
    Revoke {
        /// The device, from `latch devices`
        device_id: String,
    },
}

/// Arguments that are accepted but not looked at.
#[derive(Debug, Args)]
pub struct Rest {
    #[arg(value_name = "ARGS", trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<OsString>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    On,
    Off,
    Auto,
}

impl From<Mode> for AwayMode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::On => AwayMode::On,
            Mode::Off => AwayMode::Off,
            Mode::Auto => AwayMode::Auto,
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_definition_is_consistent() {
        Cli::command().debug_assert();
    }
}
