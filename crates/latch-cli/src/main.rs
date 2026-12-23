//! The `latch` command.
//!
//! This program sets Latch up on a workstation and controls the daemon,
//! `latchd`. It talks to the daemon's local socket, through `latch-client`,
//! and it reads files in the Latch home directory (`latch doctor`, `latch
//! log`). It never uses the network and it collects nothing.
//!
//! Exit codes:
//!
//! - 0: the command did what was asked.
//! - 1: it did not. The reason is on standard error, or on standard output as
//!   JSON when `--json` was given.
//! - 2: the command line could not be understood.
//!
//! `latch hook` is the exception: it always exits with 0. A harness can read
//! another code as an answer, and Claude Code reads 2 as "block the tool
//! call". So `hook` is handled before the argument parser sees anything; see
//! [`hook`].

mod args;
mod away;
mod commands;
mod daemon;
mod doctor;
mod duration;
mod harness;
mod hook;
mod init;
mod log;
mod pair;
mod qr;
mod ui;

use std::ffi::OsString;
use std::process::ExitCode;

use clap::{CommandFactory, Parser};

use args::{Cli, Command, DevicesCommand};
use ui::{Failure, Ui};

fn main() -> ExitCode {
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some(rest) = hook::hook_args(&raw) {
        std::process::exit(hook::run(rest));
    }
    let cli = Cli::parse();
    let ui = Ui::from_process();
    let json = cli.command.json();
    match run(cli.command, &ui) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            if json {
                ui.json(&failure.to_json());
            } else {
                ui.failure(&failure);
            }
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command, ui: &Ui) -> Result<(), Failure> {
    // Commands that work everywhere.
    match &command {
        Command::Completions { shell } => {
            clap_complete::generate(*shell, &mut Cli::command(), "latch", &mut std::io::stdout());
            return Ok(());
        }
        // The record is a file: reading it needs no daemon and no socket.
        Command::Log { lines, all, json } => return log::run(ui, *lines, *all, *json),
        Command::CodexServer(_) => return Err(not_built("codex-server")),
        Command::AcpWrap(_) => return Err(not_built("acp-wrap")),
        Command::McpGate(_) => return Err(not_built("mcp-gate")),
        Command::Run(_) => return Err(not_built("run")),
        Command::Shim(_) => return Err(not_built("shim")),
        Command::Login(_) => return Err(not_built("login")),
        Command::Upgrade(_) => return Err(not_built("upgrade")),
        _ => {}
    }
    if !cfg!(unix) {
        return Err(Failure::new(
            "unsupported_platform",
            "Latch is not supported on this platform yet: it needs a Unix domain socket",
        ));
    }
    match command {
        Command::Init { yes } => init::run(ui, yes),
        Command::Pair { json, accept_code } => pair::run(ui, json, accept_code),
        Command::Status { json } => commands::status(ui, json),
        Command::Devices { command, json } => match command.unwrap_or(DevicesCommand::List) {
            DevicesCommand::List => commands::devices_list(ui, json),
            DevicesCommand::Revoke { device_id } => commands::devices_revoke(ui, json, device_id),
        },
        Command::Away { mode, duration } => away::run(ui, mode, duration),
        Command::Approve { event_id } => commands::resolve(ui, event_id, true, None),
        Command::Deny { event_id, reason } => commands::resolve(ui, event_id, false, reason),
        Command::Doctor { json } => doctor::run(ui, json),
        // `hook_args` took every real hook call before parsing. What is left
        // is nothing a harness runs, and success is still the safe answer.
        Command::Hook(_) => Ok(()),
        Command::Completions { .. }
        | Command::Log { .. }
        | Command::CodexServer(_)
        | Command::AcpWrap(_)
        | Command::McpGate(_)
        | Command::Run(_)
        | Command::Shim(_)
        | Command::Login(_)
        | Command::Upgrade(_) => unreachable!("handled above"),
    }
}

fn not_built(name: &str) -> Failure {
    Failure::new("not_built", format!("`latch {name}` is not built yet"))
}
