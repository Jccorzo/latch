//! `latch init`: first-run setup. It shows what it will change and asks
//! before changing it.

use std::path::Path;

use latch_adapters::claude::{hook_command, install, ChangeKind};
use latch_adapters::settings_file::backup_path;

use crate::daemon::Daemon;
use crate::harness::{find_claude, is_named_latch, own_program, read_hooks};
use crate::pair;
use crate::ui::{safe, Answer, Failure, Tone, Ui};

pub fn run(ui: &Ui, yes: bool) -> Result<(), Failure> {
    // A failed install does not stop the rest: the daemon check is useful
    // either way. The failure is reported at the end.
    let hooks = install_hooks(ui, yes);
    if let Err(failure) = &hooks {
        ui.line(format!("{}: {}", ui.paint(Tone::Bad, "Not set up"), failure.message));
    }
    ui.line("");

    let paired = match Daemon::connect() {
        Err(failure) => {
            ui.line(format!("Daemon: {}.", failure.message));
            ui.line(failure.hint.as_deref().unwrap_or("Run `latch doctor`."));
            ui.line("Then pair a phone with `latch pair`.");
            Ok(())
        }
        Ok(mut daemon) => {
            ui.line(format!("Daemon: running, version {}.", safe(&daemon.version)));
            let status = daemon.status()?;
            if !status.devices.is_empty() {
                ui.line(format!("Phones: {} paired.", status.devices.len()));
                Ok(())
            } else if hooks.is_ok() && !yes && ui.ask("No phone is paired. Pair one now?", None) == Answer::Yes {
                pair::pair_on(ui, &mut daemon, false, None)
            } else {
                ui.line("Pair a phone with `latch pair`.");
                Ok(())
            }
        }
    };
    hooks.and(paired)
}

fn install_hooks(ui: &Ui, yes: bool) -> Result<(), Failure> {
    let claude = find_claude();
    if !claude.found.installed() {
        return Err(Failure::new("no_harness", "no supported agent harness was found")
            .hint("Latch looked for Claude Code: a `claude` program on PATH, or its settings directory."));
    }
    let settings = claude
        .settings
        .as_deref()
        .ok_or_else(|| Failure::new("no_home", "the home directory is not known, so neither is the settings file"))?;
    let program = own_program()
        .map_err(|error| Failure::new("internal", format!("cannot find the path of this program: {error}")))?;
    if !is_named_latch(&program) {
        return Err(Failure::new("bad_program_name", format!("this program is named {}", shown(&program)))
            .hint("Name it `latch` and try again. Latch recognises its own hooks by that name."));
    }
    let bad_settings = |error| {
        Failure::new("bad_settings", safe(&format!("{error}")))
            .hint("Fix the settings file, then run `latch init` again.")
    };
    let command = hook_command(&program).map_err(bad_settings)?;
    let hooks = read_hooks(settings, claude.events()).map_err(bad_settings)?;

    ui.line(format!("Found {}.", claude.name()));
    if hooks.all_run(&command) {
        ui.line(format!("Latch's hooks are already in {}.", shown(settings)));
        warn_if_disabled(ui, hooks.disabled, settings);
        return Ok(());
    }
    let (file, backup) = match std::fs::canonicalize(settings) {
        Ok(real) => (format!("Change {}", shown(settings)), Some(backup_path(&real))),
        Err(_) => (format!("Create {}", shown(settings)), None),
    };
    ui.line(file);
    ui.line(format!("  {} hooks for {}", if hooks.none() { "add" } else { "update" }, hooks.wanted.join(", ")));
    ui.line(format!("  each runs: {}", safe(&command)));
    ui.line("  nothing else in the file is changed");
    if let Some(backup) = backup {
        let verb = if backup.exists() { "the first backup stays at" } else { "a backup is kept at" };
        ui.line(format!("  {verb} {}", shown(&backup)));
    }

    if !yes {
        match ui.ask("Do this?", None) {
            Answer::Yes => {}
            Answer::NoInput | Answer::TimedOut => {
                return Err(Failure::new("no_answer", "there was no answer to the question; nothing was changed")
                    .hint("Run `latch init` in a terminal, or `latch init --yes`."));
            }
            Answer::No => {
                ui.line("Nothing was changed.");
                return Ok(());
            }
        }
    }
    let change = install(settings, &program, claude.found.version.as_deref()).map_err(bad_settings)?;
    let done = match change.kind {
        ChangeKind::Created => "Created",
        ChangeKind::Updated => "Changed",
        ChangeKind::Unchanged => "No change needed in",
    };
    ui.line(format!("{} {}.", ui.paint(Tone::Good, done), shown(&change.path)));
    ui.line("Restart Claude Code sessions that are already running.");
    warn_if_disabled(ui, change.hooks_disabled, settings);
    Ok(())
}

fn warn_if_disabled(ui: &Ui, disabled: bool, settings: &Path) {
    if disabled {
        ui.line(format!(
            "{}: {} has `disableAllHooks`, so Claude Code runs no hooks. Remove it to use Latch.",
            ui.paint(Tone::Warn, "Warning"),
            shown(settings)
        ));
    }
}

fn shown(path: &Path) -> String {
    safe(&path.display().to_string())
}
