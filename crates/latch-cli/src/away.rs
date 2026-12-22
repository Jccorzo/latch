//! `latch away`.
//!
//! The local protocol sets a mode without an end time. So `--for` is done
//! here: the command stays running, and puts the mode back when the time is
//! up or when it is stopped. If it is killed outright, the mode stays.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use latch_proto::local::{AwayMode, Operation};

use crate::args::Mode;
use crate::daemon::{Daemon, LOCAL_WAIT};
use crate::duration;
use crate::ui::{wire_name, Failure, Ui};

pub fn run(ui: &Ui, mode: Mode, keep_for: Option<Duration>) -> Result<(), Failure> {
    let mode = AwayMode::from(mode);
    let mut daemon = Daemon::connect()?;
    let Some(keep_for) = keep_for else {
        daemon.call_ok(Operation::Away { mode }, LOCAL_WAIT)?;
        ui.line(meaning(mode));
        return Ok(());
    };

    // Go back to the mode from before. When that is the same mode, "for two
    // hours" can only mean that it should end, so go back to the default.
    let before = daemon.status()?.away_mode;
    let after = if before == mode { AwayMode::Auto } else { before };
    if after == mode {
        return Err(Failure::new("nothing_to_do", "away mode is already auto, so there is nothing to go back to")
            .hint("Use --for with `on` or `off`."));
    }
    // Before the change, so a signal cannot end the program in between.
    let stop = stop_on_signals()?;
    daemon.call_ok(Operation::Away { mode }, LOCAL_WAIT)?;
    drop(daemon);
    let after_name = wire_name(&after);
    ui.line(meaning(mode));
    ui.line(format!(
        "In {} it goes back to {after_name}. Keep this running until then; Ctrl-C goes back now.",
        duration::format(keep_for)
    ));

    sleep(keep_for, &stop);
    let changed = put_back(mode, after).map_err(|failure| {
        let hint = format!(
            "Away mode may still be {}. Run `latch away {after_name}` when the daemon is back.",
            wire_name(&mode)
        );
        failure.hint(hint)
    })?;
    match changed {
        true => ui.line(format!("Away mode is {after_name} again.")),
        false => ui.line("Away mode was changed in the meantime and was left as it is."),
    }
    Ok(())
}

/// Sets `after`, unless somebody chose another mode since. The daemon may
/// have been restarted, so this uses a new connection.
fn put_back(mode: AwayMode, after: AwayMode) -> Result<bool, Failure> {
    let mut daemon = Daemon::connect()?;
    if daemon.status()?.away_mode != mode {
        return Ok(false);
    }
    daemon.call_ok(Operation::Away { mode: after }, LOCAL_WAIT)?;
    Ok(true)
}

fn meaning(mode: AwayMode) -> &'static str {
    match mode {
        AwayMode::On => "Away mode is on: every request that needs a decision goes to the phone.",
        AwayMode::Off => "Away mode is off: nothing goes to the phone.",
        AwayMode::Auto => "Away mode is auto: requests go to the phone when the keyboard and mouse are idle.",
    }
}

/// Waits for `limit` or for `stop`. Time the computer spends asleep counts,
/// which the monotonic clock alone does not see on every system.
fn sleep(limit: Duration, stop: &AtomicBool) {
    let (started, started_at) = (Instant::now(), SystemTime::now());
    loop {
        let elapsed = started.elapsed().max(started_at.elapsed().unwrap_or_default());
        if elapsed >= limit || stop.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep((limit - elapsed).min(Duration::from_millis(200)));
    }
}

/// A flag that is set when the program is asked to end.
#[cfg(unix)]
fn stop_on_signals() -> Result<Arc<AtomicBool>, Failure> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .map_err(|error| Failure::new("internal", format!("cannot watch for signals: {error}")))?;
    }
    Ok(stop)
}

#[cfg(not(unix))]
fn stop_on_signals() -> Result<Arc<AtomicBool>, Failure> {
    Ok(Arc::new(AtomicBool::new(false)))
}
