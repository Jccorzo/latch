//! `latch away`.
//!
//! The daemon keeps the mode and ends it: `on` and `off` last for the time
//! given with `--for`, or for the daemon's configured time, and then the
//! mode is `auto` again. This command sets the mode and returns.

use std::time::Duration;

use latch_proto::local::{AwayMode, Operation};

use crate::args::Mode;
use crate::daemon::{until, Daemon, LOCAL_WAIT};
use crate::duration;
use crate::ui::{Failure, Ui};

pub fn run(ui: &Ui, mode: Mode, keep_for: Option<Duration>) -> Result<(), Failure> {
    let mode = AwayMode::from(mode);
    if mode == AwayMode::Auto && keep_for.is_some() {
        return Err(Failure::new("nothing_to_do", "`auto` has no end, so --for has no meaning with it")
            .hint("Use --for with `on` or `off`."));
    }
    // The daemon counts in milliseconds; a duration is at least a second.
    let duration_ms = keep_for.map(|keep_for| u64::try_from(keep_for.as_millis()).unwrap_or(u64::MAX));
    let mut daemon = Daemon::connect()?;
    daemon.call_ok(Operation::Away { mode, duration_ms }, LOCAL_WAIT)?;
    ui.line(meaning(mode));
    if mode == AwayMode::Auto {
        return Ok(());
    }
    // The daemon says when the mode ends. Asking it also covers the case
    // without --for, where the time is the daemon's own.
    let ends_in = match keep_for {
        Some(keep_for) => Some(keep_for),
        None => daemon.status().ok().and_then(|status| status.away_until_unix_ms).map(until),
    };
    if let Some(ends_in) = ends_in {
        ui.line(format!("In {} it goes back to auto. `latch away auto` goes back now.", duration::format(ends_in)));
    }
    Ok(())
}

fn meaning(mode: AwayMode) -> &'static str {
    match mode {
        AwayMode::On => "Away mode is on: every request that needs a decision goes to the phone.",
        AwayMode::Off => "Away mode is off: nothing goes to the phone.",
        // The daemon looks at the keyboard and mouse only with
        // `presence = "system"`, and this command cannot see that setting.
        AwayMode::Auto => {
            "Away mode is auto: `presence` in daemon.toml says when requests go to the phone. Unless you changed \
             it, that is always."
        }
    }
}
