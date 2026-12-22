//! Signals on macOS, read with `ioreg`. The program is used instead of the
//! system libraries so that no unsafe code is needed.
//!
//! To verify: this module has only been compiled. It has never run on a Mac.
//! The parsers are tested against text written from documentation.

use crate::parse;
use crate::presence::{SessionKind, Signals};
use crate::run::run;
use crate::source::{Hints, IdleSource, SourceError, SOURCE_BUDGET};
use crate::tty::least_idle_ms;
use std::path::Path;
use std::time::Instant;

const IOREG: &str = "/usr/sbin/ioreg";

/// Reads presence signals on macOS.
#[derive(Debug, Clone)]
pub struct MacSource {
    uid: u32,
}

impl Default for MacSource {
    fn default() -> Self {
        MacSource::new()
    }
}

impl MacSource {
    /// A source for the current user.
    pub fn new() -> Self {
        MacSource { uid: rustix::process::getuid().as_raw() }
    }
}

impl IdleSource for MacSource {
    fn name(&self) -> &'static str {
        "macos"
    }

    fn sample(&mut self, hints: &Hints) -> Result<Signals, SourceError> {
        let deadline = Instant::now() + SOURCE_BUDGET;
        let ioreg = |args: &[&str]| run(Path::new(IOREG), args, &[], deadline);

        let root = ioreg(&["-n", "Root", "-d", "1"])?;
        let mut signals = parse::mac_console(&root, self.uid);
        if signals.session != SessionKind::Headless {
            let hid = ioreg(&["-r", "-d", "1", "-c", "IOHIDSystem"])?;
            signals.idle_ms = Some(parse::mac_hid_idle_ms(&hid).ok_or_else(|| SourceError::BadOutput("ioreg".into()))?);
            // Only laptops have this key, so nothing found is no error.
            let lid = ioreg(&["-r", "-d", "1", "-k", "AppleClamshellState"]).unwrap_or_default();
            signals.lid_closed = parse::ioreg_bool(&lid, "AppleClamshellState");
        }
        if let Some(idle) = least_idle_ms(&hints.terminals, self.uid) {
            signals.idle_ms = Some(signals.idle_ms.map_or(idle, |other| other.min(idle)));
            if signals.session == SessionKind::Headless {
                signals.session = SessionKind::Terminal;
            }
        }
        Ok(signals)
    }
}
