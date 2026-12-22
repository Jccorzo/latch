//! Whether somebody is at the workstation.
//!
//! The daemon asks a [`Presence`] source and combines its answer with the
//! manual mode set by the `away` request. [`Fixed`] always gives the same
//! answer. [`System`] asks the operating system through `latch-afk`, on a
//! thread of its own, and is used only when the settings ask for it: the
//! daemon has no local grace period yet, so a person who is at the keyboard
//! and does not answer the harness is not reached on the phone afterwards.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latch_proto::local::AwayMode;

/// Something that knows whether a person is at the keyboard right now.
pub trait Presence: Send + Sync {
    /// True when somebody is at the workstation.
    fn is_present(&self) -> bool;
}

/// A source that gives the answer it was last told to give.
#[derive(Debug)]
pub struct Fixed(AtomicBool);

impl Fixed {
    /// A source that says somebody is present.
    pub fn present() -> Fixed {
        Fixed(AtomicBool::new(true))
    }

    /// A source that says nobody is present.
    pub fn away() -> Fixed {
        Fixed(AtomicBool::new(false))
    }

    /// Changes the answer.
    pub fn set_present(&self, present: bool) {
        self.0.store(present, Ordering::SeqCst);
    }
}

impl Presence for Fixed {
    fn is_present(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// A source that reads the operating system's idle time and lock state.
///
/// A thread takes a sample, decides, and sleeps until the next sample is
/// due. [`Presence::is_present`] reads the last decision and never waits.
/// Until the first sample is in, and whenever the system cannot tell, the
/// answer is "away": the request goes to the phone.
#[derive(Debug)]
pub struct System {
    present: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl System {
    /// Starts sampling this machine. `afk_threshold` is the idle time from
    /// which the person counts as away.
    pub fn start(afk_threshold: Duration) -> System {
        System::with_source(latch_afk::system_source(), afk_threshold)
    }

    /// Starts sampling the given source.
    pub fn with_source(source: Box<dyn latch_afk::IdleSource>, afk_threshold: Duration) -> System {
        let present = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (shared, stopped) = (present.clone(), stop.clone());
        let thread = std::thread::Builder::new().name("latchd-presence".into()).spawn(move || {
            let config = latch_afk::PresenceConfig { afk_threshold, headless: false };
            let mut tracker = latch_afk::PresenceTracker::new(config);
            let mut sampler = latch_afk::Sampler::new(source);
            let hints = latch_afk::Hints::default();
            let started = Instant::now();
            while !stopped.load(Ordering::SeqCst) {
                let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                // A failed sample is "nothing is known", which counts as away.
                let signals = sampler.sample(&hints, now_ms).unwrap_or_default();
                let verdict = tracker.update(&signals, now_ms);
                shared.store(!verdict.is_away(), Ordering::SeqCst);
                // Woken early only to stop.
                std::thread::park_timeout(latch_afk::next_sample_in(&verdict, &config));
            }
        });
        // Without the thread the answer stays "away".
        System { present, stop, thread: thread.ok() }
    }
}

impl Presence for System {
    fn is_present(&self) -> bool {
        self.present.load(Ordering::SeqCst)
    }
}

impl Drop for System {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }
}

impl<T: Presence + ?Sized> Presence for std::sync::Arc<T> {
    fn is_present(&self) -> bool {
        (**self).is_present()
    }
}

/// The manual mode and when it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwayState {
    mode: AwayMode,
    /// For `on` and `off`: when the mode goes back to `auto`.
    until_unix_ms: Option<u64>,
}

impl Default for AwayState {
    fn default() -> Self {
        AwayState { mode: AwayMode::Auto, until_unix_ms: None }
    }
}

/// Where a request for a decision should go, as far as presence decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whereabouts {
    /// Nobody is at the workstation: ask the phone.
    Away,
    /// Somebody is at the workstation, as far as the presence source knows.
    Present,
    /// The user said "never send to the phone".
    PhoneOff,
}

impl AwayState {
    /// Builds a state from stored values, as they were when saved.
    pub fn restore(mode: AwayMode, until_unix_ms: Option<u64>) -> AwayState {
        match mode {
            AwayMode::Auto => AwayState::default(),
            mode => AwayState { mode, until_unix_ms },
        }
    }

    /// Sets the mode. `on` and `off` last for `override_ms` from `now`.
    pub fn set(&mut self, mode: AwayMode, now_unix_ms: u64, override_ms: u64) {
        *self = match mode {
            AwayMode::Auto => AwayState::default(),
            mode => AwayState { mode, until_unix_ms: Some(now_unix_ms.saturating_add(override_ms)) },
        };
    }

    /// The mode in force at `now`: a manual mode that has run out counts as
    /// `auto`.
    pub fn mode(&self, now_unix_ms: u64) -> AwayMode {
        match (self.mode, self.until_unix_ms) {
            (AwayMode::Auto, _) => AwayMode::Auto,
            (_, Some(until)) if now_unix_ms >= until => AwayMode::Auto,
            (mode, _) => mode,
        }
    }

    /// When a manual mode ends, if one is in force at `now`.
    pub fn until(&self, now_unix_ms: u64) -> Option<u64> {
        match self.mode(now_unix_ms) {
            AwayMode::Auto => None,
            _ => self.until_unix_ms,
        }
    }

    /// Combines the mode with the presence source. `headless` means the
    /// daemon runs where nobody can be at a keyboard.
    pub fn whereabouts(&self, now_unix_ms: u64, source: &dyn Presence, headless: bool) -> Whereabouts {
        match self.mode(now_unix_ms) {
            AwayMode::On => Whereabouts::Away,
            AwayMode::Off => Whereabouts::PhoneOff,
            AwayMode::Auto if headless || !source.is_present() => Whereabouts::Away,
            AwayMode::Auto => Whereabouts::Present,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_source_is_away_until_a_sample_says_otherwise() {
        use latch_afk::{FixedSource, Signals};
        let wait_for = |source: &System, wanted: bool| {
            let give_up = Instant::now() + Duration::from_secs(20);
            while source.is_present() != wanted {
                assert!(Instant::now() < give_up, "presence never became {wanted}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        // Input three seconds ago, with a threshold of 45 seconds: present.
        let active = System::with_source(Box::new(FixedSource::new(Signals::desktop(3_000))), Duration::from_secs(45));
        wait_for(&active, true);
        // No input for ten minutes: away, and it stays so.
        let idle = System::with_source(Box::new(FixedSource::new(Signals::desktop(600_000))), Duration::from_secs(45));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!idle.is_present());
        // A source that cannot tell counts as away.
        let unknown = System::with_source(Box::new(latch_afk::UnsupportedSource), Duration::from_secs(45));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!unknown.is_present());
        // Dropping the source stops its thread.
        let thread = {
            let mut active = active;
            active.stop.store(true, Ordering::SeqCst);
            let thread = active.thread.take().unwrap();
            thread.thread().unpark();
            thread
        };
        thread.join().unwrap();
    }

    #[test]
    fn auto_follows_the_source() {
        let state = AwayState::default();
        let source = Fixed::present();
        assert_eq!(state.whereabouts(0, &source, false), Whereabouts::Present);
        source.set_present(false);
        assert_eq!(state.whereabouts(0, &source, false), Whereabouts::Away);
        // Nobody sits at a headless machine, whatever the source says.
        assert_eq!(state.whereabouts(0, &Fixed::present(), true), Whereabouts::Away);
    }

    #[test]
    fn a_manual_mode_wins_until_it_runs_out() {
        let mut state = AwayState::default();
        let present = Fixed::present();
        let away = Fixed::away();
        state.set(AwayMode::On, 1_000, 500);
        assert_eq!(state.mode(1_499), AwayMode::On);
        assert_eq!(state.until(1_499), Some(1_500));
        assert_eq!(state.whereabouts(1_499, &present, false), Whereabouts::Away);
        assert_eq!(state.mode(1_500), AwayMode::Auto);
        assert_eq!(state.until(1_500), None);
        assert_eq!(state.whereabouts(1_500, &present, false), Whereabouts::Present);

        state.set(AwayMode::Off, 2_000, 500);
        assert_eq!(state.whereabouts(2_100, &away, false), Whereabouts::PhoneOff);
        assert_eq!(state.whereabouts(2_100, &away, true), Whereabouts::PhoneOff);
        assert_eq!(state.whereabouts(2_500, &away, false), Whereabouts::Away);

        state.set(AwayMode::Auto, 3_000, 500);
        assert_eq!(state, AwayState::default());
    }

    #[test]
    fn restore_keeps_the_end_time() {
        let state = AwayState::restore(AwayMode::On, Some(900));
        assert_eq!(state.mode(899), AwayMode::On);
        assert_eq!(state.mode(900), AwayMode::Auto);
        assert_eq!(AwayState::restore(AwayMode::Auto, Some(900)), AwayState::default());
    }
}
