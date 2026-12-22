//! Presence detection for Latch: is the person at the workstation?
//!
//! The daemon asks this crate where an approval request goes. If the person is
//! at the workstation, the harness's own prompt or a local notification is
//! tried first. If they are away, the request goes to the phone at once.
//!
//! The crate has three parts:
//!
//! - [`PresenceTracker`] decides. It does no input or output and never reads a
//!   clock: the caller passes the signals and the time.
//! - [`IdleSource`] reads the signals from the operating system, and
//!   [`Sampler`] puts a hard time limit and a back-off around it.
//! - [`next_sample_in`] says when to look again. The daemon owns the timer.
//!
//! ```
//! use latch_afk::{next_sample_in, FixedSource, Hints, PresenceConfig, PresenceTracker, Sampler, Signals};
//!
//! let config = PresenceConfig::default();
//! let mut tracker = PresenceTracker::new(config);
//! // The daemon uses `latch_afk::system_source()` here.
//! let mut sampler = Sampler::new(Box::new(FixedSource::new(Signals::desktop(3_000))));
//!
//! let now_ms = 1_000_000; // from a monotonic clock
//! // A failed sample becomes "nothing is known", which counts as away.
//! let signals = sampler.sample(&Hints::default(), now_ms).unwrap_or_default();
//! let verdict = tracker.update(&signals, now_ms);
//! assert!(!verdict.is_away());
//! let _wait = next_sample_in(&verdict, &config);
//! ```
//!
//! The daemon should take a sample when a request arrives, not only on its
//! timer, and again during the local grace period: if the person leaves, the
//! request can go to the phone early.
//!
//! # Rules
//!
//! The first line that applies decides:
//!
//! 1. A manual override that has not expired. "On" is [`PresenceState::Away`],
//!    "off" is [`PresenceState::Present`] and nothing goes to the phone.
//! 2. The daemon runs in headless mode: away.
//! 3. The screen is locked: locked, however recent the last input is.
//! 4. Another user's session is on the screen: away.
//! 5. There is no desktop session and no terminal to watch: away.
//! 6. The lid is closed and there was no input since: away.
//! 7. The idle time is at or above `afk_threshold_sec` (default 45): idle.
//! 8. The idle time is below it: present.
//! 9. The idle time is not known: unknown.
//!
//! **Unknown counts as away.** When Latch cannot tell, the request goes to the
//! phone. The other choice could leave a request waiting for someone who is
//! not there. [`Reason::explain`] gives the sentence that tells the user so.
//!
//! # Choices made here
//!
//! - *Idle and Away* both send to the phone at once. Idle says that only the
//!   missing input is the reason; Away and Locked have a stronger one.
//! - *Hysteresis.* Once idle, small changes in the measured idle time do not
//!   make the person present again. That takes input that is newer than the
//!   last known input by more than half the threshold. Real input always is,
//!   because the person was idle for the whole threshold before. So a person
//!   who returns is present at the next sample, and a source with coarse or
//!   uneven values does not flap.
//! - *Closed lid.* A closed lid alone is not proof of absence, because laptops
//!   are used closed on a desk. Input after the lid was first seen closed
//!   makes the person present.
//! - *Unknown lock, session or lid* does not count for or against. Only recent
//!   input makes someone present.
//! - *Focus hint.* A focused terminal is never proof of presence, since it
//!   stays focused when the person walks away. It only decides whether a local
//!   notification is useful: [`Verdict::wants_local_notification`].
//! - *SSH.* A person who types in an SSH session sees the harness's prompt
//!   there, so recent terminal input counts as present. Without a terminal to
//!   watch, an SSH session is unknown.
//! - *`latch away off`* means never send to the phone, as
//!   [`AwayMode::Off`](latch_proto::local::AwayMode::Off) says, also after the
//!   grace period. *`latch away auto`* ends an override; a duration given with
//!   it has no meaning and is ignored.
//! - A threshold of 0 means always send to the phone.
//!
//! # Time
//!
//! Times are milliseconds from any fixed start. Use a monotonic clock, best
//! one that also counts while the computer sleeps (`CLOCK_BOOTTIME` on Linux).
//! With a clock that stops during sleep, as `std::time::Instant` does on
//! Linux, an override for two hours lasts two hours of awake time.
//!
//! # What each platform can tell
//!
//! | Platform | Idle time | Lock | State of the code |
//! |:--|:--|:--|:--|
//! | Linux, GNOME | Mutter's idle monitor, with `gdbus` | logind | The real `loginctl` and `gdbus` were run, but against stand-ins for the desktop's services |
//! | Linux, X11 | `xprintidle`, if installed | logind | The same, and `xprintidle` itself was never run |
//! | Linux, other Wayland desktops | logind's idle hint, and only once it says idle | logind, if the desktop reports it | The same |
//! | Linux, SSH or console | Access time of the terminal | none | Run on a real terminal |
//! | macOS | `ioreg`, `HIDIdleTime` | `ioreg`, `IOConsoleUsers` | Compiled only. To verify on a real Mac |
//! | Windows | `GetLastInputInfo` | `WTSQuerySessionInformationW` | Compiled only. To verify on real Windows |
//!
//! On Linux, logind's idle hint is set by the desktop, usually after some
//! minutes. "Not idle" from logind therefore does not mean recent input, and
//! is treated as unknown. On such a desktop, pass the harness's terminal in
//! [`Hints::terminals`]: recent typing there is enough to be present.
//!
//! *Terminal access time* changes when a program reads input from the
//! terminal. Linux updates it in steps of 8 seconds, so an idle time can be up
//! to 8 seconds too long. Two things make it too short: a terminal opened a
//! moment ago looks recently used, and terminals can answer a program's query
//! without a person. For the first reason only terminals of login sessions and
//! terminals the caller names are read, never every terminal of the user:
//! agents open terminals of their own.

mod parse;
mod poll;
mod presence;
mod sampler;
mod source;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod run;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tty;
#[cfg(windows)]
mod windows;

pub use parse::{parse_duration, DurationError};
pub use poll::{next_sample_in, MAX_INTERVAL, MIN_INTERVAL};
pub use presence::{
    PresenceConfig, PresenceState, PresenceTracker, Reason, Route, SessionKind, Signals, Verdict, DEFAULT_AFK_THRESHOLD,
};
pub use sampler::{Sampler, BACKOFF_FIRST_MS, BACKOFF_MAX_MS, CACHE_MS, FAILURES_BEFORE_BACKOFF, SAMPLE_BOUND};
pub use source::{system_source, FixedSource, Hints, IdleSource, SourceError, UnsupportedSource, SOURCE_BUDGET};

#[cfg(target_os = "linux")]
pub use linux::{terminal_of, LinuxSource};
#[cfg(target_os = "macos")]
pub use macos::MacSource;
#[cfg(windows)]
pub use windows::WindowsSource;
