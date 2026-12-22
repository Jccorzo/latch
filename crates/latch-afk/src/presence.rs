//! The decision: signals and time in, verdict out. No input or output.

use latch_proto::local::AwayMode;
use std::time::Duration;

/// The default of `afk_threshold_sec`.
pub const DEFAULT_AFK_THRESHOLD: Duration = Duration::from_secs(45);

/// Settings that come from the user's configuration and command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresenceConfig {
    /// `afk_threshold_sec`: at or above this idle time the person is away.
    pub afk_threshold: Duration,
    /// The daemon was started with `--headless`: always away.
    pub headless: bool,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        PresenceConfig { afk_threshold: DEFAULT_AFK_THRESHOLD, headless: false }
    }
}

impl PresenceConfig {
    pub(crate) fn threshold_ms(&self) -> u64 {
        as_ms(self.afk_threshold)
    }
}

pub(crate) fn as_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The kind of session the person has on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionKind {
    /// Could not be found out.
    #[default]
    Unknown,
    /// A desktop on this computer's screen, or a remote desktop.
    Desktop,
    /// Only text terminals, not known to be remote.
    Terminal,
    /// Only SSH sessions.
    Ssh,
    /// No session, and no terminal to watch.
    Headless,
}

/// What the operating system reports. `None` means not known, and an unknown
/// signal never makes someone present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Signals {
    /// Milliseconds since the last input.
    pub idle_ms: Option<u64>,
    /// The desktop says the session is idle, by its own and usually longer
    /// limit. Only used when `idle_ms` is not known. `Some(false)` does not
    /// mean recent input.
    pub idle_hint: Option<bool>,
    /// The screen is locked.
    pub screen_locked: Option<bool>,
    /// This user's session is the one on the screen. False after switching to
    /// another user.
    pub session_active: Option<bool>,
    /// The lid of the laptop is closed.
    pub lid_closed: Option<bool>,
    /// The kind of session.
    pub session: SessionKind,
    /// The harness says its terminal has the focus.
    pub harness_focused: Option<bool>,
}

impl Signals {
    /// An unlocked, active desktop session with this idle time.
    pub fn desktop(idle_ms: u64) -> Self {
        Signals {
            idle_ms: Some(idle_ms),
            screen_locked: Some(false),
            session_active: Some(true),
            session: SessionKind::Desktop,
            ..Signals::default()
        }
    }
}

/// Where the person is, as far as Latch can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresenceState {
    /// At the workstation.
    Present,
    /// No input for at least the threshold.
    Idle,
    /// Not at the workstation, for a stronger reason than missing input.
    Away,
    /// The screen is locked.
    Locked,
    /// Latch cannot tell. Treated as away.
    Unknown,
}

impl PresenceState {
    /// A stable lower-case name for logs and status output.
    pub fn as_str(self) -> &'static str {
        match self {
            PresenceState::Present => "present",
            PresenceState::Idle => "idle",
            PresenceState::Away => "away",
            PresenceState::Locked => "locked",
            PresenceState::Unknown => "unknown",
        }
    }
}

/// Why the state is what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// `latch away on`.
    ManualOn,
    /// `latch away off`.
    ManualOff,
    /// The daemon runs with `--headless`.
    HeadlessMode,
    /// The screen is locked.
    ScreenLocked,
    /// Another user's session is on the screen.
    SessionInactive,
    /// There is no desktop session and no terminal to watch.
    NoSession,
    /// The lid is closed and there was no input since.
    LidClosed,
    /// No input for at least the threshold, or the desktop says idle.
    NoInput,
    /// Input within the threshold.
    RecentInput,
    /// The idle time could not be read.
    CannotTell,
}

impl Reason {
    /// One sentence for the user, for example in `latch status`.
    pub fn explain(self) -> &'static str {
        match self {
            Reason::ManualOn => "Away mode is on, so requests go to your phone.",
            Reason::ManualOff => "Away mode is off, so requests stay on this computer.",
            Reason::HeadlessMode => "Latch runs in headless mode, so requests go to your phone.",
            Reason::ScreenLocked => "The screen is locked, so requests go to your phone.",
            Reason::SessionInactive => "Another user's session is on the screen, so requests go to your phone.",
            Reason::NoSession => "Nobody is signed in to a session Latch can watch, so requests go to your phone.",
            Reason::LidClosed => "The lid is closed, so requests go to your phone.",
            Reason::NoInput => "There was no recent input, so requests go to your phone.",
            Reason::RecentInput => "You are using this computer, so requests are shown here first.",
            Reason::CannotTell => {
                "Latch cannot tell whether you are at this computer, so requests go to your phone. \
                 Use `latch away off` to keep them here."
            }
        }
    }
}

/// Where an approval request goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    /// To the phone at once.
    Phone,
    /// Shown here first, and to the phone when the grace period ends.
    LocalFirst,
    /// Shown here only.
    LocalOnly,
}

impl Route {
    /// How long to wait before the request goes to the phone, given the
    /// configured `local_grace_sec`. `None` means it never does.
    pub fn phone_after(self, local_grace: Duration) -> Option<Duration> {
        match self {
            Route::Phone => Some(Duration::ZERO),
            Route::LocalFirst => Some(local_grace),
            Route::LocalOnly => None,
        }
    }
}

/// The result of one decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub state: PresenceState,
    pub reason: Reason,
    /// The idle time the decision used, if it was known.
    pub idle_ms: Option<u64>,
    /// The kind of session that was reported.
    pub session: SessionKind,
    /// The focus hint, passed through.
    pub harness_focused: Option<bool>,
    /// Milliseconds until the manual override ends. `None` when there is no
    /// override or it has no end.
    pub override_left_ms: Option<u64>,
}

impl Verdict {
    /// Where an approval request goes now.
    pub fn route(&self) -> Route {
        match (self.state, self.reason) {
            (PresenceState::Present, Reason::ManualOff) => Route::LocalOnly,
            (PresenceState::Present, _) => Route::LocalFirst,
            _ => Route::Phone,
        }
    }

    /// Whether the person counts as away. True for every state but present.
    pub fn is_away(&self) -> bool {
        self.state != PresenceState::Present
    }

    /// Whether a local notification is useful: the request is shown here, and
    /// the harness's own prompt is not known to be in front of the person.
    pub fn wants_local_notification(&self) -> bool {
        !self.is_away() && self.harness_focused != Some(true)
    }

    /// Whether a manual override decided.
    pub fn is_manual(&self) -> bool {
        matches!(self.reason, Reason::ManualOn | Reason::ManualOff)
    }
}

#[derive(Debug, Clone, Copy)]
struct Override {
    away: bool,
    until_ms: Option<u64>,
}

/// Decides presence, and remembers what hysteresis and the override need.
#[derive(Debug, Clone)]
pub struct PresenceTracker {
    config: PresenceConfig,
    manual: Option<Override>,
    /// While idle: when the last known input was, on the caller's clock.
    idle_since: Option<i128>,
    /// When the lid was first seen closed.
    lid_closed_since: Option<i128>,
}

impl PresenceTracker {
    /// A tracker with no override and no history.
    pub fn new(config: PresenceConfig) -> Self {
        PresenceTracker { config, manual: None, idle_since: None, lid_closed_since: None }
    }

    /// Uses a changed configuration from now on. The override stays. Whether
    /// the person was idle by the old threshold is forgotten.
    pub fn set_config(&mut self, config: PresenceConfig) {
        if config != self.config {
            self.config = config;
            self.idle_since = None;
        }
    }

    /// Applies `latch away on|off|auto`, with an optional duration. `Auto`
    /// ends an override and ignores the duration.
    pub fn set_override(&mut self, mode: AwayMode, duration: Option<Duration>, now_ms: u64) {
        let until_ms = duration.map(|d| now_ms.saturating_add(as_ms(d)));
        self.manual = match mode {
            AwayMode::On => Some(Override { away: true, until_ms }),
            AwayMode::Off => Some(Override { away: false, until_ms }),
            AwayMode::Auto => None,
        };
    }

    /// The mode in force: the override, or `Auto` when there is none or it has
    /// expired.
    pub fn away_mode(&self, now_ms: u64) -> AwayMode {
        match self.active_override(now_ms) {
            Some(Override { away: true, .. }) => AwayMode::On,
            Some(Override { away: false, .. }) => AwayMode::Off,
            None => AwayMode::Auto,
        }
    }

    /// Whether signals can change the verdict now. When not, the caller can
    /// skip the sample and pass `Signals::default()`.
    pub fn needs_signals(&self, now_ms: u64) -> bool {
        !self.config.headless && self.active_override(now_ms).is_none()
    }

    fn active_override(&self, now_ms: u64) -> Option<Override> {
        self.manual.filter(|o| o.until_ms.is_none_or(|until| now_ms < until))
    }

    /// Decides from these signals at this time.
    pub fn update(&mut self, signals: &Signals, now_ms: u64) -> Verdict {
        // The history is kept up to date under an override too, so that the
        // first decision after it ends is right.
        let recent_input = signals.idle_ms.map(|idle| self.input_is_recent(idle, now_ms));
        let lid_closed = self.lid_means_away(signals, now_ms);

        let manual = self.active_override(now_ms);
        let (state, reason) = if let Some(manual) = manual {
            if manual.away {
                (PresenceState::Away, Reason::ManualOn)
            } else {
                (PresenceState::Present, Reason::ManualOff)
            }
        } else if self.config.headless {
            (PresenceState::Away, Reason::HeadlessMode)
        } else if signals.screen_locked == Some(true) {
            (PresenceState::Locked, Reason::ScreenLocked)
        } else if signals.session_active == Some(false) {
            (PresenceState::Away, Reason::SessionInactive)
        } else if signals.session == SessionKind::Headless {
            (PresenceState::Away, Reason::NoSession)
        } else if lid_closed {
            (PresenceState::Away, Reason::LidClosed)
        } else {
            match recent_input {
                Some(true) => (PresenceState::Present, Reason::RecentInput),
                Some(false) => (PresenceState::Idle, Reason::NoInput),
                None if signals.idle_hint == Some(true) => (PresenceState::Idle, Reason::NoInput),
                None => (PresenceState::Unknown, Reason::CannotTell),
            }
        };
        Verdict {
            state,
            reason,
            idle_ms: signals.idle_ms,
            session: signals.session,
            harness_focused: signals.harness_focused,
            override_left_ms: manual.and_then(|o| o.until_ms).map(|until| until.saturating_sub(now_ms)),
        }
    }

    fn input_is_recent(&mut self, idle_ms: u64, now_ms: u64) -> bool {
        let threshold = self.config.threshold_ms();
        let last_input = i128::from(now_ms) - i128::from(idle_ms);
        if idle_ms >= threshold {
            self.idle_since = Some(last_input);
            return false;
        }
        match self.idle_since {
            Some(since) if last_input <= since + i128::from(threshold / 2) => false,
            _ => {
                self.idle_since = None;
                true
            }
        }
    }

    fn lid_means_away(&mut self, signals: &Signals, now_ms: u64) -> bool {
        if signals.lid_closed != Some(true) {
            self.lid_closed_since = None;
            return false;
        }
        let now = i128::from(now_ms);
        let closed = *self.lid_closed_since.get_or_insert(now);
        signals.idle_ms.is_none_or(|idle| now - i128::from(idle) <= closed)
    }
}
