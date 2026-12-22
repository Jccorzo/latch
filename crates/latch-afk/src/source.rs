//! Where signals come from.

use crate::presence::Signals;
use std::path::PathBuf;
use std::time::Duration;

/// The time one source may use for one sample, over all the programs it runs.
/// [`Sampler`](crate::Sampler) enforces a slightly longer hard limit.
pub const SOURCE_BUDGET: Duration = Duration::from_millis(1000);

/// What the caller knows and the operating system does not say.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hints {
    /// Terminals the harnesses run in, such as `/dev/pts/3`. Recent input
    /// there counts as input. On Linux, `terminal_of` finds the terminal of a
    /// process. Not used on Windows.
    pub terminals: Vec<PathBuf>,
    /// Whether the harness's terminal has the focus, if the harness says.
    pub harness_focused: Option<bool>,
}

/// Why a sample failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    /// A program or the whole sample took too long.
    #[error("{0} did not answer in time")]
    Timeout(String),
    /// A program could not be run, or reported an error.
    #[error("{program} failed: {detail}")]
    Failed {
        /// The program or system call.
        program: String,
        /// What went wrong.
        detail: String,
    },
    /// The answer was not understood.
    #[error("could not read the answer of {0}")]
    BadOutput(String),
    /// There is no implementation for this operating system.
    #[error("presence detection is not supported on this operating system")]
    Unsupported,
    /// The source failed several times and is not asked for a while.
    #[error("presence detection failed repeatedly; trying again in {retry_in_ms} ms")]
    BackingOff {
        /// Milliseconds until the source is asked again.
        retry_in_ms: u64,
    },
}

/// Reads presence signals from one place.
///
/// An implementation should finish within [`SOURCE_BUDGET`]. A signal it
/// cannot read is `None`; an error means the sample as a whole is useless.
/// Use a source through [`Sampler`](crate::Sampler), which holds the limit
/// even when the source does not.
pub trait IdleSource: Send {
    /// A short name for logs.
    fn name(&self) -> &'static str;
    /// Takes one sample. This may block.
    fn sample(&mut self, hints: &Hints) -> Result<Signals, SourceError>;
}

/// A source with fixed answers, for tests.
#[derive(Debug, Clone)]
pub struct FixedSource {
    answers: Vec<Result<Signals, SourceError>>,
    next: usize,
}

impl FixedSource {
    /// Always gives these signals.
    pub fn new(signals: Signals) -> Self {
        FixedSource::sequence(vec![Ok(signals)])
    }

    /// Gives these answers in order, then repeats the last one. An empty list
    /// gives unknown signals.
    pub fn sequence(answers: Vec<Result<Signals, SourceError>>) -> Self {
        FixedSource { answers, next: 0 }
    }
}

impl IdleSource for FixedSource {
    fn name(&self) -> &'static str {
        "fixed"
    }

    fn sample(&mut self, _hints: &Hints) -> Result<Signals, SourceError> {
        let answer = self.answers.get(self.next).or(self.answers.last()).cloned();
        self.next = self.next.saturating_add(1);
        answer.unwrap_or_else(|| Ok(Signals::default()))
    }
}

/// The source for operating systems without an implementation: always an error.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnsupportedSource;

impl IdleSource for UnsupportedSource {
    fn name(&self) -> &'static str {
        "unsupported"
    }

    fn sample(&mut self, _hints: &Hints) -> Result<Signals, SourceError> {
        Err(SourceError::Unsupported)
    }
}

/// The source for this operating system.
pub fn system_source() -> Box<dyn IdleSource> {
    #[cfg(target_os = "linux")]
    return Box::new(crate::linux::LinuxSource::new());
    #[cfg(target_os = "macos")]
    return Box::new(crate::macos::MacSource::new());
    #[cfg(windows)]
    return Box::new(crate::windows::WindowsSource::new());
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    return Box::new(UnsupportedSource);
}
