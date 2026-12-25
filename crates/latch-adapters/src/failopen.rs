//! Running work so that it can never hang or crash the caller.
//!
//! A hook process must end before the harness's own hook timeout, and must
//! end quietly when something inside it goes wrong. [`run_with_deadline`]
//! runs a closure on a worker thread, waits for it up to a limit, and catches
//! panics. The caller then decides what "nothing happened" means for its
//! harness, usually: print nothing and exit with success.
//!
//! A worker that misses the limit is left running. That is safe in a hook
//! process, which exits right after, and it is why the work must not print
//! or write anything the harness reads: only the caller does that, after it
//! has the result.

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How guarded work ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Guarded<T> {
    /// The work finished in time.
    Done(T),
    /// The limit passed first. The worker thread may still be running.
    TimedOut,
    /// The work panicked, or the worker thread could not be started.
    Failed(String),
}

/// Work on a thread of its own, for a caller that may wait more than once.
pub struct Work<T> {
    result: mpsc::Receiver<std::thread::Result<T>>,
}

impl<T: Send + 'static> Work<T> {
    /// Starts `work`. The error says why no thread could be started.
    pub fn start(work: impl FnOnce() -> T + Send + 'static) -> Result<Work<T>, String> {
        let (sender, result) = mpsc::sync_channel(1);
        let spawned = std::thread::Builder::new().name("latch-guarded".into()).spawn(move || {
            // The receiver is gone when the caller stopped waiting.
            let _ = sender.send(catch_unwind(AssertUnwindSafe(work)));
        });
        match spawned {
            Ok(_) => Ok(Work { result }),
            Err(error) => Err(format!("could not start a worker thread: {error}")),
        }
    }

    /// Waits at most `limit` for the result.
    pub fn wait(&self, limit: Duration) -> Guarded<T> {
        match self.result.recv_timeout(limit) {
            Ok(Ok(value)) => Guarded::Done(value),
            Ok(Err(payload)) => Guarded::Failed(format!("panic: {}", panic_message(payload.as_ref()))),
            Err(mpsc::RecvTimeoutError::Timeout) => Guarded::TimedOut,
            Err(mpsc::RecvTimeoutError::Disconnected) => Guarded::Failed("the worker ended without a result".into()),
        }
    }
}

/// Runs `work` on a new thread and waits at most `limit` for its result.
pub fn run_with_deadline<T, F>(limit: Duration, work: F) -> Guarded<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match Work::start(work) {
        Ok(work) => work.wait(limit),
        Err(problem) => Guarded::Failed(problem),
    }
}

/// The text of a panic payload, when it has one.
pub fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "unknown panic".to_owned()
    }
}

/// A fixed point in time that work must finish by. Uses the monotonic clock,
/// so changes to the wall clock do not move it.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    end: Instant,
}

impl Deadline {
    /// A deadline `limit` after `start`.
    pub fn after(start: Instant, limit: Duration) -> Self {
        Deadline { end: start + limit }
    }

    /// Time left. Zero once the deadline has passed.
    pub fn remaining(&self) -> Duration {
        self.end.saturating_duration_since(Instant::now())
    }

    /// True once no time is left.
    pub fn has_passed(&self) -> bool {
        self.remaining().is_zero()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_that_finishes_returns_its_value() {
        assert_eq!(run_with_deadline(Duration::from_secs(5), || 6 * 7), Guarded::Done(42));
    }

    #[test]
    fn slow_work_times_out_without_waiting_for_it() {
        let started = Instant::now();
        let result = run_with_deadline(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(3));
            1
        });
        assert_eq!(result, Guarded::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1), "the caller waited for the slow worker");
    }

    #[test]
    fn a_panic_is_caught_and_reported() {
        let result: Guarded<u8> = run_with_deadline(Duration::from_secs(5), || panic!("boom {}", 7));
        assert_eq!(result, Guarded::Failed("panic: boom 7".into()));
        let result: Guarded<u8> = run_with_deadline(Duration::from_secs(5), || panic!("plain"));
        assert_eq!(result, Guarded::Failed("panic: plain".into()));
    }

    #[test]
    fn deadline_counts_down_to_zero() {
        let deadline = Deadline::after(Instant::now(), Duration::from_millis(40));
        assert!(!deadline.has_passed());
        assert!(deadline.remaining() <= Duration::from_millis(40));
        std::thread::sleep(Duration::from_millis(60));
        assert!(deadline.has_passed());
        assert_eq!(deadline.remaining(), Duration::ZERO);
        let already = Deadline::after(Instant::now(), Duration::ZERO);
        assert!(already.has_passed());
    }
}
