//! A hard time limit, a short cache and a back-off around a source.

use crate::presence::Signals;
use crate::source::{Hints, IdleSource, SourceError, SOURCE_BUDGET};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::time::Duration;

/// [`Sampler::sample`] never blocks for longer than this (plus the delay of
/// the operating system's scheduler).
pub const SAMPLE_BOUND: Duration = Duration::from_millis(1500);
/// A good sample is used again for this long, so a burst of requests does not
/// start a burst of programs.
pub const CACHE_MS: u64 = 1_000;
/// After this many failures in a row the source is left alone for a while.
pub const FAILURES_BEFORE_BACKOFF: u32 = 3;
/// The first back-off. Each further failure doubles it.
pub const BACKOFF_FIRST_MS: u64 = 30_000;
/// The longest back-off.
pub const BACKOFF_MAX_MS: u64 = 600_000;

type Answer = Result<Signals, SourceError>;

/// Asks a source on a thread of its own, so that a source that hangs cannot
/// hang the caller.
///
/// This blocks for up to [`SAMPLE_BOUND`]; asynchronous code should call it on
/// a thread for blocking work. If the source hangs for good, its thread is
/// left behind, and no second one is started.
pub struct Sampler {
    name: &'static str,
    requests: Sender<Hints>,
    answers: Receiver<Answer>,
    /// A request timed out and its answer is still to come.
    outstanding: bool,
    bound: Duration,
    failures: u32,
    retry_at_ms: u64,
    cache: Option<(u64, Hints, Signals)>,
}

impl Sampler {
    /// Starts the thread for this source.
    pub fn new(source: Box<dyn IdleSource>) -> Self {
        Sampler::with_bound(source, SAMPLE_BOUND)
    }

    fn with_bound(mut source: Box<dyn IdleSource>, bound: Duration) -> Self {
        debug_assert!(SOURCE_BUDGET < SAMPLE_BOUND);
        let name = source.name();
        let (requests, inbox) = channel::<Hints>();
        let (outbox, answers) = channel();
        // If the thread cannot start, both channels close and every sample
        // is a failure.
        let _ = std::thread::Builder::new().name("latch-afk".into()).spawn(move || {
            while let Ok(hints) = inbox.recv() {
                if outbox.send(source.sample(&hints)).is_err() {
                    break;
                }
            }
        });
        Sampler { name, requests, answers, outstanding: false, bound, failures: 0, retry_at_ms: 0, cache: None }
    }

    /// Takes a sample. On an error, treat the signals as unknown:
    /// `sampler.sample(&hints, now).unwrap_or_default()`.
    pub fn sample(&mut self, hints: &Hints, now_ms: u64) -> Answer {
        if let Some((at, for_hints, signals)) = &self.cache {
            if let Some(age) = now_ms.checked_sub(*at).filter(|age| *age < CACHE_MS && for_hints == hints) {
                let mut signals = *signals;
                signals.idle_ms = signals.idle_ms.map(|idle| idle.saturating_add(age));
                return Ok(signals);
            }
        }
        self.cache = None;
        if self.failures >= FAILURES_BEFORE_BACKOFF && now_ms < self.retry_at_ms {
            return Err(SourceError::BackingOff { retry_in_ms: self.retry_at_ms - now_ms });
        }
        match self.ask(hints) {
            Ok(mut signals) => {
                self.failures = 0;
                signals.harness_focused = hints.harness_focused.or(signals.harness_focused);
                self.cache = Some((now_ms, hints.clone(), signals));
                Ok(signals)
            }
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                self.retry_at_ms = now_ms.saturating_add(backoff_ms(self.failures));
                Err(error)
            }
        }
    }

    fn ask(&mut self, hints: &Hints) -> Answer {
        if self.outstanding {
            // A late answer is about the past, so it is dropped.
            match self.answers.try_recv() {
                Ok(_) => self.outstanding = false,
                Err(TryRecvError::Empty) => return Err(SourceError::Timeout(self.name.into())),
                Err(TryRecvError::Disconnected) => return Err(self.stopped()),
            }
        }
        if self.requests.send(hints.clone()).is_err() {
            return Err(self.stopped());
        }
        match self.answers.recv_timeout(self.bound) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => {
                self.outstanding = true;
                Err(SourceError::Timeout(self.name.into()))
            }
            Err(RecvTimeoutError::Disconnected) => Err(self.stopped()),
        }
    }

    fn stopped(&self) -> SourceError {
        SourceError::Failed { program: self.name.into(), detail: "its thread has stopped".into() }
    }
}

/// The pause after this many failures in a row.
fn backoff_ms(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(FAILURES_BEFORE_BACKOFF).min(16);
    (BACKOFF_FIRST_MS << doublings).min(BACKOFF_MAX_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::FixedSource;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    /// Counts calls, and sleeps or fails as told.
    struct Script {
        calls: Arc<AtomicU32>,
        sleep: Duration,
        fail_first: u32,
    }

    impl IdleSource for Script {
        fn name(&self) -> &'static str {
            "script"
        }
        fn sample(&mut self, _: &Hints) -> Answer {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.sleep);
            if call < self.fail_first {
                return Err(SourceError::BadOutput("script".into()));
            }
            Ok(Signals::desktop(u64::from(call)))
        }
    }

    fn script(sleep_ms: u64, fail_first: u32, bound_ms: u64) -> (Sampler, Arc<AtomicU32>) {
        let calls = Arc::new(AtomicU32::new(0));
        let source = Script { calls: calls.clone(), sleep: Duration::from_millis(sleep_ms), fail_first };
        (Sampler::with_bound(Box::new(source), Duration::from_millis(bound_ms)), calls)
    }

    #[test]
    fn a_hanging_source_does_not_hang_the_caller_or_pile_up() {
        let (mut sampler, calls) = script(600, 0, 50);
        let start = Instant::now();
        assert_eq!(sampler.sample(&Hints::default(), 0), Err(SourceError::Timeout("script".into())));
        assert_eq!(sampler.sample(&Hints::default(), 10), Err(SourceError::Timeout("script".into())));
        assert!(start.elapsed() < Duration::from_millis(500), "{:?}", start.elapsed());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_late_answer_is_dropped() {
        let (mut sampler, _) = script(150, 0, 20);
        assert!(sampler.sample(&Hints::default(), 0).is_err());
        std::thread::sleep(Duration::from_millis(400));
        sampler.bound = Duration::from_secs(5);
        // The first answer had an idle time of 0, the second has 1.
        assert_eq!(sampler.sample(&Hints::default(), 10).unwrap().idle_ms, Some(1));
    }

    #[test]
    fn repeated_failures_back_off_and_recover() {
        let (mut sampler, calls) = script(0, 4, 5_000);
        let hints = Hints::default();
        for now in 0..3 {
            assert_eq!(sampler.sample(&hints, now), Err(SourceError::BadOutput("script".into())));
        }
        assert_eq!(sampler.sample(&hints, 3), Err(SourceError::BackingOff { retry_in_ms: 29_999 }));
        assert_eq!(calls.load(Ordering::SeqCst), 3, "the source is not asked during the back-off");
        assert_eq!(sampler.sample(&hints, 30_002), Err(SourceError::BadOutput("script".into())));
        assert_eq!(sampler.sample(&hints, 60_002), Err(SourceError::BackingOff { retry_in_ms: 30_000 }));
        assert!(sampler.sample(&hints, 90_002).is_ok());
        assert_eq!(sampler.failures, 0);
    }

    #[test]
    fn back_off_grows_to_its_limit() {
        let waits: Vec<u64> = (3..10).map(|n| backoff_ms(n) / 1000).collect();
        assert_eq!(waits, [30, 60, 120, 240, 480, 600, 600]);
        assert_eq!(backoff_ms(u32::MAX), BACKOFF_MAX_MS);
    }

    #[test]
    fn a_burst_uses_one_sample_and_idle_time_goes_on() {
        let (mut sampler, calls) = script(0, 0, 5_000);
        let hints = Hints::default();
        assert_eq!(sampler.sample(&hints, 5_000).unwrap().idle_ms, Some(0));
        assert_eq!(sampler.sample(&hints, 5_999).unwrap().idle_ms, Some(999));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(sampler.sample(&hints, 6_000).unwrap().idle_ms, Some(1));
        let other = Hints { harness_focused: Some(true), ..Hints::default() };
        assert_eq!(sampler.sample(&other, 6_001).unwrap().harness_focused, Some(true));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_source_that_panics_is_a_failure() {
        struct Panics;
        impl IdleSource for Panics {
            fn name(&self) -> &'static str {
                "panics"
            }
            fn sample(&mut self, _: &Hints) -> Answer {
                panic!("expected in this test")
            }
        }
        let mut sampler = Sampler::new(Box::new(Panics));
        for now in 0..2 {
            assert!(matches!(sampler.sample(&Hints::default(), now), Err(SourceError::Failed { .. })));
        }
    }

    #[test]
    fn a_fixed_sequence_repeats_its_last_answer() {
        let mut source = FixedSource::sequence(vec![
            Err(SourceError::Unsupported),
            Ok(Signals::desktop(1)),
            Ok(Signals::desktop(2)),
        ]);
        let idle: Vec<_> = (0..4).map(|_| source.sample(&Hints::default()).map(|s| s.idle_ms)).collect();
        assert_eq!(idle, [Err(SourceError::Unsupported), Ok(Some(1)), Ok(Some(2)), Ok(Some(2))]);
    }
}
