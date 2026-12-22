//! When to sample next. A pure function; the daemon owns the timer.

use crate::presence::{PresenceConfig, PresenceState, Verdict};
use std::time::Duration;

/// The shortest wait [`next_sample_in`] ever returns.
pub const MIN_INTERVAL: Duration = Duration::from_secs(2);
/// The longest wait [`next_sample_in`] ever returns.
pub const MAX_INTERVAL: Duration = Duration::from_secs(60);

/// Longest wait while present, so that a locked screen is seen soon.
const PRESENT_MAX: Duration = Duration::from_secs(15);
/// Wait while idle, away, locked or unknown. Coming back is also seen when the
/// next request arrives, because the daemon samples then.
const AWAY_INTERVAL: Duration = Duration::from_secs(30);

/// How long to wait before the next sample.
///
/// While present, the person cannot become idle before the rest of the
/// threshold has passed, so the wait is that rest, between [`MIN_INTERVAL`]
/// and 15 seconds: long after recent input, short near the threshold.
/// Otherwise it is 30 seconds. While an override or headless mode decides, it
/// is [`MAX_INTERVAL`], or the time until the override ends if that is sooner.
pub fn next_sample_in(verdict: &Verdict, config: &PresenceConfig) -> Duration {
    let wait = if config.headless || verdict.is_manual() {
        verdict.override_left_ms.map_or(MAX_INTERVAL, Duration::from_millis)
    } else if verdict.state == PresenceState::Present {
        let left = config.threshold_ms().saturating_sub(verdict.idle_ms.unwrap_or(0));
        Duration::from_millis(left).min(PRESENT_MAX)
    } else {
        AWAY_INTERVAL
    };
    wait.clamp(MIN_INTERVAL, MAX_INTERVAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presence::{PresenceTracker, Signals};
    use latch_proto::local::AwayMode;

    fn wait_at(idle_ms: u64) -> u64 {
        let config = PresenceConfig::default();
        let verdict = PresenceTracker::new(config).update(&Signals::desktop(idle_ms), 1_000_000);
        next_sample_in(&verdict, &config).as_millis() as u64
    }

    #[test]
    fn samples_more_often_near_the_threshold() {
        let table = [
            (0, 15_000),
            (30_000, 15_000),
            (35_000, 10_000),
            (40_000, 5_000),
            (44_000, 2_000),
            (44_999, 2_000),
            (45_000, 30_000),
            (9_000_000, 30_000),
        ];
        for (idle, expected) in table {
            assert_eq!(wait_at(idle), expected, "idle {idle}");
        }
    }

    #[test]
    fn a_present_person_is_seen_idle_at_most_one_floor_late() {
        for idle in 0..45_000 {
            let late = (idle + wait_at(idle)).saturating_sub(45_000);
            assert!(late <= MIN_INTERVAL.as_millis() as u64, "idle {idle} is {late} ms late");
        }
    }

    #[test]
    fn waits_for_the_end_of_an_override() {
        let config = PresenceConfig::default();
        for (duration, expected) in [
            (None, MAX_INTERVAL),
            (Some(Duration::from_secs(7200)), MAX_INTERVAL),
            (Some(Duration::from_secs(20)), Duration::from_secs(20)),
            (Some(Duration::from_millis(5)), MIN_INTERVAL),
        ] {
            let mut tracker = PresenceTracker::new(config);
            tracker.set_override(AwayMode::On, duration, 1_000);
            let verdict = tracker.update(&Signals::default(), 1_000);
            assert_eq!(next_sample_in(&verdict, &config), expected, "{duration:?}");
        }
    }

    #[test]
    fn unknown_and_headless_are_sampled_rarely() {
        let config = PresenceConfig::default();
        let verdict = PresenceTracker::new(config).update(&Signals::default(), 0);
        assert_eq!(next_sample_in(&verdict, &config), AWAY_INTERVAL);
        let config = PresenceConfig { headless: true, ..config };
        let verdict = PresenceTracker::new(config).update(&Signals::desktop(0), 0);
        assert_eq!(next_sample_in(&verdict, &config), MAX_INTERVAL);
    }
}
