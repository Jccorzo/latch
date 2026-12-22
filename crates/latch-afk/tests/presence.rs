//! Tables for the decision, through the public interface.

use latch_afk::{PresenceConfig, PresenceState, PresenceTracker, Reason, Route, SessionKind, Signals, Verdict};
use latch_proto::local::AwayMode;
use std::time::Duration;
use PresenceState::{Away, Idle, Locked, Present, Unknown};

const START: u64 = 10_000_000;

fn tracker(threshold_sec: u64) -> PresenceTracker {
    PresenceTracker::new(PresenceConfig { afk_threshold: Duration::from_secs(threshold_sec), headless: false })
}

fn once(signals: &Signals) -> Verdict {
    tracker(45).update(signals, START)
}

#[test]
fn threshold_table() {
    for (threshold, idle_ms, expected) in [
        (45, 0, Present),
        (45, 44_999, Present),
        (45, 45_000, Idle),
        (45, 45_001, Idle),
        (45, u64::MAX, Idle),
        (1, 999, Present),
        (1, 1_000, Idle),
        (0, 0, Idle),
        (u64::MAX, 1_000_000_000, Present),
    ] {
        let verdict = tracker(threshold).update(&Signals::desktop(idle_ms), START);
        assert_eq!(verdict.state, expected, "threshold {threshold} idle {idle_ms}");
    }
}

/// Every combination of signals, against the rules written a second way.
#[test]
fn every_combination_of_signals() {
    let maybe = [None, Some(false), Some(true)];
    let kinds =
        [SessionKind::Unknown, SessionKind::Desktop, SessionKind::Terminal, SessionKind::Ssh, SessionKind::Headless];
    let mut count = 0;
    for idle_ms in [None, Some(0), Some(44_999), Some(45_000)] {
        for idle_hint in maybe {
            for screen_locked in maybe {
                for session_active in maybe {
                    for lid_closed in maybe {
                        for session in kinds {
                            for harness_focused in maybe {
                                let signals = Signals {
                                    idle_ms,
                                    idle_hint,
                                    screen_locked,
                                    session_active,
                                    lid_closed,
                                    session,
                                    harness_focused,
                                };
                                let verdict = once(&signals);
                                let blocked = screen_locked == Some(true)
                                    || session_active == Some(false)
                                    || lid_closed == Some(true)
                                    || session == SessionKind::Headless;
                                let recent = idle_ms.is_some_and(|idle| idle < 45_000);
                                assert_eq!(verdict.state == Present, recent && !blocked, "{signals:?}");
                                assert_eq!(verdict.state == Locked, screen_locked == Some(true), "{signals:?}");
                                let idle = idle_ms.map_or(idle_hint == Some(true), |idle| idle >= 45_000);
                                assert_eq!(verdict.state == Idle, idle && !blocked, "{signals:?}");
                                assert_eq!(verdict.is_away(), verdict.route() == Route::Phone, "{signals:?}");
                                count += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 4 * 3 * 3 * 3 * 3 * 5 * 3);
}

#[test]
fn nothing_known_goes_to_the_phone_and_says_so() {
    let verdict = once(&Signals::default());
    assert_eq!((verdict.state, verdict.reason), (Unknown, Reason::CannotTell));
    assert_eq!(verdict.route(), Route::Phone);
    assert!(verdict.reason.explain().contains("cannot tell"));
    // A focused terminal, an unlocked screen and "not idle" are not input.
    let signals = Signals { idle_ms: None, idle_hint: Some(false), harness_focused: Some(true), ..Signals::desktop(0) };
    assert_eq!(once(&signals).state, Unknown);
}

#[test]
fn uneven_measurements_around_the_threshold_do_not_flap() {
    let mut tracker = tracker(45);
    // Last real input at START. The source is wrong by up to 8 seconds.
    let samples = [(40_000, 40_000, Present), (45_000, 45_000, Idle), (46_000, 38_000, Idle), (50_000, 42_100, Idle)];
    for (after, idle, expected) in samples {
        assert_eq!(tracker.update(&Signals::desktop(idle), START + after).state, expected, "after {after}");
    }
    // Real input at 50.5 seconds is seen at once, and late just the same.
    let mut late = tracker.clone();
    assert_eq!(tracker.update(&Signals::desktop(500), START + 51_000).state, Present);
    assert_eq!(late.update(&Signals::desktop(44_500), START + 95_000).state, Present);
    // Present again means the whole threshold counts again.
    assert_eq!(tracker.update(&Signals::desktop(44_500), START + 95_000).state, Present);
    assert_eq!(tracker.update(&Signals::desktop(45_000), START + 95_500).state, Idle);
}

#[test]
fn a_return_is_seen_for_any_threshold_and_moment() {
    for threshold in [1, 2, 10, 45, 600] {
        for returned_after in [0, 1, 999, 5_000] {
            let mut tracker = tracker(threshold);
            let idle_at = START + threshold * 1000;
            assert_eq!(tracker.update(&Signals::desktop(threshold * 1000), idle_at).state, Idle);
            let input_at = idle_at + returned_after;
            assert_eq!(
                tracker.update(&Signals::desktop(10), input_at + 10).state,
                Present,
                "{threshold} {returned_after}"
            );
        }
    }
}

#[test]
fn a_failed_sample_does_not_erase_idleness() {
    let mut tracker = tracker(45);
    assert_eq!(tracker.update(&Signals::desktop(45_000), START + 45_000).state, Idle);
    assert_eq!(tracker.update(&Signals::default(), START + 46_000).state, Unknown);
    assert_eq!(tracker.update(&Signals::desktop(40_000), START + 47_000).state, Idle);
}

#[test]
fn a_clock_that_stops_during_sleep_does_not_make_someone_present() {
    let mut tracker = tracker(45);
    assert_eq!(tracker.update(&Signals::desktop(50_000), START).state, Idle);
    // An hour of sleep: the idle time grew and this clock did not.
    assert_eq!(tracker.update(&Signals::desktop(3_650_000), START + 10).state, Idle);
    assert_eq!(tracker.update(&Signals::desktop(100), START + 5_000).state, Present);
}

#[test]
fn lock_beats_idle_and_unlocking_returns() {
    let mut tracker = tracker(45);
    let locked = |idle| Signals { screen_locked: Some(true), ..Signals::desktop(idle) };
    assert_eq!(tracker.update(&locked(0), START).state, Locked);
    assert_eq!(tracker.update(&locked(90_000), START + 90_000).state, Locked);
    assert_eq!(tracker.update(&Signals::desktop(100), START + 95_000).state, Present);
}

#[test]
fn a_closed_lid_is_away_until_there_is_input() {
    let mut tracker = tracker(45);
    let closed = |idle| Signals { lid_closed: Some(true), ..Signals::desktop(idle) };
    assert_eq!(tracker.update(&Signals::desktop(100), START).state, Present);
    let verdict = tracker.update(&closed(2_000), START + 1_900);
    assert_eq!((verdict.state, verdict.reason), (Away, Reason::LidClosed));
    // An external keyboard is used 10 seconds later.
    assert_eq!(tracker.update(&closed(100), START + 12_000).state, Present);
    assert_eq!(tracker.update(&closed(45_000), START + 60_000).state, Idle);
    // Opened and closed again: the old input does not count.
    assert_eq!(tracker.update(&Signals::desktop(100), START + 70_000).state, Present);
    assert_eq!(tracker.update(&closed(5_000), START + 74_900).state, Away);
}

#[test]
fn an_override_wins_over_every_signal_until_it_ends() {
    let hour = Duration::from_secs(3600);
    let all = [
        Signals::default(),
        Signals::desktop(0),
        Signals::desktop(100_000),
        Signals { screen_locked: Some(true), ..Signals::desktop(0) },
        Signals { session: SessionKind::Headless, ..Signals::default() },
    ];
    for signals in all {
        let automatic = once(&signals);
        for (mode, state, route) in [(AwayMode::On, Away, Route::Phone), (AwayMode::Off, Present, Route::LocalOnly)] {
            let mut tracker = tracker(45);
            tracker.set_override(mode, Some(hour), START);
            for (now, left) in [(START, 3_600_000), (START + 3_599_999, 1)] {
                let verdict = tracker.update(&signals, now);
                assert_eq!((verdict.state, verdict.route()), (state, route), "{mode:?} {signals:?}");
                assert_eq!(verdict.override_left_ms, Some(left));
                assert_eq!(tracker.away_mode(now), mode);
                assert!(!tracker.needs_signals(now));
            }
            let end = START + 3_600_000;
            assert_eq!(tracker.away_mode(end), AwayMode::Auto);
            assert!(tracker.needs_signals(end));
            // The same answer as if there had been no override.
            let fresh = PresenceTracker::new(PresenceConfig::default()).update(&signals, end);
            assert_eq!(tracker.update(&signals, end), fresh);
            assert_eq!(fresh.state, automatic.state);
        }
    }
}

#[test]
fn overrides_without_an_end_replaced_and_cleared() {
    let mut tracker = tracker(45);
    let here = Signals::desktop(0);
    tracker.set_override(AwayMode::On, None, START);
    assert_eq!(tracker.update(&here, u64::MAX).state, Away);
    assert_eq!(tracker.update(&here, u64::MAX).override_left_ms, None);
    tracker.set_override(AwayMode::Off, Some(Duration::MAX), START);
    assert_eq!(tracker.update(&Signals::default(), START + 1).state, Present);
    tracker.set_override(AwayMode::Auto, Some(Duration::from_secs(60)), START);
    assert_eq!(tracker.update(&Signals::default(), START + 1).state, Unknown);
    tracker.set_override(AwayMode::On, Some(Duration::ZERO), START);
    assert_eq!(tracker.update(&here, START).state, Present);
}

#[test]
fn headless_mode_is_away_unless_overridden() {
    let mut tracker = PresenceTracker::new(PresenceConfig { headless: true, ..PresenceConfig::default() });
    assert!(!tracker.needs_signals(START));
    let verdict = tracker.update(&Signals::desktop(0), START);
    assert_eq!((verdict.state, verdict.reason), (Away, Reason::HeadlessMode));
    tracker.set_override(AwayMode::Off, None, START);
    assert_eq!(tracker.update(&Signals::default(), START).route(), Route::LocalOnly);
}

#[test]
fn routes_and_notifications() {
    let grace = Duration::from_secs(30);
    assert_eq!(Route::Phone.phone_after(grace), Some(Duration::ZERO));
    assert_eq!(Route::LocalFirst.phone_after(grace), Some(grace));
    assert_eq!(Route::LocalOnly.phone_after(grace), None);
    for (idle, focused, wanted) in [
        (0, None, true),
        (0, Some(false), true),
        (0, Some(true), false),
        (60_000, None, false),
        (60_000, Some(false), false),
    ] {
        let signals = Signals { harness_focused: focused, ..Signals::desktop(idle) };
        assert_eq!(once(&signals).wants_local_notification(), wanted, "{idle} {focused:?}");
    }
}

#[test]
fn a_changed_threshold_applies_to_the_next_decision() {
    let mut tracker = tracker(45);
    assert_eq!(tracker.update(&Signals::desktop(50_000), START).state, Idle);
    tracker.set_config(PresenceConfig { afk_threshold: Duration::from_secs(300), headless: false });
    assert_eq!(tracker.update(&Signals::desktop(10), START + 1_000).state, Present);
    assert_eq!(tracker.update(&Signals::desktop(100_000), START + 100_990).state, Present);
}
