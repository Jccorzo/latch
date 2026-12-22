//! The macOS signal source against the real `ioreg`, on the Mac the tests
//! run on. Every other test of this crate feeds the parsers text that was
//! written from documentation; this file is the only one that runs the real
//! program.
//!
//! The file is compiled on macOS only. On other systems it holds no tests,
//! so CI checks that the macOS job really ran the tests in it.
//!
//! What a Mac answers depends on the machine: a build machine may or may not
//! have a desktop session, a lid or a screen lock. So the tests check what
//! must hold on every Mac, and print what this one answered. Run them with
//! `--nocapture` to read it.

#![cfg(target_os = "macos")]

use latch_afk::{
    system_source, Hints, IdleSource, MacSource, PresenceConfig, PresenceTracker, Sampler, SessionKind, Signals,
    SourceError, SAMPLE_BOUND, SOURCE_BUDGET,
};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Time a check itself may add on a busy build machine.
const SLACK: Duration = Duration::from_millis(500);

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Standard output of a system program, or a panic that names it.
fn output_of(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    assert!(output.status.success(), "{program} {args:?} failed: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Milliseconds since this Mac started, from `sysctl kern.boottime`, which
/// prints `{ sec = 1766400000, usec = 0 } ...`.
fn uptime_ms() -> u64 {
    let text = output_of("/usr/sbin/sysctl", &["-n", "kern.boottime"]);
    let seconds: u64 = text
        .split("sec = ")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse().ok())
        .unwrap_or_else(|| panic!("cannot read the boot time from {text:?}"));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("the clock is after 1970").as_secs();
    now.saturating_sub(seconds).saturating_mul(1000)
}

/// One sample straight from the source, with the time it took.
fn timed_sample(source: &mut MacSource) -> (Result<Signals, SourceError>, Duration) {
    let started = Instant::now();
    let answer = source.sample(&Hints::default());
    (answer, started.elapsed())
}

/// What must hold for signals read on any Mac.
fn assert_sane(signals: &Signals) {
    match signals.session {
        // `Unknown` is a Mac whose `ioreg` lists no console users at all. The
        // source still reads the idle time there.
        SessionKind::Desktop | SessionKind::Unknown => {
            let idle = signals.idle_ms.expect("the idle time is read unless there is no session");
            // `HIDIdleTime` is in nanoseconds. Read in the wrong unit, the
            // idle time would be far longer than the Mac has been running.
            let uptime = uptime_ms();
            assert!(idle <= uptime + 5_000, "idle for {idle} ms on a Mac that started {uptime} ms ago");
            if signals.session == SessionKind::Desktop {
                assert!(signals.screen_locked.is_some(), "a desktop session is locked or not locked: {signals:?}");
            }
        }
        SessionKind::Headless => {
            // No terminal was given, so nothing can say when input happened.
            assert_eq!(signals.idle_ms, None, "{signals:?}");
            assert_eq!(signals.lid_closed, None, "{signals:?}");
        }
        other => panic!("without a terminal to watch the source cannot answer {other:?}: {signals:?}"),
    }
    assert_eq!(signals.idle_hint, None, "macOS has no idle hint: {signals:?}");
    assert_eq!(signals.harness_focused, None, "only the sampler fills this in: {signals:?}");
}

#[test]
fn the_ioreg_source_answers_within_its_budget_with_sane_signals() {
    let mut source = MacSource::new();
    assert_eq!(source.name(), "macos");

    // The first run of a program after a start can be slow, so three samples
    // are taken. Each one must come back in time, whatever it answers: the
    // source gives up on `ioreg` at its deadline. At least one of the later
    // two must succeed.
    let mut answers = Vec::new();
    for attempt in 1..=3 {
        let (answer, took) = timed_sample(&mut source);
        println!("sample {attempt}: {answer:?} after {} ms", took.as_millis());
        assert!(
            took <= SOURCE_BUDGET + SLACK,
            "sample {attempt} took {} ms; the source's budget is {} ms",
            took.as_millis(),
            SOURCE_BUDGET.as_millis()
        );
        assert!(took <= SAMPLE_BOUND, "sample {attempt} took longer than the sampler waits");
        answers.push(answer);
    }
    let signals = answers[1..]
        .iter()
        .find_map(|answer| answer.as_ref().ok())
        .unwrap_or_else(|| panic!("no sample succeeded after the first: {answers:?}"));
    assert_sane(signals);

    // The same question asked a second way. If `ioreg` lists a desktop
    // session for this user, the source must have found it; the parser was
    // written from documentation and could be stricter than the real text.
    let root = output_of("/usr/sbin/ioreg", &["-n", "Root", "-d", "1"]);
    let has_console_users = root.contains("\"IOConsoleUsers\"");
    let me = uid();
    let lists_me = [format!("\"kCGSSessionUserIDKey\"={me}"), format!("\"kCGSSessionUserIDKey\" = {me}")]
        .iter()
        .any(|key| root.split(key.as_str()).skip(1).any(|rest| !rest.starts_with(|c: char| c.is_ascii_digit())));
    println!(
        "ioreg root entry: {} bytes, IOConsoleUsers {}, a session of user {me} {}",
        root.len(),
        if has_console_users { "present" } else { "missing" },
        if lists_me { "listed" } else { "not listed" }
    );
    if lists_me {
        assert_eq!(signals.session, SessionKind::Desktop, "ioreg lists a session of user {me}: {signals:?}");
    }
    if !has_console_users {
        assert_eq!(signals.session, SessionKind::Unknown, "ioreg has no IOConsoleUsers: {signals:?}");
    }
    if signals.session == SessionKind::Desktop {
        let hid = output_of("/usr/sbin/ioreg", &["-r", "-d", "1", "-c", "IOHIDSystem"]);
        assert!(hid.contains("\"HIDIdleTime\""), "the idle time came from somewhere else than HIDIdleTime");
    }
}

#[test]
fn the_system_source_on_a_mac_is_the_ioreg_source_and_the_sampler_holds_its_bound() {
    assert_eq!(system_source().name(), "macos");

    let mut sampler = Sampler::new(system_source());
    let hints = Hints::default();
    let mut now_ms = 1_000_000;
    let mut last = None;
    for attempt in 1..=3 {
        let started = Instant::now();
        let answer = sampler.sample(&hints, now_ms);
        let took = started.elapsed();
        println!("sampler, attempt {attempt}: {answer:?} after {} ms", took.as_millis());
        assert!(took <= SAMPLE_BOUND + SLACK, "the sampler waited {} ms", took.as_millis());
        assert!(!matches!(answer, Err(SourceError::Unsupported)), "macOS has a source");
        if let Ok(signals) = answer {
            last = Some(signals);
            break;
        }
        // Later than the cache lasts, so that the source is asked again.
        now_ms += 5_000;
    }
    let signals = last.expect("the sampler got an answer from ioreg in three attempts");
    assert_sane(&signals);

    // Asked again at once, the sampler answers from memory: no program is
    // run, and the idle time moves on with the clock.
    let started = Instant::now();
    let again = sampler.sample(&hints, now_ms + 400).expect("a sample from memory cannot fail");
    assert!(started.elapsed() < Duration::from_millis(100), "a second sample within a second ran ioreg again");
    assert_eq!(again.session, signals.session);
    assert_eq!(again.idle_ms, signals.idle_ms.map(|idle| idle + 400));

    // The decision works on what a real Mac reports.
    let mut tracker = PresenceTracker::new(PresenceConfig { afk_threshold: Duration::from_secs(45), headless: false });
    let verdict = tracker.update(&signals, now_ms);
    println!("presence on this Mac: {} ({})", verdict.state.as_str(), verdict.reason.explain());
    if signals.session == SessionKind::Desktop && signals.screen_locked == Some(true) {
        assert!(verdict.is_away(), "a locked screen means away: {verdict:?}");
    }
}
