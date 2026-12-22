//! Stopping and pausing a program from outside.

#![cfg(unix)]

mod common;

use std::time::{Duration, Instant};

use common::User;
use latch_pty::{Control, Controller, ExitKind};

const DELAY: Duration = Duration::from_millis(300);

#[test]
fn stopping_gets_stronger_until_the_program_ends() {
    for (script, expected, steps) in [
        ("echo up; exec sleep 60", ExitKind::Signal(2), 0),
        ("trap 'echo saved; exit 5' INT; echo up; while :; do sleep 0.02; done", ExitKind::Code(5), 0),
        ("trap '' INT; echo up; exec sleep 60", ExitKind::Signal(15), 1),
        ("trap '' INT TERM; echo up; exec sleep 60", ExitKind::Signal(9), 2),
    ] {
        let user = User::new();
        let controller = Controller::default();
        let running = user.runs(script, |o| {
            o.controller = controller.clone();
            o.stop_delay = DELAY;
        });
        user.waits_for("up");
        // `up` is printed before `exec`.
        std::thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        controller.request(Control::Stop);
        controller.request(Control::Stop);
        assert_eq!(running.ends(), expected, "{script}");
        assert!(started.elapsed() >= DELAY * steps, "{script}: too early, {:?}", started.elapsed());
        assert!(started.elapsed() < DELAY * (steps + 1) + Duration::from_secs(3), "{script}: {:?}", started.elapsed());
    }
}

#[test]
fn a_paused_program_does_nothing_until_it_is_resumed_and_can_be_stopped() {
    let user = User::new();
    let controller = Controller::default();
    let running = user.runs("n=0; while :; do n=$((n+1)); echo n=$n.; sleep 0.02; done", |o| {
        o.controller = controller.clone();
        o.stop_delay = DELAY;
    });
    user.waits_for("n=3.");
    controller.request(Control::Pause);
    // One line may be under way.
    std::thread::sleep(Duration::from_millis(200));
    let before = user.sees().len();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(user.sees().len(), before);
    controller.request(Control::Resume);
    assert!(user.waits(|seen| seen.len() > before + 20, common::STEP));
    controller.request(Control::Pause);
    controller.request(Control::Stop);
    assert_eq!(running.ends(), ExitKind::Signal(2));
}
