//! Noticing prompts and typing answers, with a scripted program and a
//! stand-in for the daemon that answers at the moment the test chooses.

#![cfg(unix)]

mod common;

use std::time::Duration;

use common::{Daemon, User};
use latch_proto::event::LoopKind;
use latch_proto::local::{DecidedBy, GateOutcome, Notice, Operation, Verdict};
use latch_pty::{ExitKind, RunOptions};

/// Two questions as aider asks them, and what was read as the answers.
const TWO_QUESTIONS: &str =
    "for f in a.py b.py; do printf 'Create new file? (Y)es/(N)o [Yes]: '; read x; echo \"$f=<$x>\"; done";

fn quick<'a>(daemon: &'a Daemon, answers: bool) -> impl FnOnce(&mut RunOptions) + 'a {
    move |o| {
        o.harness = Some("aider".into());
        o.socket = daemon.socket.clone();
        o.type_answers = answers;
        o.quiet = Duration::from_millis(100);
        o.recheck = Duration::from_millis(200);
        o.answer_wait = Duration::from_secs(60);
    }
}

fn attention(notice: &Notice) -> &str {
    match notice {
        Notice::Attention { message } => message,
        other => panic!("{other:?}"),
    }
}

#[test]
fn answers_from_the_phone_are_typed() {
    let daemon = Daemon::start(true);
    let user = User::new();
    let running = user.runs(TWO_QUESTIONS, quick(&daemon, true));
    let Operation::Gate { agent, action, capabilities, .. } = daemon.question(1) else { unreachable!() };
    assert_eq!((agent.adapter.as_str(), agent.harness.as_str()), ("A6", "aider"));
    assert!(capabilities.can_block && !capabilities.can_steer);
    assert_eq!((action.tool.as_str(), action.command), ("terminal_prompt", None));
    assert_eq!(action.args.unwrap()["screen"], "Create new file? (Y)es/(N)o [Yes]:");
    daemon.answers(Verdict::Allow, DecidedBy::Phone, None);
    user.waits_for("a.py=<y>");
    daemon.question(2);
    daemon.answers(Verdict::Deny, DecidedBy::Phone, None);
    user.waits_for("b.py=<n>");
    assert_eq!(running.ends(), ExitKind::Code(0));
}

#[test]
fn an_answer_after_the_user_typed_is_dropped() {
    let daemon = Daemon::start(true);
    let user = User::new();
    let running = user.runs(TWO_QUESTIONS, quick(&daemon, true));
    daemon.question(1);
    user.types("n");
    daemon.waits_for_withdrawal(1);
    daemon.answers(Verdict::Allow, DecidedBy::Phone, None);
    // Deleting it again leaves the screen as it was. Still nothing is typed.
    user.types("\x7f");
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(daemon.questions(), 1);
    assert!(!user.text().contains("a.py="), "{:?}", user.text());
    user.types("no\r");
    user.waits_for("a.py=<no>");
    // The next question is a new one.
    daemon.question(2);
    daemon.answers(Verdict::Allow, DecidedBy::Phone, None);
    user.waits_for("b.py=<y>");
    running.ends();
}

#[test]
fn an_answer_to_a_screen_that_changed_is_dropped() {
    let daemon = Daemon::start(true);
    let user = User::new();
    // While the first question is open, the program replaces it by another
    // one that also matches. A "yes" to the first must not reach it.
    let script = "printf 'Create new file? (Y)es/(N)o [Yes]: '; read -r go < go; \
        printf '\\r\\033[KDelete everything? (Y)es/(N)o [Yes]: '; read -r x; echo \"answer=<$x>\"";
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("go");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    let running = user.runs(script, |o| {
        quick(&daemon, true)(o);
        o.cwd = Some(dir.path().into());
    });
    daemon.question(1);
    std::fs::write(&fifo, "go\n").unwrap();
    daemon.waits_for_withdrawal(1);
    let Operation::Gate { action, .. } = daemon.question(2) else { unreachable!() };
    assert_eq!(action.args.unwrap()["screen"], "Delete everything? (Y)es/(N)o [Yes]:");
    std::thread::sleep(Duration::from_millis(300));
    assert!(!user.text().contains("answer="), "{:?}", user.text());
    daemon.answers(Verdict::Deny, DecidedBy::Phone, None);
    user.waits_for("answer=<n>");
    running.ends();
}

#[test]
fn only_a_person_can_answer() {
    for (verdict, by) in [(Verdict::Allow, DecidedBy::Policy), (Verdict::Deny, DecidedBy::Timeout)] {
        let daemon = Daemon::start(true);
        let user = User::new();
        let running = user.runs(TWO_QUESTIONS, quick(&daemon, true));
        daemon.question(1);
        daemon.answers(verdict, by, None);
        std::thread::sleep(Duration::from_millis(500));
        assert!(!user.text().contains("a.py="));
        user.types("\r\r");
        running.ends();
    }
}

#[test]
fn without_the_option_the_user_is_only_told() {
    let daemon = Daemon::start(true);
    let user = User::new();
    let secret = ["ghp", "_", &"aB3dE5fG7h".repeat(4)[..36]].concat();
    let script = format!("echo 'token {secret}'; {TWO_QUESTIONS}");
    let running = user.runs(&script, quick(&daemon, false));
    let notices = daemon.notices(1);
    let message = attention(&notices[0]);
    assert!(message.contains("aider is waiting for you") && message.contains("Create new file?"), "{message}");
    assert!(message.contains("REDACTED") && !message.contains(&secret), "{message}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(daemon.questions(), 0);
    assert_eq!(daemon.notices(1).len(), 1, "a prompt is announced once");
    user.types("\r");
    assert_eq!(daemon.notices(2).len(), 2, "and the next one again");
    user.types("\r");
    running.ends();
}

#[test]
fn a_run_stopped_on_the_phone_ends_and_nothing_is_typed() {
    let daemon = Daemon::start(true);
    let user = User::new();
    let running = user.runs(&format!("{TWO_QUESTIONS}; sleep 60"), quick(&daemon, true));
    daemon.question(1);
    daemon.answers_with(GateOutcome { stop_run: true, ..GateOutcome::new(Verdict::Deny, DecidedBy::Phone) });
    assert_eq!(running.ends(), ExitKind::Signal(2));
    // A plain "no" would have been typed.
    assert!(!user.text().contains("a.py="), "{}", user.text());
}

#[test]
fn stopping_is_offered_only_when_questions_are_asked() {
    let block = "echo '$ make test'; echo 'FAIL parser took 0.31s'; echo 'expected 2, got 3'; echo";
    for answers in [true, false] {
        let daemon = Daemon::start(true);
        let user = User::new();
        let script = format!("for i in 1 2 3 4 5 6 7 8 9 10 11 12; do {block}; done; sleep 0.3");
        let running = user.runs(&script, quick(&daemon, answers));
        assert!(matches!(daemon.notices(1)[0], Notice::LoopDetected { .. }));
        let capabilities = &daemon.notice_capabilities()[0];
        assert_eq!((capabilities.can_cancel, capabilities.can_steer), (answers, false));
        running.ends();
    }
}

#[test]
fn a_notice_waits_until_the_user_is_away() {
    let daemon = Daemon::start(false);
    let user = User::new();
    let running = user.runs("printf 'Overwrite? [y/N] '; read x", quick(&daemon, true));
    std::thread::sleep(Duration::from_millis(600));
    assert!(daemon.notices(0).is_empty());
    daemon.set_away(true);
    assert!(attention(&daemon.notices(1)[0]).contains("Overwrite? [y/N]"));
    user.types("\r");
    running.ends();
}

#[test]
fn a_message_goes_only_into_a_prompt_for_text() {
    let daemon = Daemon::start(true);
    let user = User::new();
    let running = user.runs("printf '> '; read x; echo \"message=<$x>\"", quick(&daemon, true));
    let Operation::Gate { capabilities, .. } = daemon.question(1) else { unreachable!() };
    assert!(capabilities.can_steer);
    daemon.answers(Verdict::Deny, DecidedBy::Phone, Some("add tests,\n\x03then stop"));
    user.waits_for("message=<add tests, then stop>");
    running.ends();
}

#[test]
fn loops_and_hangs_are_reported_and_the_program_goes_on() {
    let daemon = Daemon::start(true);
    let user = User::new();
    let test_run = "echo '$ make test'; echo 'FAIL parser took 0.31s'; echo 'expected 2, got 3'; echo";
    let script = format!("for i in 1 2 3 4 5 6 7 8 9 10 11 12; do {test_run}; done; echo thinking; sleep 1.5; exit 2");
    let running = user.runs(&script, |o| {
        quick(&daemon, false)(o);
        o.hang_after = Duration::from_millis(700);
    });
    let info: Vec<_> = daemon
        .notices(2)
        .into_iter()
        .map(|notice| match notice {
            Notice::LoopDetected { info } => info,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!((info[0].kind, info[0].repeat_count), (LoopKind::Repeat, Some(3)));
    assert!(info[0].detail.contains("expected 2, got 3"), "{}", info[0].detail);
    assert_eq!(info[1].kind, LoopKind::Hang);
    assert!(info[1].detail.contains("thinking"), "{}", info[1].detail);
    assert_eq!(running.ends(), ExitKind::Code(2));
    assert_eq!(daemon.notices(2).len(), 2);
}
