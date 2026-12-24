//! Shims against the real daemon and its policy, without a phone.

#![cfg(unix)]

mod common;

use std::process::Output;
use std::time::{Duration, Instant};

use common::{Place, GUARD, OBSERVE};
use latch_daemon::config::Settings;
use latch_daemon::Daemon;

async fn run(place: &Place, name: &'static str, arguments: &'static [&'static str]) -> Output {
    let mut command = place.command(name);
    command.args(arguments);
    tokio::task::spawn_blocking(move || command.output().unwrap()).await.unwrap()
}

async fn start(place: &Place) -> Daemon {
    std::fs::write(
        place.path("home/config.toml"),
        "[rules]\nauto_allow_bash_prefixes = [\"tool fine\"]\ndeny_bash_patterns = [\"tool wipe*\", \"git status\"]\n",
    )
    .unwrap();
    let mut settings = Settings::for_home(&place.path("home"));
    settings.relay = None;
    Daemon::start(settings).await.expect("the daemon starts")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guard_follows_the_policy() {
    let place = Place::new(GUARD);
    let daemon = start(&place).await;
    place.script("tool", "echo ran");
    place.script("git", "echo ran");
    assert_eq!(run(&place, "tool", &["fine"]).await.stdout, b"ran\n");
    let denied = run(&place, "tool", &["wipe", "--all"]).await;
    assert_eq!((denied.status.code(), denied.stdout.as_slice()), (Some(126), b"".as_slice()));
    let message = String::from_utf8(denied.stderr).unwrap();
    assert!(message.contains("denied by a policy rule") && message.contains("tool wipe*"), "{message}");
    // A rule of the user that covers a form the shim could skip still counts.
    assert_eq!(run(&place, "git", &["status"]).await.status.code(), Some(126));
    // Policy says ask, and there is no phone: the command runs.
    assert_eq!(run(&place, "tool", &["other"]).await.stdout, b"ran\n");
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_reaches_the_daemons_log_and_a_deny_rule_does_not_stop_it() {
    let place = Place::new(OBSERVE);
    let daemon = start(&place).await;
    place.script("tool", "echo ran");
    // A report holds the command up for a moment at most. On a computer that
    // is slower than that, one can be lost, and the next one arrives.
    let give_up = Instant::now() + Duration::from_secs(20);
    'reports: loop {
        assert_eq!(run(&place, "tool", &["wipe"]).await.stdout, b"ran\n");
        let next = Instant::now() + Duration::from_secs(1);
        while Instant::now() < next {
            let log = std::fs::read_to_string(place.path("home/logs/latchd.log")).unwrap_or_default();
            if log.lines().any(|l| l.contains("gate.policy") && l.contains("deny") && l.contains("aider")) {
                break 'reports;
            }
            assert!(Instant::now() < give_up, "no log line in:\n{log}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    daemon.shutdown().await;
}
