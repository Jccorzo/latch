//! Every command that talks to the daemon, against a stand-in.
#![cfg(unix)]

mod common;

use std::time::{Duration, Instant};

use common::{device, error, pending, status, FakeDaemon, Reply, Scratch};
use latch_proto::local::{AwayMode, DaemonStatus, LocalErrorCode, Operation, Outcome};
use serde_json::json;

fn with_status(scratch: &Scratch, status: DaemonStatus) -> FakeDaemon {
    FakeDaemon::start(scratch, move |operation| match operation {
        Operation::Status => Some(Reply::Send(Outcome::Status { status: Box::new(status.clone()) })),
        _ => None,
    })
}

#[test]
fn status_is_shown() {
    let scratch = Scratch::new();
    let _daemon = with_status(&scratch, status(vec![device()], vec![pending("evt_1", "pnpm prisma migrate deploy")]));
    let ran = scratch.run(&["status"]).exits(0);
    assert_eq!(
        ran.stdout,
        "\
Daemon       running, version 0.0.1-test
Workstation  wks_1
Relay        https://relay.example (connected)
Away mode    auto (you are at the keyboard)
Devices      1 paired
  dev_1  Test phone  ios  paired 2027-01-14
Pending      1 waiting for a decision
  evt_1  HIGH  claude-code  Bash: pnpm prisma migrate deploy  (expires in 30m 29s)
Decide with `latch approve <event>` or `latch deny <event>`.
Quota        not reported by the daemon yet
"
        .replace("30m 29s", &expiry(&ran.stdout))
    );
}

/// The time left, which depends on how fast the test ran. Checked loosely.
fn expiry(text: &str) -> String {
    let left = text.split("(expires in ").nth(1).unwrap().split(')').next().unwrap();
    assert!(left == "30m" || left.starts_with("30m ") || left.starts_with("29m "), "{left}");
    left.to_owned()
}

#[test]
fn an_empty_status_says_what_to_do() {
    let scratch = Scratch::new();
    let mut empty = status(vec![], vec![]);
    empty.relay_connected = false;
    empty.away_mode = AwayMode::Off;
    let _daemon = with_status(&scratch, empty);
    let text = scratch.run(&["status"]).exits(0).stdout;
    for line in [
        "Relay        https://relay.example (not connected)",
        "Away mode    off (nothing goes to the phone)",
        "Devices      none paired; run `latch pair`",
        "Pending      nothing",
    ] {
        assert!(text.lines().any(|l| l == line), "{line:?} is not in:\n{text}");
    }
}

#[test]
fn status_as_json_is_the_daemons_status() {
    let scratch = Scratch::new();
    let expected = status(vec![device()], vec![pending("evt_1", "ls")]);
    let _daemon = with_status(&scratch, expected.clone());
    let value = scratch.run(&["status", "--json"]).exits(0).json();
    assert_eq!(value["away_mode"], "auto");
    assert_eq!(value["devices"][0]["platform"], "ios");
    assert_eq!(serde_json::from_value::<DaemonStatus>(value).unwrap(), expected);
}

#[test]
fn text_from_elsewhere_cannot_control_the_terminal() {
    let scratch = Scratch::new();
    let mut phone = device();
    phone.label = "x\x1b[2J\u{202e}y".into();
    let _daemon =
        with_status(&scratch, status(vec![phone], vec![pending("evt_1", "echo safe\n\x1b[1A\x1b[2Krm -rf ~")]));
    let text = scratch.run(&["status"]).exits(0).stdout;
    assert!(!text.contains('\x1b') && !text.contains('\u{202e}'), "{text:?}");
    assert!(text.contains("echo safe\\n\\u{1b}[1A\\u{1b}[2Krm -rf ~"), "{text}");
}

#[test]
fn without_a_daemon_every_command_says_how_to_start_it() {
    let scratch = Scratch::new();
    let calls: &[&[&str]] = &[
        &["status"],
        &["pair"],
        &["devices"],
        &["devices", "revoke", "dev_1"],
        &["away", "off"],
        &["approve", "evt_1"],
        &["deny"],
    ];
    for args in calls {
        let ran = scratch.run(args).exits(1);
        assert_eq!(ran.stdout, "", "{args:?}");
        assert_eq!(ran.stderr, "error: the daemon is not running\nStart it with `latchd`.\n", "{args:?}");
    }
    let calls: &[&[&str]] = &[
        &["status", "--json"],
        &["devices", "--json"],
        &["devices", "list", "--json"],
        &["pair", "--json", "--accept-code", "123456"],
    ];
    for args in calls {
        let ran = scratch.run(args).exits(1);
        assert_eq!(ran.json()["error"]["code"], "daemon_not_running", "{args:?}");
        assert_eq!(ran.stderr, "", "{args:?}");
    }
    // A socket file that a stopped daemon left behind is the same case.
    drop(std::os::unix::net::UnixListener::bind(scratch.latch_home().join("latchd.sock")).unwrap());
    assert!(scratch.run(&["status"]).exits(1).stderr.contains("the daemon is not running"));
}

#[test]
fn a_silent_daemon_does_not_hang_the_command() {
    let scratch = Scratch::new();
    let _daemon =
        FakeDaemon::start(&scratch, |operation| matches!(operation, Operation::Hello { .. }).then_some(Reply::Silent));
    let started = Instant::now();
    let ran = scratch.run(&["status"]).exits(1);
    assert!(ran.stderr.starts_with("error: the daemon did not answer within 2 seconds\n"), "{}", ran.stderr);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn a_daemon_that_stalls_after_the_greeting_does_not_hang_the_command() {
    let scratch = Scratch::new();
    let _daemon =
        FakeDaemon::start(&scratch, |operation| matches!(operation, Operation::Status).then_some(Reply::Silent));
    let started = Instant::now();
    let ran = scratch.run(&["status", "--json"]).exits(1);
    assert_eq!(ran.json()["error"]["code"], "daemon_timeout");
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[test]
fn a_daemon_of_another_version_is_named_as_the_problem() {
    // It may refuse, or answer with its own version.
    for answer in [0, 1] {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch, move |operation| match operation {
            Operation::Hello { .. } if answer == 0 => {
                error(LocalErrorCode::UnsupportedVersion, "this daemon speaks version 7")
            }
            Operation::Hello { .. } => {
                Some(Reply::Send(Outcome::Hello { daemon_version: "9.0.0".into(), local_protocol_version: 7 }))
            }
            _ => panic!("nothing may follow a failed greeting"),
        });
        let ran = scratch.run(&["status"]).exits(1);
        assert!(ran.stderr.contains("latch and latchd do not match"), "{}", ran.stderr);
        assert!(ran.stderr.contains("version 7"), "{}", ran.stderr);
        assert!(ran.stderr.contains("Update both"), "{}", ran.stderr);
    }
}

#[test]
fn broken_answers_are_reported() {
    for (reply, expected) in [
        (0, "the daemon's answer could not be read"),
        (1, "the daemon closed the connection without an answer"),
        (2, "the daemon gave an answer that does not fit status"),
    ] {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch, move |operation| {
            matches!(operation, Operation::Status).then(|| match reply {
                0 => Reply::Raw("{\"id\":\"2\",\"result\":\"from the future\"}".into()),
                1 => Reply::Close,
                _ => Reply::Send(Outcome::Ok),
            })
        });
        let ran = scratch.run(&["status"]).exits(1);
        assert!(ran.stderr.contains(expected), "{}", ran.stderr);
    }
}

#[test]
fn devices_are_listed() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch, |operation| match operation {
        Operation::DevicesList => Some(Reply::Send(Outcome::Devices { devices: vec![device()] })),
        _ => None,
    });
    for args in [&["devices"][..], &["devices", "list"]] {
        assert_eq!(scratch.run(args).exits(0).stdout, "dev_1  Test phone  ios  paired 2027-01-14\n");
    }
    let value = scratch.run(&["devices", "--json"]).exits(0).json();
    assert_eq!(
        value,
        json!({ "devices": [{
            "device_id": "dev_1", "label": "Test phone", "platform": "ios", "paired_at_unix_ms": 1_799_913_600_000_u64
        }] })
    );
}

#[test]
fn a_device_is_revoked() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch, |operation| match operation {
        Operation::DevicesRevoke { device_id } if device_id != "dev_1" => {
            error(LocalErrorCode::NotFound, "no such device")
        }
        _ => None,
    });
    let ran = scratch.run(&["devices", "revoke", "dev_1"]).exits(0);
    assert!(ran.stdout.starts_with("Revoked dev_1."), "{}", ran.stdout);
    let ran = scratch.run(&["devices", "revoke", "dev_1", "--json"]).exits(0);
    assert_eq!(ran.json(), json!({ "revoked": "dev_1" }));
    let ran = scratch.run(&["devices", "revoke", "dev_2"]).exits(1);
    assert_eq!(ran.stderr, "error: no paired device has the id dev_2\nList them with `latch devices`.\n");
    let revoke = |id: &str| Operation::DevicesRevoke { device_id: id.into() };
    assert_eq!(daemon.operations(), [revoke("dev_1"), revoke("dev_1"), revoke("dev_2")]);
}

#[test]
fn a_named_event_is_decided() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch, |operation| match operation {
        Operation::Resolve { event_id: Some(id), .. } if id == "evt_gone" => error(LocalErrorCode::NotFound, "no"),
        Operation::Resolve { event_id: Some(id), .. } if id == "evt_late" => error(LocalErrorCode::Expired, "late"),
        _ => None,
    });
    assert_eq!(scratch.run(&["approve", "evt_1"]).exits(0).stdout, "Approved evt_1.\n");
    assert_eq!(scratch.run(&["deny", "evt_1", "--reason", "use a branch"]).exits(0).stdout, "Denied evt_1.\n");
    assert!(scratch.run(&["approve", "evt_gone"]).exits(1).stderr.contains("no pending event has the id evt_gone"));
    assert!(scratch.run(&["approve", "evt_late"]).exits(1).stderr.contains("evt_late has expired"));
    let resolve = |id: &str, allow, reason: Option<&str>| Operation::Resolve {
        event_id: Some(id.into()),
        allow,
        reason: reason.map(Into::into),
    };
    assert_eq!(
        daemon.operations(),
        [
            resolve("evt_1", true, None),
            resolve("evt_1", false, Some("use a branch")),
            resolve("evt_gone", true, None),
            resolve("evt_late", true, None),
        ]
    );
}

#[test]
fn without_an_id_the_only_pending_event_is_decided_by_its_id() {
    let scratch = Scratch::new();
    let daemon = with_status(&scratch, status(vec![], vec![pending("evt_1", "git push")]));
    assert_eq!(scratch.run(&["approve"]).exits(0).stdout, "Approved evt_1: Bash: git push\n");
    assert_eq!(
        daemon.operations(),
        [Operation::Status, Operation::Resolve { event_id: Some("evt_1".into()), allow: true, reason: None }]
    );
}

#[test]
fn without_an_id_nothing_is_decided_when_it_is_not_clear_which() {
    let scratch = Scratch::new();
    let daemon = with_status(&scratch, status(vec![], vec![pending("evt_1", "git push"), pending("evt_2", "rm -r x")]));
    let ran = scratch.run(&["approve"]).exits(1);
    assert!(ran.stderr.contains("2 events are waiting; say which one"), "{}", ran.stderr);
    assert!(ran.stderr.contains("evt_1") && ran.stderr.contains("rm -r x"), "{}", ran.stderr);
    assert_eq!(daemon.operations(), [Operation::Status]);

    let scratch = Scratch::new();
    let daemon = with_status(&scratch, status(vec![], vec![]));
    assert_eq!(scratch.run(&["deny"]).exits(1).stderr, "error: nothing is waiting for a decision\n");
    assert_eq!(daemon.operations(), [Operation::Status]);
}

/// A daemon that remembers its away mode.
fn with_mode(scratch: &Scratch, first: AwayMode) -> FakeDaemon {
    let mut current = status(vec![], vec![]);
    current.away_mode = first;
    FakeDaemon::start(scratch, move |operation| match operation {
        Operation::Away { mode } => {
            current.away_mode = *mode;
            None
        }
        Operation::Status => Some(Reply::Send(Outcome::Status { status: Box::new(current.clone()) })),
        _ => None,
    })
}

fn modes(daemon: &FakeDaemon) -> Vec<AwayMode> {
    daemon
        .operations()
        .into_iter()
        .filter_map(|operation| match operation {
            Operation::Away { mode } => Some(mode),
            _ => None,
        })
        .collect()
}

#[test]
fn away_sets_the_mode() {
    let scratch = Scratch::new();
    let daemon = with_mode(&scratch, AwayMode::Auto);
    assert!(scratch.run(&["away"]).exits(0).stdout.starts_with("Away mode is on:"));
    assert!(scratch.run(&["away", "off"]).exits(0).stdout.starts_with("Away mode is off:"));
    assert!(scratch.run(&["away", "auto"]).exits(0).stdout.starts_with("Away mode is auto:"));
    assert_eq!(modes(&daemon), [AwayMode::On, AwayMode::Off, AwayMode::Auto]);
}

#[test]
fn away_for_a_time_goes_back_to_the_mode_from_before() {
    for (before, asked, after) in [
        (AwayMode::Off, "on", AwayMode::Off),
        (AwayMode::Auto, "off", AwayMode::Auto),
        // The mode was already on: it ends in the default.
        (AwayMode::On, "on", AwayMode::Auto),
    ] {
        let scratch = Scratch::new();
        let daemon = with_mode(&scratch, before);
        let started = Instant::now();
        let ran = scratch.run(&["away", asked, "--for", "1s"]).exits(0);
        assert!(started.elapsed() >= Duration::from_secs(1));
        assert!(ran.stdout.trim_end().ends_with(" again."), "{}", ran.stdout);
        assert_eq!(modes(&daemon)[1..], [after]);
    }
    let scratch = Scratch::new();
    let daemon = with_mode(&scratch, AwayMode::Auto);
    scratch.run(&["away", "auto", "--for", "1h"]).exits(1);
    assert!(modes(&daemon).is_empty());
}

#[test]
fn away_for_a_time_goes_back_early_when_interrupted() {
    use rustix::process::{kill_process, Pid, Signal};
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        let scratch = Scratch::new();
        let daemon = with_mode(&scratch, AwayMode::Auto);
        let child = scratch
            .latch(&["away", "on", "--for", "1h"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while modes(&daemon).is_empty() {
            assert!(started.elapsed() < Duration::from_secs(10), "the mode was never set");
            std::thread::sleep(Duration::from_millis(5));
        }
        kill_process(Pid::from_child(&child), signal).unwrap();
        let ran = common::Ran::from(child.wait_with_output().unwrap()).exits(0);
        assert!(ran.stdout.ends_with("Away mode is auto again.\n"), "{}", ran.stdout);
        assert_eq!(modes(&daemon), [AwayMode::On, AwayMode::Auto]);
    }
}

#[test]
fn away_for_a_time_respects_a_later_choice() {
    let scratch = Scratch::new();
    let mut current = AwayMode::Auto;
    let mut statuses = 0;
    let daemon = FakeDaemon::start(&scratch, move |operation| match operation {
        Operation::Away { mode } => {
            current = *mode;
            None
        }
        Operation::Status => {
            statuses += 1;
            if statuses == 2 {
                current = AwayMode::Off; // set from somewhere else
            }
            let mut now = status(vec![], vec![]);
            now.away_mode = current;
            Some(Reply::Send(Outcome::Status { status: Box::new(now) }))
        }
        _ => None,
    });
    let ran = scratch.run(&["away", "on", "--for", "1s"]).exits(0);
    assert!(ran.stdout.contains("left as it is"), "{}", ran.stdout);
    assert_eq!(modes(&daemon), [AwayMode::On]);
}
