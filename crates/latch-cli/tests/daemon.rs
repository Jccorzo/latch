//! Every command that talks to the daemon, against a stand-in.
#![cfg(unix)]

mod common;

use std::time::{Duration, Instant};

use common::{device, error, pending, status, FakeDaemon, Reply, Scratch};
use latch_proto::local::{AwayMode, DaemonStatus, DeviceSummary, LocalErrorCode, Operation, Outcome};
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
Away mode    auto (you are taken to be at this computer, so only a session without prompts asks the phone)
Devices      1 paired
  dev_1  Test phone  ios  paired 2027-01-14
Agents       none was heard of lately
Pending      1 waiting for a decision
  evt_1  HIGH  claude-code  Bash: pnpm prisma migrate deploy  (expires in 30m 29s)
Decide with `latch approve <event>` or `latch deny <event>`.
Quota        not reported by the relay yet
"
        .replace("30m 29s", &expiry(&ran.stdout))
    );
}

#[test]
fn status_shows_what_the_daemon_reports_about_its_troubles() {
    use latch_proto::local::{AwayReason, QuotaStatus, RelayDisconnectReason, RelayProblem};
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let scratch = Scratch::new();
    let mut event = pending("evt_1", "git push");
    event.repository = Some("orders-api".into());
    event.cwd = Some("/src/orders-api".into());
    let mut troubled = status(vec![], vec![event]);
    troubled.relay_connected = false;
    troubled.relay_disconnect_reason = Some(RelayDisconnectReason::LoginRefused);
    troubled.relay_disconnected_since_unix_ms = Some(now - 3 * 3_600_000 - 5_000);
    troubled.relay_problems = vec![RelayProblem::BacklogUnfinished, RelayProblem::ClockDiffers];
    troubled.away_mode = AwayMode::On;
    troubled.away = true;
    troubled.away_reason = AwayReason::ManualOn;
    troubled.away_until_unix_ms = Some(now + 2 * 3_600_000 + 30_000);
    troubled.quota = Some(QuotaStatus { used: 1000, limit: Some(1000), resets_at_unix_ms: now + 86_400_000 + 30_000 });
    let problem = "config.toml, line 3, column 1: unknown key. Until this is fixed, every action that a deny rule does not deny is asked about";
    troubled.config_problem = Some(problem.into());
    let _daemon = with_status(&scratch, troubled.clone());
    let text = scratch.run(&["status"]).exits(0).stdout;
    for line in [
        "Relay        https://relay.example (not connected: the relay refused the login, for 3h)",
        "             the relay does not send everything it announced. A stop from a phone may be missing, so approvals from phones are refused. Approve here, with `latch approve`",
        "             the relay's clock and this computer's are more than five minutes apart, so requests and answers can count as too old. Check the time of this computer",
        "Away mode    on (requests go to the phone, back to auto in 2h)",
        "Config       config.toml, line 3, column 1: unknown key. Until this is fixed, every action that a deny rule does not deny is asked about",
        "Quota        1000 of 1000 pushes used, starts again in 1d",
    ] {
        assert!(text.lines().any(|l| l == line), "{line:?} is not in:\n{text}");
    }
    assert!(text.contains("  claude-code in orders-api  Bash: git push  "), "{text}");

    // Without a repository name the working directory says where.
    let scratch = Scratch::new();
    let mut event = pending("evt_1", "git push");
    event.cwd = Some("/src/orders-api".into());
    let mut idle = status(vec![], vec![event]);
    idle.away = true;
    idle.away_reason = AwayReason::Idle;
    idle.quota = Some(QuotaStatus { used: 7, limit: None, resets_at_unix_ms: now + 1000 });
    let _daemon = with_status(&scratch, idle);
    let text = scratch.run(&["status"]).exits(0).stdout;
    // The daemon looks at the keyboard only when it is set to. `status`
    // cannot tell, so it does not say that the keyboard is idle.
    assert!(text.contains("Away mode    auto (you are taken to be away, so requests go to the phone)\n"), "{text}");
    assert!(!text.contains("idle") && !text.contains("keyboard"), "{text}");
    assert!(text.contains("  claude-code in /src/orders-api  Bash: git push  "), "{text}");
    assert!(text.contains("Quota        7 pushes used, no limit\n"), "{text}");
}

#[test]
fn status_says_how_the_agents_are_and_which_are_not_followed() {
    use latch_proto::card::{CardQuestion, CardState, CardWork};
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let before = now - 3 * 3_600_000 - 5_000;
    let (running_count, work_began_at_unix_ms) = (2, before);
    let waiting = CardWork::WaitingForYou {
        pending_count: 1,
        first_expires_at_unix_ms: now + 60_000,
        running_count,
        work_began_at_unix_ms,
        question: CardQuestion::NotHere,
    };
    for (work, line) in [
        (waiting, "2 at work, for 3h, and a request waits for a decision"),
        (
            CardWork::Blocked { running_count, work_began_at_unix_ms },
            "2 at work, for 3h, and one asked something on this computer",
        ),
        (CardWork::Running { running_count, work_began_at_unix_ms }, "2 at work, for 3h"),
        (CardWork::Unknown { since_unix_ms: before, work_began_at_unix_ms: None }, "not known since 3h ago"),
        (CardWork::Done { since_unix_ms: before }, "none at work, the last stopped 3h ago"),
    ] {
        let scratch = Scratch::new();
        let mut told = status(vec![], vec![]);
        told.agents = Some(CardState { said_at_unix_ms: now, work });
        let _daemon = with_status(&scratch, told);
        let text = scratch.run(&["status"]).exits(0).stdout;
        let line = format!("Agents       {line}");
        assert!(text.lines().any(|l| l == line), "{line:?} is not in:\n{text}");
        assert!(!text.contains("Not followed"), "{text}");
    }

    // Each reason names what to do.
    let mut told = status(vec![], vec![]);
    told.not_followed = vec!["claude-code".into(), "codex".into()];
    told.devices = vec![latch_proto::local::DeviceSummary { card_needs_pairing: true, ..device() }];
    for (version, words) in [
        ("2.1.358", "some of Latch's hooks are missing. Run `latch init`, then restart its sessions"),
        ("2.1.334", "only version 2.1.335 and later report every end. Update it, then run `latch init`"),
        ("", "its version is not known, because `claude --version` gave no answer"),
    ] {
        let scratch = Scratch::new();
        scratch.write("bin/claude", &format!("#!/bin/sh\necho '{version}'\n"));
        scratch.chmod("bin/claude", 0o755);
        let _daemon = with_status(&scratch, told.clone());
        let text = scratch.run(&["status"]).exits(0).stdout;
        assert!(text.contains(&format!("Not followed claude-code: {words}\n")), "{text}");
        assert!(text.contains("Not followed codex: Latch does not hear of every end of its runs"), "{text}");
        assert!(text.contains("pair it again with `latch pair`"), "{text}");
        if version == "2.1.358" {
            scratch.run(&["init", "--yes"]).exits(0);
            let text = scratch.run(&["status"]).exits(0).stdout;
            assert!(text.contains("Not followed claude-code: a session is older than the daemon"), "{text}");
        }
    }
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
    empty.away_reason = latch_proto::local::AwayReason::ManualOff;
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

/// Without a relay nothing is "not reported yet", and the network is not
/// what to check.
#[test]
fn a_daemon_without_a_relay_is_shown_as_that() {
    use latch_proto::local::{AwayReason, RelayDisconnectReason};
    let scratch = Scratch::new();
    let mut alone = status(vec![], vec![]);
    alone.relay = String::new();
    alone.relay_connected = false;
    alone.relay_disconnect_reason = Some(RelayDisconnectReason::NotConfigured);
    alone.away = true;
    alone.away_reason = AwayReason::Headless;
    let _daemon = FakeDaemon::start(&scratch, move |operation| match operation {
        Operation::Status => Some(Reply::Send(Outcome::Status { status: Box::new(alone.clone()) })),
        Operation::PairStart { .. } => error(LocalErrorCode::RelayUnavailable, "no relay is configured"),
        _ => None,
    });
    let text = scratch.run(&["status"]).exits(0).stdout;
    for line in [
        "Relay        none set: nothing goes to a phone. Set `relay` in daemon.toml, or start `latchd --relay URL`",
        "Away mode    auto (latchd runs with --headless, so requests go to the phone)",
        "Quota        none: no relay is set",
    ] {
        assert!(text.lines().any(|l| l == line), "{line:?} is not in:\n{text}");
    }
    let ran = scratch.run(&["pair"]).exits(1);
    assert!(ran.stderr.contains("no relay is configured"), "{}", ran.stderr);
    assert!(ran.stderr.contains("daemon.toml") && !ran.stderr.contains("network"), "{}", ran.stderr);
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
fn a_device_whose_session_is_broken_is_shown_as_such() {
    let scratch = Scratch::new();
    let broken = DeviceSummary { broken_since_unix_ms: Some(1_800_000_000_000), ..device() };
    let listed = broken.clone();
    let _daemon = FakeDaemon::start(&scratch, move |operation| match operation {
        Operation::DevicesList => Some(Reply::Send(Outcome::Devices { devices: vec![listed.clone()] })),
        Operation::Status => {
            Some(Reply::Send(Outcome::Status { status: Box::new(status(vec![listed.clone()], Vec::new())) }))
        }
        _ => None,
    });
    let line = "dev_1  Test phone  ios  paired 2027-01-14  BROKEN since 2027-01-15: pair this phone again with \
                `latch pair`\n";
    assert_eq!(scratch.run(&["devices"]).exits(0).stdout, line);
    assert!(scratch.run(&["status"]).exits(0).stdout.contains(line.trim_end()));
    let value = scratch.run(&["devices", "--json"]).exits(0).json();
    assert_eq!(value["devices"][0]["broken_since_unix_ms"], 1_800_000_000_000_u64);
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

/// A daemon that remembers its away mode, and ends `on` and `off` after
/// the time it is given or after eight hours.
fn with_mode(scratch: &Scratch, first: AwayMode) -> FakeDaemon {
    let mut current = status(vec![], vec![]);
    current.away_mode = first;
    FakeDaemon::start(scratch, move |operation| match operation {
        Operation::Away { mode, duration_ms } => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
            current.away_mode = *mode;
            current.away_until_unix_ms = (*mode != AwayMode::Auto).then(|| now + duration_ms.unwrap_or(8 * 3_600_000));
            None
        }
        Operation::Status => Some(Reply::Send(Outcome::Status { status: Box::new(current.clone()) })),
        _ => None,
    })
}

/// The `away` requests the daemon got: the mode and the duration.
fn modes(daemon: &FakeDaemon) -> Vec<(AwayMode, Option<u64>)> {
    daemon
        .operations()
        .into_iter()
        .filter_map(|operation| match operation {
            Operation::Away { mode, duration_ms } => Some((mode, duration_ms)),
            _ => None,
        })
        .collect()
}

#[test]
fn away_sets_the_mode() {
    let scratch = Scratch::new();
    let daemon = with_mode(&scratch, AwayMode::Auto);
    let on = scratch.run(&["away"]).exits(0).stdout;
    assert!(on.starts_with("Away mode is on:"), "{on}");
    // Without --for the daemon's own time is used, and the command says
    // what the daemon answered.
    assert!(on.contains("\nIn 7h 59m it goes back to auto.") || on.contains("\nIn 8h it goes back to auto."), "{on}");
    assert!(scratch.run(&["away", "off"]).exits(0).stdout.starts_with("Away mode is off:"));
    let auto = scratch.run(&["away", "auto"]).exits(0).stdout;
    assert!(auto.starts_with("Away mode is auto:") && auto.lines().count() == 1, "{auto}");
    // The default setting never looks at the keyboard: the text must not
    // say that an idle keyboard is what sends requests to the phone.
    assert!(auto.contains("`presence`") && !auto.contains("idle"), "{auto}");
    let help = scratch.run(&["away", "--help"]).exits(0).stdout;
    assert!(help.contains("`presence`") && !help.contains("idle"), "{help}");
    assert_eq!(modes(&daemon), [(AwayMode::On, None), (AwayMode::Off, None), (AwayMode::Auto, None)]);
}

/// The daemon ends the mode, so the command does not stay running.
#[test]
fn away_for_a_time_tells_the_daemon_and_returns() {
    let scratch = Scratch::new();
    let daemon = with_mode(&scratch, AwayMode::Auto);
    let started = Instant::now();
    let ran = scratch.run(&["away", "on", "--for", "1h30m"]).exits(0);
    assert!(started.elapsed() < Duration::from_secs(30), "the command waited");
    assert_eq!(
        ran.stdout,
        "Away mode is on: every request that needs a decision goes to the phone.\n\
         In 1h 30m it goes back to auto. `latch away auto` goes back now.\n"
    );
    scratch.run(&["away", "off", "--for", "45s"]).exits(0);
    assert_eq!(modes(&daemon), [(AwayMode::On, Some(5_400_000)), (AwayMode::Off, Some(45_000))]);

    // `auto` has no end to set.
    let scratch = Scratch::new();
    let daemon = with_mode(&scratch, AwayMode::On);
    let ran = scratch.run(&["away", "auto", "--for", "1h"]).exits(1);
    assert!(ran.stderr.contains("--for has no meaning"), "{}", ran.stderr);
    assert!(modes(&daemon).is_empty());
}

#[test]
fn log_shows_the_decision_record_without_a_daemon() {
    let scratch = Scratch::new();
    // No record yet, and no daemon either.
    let ran = scratch.run(&["log"]).exits(0);
    assert!(ran.stdout.starts_with("No decisions are recorded in "), "{}", ran.stdout);
    assert_eq!(scratch.run(&["log", "--json"]).exits(0).stdout, "");

    let line = |t: u64, verdict: &str, tool: &str| json!({"v": 1, "t": t, "verdict": verdict, "decided_by": "policy", "how": "policy", "tool": tool, "waited_ms": 3});
    let lines = [line(1_798_020_902_118, "allow", "Read"), line(1_798_020_903_118, "deny", "Bash")];
    scratch.write("latch/decisions/decisions-1798020903000.jsonl", &format!("{}\n", lines[0]));
    scratch.write("latch/decisions/decisions.jsonl", &format!("{}\nsomething else\n", lines[1]));
    let ran = scratch.run(&["log"]).exits(0);
    assert_eq!(
        ran.stdout,
        "2026-12-23 10:15:02Z  allow  policy  Read\n\
         2026-12-23 10:15:03Z  deny   policy  Bash\n\
         1 lines are not records and are not shown.\n"
    );
    assert_eq!(scratch.run(&["log", "-n", "1", "--json"]).exits(0).stdout, format!("{}\n", lines[1]));
    assert_eq!(scratch.run(&["log", "--all", "--json"]).exits(0).stdout, format!("{}\n{}\n", lines[0], lines[1]));
    scratch.run(&["log", "--all", "-n", "3"]).exits(2);
}
