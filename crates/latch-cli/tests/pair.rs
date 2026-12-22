//! `latch pair` against a stand-in for the daemon.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;

use common::{device, error, FakeDaemon, Ran, Reply, Scratch};
use latch_proto::local::{LocalErrorCode, Operation, Outcome};
use serde_json::json;

/// As long as a real link, with a made-up secret.
fn link() -> String {
    format!(
        "latch://pair?v=0&r=https%3A%2F%2Frelay.example&s=slot_1&w=wks_1&n=Laptop&k={}&p={}&i={}",
        "k".repeat(43),
        "p".repeat(43),
        "i".repeat(43)
    )
}

fn in_five_minutes() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 + 300_000
}

/// The daemon's side of a pairing in which a phone answers with `386062`.
fn answering(operation: &Operation) -> Option<Reply> {
    Some(Reply::Send(match operation {
        Operation::PairStart { .. } => {
            Outcome::PairStarted { slot_id: "slot_1".into(), app_url: link(), expires_at_unix_ms: in_five_minutes() }
        }
        Operation::PairWait { slot_id } => Outcome::PairCode {
            slot_id: slot_id.clone(),
            code: "386062".into(),
            device_label: "Test phone".into(),
            platform: latch_proto::pairing::DevicePlatform::Ios,
            replaces: None,
        },
        Operation::PairConfirm { accept: true, .. } => Outcome::PairDone { device: device(), replaced_device_id: None },
        _ => return None,
    }))
}

/// Checks that the daemon was asked for a whole pairing on one connection,
/// ending in `accept`.
#[track_caller]
fn assert_pairing(daemon: &FakeDaemon, accept: bool) {
    let slot_id = || "slot_1".to_owned();
    assert_eq!(
        daemon.with_connections(),
        [
            (1, Operation::PairStart { referrer: None }),
            (1, Operation::PairWait { slot_id: slot_id() }),
            (1, Operation::PairConfirm { slot_id: slot_id(), accept }),
        ]
    );
}

#[test]
fn a_confirmed_phone_is_paired() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch, answering);
    let ran = scratch.run_with_input(&["pair"], "y\n").exits(0);
    assert_eq!(
        ran.stdout,
        format!(
            "\
Open this link on the phone:
{}

The link works once and expires in 5m. It holds a secret: do not share it.
Waiting for the phone. Press Ctrl-C to stop.

A phone answered. It calls itself \"Test phone\" (platform: ios).
Code: 386 062
Does the phone show the same code? [y/n] Paired \"Test phone\" (ios), dev_1.
",
            link()
        )
    );
    assert_eq!(ran.stderr, "");
    assert_pairing(&daemon, true);
}

#[test]
fn anything_but_a_clear_yes_pairs_nothing() {
    for (input, message) in [("n\n", "did not confirm"), ("", "no answer"), ("\nmaybe\n386062\ny\n", "did not confirm")]
    {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::start(&scratch, answering);
        let ran = scratch.run_with_input(&["pair"], input).exits(1);
        assert!(ran.stderr.contains(message) && ran.stderr.contains("no device was paired"), "{ran:?}");
        assert!(!ran.stderr.contains("latch://"), "the link is a secret");
        assert_pairing(&daemon, false);
    }
}

#[test]
fn a_script_pairs_with_the_expected_code() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch, answering);
    let ran = scratch.run(&["pair", "--json", "--accept-code", "386062"]).exits(0);
    let mut lines = ran.json_lines();
    assert!(lines[0]["expires_at_unix_ms"].take().is_u64());
    assert_eq!(
        lines,
        [
            json!({ "event": "started", "slot_id": "slot_1", "app_url": link(), "expires_at_unix_ms": null }),
            json!({ "event": "code", "code": "386062", "device_label": "Test phone", "platform": "ios" }),
            json!({ "event": "paired", "device": device() }),
        ]
    );
    assert_pairing(&daemon, true);
}

#[test]
fn another_code_is_rejected() {
    for json in [true, false] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::start(&scratch, answering);
        let mut args = vec!["pair", "--accept-code", "386063"];
        if json {
            args.push("--json");
        }
        let ran = scratch.run_with_input(&args, "y\n").exits(1);
        if json {
            assert_eq!(ran.json_lines().last().unwrap()["error"]["code"], "code_mismatch");
        } else {
            assert!(ran.stderr.contains("the code is not the expected one"), "{ran:?}");
        }
        assert_pairing(&daemon, false);
    }
}

#[test]
fn a_script_can_give_the_code_after_the_phone_answered() {
    for (reply, code) in [("386 062\n", 0), ("111111\n", 1), ("", 1)] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::start(&scratch, answering);
        let mut child = scratch
            .latch(&["pair", "--json", "--accept-code", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("\"event\":\"code\"") {
            line.clear();
            assert!(stdout.read_line(&mut line).unwrap() > 0, "the program ended early");
        }
        child.stdin.take().unwrap().write_all(reply.as_bytes()).unwrap();
        stdout.read_to_string(&mut line).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(code), "{reply:?}: {line}");
        assert_pairing(&daemon, code == 0);
    }
}

#[test]
fn a_code_that_cannot_be_right_uses_up_no_slot() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch, answering);
    scratch.run(&["pair", "--accept-code", "12345"]).exits(1);
    assert!(daemon.operations().is_empty());
}

#[test]
fn problems_during_a_pairing_are_explained() {
    // Which request fails, with what, and what the user is told.
    let cases = [
        ("start", LocalErrorCode::RelayUnavailable, "Check the network connection"),
        ("wait", LocalErrorCode::Expired, "the pairing link expired"),
        ("confirm", LocalErrorCode::Expired, "the pairing link expired"),
        ("confirm", LocalErrorCode::Internal, "Run `latch doctor`"),
    ];
    for (step, code, message) in cases {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch, move |operation| {
            let now = match operation {
                Operation::PairStart { .. } => "start",
                Operation::PairWait { .. } => "wait",
                Operation::PairConfirm { .. } => "confirm",
                _ => "",
            };
            if now == step {
                error(code, "it failed")
            } else {
                answering(operation)
            }
        });
        let ran = scratch.run_with_input(&["pair"], "y\n").exits(1);
        assert!(ran.stderr.contains(message), "{step} {code:?}: {ran:?}");
        assert!(!ran.stdout.contains("Paired"), "{ran:?}");
    }
}

/// A pseudo-terminal of the given size: this side, and the program's side.
fn terminal(columns: u16, rows: u16) -> (std::fs::File, std::os::fd::OwnedFd) {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = rustix::fs::open(name, OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap();
    let size = rustix::termios::Winsize { ws_row: rows, ws_col: columns, ws_xpixel: 0, ws_ypixel: 0 };
    rustix::termios::tcsetwinsize(&terminal, size).unwrap();
    (master.into(), terminal)
}

/// Runs `latch pair` on a terminal of the given size and gives what it wrote.
/// Its standard input is empty, so it ends by rejecting the phone.
fn on_a_terminal(columns: u16, rows: u16, no_color: bool) -> String {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch, answering);
    let (mut master, terminal) = terminal(columns, rows);
    let mut command = scratch.latch(&["pair"]);
    command.stdin(Stdio::null()).stdout(terminal).stderr(Stdio::piped());
    if no_color {
        command.env("NO_COLOR", "1");
    }
    let child = command.spawn().unwrap();
    drop(command); // closes this process's copy of the terminal
    let reader = std::thread::spawn(move || {
        let mut text = Vec::new();
        // Linux ends with an error when the other side is closed.
        let _ = master.read_to_end(&mut text);
        String::from_utf8(text).unwrap()
    });
    Ran::from(child.wait_with_output().unwrap()).exits(1);
    reader.join().unwrap()
}

#[test]
fn a_key_pressed_before_the_code_is_shown_does_not_confirm_it() {
    let scratch = Scratch::new();
    let (master, terminal) = terminal(80, 60);
    let mut keyboard = master.try_clone().unwrap();
    let daemon = FakeDaemon::start(&scratch, move |operation| {
        if matches!(operation, Operation::PairWait { .. }) {
            keyboard.write_all(b"y\n").unwrap();
        }
        answering(operation)
    });
    let mut child = scratch.latch(&["pair"]).stdin(terminal).stdout(Stdio::piped()).spawn().unwrap();
    let mut text = Vec::new();
    let mut stdout = child.stdout.take().unwrap();
    let mut byte = [0];
    while !text.ends_with(b"[y/n] ") {
        assert_eq!(stdout.read(&mut byte).unwrap(), 1, "the program ended early");
        text.push(byte[0]);
    }
    (&master).write_all(b"n\n").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(1));
    assert_pairing(&daemon, false);
}

#[test]
fn a_terminal_gets_a_qr_code_and_the_link() {
    let text = on_a_terminal(120, 60, false);
    assert!(text.contains("Scan this code"), "{text}");
    assert!(text.contains("\x1b[97;40m█████"), "{text}");
    assert!(text.contains(&link()), "{text}");
    assert!(!text.contains("cut off"), "{text}");
    assert!(on_a_terminal(120, 20, false).contains("If the top is cut off"));
}

#[test]
fn no_color_draws_the_code_without_colour() {
    let text = on_a_terminal(120, 60, true);
    assert!(text.contains("█████") && !text.contains('\x1b'), "{text}");
}

#[test]
fn a_narrow_terminal_gets_only_the_link() {
    let text = on_a_terminal(40, 60, false);
    assert!(text.contains("too narrow for the QR code"), "{text}");
    assert!(text.contains(&link()), "{text}");
    assert!(!text.contains('█'), "{text}");
}
