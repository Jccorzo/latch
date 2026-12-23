//! `latch pair`: show the link, compare the codes, store the phone.
//!
//! The link holds a secret. It is printed here and nowhere else, and never
//! put in an error or a log.

use std::time::Duration;

use latch_proto::local::{DeviceSummary, Operation, Outcome};
use serde_json::json;

use crate::daemon::{unexpected, until, Daemon, LOCAL_WAIT, RELAY_WAIT};
use crate::duration;
use crate::qr;
use crate::ui::{read_line, safe, safe_short, window_size, wire_name, Answer, Failure, Line, Tone, Ui};

/// The longest a pairing is waited for, whatever expiry the daemon gives.
const MAX_WAIT: Duration = Duration::from_secs(15 * 60);

/// Kept past the expiry, so the daemon's own "expired" arrives first.
const MARGIN: Duration = Duration::from_secs(3);

pub fn run(ui: &Ui, json: bool, accept_code: Option<String>) -> Result<(), Failure> {
    // Check before a slot is used up. `-` is read later.
    if let Some(code) = accept_code.as_deref().filter(|code| *code != "-") {
        if normal_code(code).is_none() {
            return Err(Failure::new("bad_code", "the code given with --accept-code is not six digits"));
        }
    }
    // One connection for all three steps: the daemon ties a pairing to it.
    let mut daemon = Daemon::connect()?;
    pair_on(ui, &mut daemon, json, accept_code)
}

pub fn pair_on(ui: &Ui, daemon: &mut Daemon, json: bool, accept_code: Option<String>) -> Result<(), Failure> {
    let (slot_id, link, expires_at) = match daemon.call(Operation::PairStart { referrer: None }, RELAY_WAIT)? {
        Outcome::PairStarted { slot_id, app_url, expires_at_unix_ms } => (slot_id, app_url, expires_at_unix_ms),
        _ => return Err(unexpected("the start of a pairing")),
    };
    if json {
        ui.json(&json!({
            "event": "started", "slot_id": slot_id, "app_url": link, "expires_at_unix_ms": expires_at
        }));
    } else {
        show_link(ui, &link, until(expires_at));
    }

    let wait = until(expires_at).min(MAX_WAIT) + MARGIN;
    let expired = || Failure::new("expired", "the pairing link expired").hint("Run `latch pair` again.");
    let (code, label, platform, replaces) = match daemon.call(Operation::PairWait { slot_id: slot_id.clone() }, wait) {
        Ok(Outcome::PairCode { code, device_label, platform, replaces, .. }) => {
            (code, device_label, wire_name(&platform), replaces)
        }
        Ok(_) => return Err(unexpected("the wait for a phone")),
        Err(failure) if failure.code == "expired" || failure.code == "daemon_timeout" => return Err(expired()),
        Err(failure) => return Err(failure),
    };
    if json {
        let mut line = json!({ "event": "code", "code": code, "device_label": label, "platform": platform });
        if let Some(earlier) = &replaces {
            line["replaces_device_id"] = json!(earlier.device_id);
        }
        ui.json(&line);
    } else {
        ui.line("");
        ui.line(format!("A phone answered. It calls itself \"{}\" (platform: {platform}).", safe_short(&label, 80)));
        if let Some(earlier) = &replaces {
            // The phone says it was paired here before. Confirming removes
            // that earlier device.
            ui.line(format!(
                "It says it replaces \"{}\" ({}). If you confirm, that device is removed.",
                safe_short(&earlier.label, 80),
                safe_short(&earlier.device_id, 64)
            ));
        }
        ui.line(format!("Code: {}", ui.paint(Tone::Strong, &spaced(&code))));
    }

    let left = until(expires_at).min(MAX_WAIT) + MARGIN;
    let refusal = match &accept_code {
        Some(expected) => check_code(expected, &code, left),
        None => match ui.ask("Does the phone show the same code?", Some(left)) {
            Answer::Yes => None,
            Answer::No => Some(
                Failure::new("rejected", "you did not confirm the code; no device was paired")
                    .hint("If the codes were different, somebody else may have used the link. Run `latch pair` again."),
            ),
            Answer::NoInput => Some(
                Failure::new("rejected", "there was no answer to the question; no device was paired")
                    .hint("Run `latch pair` in a terminal, or see --accept-code in `latch pair --help`."),
            ),
            Answer::TimedOut => Some(expired()),
        },
    };
    if let Some(failure) = refusal {
        // Nothing was accepted, so nothing is stored whatever comes back.
        let _ = daemon.call(Operation::PairConfirm { slot_id, accept: false }, LOCAL_WAIT);
        return Err(failure);
    }

    match daemon.call(Operation::PairConfirm { slot_id, accept: true }, RELAY_WAIT) {
        Ok(Outcome::PairDone { device, replaced_device_id }) => {
            done(ui, json, &device, replaced_device_id.as_deref());
            Ok(())
        }
        Ok(_) => Err(unexpected("the end of a pairing")),
        Err(failure) if failure.code == "expired" => Err(expired()),
        Err(failure) if matches!(failure.code.as_str(), "daemon_timeout" | "connection_lost" | "bad_reply") => {
            Err(failure.hint("The phone may or may not be paired now. Check with `latch devices`."))
        }
        Err(failure) => Err(failure),
    }
}

fn done(ui: &Ui, json: bool, device: &DeviceSummary, replaced: Option<&str>) {
    if json {
        let mut line = json!({ "event": "paired", "device": device });
        if let Some(replaced) = replaced {
            line["replaced_device_id"] = json!(replaced);
        }
        ui.json(&line);
    } else {
        ui.line(format!(
            "{} \"{}\" ({}), {}.",
            ui.paint(Tone::Good, "Paired"),
            safe_short(&device.label, 80),
            wire_name(&device.platform),
            safe(&device.device_id)
        ));
        if let Some(replaced) = replaced {
            ui.line(format!("The earlier device {} was removed.", safe_short(replaced, 64)));
        }
    }
}

fn show_link(ui: &Ui, link: &str, left: Duration) {
    if ui.terminal {
        let window = window_size();
        match qr::draw(link, ui.color) {
            Some(code) if window.is_none_or(|(columns, _)| columns >= code.width) => {
                ui.line("Scan this code with the Latch app on your phone:");
                ui.line("");
                for line in &code.lines {
                    ui.line(line);
                }
                ui.line("");
                if window.is_some_and(|(_, rows)| rows < code.lines.len()) {
                    ui.line(format!(
                        "If the top is cut off, make this window at least {} lines tall or the text smaller.",
                        code.lines.len()
                    ));
                }
                ui.line("Or open this link on the phone:");
            }
            Some(code) => ui.line(format!(
                "This window is too narrow for the QR code, which needs {} columns. Open this link on the phone:",
                code.width
            )),
            None => ui.line("Open this link on the phone:"),
        }
    } else {
        ui.line("Open this link on the phone:");
    }
    ui.line(safe(link));
    ui.line("");
    ui.line(format!(
        "The link works once and expires in {}. It holds a secret: do not share it.",
        duration::format(rounded(left))
    ));
    ui.line("Waiting for the phone. Press Ctrl-C to stop.");
}

/// To the nearest second, so a fresh link says "5m" and not "4m 59s".
fn rounded(duration: Duration) -> Duration {
    Duration::from_secs((duration.as_millis() as u64 + 500) / 1000)
}

/// Compares the code with the expected one. `-` reads the expected one now,
/// when the script has had the chance to get it from the phone.
fn check_code(expected: &str, code: &str, limit: Duration) -> Option<Failure> {
    let expected = if expected == "-" {
        match read_line(Some(limit)) {
            Line::Text(line) => line,
            Line::End | Line::TimedOut => String::new(),
        }
    } else {
        expected.to_owned()
    };
    match (normal_code(&expected), normal_code(code)) {
        (Some(expected), Some(code)) if expected == code => None,
        _ => Some(
            Failure::new("code_mismatch", "the code is not the expected one; no device was paired")
                .hint("Somebody else may have used the link. Run `latch pair` again."),
        ),
    }
}

/// Six digits, with the spaces and dashes people add between them left out.
fn normal_code(text: &str) -> Option<String> {
    let digits: String = text.trim().chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// `386062` as `386 062`.
fn spaced(code: &str) -> String {
    match normal_code(code) {
        Some(code) => format!("{} {}", &code[..3], &code[3..]),
        None => safe_short(code, 20),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_compared_as_six_digits() {
        assert_eq!(normal_code("386062").as_deref(), Some("386062"));
        assert_eq!(normal_code(" 386 062\n").as_deref(), Some("386062"));
        assert_eq!(normal_code("012-345").as_deref(), Some("012345"));
        for bad in ["", "12345", "1234567", "12345a", "３８６０６２"] {
            assert_eq!(normal_code(bad), None, "{bad}");
        }
        assert!(check_code("386 062", "386062", MARGIN).is_none());
        assert!(check_code("386063", "386062", MARGIN).is_some());
        // Two unreadable codes are not a match.
        assert!(check_code("", "", MARGIN).is_some());
    }
}
