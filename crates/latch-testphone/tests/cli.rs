//! The binary, run as a developer or a CI job would run it.

mod common;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::{approval, Workstation};
use latch_crypto::decision::DecisionError;
use latch_proto::decision::DecisionKind;
use latch_proto::event::RiskLevel;

fn command(state: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_latch-testphone"));
    command.args(args).arg("--state").arg(state);
    command
}

fn ok(state: &Path, args: &[&str]) -> String {
    let Output { status, stdout, stderr } = command(state, args).output().unwrap();
    assert!(status.success(), "{args:?}: {}", String::from_utf8_lossy(&stderr));
    String::from_utf8(stdout).unwrap()
}

#[test]
fn pair_list_decide_and_auto() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("phone");
    let mut wks = Workstation::start();
    let link = wks.offer.link().to_app_url();

    let mut pairing = command(&state, &["pair", &link, "--timeout", "30"]).stdout(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(pairing.stdout.take().unwrap()).lines();
    let code = lines.next().unwrap().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !wks.has_answer() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    wks.read_handshake();
    assert_eq!(code, format!("code: {}", wks.peer.as_ref().unwrap().code));
    assert!(pairing.try_wait().unwrap().is_none(), "pair must wait for the workstation");
    wks.accept();
    assert!(pairing.wait().unwrap().success());

    let event = approval("terraform apply\u{1b}[2K", RiskLevel::High);
    wks.send(&event);
    let json: serde_json::Value = serde_json::from_str(&ok(&state, &["events", "--wait", "20", "--json"])).unwrap();
    assert_eq!(json["pending"][0]["event"], serde_json::to_value(&event).unwrap());
    let text = ok(&state, &["events"]);
    assert!(text.contains(&event.event_id) && text.contains("terraform apply\\u{1b}[2K"), "{text}");

    ok(&state, &["approve", &event.event_id]);
    ok(&state, &["approve", &event.event_id, "--presence", "biometric"]);
    ok(&state, &["steer", &event.event_id, "Run plan first."]);
    let decisions = wks.decisions();
    let results: Vec<_> = decisions.iter().map(|d| (d.decision.decision, wks.check(&event, d))).collect();
    assert_eq!(
        results,
        [
            (DecisionKind::Approve, Err(DecisionError::PresenceRequired)),
            (DecisionKind::Approve, Ok(())),
            (DecisionKind::Steer, Ok(())),
        ]
    );
    assert_eq!(decisions[2].decision.steer_text.as_deref(), Some("Run plan first."));

    let scripted = approval("rm -rf build", RiskLevel::Medium);
    wks.send(&scripted);
    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"command_contains": "rm -rf", "action": "deny"}]"#).unwrap();
    let args = ["auto", "--policy", "script", script.to_str().unwrap(), "--max-events", "1", "--idle-timeout", "20"];
    let out = ok(&state, &args);
    assert!(out.contains("answered 1, unanswered 0"), "{out}");
    let decisions = wks.decisions();
    assert_eq!(decisions[0].decision.decision, DecisionKind::Deny);
    assert_eq!(wks.check(&scripted, &decisions[0]), Ok(()));

    let missing = command(&state, &["approve", "evt_missing"]).output().unwrap();
    assert!(!missing.status.success());
}

#[test]
fn pair_reports_a_slot_nobody_accepts() {
    let dir = tempfile::tempdir().unwrap();
    let wks = Workstation::start();
    let link = wks.offer.link().to_app_url();
    let out = command(dir.path(), &["pair", &link, "--timeout", "1"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("did not accept the pairing in time"));
}
