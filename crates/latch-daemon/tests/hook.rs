//! The Claude Code hook against a running daemon: what Claude Code would
//! read from the hook's standard output after the user answered on the
//! phone.

#![cfg(unix)]

mod common;

use std::io::Cursor;
use std::path::Path;
use std::time::Duration;

use common::{World, STEP};
use latch_adapters::claude::{run_hook, HookEnv};
use latch_proto::decision::{DecisionKind, UserPresence};
use latch_proto::event::{EventType, RiskLevel};
use latch_testphone::DecideOptions;
use serde_json::json;

/// A hook input recorded for the adapter's own tests.
fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../latch-adapters/tests/fixtures/claude").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Runs the hook as Claude Code would, and returns what it printed.
fn spawn_hook(home: &Path, input: Vec<u8>, gate_deadline: Duration) -> tokio::task::JoinHandle<(i32, String)> {
    let mut env = HookEnv::for_home(home);
    env.gate_deadline = gate_deadline;
    tokio::task::spawn_blocking(move || {
        let mut printed = Vec::new();
        let code = run_hook(Cursor::new(input), &mut printed, &env);
        (code, String::from_utf8(printed).unwrap())
    })
}

async fn finished(hook: tokio::task::JoinHandle<(i32, String)>) -> serde_json::Value {
    let (code, printed) = tokio::time::timeout(STEP, hook).await.expect("the hook ends in time").unwrap();
    assert_eq!(code, 0);
    assert!(printed.ends_with('\n'), "{printed:?}");
    serde_json::from_str(&printed).unwrap_or_else(|e| panic!("{e}: {printed:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pre_tool_use_hook_prints_what_the_phone_decided() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    // Approved on the phone.
    let hook = spawn_hook(world.home.path(), fixture("pre_tool_use_bash.json"), Duration::from_secs(30));
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::ApprovalRequest);
    let action = event.action.as_ref().unwrap();
    assert_eq!(action.tool, "Bash");
    assert_eq!(action.command.as_deref(), Some("npm run db:migrate -- --env production"));
    assert_eq!(action.cwd.as_deref(), Some("/home/dev/src/orders-api"));
    assert_eq!(action.args.as_ref().unwrap().to_value()["description"], "Apply pending database migrations");
    // A migration against production: an approval needs the biometric check.
    assert!(action.risk_level >= RiskLevel::High, "{:?}", action.risk_level);
    let agent = event.agent.as_ref().unwrap();
    assert_eq!(agent.session_id, "0b7f6c1e-3a52-4d0e-9f1b-6f2f4c8a9d10");
    assert!(!agent.bypass_mode);
    let biometric = DecideOptions { presence: UserPresence::Biometric, ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::Approve, biometric).await.unwrap();
    assert_eq!(
        finished(hook).await,
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "permissionDecisionReason": "Latch: allowed (decided by: phone)",
            }
        })
    );

    // Steered on the phone: Claude Code is told why, in the user's words.
    let hook = spawn_hook(world.home.path(), fixture("pre_tool_use_bash.json"), Duration::from_secs(30));
    let event = phone.next_event().await;
    let steer = DecideOptions { steer_text: Some("Run it against staging first.".into()), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::Steer, steer).await.unwrap();
    let printed = finished(hook).await;
    assert_eq!(printed["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(
        printed["hookSpecificOutput"]["permissionDecisionReason"],
        "User feedback via Latch: Run it against staging first."
    );

    // Nobody answers: the hook prints nothing, and Claude Code asks the
    // user itself.
    let hook = spawn_hook(world.home.path(), fixture("pre_tool_use_bash.json"), Duration::from_millis(1500));
    phone.next_event().await;
    let (code, printed) = tokio::time::timeout(STEP, hook).await.unwrap().unwrap();
    assert_eq!((code, printed.as_str()), (0, ""));

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_bypass_mode_an_unanswered_request_is_denied() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    // The recorded bypass-mode input edits a source file, which policy lets
    // through in that mode. Make it a file that needs a person.
    let mut input: serde_json::Value = serde_json::from_slice(&fixture("pre_tool_use_edit_bypass.json")).unwrap();
    assert_eq!(input["permission_mode"], "bypassPermissions");
    input["tool_input"]["file_path"] = json!("/home/dev/src/orders-api/.github/workflows/deploy.yml");
    let input = serde_json::to_vec(&input).unwrap();

    let hook = spawn_hook(world.home.path(), input.clone(), Duration::from_millis(1500));
    let event = phone.next_event().await;
    assert!(event.agent.as_ref().unwrap().bypass_mode);
    assert!(event.action.as_ref().unwrap().risk_level >= RiskLevel::High);
    let printed = finished(hook).await;
    assert_eq!(printed["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = printed["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("did not answer in time"), "{reason}");

    // Answered in time, it runs.
    let hook = spawn_hook(world.home.path(), input, Duration::from_secs(30));
    let event = phone.next_event().await;
    let biometric = DecideOptions { presence: UserPresence::Biometric, ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::Approve, biometric).await.unwrap();
    assert_eq!(finished(hook).await["hookSpecificOutput"]["permissionDecision"], "allow");

    world.stop().await;
}
