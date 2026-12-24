//! End to end: the daemon, the reference relay and the test phone, all real
//! and all in this process. Requests go through the local socket with the
//! same client the hooks use.

#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use common::{blocking, fake_secret, Conn, Gate, Proxy, World, STEP};
use latch_daemon::config::FixedPresence;
use latch_daemon::store::StoreError;
use latch_daemon::{Daemon, StartError};
use latch_proto::decision::{DecisionKind, DecisionRef, GrantScope, PatternGrant, SignedDecision, UserPresence};
use latch_proto::event::{AgentInfo, Capabilities, EventType, RiskLevel, RunSummary};
use latch_proto::local::{
    AwayMode, AwayReason, DecidedBy, GateMode, GateOutcome, LocalErrorCode, Notice, Operation, Outcome,
    RelayDisconnectReason, Verdict,
};
use latch_proto::phone::{DecisionOutcome, EndedBy, RefusalReason};
use latch_testphone::{DecideOptions, Item};
use serde_json::json;

/// Medium risk with the default policy: asks, and needs no biometric check.
const MEDIUM: &str = "npm install left-pad";
/// High risk with the default policy: an approval needs biometric presence.
const HIGH: &str = "git push origin main";
/// Low risk: allowed by policy without asking anyone.
const LOW: &str = "ls -la";

fn biometric() -> DecideOptions {
    DecideOptions { presence: UserPresence::Biometric, ..DecideOptions::default() }
}

fn verdict(outcome: &GateOutcome) -> (Verdict, DecidedBy) {
    (outcome.verdict, outcome.decided_by)
}

async fn answer(gate: tokio::task::JoinHandle<GateOutcome>) -> GateOutcome {
    tokio::time::timeout(STEP, gate).await.expect("the gate is answered in time").expect("the gate task finishes")
}

fn pushes(world: &World) -> usize {
    world.relay.log_lines().iter().filter(|line| line.contains("would push to")).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_paired_device_the_answer_is_immediate() {
    let world = World::start().await;
    let started = Instant::now();

    // Policy alone decides what it can.
    let low = answer(world.gate(Gate::bash(LOW))).await;
    assert_eq!(verdict(&low), (Verdict::Allow, DecidedBy::Policy));
    assert_eq!(low.event_id, None);

    // Nobody to ask: the harness asks the user itself.
    let medium = answer(world.gate(Gate::bash(MEDIUM))).await;
    assert_eq!(verdict(&medium), (Verdict::Ask, DecidedBy::NoDevice));
    assert_eq!(medium.reason, None);

    // Bypass mode: the harness would not ask, so the answer is deny.
    let bypass = answer(world.gate(Gate::bash(HIGH).bypass())).await;
    assert_eq!(verdict(&bypass), (Verdict::Deny, DecidedBy::NoDevice));
    assert!(bypass.reason.as_deref().unwrap().contains("no phone is paired"), "{:?}", bypass.reason);
    assert!(!bypass.stop_run);

    // In bypass mode policy asks from medium risk up, as with prompts.
    let bypass_medium = answer(world.gate(Gate::bash(MEDIUM).bypass())).await;
    assert_eq!(verdict(&bypass_medium), (Verdict::Deny, DecidedBy::NoDevice));

    assert!(started.elapsed() < Duration::from_secs(5), "nothing here waits for anyone");
    assert_eq!(pushes(&world), 0);
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_relay_the_daemon_still_answers() {
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), None)).await.unwrap();
    let socket = daemon.socket_path().to_owned();

    match common::call(&socket, Operation::Hello { client: "test".into(), local_protocol_version: 1 }).await {
        Outcome::Hello { local_protocol_version: 1, daemon_version } => assert!(!daemon_version.is_empty()),
        other => panic!("{other:?}"),
    }
    // A client of the version before is told which version this is.
    match common::call(&socket, Operation::Hello { client: "test".into(), local_protocol_version: 0 }).await {
        Outcome::Error { code: LocalErrorCode::UnsupportedVersion, message } => assert!(message.contains('1')),
        other => panic!("{other:?}"),
    }
    match common::call(&socket, Operation::Hello { client: "test".into(), local_protocol_version: 99 }).await {
        Outcome::Error { code: LocalErrorCode::UnsupportedVersion, .. } => {}
        other => panic!("{other:?}"),
    }
    match common::call(&socket, Operation::Status).await {
        Outcome::Status { status } => {
            assert_eq!(status.workstation_id, daemon.workstation_id());
            assert_eq!(status.relay, "");
            assert!(!status.relay_connected);
            assert!(status.devices.is_empty() && status.pending.is_empty());
            assert_eq!(status.away_mode, AwayMode::Auto);
        }
        other => panic!("{other:?}"),
    }
    match common::call(&socket, Operation::PairStart { referrer: None }).await {
        Outcome::Error { code: LocalErrorCode::RelayUnavailable, .. } => {}
        other => panic!("{other:?}"),
    }
    match common::call(&socket, Operation::Resolve { event_id: None, allow: true, reason: None }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(common::call(&socket, Operation::DevicesList).await, Outcome::Devices { devices: vec![] });
    match common::call(&socket, Operation::DevicesRevoke { device_id: "dev_none".into() }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }

    // A second daemon cannot take the same home directory.
    match Daemon::start(common::settings(home.path(), None)).await {
        Err(StartError::Store(StoreError::InUse(_))) => {}
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("two daemons share a home directory"),
    }

    // `shutdown` asks the daemon to stop; stopping removes the socket.
    assert_eq!(common::call(&socket, Operation::Shutdown).await, Outcome::Ok);
    tokio::time::timeout(STEP, daemon.stop_requested()).await.expect("the stop request is seen");
    daemon.shutdown().await;
    assert!(!socket.exists());
    // And the home directory is free again.
    Daemon::start(common::settings(home.path(), None)).await.unwrap().shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_phone_decides_and_the_hook_gets_the_answer() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let workstation_id = world.daemon.as_ref().unwrap().workstation_id().to_owned();

    // Approve.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::ApprovalRequest);
    assert_eq!(event.workstation.id, workstation_id);
    assert_eq!(event.workstation.label, "test workstation");
    let action = event.action.as_ref().unwrap();
    assert_eq!(action.command.as_deref(), Some(MEDIUM));
    assert_eq!(action.risk_level, RiskLevel::Medium);
    assert!(!action.risk_reasons.is_empty());
    assert_eq!(event.agent.as_ref().unwrap().harness, "claude-code");
    assert!(event.capabilities.can_edit_args, "nothing was hidden, so editing is offered");
    assert!(!event.redacted && !action.redacted, "nothing was hidden, so nothing says so");
    let pending = world.status().await.pending;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].event_id, event.event_id);
    assert_eq!(pending[0].risk_level, RiskLevel::Medium);
    phone.approve(&event).await;
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(outcome.event_id.as_deref(), Some(event.event_id.as_str()));
    assert!(world.status().await.pending.is_empty());

    // Deny.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Phone));
    assert_eq!(outcome.reason, None);

    // Steer: denied, with the user's words for the agent.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    let steer = DecideOptions { steer_text: Some("Pin the version first.".into()), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::Steer, steer).await.unwrap();
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Phone));
    assert_eq!(outcome.reason.as_deref(), Some("Pin the version first."));

    // Edited arguments come back to the hook.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    // The phone signs a text; the hook is handed the value it stands for.
    let text = "{ \"command\": \"npm install left-pad@1.3.0\", \"retries\": 3 }";
    let edited = json!({"command": "npm install left-pad@1.3.0", "retries": 3});
    let edit =
        DecideOptions { edited_args: latch_proto::json_text::JsonText::new(text).ok(), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::EditArgs, edit).await.unwrap();
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(outcome.edited_args, Some(edited));

    // Approve with a pattern: this call runs, and the next one that matches
    // is allowed by the grant without a push.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    // The workstation suggests the command itself, for fifteen minutes,
    // and nothing wider. There is no repository here, so the grant is for
    // the session.
    let suggested = PatternGrant { pattern: MEDIUM.into(), ttl_seconds: 900, scope: GrantScope::Session };
    assert_eq!(event.suggested_grants, std::slice::from_ref(&suggested));
    assert!(event.accepted_decisions().contains(&DecisionKind::ApprovePattern));
    // A grant the phone made up, and the suggestion made wider or longer,
    // are refused, and the request keeps waiting.
    for invented in [
        PatternGrant { pattern: "npm install *".into(), ..suggested.clone() },
        PatternGrant { pattern: "npm".into(), ..suggested.clone() },
        PatternGrant { ttl_seconds: 28_800, ..suggested.clone() },
        PatternGrant { scope: GrantScope::Repository, ..suggested.clone() },
    ] {
        let options = DecideOptions { pattern_grant: Some(invented), ..DecideOptions::default() };
        phone.decide(&event, DecisionKind::ApprovePattern, options).await.unwrap();
        assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::InvalidGrant);
    }
    assert!(!world.home.path().join("grants.json").exists());
    let with_grant = DecideOptions { pattern_grant: Some(suggested), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::ApprovePattern, with_grant).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    let pushes_before = pushes(&world);
    let granted = answer(world.gate(Gate::bash(MEDIUM))).await;
    assert_eq!(verdict(&granted), (Verdict::Allow, DecidedBy::Policy));
    assert_eq!(pushes(&world), pushes_before);
    // The grant is for that session only.
    let mut other_session = Gate::bash(MEDIUM).max_wait(300);
    other_session.session_id = "session-2".into();
    assert_eq!(verdict(&answer(world.gate(other_session)).await), (Verdict::Ask, DecidedBy::Timeout));
    // And for that command only: another package is asked about again.
    let other_command = Gate::bash("npm install is-odd").max_wait(300);
    assert_eq!(verdict(&answer(world.gate(other_command)).await), (Verdict::Ask, DecidedBy::Timeout));
    // And it is on disk, with nothing but the pattern, where it applies and
    // the risk it was given for.
    let stored = std::fs::read_to_string(world.home.path().join("grants.json")).unwrap();
    assert!(stored.contains(MEDIUM) && stored.contains("session-1") && stored.contains("MEDIUM"), "{stored}");

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_does_not_reach_an_action_of_higher_risk() {
    // One form of the command is of high risk on this workstation.
    let wider = format!("{MEDIUM} --global");
    let rules = format!("[rules]\nhigh_risk_bash_patterns = [\"{wider}\"]\n");
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        std::fs::write(settings.home.join("config.toml"), rules).unwrap();
    })
    .await;
    let phone = world.pair("Test phone").await;

    // The user takes the grant a medium-risk request suggests.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    assert_eq!(event.risk_level(), RiskLevel::Medium);
    let suggested = event.suggested_grants[0].clone();
    assert_eq!(suggested.pattern, MEDIUM);
    let with_grant = DecideOptions { pattern_grant: Some(suggested.clone()), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::ApprovePattern, with_grant).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Allow, DecidedBy::Policy));

    // The high-risk form matches the grant's pattern, word for word. The
    // grant does not cover it: the user is asked again.
    let gate = world.gate(Gate::bash(&wider).max_wait(2_000));
    let event = phone.next_event().await;
    assert_eq!(event.risk_level(), RiskLevel::High);
    assert_eq!(event.action.as_ref().unwrap().command.as_deref(), Some(wider.as_str()));
    // And nothing is suggested for it, so no grant can come from it:
    // not the one the user holds, and not one made up.
    assert!(event.suggested_grants.is_empty());
    assert!(!event.accepted_decisions().contains(&DecisionKind::ApprovePattern));
    let again =
        DecideOptions { pattern_grant: Some(suggested), presence: UserPresence::Biometric, ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::ApprovePattern, again).await.unwrap();
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::NotAccepted);
    assert_eq!(verdict(&answer(gate).await), (Verdict::Ask, DecidedBy::Timeout));

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workstation_set_to_give_no_grants_suggests_none() {
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| settings.grant_ttl_seconds = 0).await;
    let phone = world.pair("Test phone").await;
    let gate = world.gate(Gate::bash(MEDIUM).max_wait(2_000));
    let event = phone.next_event().await;
    assert!(event.suggested_grants.is_empty());
    assert!(!event.accepted_decisions().contains(&DecisionKind::ApprovePattern));
    let grant = PatternGrant { pattern: MEDIUM.into(), ttl_seconds: 900, scope: GrantScope::Session };
    let options = DecideOptions { pattern_grant: Some(grant), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::ApprovePattern, options).await.unwrap();
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::NotAccepted);
    // A plain approval still works.
    phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    assert!(!world.home.path().join("grants.json").exists());
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn when_nobody_answers_the_wait_ends_on_time() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    let started = Instant::now();
    let gate = world.gate(Gate::bash(MEDIUM).max_wait(600));
    let event = phone.next_event().await;
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Ask, DecidedBy::Timeout));
    assert_eq!(outcome.event_id.as_deref(), Some(event.event_id.as_str()));
    // Answered before the caller's limit, not after it.
    assert!(started.elapsed() < Duration::from_millis(600), "{:?}", started.elapsed());
    // The phone is told that nobody answered in time, although the relay
    // has dropped the event by then.
    assert_eq!(
        phone.wait_result(&event.event_id).await,
        (DecisionOutcome::Resolved, None, true, Some(EndedBy::Timeout))
    );
    // The event expires with the wait, so the phone stops offering it on
    // its own. (The relay drops an expired event instead of listing it as
    // resolved.)
    assert!(event.integrity.expires_at_unix_ms - event.integrity.issued_at_unix_ms <= 600);
    assert!(world.status().await.pending.is_empty());
    let still_offered = phone
        .with(|phone| {
            phone.poll().unwrap();
            phone.pending().len()
        })
        .await;
    assert_eq!(still_offered, 0);
    world.wait_for_log(&["event.ended", &event.event_id, "expired"]).await;

    // A decision that comes after the end changes nothing. The relay has
    // already dropped the event, so it refuses the decision itself.
    assert!(phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).await.is_err());

    // The bypass-mode rule: the same silence is a deny when the harness has
    // no prompt of its own. No reason is given, so the hook uses its own
    // words for a timeout.
    let gate = world.gate(Gate::bash(HIGH).bypass().max_wait(400));
    let event = phone.next_event().await;
    assert!(event.agent.as_ref().unwrap().bypass_mode);
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Timeout));
    assert_eq!(outcome.reason, None);

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_high_risk_approval_without_biometric_is_refused() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    let gate = world.gate(Gate::bash(HIGH));
    let event = phone.next_event().await;
    assert_eq!(event.action.as_ref().unwrap().risk_level, RiskLevel::High);
    // The phone sends an approval made with the device merely unlocked.
    phone.approve(&event).await;
    let refused = world.wait_for_log(&["decision.refused", &event.event_id]).await;
    assert!(refused.contains("biometric"), "{refused}");
    // The phone is told, so its user does not think the approval counted.
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::PresenceRequired);
    // The event still waits, and the hook has no answer.
    assert_eq!(world.status().await.pending.len(), 1);
    assert!(!gate.is_finished());
    // No decision is taken from a locked device, a denial included.
    let locked = DecideOptions { presence: UserPresence::None, ..Default::default() };
    phone.decide(&event, DecisionKind::Deny, locked).await.unwrap();
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::PresenceRequired);
    assert_eq!(world.status().await.pending.len(), 1);
    assert!(!gate.is_finished());
    // A refusal that leaves the agent waiting asks for an alert, and
    // counts against no quota.
    let lines = world.relay.log_lines();
    assert!(
        lines.iter().filter(|l| l.contains("message msg_") && l.contains("would send an alert push")).count() == 2,
        "{lines:?}"
    );
    // The same approval with biometric presence is accepted, and the phone
    // is told so.
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(
        phone.wait_result(&event.event_id).await,
        (DecisionOutcome::Accepted, None, true, Some(EndedBy::ThisDevice))
    );

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_for_an_action_that_changed_is_refused() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    // The phone signs over another action than the one that waits here.
    let mut other = event.clone();
    other.integrity.action_sha256 = Some([0x5a; 32]);
    phone.approve(&other).await;
    let refused = world.wait_for_log(&["decision.refused", &event.event_id]).await;
    assert!(refused.contains("the action changed"), "{refused}");
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::ActionChanged);
    assert_eq!(world.status().await.pending.len(), 1);
    assert!(!gate.is_finished());
    // Signed over the right action, the answer goes through.
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_two_phones_the_first_answer_wins() {
    let world = World::start().await;
    let first = world.pair("First phone").await;
    let second = world.pair("Second phone").await;
    assert_eq!(world.status().await.devices.len(), 2);

    let gate = world.gate(Gate::bash(MEDIUM));
    let seen_by_first = first.next_event().await;
    let seen_by_second = second.next_event().await;
    assert_eq!(seen_by_first.event_id, seen_by_second.event_id);
    assert_eq!(seen_by_first, seen_by_second);

    second.decide(&seen_by_second, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Phone));
    // Each phone is told how the event ended: the one that decided, that
    // its decision was accepted; the other, that another device decided.
    // Neither is told what the decision was.
    assert_eq!(
        second.wait_result(&seen_by_second.event_id).await,
        (DecisionOutcome::Accepted, None, true, Some(EndedBy::ThisDevice))
    );
    assert_eq!(
        first.wait_result(&seen_by_first.event_id).await,
        (DecisionOutcome::Resolved, None, true, Some(EndedBy::OtherDevice))
    );
    // The other phone learns from the relay too that the event is over,
    // and its own late answer is not taken.
    first.wait_resolved(&seen_by_first.event_id).await;
    assert!(first.decide(&seen_by_first, DecisionKind::Approve, DecideOptions::default()).await.is_err());
    let ended = world.wait_for_log(&["event.ended", &seen_by_first.event_id]).await;
    assert!(ended.contains(&second.device_id) && ended.contains("DENY"), "{ended}");

    // Each phone has its own session: both still read the next event.
    let gate = world.gate(Gate::bash(MEDIUM));
    let again = first.next_event().await;
    assert_eq!(second.next_event().await.event_id, again.event_id);
    first.approve(&again).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_device_gets_nothing_more() {
    let world = World::start().await;
    let kept = world.pair("Kept phone").await;
    let revoked = world.pair("Revoked phone").await;
    let key_file = world.home.path().join("devices").join(format!("{}.json", revoked.device_id));
    assert!(key_file.exists());

    assert_eq!(world.call(Operation::DevicesRevoke { device_id: revoked.device_id.clone() }).await, Outcome::Ok);
    match world.call(Operation::DevicesList).await {
        Outcome::Devices { devices } => {
            assert_eq!(devices.len(), 1);
            assert_eq!(devices[0].device_id, kept.device_id);
        }
        other => panic!("{other:?}"),
    }
    assert!(!key_file.exists(), "the device's keys and session are deleted");
    world.wait_for_log(&["relay.device_revoked", &revoked.device_id, "\"asked_by_us\":true"]).await;

    // The next event goes to the phone that is left, and only to it.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = kept.next_event().await;
    let push_lines: Vec<String> =
        world.relay.log_lines().into_iter().filter(|line| line.contains(&event.event_id)).collect();
    assert!(push_lines.iter().any(|line| line.contains(&kept.device_id)), "{push_lines:?}");
    assert!(!push_lines.iter().any(|line| line.contains(&revoked.device_id)), "{push_lines:?}");
    // The relay no longer talks to the revoked phone at all.
    assert!(revoked.poll().await.is_err());
    kept.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    // Revoking the last device leaves nobody to ask.
    let gate = world.gate(Gate::bash(MEDIUM));
    let waiting = kept.next_event().await;
    assert_eq!(world.call(Operation::DevicesRevoke { device_id: kept.device_id.clone() }).await, Outcome::Ok);
    // The request that was waiting on that phone is handed back at once.
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Ask, DecidedBy::Offline));
    assert_eq!(outcome.event_id.as_deref(), Some(waiting.event_id.as_str()));
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::NoDevice));
    match world.call(Operation::DevicesRevoke { device_id: kept.device_id.clone() }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }

    world.stop().await;
}

/// Runs one pairing in which the phone says it replaces `earlier`, up to the
/// six-digit code. Returns the connection, the slot, the phone and the device
/// the daemon says will be replaced.
async fn pair_again_until_code(
    world: &World,
    dir: &str,
    earlier: &str,
) -> (Conn, String, latch_testphone::TestPhone, Option<latch_proto::local::DeviceSummary>) {
    let conn = Conn::open(&world.socket()).await;
    let (slot_id, app_url) = match conn.call(Operation::PairStart { referrer: None }).await {
        Outcome::PairStarted { slot_id, app_url, .. } => (slot_id, app_url),
        other => panic!("{other:?}"),
    };
    let (dir, earlier) = (world.phones.path().join(dir), earlier.to_owned());
    let (phone, phone_code) =
        blocking(move || latch_testphone::TestPhone::pair_again(&app_url, &dir, "New phone", &earlier).unwrap()).await;
    match conn.call(Operation::PairWait { slot_id: slot_id.clone() }).await {
        Outcome::PairCode { code, replaces, .. } => {
            assert_eq!(code, phone_code);
            (conn, slot_id, phone, replaces)
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_that_pairs_again_replaces_its_earlier_device_only_when_confirmed() {
    let world = World::start().await;
    let old = world.pair("Old phone").await;
    let other = world.pair("Other phone").await;
    let old_file = world.home.path().join("devices").join(format!("{}.json", old.device_id));
    let paired = |devices: Vec<latch_proto::local::DeviceSummary>| {
        let mut ids: Vec<String> = devices.into_iter().map(|d| d.device_id).collect();
        ids.sort();
        ids
    };
    let mut both = vec![old.device_id.clone(), other.device_id.clone()];
    both.sort();

    // The earlier device gives a grant: the command runs without a question.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = old.next_event().await;
    other.next_event().await;
    let with_grant = DecideOptions { pattern_grant: Some(event.suggested_grants[0].clone()), ..Default::default() };
    old.decide(&event, DecisionKind::ApprovePattern, with_grant).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Allow, DecidedBy::Policy));

    // The new pairing has new keys, and so a new identifier, derived from
    // its request key.
    let (conn, slot_id, declined, replaces) = pair_again_until_code(&world, "declined-again", &old.device_id).await;
    assert_ne!(declined.device_id(), old.device_id);
    let replaces = replaces.expect("the daemon names the device that would be replaced");
    assert_eq!((replaces.device_id.as_str(), replaces.label.as_str()), (old.device_id.as_str(), "Old phone"));
    // The user does not confirm: nothing is removed.
    assert_eq!(conn.call(Operation::PairConfirm { slot_id, accept: false }).await, Outcome::Ok);
    assert_eq!(paired(world.status().await.devices), both);
    assert!(old_file.exists());
    assert!(old.poll().await.is_ok(), "the earlier device still reaches the relay");

    // A phone that names a device this workstation does not have replaces
    // nothing, and that is not an error.
    let unknown = latch_proto::ids::device_id_for_key(&[7; 32]);
    let (conn, slot_id, _stranger, replaces) = pair_again_until_code(&world, "names-a-stranger", &unknown).await;
    assert_eq!(replaces, None);
    match conn.call(Operation::PairConfirm { slot_id, accept: true }).await {
        Outcome::PairDone { replaced_device_id: None, .. } => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(world.status().await.devices.len(), 3);
    assert!(old_file.exists());

    // Confirmed: the earlier device goes, here and on the relay, and the
    // other devices stay.
    let (conn, slot_id, new, replaces) = pair_again_until_code(&world, "confirmed-again", &old.device_id).await;
    assert_eq!(replaces.map(|d| d.device_id), Some(old.device_id.clone()));
    let new_id = new.device_id().to_owned();
    match conn.call(Operation::PairConfirm { slot_id, accept: true }).await {
        Outcome::PairDone { device, replaced_device_id } => {
            assert_eq!(device.device_id, new_id);
            assert_eq!(replaced_device_id.as_deref(), Some(old.device_id.as_str()));
        }
        other => panic!("{other:?}"),
    }
    let left = paired(world.status().await.devices);
    assert_eq!(left.len(), 3);
    assert!(left.contains(&new_id) && left.contains(&other.device_id) && !left.contains(&old.device_id));
    assert!(!old_file.exists(), "the earlier device's keys and session are deleted");
    world.wait_for_log(&["pair.replaced", &old.device_id]).await;
    world.wait_for_log(&["relay.device_revoked", &old.device_id, "\"asked_by_us\":true"]).await;
    assert!(old.poll().await.is_err(), "the relay no longer serves the earlier device");

    // The next event goes to the devices that are left. The grant of the
    // replaced device ended with it, so its command is asked about again.
    world.wait_for_log(&["grants.ended", &old.device_id]).await;
    let new = common::Phone::new(new);
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = new.next_event().await;
    new.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_relay_connection_does_not_lose_the_event_or_the_decision() {
    // The daemon reaches the relay through a forwarder that can cut the
    // WebSocket. The relay itself keeps running: it holds everything in
    // memory, so stopping it would also forget the paired phone.
    let relay = latch_dev_relay::Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
    let proxy = Proxy::start(relay.local_addr).await;
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), Some(&proxy.base_url))).await.unwrap();
    let world = World { relay, home, daemon: Some(daemon), phones: tempfile::tempdir().unwrap() };
    world.wait_connected(true).await;
    let phone = world.pair("Test phone").await;

    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;

    // The connection drops in the middle of the wait.
    let cut_at = latch_proto::ids::unix_ms();
    proxy.cut_and_block();
    world.wait_connected(false).await;
    // `status` says why there is no connection and since when. The time
    // stays the same while the daemon keeps trying.
    let down = world.status().await;
    assert!(matches!(
        down.relay_disconnect_reason,
        Some(RelayDisconnectReason::Lost | RelayDisconnectReason::Unreachable)
    ));
    let since = down.relay_disconnected_since_unix_ms.unwrap();
    assert!(since >= cut_at && since <= latch_proto::ids::unix_ms());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(world.status().await.relay_disconnected_since_unix_ms, Some(since));
    // While it is down, new requests are handed back at once...
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::Offline));
    // ...and the one that was sent keeps waiting.
    assert!(!gate.is_finished());
    assert_eq!(world.status().await.pending.len(), 1);
    // The phone answers meanwhile. The relay holds the decision.
    phone.approve(&event).await;

    proxy.unblock();
    world.wait_connected(true).await;
    // After the new login the daemon sent the waiting event again...
    let synced = world.wait_for_log(&["relay.synced", "\"frames_resent\":1"]).await;
    assert!(synced.contains("\"relay_devices\":1"), "{synced}");
    // ...and the held decision arrived.
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(outcome.event_id.as_deref(), Some(event.event_id.as_str()));
    // The event was not delivered to the phone a second time.
    assert!(phone.poll().await.unwrap().iter().all(|item| !matches!(item, Item::Event(_) | Item::Failed { .. })));

    // The connection works as before.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    world.stop().await;
}

/// The relay's log lines that say the workstation acknowledged a decision
/// for `event_id`.
fn acknowledged(world: &World, event_id: &str) -> usize {
    let wanted = format!(" for event {event_id} from device");
    world.relay.log_lines().iter().filter(|line| line.contains(&wanted) && line.ends_with("acknowledged")).count()
}

async fn wait_acknowledged(world: &World, event_id: &str, times: usize) {
    let give_up = std::time::Instant::now() + common::STEP;
    while acknowledged(world, event_id) < times {
        assert!(std::time::Instant::now() < give_up, "the relay saw fewer than {times} acknowledgement(s)");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_decision_is_acknowledged_and_a_repeat_is_not_acted_on_twice() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let gate = world.gate(Gate::bash(HIGH));
    let event = phone.next_event().await;

    // A decision the workstation refuses is acknowledged all the same: the
    // acknowledgement says "do not deliver it again", not "accepted".
    let (unlocked, event_for_phone) = (DecideOptions::default(), event.clone());
    let (_, envelope) =
        phone.with(move |p| p.seal_decision(&event_for_phone, DecisionKind::Approve, unlocked)).await.unwrap();
    let (first, id) = (envelope.clone(), event.event_id.clone());
    phone.with(move |p| p.send_envelope(&id, first)).await.unwrap();
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::PresenceRequired);
    wait_acknowledged(&world, &event.event_id, 1).await;
    assert_eq!(count_in_log(&world, "decision.refused"), 1);

    // The same bytes come again, as they do when the relay delivers a
    // decision a second time. (This relay does not pass on what it was sent
    // twice, so here they come under the name of another event.) The
    // envelope's sequence number is used up, so the workstation does nothing
    // with it, and it acknowledges it so that the relay stops.
    let other_gate = world.gate(Gate::bash(MEDIUM));
    let other = phone.next_event().await;
    let (again, id) = (envelope, other.event_id.clone());
    phone.with(move |p| p.send_envelope(&id, again)).await.unwrap();
    wait_acknowledged(&world, &other.event_id, 1).await;
    world.wait_for_log(&["decision.unreadable", &other.event_id]).await;
    assert_eq!(count_in_log(&world, "decision.refused"), 1, "the repeat was not checked a second time");
    assert!(
        phone.poll().await.unwrap().iter().all(|item| !matches!(item, Item::DecisionResult { .. })),
        "the repeat was not answered a second time"
    );
    assert!(!gate.is_finished() && !other_gate.is_finished());
    assert_eq!(world.status().await.pending.len(), 2);

    // The pairing still works, and nothing waits at the relay: a new login
    // brings no decision.
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(count_in_log(&world, "session.broken.sent"), 0);

    world.stop().await;
}

/// The workstation is away. The user approves, thinks again and denies. The
/// first answer counts, because a decision cannot be taken back, and the
/// phone reads which one it was: "accepted" must not be shown as "denied".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_that_answered_twice_reads_which_answer_counted() {
    let relay = latch_dev_relay::Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
    let proxy = Proxy::start(relay.local_addr).await;
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), Some(&proxy.base_url))).await.unwrap();
    let world = World { relay, home, daemon: Some(daemon), phones: tempfile::tempdir().unwrap() };
    world.wait_connected(true).await;
    let phone = world.pair("Test phone").await;
    let second = world.pair("Second phone").await;
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;

    proxy.cut_and_block();
    world.wait_connected(false).await;
    let approval = phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).await.unwrap();
    let denial = phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    proxy.unblock();

    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    // In either order: one comes with the end of the event, one as a message.
    let mut seen = vec![phone.wait_result_about(&event.event_id).await, phone.wait_result_about(&event.event_id).await];
    seen.sort_by_key(|(outcome, _)| *outcome == DecisionOutcome::TooLate);
    let about = |signed: &SignedDecision| Some(DecisionRef::from(&signed.decision));
    assert_eq!(seen, [(DecisionOutcome::Accepted, about(&approval)), (DecisionOutcome::TooLate, about(&denial))]);
    // The other phone sent nothing, and reads of no decision of its own.
    assert_eq!(second.wait_result_about(&event.event_id).await, (DecisionOutcome::Resolved, None));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_that_arrives_after_the_end_is_answered_too_late() {
    let relay = latch_dev_relay::Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
    let proxy = Proxy::start(relay.local_addr).await;
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), Some(&proxy.base_url))).await.unwrap();
    let world = World { relay, home, daemon: Some(daemon), phones: tempfile::tempdir().unwrap() };
    world.wait_connected(true).await;
    let phone = world.pair("Test phone").await;

    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    // The connection drops, the user answers at the workstation, and the
    // phone, which cannot know, answers too. The relay still holds the
    // event, so it takes the decision.
    proxy.cut_and_block();
    world.wait_connected(false).await;
    let resolve = Operation::Resolve { event_id: Some(event.event_id.clone()), allow: false, reason: None };
    assert_eq!(world.call(resolve).await, Outcome::Ok);
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Local));
    phone.approve(&event).await;

    proxy.unblock();
    world.wait_connected(true).await;
    // The daemon gets the stored decision and the relay gets the end of
    // the event, in either order. The phone is told both: how the event
    // ended, and that its own answer did not count.
    let mut seen = vec![phone.wait_result(&event.event_id).await, phone.wait_result(&event.event_id).await];
    seen.sort_by_key(|result| result.0 == DecisionOutcome::TooLate);
    assert_eq!(
        seen,
        [
            (DecisionOutcome::Resolved, None, true, Some(EndedBy::Workstation)),
            (DecisionOutcome::TooLate, None, true, None),
        ]
    );
    // Nothing ran because of the late approval.
    assert_eq!(count_in_log(&world, "event.ended"), 1);
    assert!(world.status().await.pending.is_empty());
    // A message that only says "too late" asks for no alert.
    let lines = world.relay.log_lines();
    assert!(lines.iter().any(|l| l.contains("message msg_") && l.contains("no push")), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("message msg_") && l.contains("alert")), "{lines:?}");

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_names_no_feature_gets_only_the_frames_every_relay_knows() {
    // This relay answers `bad_request` to `decision.ack`, `message.send`
    // and `event.resolved` with deliveries, and says so in its log.
    let config = latch_dev_relay::Config { new_frames: false, ..Default::default() };
    let world = World::start_with(config, |_| {}).await;
    let phone = world.pair("Test phone").await;

    let gate = world.gate(Gate::bash(HIGH));
    let event = phone.next_event().await;
    // A refusal still reaches the phone, the way it did before there were
    // messages: as an event of its own.
    phone.approve(&event).await;
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::PresenceRequired);
    assert!(!gate.is_finished());
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    // The relay says that the event is over. It carries no result.
    phone.wait_resolved(&event.event_id).await;
    world.wait_for_log(&["event.ended", &event.event_id]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        phone.poll().await.unwrap().iter().all(|item| !matches!(item, Item::DecisionResult { .. })),
        "a result arrived through a relay that carries none"
    );
    let lines = world.relay.log_lines();
    assert!(
        !lines.iter().any(|l| l.contains("was told not to know")),
        "the daemon sent a frame this relay refuses: {lines:?}"
    );
    assert_eq!(count_in_log(&world, "relay.error"), 0);

    world.stop().await;
}

/// An envelope from the phone's side that names `session_id` and a sequence
/// number far past anything the workstation expects. Nobody needs a key to
/// build it: the header is not secret.
fn far_ahead_envelope(session_id: [u8; 16]) -> Vec<u8> {
    let mut envelope = vec![2u8, 1, 1];
    envelope.extend_from_slice(&session_id);
    envelope.extend_from_slice(&0u32.to_be_bytes());
    envelope.extend_from_slice(&1_000_000u64.to_be_bytes());
    envelope.extend_from_slice(&[7u8; 24 + 512 + 16]);
    envelope
}

fn count_in_log(world: &World, name: &str) -> usize {
    world.log().lines().filter(|line| line.contains(name)).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_the_workstation_cannot_use_is_answered_with_one_signed_notice() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    let session_id = phone.with(|p| p.session_id()).await;

    // A damaged envelope says nothing about the session: no notice.
    let mut damaged = far_ahead_envelope(session_id);
    damaged[23..31].copy_from_slice(&0u64.to_be_bytes());
    let id = event.event_id.clone();
    phone.with(move |p| p.send_envelope(&id, damaged)).await.unwrap();
    world.wait_for_log(&["open.failed", "authenticated"]).await;
    assert_eq!(count_in_log(&world, "session.broken.sent"), 0);

    // An envelope the workstation can never open: it tells the phone, once.
    for round in 1..=3 {
        let id = event.event_id.clone();
        // Other bytes each time: the relay passes on the same ones once.
        let mut envelope = far_ahead_envelope(session_id);
        *envelope.last_mut().unwrap() = round as u8;
        phone.with(move |p| p.send_envelope(&id, envelope)).await.unwrap();
        let give_up = Instant::now() + STEP;
        while count_in_log(&world, "too far ahead") < round {
            assert!(Instant::now() < give_up, "the daemon did not look at envelope {round}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let sent = world.wait_for_log(&["session.broken.sent", &phone.device_id]).await;
    let hex: String = session_id.iter().map(|b| format!("{b:02x}")).collect();
    assert!(sent.contains(&hex), "{sent}");
    assert_eq!(count_in_log(&world, "session.broken.sent"), 1, "one notice in ten minutes");

    // The phone checks the notice with the workstation's identity key and
    // marks the pairing. Nothing else changes on either side.
    let item = phone.wait_for(|item| matches!(item, Item::SessionBroken { .. })).await;
    assert!(matches!(item, Item::SessionBroken { .. }));
    assert!(phone.with(|p| p.broken_since()).await.is_some());
    assert_eq!(world.status().await.devices[0].broken_since_unix_ms, None);
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phones_notice_marks_the_pairing_as_broken_and_does_nothing_else() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let other = world.pair("Other phone").await;
    let session_id = phone.with(|p| p.session_id()).await;
    let now = latch_proto::ids::unix_ms();
    let broken = |status: latch_proto::local::DaemonStatus, id: &str| {
        status.devices.iter().find(|d| d.device_id == id).expect("the device is listed").broken_since_unix_ms
    };

    // A genuine signature over another session identifier: ignored.
    let mut other_session = session_id;
    other_session[0] ^= 1;
    phone.with(move |p| p.send_session_broken(other_session, now)).await.unwrap();
    let ignored = world.wait_for_log(&["session.broken.ignored", &phone.device_id]).await;
    assert!(ignored.contains("another session"), "{ignored}");
    assert_eq!(broken(world.status().await, &phone.device_id), None);

    // The real one.
    phone.with(move |p| p.send_session_broken(session_id, now)).await.unwrap();
    world.wait_for_log(&["\"session.broken\"", &phone.device_id]).await;
    let since = broken(world.status().await, &phone.device_id).expect("the pairing is marked as broken");
    assert!(since >= now);
    // Only that pairing.
    assert_eq!(broken(world.status().await, &other.device_id), None);
    match world.call(Operation::DevicesList).await {
        Outcome::Devices { devices } => {
            assert_eq!(devices.len(), 2);
            assert!(devices.iter().any(|d| d.device_id == phone.device_id && d.broken_since_unix_ms == Some(since)));
        }
        other => panic!("{other:?}"),
    }
    // A second notice does not move the mark.
    phone.with(move |p| p.send_session_broken(session_id, now + 1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(broken(world.status().await, &phone.device_id), Some(since));

    // No key was deleted and nothing was revoked: the device is still
    // served, and its session still works in both directions.
    let file = world.home.path().join("devices").join(format!("{}.json", phone.device_id));
    assert!(file.exists());
    assert_eq!(count_in_log(&world, "device.revoked"), 0);
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    other.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    // The workstation sent no notice in return.
    assert_eq!(count_in_log(&world, "session.broken.sent"), 0);

    // The mark is on disk and survives a restart.
    world.stop_daemon().await;
    let settings = common::settings(world.home.path(), Some(&world.relay.base_url));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    assert_eq!(broken(world.status().await, &phone.device_id), Some(since));
    assert_eq!(broken(world.status().await, &other.device_id), None);

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_from_a_device_the_workstation_no_longer_holds_is_answered_with_a_notice() {
    let relay = latch_dev_relay::Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
    let proxy = Proxy::start(relay.local_addr).await;
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), Some(&proxy.base_url))).await.unwrap();
    let world = World { relay, home, daemon: Some(daemon), phones: tempfile::tempdir().unwrap() };
    world.wait_connected(true).await;
    let phone = world.pair("Test phone").await;
    let session_id = phone.with(|p| p.session_id()).await;
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;

    // The workstation forgets the device while the relay cannot be told.
    proxy.cut_and_block();
    world.wait_connected(false).await;
    world.call(Operation::DevicesRevoke { device_id: phone.device_id.clone() }).await;
    answer(gate).await;
    // The phone knows nothing of that and answers. The relay holds it.
    phone.approve(&event).await;
    proxy.unblock();
    world.wait_connected(true).await;

    world.wait_for_log(&["decision.unknown_device", &phone.device_id]).await;
    let sent = world.wait_for_log(&["session.broken.sent", &phone.device_id]).await;
    let hex: String = session_id.iter().map(|b| format!("{b:02x}")).collect();
    assert!(sent.contains(&hex), "the notice names the session of the phone's envelope: {sent}");

    world.stop().await;
}

/// The sending counter in a device's stored session.
fn stored_send_seq(world: &World, device_id: &str) -> u64 {
    let path = world.home.path().join("devices").join(format!("{device_id}.json"));
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    file["session"]["send"]["next_seq"].as_u64().expect("the session's sending counter")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_daemon_carries_on_with_the_state_on_disk() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let workstation_id = world.daemon.as_ref().unwrap().workstation_id().to_owned();

    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(world.call(Operation::Away { mode: AwayMode::On, duration_ms: None }).await, Outcome::Ok);
    // `Paired`, one event and its result were sealed so far.
    phone.wait_result(&event.event_id).await;
    assert_eq!(stored_send_seq(&world, &phone.device_id), 3);

    world.stop_daemon().await;
    let settings = common::settings(world.home.path(), Some(&world.relay.base_url));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;

    // Same workstation, same device, same manual mode.
    let status = world.status().await;
    assert_eq!(status.workstation_id, workstation_id);
    assert_eq!(status.devices.len(), 1);
    assert_eq!(status.devices[0].device_id, phone.device_id);
    assert_eq!(status.away_mode, AwayMode::On);

    // The session continues where it stopped: the phone opens the next
    // envelope (a reused sequence number would be refused as a replay), and
    // the daemon opens the phone's next decision.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    assert_eq!(stored_send_seq(&world, &phone.device_id), 4);
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));

    // A damaged file for one device does not stop the daemon or the other
    // devices.
    let second = world.pair("Second phone").await;
    world.stop_daemon().await;
    let damaged = world.home.path().join("devices").join(format!("{}.json", second.device_id));
    std::fs::write(&damaged, b"{\"version\":1,").unwrap();
    let settings = common::settings(world.home.path(), Some(&world.relay.base_url));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    let status = world.status().await;
    assert_eq!(status.devices.len(), 1);
    assert_eq!(status.devices[0].device_id, phone.device_id);
    world.wait_for_log(&["device.unreadable", &second.device_id]).await;
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    assert!(damaged.exists(), "the damaged file is left for a person to look at");

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_deny_never_reaches_the_relay() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    std::fs::write(world.home.path().join("config.toml"), "[rules]\ndeny_bash_patterns = [\"terraform destroy\"]\n")
        .unwrap();
    let relay_lines_before = world.relay.log_lines().len();
    let pushes_before = pushes(&world);

    let outcome = answer(world.gate(Gate::bash("terraform destroy -auto-approve"))).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Policy));
    assert!(outcome.reason.as_deref().unwrap().contains("deny rule"), "{:?}", outcome.reason);
    assert_eq!(outcome.event_id, None);
    // Bypass mode changes nothing about a deny.
    let outcome = answer(world.gate(Gate::bash("terraform destroy -auto-approve").bypass())).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Policy));

    // Nothing was sent: the relay logged nothing new, and the phone's queue
    // is empty.
    assert_eq!(pushes(&world), pushes_before);
    assert_eq!(world.relay.log_lines().len(), relay_lines_before, "{:?}", world.relay.log_lines());
    assert!(phone.poll().await.unwrap().is_empty());

    // A policy file that cannot be read locks the policy down; it does not
    // fall back to the defaults.
    std::fs::write(world.home.path().join("config.toml"), "this is not a policy file").unwrap();
    let gate = world.gate(Gate::bash(LOW).max_wait(2_000));
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));
    world.wait_for_log(&["policy.config", "\"locked_down\":true"]).await;

    world.stop().await;
}

/// A repository's file is written by whoever wrote the repository, perhaps the
/// agent itself. Breaking it must not lift the user's own rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_repository_file_does_not_lift_the_users_deny_rules() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    std::fs::write(world.home.path().join("config.toml"), "[rules]\ndeny_bash_patterns = [\"terraform destroy\"]\n")
        .unwrap();
    let repository = tempfile::tempdir().unwrap();
    std::fs::create_dir(repository.path().join(".git")).unwrap();
    std::fs::write(repository.path().join(".latch.toml"), "this is not a policy file").unwrap();
    let in_repository = |command: &str| {
        let mut gate = Gate::bash(command).max_wait(5_000);
        gate.cwd = Some(repository.path().to_string_lossy().into_owned());
        gate
    };

    let pushes_before = pushes(&world);
    let outcome = answer(world.gate(in_repository("terraform destroy -auto-approve"))).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Policy), "{outcome:?}");
    // The daemon's own directory is protected as well, whatever its name.
    let state = world.home.path().join("state.json");
    let outcome = answer(world.gate(in_repository(&format!("rm {}", state.display())))).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Policy), "{outcome:?}");
    assert_eq!(pushes(&world), pushes_before);
    // The log says which file is broken.
    world.wait_for_log(&["policy.config", "\"locked_down\":true", ".latch.toml"]).await;

    // Everything else asks, also what no rule would ask about.
    let gate = world.gate(in_repository(LOW));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secrets_in_a_command_do_not_leave_the_workstation() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let secret = fake_secret();
    let command = format!("DB_PASSWORD={secret} ./scripts/zebra-migrate.sh --apply");
    let mut request = Gate::bash(&command);
    request.args = Some(json!({"command": command, "env": {"API_TOKEN": secret, "MODE": "full"}}));

    let gate = world.gate(request.clone());
    let event = phone.next_event().await;
    // What the phone decrypted has markers where the secret was.
    let seen = serde_json::to_string(&event).unwrap();
    assert!(!seen.contains(&secret), "{seen}");
    let action = event.action.as_ref().unwrap();
    assert_eq!(action.command.as_deref(), Some("DB_PASSWORD=[REDACTED:password] ./scripts/zebra-migrate.sh --apply"));
    assert_eq!(action.args.as_ref().unwrap().to_value()["env"]["MODE"], "full");
    assert_ne!(action.args.as_ref().unwrap().to_value()["env"]["API_TOKEN"], json!(secret));
    // The phone was not shown the real arguments, so it may not edit them,
    // and the event says that what it shows is not what runs.
    assert!(!event.capabilities.can_edit_args);
    assert!(event.redacted && action.redacted);
    assert_ne!(event.integrity.action_sha256, Some(action.digest()));
    // The digest is over the real action, so the approval is for what runs.
    assert_eq!(event.integrity.action_sha256, Some(latch_daemon::core::action_digest(&request.action())));
    let status = world.status().await;
    assert!(!serde_json::to_string(&status).unwrap().contains(&secret));

    // An edit is not accepted for this event, even if a phone sends one.
    let edit = DecideOptions {
        edited_args: latch_proto::json_text::JsonText::new(r#"{"command":"true"}"#).ok(),
        ..DecideOptions::default()
    };
    phone.decide(&event, DecisionKind::EditArgs, edit).await.unwrap();
    world.wait_for_log(&["decision.refused", &event.event_id, "EDIT_ARGS"]).await;
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    // The log has identifiers and sizes, and neither the secret nor the
    // command.
    world.wait_for_log(&["event.ended", &event.event_id]).await;
    let log = world.log();
    assert!(log.contains(&event.event_id));
    assert!(!log.contains(&secret), "the secret is in the log");
    assert!(!log.contains("zebra-migrate"), "the command is in the log");
    // Nor does any file in the home directory other than the keys hold it.
    for name in ["grants.json", "state.json", "identity.json"] {
        let text = std::fs::read_to_string(world.home.path().join(name)).unwrap_or_default();
        assert!(!text.contains(&secret) && !text.contains("zebra-migrate"), "{name}");
    }

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_user_can_answer_on_the_workstation_and_switch_the_phone_off() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    // `resolve` without an event takes the oldest one that waits.
    let gate = world.gate(Gate::bash(HIGH));
    let event = phone.next_event().await;
    let resolve = Operation::Resolve { event_id: None, allow: false, reason: Some("Not on a Friday.".into()) };
    assert_eq!(world.call(resolve).await, Outcome::Ok);
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Local));
    assert_eq!(outcome.reason.as_deref(), Some("Not on a Friday."));
    // The phone is told that the event is over, and that it was answered
    // at the workstation.
    assert_eq!(
        phone.wait_result(&event.event_id).await,
        (DecisionOutcome::Resolved, None, true, Some(EndedBy::Workstation))
    );
    phone.wait_resolved(&event.event_id).await;
    match world.call(Operation::Resolve { event_id: Some(event.event_id.clone()), allow: true, reason: None }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }

    let gate = world.gate(Gate::bash(HIGH));
    let event = phone.next_event().await;
    let resolve = Operation::Resolve { event_id: Some(event.event_id.clone()), allow: true, reason: None };
    assert_eq!(world.call(resolve).await, Outcome::Ok);
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Local));

    // `away off`: nothing goes to the phone.
    let pushes_before = pushes(&world);
    assert_eq!(world.call(Operation::Away { mode: AwayMode::Off, duration_ms: None }).await, Outcome::Ok);
    let status = world.status().await;
    assert_eq!((status.away_mode, status.away), (AwayMode::Off, false));
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::Present));
    // With no prompt in the harness and no phone, the answer is deny.
    let bypass = answer(world.gate(Gate::bash(HIGH).bypass())).await;
    assert_eq!(verdict(&bypass), (Verdict::Deny, DecidedBy::Present));
    assert!(bypass.reason.is_some());
    assert_eq!(pushes(&world), pushes_before);

    assert_eq!(world.call(Operation::Away { mode: AwayMode::Auto, duration_ms: None }).await, Outcome::Ok);
    let status = world.status().await;
    assert_eq!((status.away_mode, status.away), (AwayMode::Auto, true));

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_at_the_keyboard_is_not_sent_a_push_unless_the_harness_cannot_ask() {
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        settings.presence = latch_daemon::config::FixedPresence::Present;
    })
    .await;
    let phone = world.pair("Test phone").await;
    let pushes_before = pushes(&world);
    assert!(!world.status().await.away);

    assert_eq!(verdict(&answer(world.gate(Gate::bash(HIGH))).await), (Verdict::Ask, DecidedBy::Present));
    assert_eq!(pushes(&world), pushes_before);
    // A notice is not sent either: the user sees the terminal.
    let notice = Notice::Attention { message: "Waiting for input.".into() };
    assert_eq!(
        world.call(Operation::Notify { agent: agent(), notice, capabilities: Default::default(), run: None }).await,
        Outcome::Ok
    );
    assert_eq!(pushes(&world), pushes_before);

    // In bypass mode the harness has no prompt, so the phone is asked even
    // though somebody may be at the keyboard.
    let gate = world.gate(Gate::bash(HIGH).bypass());
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    // `away on` overrides the detector.
    assert_eq!(world.call(Operation::Away { mode: AwayMode::On, duration_ms: None }).await, Outcome::Ok);
    assert!(world.status().await.away);
    let gate = world.gate(Gate::bash(HIGH));
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));

    world.stop().await;
}

fn agent() -> AgentInfo {
    AgentInfo {
        adapter: "test-adapter".into(),
        harness: "claude-code".into(),
        version: None,
        session_id: "session-1".into(),
        repo_name: Some("orders-api".into()),
        worktree: None,
        launched_by: None,
        bypass_mode: false,
        agent_id: None,
        agent_type: None,
    }
}

/// Comments on lines of a diff reach the agent after the text, in the
/// protocol's fixed form; a comment on a file the event did not list is
/// refused and the request keeps waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn line_comments_reach_the_hook_with_the_steering_text() {
    use latch_proto::decision::{DiffSide, LineComment};
    use latch_proto::event::DiffSummary;
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let mut request = Gate::bash(MEDIUM);
    request.diff = Some(DiffSummary {
        files_changed: 2,
        insertions: 3,
        deletions: 1,
        paths: vec!["src/db/pool.rs".into(), "src/odd\nname.rs".into()],
        ..DiffSummary::default()
    });
    let gate = world.gate(request);
    let event = phone.next_event().await;
    // The path that cannot be shown on one line was not sent.
    assert_eq!(event.diff_summary.as_ref().unwrap().paths, ["src/db/pool.rs"]);
    let comment =
        |path: &str, text: &str| LineComment { path: path.into(), side: DiffSide::New, line: 42, text: text.into() };
    let steer = |comments: Vec<LineComment>| DecideOptions {
        steer_text: Some("Not like this.".into()),
        comments,
        ..DecideOptions::default()
    };
    let unlisted = steer(vec![comment("src/main.rs", "Delete this file.")]);
    phone.decide(&event, DecisionKind::Steer, unlisted).await.unwrap();
    let refusal = phone.wait_refused(&event.event_id).await;
    assert_eq!(refusal, latch_proto::phone::RefusalReason::InvalidComments);
    let listed = steer(vec![comment("src/db/pool.rs", "Take the connection from the pool.\nNot a new one.")]);
    phone.decide(&event, DecisionKind::Steer, listed).await.unwrap();
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Phone));
    assert_eq!(
        outcome.reason.as_deref(),
        Some(
            "Not like this.\n\nComments on lines of the diff (\"old\" is the file before the change, \"new\" is the \
             file after it):\n\nsrc/db/pool.rs:42 (new)\n    Take the connection from the pool.\n    Not a new one."
        )
    );
}

/// The diff an adapter sends with a gate reaches the phone within the
/// protocol's inline limit, with what was hidden or left out named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_diff_says_what_the_phone_does_not_see() {
    use latch_proto::event::{DiffSummary, InlineHunks, INLINE_PATCH_MAX_BYTES};
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let secret = fake_secret();
    let hunks = |text: String| Some(InlineHunks::Text(text));

    // A small patch with a secret: sent, scrubbed and counted.
    let mut request = Gate::bash(MEDIUM);
    request.diff = Some(DiffSummary {
        files_changed: 1,
        insertions: 1,
        deletions: 1,
        inline_hunks: hunks(format!("@@ -1 +1 @@\n-API_TOKEN=old\n+API_TOKEN={secret}\n")),
        nested_repositories: vec!["vendor/payments-sdk".into()],
        ..DiffSummary::default()
    });
    let gate = world.gate(request);
    let event = phone.next_event().await;
    let diff = event.diff_summary.as_ref().unwrap();
    let Some(InlineHunks::Text(patch)) = &diff.inline_hunks else { panic!("{:?}", diff.inline_hunks) };
    assert!(patch.contains("[REDACTED") && !patch.contains(&secret), "{patch}");
    assert!(diff.secrets_hidden >= 1 && !diff.patch_omitted);
    assert_eq!(diff.nested_repositories, ["vendor/payments-sdk"]);
    // The action itself was not changed; the event as a whole was.
    assert!(event.redacted && !event.action.as_ref().unwrap().redacted);
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));

    // One byte over the inline limit: the counts are sent, the patch is
    // not, and the summary says so.
    let mut request = Gate::bash(MEDIUM);
    request.diff = Some(DiffSummary {
        files_changed: 3,
        insertions: 40,
        deletions: 2,
        inline_hunks: hunks("+".repeat(INLINE_PATCH_MAX_BYTES + 1)),
        ..DiffSummary::default()
    });
    let gate = world.gate(request);
    let event = phone.next_event().await;
    let diff = event.diff_summary.as_ref().unwrap();
    assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (3, 40, 2));
    assert!(diff.inline_hunks.is_none() && diff.patch_omitted && event.redacted);
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));

    // Exactly the limit is sent whole.
    let mut request = Gate::bash(MEDIUM);
    request.diff = Some(DiffSummary {
        files_changed: 1,
        inline_hunks: hunks("+".repeat(INLINE_PATCH_MAX_BYTES)),
        ..DiffSummary::default()
    });
    let gate = world.gate(request);
    let event = phone.next_event().await;
    let diff = event.diff_summary.as_ref().unwrap();
    assert_eq!(diff.inline_hunks.as_ref().unwrap().patch().unwrap().len(), INLINE_PATCH_MAX_BYTES);
    assert!(!diff.patch_omitted && !event.redacted);
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));
    world.stop().await;
}

/// The lengths of the envelopes the relay would have pushed, in order.
fn pushed_lengths(world: &World) -> Vec<usize> {
    let length = |line: &String| {
        let (_, rest) = line.split_once("ciphertext=").filter(|_| line.contains("would push to"))?;
        rest.strip_suffix(" bytes")?.parse().ok()
    };
    world.relay.log_lines().iter().filter_map(length).collect()
}

/// An event with a diff travels inside its push when compressing it makes
/// that possible. With `compress_events` off the phone fetches it, whole.
/// Whatever its form, the phone opens it with the same call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_diff_travels_in_the_push_when_compressing_it_makes_it_fit() {
    use latch_proto::event::{DiffSummary, InlineHunks};
    use latch_proto::push::{PUSH_ENVELOPE_MAX_BYTES, PUSH_PLAINTEXT_MAX_BYTES};
    let patch: String = (0..160).map(|n| format!("+    let value_{n} = read(input)?;\n")).collect();
    assert!(patch.len() > PUSH_PLAINTEXT_MAX_BYTES);

    for compress in [true, false] {
        let config = latch_dev_relay::Config::default();
        let world = World::start_with(config, |settings| settings.compress_events = compress).await;
        let phone = world.pair("Test phone").await;
        let mut request = Gate::bash(MEDIUM);
        request.diff = Some(DiffSummary {
            files_changed: 1,
            insertions: 160,
            paths: vec!["src/values.rs".into()],
            inline_hunks: Some(InlineHunks::Text(patch.clone())),
            ..DiffSummary::default()
        });
        let gate = world.gate(request);
        let event = phone.next_event().await;
        let length = *pushed_lengths(&world).last().unwrap();
        assert_eq!(length <= PUSH_ENVELOPE_MAX_BYTES, compress, "{length} bytes");
        let diff = event.diff_summary.as_ref().unwrap();
        assert_eq!((diff.insertions, &diff.paths[..]), (160, &["src/values.rs".to_owned()][..]));
        assert_eq!(diff.inline_hunks, Some(InlineHunks::Text(patch.clone())));
        assert!(!diff.patch_omitted && !event.redacted);
        phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
        assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));

        // A long command is never shortened to fit in a push.
        let command = format!("{MEDIUM} {}", "--message a ".repeat(300));
        let gate = world.gate(Gate::bash(&command));
        let event = phone.next_event().await;
        let length = *pushed_lengths(&world).last().unwrap();
        assert_eq!(length <= PUSH_ENVELOPE_MAX_BYTES, compress, "{length} bytes");
        assert_eq!(event.action.as_ref().unwrap().command.as_deref(), Some(&*command));
        phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
        assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));
        world.stop().await;
    }
}

/// A small command with a diff that does not fit in a push, compressed or
/// not: the push comes without the envelope, the phone fetches the event by
/// its identifier, and the diff is all there before anybody answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_diff_too_long_for_a_push_arrives_whole_when_the_phone_fetches_it() {
    use latch_proto::event::{DiffSummary, InlineHunks};
    use latch_proto::push::{PushBody, PushKind, PushSubject, PUSH_ENVELOPE_MAX_BYTES};
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    // Words without a pattern, one on each line: about half of their length
    // is left when they are compressed.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut patch = String::new();
    while patch.len() < 6000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let word: String = state.to_le_bytes().iter().map(|b| char::from(b'a' + b % 26)).collect();
        patch.push_str(&format!("+{word}\n"));
    }
    let mut request = Gate::bash(MEDIUM);
    request.diff = Some(DiffSummary {
        files_changed: 1,
        inline_hunks: Some(InlineHunks::Text(patch.clone())),
        ..DiffSummary::default()
    });
    let gate = world.gate(request);

    // The phone was pushed to once before, when it was paired.
    let give_up = Instant::now() + STEP;
    let line = loop {
        let lines = world.relay.log_lines();
        if let Some(line) = lines.iter().find(|l| l.contains("would push to") && l.contains("kind=Alert")) {
            break line.clone();
        }
        assert!(Instant::now() < give_up, "the relay never got the event");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let length = *pushed_lengths(&world).last().unwrap();
    assert!(length > PUSH_ENVELOPE_MAX_BYTES, "{length} bytes");
    // What the relay would send: the event's name, and no envelope.
    let event_id = line.split_once(": event ").unwrap().1.split(' ').next().unwrap();
    let push = PushBody::new(PushKind::Alert, PushSubject::Event(event_id), &phone.device_id, 1, u64::MAX, None);
    let body = push.to_json();
    let items = phone.with(move |phone| phone.receive_push(body.as_bytes())).await.unwrap();
    let [Item::Event(event)] = &items[..] else { panic!("{items:?}") };
    let diff = event.diff_summary.as_ref().unwrap();
    assert_eq!(diff.inline_hunks, Some(InlineHunks::Text(patch)));
    assert!(!diff.patch_omitted && !event.redacted);

    phone.decide(event, DecisionKind::Approve, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_reach_the_phone_and_accept_no_decision() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let secret = fake_secret();

    let summary = RunSummary {
        outcome: "success".into(),
        message: Some(format!("Deployed with API_TOKEN={secret}")),
        duration_ms: Some(1234),
    };
    let notice = Notice::RunComplete { summary };
    assert_eq!(
        world.call(Operation::Notify { agent: agent(), notice, capabilities: Default::default(), run: None }).await,
        Outcome::Ok
    );
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::RunComplete);
    let summary = event.run_summary.as_ref().unwrap();
    assert_eq!((summary.outcome.as_str(), summary.duration_ms), ("success", Some(1234)));
    assert!(summary.message.as_ref().unwrap().starts_with("Deployed with API_TOKEN=[REDACTED"));
    assert!(!serde_json::to_string(&event).unwrap().contains(&secret));
    assert!(event.accepted_decisions().is_empty());
    assert_eq!(event.action, None);
    // The phone is told that the text is not the text the harness gave.
    assert!(event.redacted);

    // "The agent needs you" has its own event type, and names the
    // sub-agent that raised it.
    let notice = Notice::Attention { message: "Waiting for your input.".into() };
    let sub_agent = AgentInfo { agent_id: Some("agent_7".into()), agent_type: Some("reviewer".into()), ..agent() };
    assert_eq!(
        world.call(Operation::Notify { agent: sub_agent, notice, capabilities: Default::default(), run: None }).await,
        Outcome::Ok
    );
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::Attention);
    assert_eq!(event.attention.as_ref().unwrap().message, "Waiting for your input.");
    assert_eq!(event.run_summary, None);
    assert!(event.accepted_decisions().is_empty() && !event.redacted);
    let from = event.agent.as_ref().unwrap();
    assert_eq!((from.agent_id.as_deref(), from.agent_type.as_deref()), (Some("agent_7"), Some("reviewer")));

    let info = latch_proto::event::LoopInfo {
        kind: latch_proto::event::LoopKind::Repeat,
        detail: "The same command failed five times.".into(),
        repeat_count: Some(5),
    };
    let notice = Notice::LoopDetected { info: info.clone() };
    assert_eq!(
        world.call(Operation::Notify { agent: agent(), notice, capabilities: Default::default(), run: None }).await,
        Outcome::Ok
    );
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::LoopDetected);
    assert_eq!(event.loop_info, Some(info));
    // The notice has no caller that could stop or steer the run, so the
    // event offers only "continue".
    assert_eq!(event.accepted_decisions(), [DecisionKind::Continue]);
    // Nothing waits on a notice.
    assert!(world.status().await.pending.is_empty());

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_from_an_adapter_that_cannot_block_is_a_notice() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    let mut request = Gate::bash(MEDIUM).operation();
    if let Operation::Gate { capabilities, .. } = &mut request {
        capabilities.can_block = false;
    }
    // The caller is not kept waiting: nothing it does depends on the phone.
    let started = Instant::now();
    let outcome = match world.call(request).await {
        Outcome::Gate { outcome } => outcome,
        other => panic!("{other:?}"),
    };
    assert!(started.elapsed() < Duration::from_secs(5));
    // The cause says why nobody was asked.
    assert_eq!(verdict(&outcome), (Verdict::Ask, DecidedBy::CannotBlock));
    // The phone gets something to acknowledge, not a question.
    let event = phone.next_event().await;
    assert_eq!(outcome.event_id.as_deref(), Some(event.event_id.as_str()));
    assert!(event.is_acknowledge_only());
    assert_eq!(event.accepted_decisions(), [DecisionKind::Approve]);
    // Nothing waits on the workstation, so nothing is listed as waiting.
    assert!(world.status().await.pending.is_empty());
    // "Seen" clears it everywhere and releases nothing.
    phone.approve(&event).await;
    let ended = world.wait_for_log(&["event.ended", &event.event_id]).await;
    assert!(ended.contains("\"verdict\":\"ask\""), "{ended}");
    phone.wait_resolved(&event.event_id).await;

    // A notice about a high-risk action is acknowledged the same way, with
    // no biometric check: acknowledging releases nothing.
    let mut request = Gate::bash(HIGH).operation();
    if let Operation::Gate { capabilities, .. } = &mut request {
        capabilities.can_block = false;
    }
    assert!(matches!(world.call(request).await, Outcome::Gate { .. }));
    let event = phone.next_event().await;
    assert_eq!(event.risk_level(), RiskLevel::High);
    assert!(event.is_acknowledge_only());
    phone.approve(&event).await;
    world.wait_for_log(&["event.ended", &event.event_id]).await;
    phone.wait_resolved(&event.event_id).await;

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_waits_for_the_phone_and_can_be_declined() {
    let world = World::start().await;
    let conn = Conn::open(&world.socket()).await;

    match conn.call(Operation::PairWait { slot_id: "slot_unknown".into() }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }
    let (slot_id, app_url) = match conn.call(Operation::PairStart { referrer: Some("docs".into()) }).await {
        Outcome::PairStarted { slot_id, app_url, .. } => (slot_id, app_url),
        other => panic!("{other:?}"),
    };
    let link = latch_proto::pairing::PairingLink::parse(&app_url).unwrap();
    assert_eq!(link.relay, world.relay.base_url);
    assert_eq!(link.slot_id, slot_id);
    assert_eq!(link.referrer.as_deref(), Some("docs"));
    assert_eq!(link.workstation_label, "test workstation");
    // The link holds the pairing secret. It is not in the log.
    world.wait_for_log(&["pair.started", &slot_id]).await;
    assert!(!world.log().contains(&app_url));
    match conn.call(Operation::PairConfirm { slot_id: slot_id.clone(), accept: true }).await {
        Outcome::Error { code: LocalErrorCode::BadRequest, .. } => {}
        other => panic!("confirming before a phone answered gave {other:?}"),
    }

    // `pair.wait` is sent first and answered when the phone has answered.
    let (waiting, waiting_slot) = (conn.clone(), slot_id.clone());
    let wait = tokio::spawn(async move { waiting.call(Operation::PairWait { slot_id: waiting_slot }).await });
    let dir = world.phones.path().join("declined");
    let (phone, phone_code) =
        blocking(move || latch_testphone::TestPhone::pair(&app_url, &dir, "Declined phone").unwrap()).await;
    match tokio::time::timeout(STEP, wait).await.unwrap().unwrap() {
        Outcome::PairCode { code, device_label, platform, .. } => {
            assert_eq!(code, phone_code);
            assert_eq!(device_label, "Declined phone");
            assert_eq!(platform, latch_proto::pairing::DevicePlatform::Test);
        }
        other => panic!("{other:?}"),
    }
    // The user says the codes differ.
    assert_eq!(conn.call(Operation::PairConfirm { slot_id: slot_id.clone(), accept: false }).await, Outcome::Ok);
    assert!(world.status().await.devices.is_empty());
    assert!(std::fs::read_dir(world.home.path().join("devices")).unwrap().next().is_none());
    world.relay.log_lines().iter().for_each(|line| assert!(!line.contains("paired with workstation"), "{line}"));
    let mut phone = phone;
    let paired = blocking(move || {
        let _ = phone.poll();
        phone.is_paired()
    })
    .await;
    assert!(!paired);
    match conn.call(Operation::PairConfirm { slot_id, accept: true }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::NoDevice));

    world.stop().await;
}

/// The daemon refuses a pairing it cannot accept, with a code of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_the_daemon_refuses_has_its_own_error_code() {
    let world = World::start().await;
    let conn = Conn::open(&world.socket()).await;
    let app_url = match conn.call(Operation::PairStart { referrer: None }).await {
        Outcome::PairStarted { app_url, .. } => app_url,
        other => panic!("{other:?}"),
    };
    let link = latch_proto::pairing::PairingLink::parse(&app_url).unwrap();
    let slot_id = link.slot_id.clone();
    let (waiting, waiting_slot) = (conn.clone(), slot_id.clone());
    let wait = tokio::spawn(async move { waiting.call(Operation::PairWait { slot_id: waiting_slot }).await });

    // Something answers the slot with bytes that are not a handshake: it
    // does not know the pairing secret.
    let relay = world.relay.local_addr;
    let slot = slot_id.clone();
    blocking(move || {
        use std::io::Read;
        let body = serde_json::to_vec(&latch_proto::phone::PairCompleteRequest {
            // An identifier the relay accepts: the one this key gives.
            device: latch_proto::relay::RelayDevice {
                device_id: latch_proto::ids::device_id_for_key(&[9; 32]),
                auth_key: vec![9; 32],
            },
            handshake: vec![7; 200],
            push: None,
        })
        .unwrap();
        // The relay cannot judge the handshake, so it takes the answer; the
        // workstation is the one that refuses it.
        let mut http = std::net::TcpStream::connect(relay).unwrap();
        let head = format!(
            "POST /v1/pair/{slot}/complete HTTP/1.1\r\nHost: {relay}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        http.write_all(head.as_bytes()).unwrap();
        http.write_all(&body).unwrap();
        let mut answer = String::new();
        http.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 204"), "{answer}");
    })
    .await;
    match tokio::time::timeout(STEP, wait).await.unwrap().unwrap() {
        Outcome::Error { code: LocalErrorCode::PairingRefused, message } => {
            assert!(message.contains("could not be read"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    // Confirming it gives the same refusal, and nothing was paired.
    match conn.call(Operation::PairConfirm { slot_id, accept: true }).await {
        Outcome::Error { code: LocalErrorCode::PairingRefused, .. } => {}
        other => panic!("{other:?}"),
    }
    assert!(world.status().await.devices.is_empty());
    // The value the link committed to was not revealed for an answer the
    // daemon refused: whoever sent those bytes learns nothing to search a
    // code with. The relay's log shows the rejection and no reveal.
    let deadline = Instant::now() + STEP;
    while !world.relay.log_lines().iter().any(|line| line.contains("rejected")) {
        assert!(Instant::now() < deadline, "the relay was not told to drop the slot: {:?}", world.relay.log_lines());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !world.relay.log_lines().iter().any(|line| line.contains("revealed")),
        "the daemon revealed its value for a handshake it refused: {:?}",
        world.relay.log_lines()
    );
    world.stop().await;
}

/// The daemon reveals the value its link committed to once it has read a
/// sound handshake, and the phone has no code before that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_reveals_its_value_only_after_the_phones_handshake() {
    let world = World::start().await;
    let conn = Conn::open(&world.socket()).await;
    let app_url = match conn.call(Operation::PairStart { referrer: None }).await {
        Outcome::PairStarted { app_url, .. } => app_url,
        other => panic!("{other:?}"),
    };
    // A link is out, and nothing was revealed.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!world.relay.log_lines().iter().any(|line| line.contains("revealed")), "{:?}", world.relay.log_lines());

    let link = latch_proto::pairing::PairingLink::parse(&app_url).unwrap();
    let dir = world.phones.path().join("reveal");
    let (_phone, phone_code) =
        blocking(move || latch_testphone::TestPhone::pair(&app_url, &dir, "reveal").expect("the phone gets a code"))
            .await;
    assert!(world.relay.log_lines().iter().any(|line| line.contains("revealed")), "{:?}", world.relay.log_lines());
    match conn.call(Operation::PairWait { slot_id: link.slot_id.clone() }).await {
        Outcome::PairCode { code, .. } => assert_eq!(code, phone_code),
        other => panic!("{other:?}"),
    }
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_attempt_ends_with_its_connection_or_its_link() {
    // The relay keeps a slot for a short time only.
    let relay = latch_dev_relay::Config { slot_ttl: Duration::from_millis(400), ..latch_dev_relay::Config::default() };
    let world = World::start_with(relay, |_| {}).await;

    // Nobody scans the link: `pair.wait` says that it expired.
    let conn = Conn::open(&world.socket()).await;
    let slot_id = match conn.call(Operation::PairStart { referrer: None }).await {
        Outcome::PairStarted { slot_id, .. } => slot_id,
        other => panic!("{other:?}"),
    };
    let started = Instant::now();
    match conn.call(Operation::PairWait { slot_id }).await {
        Outcome::Error { code: LocalErrorCode::Expired, .. } => {}
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    drop(conn);
    world.stop().await;

    // The caller goes away while it waits (Ctrl-C in `latch pair`): the
    // attempt is dropped, and a phone that scans the link later is not
    // paired.
    let world = World::start().await;
    let conn = Conn::open(&world.socket()).await;
    let (slot_id, app_url) = match conn.call(Operation::PairStart { referrer: None }).await {
        Outcome::PairStarted { slot_id, app_url, .. } => (slot_id, app_url),
        other => panic!("{other:?}"),
    };
    drop(conn);
    world.wait_for_log(&["pair.abandoned", &slot_id]).await;
    match world.call(Operation::PairWait { slot_id: slot_id.clone() }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }
    let dir = world.phones.path().join("late");
    let late = blocking(move || latch_testphone::TestPhone::pair(&app_url, &dir, "Late phone")).await;
    if let Ok((mut phone, _)) = late {
        let paired = blocking(move || {
            let _ = phone.poll();
            phone.is_paired()
        })
        .await;
        assert!(!paired);
    }
    assert!(world.status().await.devices.is_empty());
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_used_up_quota_is_answered_without_asking_the_relay() {
    // Two pushes: the `Paired` message and one event.
    let relay = latch_dev_relay::Config { pushes_limit: Some(2), ..latch_dev_relay::Config::default() };
    let world = World::start_with(relay, |_| {}).await;
    let phone = world.pair("Test phone").await;

    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    let pushes_before = pushes(&world);
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::Quota));
    let bypass = answer(world.gate(Gate::bash(HIGH).bypass())).await;
    assert_eq!(verdict(&bypass), (Verdict::Deny, DecidedBy::Quota));
    assert_eq!(pushes(&world), pushes_before);

    world.stop().await;
}

/// An adapter takes back a request the harness answered itself. It shows
/// that the request is its own with the key it sent along. What another
/// program can and cannot do is in `tests/security.rs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adapter_can_withdraw_a_request() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    // A request that waits: the phone is cleared, and the waiting call gets
    // `ask`, also in bypass mode, because the adapter says it is settled.
    for request in [Gate::bash(MEDIUM), Gate::bash(HIGH).bypass()] {
        let key = latch_proto::local::new_withdraw_key();
        let gate = world.gate(Gate { withdraw_key: Some(key.clone()), ..request });
        let event = phone.next_event().await;
        // On a connection of its own, while the `gate` still waits and the
        // adapter has not been told the event's identifier.
        let withdraw = Operation::Withdraw { event_id: None, withdraw_key: Some(key) };
        assert_eq!(world.call(withdraw.clone()).await, Outcome::Ok);
        let outcome = answer(gate).await;
        assert_eq!(verdict(&outcome), (Verdict::Ask, DecidedBy::Withdrawn));
        assert_eq!(outcome.event_id.as_deref(), Some(event.event_id.as_str()));
        phone.wait_resolved(&event.event_id).await;
        assert!(world.status().await.pending.is_empty());
        world.wait_for_log(&["gate.withdrawn", &event.event_id]).await;
        // The relay no longer takes a decision for it.
        assert!(phone.decide(&event, DecisionKind::Approve, biometric()).await.is_err());
        // Taking it back twice is an error, and so is an unknown event.
        let unknown = Operation::Withdraw { event_id: Some("evt_unknown".into()), withdraw_key: None };
        for operation in [withdraw, unknown] {
            match world.call(operation).await {
                Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    // A notice from an adapter that cannot block: its answer names the
    // event, and the adapter clears it when the harness has moved on. That
    // is a later call on another connection, so it needs the key too.
    let key = latch_proto::local::new_withdraw_key();
    let mut request = Gate { withdraw_key: Some(key.clone()), ..Gate::bash(MEDIUM) }.operation();
    if let Operation::Gate { capabilities, .. } = &mut request {
        capabilities.can_block = false;
    }
    let event_id = match world.call(request).await {
        Outcome::Gate { outcome } => outcome.event_id.unwrap(),
        other => panic!("{other:?}"),
    };
    let event = phone.next_event().await;
    assert_eq!(event.event_id, event_id);
    let without_key = Operation::Withdraw { event_id: Some(event_id.clone()), withdraw_key: None };
    match world.call(without_key).await {
        Outcome::Error { code: LocalErrorCode::NotAllowed, .. } => {}
        other => panic!("{other:?}"),
    }
    let with_key = Operation::Withdraw { event_id: Some(event_id.clone()), withdraw_key: Some(key) };
    assert_eq!(world.call(with_key).await, Outcome::Ok);
    phone.wait_resolved(&event_id).await;
    world.stop().await;
}

/// An observe-only request is judged by policy and never reaches a phone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_observe_only_request_is_judged_and_never_sent() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let pushes_before = pushes(&world);
    let observe = |gate: Gate| {
        let mut request = gate.operation();
        if let Operation::Gate { mode, .. } = &mut request {
            *mode = GateMode::ObserveOnly;
        }
        request
    };
    let outcome_of = |outcome: Outcome| match outcome {
        Outcome::Gate { outcome } => outcome,
        other => panic!("{other:?}"),
    };
    let started = Instant::now();

    let low = outcome_of(world.call(observe(Gate::bash(LOW))).await);
    assert_eq!(verdict(&low), (Verdict::Allow, DecidedBy::Policy));
    // Policy would ask a person. Nobody is asked, and the answer says so.
    let high = outcome_of(world.call(observe(Gate::bash(HIGH))).await);
    assert_eq!(verdict(&high), (Verdict::Ask, DecidedBy::Policy));
    assert_eq!((high.event_id.clone(), high.reason.clone()), (None, None));
    // In bypass mode too: the answer reports, it does not release.
    let bypass = outcome_of(world.call(observe(Gate::bash(HIGH).bypass())).await);
    assert_eq!(verdict(&bypass), (Verdict::Ask, DecidedBy::Policy));
    // A deny rule still says deny.
    std::fs::write(world.home.path().join("config.toml"), "[rules]\ndeny_bash_patterns = [\"zebra-tool\"]\n").unwrap();
    let denied = outcome_of(world.call(observe(Gate::bash("zebra-tool --all"))).await);
    assert_eq!(verdict(&denied), (Verdict::Deny, DecidedBy::Policy));

    assert!(started.elapsed() < Duration::from_secs(5), "an observe-only request never waits");
    assert_eq!(pushes(&world), pushes_before);
    assert!(world.status().await.pending.is_empty());
    assert!(phone.poll().await.unwrap().is_empty());
    // It is logged with its score, and without the command.
    let line = world.wait_for_log(&["gate.observed", "\"risk_level\":\"HIGH\""]).await;
    assert!(!line.contains("zebra") && !line.contains(HIGH), "{line}");
    world.stop().await;
}

/// The phone stops a run from a loop notice; the session's next request
/// carries the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loop_notice_can_stop_or_steer_the_run() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let info = latch_proto::event::LoopInfo {
        kind: latch_proto::event::LoopKind::Repeat,
        detail: "The same command failed five times.".into(),
        repeat_count: Some(5),
    };
    let notify = |capabilities: Capabilities| Operation::Notify {
        agent: agent(),
        notice: Notice::LoopDetected { info: info.clone() },
        capabilities,
        run: None,
    };
    let able = Capabilities { can_steer: true, can_cancel: true, ..Capabilities::default() };

    // The adapter says it can cancel and steer, so the phone is offered
    // both. `can_block` means nothing for a notice.
    assert_eq!(world.call(notify(Capabilities { can_block: true, ..able })).await, Outcome::Ok);
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::LoopDetected);
    assert_eq!(
        event.accepted_decisions(),
        [DecisionKind::Pause, DecisionKind::Steer, DecisionKind::Kill, DecisionKind::Continue]
    );
    assert!(!event.capabilities.can_block);
    // Nobody waits on it, so it is not listed as waiting.
    assert!(world.status().await.pending.is_empty());
    phone.decide(&event, DecisionKind::Kill, DecideOptions::default()).await.unwrap();
    world.wait_for_log(&["event.ended", &event.event_id, "KILL"]).await;
    phone.wait_resolved(&event.event_id).await;

    // An observe-only request cannot carry the answer out, so it is kept.
    let mut observe = Gate::bash(LOW).operation();
    if let Operation::Gate { mode, .. } = &mut observe {
        *mode = GateMode::ObserveOnly;
    }
    assert!(matches!(world.call(observe).await, Outcome::Gate { outcome } if outcome.verdict == Verdict::Allow));
    // Another session is not touched.
    let mut other = Gate::bash(LOW);
    other.session_id = "session-2".into();
    assert_eq!(verdict(&answer(world.gate(other)).await), (Verdict::Allow, DecidedBy::Policy));
    // The session's next request is denied, whatever policy says about it,
    // and tells the adapter to stop the run.
    let stopped = answer(world.gate(Gate::bash(LOW))).await;
    assert_eq!(verdict(&stopped), (Verdict::Deny, DecidedBy::Phone));
    assert!(stopped.stop_run);
    assert_eq!(stopped.reason.as_deref(), Some("The user stopped this run from their phone."));
    // It is said once.
    let after = answer(world.gate(Gate::bash(LOW))).await;
    assert_eq!(verdict(&after), (Verdict::Allow, DecidedBy::Policy));
    assert!(!after.stop_run);

    // Steering: the text reaches the agent with the next request, and the
    // run goes on.
    assert_eq!(world.call(notify(able)).await, Outcome::Ok);
    let event = phone.next_event().await;
    let steer =
        DecideOptions { steer_text: Some("Run the tests one file at a time.".into()), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::Steer, steer).await.unwrap();
    world.wait_for_log(&["event.ended", &event.event_id, "STEER"]).await;
    let steered = answer(world.gate(Gate::bash(LOW))).await;
    assert_eq!(verdict(&steered), (Verdict::Deny, DecidedBy::Phone));
    assert_eq!(steered.reason.as_deref(), Some("Run the tests one file at a time."));
    assert!(!steered.stop_run);

    // `CONTINUE` leaves nothing behind.
    assert_eq!(world.call(notify(able)).await, Outcome::Ok);
    let event = phone.next_event().await;
    // A loop notice names no risk level, which counts as high: letting the
    // run go on needs a biometric check. With less it is refused.
    phone.decide(&event, DecisionKind::Continue, DecideOptions::default()).await.unwrap();
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::PresenceRequired);
    phone.decide(&event, DecisionKind::Continue, biometric()).await.unwrap();
    world.wait_for_log(&["event.ended", &event.event_id, "CONTINUE"]).await;
    assert_eq!(verdict(&answer(world.gate(Gate::bash(LOW))).await), (Verdict::Allow, DecidedBy::Policy));

    // An adapter that can do nothing gets a notice that can only be
    // waved on: a `KILL` for it is refused, and the phone is told.
    assert_eq!(world.call(notify(Capabilities::default())).await, Outcome::Ok);
    let event = phone.next_event().await;
    assert_eq!(event.accepted_decisions(), [DecisionKind::Continue]);
    phone.decide(&event, DecisionKind::Kill, DecideOptions::default()).await.unwrap();
    assert_eq!(phone.wait_refused(&event.event_id).await, latch_proto::phone::RefusalReason::NotAccepted);
    assert_eq!(verdict(&answer(world.gate(Gate::bash(LOW))).await), (Verdict::Allow, DecidedBy::Policy));
    world.stop().await;
}

/// `away` with a duration ends by itself, and `status` says when.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn away_for_a_time_ends_in_the_daemon() {
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        settings.presence = FixedPresence::Present;
    })
    .await;
    let phone = world.pair("Test phone").await;
    let status = world.status().await;
    assert_eq!((status.away, status.away_reason, status.away_until_unix_ms), (false, AwayReason::Active, None));

    let before = latch_proto::ids::unix_ms();
    let away = Operation::Away { mode: AwayMode::On, duration_ms: Some(1500) };
    assert_eq!(world.call(away).await, Outcome::Ok);
    let status = world.status().await;
    assert_eq!((status.away_mode, status.away, status.away_reason), (AwayMode::On, true, AwayReason::ManualOn));
    let until = status.away_until_unix_ms.unwrap();
    assert!((before + 1500..=before + 6500).contains(&until), "{until} is not about {before} + 1500");
    // While it lasts, a request goes to the phone though somebody is at
    // the keyboard.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    // Nothing has to stay running for the mode to end.
    tokio::time::sleep(Duration::from_millis(until.saturating_sub(latch_proto::ids::unix_ms()) + 50)).await;
    let status = world.status().await;
    assert_eq!((status.away_mode, status.away, status.away_reason), (AwayMode::Auto, false, AwayReason::Active));
    assert_eq!(status.away_until_unix_ms, None);
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::Present));

    // Without a duration the configured time is used.
    assert_eq!(world.call(Operation::Away { mode: AwayMode::Off, duration_ms: None }).await, Outcome::Ok);
    let status = world.status().await;
    assert_eq!(status.away_reason, AwayReason::ManualOff);
    assert!(status.away_until_unix_ms.unwrap() > latch_proto::ids::unix_ms() + 60_000);
    // A duration means nothing with `auto`, and zero is no duration.
    for (mode, duration_ms) in [(AwayMode::Auto, Some(1000)), (AwayMode::On, Some(0))] {
        match world.call(Operation::Away { mode, duration_ms }).await {
            Outcome::Error { code: LocalErrorCode::BadRequest, .. } => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(world.status().await.away_mode, AwayMode::Off, "a refused request changes nothing");
    world.stop().await;
}

/// `status` says what is wrong: the relay, the quota, the policy file, and
/// where a waiting request comes from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reports_the_relay_the_quota_and_the_configuration() {
    // No relay at all.
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), None)).await.unwrap();
    let status = match common::call(daemon.socket_path(), Operation::Status).await {
        Outcome::Status { status } => status,
        other => panic!("{other:?}"),
    };
    assert!(!status.relay_connected);
    assert_eq!(status.relay_disconnect_reason, Some(RelayDisconnectReason::NotConfigured));
    assert!(status.relay_disconnected_since_unix_ms.is_some());
    assert_eq!((status.quota, status.config_problem.clone()), (None, None));
    daemon.shutdown().await;

    let relay = latch_dev_relay::Config { pushes_limit: Some(50), ..latch_dev_relay::Config::default() };
    let world = World::start_with(relay, |_| {}).await;
    let phone = world.pair("Test phone").await;
    let status = world.status().await;
    assert!(status.relay_connected);
    assert_eq!((status.relay_disconnect_reason, status.relay_disconnected_since_unix_ms), (None, None));
    let quota = status.quota.expect("the relay reported a quota at login");
    assert_eq!(quota.limit, Some(50));
    assert!(quota.used >= 1 && quota.resets_at_unix_ms > latch_proto::ids::unix_ms());

    // A waiting request says where it comes from, in the shown form.
    let secret = fake_secret();
    let mut request = Gate::bash(MEDIUM);
    request.cwd = Some(format!("/src/orders-api/API_TOKEN={secret}"));
    let gate = world.gate(request);
    let event = phone.next_event().await;
    let status = world.status().await;
    let pending = &status.pending[0];
    assert_eq!(pending.repository.as_deref(), Some("orders-api"));
    let cwd = pending.cwd.as_deref().unwrap();
    assert!(cwd.starts_with("/src/orders-api/") && !cwd.contains(&secret), "{cwd}");
    assert!(status.quota.unwrap().used > quota.used, "the push for the event is counted");
    phone.approve(&event).await;
    answer(gate).await;

    // A policy file that cannot be read: `status` says so at once, and
    // every action is asked about.
    std::fs::write(world.home.path().join("config.toml"), "this is not a policy file").unwrap();
    let problem = world.status().await.config_problem.expect("the broken file is reported");
    assert!(problem.contains("config.toml"), "{problem}");
    // Deny rules still deny, so "every action is asked about" would be wrong.
    assert!(
        problem.ends_with("Until this is fixed, every action that a deny rule does not deny is asked about"),
        "{problem}"
    );
    let gate = world.gate(Gate::bash(LOW));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    std::fs::remove_file(world.home.path().join("config.toml")).unwrap();
    assert_eq!(world.status().await.config_problem, None);
    world.stop().await;
}

/// A newer phone may send what this daemon does not know. A message of an
/// unknown type is ignored; a decision of an unknown kind is never acted
/// on. Either way the session moves on and the next decision counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_this_version_does_not_know_changes_nothing() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let gate = world.gate(Gate::bash(HIGH).max_wait(20_000));
    let event = phone.next_event().await;

    let unknown = serde_json::json!({"type": "stop_request", "session_id": "sess_42"});
    phone.send_plaintext(&event.event_id, serde_json::to_vec(&unknown).unwrap()).await.unwrap();
    world.wait_for_log(&["message.unknown", "stop_request"]).await;

    // A decision of a kind this version does not have. Its form is that of
    // a real one: with a known kind it is read, and refused only for its
    // signature.
    let integrity = serde_json::json!(event.integrity);
    let mut forged = serde_json::json!({
        "type": "decision",
        "decision": {
            "event_id": event.event_id,
            "workstation_id": event.workstation.id,
            "device_id": world.status().await.devices[0].device_id,
            "decision": "APPROVE",
            "action_sha256": integrity["action_sha256"],
            "pre_image_tree_sha256": integrity["pre_image_tree_sha256"],
            "decided_at_unix_ms": latch_proto::ids::unix_ms(),
            "nonce": "oKGio6SlpqeoqaqrrK2urw",
            "user_presence": "biometric",
            "signature": {"alg": "ES256", "sig": "AAAA"},
        },
    });
    phone.send_plaintext(&event.event_id, serde_json::to_vec(&forged).unwrap()).await.unwrap();
    world.wait_for_log(&["decision.refused", &event.event_id]).await;
    forged["decision"]["decision"] = "APPROVE_FOREVER".into();
    phone.send_plaintext(&event.event_id, serde_json::to_vec(&forged).unwrap()).await.unwrap();
    world.wait_for_log(&["decision.malformed", &event.event_id]).await;
    assert_eq!(world.status().await.pending.len(), 1, "the request still waits");

    // The session is in step: a real decision is read and applied.
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    world.stop().await;
}

/// Sends one line and reads one line on a raw connection.
fn exchange(stream: &mut BufReader<UnixStream>, line: &[u8]) -> serde_json::Value {
    stream.get_mut().write_all(line).unwrap();
    stream.get_mut().write_all(b"\n").unwrap();
    let mut answer = String::new();
    stream.read_line(&mut answer).unwrap();
    serde_json::from_str(&answer).unwrap_or_else(|e| panic!("{e}: {answer:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_that_are_too_large_or_unreadable_get_an_error_and_nothing_else_breaks() {
    let home = tempfile::tempdir().unwrap();
    let mut settings = common::settings(home.path(), None);
    settings.max_request_bytes = 4096;
    let daemon = Daemon::start(settings).await.unwrap();
    let socket = daemon.socket_path().to_owned();

    blocking(move || {
        let stream = UnixStream::connect(&socket).unwrap();
        stream.set_read_timeout(Some(STEP)).unwrap();
        let mut stream = BufReader::new(stream);

        // Over the limit: an error that names the request, so that the
        // caller stops waiting. A `gate` gets a verdict in place of the
        // error: what cannot be read is denied (`tests/security.rs`).
        let huge = format!("{{\"id\":\"big-1\",\"op\":\"notify\",\"pad\":\"{}\"}}", "x".repeat(100_000));
        let answer = exchange(&mut stream, huge.as_bytes());
        assert_eq!(answer["id"], "big-1");
        assert_eq!((answer["result"].as_str(), answer["code"].as_str()), (Some("error"), Some("bad_request")));
        assert!(answer["message"].as_str().unwrap().contains("4096"));
        let huge = format!("{{\"id\":\"big-2\",\"op\":\"gate\",\"pad\":\"{}\"}}", "x".repeat(100_000));
        let answer = exchange(&mut stream, huge.as_bytes());
        assert_eq!((answer["id"].as_str(), answer["result"].as_str()), (Some("big-2"), Some("gate")));
        assert_eq!(answer["outcome"]["verdict"], "deny");

        // The connection is still usable.
        let answer = exchange(&mut stream, br#"{"id":"2","op":"status"}"#);
        assert_eq!((answer["id"].as_str(), answer["result"].as_str()), (Some("2"), Some("status")));

        // Not JSON, an unknown operation, a missing field.
        for (line, id) in [
            (&b"this is not json"[..], ""),
            (&br#"{"id":"3","op":"no.such.op"}"#[..], "3"),
            (&br#"{"id":"4","op":"notify"}"#[..], "4"),
            (&br#"{"id":"5","op":"away","mode":"sometimes"}"#[..], "5"),
        ] {
            let answer = exchange(&mut stream, line);
            assert_eq!(answer["id"], id, "{answer}");
            assert_eq!(answer["code"], "bad_request", "{answer}");
        }

        // Several requests at once are answered, each under its own id.
        stream
            .get_mut()
            .write_all(b"{\"id\":\"a\",\"op\":\"status\"}\n{\"id\":\"b\",\"op\":\"devices.list\"}\n")
            .unwrap();
        let mut ids = Vec::new();
        for _ in 0..2 {
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            ids.push(serde_json::from_str::<serde_json::Value>(&line).unwrap()["id"].as_str().unwrap().to_owned());
        }
        ids.sort();
        assert_eq!(ids, ["a", "b"]);

        // A caller that closes its sending side still gets its answer.
        let stream = UnixStream::connect(&socket).unwrap();
        stream.set_read_timeout(Some(STEP)).unwrap();
        (&stream).write_all(b"{\"id\":\"last\",\"op\":\"status\"}").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer).unwrap();
        assert!(answer.starts_with("{\"id\":\"last\",\"result\":\"status\""), "{answer}");
    })
    .await;

    daemon.shutdown().await;
}

// To verify on macOS: this relies on the socket reporting that the peer is
// gone, which was checked on Linux only.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_that_goes_away_takes_its_request_with_it() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;

    let request = latch_proto::local::Request { id: "1".into(), operation: Gate::bash(MEDIUM).operation() };
    let mut line = serde_json::to_vec(&request).unwrap();
    line.push(b'\n');
    let mut hook = UnixStream::connect(world.socket()).unwrap();
    hook.write_all(&line).unwrap();
    let event = phone.next_event().await;
    assert_eq!(world.status().await.pending.len(), 1);

    // The hook's process is killed: its connection closes.
    drop(hook);
    phone.wait_resolved(&event.event_id).await;
    assert!(world.status().await.pending.is_empty());
    world.wait_for_log(&["gate.abandoned", &event.event_id]).await;

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_answers_the_hooks_that_wait() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;

    let waiting = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    let waiting_bypass = world.gate(Gate::bash(HIGH).bypass());
    phone.next_event().await;

    world.stop_daemon().await;
    // Each hook got an answer before the socket went away.
    assert_eq!(verdict(&answer(waiting).await), (Verdict::Ask, DecidedBy::Offline));
    assert_eq!(verdict(&answer(waiting_bypass).await), (Verdict::Deny, DecidedBy::Offline));
    // And the relay was told that the events are over.
    phone.wait_resolved(&event.event_id).await;
    assert!(!world.socket().exists());

    world.stop().await;
}
