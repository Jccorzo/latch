//! End to end: the daemon, the reference relay and the test phone, all real
//! and all in this process. Requests go through the local socket with the
//! same client the hooks use.

#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use common::{blocking, fake_secret, Conn, Gate, Proxy, World, STEP};
use latch_daemon::store::StoreError;
use latch_daemon::{Daemon, StartError};
use latch_proto::decision::{DecisionKind, GrantScope, PatternGrant, UserPresence};
use latch_proto::event::{AgentInfo, EventType, RiskLevel, RunSummary};
use latch_proto::local::{AwayMode, DecidedBy, GateOutcome, LocalErrorCode, Notice, Operation, Outcome, Verdict};
use latch_proto::phone::RefusalReason;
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
    assert_eq!(verdict(&medium), (Verdict::Ask, DecidedBy::Offline));
    assert_eq!(medium.reason, None);

    // Bypass mode: the harness would not ask, so the answer is deny.
    let bypass = answer(world.gate(Gate::bash(HIGH).bypass())).await;
    assert_eq!(verdict(&bypass), (Verdict::Deny, DecidedBy::Offline));
    assert!(bypass.reason.as_deref().unwrap().contains("no phone is paired"), "{:?}", bypass.reason);

    // In bypass mode, policy asks only from high risk up.
    let bypass_medium = answer(world.gate(Gate::bash(MEDIUM).bypass())).await;
    assert_eq!(verdict(&bypass_medium), (Verdict::Allow, DecidedBy::Policy));

    assert!(started.elapsed() < Duration::from_secs(5), "nothing here waits for anyone");
    assert_eq!(pushes(&world), 0);
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_relay_the_daemon_still_answers() {
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(common::settings(home.path(), None)).await.unwrap();
    let socket = daemon.socket_path().to_owned();

    match common::call(&socket, Operation::Hello { client: "test".into(), local_protocol_version: 0 }).await {
        Outcome::Hello { local_protocol_version: 0, daemon_version } => assert!(!daemon_version.is_empty()),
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
    let edited = json!({"command": "npm install left-pad@1.3.0"});
    let edit = DecideOptions { edited_args: Some(edited.clone()), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::EditArgs, edit).await.unwrap();
    let outcome = answer(gate).await;
    assert_eq!(verdict(&outcome), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(outcome.edited_args, Some(edited));

    // Approve with a pattern: this call runs, and the next one that matches
    // is allowed by the grant without a push.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    let grant = PatternGrant { pattern: "npm install *".into(), ttl_seconds: 600, scope: GrantScope::Session };
    let with_grant = DecideOptions { pattern_grant: Some(grant), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::ApprovePattern, with_grant).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));
    let pushes_before = pushes(&world);
    let granted = answer(world.gate(Gate::bash("npm install is-odd"))).await;
    assert_eq!(verdict(&granted), (Verdict::Allow, DecidedBy::Policy));
    assert_eq!(pushes(&world), pushes_before);
    // The grant is for that session only.
    let mut other_session = Gate::bash("npm install is-odd").max_wait(300);
    other_session.session_id = "session-2".into();
    assert_eq!(verdict(&answer(world.gate(other_session)).await), (Verdict::Ask, DecidedBy::Timeout));
    // And it is on disk, with nothing but the pattern and where it applies.
    let stored = std::fs::read_to_string(world.home.path().join("grants.json")).unwrap();
    assert!(stored.contains("npm install *") && stored.contains("session-1"), "{stored}");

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
    // An approval that only says "biometric" is refused too: it must be
    // signed by the key the phone keeps behind the biometric check.
    let claimed = DecideOptions { sign_with_wrong_key: true, ..biometric() };
    phone.decide(&event, DecisionKind::Approve, claimed).await.unwrap();
    assert_eq!(phone.wait_refused(&event.event_id).await, RefusalReason::BadSignature);
    assert_eq!(world.status().await.pending.len(), 1);
    assert!(!gate.is_finished());
    // The same approval with biometric presence is accepted.
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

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
    // The other phone learns that the event is over, and its own late
    // answer is not taken.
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
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::Offline));
    match world.call(Operation::DevicesRevoke { device_id: kept.device_id.clone() }).await {
        Outcome::Error { code: LocalErrorCode::NotFound, .. } => {}
        other => panic!("{other:?}"),
    }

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
    proxy.cut_and_block();
    world.wait_connected(false).await;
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
    assert_eq!(world.call(Operation::Away { mode: AwayMode::On }).await, Outcome::Ok);
    // `Paired` and one event were sealed so far.
    assert_eq!(stored_send_seq(&world, &phone.device_id), 2);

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
    assert_eq!(stored_send_seq(&world, &phone.device_id), 3);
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
    assert_eq!(action.args.as_ref().unwrap()["env"]["MODE"], "full");
    assert_ne!(action.args.as_ref().unwrap()["env"]["API_TOKEN"], json!(secret));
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
    let edit = DecideOptions { edited_args: Some(json!({"command": "true"})), ..DecideOptions::default() };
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
    // The phone is told that the event is over.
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
    assert_eq!(world.call(Operation::Away { mode: AwayMode::Off }).await, Outcome::Ok);
    let status = world.status().await;
    assert_eq!((status.away_mode, status.away), (AwayMode::Off, false));
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::Present));
    // With no prompt in the harness and no phone, the answer is deny.
    let bypass = answer(world.gate(Gate::bash(HIGH).bypass())).await;
    assert_eq!(verdict(&bypass), (Verdict::Deny, DecidedBy::Present));
    assert!(bypass.reason.is_some());
    assert_eq!(pushes(&world), pushes_before);

    assert_eq!(world.call(Operation::Away { mode: AwayMode::Auto }).await, Outcome::Ok);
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
    assert_eq!(world.call(Operation::Notify { agent: agent(), notice }).await, Outcome::Ok);
    assert_eq!(pushes(&world), pushes_before);

    // In bypass mode the harness has no prompt, so the phone is asked even
    // though somebody may be at the keyboard.
    let gate = world.gate(Gate::bash(HIGH).bypass());
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone));

    // `away on` overrides the detector.
    assert_eq!(world.call(Operation::Away { mode: AwayMode::On }).await, Outcome::Ok);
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

/// The diff an adapter sends with a gate reaches the phone within the
/// protocol's inline limit, with what was hidden or left out named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_diff_says_what_the_phone_does_not_see() {
    use latch_proto::event::{DiffSummary, HunkEncoding, InlineHunks, INLINE_PATCH_MAX_BYTES};
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let secret = fake_secret();
    let hunks = |text: String| Some(InlineHunks { encoding: HunkEncoding::Plain, data: text.into_bytes() });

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
    let patch = String::from_utf8(diff.inline_hunks.as_ref().unwrap().data.clone()).unwrap();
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
    assert_eq!(diff.inline_hunks.as_ref().unwrap().data.len(), INLINE_PATCH_MAX_BYTES);
    assert!(!diff.patch_omitted && !event.redacted);
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(verdict(&answer(gate).await), (Verdict::Deny, DecidedBy::Phone));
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
    assert_eq!(world.call(Operation::Notify { agent: agent(), notice }).await, Outcome::Ok);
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
    assert_eq!(world.call(Operation::Notify { agent: sub_agent, notice }).await, Outcome::Ok);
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
    assert_eq!(world.call(Operation::Notify { agent: agent(), notice }).await, Outcome::Ok);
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
    assert_eq!(verdict(&outcome), (Verdict::Ask, DecidedBy::Policy));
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
        Outcome::PairCode { code, device_label, .. } => {
            assert_eq!(code, phone_code);
            assert_eq!(device_label, "Declined phone");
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
    assert_eq!(verdict(&answer(world.gate(Gate::bash(MEDIUM))).await), (Verdict::Ask, DecidedBy::Offline));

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
        // caller stops waiting and fails open.
        let huge = format!("{{\"id\":\"big-1\",\"op\":\"gate\",\"pad\":\"{}\"}}", "x".repeat(100_000));
        let answer = exchange(&mut stream, huge.as_bytes());
        assert_eq!(answer["id"], "big-1");
        assert_eq!((answer["result"].as_str(), answer["code"].as_str()), (Some("error"), Some("bad_request")));
        assert!(answer["message"].as_str().unwrap().contains("4096"));

        // The connection is still usable.
        let answer = exchange(&mut stream, br#"{"id":"2","op":"status"}"#);
        assert_eq!((answer["id"].as_str(), answer["result"].as_str()), (Some("2"), Some("status")));

        // Not JSON, an unknown operation, a missing field.
        for (line, id) in [
            (&b"this is not json"[..], ""),
            (&br#"{"id":"3","op":"no.such.op"}"#[..], "3"),
            (&br#"{"id":"4","op":"gate"}"#[..], "4"),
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
