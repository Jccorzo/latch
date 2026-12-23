//! Stopping an agent from the phone, end to end: the daemon, the reference
//! relay and the test phone, all real and all in this process.

#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use common::{settings, Gate, Phone, Proxy, World, STEP};
use latch_daemon::Daemon;
use latch_proto::command::{CommandOutcome, CommandRefusal, MAX_COMMAND_LIFETIME_MS};
use latch_proto::decision::{DecisionKind, UserPresence};
use latch_proto::event::Event;
use latch_proto::ids::{new_id, unix_ms, COMMAND_PREFIX, WORKSTATION_PREFIX};
use latch_proto::local::{DecidedBy, GateOutcome, Operation, Outcome, Verdict};
use latch_proto::phone::{DecisionOutcome, EndedBy, MessageRequest, MAX_CLOCK_SKEW_MS};
use latch_testphone::{AgentSession, DecideOptions, Item};

/// Medium risk with the default policy: asks, and needs no biometric check.
const MEDIUM: &str = "npm install left-pad";
/// Low risk: allowed by policy without asking anyone.
const LOW: &str = "ls -la";
const STOPPED: &str = "The user stopped this run from their phone.";

fn verdict(outcome: &GateOutcome) -> (Verdict, DecidedBy, bool) {
    (outcome.verdict, outcome.decided_by, outcome.stop_run)
}

async fn answer(gate: tokio::task::JoinHandle<GateOutcome>) -> GateOutcome {
    tokio::time::timeout(STEP, gate).await.expect("the gate is answered in time").expect("the gate task finishes")
}

fn count_in_log(world: &World, name: &str) -> usize {
    let wanted = format!("\"{name}\"");
    world.log().lines().filter(|line| line.contains(&wanted)).count()
}

fn relay_lines(world: &World, part: &str) -> usize {
    world.relay.log_lines().iter().filter(|line| line.contains(part)).count()
}

/// The harness says that the agent of [`session`] goes round in circles.
fn loop_notice() -> Operation {
    let Operation::Gate { agent, capabilities, .. } = Gate::bash(LOW).can_cancel().operation() else { unreachable!() };
    let info = latch_proto::event::LoopInfo {
        kind: latch_proto::event::LoopKind::Repeat,
        detail: "The same command failed five times.".into(),
        repeat_count: Some(5),
    };
    Operation::Notify { agent, notice: latch_proto::local::Notice::LoopDetected { info }, capabilities }
}

fn stored_grants(world: &World) -> String {
    std::fs::read_to_string(world.home.path().join("grants.json")).unwrap_or_default()
}

/// The phone allows [`MEDIUM`] for a time, once in `session-1` and once in
/// `session-2`.
async fn allow_similar_in_two_sessions(world: &World, phone: &Phone) {
    for session in ["session-1", "session-2"] {
        let asked = world.gate(Gate::bash(MEDIUM).session(session));
        let event = phone.next_event().await;
        let pattern_grant = Some(event.suggested_grants[0].clone());
        let similar = DecideOptions { pattern_grant, ..DecideOptions::default() };
        phone.decide(&event, DecisionKind::ApprovePattern, similar).await.unwrap();
        assert_eq!(verdict(&answer(asked).await).0, Verdict::Allow);
    }
    wait_until("both grants are on disk", || stored_grants(world).matches(MEDIUM).count() == 2).await;
}

/// The session every [`Gate`] belongs to unless it says otherwise.
fn session() -> AgentSession {
    AgentSession { harness: "claude-code".into(), session_id: "session-1".into() }
}

/// Stops [`session`] and returns the command's identifier.
async fn stop(phone: &Phone) -> String {
    let sent = phone.with(|p| p.stop(&session(), UserPresence::DeviceUnlocked)).await;
    sent.expect("the relay takes the stop").command.command_id
}

/// Seals a stop, for a test that decides when it is sent, and how often.
async fn sealed_stop(phone: &Phone) -> (String, MessageRequest) {
    phone
        .with(|p| {
            let command = p.stop_command(&session(), UserPresence::DeviceUnlocked);
            let (signed, request) = p.seal_command(command).expect("the phone can seal");
            (signed.command.command_id, request)
        })
        .await
}

async fn send(phone: &Phone, request: MessageRequest) {
    phone.with(move |p| p.send_message(&request)).await.expect("the relay takes the message");
}

/// A daemon that reaches its relay through a forwarder that can be cut.
async fn world_behind_a_proxy() -> (World, Proxy) {
    let relay = latch_dev_relay::Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
    let proxy = Proxy::start(relay.local_addr).await;
    let home = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(settings(home.path(), Some(&proxy.base_url))).await.unwrap();
    let world = World { relay, home, daemon: Some(daemon), phones: tempfile::tempdir().unwrap() };
    world.wait_connected(true).await;
    (world, proxy)
}

async fn restart(world: &mut World) {
    world.stop_daemon().await;
    let settings = settings(world.home.path(), Some(&world.relay.base_url));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
}

async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let give_up = Instant::now() + STEP;
    while !condition() {
        assert!(Instant::now() < give_up, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Breaks the daemon's connection and waits for the next login. Returns how
/// many stored decisions and messages the relay announced.
async fn log_in_again(world: &World, proxy: &Proxy) -> u64 {
    let logins = count_in_log(world, "relay.synced");
    proxy.cut_and_block();
    world.wait_connected(false).await;
    proxy.unblock();
    wait_until("another login", || count_in_log(world, "relay.synced") > logins).await;
    let log = world.log();
    let last = log.lines().rfind(|line| line.contains("relay.synced")).unwrap();
    serde_json::from_str::<serde_json::Value>(last).unwrap()["backlog"].as_u64().unwrap()
}

/// The wishes in the daemon's file.
fn stored_wishes(world: &World) -> Vec<serde_json::Value> {
    let Ok(bytes) = std::fs::read(world.home.path().join("stops.json")) else { return Vec::new() };
    let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    file["wishes"].as_array().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_what_waits_and_says_what_became_of_it() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let second = world.pair("Second phone").await;

    let waiting = world.gate(Gate::bash(MEDIUM).can_cancel());
    let event = phone.next_event().await;
    let other = world.gate(Gate::bash(MEDIUM).session("session-2"));
    let other_event = phone.next_event().await;
    let pushes = relay_lines(&world, "would push to");

    let command = stop(&phone).await;
    let outcome = answer(waiting).await;
    assert_eq!(verdict(&outcome), (Verdict::Deny, DecidedBy::Phone, true));
    assert_eq!(outcome.reason.as_deref(), Some(STOPPED));
    assert_eq!(outcome.event_id.as_deref(), Some(event.event_id.as_str()));
    // The phone is told that the run was ended, and both phones that the
    // question is over.
    assert_eq!(phone.wait_command(&command).await, (CommandOutcome::Stopped, None, None));
    let over = |by| (DecisionOutcome::Resolved, None, true, Some(by));
    assert_eq!(phone.wait_result(&event.event_id).await, over(EndedBy::ThisDevice));
    assert_eq!(second.wait_result(&event.event_id).await, over(EndedBy::OtherDevice));

    // Another session of the same agent is not touched.
    assert!(!other.is_finished());
    phone.approve(&other_event).await;
    assert_eq!(verdict(&answer(other).await), (Verdict::Allow, DecidedBy::Phone, false));

    // Agents ask for several calls at once. One that comes right after the
    // stop belongs to the same run.
    assert_eq!(verdict(&answer(world.gate(Gate::bash(LOW))).await), (Verdict::Deny, DecidedBy::Phone, true));

    // No push was used for the stop or for its result, and nothing is left
    // for the relay to deliver again.
    assert_eq!(relay_lines(&world, "would push to"), pushes);
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_harness_that_cannot_be_ended_is_not_reported_as_stopped() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let waiting = world.gate(Gate::bash(MEDIUM));
    phone.next_event().await;
    let command = stop(&phone).await;
    assert_eq!(verdict(&answer(waiting).await), (Verdict::Deny, DecidedBy::Phone, true));
    assert_eq!(phone.wait_command(&command).await, (CommandOutcome::Told, None, None));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_while_nothing_waits_is_kept_over_a_restart_for_the_next_request() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;

    let before = unix_ms();
    let command = stop(&phone).await;
    let (outcome, reason, until) = phone.wait_command(&command).await;
    assert_eq!((outcome, reason), (CommandOutcome::Kept, None));
    let until = until.expect("a kept stop says until when");
    assert!(until > before + 59 * 60_000 && until <= unix_ms() + 60 * 60_000, "{until}");
    // An observe-only request cannot carry it out, and leaves it.
    let mut observe = Gate::bash(LOW).operation();
    if let Operation::Gate { mode, .. } = &mut observe {
        *mode = latch_proto::local::GateMode::ObserveOnly;
    }
    assert!(matches!(world.call(observe).await, Outcome::Gate { outcome } if outcome.verdict == Verdict::Allow));

    restart(&mut world).await;
    // The session's next request is stopped, even one that policy allows.
    let next = answer(world.gate(Gate::bash(LOW).can_cancel())).await;
    assert_eq!(verdict(&next), (Verdict::Deny, DecidedBy::Phone, true));
    assert_eq!(next.reason.as_deref(), Some(STOPPED));
    // Only now is the phone told that the run was ended.
    assert_eq!(phone.wait_command(&command).await, (CommandOutcome::Stopped, None, None));
    let elsewhere = answer(world.gate(Gate::bash(LOW).session("session-2"))).await;
    assert_eq!(verdict(&elsewhere), (Verdict::Allow, DecidedBy::Policy, false));
    world.stop().await;
}

/// A grant is an approval that goes on working. The stop ends it, on disk
/// too: half a minute later, or after a restart, the agent would go on as
/// before otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_the_grants_of_its_session() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    allow_similar_in_two_sessions(&world, &phone).await;

    // Another request waits, so that the stop is given to it and not kept.
    let waiting = world.gate(Gate::bash("npm install right-pad"));
    phone.next_event().await;
    let command = stop(&phone).await;
    assert_eq!(verdict(&answer(waiting).await), (Verdict::Deny, DecidedBy::Phone, true));
    assert_eq!(phone.wait_command(&command).await.0, CommandOutcome::Told);
    wait_until("the stop is acknowledged", || relay_lines(&world, ": acknowledged") > 0).await;
    let left = stored_grants(&world);
    assert_eq!(left.matches(MEDIUM).count(), 1, "one grant is left: {left}");
    assert!(left.contains("session-2") && !left.contains("session-1"), "{left}");

    // The other session goes on under its grant, also after a restart.
    restart(&mut world).await;
    let elsewhere = answer(world.gate(Gate::bash(MEDIUM).session("session-2"))).await;
    assert_eq!(verdict(&elsewhere), (Verdict::Allow, DecidedBy::Policy, false));
    world.stop().await;
}

/// `KILL`, the answer to a loop notice, is a stop too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_ends_the_grants_of_its_session() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    allow_similar_in_two_sessions(&world, &phone).await;

    assert_eq!(world.call(loop_notice()).await, Outcome::Ok);
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Kill, DecideOptions::default()).await.unwrap();
    assert_eq!(phone.wait_result(&event.event_id).await.0, DecisionOutcome::Accepted);
    wait_until("one grant is left", || stored_grants(&world).matches(MEDIUM).count() == 1).await;
    let left = stored_grants(&world);
    assert!(left.contains("session-2") && !left.contains("session-1"), "{left}");

    // The other session goes on under its grant, also after a restart.
    restart(&mut world).await;
    let elsewhere = answer(world.gate(Gate::bash(MEDIUM).session("session-2"))).await;
    assert_eq!(verdict(&elsewhere), (Verdict::Allow, DecidedBy::Policy, false));
    world.stop().await;
}

/// The case the whole design is about: the phone approved, then stopped, and
/// the workstation hears both at once, the approval first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_does_not_overtake_a_later_stop() {
    let (world, proxy) = world_behind_a_proxy().await;
    let phone = world.pair("Test phone").await;
    let waiting = world.gate(Gate::bash(MEDIUM).can_cancel());
    let event = phone.next_event().await;

    proxy.cut_and_block();
    world.wait_connected(false).await;
    phone.approve(&event).await;
    let command = stop(&phone).await;
    proxy.unblock();

    assert_eq!(verdict(&answer(waiting).await), (Verdict::Deny, DecidedBy::Phone, true));
    assert_eq!(phone.wait_command(&command).await, (CommandOutcome::Stopped, None, None));
    // What the phone reads is what happened: the stop ended the request, and
    // the approval did not count.
    let mut seen = [phone.wait_result(&event.event_id).await, phone.wait_result(&event.event_id).await];
    seen.sort_by_key(|result| result.0 == DecisionOutcome::TooLate);
    assert_eq!(seen[0], (DecisionOutcome::Resolved, None, true, Some(EndedBy::ThisDevice)));
    assert_eq!(seen[1], (DecisionOutcome::TooLate, None, true, None));
    assert_eq!(count_in_log(&world, "event.ended"), 1);

    // Both were acknowledged: the next login brings nothing.
    assert_eq!(log_in_again(&world, &proxy).await, 0);
    world.stop().await;
}

/// The answer to an approval got lost, and the phone sends the same bytes
/// again when the event is long over. The relay says that it has them: a
/// "no such event" would make the phone use the number again, and its next
/// message, a stop, would be dropped as a repeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_approval_does_not_cost_the_phone_its_next_stop() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    let event_id = event.event_id.clone();
    let options = DecideOptions::default();
    let (_, envelope) =
        phone.with(move |p| p.seal_decision(&event, DecisionKind::Approve, options)).await.expect("the phone can seal");
    let post = |envelope: Vec<u8>, event_id: String| phone.with(move |p| p.send_envelope(&event_id, envelope));
    post(envelope.clone(), event_id.clone()).await.expect("the relay takes the approval");
    assert_eq!(verdict(&answer(gate).await), (Verdict::Allow, DecidedBy::Phone, false));
    phone.wait_result(&event_id).await;

    post(envelope, event_id).await.expect("the same request again is answered as the first was");
    let command_id = stop(&phone).await;
    assert_eq!(phone.wait_command(&command_id).await.0, CommandOutcome::Kept);
    assert_eq!(verdict(&answer(world.gate(Gate::bash(LOW))).await), (Verdict::Deny, DecidedBy::Phone, true));
    world.stop().await;
}

/// The daemon carries out the stop and cannot save the session it was read
/// with, as when it goes down in between. The relay delivers the command
/// again, and nothing is stopped a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_comes_again_is_carried_out_once() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let waiting = world.gate(Gate::bash(MEDIUM).can_cancel());
    phone.next_event().await;

    let devices = world.home.path().join("devices");
    let mode = |bits: u32| std::fs::set_permissions(&devices, std::fs::Permissions::from_mode(bits)).unwrap();
    mode(0o500);
    let command = stop(&phone).await;
    assert_eq!(verdict(&answer(waiting).await), (Verdict::Deny, DecidedBy::Phone, true));
    world.wait_for_log(&["message.not_saved"]).await;
    assert_eq!(relay_lines(&world, ": acknowledged"), 0, "a command that was not saved is not acknowledged");
    let stored = stored_wishes(&world);
    assert_eq!(stored.len(), 1, "the stop was written down before the session: {stored:?}");
    mode(0o700);

    restart(&mut world).await;
    assert_eq!(phone.wait_command(&command).await, (CommandOutcome::Stopped, None, None));
    wait_until("the relay is told", || relay_lines(&world, ": acknowledged") > 0).await;
    assert_eq!(count_in_log(&world, "command.taken"), 1);
    let again = stored_wishes(&world);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0]["at_unix_ms"], stored[0]["at_unix_ms"], "the repeat did not start the stop anew");
    world.stop().await;
}

/// The same fault while an approval is read: the daemon neither acts on it
/// nor acknowledges it, so it is not lost, and it counts when it comes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_that_could_not_be_saved_comes_again_and_counts_once() {
    let (world, proxy) = world_behind_a_proxy().await;
    let phone = world.pair("Test phone").await;
    let waiting = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;

    let devices = world.home.path().join("devices");
    let mode = |bits: u32| std::fs::set_permissions(&devices, std::fs::Permissions::from_mode(bits)).unwrap();
    mode(0o500);
    phone.approve(&event).await;
    world.wait_for_log(&["decision.not_saved"]).await;
    mode(0o700);
    assert!(!waiting.is_finished(), "nothing runs because of a decision that was not saved");

    proxy.cut_and_block();
    world.wait_connected(false).await;
    proxy.unblock();
    assert_eq!(verdict(&answer(waiting).await), (Verdict::Allow, DecidedBy::Phone, false));
    assert_eq!(phone.wait_result(&event.event_id).await.0, DecisionOutcome::Accepted);
    assert_eq!(count_in_log(&world, "event.ended"), 1);
    world.stop().await;
}

/// "Stop" as the answer to a loop notice waits for the session's next
/// request. The phone is told `accepted` only when a restart does not lose
/// it, and the relay keeps the answer until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_answers_a_notice_is_accepted_when_it_is_saved() {
    let (mut world, proxy) = world_behind_a_proxy().await;
    let phone = world.pair("Test phone").await;
    assert_eq!(world.call(loop_notice()).await, Outcome::Ok);
    let event = phone.next_event().await;

    let home = world.home.path().to_owned();
    let mode = |bits: u32| std::fs::set_permissions(&home, std::fs::Permissions::from_mode(bits)).unwrap();
    mode(0o500);
    phone.decide(&event, DecisionKind::Kill, DecideOptions::default()).await.unwrap();
    world.wait_for_log(&["event.not_settled"]).await;
    assert!(stored_wishes(&world).is_empty());
    // The relay delivers the answer again after every login: it was not
    // acknowledged, also not as a repeat.
    for _ in 0..2 {
        assert_eq!(log_in_again(&world, &proxy).await, 1);
    }
    let told = phone.poll().await.unwrap();
    assert!(told.is_empty(), "the phone was told something that is not so yet: {told:?}");
    assert_eq!(count_in_log(&world, "event.ended"), 0);

    mode(0o700);
    let accepted = (DecisionOutcome::Accepted, None, true, Some(EndedBy::ThisDevice));
    assert_eq!(phone.wait_result(&event.event_id).await, accepted);
    assert_eq!(stored_wishes(&world).len(), 1);
    restart(&mut world).await;
    let next = answer(world.gate(Gate::bash(LOW).can_cancel())).await;
    assert_eq!(verdict(&next), (Verdict::Deny, DecidedBy::Phone, true));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_with_the_pairing_of_the_phone_that_sent_it() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let command = stop(&phone).await;
    assert_eq!(phone.wait_command(&command).await.0, CommandOutcome::Kept);
    let revoke = Operation::DevicesRevoke { device_id: phone.device_id.clone() };
    assert_eq!(world.call(revoke).await, Outcome::Ok);
    assert!(stored_wishes(&world).is_empty());
    assert_eq!(verdict(&answer(world.gate(Gate::bash(LOW))).await), (Verdict::Allow, DecidedBy::Policy, false));
    restart(&mut world).await;
    assert_eq!(verdict(&answer(world.gate(Gate::bash(LOW))).await), (Verdict::Allow, DecidedBy::Policy, false));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_that_is_refused_changes_nothing_and_the_phone_is_alerted() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let waiting = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;

    let late = unix_ms() - MAX_CLOCK_SKEW_MS - MAX_COMMAND_LIFETIME_MS - 60_000;
    let refused = phone
        .with(move |p| {
            let fresh = p.stop_command(&session(), UserPresence::DeviceUnlocked);
            let none = latch_proto::command::Command { user_presence: UserPresence::None, ..fresh.clone() };
            let elsewhere = latch_proto::command::Command {
                command_id: new_id(COMMAND_PREFIX),
                workstation_id: new_id(WORKSTATION_PREFIX),
                ..fresh.clone()
            };
            let old = latch_proto::command::Command {
                command_id: new_id(COMMAND_PREFIX),
                issued_at_unix_ms: late,
                expires_at_unix_ms: late + MAX_COMMAND_LIFETIME_MS,
                ..fresh
            };
            let mut sent = Vec::new();
            for (command, why) in [
                (none, CommandRefusal::PresenceRequired),
                (elsewhere, CommandRefusal::WrongTarget),
                (old, CommandRefusal::Expired),
            ] {
                let (signed, mut request) = p.seal_command(command).unwrap();
                // The relay would not take the old one with its own time.
                request.expires_at_unix_ms = unix_ms() + 60_000;
                p.send_message(&request).unwrap();
                sent.push((signed.command.command_id, why));
            }
            // A command of a later version.
            let id = new_id(COMMAND_PREFIX);
            let text = serde_json::json!({
                "type": "command",
                "command": {"command_id": id, "command": "REWIND", "to": 3},
                "signature": {"alg": "ES256", "sig": ""},
            });
            let request = p.seal_message(text.to_string().as_bytes(), unix_ms() + 60_000).unwrap();
            p.send_message(&request).unwrap();
            sent.push((id, CommandRefusal::Unsupported));
            sent
        })
        .await;
    for (command, why) in refused {
        assert_eq!(phone.wait_command(&command).await, (CommandOutcome::Refused, Some(why), None));
    }
    // Every refusal asked for an alert: the user believes the agent stops.
    wait_until("four alerts", || {
        world.relay.log_lines().iter().filter(|l| l.contains("message msg_") && l.contains("alert")).count() == 4
    })
    .await;
    // The request still waits, and nothing is kept.
    assert!(!waiting.is_finished());
    assert!(stored_wishes(&world).is_empty());
    phone.approve(&event).await;
    assert_eq!(verdict(&answer(waiting).await), (Verdict::Allow, DecidedBy::Phone, false));
    world.stop().await;
}

/// The phone's request is sent again when the answer to it was lost, and the
/// bytes of an old one can come from anybody who recorded them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_message_sent_again_does_nothing() {
    let (world, proxy) = world_behind_a_proxy().await;
    let phone = world.pair("Test phone").await;
    let (command, request) = sealed_stop(&phone).await;
    send(&phone, request.clone()).await;
    assert_eq!(phone.wait_command(&command).await.0, CommandOutcome::Kept);
    send(&phone, request.clone()).await;
    // Under another identifier the relay cannot know that it is the same.
    let other = MessageRequest { message_id: new_id(latch_proto::ids::MESSAGE_PREFIX), ..request };
    send(&phone, other).await;
    world.wait_for_log(&["open.failed"]).await;
    assert_eq!(count_in_log(&world, "command.taken"), 1);
    assert_eq!(stored_wishes(&world).len(), 1);
    // The pairing is as it was.
    assert_eq!(count_in_log(&world, "session.broken.sent"), 0);
    drop(proxy);
    world.stop().await;
}

/// A stop also answers a question about the run that no request waits on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_a_loop_notice_and_reaches_the_next_request() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    assert_eq!(world.call(loop_notice()).await, Outcome::Ok);
    let event: Event = phone.next_event().await;
    let command = stop(&phone).await;
    assert_eq!(phone.wait_result(&event.event_id).await.3, Some(EndedBy::ThisDevice));
    // The run is not ended yet, and the phone is not told that it is.
    assert_eq!(phone.wait_command(&command).await.0, CommandOutcome::Kept);
    // "Let it go on", from a phone that had not heard, comes too late.
    let options = DecideOptions { presence: UserPresence::Biometric, ..DecideOptions::default() };
    let _ = phone.decide(&event, DecisionKind::Continue, options).await;
    assert_eq!(
        verdict(&answer(world.gate(Gate::bash(LOW).can_cancel())).await),
        (Verdict::Deny, DecidedBy::Phone, true)
    );
    assert_eq!(phone.wait_command(&command).await.0, CommandOutcome::Stopped);
    let left = phone.poll().await.unwrap();
    assert!(left.iter().all(|item| !matches!(item, Item::Failed { .. })), "{left:?}");
    world.stop().await;
}
