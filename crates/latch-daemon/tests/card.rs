//! The state of the agents on a phone's lock screen, end to end: reports to
//! the daemon, sealed states over the reference relay, and the test phone
//! that opens them.

#![cfg(unix)]

mod common;

use std::time::Duration;

use common::{settings, Gate, World, STEP};
use latch_crypto::CryptoError;
use latch_daemon::Daemon;
use latch_proto::card::{CardQuestion, CardText, CardWork, CARD_STEP_MS};
use latch_proto::decision::DecisionKind;
use latch_proto::event::{AgentInfo, EventType};
use latch_proto::ids::unix_ms;
use latch_proto::local::{
    AwayMode, DecidedBy, GateOutcome, Notice, Operation, Outcome, RunRef, RunReport, TurnEnd, Verdict,
};
use latch_testphone::{Card, DecideOptions};

/// Medium risk with the default policy: asks, and needs no biometric check.
const MEDIUM: &str = "npm install left-pad";

fn agent(session: &str) -> AgentInfo {
    let Operation::Gate { agent, .. } = Gate::bash(MEDIUM).session(session).operation() else { unreachable!() };
    agent
}

fn run(turn: &str, followed: bool) -> RunRef {
    RunRef { turn_id: Some(turn.to_owned()), followed }
}

async fn report(world: &World, session: &str, turn: &str, report: RunReport) {
    let told = world.call(Operation::Run { agent: agent(session), run: run(turn, true), report }).await;
    assert!(matches!(told, Outcome::Ok), "{told:?}");
}

fn ended(how: TurnEnd) -> RunReport {
    RunReport::TurnEnded { how, still_working: Some(Vec::new()) }
}

async fn answer(gate: tokio::task::JoinHandle<GateOutcome>) -> GateOutcome {
    tokio::time::timeout(STEP, gate).await.expect("the gate is answered in time").expect("the gate task finishes")
}

fn is_running(card: Option<&Card>) -> bool {
    matches!(card, Some(card) if matches!(card.state.work, CardWork::Running { .. }))
}

fn is_done(card: Option<&Card>) -> bool {
    matches!(card, Some(card) if matches!(card.state.work, CardWork::Done { .. }))
}

fn waits(card: Option<&Card>, count: u32) -> bool {
    let work = card.map(|card| &card.state.work);
    matches!(work, Some(CardWork::WaitingForYou { pending_count, .. }) if *pending_count == count)
}

fn updates(world: &World) -> usize {
    world.relay.log_lines().iter().filter(|line| line.contains("live_activity.update")).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_that_wants_the_card_sees_the_agents_start_wait_and_end() {
    let world = World::start().await;
    let phone = world.pair("phone").await;
    let other = world.pair("other phone").await;
    let before = unix_ms();
    report(&world, "a", "t1", RunReport::TurnStarted).await;
    // Nobody asked for the card, so nothing about the agents leaves.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(updates(&world), 0);
    assert!(phone.with(|p| p.poll()).await.unwrap().card.is_none());

    phone.want_card(true).await;
    let card = phone.wait_card(is_running).await.unwrap();
    assert_eq!(card.away_since_unix_ms, None);
    let CardWork::Running { running_count, work_began_at_unix_ms } = card.state.work else { unreachable!() };
    assert_eq!(running_count, 1);
    assert!((before..=unix_ms()).contains(&work_began_at_unix_ms));
    assert!(other.with(|p| p.poll()).await.unwrap().card.is_none(), "this one did not ask");

    // A request that waits, with what it asks for.
    let gate = world.gate(Gate::bash(MEDIUM).session("a").in_turn("t1"));
    let card = phone.wait_card(|card| waits(card, 1)).await.unwrap();
    let event = phone.next_event().await;
    let CardWork::WaitingForYou { question, first_expires_at_unix_ms, .. } = card.state.work else { unreachable!() };
    assert_eq!(first_expires_at_unix_ms, event.integrity.expires_at_unix_ms);
    let CardQuestion::Asked(asked) = question else { panic!("the question fits and was sent here") };
    assert_eq!(asked.event_id, event.event_id);
    assert_eq!(asked.action_sha256, event.integrity.action_sha256);
    assert!(matches!(&asked.text, CardText::Whole { command: Some(command), .. } if command == MEDIUM));

    // Answered with nothing but what the card holds, by the same call as
    // from the app, and checked by the same rules.
    let answered = phone.with(move |p| p.decide_on_card(&asked, DecisionKind::Approve, DecideOptions::default()));
    answered.await.expect("the decision is sent");
    let outcome = answer(gate).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Allow, DecidedBy::Phone));
    phone.wait_card(is_running).await;

    report(&world, "a", "t1", ended(TurnEnd::Completed)).await;
    phone.wait_card(is_done).await;
    phone.want_card(false).await;
    phone.wait_card(|card| card.is_none()).await;
    world.stop().await;
}

/// The command reads as another one than it is. The card shows it and takes a
/// no, and no yes.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_reads_as_another_takes_only_a_no_on_the_card() {
    let world = World::start().await;
    let phone = world.pair("phone").await;
    phone.want_card(true).await;
    let gate = world.gate(Gate::bash(&format!("{MEDIUM} # \u{202e}tset")).session("a").in_turn("t1"));
    let card = phone.wait_card(|card| waits(card, 1)).await.unwrap();
    let CardWork::WaitingForYou { question: CardQuestion::Asked(asked), .. } = card.state.work else {
        panic!("the question fits")
    };
    assert!(matches!(&asked.text, CardText::Whole { .. }) && !asked.can_approve());
    let again = asked.clone();
    let refused = phone.with(move |p| p.decide_on_card(&again, DecisionKind::Approve, DecideOptions::default())).await;
    assert!(matches!(refused, Err(latch_testphone::Error::NotOnTheCard)), "{refused:?}");
    let sent = phone.with(move |p| p.decide_on_card(&asked, DecisionKind::Deny, DecideOptions::default())).await;
    sent.expect("the decision is sent");
    let outcome = answer(gate).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Phone));
    world.stop().await;
}

/// Nothing happens on the workstation while the card is off, so the state is
/// the one from before. The phone must not wait for the next regular word.
#[tokio::test(flavor = "multi_thread")]
async fn a_card_that_is_turned_off_and_on_shows_the_agents_again() {
    let world = World::start().await;
    let phone = world.pair("phone").await;
    phone.want_card(true).await;
    report(&world, "a", "t1", RunReport::TurnStarted).await;
    phone.wait_card(is_running).await;
    phone.want_card(false).await;
    phone.wait_card(|card| card.is_none()).await;
    phone.want_card(true).await;
    phone.wait_card(is_running).await;
    world.stop().await;
}

/// Of two states a phone keeps the one with the later time. So the time goes
/// on after a restart, also when the clock was set back a little meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_after_the_clock_was_set_back_does_not_make_the_card_old() {
    let mut world = World::start().await;
    let phone = world.pair("phone").await;
    let relay = world.relay.base_url.clone();
    phone.want_card(true).await;
    report(&world, "a", "t1", RunReport::TurnStarted).await;
    let before = phone.wait_card(is_running).await.unwrap().state.said_at_unix_ms;
    world.stop_daemon().await;
    // What the daemon would have written with a clock two minutes ahead.
    let file = world.home.path().join("card.json");
    let ahead = before + 120_000;
    let restart = |said: u64| {
        std::fs::write(&file, serde_json::json!({"version": 1, "said_at_unix_ms": said}).to_string()).unwrap();
        Daemon::start(settings(world.home.path(), Some(&relay)))
    };
    let daemon = restart(ahead).await.unwrap();
    world.daemon = Some(daemon);
    report(&world, "a", "t2", RunReport::TurnStarted).await;
    let later = move |card: Option<&Card>| card.is_some_and(|card| card.state.said_at_unix_ms != before);
    let after = phone.wait_card(later).await.unwrap().state.said_at_unix_ms;
    assert!(after > ahead, "{after} is not later than {ahead}");
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_shown_while_the_phones_are_switched_off() {
    let world = World::start().await;
    let phone = world.pair("phone").await;
    phone.want_card(true).await;
    report(&world, "a", "t1", RunReport::TurnStarted).await;
    phone.wait_card(is_running).await;
    let away = |mode| Operation::Away { mode, duration_ms: None };
    assert!(matches!(world.call(away(AwayMode::Off)).await, Outcome::Ok));
    phone.wait_card(|card| card.is_none()).await;
    assert!(matches!(world.call(away(AwayMode::On)).await, Outcome::Ok));
    phone.wait_card(is_running).await;
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_ends_is_said_and_the_next_one_tells_everything_again() {
    let (world, proxy) = World::start_behind_a_proxy().await;
    let phone = world.pair("phone").await;
    phone.want_card(true).await;
    report(&world, "a", "t1", RunReport::TurnStarted).await;
    let before = phone.wait_card(is_running).await.unwrap();

    proxy.cut_and_block();
    let away = phone.wait_card(|card| card.is_some_and(|card| card.away_since_unix_ms.is_some())).await.unwrap();
    assert_eq!(away.state, before.state, "the last word of the workstation stays, with its time");
    // What happens meanwhile is told after the login, although nothing
    // changes then.
    report(&world, "a", "t1", ended(TurnEnd::Interrupted)).await;
    world.wait_connected(false).await;
    proxy.unblock();
    let back = phone.wait_card(is_done).await.unwrap();
    assert_eq!(back.away_since_unix_ms, None);
    assert!(back.state.said_at_unix_ms > before.state.said_at_unix_ms);
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_without_all_hooks_is_named_and_not_guessed_about() {
    let world = World::start().await;
    let phone = world.pair("phone").await;
    phone.want_card(true).await;
    let Operation::Gate { agent, capabilities, .. } = Gate::bash(MEDIUM).session("old").operation() else {
        unreachable!()
    };
    let notice = Notice::Attention { message: "Waiting for your next prompt.".into() };
    let notify = Operation::Notify { agent, notice, capabilities, run: Some(run("t1", false)) };
    assert!(matches!(world.call(notify).await, Outcome::Ok));
    let status = world.status().await;
    assert_eq!(status.not_followed, ["claude-code"]);
    let word = status.agents.map(|state| state.work);
    assert!(matches!(word, Some(CardWork::Unknown { .. })), "the daemon has just started: {word:?}");
    // Its requests are still shown.
    let gate = world.gate(Gate::bash(MEDIUM).session("old"));
    phone.wait_card(|card| waits(card, 1)).await;
    let status = world.status().await;
    let Some(CardWork::WaitingForYou { pending_count: 1, question, .. }) = status.agents.map(|state| state.work) else {
        panic!("the request is counted")
    };
    assert_eq!(question, CardQuestion::NotHere, "status has its own list of requests");
    assert_eq!(phone.next_event().await.event_type, EventType::Attention);
    let event = phone.next_event().await;
    phone.approve(&event).await;
    answer(gate).await;
    world.stop().await;
}

/// The workstation's key moves on after a day, and the phone follows with the
/// first state it opens. What was recorded before is closed on both sides.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_moves_on_after_a_day_and_the_phone_follows() {
    let mut world = World::start().await;
    let phone = world.pair("phone").await;
    let relay = world.relay.base_url.clone();
    phone.want_card(true).await;
    report(&world, "a", "t1", RunReport::TurnStarted).await;
    let recorded = phone.wait_card(is_running).await.unwrap().sealed;
    assert_eq!(recorded[1..5], [0; 4], "the step of the key stands in clear");
    let again = recorded.clone();
    assert!(phone.with(move |p| p.open_card(&again)).await.is_ok(), "it opens any number of times");

    // The key has been in use for a day when the daemon starts again.
    world.stop_daemon().await;
    let file = world.home.path().join("devices").join(format!("{}.json", phone.device_id));
    let mut stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(stored["session"]["card_chain"]["step"], 0);
    stored["card_key_since_unix_ms"] = (unix_ms() - CARD_STEP_MS).into();
    std::fs::write(&file, stored.to_string()).unwrap();
    world.daemon = Some(Daemon::start(settings(world.home.path(), Some(&relay))).await.unwrap());
    world.wait_for_log(&["card.key_moved", "\"step\":1"]).await;
    report(&world, "a", "t2", RunReport::TurnStarted).await;
    phone.wait_card(|card| card.is_some_and(|card| card.sealed[1..5] == [0, 0, 0, 1])).await;
    assert_eq!(phone.with(|p| p.card_step()).await, Some(1));
    let refused = phone.with(move |p| p.open_card(&recorded)).await.unwrap_err();
    assert_eq!(refused.to_string(), CryptoError::TooOld(0).to_string());
    world.stop().await;
}

/// A phone that was paired before there was a card has no key for it, on
/// either side.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_pairing_gets_no_card_until_it_is_paired_again() {
    let mut world = World::start().await;
    let phone = world.pair("phone").await;
    let relay = world.relay.base_url.clone();
    world.stop_daemon().await;
    let file = world.home.path().join("devices").join(format!("{}.json", phone.device_id));
    let mut stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert!(stored["session"].as_object_mut().unwrap().remove("card_chain").is_some());
    std::fs::write(&file, stored.to_string()).unwrap();
    world.daemon = Some(Daemon::start(settings(world.home.path(), Some(&relay))).await.unwrap());
    world.wait_connected(true).await;

    let status = world.status().await;
    assert!(!status.devices[0].card_needs_pairing, "the phone did not ask for the card");
    phone.want_card(true).await;
    world.wait_for_log(&["card.wanted", "\"devices\":1"]).await;
    report(&world, "a", "t1", RunReport::TurnStarted).await;
    assert!(world.status().await.devices[0].card_needs_pairing);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(phone.with(|p| p.poll()).await.unwrap().card.is_none());
    // Everything else works as before.
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(answer(gate).await.verdict, Verdict::Allow);
    world.stop().await;
}
