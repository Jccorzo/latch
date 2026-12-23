//! Against the real daemon, the reference relay and the test phone.

#![cfg(unix)]

#[path = "../../latch-daemon/tests/common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::{blocking, settings, World, STEP};
use latch_daemon::Daemon;
use latch_embed::{
    Agent, ApprovalRequest, AsyncLatch, Embedder, Latch, Notice, RunOutcome, Source, Unavailable, Verdict,
};
use latch_proto::decision::DecisionKind;
use latch_proto::event::EventType;
use latch_proto::json_text::JsonText;
use latch_testphone::DecideOptions;
use serde_json::json;

fn latch(world: &World) -> Latch {
    Latch::new(Embedder::new("example-ade", "1.4.0")).with_home(world.home.path()).with_call_limit(STEP)
}

fn agent(session: &str, label: &str) -> Agent {
    Agent::new(session).label(label).harness("example-agent").harness_version("2.0").repository("orders-api")
}

fn install(agent: &Agent) -> ApprovalRequest {
    ApprovalRequest::new(agent, "bash").command("npm install left-pad").wait_at_most(STEP)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_phone_answers_two_agents() {
    let world = World::start().await;
    let latch = latch(&world);
    let before = blocking({
        let latch = latch.clone();
        move || latch.status().unwrap()
    })
    .await;
    assert!(!before.is_paired() && !before.asks_phone());
    assert_eq!(before.daemon_version, env!("CARGO_PKG_VERSION"));

    let phone = world.pair("Embed phone").await;
    let status = blocking({
        let (latch, before) = (latch.clone(), before.clone());
        move || latch.wait_for_change(&before, STEP).unwrap().expect("pairing changes the state")
    })
    .await;
    assert!(status.asks_phone());
    assert_eq!(status.devices[0].label, "Embed phone");

    // Two agents ask at once. The phone can tell them apart.
    let left = latch.request_approval(install(&agent("ses_left", "left pane")));
    let first = phone.next_event().await;
    let right = latch.request_approval(install(&agent("ses_right", "right pane")).command("git push --force"));
    let second = phone.next_event().await;
    let shown = first.agent.clone().unwrap();
    assert_eq!((shown.adapter.as_str(), shown.harness.as_str()), ("embed", "example-agent"));
    assert_eq!(shown.session_id, "ses_left");
    assert_eq!(shown.launched_by.as_deref(), Some("example-ade (left pane)"));
    assert_eq!(shown.repo_name.as_deref(), Some("orders-api"));
    assert_eq!(second.agent.clone().unwrap().launched_by.as_deref(), Some("example-ade (right pane)"));
    let waiting = blocking({
        let latch = latch.clone();
        move || latch.status().unwrap().pending
    })
    .await;
    let commands: Vec<_> = waiting.iter().filter_map(|p| p.command.as_deref()).collect();
    assert!(commands.contains(&"npm install left-pad") && commands.contains(&"git push --force"), "{commands:?}");

    // Answered in the other order: each handle gets its own answer.
    let text = "Open a pull request instead.";
    let options = DecideOptions { steer_text: Some(text.into()), ..Default::default() };
    phone.decide(&second, DecisionKind::Steer, options).await.unwrap();
    let denied = blocking(move || right.wait()).await;
    assert_eq!(denied.verdict, Verdict::Deny { message: Some(text.into()) });
    assert_eq!(left.try_decision(), None);
    phone.approve(&first).await;
    let allowed = blocking(move || left.wait()).await;
    assert_eq!((allowed.verdict, allowed.source), (Verdict::Allow, Source::Phone));
    assert_eq!(allowed.event_id, Some(first.event_id));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answering_in_the_application_clears_the_phone() {
    let world = World::start().await;
    let phone = world.pair("Embed phone").await;
    // The blocking flavour, cancelled.
    let handle = latch(&world).request_approval(install(&agent("ses_1", "one")));
    let event = phone.next_event().await;
    assert_eq!(handle.cancel(), None);
    phone.wait_resolved(&event.event_id).await;
    // The async flavour, dropped.
    let approval = AsyncLatch::from(latch(&world)).request_approval(install(&agent("ses_1", "one")));
    let event = phone.next_event().await;
    drop(approval);
    phone.wait_resolved(&event.event_id).await;
    assert!(world.status().await.pending.is_empty());
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edited_arguments_reach_the_embedder_that_asked_for_them() {
    let world = World::start().await;
    let phone = world.pair("Embed phone").await;
    let latch = AsyncLatch::from(latch(&world));
    let args = json!({"command": "npm install left-pad", "dry_run": false});
    let approval = latch.request_approval(install(&agent("ses_1", "one")).args(args).accept_edited_args());
    let event = phone.next_event().await;
    let edited = json!({"command": "npm install --dry-run", "dry_run": true});
    let options = DecideOptions { edited_args: Some(JsonText::from_value(&edited).unwrap()), ..Default::default() };
    phone.decide(&event, DecisionKind::EditArgs, options).await.unwrap();
    assert_eq!(approval.await.verdict, Verdict::AllowEdited { args: edited });
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_reach_the_phone() {
    let world = World::start().await;
    let phone = world.pair("Embed phone").await;
    let latch = AsyncLatch::from(latch(&world));
    let agent = agent("ses_1", "one");
    latch.notify(&agent, Notice::Attention { message: "Which region?".into() }).await.unwrap();
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::Attention);
    assert_eq!(event.attention.unwrap().message, "Which region?");
    let done = Notice::Finished {
        outcome: RunOutcome::Completed,
        message: Some("Tests pass.".into()),
        duration: Some(Duration::from_secs(61)),
    };
    latch.notify(&agent, done).await.unwrap();
    let event = phone.next_event().await;
    assert_eq!(event.event_type, EventType::RunComplete);
    let summary = event.run_summary.unwrap();
    assert_eq!((summary.outcome.as_str(), summary.duration_ms), ("completed", Some(61_000)));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_latch_works_across_a_restart_of_the_daemon() {
    let mut world = World::start().await;
    let phone = world.pair("Embed phone").await;
    let latch = latch(&world);
    let waiting = latch.request_approval(install(&agent("ses_1", "one")));
    phone.next_event().await;

    let stopping = Instant::now();
    world.stop_daemon().await;
    let decision = blocking(move || waiting.wait()).await;
    assert_eq!(decision.verdict, Verdict::NoOpinion);
    assert!(stopping.elapsed() < STEP, "the end of the daemon ends the wait");
    let check = |latch: Latch| blocking(move || latch.check());
    assert_eq!(check(latch.clone()).await, Err(Unavailable::NotRunning));

    let daemon = Daemon::start(settings(world.home.path(), Some(&world.relay.base_url))).await.unwrap();
    world.daemon = Some(daemon);
    world.wait_connected(true).await;
    assert!(check(latch.clone()).await.is_ok());
    let handle = latch.request_approval(install(&agent("ses_1", "one")));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(blocking(move || handle.wait()).await.verdict, Verdict::Allow);
    world.stop().await;
}
