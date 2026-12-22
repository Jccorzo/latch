//! The tokio flavour, for the ways it differs from the blocking one.

#![cfg(unix)]

mod support;

use std::time::{Duration, Instant};

use latch_embed::{AsyncLatch, Source, Unavailable, Verdict};
use support::*;

fn latch(home: &std::path::Path) -> AsyncLatch {
    AsyncLatch::new(embedder()).with_home(home).with_call_limit(Duration::from_millis(300))
}

#[tokio::test]
async fn a_request_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let served = daemon(dir.path(), |caller| {
        let gate = caller.greet().unwrap();
        caller.answer(&gate, gate_answer("allow"));
    });
    let decision = latch(dir.path()).request_approval(request()).await;
    assert_eq!((decision.verdict, decision.source), (Verdict::Allow, Source::Phone));
    served.join().unwrap();
}

#[tokio::test]
async fn failures_are_states_and_not_hangs() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(latch(dir.path()).status().await, Err(Unavailable::NotRunning));
    let served = daemon(dir.path(), |caller| while caller.read().is_some() {});
    assert_eq!(latch(dir.path()).check().await, Err(Unavailable::NotResponding));
    served.join().unwrap();
    let served = daemon(dir.path(), |caller| {
        caller.greet().unwrap();
        assert!(caller.read().is_none());
    });
    let decision = latch(dir.path()).request_approval(request().wait_at_most(Duration::from_millis(150))).await;
    assert_eq!((decision.verdict, decision.source), (Verdict::NoOpinion, Source::Timeout));
    served.join().unwrap();
}

/// The pattern the documentation recommends: the embedder's own prompt in
/// one branch, Latch in the other.
#[tokio::test]
async fn losing_a_select_withdraws_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let (asked, was_asked) = tokio::sync::oneshot::channel();
    let served = daemon(dir.path(), move |caller| {
        caller.greet().unwrap();
        asked.send(()).unwrap();
        let started = Instant::now();
        assert!(caller.read().is_none());
        started.elapsed()
    });
    let approval = latch(dir.path()).request_approval(request());
    tokio::select! {
        decision = approval => panic!("{decision:?}"),
        answered_here = was_asked => answered_here.unwrap(),
    }
    let closed_after = tokio::task::spawn_blocking(move || served.join().unwrap()).await.unwrap();
    assert!(closed_after < Duration::from_secs(2));
}

#[test]
fn outside_a_runtime_the_answer_is_no_opinion() {
    let dir = tempfile::tempdir().unwrap();
    let approval = latch(dir.path()).request_approval(request());
    let decision = approval.cancel().expect("it was settled at once");
    assert_eq!(decision.verdict, Verdict::NoOpinion);
    assert!(matches!(decision.source, Source::Unavailable(Unavailable::Failed(_))));
}
