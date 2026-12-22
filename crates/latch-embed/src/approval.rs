//! A request that waits for its answer.
//!
//! Exactly one of three things happens to a request, whichever is first: a
//! decision arrives, its time runs out, or it is cancelled. [`Shared`] is the
//! one place where that is settled.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::types::{Decision, Source, Unavailable};

enum State {
    Waiting,
    Decided(Decision),
    Cancelled,
}

struct Inner {
    state: State,
    /// Closes the connection. Closing it is what tells the daemon to
    /// withdraw the request.
    hang_up: Option<Box<dyn FnOnce() + Send>>,
    /// Wakes a task that waits for the decision.
    #[cfg(feature = "tokio")]
    waker: Option<std::task::Waker>,
}

pub(crate) struct Shared {
    inner: Mutex<Inner>,
    changed: Condvar,
}

impl Shared {
    pub(crate) fn new() -> Arc<Shared> {
        Arc::new(Shared {
            inner: Mutex::new(Inner {
                state: State::Waiting,
                hang_up: None,
                #[cfg(feature = "tokio")]
                waker: None,
            }),
            changed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Nothing that can panic runs while the lock is held.
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Stores how to close the connection. Returns false, and does not keep
    /// it, when nobody waits any more.
    pub(crate) fn connected(&self, hang_up: Box<dyn FnOnce() + Send>) -> bool {
        let mut inner = self.lock();
        let waiting = matches!(inner.state, State::Waiting);
        if waiting {
            inner.hang_up = Some(hang_up);
        }
        waiting
    }

    fn end(&self, state: State) {
        let mut inner = self.lock();
        if !matches!(inner.state, State::Waiting) {
            return;
        }
        inner.state = state;
        let hang_up = inner.hang_up.take();
        #[cfg(feature = "tokio")]
        let waker = inner.waker.take();
        drop(inner);
        self.changed.notify_all();
        if let Some(hang_up) = hang_up {
            hang_up();
        }
        #[cfg(feature = "tokio")]
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Settles the request, unless it is settled already.
    pub(crate) fn decide(&self, decision: Decision) {
        self.end(State::Decided(decision));
    }

    pub(crate) fn cancel(&self) -> Option<Decision> {
        self.end(State::Cancelled);
        match &self.lock().state {
            State::Decided(decision) => Some(decision.clone()),
            _ => None,
        }
    }

    pub(crate) fn now(&self) -> Option<Decision> {
        read(&self.lock().state)
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn poll(&self, context: &mut std::task::Context<'_>) -> std::task::Poll<Decision> {
        let mut inner = self.lock();
        match read(&inner.state) {
            Some(decision) => std::task::Poll::Ready(decision),
            None => {
                inner.waker = Some(context.waker().clone());
                std::task::Poll::Pending
            }
        }
    }

    fn wait_until(&self, until: Instant) -> Option<Decision> {
        let mut inner = self.lock();
        loop {
            if let Some(decision) = read(&inner.state) {
                return Some(decision);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            inner = self.changed.wait_timeout(inner, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
    }
}

fn read(state: &State) -> Option<Decision> {
    match state {
        State::Waiting => None,
        State::Decided(decision) => Some(decision.clone()),
        State::Cancelled => Some(Decision::no_opinion(Source::Cancelled)),
    }
}

/// Held by whoever fetches the answer. When it is dropped without one, for
/// example after a panic, the request still ends.
pub(crate) struct Reporter(pub(crate) Arc<Shared>);

impl Drop for Reporter {
    fn drop(&mut self) {
        self.0.decide(Decision::no_opinion(Source::Unavailable(Unavailable::Failed(
            "the request ended without an answer".into(),
        ))));
    }
}

/// A request for a decision, in progress.
///
/// Dropping the handle cancels the request.
#[must_use = "dropping the handle cancels the request"]
pub struct ApprovalHandle {
    shared: Arc<Shared>,
    deadline: Instant,
}

impl ApprovalHandle {
    pub(crate) fn new(shared: Arc<Shared>, deadline: Instant) -> Self {
        ApprovalHandle { shared, deadline }
    }

    /// Waits for the decision. It returns at the latest when the time given
    /// with [`ApprovalRequest::wait_at_most`](crate::ApprovalRequest::wait_at_most)
    /// is over, with [`Verdict::NoOpinion`](crate::Verdict::NoOpinion).
    pub fn wait(&self) -> Decision {
        self.shared.wait_until(self.deadline).unwrap_or_else(|| self.time_out())
    }

    /// Waits for the decision for at most `limit`. `None` means that the
    /// request is still open.
    pub fn wait_timeout(&self, limit: Duration) -> Option<Decision> {
        let until = Instant::now().checked_add(limit).map_or(self.deadline, |until| until.min(self.deadline));
        self.shared.wait_until(until).or_else(|| (Instant::now() >= self.deadline).then(|| self.time_out()))
    }

    /// The decision, if there is one already. Never waits.
    pub fn try_decision(&self) -> Option<Decision> {
        self.wait_timeout(Duration::ZERO)
    }

    /// Stops the request because the user answered in your own prompt, or
    /// the agent went away. The phone stops showing it.
    ///
    /// Returns the decision when one had arrived first. Use that one, not
    /// the answer from your prompt: both cannot count, and this is the one
    /// place that knows which came first.
    pub fn cancel(self) -> Option<Decision> {
        self.shared.cancel()
    }

    /// Cancels the request from another thread while this one waits.
    pub fn canceller(&self) -> Canceller {
        Canceller(self.shared.clone())
    }

    fn time_out(&self) -> Decision {
        self.shared.decide(Decision::no_opinion(Source::Timeout));
        self.shared.now().expect("the request was just settled")
    }
}

impl Drop for ApprovalHandle {
    fn drop(&mut self) {
        self.shared.cancel();
    }
}

/// Cancels a request from anywhere. See [`ApprovalHandle::canceller`].
#[derive(Clone)]
pub struct Canceller(pub(crate) Arc<Shared>);

impl Canceller {
    /// As [`ApprovalHandle::cancel`]. The waiting side then gets
    /// [`Source::Cancelled`].
    pub fn cancel(&self) -> Option<Decision> {
        self.0.cancel()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Verdict;

    fn allow() -> Decision {
        Decision { verdict: Verdict::Allow, source: Source::Phone, event_id: None }
    }

    /// The answer in the application and the answer on the phone race. Both
    /// sides must agree on which one counted.
    #[test]
    fn cancelling_and_deciding_at_once_has_one_winner() {
        for _ in 0..500 {
            let shared = Shared::new();
            let other = shared.clone();
            let phone = std::thread::spawn(move || other.decide(allow()));
            let had_arrived = shared.cancel();
            phone.join().unwrap();
            let seen = shared.now().unwrap();
            match had_arrived {
                Some(decision) => assert_eq!(seen, decision),
                None => assert_eq!(seen.source, Source::Cancelled),
            }
        }
    }

    #[test]
    fn a_request_nobody_works_on_any_more_ends() {
        let shared = Shared::new();
        drop(Reporter(shared.clone()));
        assert!(matches!(shared.now().unwrap().source, Source::Unavailable(Unavailable::Failed(_))));
        // It does not replace an answer that was there.
        let shared = Shared::new();
        shared.decide(allow());
        drop(Reporter(shared.clone()));
        assert_eq!(shared.now(), Some(allow()));
    }

    #[test]
    fn the_connection_is_closed_once_and_not_kept_after_the_end() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let closed = Arc::new(AtomicU32::new(0));
        let count = closed.clone();
        let shared = Shared::new();
        assert!(shared.connected(Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        })));
        shared.cancel();
        shared.cancel();
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert!(!shared.connected(Box::new(|| {})), "a cancelled request must not be sent");
    }
}
