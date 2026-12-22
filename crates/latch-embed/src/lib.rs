//! Latch inside your own application.
//!
//! For editors, agent orchestrators and terminal multiplexers that run
//! coding agents themselves. Latch lets the user answer an agent's request
//! from their phone; this crate asks Latch for that answer, tells it about
//! finished and waiting agents, and reports its state.
//!
//! ```no_run
//! use latch_embed::{Agent, ApprovalRequest, Embedder, Latch, Verdict};
//!
//! let latch = Latch::new(Embedder::new("example-ade", "1.4.0"));
//! let agent = Agent::new("session-81f2").label("left pane").harness("example-agent");
//!
//! let request = ApprovalRequest::new(&agent, "bash").command("npm publish");
//! let decision = latch.request_approval(request).wait();
//! match decision.verdict {
//!     Verdict::Allow => { /* run it */ }
//!     Verdict::Deny { message } => { /* give `message` to the agent */ }
//!     // Latch is not installed, nobody answered, ...
//!     _ => { /* your own prompt decides */ }
//! }
//! ```
//!
//! # Your own prompt at the same time
//!
//! Show your prompt next to the request and use whichever answers first.
//! When it is yours, call [`ApprovalHandle::cancel`]: the phone then stops
//! asking. `examples/embed` in the repository is a whole program that does
//! this.
//!
//! # When something goes wrong
//!
//! No function here panics on what the daemon does or waits without a limit.
//! Asking for approval never fails: whatever is wrong, the answer is
//! [`Verdict::NoOpinion`] and [`Decision::source`] says why. The rule for
//! the caller is one sentence: **on no opinion, do what you would do without
//! Latch.** Never read it as a yes.
//!
//! # Connections
//!
//! Every call opens a connection of its own, so there is nothing to connect
//! again when the daemon restarts: the next call finds the new one. A
//! request that was waiting when the daemon stopped ends with no opinion. It
//! is not sent again by itself, because the user may have seen it already.
//!
//! # Async
//!
//! With the feature `tokio`, `AsyncLatch` offers the same calls for tokio
//! programs. Without it, no async runtime is linked. The blocking flavour
//! uses one thread for each call in progress.
//!
//! # What this crate cannot do
//!
//! It cannot answer a request on the user's behalf, and never will: it only
//! asks. See `docs/embed.md` in the repository for the protocol below this
//! crate, its security notes and what is missing from it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg_attr(not(unix), allow(dead_code))]
mod approval;
#[cfg(feature = "tokio")]
mod asynch;
#[cfg(unix)]
mod blocking;
mod interim;
#[cfg_attr(not(unix), allow(dead_code))]
mod place;
mod types;
#[cfg_attr(not(unix), allow(dead_code))]
mod wire;

use std::path::PathBuf;
use std::time::{Duration, Instant};

pub use approval::{ApprovalHandle, Canceller};
#[cfg(feature = "tokio")]
pub use asynch::{AsyncApproval, AsyncLatch};
pub use types::{
    Agent, ApprovalRequest, AwayMode, Decision, Diff, Embedder, Notice, PairedDevice, PendingRequest, RunOutcome,
    Source, Status, StuckKind, Unavailable, Verdict,
};

/// How long a call that needs no person may take.
const CALL_LIMIT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
struct Config {
    embedder: Embedder,
    home: PathBuf,
    call_limit: Duration,
}

impl Config {
    #[cfg(unix)]
    fn socket(&self) -> PathBuf {
        self.home.join("latchd.sock")
    }
}

/// The way to the Latch daemon on this machine. Cheap to create and to
/// clone, and usable from several threads.
#[derive(Debug, Clone)]
pub struct Latch {
    config: Config,
}

impl Latch {
    /// Prepares to talk to the daemon, without talking to it yet. Use this
    /// when your application starts: Latch may be started later.
    pub fn new(embedder: Embedder) -> Self {
        Latch { config: Config { embedder, home: place::default_home(), call_limit: CALL_LIMIT } }
    }

    /// As [`Latch::new`], and checks that the daemon can be used.
    pub fn connect(embedder: Embedder) -> Result<Self, Unavailable> {
        let latch = Latch::new(embedder);
        latch.check()?;
        Ok(latch)
    }

    /// Uses this Latch home directory instead of `$LATCH_HOME` or
    /// `~/.latch`.
    pub fn with_home(mut self, home: impl Into<PathBuf>) -> Self {
        self.config.home = home.into();
        self
    }

    /// How long [`Latch::check`], [`Latch::status`] and [`Latch::notify`]
    /// may take, and how long the daemon may take to say hello before a
    /// request for approval gives up. The default is 3 seconds.
    pub fn with_call_limit(mut self, limit: Duration) -> Self {
        self.config.call_limit = limit.clamp(Duration::from_millis(1), Duration::from_secs(3600));
        self
    }

    /// Checks that the daemon runs and speaks a version this crate knows.
    /// Returns the daemon's version.
    pub fn check(&self) -> Result<String, Unavailable> {
        self.call(|conn, _| Ok(conn.daemon_version.clone()))
    }

    /// Asks for the daemon's state.
    pub fn status(&self) -> Result<Status, Unavailable> {
        self.call(|conn, deadline| wire::read_status(&conn.call(wire::status, deadline)?))
    }

    /// Waits until the state differs from `previous`, for at most `limit`.
    /// `Ok(None)` means that nothing changed. A daemon that stops ends the
    /// wait with an error.
    ///
    /// Today this asks once a second; see "Proposed additions" in
    /// `docs/embed.md`. A change that is undone within a second is missed.
    pub fn wait_for_change(&self, previous: &Status, limit: Duration) -> Result<Option<Status>, Unavailable> {
        let until = Instant::now().checked_add(limit);
        loop {
            let status = self.status()?;
            if status != *previous {
                return Ok(Some(status));
            }
            let left = until.map_or(interim::POLL_EVERY, |until| until.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return Ok(None);
            }
            std::thread::sleep(left.min(interim::POLL_EVERY));
        }
    }

    /// Tells the user something that needs no decision.
    ///
    /// `Ok` means that the daemon took the notice, not that a phone got it:
    /// the daemon drops notices while the user is at the workstation or no
    /// phone can be reached, and does not say so.
    pub fn notify(&self, agent: &Agent, notice: Notice) -> Result<(), Unavailable> {
        let (embedder, agent) = (self.config.embedder.clone(), agent.clone());
        self.call(move |conn, deadline| {
            wire::read_ok(&conn.call(|id| wire::notify(id, &embedder, &agent, &notice), deadline)?)
        })
    }

    /// Asks for a decision on an action. Returns at once; the handle gives
    /// the answer.
    pub fn request_approval(&self, request: ApprovalRequest) -> ApprovalHandle {
        let deadline = Instant::now() + request.wait;
        let shared = approval::Shared::new();
        self.start(request, shared.clone(), deadline);
        ApprovalHandle::new(shared, deadline)
    }

    /// Runs one call on a thread of its own, and waits for it with a limit.
    /// The thread is there for `connect`, which has no time limit of its own
    /// and blocks when a stuck daemon's queue is full.
    #[cfg(unix)]
    fn call<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut blocking::Conn, Instant) -> Result<T, Unavailable> + Send + 'static,
    ) -> Result<T, Unavailable> {
        let config = self.config.clone();
        let deadline = Instant::now() + config.call_limit;
        let (done, result) = std::sync::mpsc::sync_channel(1);
        let run = move || {
            let conn = blocking::Conn::open(&config.home, &config.socket(), &config.embedder, deadline, |_| Ok(()));
            let _ = done.send(conn.and_then(|mut conn| work(&mut conn, deadline)));
        };
        thread(run)?;
        match result.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Unavailable::NotResponding),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(Unavailable::Failed("the call ended without an answer".into()))
            }
        }
    }

    #[cfg(not(unix))]
    fn call<T>(&self, _work: impl FnOnce(&mut NoConn, Instant) -> Result<T, Unavailable>) -> Result<T, Unavailable> {
        Err(Unavailable::NotSupported)
    }

    #[cfg(unix)]
    fn start(&self, request: ApprovalRequest, shared: std::sync::Arc<approval::Shared>, deadline: Instant) {
        let config = self.config.clone();
        let reporter = approval::Reporter(shared.clone());
        // When no thread can be started, the reporter is dropped with the
        // closure, and that ends the request.
        let _ = thread(move || {
            let decision = ask(&config, &request, &reporter.0, deadline);
            reporter.0.decide(decision.unwrap_or_else(|why| Decision::no_opinion(Source::Unavailable(why))));
        });
    }

    #[cfg(not(unix))]
    fn start(&self, _request: ApprovalRequest, shared: std::sync::Arc<approval::Shared>, _deadline: Instant) {
        shared.decide(Decision::no_opinion(Source::Unavailable(Unavailable::NotSupported)));
    }
}

/// Stands in for a connection where there is no transport. It is never made.
#[cfg(not(unix))]
struct NoConn {
    daemon_version: String,
}

#[cfg(not(unix))]
impl NoConn {
    fn call(&mut self, _: impl FnOnce(u64) -> Vec<u8>, _: Instant) -> Result<serde_json::Value, Unavailable> {
        Err(Unavailable::NotSupported)
    }
}

#[cfg(unix)]
fn thread(run: impl FnOnce() + Send + 'static) -> Result<(), Unavailable> {
    std::thread::Builder::new()
        .name("latch-embed".into())
        .spawn(run)
        .map(drop)
        .map_err(|e| Unavailable::Failed(format!("no thread could be started: {e}")))
}

/// Milliseconds until `deadline`, for `max_wait_ms`.
#[cfg(any(unix, feature = "tokio"))]
fn ms_until(deadline: Instant) -> u64 {
    u64::try_from(deadline.saturating_duration_since(Instant::now()).as_millis()).unwrap_or(u64::MAX)
}

/// Sends a request for approval and waits for the answer.
#[cfg(unix)]
fn ask(
    config: &Config,
    request: &ApprovalRequest,
    shared: &std::sync::Arc<approval::Shared>,
    deadline: Instant,
) -> Result<Decision, Unavailable> {
    let greeted_by = deadline.min(Instant::now() + config.call_limit);
    let mut conn = blocking::Conn::open(&config.home, &config.socket(), &config.embedder, greeted_by, |stream| {
        let other = stream.try_clone().map_err(|e| place::io_failed(&e))?;
        let hang_up = move || {
            let _ = other.shutdown(std::net::Shutdown::Both);
        };
        if shared.connected(Box::new(hang_up)) {
            Ok(())
        } else {
            Err(Unavailable::Failed("cancelled".into()))
        }
    })?;
    match conn.call(|id| wire::gate(id, &config.embedder, request, ms_until(deadline)), deadline) {
        Ok(answer) => Ok(wire::read_decision(&answer, request.accepts_edited_args)),
        Err(Unavailable::NotResponding) => Ok(Decision::no_opinion(Source::Timeout)),
        Err(other) => Err(other),
    }
}

/// Compiles the Rust example in the documentation.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/embed.md")]
struct Documentation;
