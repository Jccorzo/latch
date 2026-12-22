//! The same API for programs that use tokio.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{timeout_at, Instant};

use crate::approval::{Reporter, Shared};
#[cfg(unix)]
use crate::place::connect_failed;
use crate::place::io_failed;
use crate::types::*;
use crate::wire::{self, Greeting};
use crate::{interim, ms_until, Canceller, Config, Latch};

#[cfg(unix)]
type Stream = tokio::net::UnixStream;

/// There is no transport here yet, so none of these is ever opened.
#[cfg(not(unix))]
type Stream = tokio::net::TcpStream;

#[cfg(unix)]
async fn open_stream(config: &Config) -> Result<Stream, Unavailable> {
    Stream::connect(config.socket()).await.map_err(|e| connect_failed(&config.home, &e))
}

#[cfg(not(unix))]
async fn open_stream(_config: &Config) -> Result<Stream, Unavailable> {
    Err(Unavailable::NotSupported)
}

struct Conn {
    stream: Stream,
    buffer: Vec<u8>,
    next_id: u64,
    daemon_version: String,
}

impl Conn {
    async fn open(config: &Config) -> Result<Conn, Unavailable> {
        let stream = open_stream(config).await?;
        let mut conn = Conn { stream, buffer: Vec::new(), next_id: 1, daemon_version: String::new() };
        let mut why = String::new();
        for version in wire::VERSIONS {
            let answer = conn.call(|id| wire::hello(id, &config.embedder, *version)).await?;
            match wire::read_greeting(&answer)? {
                Greeting::Welcome(daemon_version) => {
                    conn.daemon_version = daemon_version;
                    return Ok(conn);
                }
                Greeting::OtherVersion(message) => why = message,
            }
        }
        Err(Unavailable::Incompatible(why))
    }

    async fn call(&mut self, line: impl FnOnce(u64) -> Vec<u8>) -> Result<Value, Unavailable> {
        let id = self.next_id;
        self.next_id += 1;
        self.stream.write_all(&line(id)).await.map_err(|e| io_failed(&e))?;
        loop {
            let line = self.read_line().await?;
            if let Some(answer) = wire::answer_to(id, &line)? {
                return Ok(answer);
            }
        }
    }

    async fn read_line(&mut self) -> Result<Vec<u8>, Unavailable> {
        let mut searched = 0;
        loop {
            if let Some(at) = self.buffer[searched..].iter().position(|b| *b == b'\n') {
                let rest = self.buffer.split_off(searched + at + 1);
                return Ok(std::mem::replace(&mut self.buffer, rest));
            }
            searched = self.buffer.len();
            if searched > wire::MAX_LINE {
                return Err(Unavailable::Failed("the daemon's answer is too long".into()));
            }
            match self.stream.read_buf(&mut self.buffer).await {
                Ok(0) => return Err(io_failed(&std::io::ErrorKind::UnexpectedEof.into())),
                Ok(_) => {}
                Err(e) => return Err(io_failed(&e)),
            }
        }
    }
}

/// [`Latch`] for tokio programs. The calls behave the same; see there.
///
/// It must be used inside a tokio runtime with its input/output and time
/// drivers enabled, which is what `#[tokio::main]` gives.
#[derive(Debug, Clone)]
pub struct AsyncLatch {
    config: Config,
}

impl From<Latch> for AsyncLatch {
    fn from(latch: Latch) -> Self {
        AsyncLatch { config: latch.config }
    }
}

impl AsyncLatch {
    /// See [`Latch::new`].
    pub fn new(embedder: Embedder) -> Self {
        Latch::new(embedder).into()
    }

    /// See [`Latch::connect`].
    pub async fn connect(embedder: Embedder) -> Result<Self, Unavailable> {
        let latch = AsyncLatch::new(embedder);
        latch.check().await?;
        Ok(latch)
    }

    /// See [`Latch::with_home`].
    pub fn with_home(self, home: impl Into<PathBuf>) -> Self {
        Latch { config: self.config }.with_home(home).into()
    }

    /// See [`Latch::with_call_limit`].
    pub fn with_call_limit(self, limit: Duration) -> Self {
        Latch { config: self.config }.with_call_limit(limit).into()
    }

    /// See [`Latch::check`].
    pub async fn check(&self) -> Result<String, Unavailable> {
        self.limited(async { Ok(Conn::open(&self.config).await?.daemon_version) }).await
    }

    /// See [`Latch::status`].
    pub async fn status(&self) -> Result<Status, Unavailable> {
        self.limited(async { wire::read_status(&Conn::open(&self.config).await?.call(wire::status).await?) }).await
    }

    /// See [`Latch::wait_for_change`].
    pub async fn wait_for_change(&self, previous: &Status, limit: Duration) -> Result<Option<Status>, Unavailable> {
        let until = Instant::now().checked_add(limit);
        loop {
            let status = self.status().await?;
            if status != *previous {
                return Ok(Some(status));
            }
            let left = until.map_or(interim::POLL_EVERY, |until| until.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return Ok(None);
            }
            tokio::time::sleep(left.min(interim::POLL_EVERY)).await;
        }
    }

    /// See [`Latch::notify`].
    pub async fn notify(&self, agent: &Agent, notice: Notice) -> Result<(), Unavailable> {
        self.limited(async {
            let mut conn = Conn::open(&self.config).await?;
            wire::read_ok(&conn.call(|id| wire::notify(id, &self.config.embedder, agent, &notice)).await?)
        })
        .await
    }

    /// See [`Latch::request_approval`]. The request is sent whether or not
    /// the result is awaited.
    pub fn request_approval(&self, request: ApprovalRequest) -> AsyncApproval {
        let shared = Shared::new();
        let reporter = Reporter(shared.clone());
        let config = self.config.clone();
        let deadline = Instant::now() + request.wait;
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let task = runtime.spawn(async move {
                    let decision = ask(&config, &request, deadline).await;
                    reporter.0.decide(decision.unwrap_or_else(|why| Decision::no_opinion(Source::Unavailable(why))));
                });
                let task = task.abort_handle();
                // Ending the task closes its connection. When the request is
                // settled already, the task is over too.
                let _ = shared.connected(Box::new(move || task.abort()));
            }
            Err(_) => shared.decide(Decision::no_opinion(Source::Unavailable(Unavailable::Failed(
                "this is not running inside a tokio runtime".into(),
            )))),
        }
        AsyncApproval { shared }
    }

    async fn limited<T>(&self, work: impl Future<Output = Result<T, Unavailable>>) -> Result<T, Unavailable> {
        tokio::time::timeout(self.config.call_limit, work).await.unwrap_or(Err(Unavailable::NotResponding))
    }
}

async fn ask(config: &Config, request: &ApprovalRequest, deadline: Instant) -> Result<Decision, Unavailable> {
    let greeted_by = deadline.min(Instant::now() + config.call_limit);
    let mut conn = timeout_at(greeted_by, Conn::open(config)).await.unwrap_or(Err(Unavailable::NotResponding))?;
    let max_wait_ms = ms_until(deadline.into_std());
    match timeout_at(deadline, conn.call(|id| wire::gate(id, &config.embedder, request, max_wait_ms))).await {
        Ok(answer) => Ok(wire::read_decision(&answer?, request.accepts_edited_args)),
        Err(_) => Ok(Decision::no_opinion(Source::Timeout)),
    }
}

/// A request for a decision, in progress. Await it for the [`Decision`].
///
/// Dropping it cancels the request, so it works as you would expect inside
/// `tokio::select!`: when the other branch wins, the phone stops asking. To
/// learn whether a decision had arrived at the same moment, wait on
/// `&mut approval` and call [`AsyncApproval::cancel`].
#[must_use = "dropping this cancels the request"]
pub struct AsyncApproval {
    shared: Arc<Shared>,
}

impl AsyncApproval {
    /// See [`ApprovalHandle::cancel`](crate::ApprovalHandle::cancel).
    pub fn cancel(self) -> Option<Decision> {
        self.shared.cancel()
    }

    /// See [`ApprovalHandle::canceller`](crate::ApprovalHandle::canceller).
    pub fn canceller(&self) -> Canceller {
        Canceller(self.shared.clone())
    }
}

impl Future for AsyncApproval {
    type Output = Decision;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Decision> {
        self.shared.poll(context)
    }
}

impl Drop for AsyncApproval {
    fn drop(&mut self) {
        self.shared.cancel();
    }
}
