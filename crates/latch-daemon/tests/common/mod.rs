//! Shared by the end-to-end tests: a real relay (`latch-dev-relay`) on a
//! loopback port, a real daemon in a temporary home directory, and the test
//! phone. Nothing here stands in for one of our own protocols.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latch_daemon::config::{RelayUrl, Settings};
use latch_daemon::Daemon;
use latch_dev_relay::{Relay, RelayHandle};
use latch_proto::command::{CommandOutcome, CommandRefusal};
use latch_proto::decision::{DecisionKind, DecisionRef, SignedDecision};
use latch_proto::event::{AgentInfo, Capabilities, Event};
use latch_proto::local::{ActionInput, DaemonStatus, GateOutcome, Operation, Outcome, RunRef};
use latch_proto::phone::{DecisionOutcome, EndedBy, RefusalReason};
use latch_testphone::{Card, DecideOptions, Item, TestPhone};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// The longest any single step of a test may take.
pub const STEP: Duration = Duration::from_secs(20);

/// Settings for a test daemon: the given relay and short waits.
pub fn settings(home: &Path, relay_base_url: Option<&str>) -> Settings {
    let mut settings = Settings::for_home(home);
    settings.relay = relay_base_url.map(|url| RelayUrl::parse(url).expect("a loopback relay URL"));
    settings.label = Some("test workstation".into());
    settings.reconnect_min = Duration::from_millis(20);
    settings.reconnect_max = Duration::from_millis(100);
    settings.relay_connect_timeout = Duration::from_secs(5);
    settings.relay_accept_wait = Duration::from_secs(5);
    settings.log_level = latch_daemon::log::Level::Debug;
    settings
}

/// A relay, a home directory and a daemon.
pub struct World {
    pub relay: RelayHandle,
    pub home: tempfile::TempDir,
    pub daemon: Option<Daemon>,
    /// Directories for test phones.
    pub phones: tempfile::TempDir,
}

impl World {
    /// Starts a relay and a daemon that uses it, and waits for the daemon
    /// to log in.
    pub async fn start() -> World {
        World::start_with(latch_dev_relay::Config::default(), |_| {}).await
    }

    pub async fn start_with(relay: latch_dev_relay::Config, adjust: impl FnOnce(&mut Settings)) -> World {
        let relay = Relay::spawn(relay).await.expect("the relay starts");
        let home = tempfile::tempdir().unwrap();
        let mut settings = settings(home.path(), Some(&relay.base_url));
        adjust(&mut settings);
        let daemon = Daemon::start(settings).await.expect("the daemon starts");
        let world = World { relay, home, daemon: Some(daemon), phones: tempfile::tempdir().unwrap() };
        world.wait_connected(true).await;
        world
    }

    /// As [`World::start`], with a daemon that reaches its relay through a
    /// forwarder that can be cut.
    pub async fn start_behind_a_proxy() -> (World, Proxy) {
        let relay = Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
        let proxy = Proxy::start(relay.local_addr).await;
        let home = tempfile::tempdir().unwrap();
        let daemon = Daemon::start(settings(home.path(), Some(&proxy.base_url))).await.unwrap();
        let world = World { relay, home, daemon: Some(daemon), phones: tempfile::tempdir().unwrap() };
        world.wait_connected(true).await;
        (world, proxy)
    }

    pub fn socket(&self) -> PathBuf {
        self.home.path().join("latchd.sock")
    }

    pub async fn call(&self, operation: Operation) -> Outcome {
        call(&self.socket(), operation).await
    }

    pub async fn status(&self) -> DaemonStatus {
        match self.call(Operation::Status).await {
            Outcome::Status { status } => *status,
            other => panic!("status answered {other:?}"),
        }
    }

    /// Waits until the daemon reports the relay connection up or down.
    pub async fn wait_connected(&self, connected: bool) {
        let give_up = Instant::now() + STEP;
        while self.status().await.relay_connected != connected {
            assert!(Instant::now() < give_up, "the relay connection never became {connected}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Pairs a new test phone through the daemon's socket, as `latch pair`
    /// would: start, let the phone answer, compare the codes, confirm.
    pub async fn pair(&self, label: &str) -> Phone {
        // One connection for the whole exchange: a pairing attempt ends with
        // the connection that started it.
        let conn = Conn::open(&self.socket()).await;
        let (slot_id, app_url) = match conn.call(Operation::PairStart { referrer: None }).await {
            Outcome::PairStarted { slot_id, app_url, expires_at_unix_ms } => {
                assert!(expires_at_unix_ms > latch_proto::ids::unix_ms());
                (slot_id, app_url)
            }
            other => panic!("pair.start answered {other:?}"),
        };
        let dir = self.phones.path().join(label.replace(' ', "-"));
        let phone_label = label.to_owned();
        let (phone, phone_code) =
            blocking(move || TestPhone::pair(&app_url, &dir, &phone_label).expect("the phone answers the link")).await;
        match conn.call(Operation::PairWait { slot_id: slot_id.clone() }).await {
            Outcome::PairCode { slot_id: answered, code, device_label, .. } => {
                assert_eq!(answered, slot_id);
                assert_eq!(code, phone_code, "both sides must show the same code");
                assert_eq!(device_label, label);
            }
            other => panic!("pair.wait answered {other:?}"),
        }
        let device_id = phone.device_id().to_owned();
        match conn.call(Operation::PairConfirm { slot_id, accept: true }).await {
            Outcome::PairDone { device, .. } => {
                assert_eq!(device.device_id, device_id);
                assert_eq!(device.label, label);
            }
            other => panic!("pair.confirm answered {other:?}"),
        }
        let phone = Phone { inner: Arc::new(Mutex::new(phone)), kept: Arc::default(), device_id };
        // The first envelope of the session tells the phone it is paired.
        let workstation_id = self.daemon.as_ref().unwrap().workstation_id().to_owned();
        let first = phone.wait_for(|item| matches!(item, Item::Paired { .. })).await;
        match first {
            Item::Paired { workstation_id: named, workstation_label } => {
                assert_eq!(named, workstation_id);
                assert_eq!(workstation_label, "test workstation");
            }
            other => panic!("{other:?}"),
        }
        assert!(phone.with(|p| p.is_paired()).await);
        phone
    }

    /// Sends a `gate` on a connection of its own and returns the task that
    /// waits for the answer.
    pub fn gate(&self, request: Gate) -> tokio::task::JoinHandle<GateOutcome> {
        let socket = self.socket();
        tokio::task::spawn_blocking(move || {
            let mut client = latch_client::Client::connect(&socket).expect("the daemon's socket");
            match client.call(request.operation(), STEP * 2).expect("an answer to gate") {
                Outcome::Gate { outcome } => outcome,
                other => panic!("gate answered {other:?}"),
            }
        })
    }

    /// The daemon's log so far.
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.home.path().join("logs/latchd.log")).unwrap_or_default()
    }

    /// Waits until the daemon's log has a line with all of `parts`.
    pub async fn wait_for_log(&self, parts: &[&str]) -> String {
        let give_up = Instant::now() + STEP;
        loop {
            let log = self.log();
            if let Some(line) = log.lines().find(|line| parts.iter().all(|part| line.contains(part))) {
                return line.to_owned();
            }
            assert!(Instant::now() < give_up, "no log line with {parts:?} in:\n{log}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub async fn stop_daemon(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            daemon.shutdown().await;
        }
    }

    pub async fn stop(mut self) {
        self.stop_daemon().await;
        self.relay.shutdown().await;
    }
}

/// A `gate` request, with the fields tests change.
#[derive(Clone)]
pub struct Gate {
    pub command: String,
    pub args: Option<serde_json::Value>,
    pub session_id: String,
    pub bypass_mode: bool,
    pub max_wait_ms: Option<u64>,
    pub cwd: Option<String>,
    pub diff: Option<latch_proto::event::DiffSummary>,
    pub withdraw_key: Option<String>,
    pub can_cancel: bool,
    pub run: Option<RunRef>,
}

impl Gate {
    pub fn bash(command: &str) -> Gate {
        Gate {
            command: command.to_owned(),
            args: None,
            session_id: "session-1".into(),
            bypass_mode: false,
            max_wait_ms: None,
            cwd: None,
            diff: None,
            withdraw_key: None,
            can_cancel: false,
            run: None,
        }
    }

    pub fn session(mut self, session_id: &str) -> Gate {
        self.session_id = session_id.to_owned();
        self
    }

    /// The call belongs to this turn of a session that is followed.
    pub fn in_turn(mut self, turn_id: &str) -> Gate {
        self.run = Some(RunRef { turn_id: Some(turn_id.to_owned()), followed: true });
        self
    }

    /// The harness lets Latch end the run.
    pub fn can_cancel(mut self) -> Gate {
        self.can_cancel = true;
        self
    }

    pub fn bypass(mut self) -> Gate {
        self.bypass_mode = true;
        self
    }

    pub fn max_wait(mut self, ms: u64) -> Gate {
        self.max_wait_ms = Some(ms);
        self
    }

    pub fn action(&self) -> ActionInput {
        ActionInput {
            tool: "Bash".into(),
            command: Some(self.command.clone()),
            args: Some(self.args.clone().unwrap_or_else(|| serde_json::json!({"command": self.command}))),
            cwd: self.cwd.clone(),
        }
    }

    pub fn operation(&self) -> Operation {
        Operation::Gate {
            agent: AgentInfo {
                adapter: "test-adapter".into(),
                harness: "claude-code".into(),
                version: Some("0.0.0".into()),
                session_id: self.session_id.clone(),
                repo_name: Some("orders-api".into()),
                worktree: None,
                launched_by: None,
                bypass_mode: self.bypass_mode,
                agent_id: None,
                agent_type: None,
            },
            action: self.action(),
            capabilities: Capabilities {
                can_block: true,
                can_steer: true,
                can_edit_args: true,
                can_cancel: self.can_cancel,
            },
            diff: self.diff.clone(),
            max_wait_ms: self.max_wait_ms,
            mode: Default::default(),
            withdraw_key: self.withdraw_key.clone(),
            run: self.run.clone(),
        }
    }
}

/// Runs blocking code (the test phone, the socket client) off the async
/// threads.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.expect("the blocking task finishes")
}

/// One request on a connection of its own, through the real client.
pub async fn call(socket: &Path, operation: Operation) -> Outcome {
    let socket = socket.to_owned();
    blocking(move || {
        let mut client = latch_client::Client::connect(&socket).expect("the daemon's socket");
        client.call(operation, STEP).expect("an answer")
    })
    .await
}

/// One connection to the daemon that carries several requests, through the
/// real client.
#[derive(Clone)]
pub struct Conn(Arc<Mutex<latch_client::Client>>);

impl Conn {
    pub async fn open(socket: &Path) -> Conn {
        let socket = socket.to_owned();
        blocking(move || {
            let client = latch_client::Client::connect_and_greet(&socket, "latch-daemon tests", STEP);
            Conn(Arc::new(Mutex::new(client.expect("the daemon's socket"))))
        })
        .await
    }

    pub async fn call(&self, operation: Operation) -> Outcome {
        let client = self.0.clone();
        blocking(move || client.lock().unwrap().call(operation, STEP).expect("an answer")).await
    }
}

/// The test phone, usable from async tests.
#[derive(Clone)]
pub struct Phone {
    inner: Arc<Mutex<TestPhone>>,
    /// Results and resolutions that a wait read while it looked for
    /// something else. A later wait finds them here.
    kept: Arc<Mutex<Vec<Item>>>,
    pub device_id: String,
}

/// What a `decision_result` message said: outcome, reason, whether the
/// event is over, and what ended it.
pub type ResultSeen = (DecisionOutcome, Option<RefusalReason>, bool, Option<EndedBy>);

/// What a `command_result` message said: outcome, reason, and until when a
/// stop is kept.
pub type CommandSeen = (CommandOutcome, Option<CommandRefusal>, Option<u64>);

impl Phone {
    /// Wraps a phone that was paired by other means.
    pub fn new(phone: TestPhone) -> Phone {
        let device_id = phone.device_id().to_owned();
        Phone { inner: Arc::new(Mutex::new(phone)), kept: Arc::default(), device_id }
    }

    pub async fn with<T: Send + 'static>(&self, work: impl FnOnce(&mut TestPhone) -> T + Send + 'static) -> T {
        let inner = self.inner.clone();
        blocking(move || work(&mut inner.lock().unwrap())).await
    }

    /// One poll of the relay.
    pub async fn poll(&self) -> latch_testphone::Result<Vec<Item>> {
        self.with(|phone| phone.poll().map(|poll| poll.items)).await
    }

    /// Polls until an item matches. The phone has no way to be told that
    /// something is waiting (a push would do that), so this asks again and
    /// again, for a bounded time.
    pub async fn wait_for(&self, wanted: impl Fn(&Item) -> bool + Send + Sync + 'static) -> Item {
        let kept = self.kept.clone();
        self.with(move |phone| {
            let give_up = Instant::now() + STEP;
            loop {
                let mut kept = kept.lock().unwrap();
                if let Some(at) = kept.iter().position(&wanted) {
                    return kept.remove(at);
                }
                let mut found = None;
                for item in phone.poll().expect("the phone can poll").items {
                    if found.is_none() && wanted(&item) {
                        found = Some(item);
                    } else if matches!(
                        item,
                        Item::DecisionResult { .. } | Item::CommandResult { .. } | Item::Resolved(_)
                    ) {
                        kept.push(item);
                    }
                }
                drop(kept);
                if let Some(item) = found {
                    return item;
                }
                assert!(Instant::now() < give_up, "the phone never saw what the test waits for");
                std::thread::sleep(Duration::from_millis(10));
            }
        })
        .await
    }

    /// Tells the relay that this phone wants the card, or not.
    pub async fn want_card(&self, wanted: bool) {
        self.with(move |phone| phone.want_card(wanted)).await.expect("the relay takes the registration");
    }

    /// Polls until the card is as `matches` says, and returns it. `None` is
    /// a phone without a card.
    pub async fn wait_card(&self, matches: impl Fn(Option<&Card>) -> bool + Send + 'static) -> Option<Card> {
        let kept = self.kept.clone();
        self.with(move |phone| {
            let give_up = Instant::now() + STEP;
            loop {
                let poll = phone.poll().expect("the phone can poll");
                kept.lock().unwrap().extend(poll.items);
                if matches(poll.card.as_ref()) {
                    return poll.card;
                }
                assert!(Instant::now() < give_up, "the card stayed at {:?}", poll.card);
                std::thread::sleep(Duration::from_millis(10));
            }
        })
        .await
    }

    /// Waits for the next event and returns it as the phone decrypted it.
    pub async fn next_event(&self) -> Event {
        match self.wait_for(|item| matches!(item, Item::Event(_))).await {
            Item::Event(event) => *event,
            other => panic!("{other:?}"),
        }
    }

    /// Waits until the relay tells the phone that an event was resolved.
    pub async fn wait_resolved(&self, event_id: &str) {
        let event_id = event_id.to_owned();
        self.wait_for(move |item| matches!(item, Item::Resolved(id) if *id == event_id)).await;
    }

    /// Waits until the workstation tells the phone what became of a
    /// decision for an event, or how the event ended.
    pub async fn wait_result(&self, event_id: &str) -> ResultSeen {
        let event_id = event_id.to_owned();
        let found =
            self.wait_for(move |item| matches!(item, Item::DecisionResult { event_id: id, .. } if *id == event_id));
        match found.await {
            Item::DecisionResult { outcome, reason, event_over, decided_by, .. } => {
                (outcome, reason, event_over, decided_by)
            }
            other => panic!("{other:?}"),
        }
    }

    /// As [`Phone::wait_result`], and which decision the result is about.
    pub async fn wait_result_about(&self, event_id: &str) -> (DecisionOutcome, Option<DecisionRef>) {
        let event_id = event_id.to_owned();
        let found =
            self.wait_for(move |item| matches!(item, Item::DecisionResult { event_id: id, .. } if *id == event_id));
        match found.await {
            Item::DecisionResult { outcome, about, .. } => (outcome, about),
            other => panic!("{other:?}"),
        }
    }

    /// Waits until the workstation tells the phone that it refused the
    /// phone's decision for an event and that the event still waits, and
    /// returns the reason.
    pub async fn wait_refused(&self, event_id: &str) -> RefusalReason {
        match self.wait_result(event_id).await {
            (DecisionOutcome::Refused, Some(reason), false, None) => reason,
            other => panic!("not a refusal that leaves the event open: {other:?}"),
        }
    }

    /// Waits until the workstation tells the phone what became of a stop.
    pub async fn wait_command(&self, command_id: &str) -> CommandSeen {
        let command_id = command_id.to_owned();
        let found =
            self.wait_for(move |item| matches!(item, Item::CommandResult { command_id: id, .. } if *id == command_id));
        match found.await {
            Item::CommandResult { outcome, reason, until_unix_ms, .. } => (outcome, reason, until_unix_ms),
            other => panic!("{other:?}"),
        }
    }

    /// Sends `plaintext`, sealed, where a decision for `event_id` goes.
    pub async fn send_plaintext(&self, event_id: &str, plaintext: Vec<u8>) -> latch_testphone::Result<()> {
        let event_id = event_id.to_owned();
        self.with(move |phone| phone.send_plaintext(&event_id, &plaintext)).await
    }

    pub async fn decide(
        &self,
        event: &Event,
        kind: DecisionKind,
        options: DecideOptions,
    ) -> latch_testphone::Result<SignedDecision> {
        let event = event.clone();
        self.with(move |phone| phone.decide(&event, kind, options)).await
    }

    pub async fn approve(&self, event: &Event) {
        self.decide(event, DecisionKind::Approve, DecideOptions::default()).await.expect("the decision is sent");
    }
}

/// A secret-looking value, put together at run time so that none is in the
/// source.
pub fn fake_secret() -> String {
    ["correct", "horse", "battery", "staple", "9431"].join("-")
}

/// A TCP forwarder between the daemon and the relay, to cut the daemon's
/// WebSocket without stopping the relay (which keeps everything in memory
/// and would forget the paired devices).
pub struct Proxy {
    pub base_url: String,
    /// While true, WebSocket connections are refused.
    blocked: Arc<AtomicBool>,
    cut: watch::Sender<u64>,
    task: tokio::task::JoinHandle<()>,
}

impl Proxy {
    pub async fn start(relay: std::net::SocketAddr) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let blocked = Arc::new(AtomicBool::new(false));
        let (cut, _) = watch::channel(0u64);
        let (is_blocked, cuts) = (blocked.clone(), cut.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else { return };
                let (is_blocked, mut cut) = (is_blocked.clone(), cuts.subscribe());
                tokio::spawn(async move {
                    // The first bytes say whether this is the workstation's
                    // WebSocket or one of the phone's HTTP requests.
                    let mut head = [0u8; 16];
                    let Ok(n) = client.peek(&mut head).await else { return };
                    let websocket = head[..n].starts_with(b"GET /v1/ws");
                    if websocket && is_blocked.load(Ordering::SeqCst) {
                        return;
                    }
                    let Ok(mut upstream) = TcpStream::connect(relay).await else { return };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                        _ = cut.changed(), if websocket => {}
                    }
                });
            }
        });
        Proxy { base_url, blocked, cut, task }
    }

    /// Drops the daemon's WebSocket and refuses new ones.
    pub fn cut_and_block(&self) {
        self.blocked.store(true, Ordering::SeqCst);
        self.cut.send_modify(|n| *n += 1);
    }

    pub fn unblock(&self) {
        self.blocked.store(false, Ordering::SeqCst);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}
