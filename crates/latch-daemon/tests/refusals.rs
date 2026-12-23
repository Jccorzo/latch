//! What the daemon does when the relay refuses an event, answers with
//! something this version does not know, or does not answer at all.
//!
//! The reference relay cannot be made to do these things on demand, so this
//! file has a small scripted relay: it speaks the real login (and checks the
//! signature the way a relay must), then answers each `event.send` as the
//! test says. The phone and its session are real: the device is paired
//! through the reference relay first, and the daemon is then pointed at the
//! scripted one.

#![cfg(unix)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Conn, Gate, Phone, World, STEP};
use futures_util::{SinkExt, StreamExt};
use latch_daemon::Daemon;
use latch_proto::decision::{DecisionKind, DecisionRef, UserPresence};
use latch_proto::event::Event;
use latch_proto::ids::unix_ms;
use latch_proto::local::{DecidedBy, GateOutcome, Operation, Outcome, RelayProblem, Verdict};
use latch_proto::pairing::{DeviceDescription, DevicePlatform, PairingLink};
use latch_proto::phone::{DecisionOutcome, RefusalReason};
use latch_proto::push::{PushBody, PushKind, PushSubject};
use latch_proto::relay::{hello_signing_input, ErrorCode, Quota, RelayDevice, RelayFrame, WorkstationFrame};
use latch_testphone::{AgentSession, DecideOptions, Item};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

/// What the scripted relay does with one copy of an `event.send`.
#[derive(Clone, Copy)]
enum Reply {
    /// An `error` frame with this code, naming the event.
    Refuse(&'static str),
    /// `event.accepted`.
    Accept,
    /// Nothing.
    Silence,
}

/// For each new event, in the order they arrive: what to do with its first
/// copy, its second copy and so on. Past the end of a list: nothing.
type Script = Vec<Vec<Reply>>;

/// What a test tells the scripted relay to do by itself.
enum Order {
    Send(RelayFrame),
    /// Drops the daemon's connection.
    HangUp,
}

/// The slot the scripted relay gives for every `pair.init`.
const SLOT: &str = "slot_scripted";

struct ScriptedRelay {
    address: SocketAddr,
    /// Every frame the daemon sent after the login.
    received: Arc<Mutex<Vec<WorkstationFrame>>>,
    /// The host each login signature was valid for.
    logins: Arc<Mutex<Vec<String>>>,
    /// How far this relay's clock is ahead.
    clock_ahead_ms: Arc<AtomicU64>,
    /// The `backlog` of its next `hello_ack`.
    backlog: Arc<AtomicU32>,
    /// How many more `pair.init` frames get "later" for an answer.
    slots_put_off: Arc<AtomicU32>,
    orders: mpsc::UnboundedSender<Order>,
    task: tokio::task::JoinHandle<()>,
}

impl ScriptedRelay {
    async fn start(devices: Vec<RelayDevice>, script: Script) -> ScriptedRelay {
        ScriptedRelay::start_with(devices, script, &[], Vec::new(), 0).await
    }

    /// As `start`, for a relay that names `features` and answers the first
    /// `message.send` frame, copies included, with the first of `messages`,
    /// and so on. Its `hello_ack` says that `backlog` frames follow: the test
    /// sends them.
    async fn start_with(
        devices: Vec<RelayDevice>,
        script: Script,
        features: &'static [&'static str],
        messages: Vec<Reply>,
        backlog: u32,
    ) -> ScriptedRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let logins = Arc::new(Mutex::new(Vec::new()));
        let (frames, hosts) = (received.clone(), logins.clone());
        let clock_ahead_ms = Arc::new(AtomicU64::new(0));
        let backlog = Arc::new(AtomicU32::new(backlog));
        let (ahead, announced) = (clock_ahead_ms.clone(), backlog.clone());
        let slots_put_off = Arc::new(AtomicU32::new(0));
        let no_slot = slots_put_off.clone();
        let (orders, mut ordered) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut messages = messages.into_iter();
            // One connection at a time is all these tests need.
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                // Like a host that challenges a client with no user agent:
                // the daemon must name itself in the handshake.
                let named = |request: &Request, response: Response| {
                    let agent = request.headers().get("user-agent").and_then(|value| value.to_str().ok());
                    if agent.is_some_and(|agent| agent.starts_with("latchd/")) {
                        return Ok(response);
                    }
                    let mut refusal = ErrorResponse::new(Some("no user agent".to_owned()));
                    *refusal.status_mut() = StatusCode::FORBIDDEN;
                    Err(refusal)
                };
                let Ok(mut socket) = tokio_tungstenite::accept_hdr_async(stream, named).await else { continue };
                let send = |frame: &RelayFrame| Message::text(serde_json::to_string(frame).unwrap());
                let nonce = latch_crypto::keys::random_bytes::<32>().to_vec();
                let challenge = RelayFrame::Challenge {
                    nonce: nonce.clone(),
                    protocol_versions: vec![latch_proto::PROTOCOL_VERSION],
                };
                if socket.send(send(&challenge)).await.is_err() {
                    continue;
                }
                let Some(Ok(Message::Text(hello))) = socket.next().await else { continue };
                let Ok(WorkstationFrame::Hello { workstation_id, identity_key, signature, .. }) =
                    serde_json::from_str(hello.as_str())
                else {
                    continue;
                };
                // The signature must cover the host the daemon connected to,
                // written as the `Host` header has it.
                let host = address.to_string();
                let signed = hello_signing_input(&nonce, &host, &workstation_id);
                if latch_crypto::keys::verify_signature(&identity_key, &signed, &signature).is_ok() {
                    hosts.lock().unwrap().push(host);
                }
                let quota = Quota { pushes_used: 0, pushes_limit: None, period_ends_unix_ms: u64::MAX };
                let ack = RelayFrame::HelloAck {
                    account_id: "acct_test".into(),
                    tier: "test".into(),
                    quota,
                    features: features.iter().map(|&name| name.to_owned()).collect(),
                    server_time_unix_ms: unix_ms() + ahead.load(Ordering::SeqCst),
                    devices: devices.clone(),
                    backlog: announced.load(Ordering::SeqCst),
                };
                if socket.send(send(&ack)).await.is_err() {
                    continue;
                }
                loop {
                    let message = tokio::select! {
                        message = socket.next() => message,
                        order = ordered.recv() => match order {
                            Some(Order::Send(frame)) => match socket.send(send(&frame)).await {
                                Ok(()) => continue,
                                Err(_) => break,
                            },
                            Some(Order::HangUp) | None => break,
                        },
                    };
                    let Some(Ok(message)) = message else { break };
                    let Message::Text(text) = message else { continue };
                    let Ok(frame) = serde_json::from_str::<WorkstationFrame>(text.as_str()) else { continue };
                    let ids = {
                        let mut frames = frames.lock().unwrap();
                        frames.push(frame.clone());
                        event_ids(&frames)
                    };
                    let answer = match &frame {
                        WorkstationFrame::Ping { t } => Some(json!({"type": "pong", "t": t})),
                        WorkstationFrame::PairInit { request_id }
                            if no_slot
                                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                                .is_ok() =>
                        {
                            Some(json!({
                                "type": "error", "code": "rate_limited", "message": "scripted", "reference": request_id,
                            }))
                        }
                        WorkstationFrame::PairInit { request_id } => Some(json!({
                            "type": "pair.slot",
                            "request_id": request_id,
                            "slot_id": SLOT,
                            "expires_at_unix_ms": latch_proto::ids::unix_ms() + 300_000,
                        })),
                        WorkstationFrame::EventSend { event_id, .. } => {
                            let mut first_seen: Vec<&String> = Vec::new();
                            for id in &ids {
                                if !first_seen.contains(&id) {
                                    first_seen.push(id);
                                }
                            }
                            let nth_event = first_seen.iter().position(|id| *id == event_id).unwrap();
                            let nth_copy = ids.iter().filter(|id| *id == event_id).count();
                            match script.get(nth_event).and_then(|copies| copies.get(nth_copy - 1)) {
                                Some(Reply::Refuse(code)) => Some(json!({
                                    "type": "error", "code": code, "message": "scripted", "reference": event_id,
                                })),
                                Some(Reply::Accept) => Some(json!({
                                    "type": "event.accepted",
                                    "event_id": event_id,
                                    "quota": {"pushes_used": 0, "pushes_limit": null, "period_ends_unix_ms": u64::MAX},
                                })),
                                Some(Reply::Silence) | None => None,
                            }
                        }
                        WorkstationFrame::MessageSend { message_id, .. } => match messages.next() {
                            Some(Reply::Refuse(code)) => Some(json!({
                                "type": "error", "code": code, "message": "scripted", "reference": message_id,
                            })),
                            Some(Reply::Accept) => Some(json!({"type": "message.accepted", "message_id": message_id})),
                            Some(Reply::Silence) | None => None,
                        },
                        _ => None,
                    };
                    if let Some(answer) = answer {
                        if socket.send(Message::text(answer.to_string())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        ScriptedRelay { address, received, logins, clock_ahead_ms, backlog, slots_put_off, orders, task }
    }

    /// The identifier of every `event.send` so far, copies included.
    fn sends(&self) -> Vec<String> {
        event_ids(&self.received.lock().unwrap())
    }

    /// Every copy of the `event.send` for this event, as it was received.
    fn copies(&self, event_id: &str) -> Vec<String> {
        let frames = self.received.lock().unwrap();
        frames
            .iter()
            .filter(|f| matches!(f, WorkstationFrame::EventSend { event_id: named, .. } if named == event_id))
            .map(|f| serde_json::to_string(f).unwrap())
            .collect()
    }

    /// Every `message.send` frame, copies included, as it was received.
    fn messages(&self) -> Vec<String> {
        let frames = self.received.lock().unwrap();
        let messages = frames.iter().filter(|f| matches!(f, WorkstationFrame::MessageSend { .. }));
        messages.map(|f| serde_json::to_string(f).unwrap()).collect()
    }

    /// The value of every `pair.reveal` frame.
    fn reveals(&self) -> Vec<Vec<u8>> {
        let frames = self.received.lock().unwrap();
        let reveals = frames.iter().filter_map(|frame| match frame {
            WorkstationFrame::PairReveal { slot_id, value } if slot_id == SLOT => Some(value.clone()),
            _ => None,
        });
        reveals.collect()
    }

    fn order(&self, order: Order) {
        self.orders.send(order).expect("the scripted relay runs");
    }

    /// How often the daemon has said that this event is over.
    fn resolved(&self, event_id: &str) -> usize {
        let frames = self.received.lock().unwrap();
        frames
            .iter()
            .filter(|f| matches!(f, WorkstationFrame::EventResolved { event_id: named, .. } if named == event_id))
            .count()
    }

    /// Waits until `done` holds for this relay.
    async fn wait_until(&self, what: &str, done: impl Fn(&ScriptedRelay) -> bool) {
        let give_up = Instant::now() + STEP;
        while !done(self) {
            assert!(Instant::now() < give_up, "never happened: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn event_ids(frames: &[WorkstationFrame]) -> Vec<String> {
    frames
        .iter()
        .filter_map(|f| match f {
            WorkstationFrame::EventSend { event_id, .. } => Some(event_id.clone()),
            _ => None,
        })
        .collect()
}

impl Drop for ScriptedRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A new phone answers the link: what the relay passes on, and what the
/// phone keeps until it has the value.
fn answer_link(link: &PairingLink, label: &str) -> (RelayFrame, latch_crypto::pairing::PendingCode) {
    let decision_key = latch_crypto::decision::SoftwareDecisionKey::generate().public_sec1();
    let auth_key = latch_crypto::keys::SigningIdentity::generate().public();
    let device = DeviceDescription::new(label, DevicePlatform::Test, decision_key, &auth_key);
    let agreement = latch_crypto::keys::AgreementKeypair::generate();
    let response = latch_crypto::pairing::respond(link, &device, agreement.private()).unwrap();
    let completed = RelayFrame::PairCompleted {
        slot_id: SLOT.into(),
        device: RelayDevice { device_id: device.device_id, auth_key: device.auth_key },
        handshake: response.handshake,
    };
    (completed, response.pending_code)
}

/// The phone as the relay lists it at a login.
fn paired_device(world: &World, phone: &Phone) -> RelayDevice {
    let auth_key = stored_device(world, &phone.device_id)["auth_key"].as_str().unwrap().to_owned();
    RelayDevice { device_id: phone.device_id.clone(), auth_key: latch_proto::encoding::b64_decode(&auth_key).unwrap() }
}

fn stored_device(world: &World, device_id: &str) -> serde_json::Value {
    let path = world.home.path().join("devices").join(format!("{device_id}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn send_seq(world: &World, device_id: &str) -> u64 {
    stored_device(world, device_id)["session"]["send"]["next_seq"].as_u64().unwrap()
}

async fn answer(world: &World, gate: Gate) -> (GateOutcome, Duration) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(STEP, world.gate(gate)).await.expect("answered in time").unwrap();
    (outcome, started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusing_or_silent_relay_never_holds_the_hook_and_never_breaks_the_session() {
    // Pair a real phone through the reference relay.
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let gate = world.gate(Gate::bash("npm install left-pad"));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    assert_eq!(gate.await.unwrap().verdict, Verdict::Allow);
    phone.wait_result(&event.event_id).await;
    world.stop_daemon().await;
    assert_eq!(send_seq(&world, &phone.device_id), 3, "`Paired`, one event and its result");

    // Point the daemon at a relay that knows the device and refuses events.
    let device = paired_device(&world, &phone);
    let script = vec![
        // A code this version of the protocol does not know.
        vec![Reply::Refuse("payment_required")],
        vec![Reply::Refuse("not_found")],
        // No answer to the first two copies.
        vec![Reply::Silence, Reply::Silence, Reply::Accept],
        vec![Reply::Silence],
        // "Later", then taken.
        vec![Reply::Refuse("rate_limited"), Reply::Accept],
        vec![Reply::Refuse("quota_exceeded")],
    ];
    let scripted = ScriptedRelay::start(vec![device], script).await;
    let mut settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    settings.relay_accept_wait = Duration::from_millis(300);
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    assert_eq!(scripted.logins.lock().unwrap()[0], scripted.address.to_string(), "the login signs host:port");

    // Refused with an unknown code: handed back at once. The code does not
    // say that the relay did not take the envelope, so its sequence number
    // counts as used.
    let (outcome, took) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Offline));
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(scripted.sends().len(), 1);
    world.wait_for_log(&["relay.refused_event", "payment_required"]).await;
    assert_eq!(send_seq(&world, &phone.device_id), 4);

    // Refused with a known code: the number is taken back. In bypass mode
    // the refusal is a deny.
    let (outcome, _) = answer(&world, Gate::bash("git push origin main").bypass()).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Offline));
    assert!(outcome.reason.unwrap().contains("the relay refused the request"));
    assert_eq!(scripted.sends().len(), 2);
    world.wait_for_log(&["seal.taken_back", &phone.device_id]).await;
    assert_eq!(send_seq(&world, &phone.device_id), 4);

    // No answer at all: the daemon gives the relay a moment, then hands the
    // request back and tells the relay to forget it.
    let (outcome, took) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Offline));
    assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(5), "{took:?}");
    let silent = scripted.sends()[2].clone();
    assert_eq!(outcome.event_id.as_deref(), Some(silent.as_str()));
    assert_eq!(send_seq(&world, &phone.device_id), 5);
    // While that frame has no answer, nothing new is sealed: each seal would
    // use up one more sequence number for nothing.
    let (outcome, took) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Offline));
    assert!(took < Duration::from_millis(250), "{took:?}");
    assert_eq!(send_seq(&world, &phone.device_id), 5);
    // The daemon starts the connection over and sends the same envelope
    // again, byte for byte, until the relay answers.
    scripted.wait_until("three copies of the unanswered event", |relay| relay.copies(&silent).len() == 3).await;
    let copies = scripted.copies(&silent);
    assert!(copies[0] == copies[1] && copies[1] == copies[2], "the envelope was sealed again");
    assert!(scripted.logins.lock().unwrap().len() >= 3, "one login per copy");
    assert_eq!(scripted.sends().len(), 5, "the request that was not sealed sent nothing");
    // The relay took the third copy. The event is long over, so it is told
    // so once more.
    scripted.wait_until("event.resolved after the late answer", |relay| relay.resolved(&silent) >= 2).await;
    assert_eq!(send_seq(&world, &phone.device_id), 5);

    // A caller with less time than the relay gets is answered within its
    // own limit.
    world.wait_connected(true).await;
    let (outcome, took) = answer(&world, Gate::bash("npm install left-pad").max_wait(150)).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Timeout));
    assert!(took < Duration::from_millis(150), "{took:?}");

    // The relay says "later". The hook is not kept waiting for that, and
    // the same envelope goes out again after a pause: it is not sealed a
    // second time, and its sequence number is not taken back.
    let (outcome, _) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Offline));
    // The answer does not wait for the relay, so the send may still be on
    // its way.
    scripted.wait_until("the request the relay answers with \"later\"", |relay| relay.sends().len() >= 7).await;
    let later = scripted.sends()[6].clone();
    assert_eq!(outcome.event_id.as_deref(), Some(later.as_str()));
    world.wait_for_log(&["relay.later", &later, "rate_limited"]).await;
    scripted.wait_until("the second copy after \"later\"", |relay| relay.copies(&later).len() == 2).await;
    let copies = scripted.copies(&later);
    assert_eq!(copies[0], copies[1], "the envelope was sealed again");
    scripted.wait_until("event.resolved after the late answer", |relay| relay.resolved(&later) >= 2).await;
    assert_eq!(send_seq(&world, &phone.device_id), 7);

    // The quota is used up: said so, and nothing more is sent for a while.
    let (outcome, _) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Quota));
    let sends = scripted.sends().len();
    assert_eq!(sends, 9);
    let (outcome, _) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Quota));
    assert_eq!(scripted.sends().len(), sends, "nothing was sent for it");

    // Back on the reference relay, the session still works. The envelopes
    // that were refused left no gap; the four that the relay took late, or
    // may have taken, keep their sequence numbers.
    world.stop_daemon().await;
    assert_eq!(send_seq(&world, &phone.device_id), 7);
    let settings = common::settings(world.home.path(), Some(&world.relay.base_url));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    let gate = world.gate(Gate::bash("npm install left-pad"));
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    let outcome = tokio::time::timeout(STEP, gate).await.unwrap().unwrap();
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Phone));

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_the_relay_puts_off_goes_out_again_and_is_not_told_twice() {
    // A stop that is kept, and whose phone has been told so.
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let session = AgentSession { harness: "claude-code".into(), session_id: "session-9".into() };
    let command = phone.with(move |p| p.stop(&session, UserPresence::DeviceUnlocked)).await.unwrap().command;
    phone.wait_command(&command.command_id).await;
    let file = world.home.path().join("stops.json");
    let read = || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).unwrap()).unwrap();
    let give_up = Instant::now() + STEP;
    while read()["wishes"][0]["command"]["told"] != json!(true) {
        assert!(Instant::now() < give_up, "the daemon never noted that the relay has the result");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    world.stop_daemon().await;

    // The daemon goes down before it notes that: its file says so.
    let mut wishes = read();
    wishes["wishes"][0]["command"]["told"] = json!(false);
    std::fs::write(&file, serde_json::to_vec(&wishes).unwrap()).unwrap();
    let device = paired_device(&world, &phone);
    let answers = vec![Reply::Refuse("rate_limited"), Reply::Accept];
    let scripted = ScriptedRelay::start_with(vec![device], Vec::new(), &["messages", "commands"], answers, 0).await;
    let settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;

    // "Later" is not "no": the same envelope goes out again.
    scripted.wait_until("a second copy after \"later\"", |relay| relay.messages().len() == 2).await;
    let copies = scripted.messages();
    assert_eq!(copies[0], copies[1], "the result was sealed again");
    // Now the relay has it. That is noted, and nothing is sent any more,
    // also not after a new start.
    let give_up = Instant::now() + STEP;
    while read()["wishes"][0]["command"]["told"] != json!(true) {
        assert!(Instant::now() < give_up, "the daemon never noted that the relay took the result");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    world.stop_daemon().await;
    let settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    // `tell_commands` runs once a second.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(scripted.messages().len(), 2);
    world.stop().await;
}

/// The relay gave no answer to an event, and refuses the second copy. The
/// first may have reached the phone, so its number is used for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_seal_is_kept_when_only_a_later_copy_was_refused() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let device = paired_device(&world, &phone);
    world.stop_daemon().await;
    let before = send_seq(&world, &phone.device_id);
    let script = vec![vec![Reply::Silence, Reply::Refuse("not_found")], vec![Reply::Refuse("not_found")]];
    let scripted = ScriptedRelay::start(vec![device], script).await;
    let mut settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    settings.relay_accept_wait = Duration::from_millis(300);
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    answer(&world, Gate::bash("npm install left-pad")).await;
    scripted.wait_until("the second copy", |relay| relay.sends().len() == 2).await;
    let event_id = scripted.sends()[0].clone();
    world.wait_for_log(&["relay.refused_event", &event_id]).await;
    // One that was refused at the first try gives its number back, and it is
    // the number after the one that was kept.
    world.wait_connected(true).await;
    answer(&world, Gate::bash("git push origin main")).await;
    world.wait_for_log(&["seal.taken_back", &phone.device_id]).await;
    assert_eq!(send_seq(&world, &phone.device_id), before + 1);
    assert_eq!(world.log().matches("seal.taken_back").count(), 1);
    world.stop().await;
}

/// A relay that says nothing at all about a message has lost it, or the
/// connection: the daemon starts a new one and sends the same bytes again.
/// Nothing else would bring them out before the connection breaks by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_the_relay_does_not_answer_goes_out_again_on_a_new_connection() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let device = paired_device(&world, &phone);
    world.stop_daemon().await;
    leave_an_untold_stop(&world, &phone);

    let answers = vec![Reply::Silence, Reply::Silence, Reply::Accept];
    let scripted = ScriptedRelay::start_with(vec![device], Vec::new(), &["messages", "commands"], answers, 0).await;
    let mut settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    settings.relay_accept_wait = Duration::from_millis(300);
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    scripted.wait_until("a third copy after two without an answer", |relay| relay.messages().len() == 3).await;
    let copies = scripted.messages();
    assert!(copies[0] == copies[1] && copies[1] == copies[2], "the result was sealed again");
    assert_eq!(scripted.logins.lock().unwrap().len(), 3, "one login for each copy");
    // Taken: it does not go out a fourth time.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(scripted.messages().len(), 3);
    assert_eq!(scripted.logins.lock().unwrap().len(), 3);
    world.stop().await;
}

/// Writes a stop into the file of a daemon that does not run: it was carried
/// out, and its phone has not been told so.
fn leave_an_untold_stop(world: &World, phone: &Phone) {
    let wish = json!({
        "session": {"harness": "claude-code", "session_id": "session-9"}, "device_id": phone.device_id,
        "stop_run": true, "reason": "stop", "stage": "given", "at_unix_ms": unix_ms(), "ends_run": true,
        "command": {"command_id": "cmd_1", "counts_until_unix_ms": unix_ms() + 600_000, "told": false},
    });
    std::fs::write(world.home.path().join("stops.json"), json!({"version": 1, "wishes": [wish]}).to_string()).unwrap();
}

/// A relay that will not take a result has not told the phone. The daemon
/// tries again after the next login, when the cause may be gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_the_relay_refused_counts_as_told_only_when_it_took_one() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let device = paired_device(&world, &phone);
    world.stop_daemon().await;
    leave_an_untold_stop(&world, &phone);

    let answers = vec![Reply::Refuse("expired"), Reply::Accept];
    let scripted = ScriptedRelay::start_with(vec![device], Vec::new(), &["messages", "commands"], answers, 0).await;
    // The reason of the refusal: two clocks that are an hour apart.
    scripted.clock_ahead_ms.store(3_600_000, Ordering::SeqCst);
    let settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    scripted.wait_until("the result", |relay| relay.messages().len() == 1).await;
    world.wait_for_log(&["relay.refused_message"]).await;
    world.wait_for_log(&["relay.clock_differs", "\"relay_ahead_s\":3600"]).await;
    assert_eq!(world.status().await.relay_problems, [RelayProblem::ClockDiffers]);
    // Not again and again on this connection: `tell_commands` runs once a
    // second.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(scripted.messages().len(), 1);

    scripted.clock_ahead_ms.store(0, Ordering::SeqCst);
    scripted.order(Order::HangUp);
    scripted.wait_until("the result after the next login", |relay| relay.messages().len() == 2).await;
    let file = world.home.path().join("stops.json");
    let read = || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).unwrap()).unwrap();
    let give_up = Instant::now() + STEP;
    while read()["wishes"][0]["command"]["told"] != json!(true) {
        assert!(Instant::now() < give_up, "the daemon never noted that the relay has the result");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(world.status().await.relay_problems.is_empty());
    world.stop().await;
}

/// `event.resolved` has no answer. A relay that dropped it says "later" and
/// names the event, and the same frame goes out again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_an_event_that_the_relay_dropped_goes_out_again() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let device = paired_device(&world, &phone);
    world.stop_daemon().await;
    let script = vec![vec![Reply::Accept]];
    let scripted = ScriptedRelay::start_with(vec![device], script, &["results"], Vec::new(), 0).await;
    let settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    let (outcome, _) = answer(&world, Gate::bash("npm install left-pad").max_wait(500)).await;
    let event_id = outcome.event_id.expect("the relay took the event");
    scripted.wait_until("the end of the event", |relay| relay.resolved(&event_id) == 1).await;
    scripted.order(Order::Send(RelayFrame::Error {
        code: ErrorCode::RateLimited,
        message: "too many frames; this one was dropped".into(),
        reference: Some(event_id.clone()),
    }));
    scripted.wait_until("the end of the event again", |relay| relay.resolved(&event_id) == 2).await;
    assert_eq!(scripted.logins.lock().unwrap().len(), 1, "on the same connection");
    world.stop().await;
}

/// The relay announces more than it has. A stop may be missing, so no
/// approval counts, and after a time the phone is told so instead of nothing.
/// "No" counts: it is right whatever is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_is_refused_when_the_relay_never_ends_its_backlog() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let device = paired_device(&world, &phone);
    world.stop_daemon().await;
    let features = &["decision_ack", "results", "messages", "commands"];
    let script = vec![vec![Reply::Accept; 20]];
    let scripted = ScriptedRelay::start_with(vec![device], script, features, vec![Reply::Accept], 0).await;
    let mut settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    settings.backlog_patience = Duration::from_millis(500);
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    assert!(world.status().await.relay_problems.is_empty());

    let gate = world.gate(Gate::bash("npm install left-pad"));
    scripted.wait_until("the event", |relay| !relay.sends().is_empty()).await;
    let event = receive(&phone, &sent_to(&scripted, &scripted.sends()[0])).await;
    let options = DecideOptions::default();
    let same = event.clone();
    let approve = move |p: &mut latch_testphone::TestPhone| p.seal_decision(&same, DecisionKind::Approve, options);
    let (signed, envelope) = phone.with(approve).await.unwrap();
    // The connection breaks. From now on the relay announces five frames
    // and has one.
    scripted.backlog.store(5, Ordering::SeqCst);
    scripted.order(Order::HangUp);
    scripted.wait_until("the next login", |relay| relay.logins.lock().unwrap().len() == 2).await;
    // As a relay does, it delivers the decision after each login, until it
    // is acknowledged.
    let acked = |relay: &ScriptedRelay| {
        relay.received.lock().unwrap().iter().any(|f| matches!(f, WorkstationFrame::DecisionAck { seq: 1 }))
    };
    let give_up = Instant::now() + STEP;
    let mut delivered = 1;
    while !acked(&scripted) {
        assert!(Instant::now() < give_up, "the decision was never dealt with");
        assert!(!gate.is_finished(), "the approval counted although frames were missing");
        let logins = scripted.logins.lock().unwrap().len();
        if delivered < logins {
            delivered = logins;
            scripted.order(Order::Send(RelayFrame::Decision {
                event_id: signed.decision.event_id.clone(),
                device_id: phone.device_id.clone(),
                seq: Some(1),
                ciphertext: envelope.clone(),
            }));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(delivered >= 3, "the daemon starts the connection over first");
    assert_eq!(world.status().await.relay_problems, [RelayProblem::BacklogUnfinished]);

    // The phone is told, and the event still waits: somebody at the
    // workstation can answer it.
    scripted.wait_until("the result", |relay| !relay.messages().is_empty()).await;
    let result = scripted.messages()[0].clone();
    let Ok(WorkstationFrame::MessageSend { ciphertext, .. }) = serde_json::from_str(&result) else { panic!() };
    match &open(&phone, "evt_other", ciphertext).await[..] {
        [Item::DecisionResult { outcome, reason, event_over, about, .. }] => {
            assert_eq!(*outcome, DecisionOutcome::Refused);
            assert_eq!(*reason, Some(RefusalReason::BacklogUnfinished));
            assert!(!event_over);
            assert_eq!(*about, Some(DecisionRef::from(&signed.decision)));
        }
        other => panic!("{other:?}"),
    }
    assert!(!gate.is_finished());

    let options = DecideOptions::default();
    let deny = move |p: &mut latch_testphone::TestPhone| p.seal_decision(&event, DecisionKind::Deny, options);
    let (signed, ciphertext) = phone.with(deny).await.unwrap();
    let (event_id, device_id) = (signed.decision.event_id.clone(), phone.device_id.clone());
    scripted.order(Order::Send(RelayFrame::Decision { event_id, device_id, seq: Some(2), ciphertext }));
    let outcome = tokio::time::timeout(STEP, gate).await.expect("the denial counts").unwrap();
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Phone));
    world.stop().await;
}

/// The envelope of an event the daemon sent, by the event's identifier.
fn sent_to(scripted: &ScriptedRelay, event_id: &str) -> (String, Vec<u8>) {
    match serde_json::from_str(&scripted.copies(event_id)[0]) {
        Ok(WorkstationFrame::EventSend { deliveries, .. }) => (event_id.to_owned(), deliveries[0].ciphertext.clone()),
        other => panic!("{other:?}"),
    }
}

async fn receive(phone: &Phone, sent: &(String, Vec<u8>)) -> Event {
    match &open(phone, &sent.0, sent.1.clone()).await[..] {
        [Item::Event(event)] => (**event).clone(),
        other => panic!("{other:?}"),
    }
}

/// Gives the phone an envelope of the scripted relay, as a push would.
async fn open(phone: &Phone, event_id: &str, envelope: Vec<u8>) -> Vec<Item> {
    let subject = PushSubject::Event(event_id);
    let push = PushBody::new(PushKind::Alert, subject, &phone.device_id, 1, u64::MAX, Some(&envelope));
    phone.with(move |p| p.receive_push(push.to_json().as_bytes())).await.unwrap()
}

/// The phone shows no digits before it has the value the pairing link
/// committed to. The relay may lose the frame that brings it together with
/// the connection: the daemon sends it again after the next login, and for
/// every copy of the same answer, and never reads a second answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reveal_value_goes_out_again_when_its_frame_may_be_lost() {
    let mut world = World::start().await;
    world.stop_daemon().await;
    let scripted = ScriptedRelay::start(Vec::new(), Vec::new()).await;
    let settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;

    let conn = Conn::open(&world.socket()).await;
    let link = match conn.call(Operation::PairStart { referrer: None }).await {
        Outcome::PairStarted { slot_id, app_url, .. } if slot_id == SLOT => PairingLink::parse(&app_url).unwrap(),
        other => panic!("{other:?}"),
    };
    let (completed, pending) = answer_link(&link, "Test phone");
    assert!(scripted.reveals().is_empty(), "nothing is revealed before a phone answered");
    scripted.order(Order::Send(completed.clone()));
    scripted.wait_until("the value is sent", |relay| relay.reveals().len() == 1).await;

    // The frame went down with the connection: the relay never read it.
    scripted.order(Order::HangUp);
    scripted.wait_until("it comes again with the login", |relay| relay.reveals().len() == 2).await;
    // The relay delivers what it did not see answered.
    scripted.order(Order::Send(completed));
    scripted.wait_until("the same answer gets it again", |relay| relay.reveals().len() == 3).await;
    // An answer of another phone gets nothing, and changes nothing.
    scripted.order(Order::Send(answer_link(&link, "Other phone").0));
    world.wait_for_log(&["pair.unexpected_answer"]).await;

    let reveals = scripted.reveals();
    assert_eq!(reveals.len(), 3);
    assert!(reveals.iter().all(|value| *value == reveals[0]), "one pairing has one value");
    let digits = pending.reveal(&reveals[2]).expect("the value is the one the link committed to");
    match conn.call(Operation::PairWait { slot_id: SLOT.into() }).await {
        Outcome::PairCode { code, device_label, .. } => assert_eq!((code, device_label), (digits, "Test phone".into())),
        other => panic!("{other:?}"),
    }
    world.stop().await;
}

/// "Later" to a pairing frame is no word against the pairing: the same frame
/// goes out again, and the user goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_puts_off_a_pairing_frame_does_not_end_the_pairing() {
    let mut world = World::start().await;
    world.stop_daemon().await;
    let scripted = ScriptedRelay::start(Vec::new(), Vec::new()).await;
    scripted.slots_put_off.store(1, Ordering::SeqCst);
    let settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;

    let conn = Conn::open(&world.socket()).await;
    let link = match conn.call(Operation::PairStart { referrer: None }).await {
        Outcome::PairStarted { app_url, .. } => PairingLink::parse(&app_url).unwrap(),
        other => panic!("the second try got a slot: {other:?}"),
    };
    let (completed, pending) = answer_link(&link, "Test phone");
    scripted.order(Order::Send(completed));
    scripted.wait_until("the value is sent", |relay| relay.reveals().len() == 1).await;
    for (code, tries) in [(ErrorCode::RateLimited, 2), (ErrorCode::Internal, 3)] {
        let reference = Some(SLOT.to_owned());
        scripted.order(Order::Send(RelayFrame::Error { code, message: "scripted".into(), reference }));
        scripted.wait_until("the value is sent again", |relay| relay.reveals().len() == tries).await;
    }
    let reveals = scripted.reveals();
    assert!(reveals.iter().all(|value| *value == reveals[0]));
    let digits = pending.reveal(&reveals[2]).unwrap();
    match conn.call(Operation::PairWait { slot_id: SLOT.into() }).await {
        Outcome::PairCode { code, .. } => assert_eq!(code, digits),
        other => panic!("the pairing goes on: {other:?}"),
    }
    world.stop().await;
}

/// The user stopped the agent while the workstation was away. The next
/// action, one that policy allows without asking, comes right after the
/// login, before the relay has delivered the stop: it waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allowed_action_waits_for_what_the_relay_has_yet_to_deliver() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    let device = paired_device(&world, &phone);
    world.stop_daemon().await;
    let session = AgentSession { harness: "claude-code".into(), session_id: "session-1".into() };
    let stop = phone
        .with(move |p| {
            let command = p.stop_command(&session, UserPresence::DeviceUnlocked);
            p.seal_command(command).expect("the phone can seal").1
        })
        .await;

    let scripted = ScriptedRelay::start_with(vec![device], Vec::new(), &["messages", "commands"], Vec::new(), 1).await;
    let settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    let logins = |world: &World| world.log().matches("\"relay.synced\"").count();
    let before = logins(&world);
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    let give_up = Instant::now() + STEP;
    while logins(&world) == before {
        assert!(Instant::now() < give_up, "the daemon never logged in");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let gate = world.gate(Gate::bash("ls -la"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!gate.is_finished(), "the action ran before the relay had delivered everything");
    scripted.order(Order::Send(RelayFrame::Message {
        device_id: phone.device_id.clone(),
        message_id: stop.message_id,
        ciphertext: stop.ciphertext,
    }));
    let outcome = tokio::time::timeout(STEP, gate).await.expect("answered in time").unwrap();
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Phone));
    world.stop().await;
}
