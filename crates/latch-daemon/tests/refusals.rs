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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Gate, World, STEP};
use futures_util::{SinkExt, StreamExt};
use latch_daemon::Daemon;
use latch_proto::decision::DecisionKind;
use latch_proto::local::{DecidedBy, GateOutcome, Verdict};
use latch_proto::relay::{hello_signing_input, Quota, RelayDevice, RelayFrame, WorkstationFrame};
use latch_testphone::DecideOptions;
use serde_json::json;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

/// What the scripted relay does with the n-th `event.send`.
#[derive(Clone, Copy)]
enum Reply {
    /// An `error` frame with this code, naming the event.
    Refuse(&'static str),
    /// Nothing.
    Silence,
}

struct ScriptedRelay {
    address: SocketAddr,
    /// Every frame the daemon sent after the login.
    received: Arc<Mutex<Vec<WorkstationFrame>>>,
    /// The host each login signature was valid for.
    logins: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl ScriptedRelay {
    async fn start(devices: Vec<RelayDevice>, script: Vec<Reply>) -> ScriptedRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let logins = Arc::new(Mutex::new(Vec::new()));
        let (frames, hosts) = (received.clone(), logins.clone());
        let task = tokio::spawn(async move {
            // One connection at a time is all these tests need.
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else { continue };
                let send = |frame: &RelayFrame| Message::text(serde_json::to_string(frame).unwrap());
                let nonce = latch_crypto::keys::random_bytes::<32>().to_vec();
                let challenge = RelayFrame::Challenge { nonce: nonce.clone(), protocol_versions: vec![0] };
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
                    features: vec![],
                    server_time_unix_ms: latch_proto::ids::unix_ms(),
                    devices: devices.clone(),
                };
                if socket.send(send(&ack)).await.is_err() {
                    continue;
                }
                while let Some(Ok(message)) = socket.next().await {
                    let Message::Text(text) = message else { continue };
                    let Ok(frame) = serde_json::from_str::<WorkstationFrame>(text.as_str()) else { continue };
                    let nth = {
                        let mut frames = frames.lock().unwrap();
                        frames.push(frame.clone());
                        frames.iter().filter(|f| matches!(f, WorkstationFrame::EventSend { .. })).count()
                    };
                    let answer = match &frame {
                        WorkstationFrame::Ping { t } => Some(json!({"type": "pong", "t": t})),
                        WorkstationFrame::EventSend { event_id, .. } => match script.get(nth - 1) {
                            Some(Reply::Refuse(code)) => Some(json!({
                                "type": "error", "code": code, "message": "scripted", "reference": event_id,
                            })),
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
        ScriptedRelay { address, received, logins, task }
    }

    fn sends(&self) -> Vec<String> {
        let frames = self.received.lock().unwrap();
        frames
            .iter()
            .filter_map(|f| match f {
                WorkstationFrame::EventSend { event_id, .. } => Some(event_id.clone()),
                _ => None,
            })
            .collect()
    }

    /// Waits until the daemon has told the relay that this event is over.
    async fn wait_resolved(&self, event_id: &str) {
        let give_up = Instant::now() + STEP;
        loop {
            let told =
                self.received.lock().unwrap().iter().any(
                    |frame| matches!(frame, WorkstationFrame::EventResolved { event_id: named } if named == event_id),
                );
            if told {
                return;
            }
            assert!(Instant::now() < give_up, "the daemon never sent event.resolved for {event_id}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for ScriptedRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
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
    world.stop_daemon().await;
    assert_eq!(send_seq(&world, &phone.device_id), 2, "`Paired` and one event");

    // Point the daemon at a relay that knows the device and refuses events.
    let auth_key = stored_device(&world, &phone.device_id)["auth_key"].as_str().unwrap().to_owned();
    let device = RelayDevice {
        device_id: phone.device_id.clone(),
        auth_key: latch_proto::encoding::b64_decode(&auth_key).unwrap(),
    };
    let script = vec![
        // A code this version of the protocol does not know.
        Reply::Refuse("payment_required"),
        Reply::Refuse("not_found"),
        Reply::Silence,
        Reply::Silence,
        Reply::Refuse("quota_exceeded"),
    ];
    let scripted = ScriptedRelay::start(vec![device], script).await;
    let mut settings = common::settings(world.home.path(), Some(&format!("http://{}", scripted.address)));
    settings.relay_accept_wait = Duration::from_millis(300);
    world.daemon = Some(Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    assert_eq!(*scripted.logins.lock().unwrap(), [scripted.address.to_string()], "the login signs host:port");

    // Refused with an unknown code: handed back at once, and the sequence
    // number that was used for it is taken back.
    let (outcome, took) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Offline));
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(scripted.sends().len(), 1);
    world.wait_for_log(&["seal.taken_back", &phone.device_id]).await;
    assert_eq!(send_seq(&world, &phone.device_id), 2);

    // Refused with a known code. In bypass mode that is a deny.
    let (outcome, _) = answer(&world, Gate::bash("git push origin main").bypass()).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Offline));
    assert!(outcome.reason.unwrap().contains("the relay refused the request"));
    assert_eq!(scripted.sends().len(), 2);

    // No answer at all: the daemon gives the relay a moment, then hands the
    // request back and tells the relay to forget it.
    let (outcome, took) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Offline));
    assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(5), "{took:?}");
    let silent = scripted.sends()[2].clone();
    assert_eq!(outcome.event_id.as_deref(), Some(silent.as_str()));
    scripted.wait_resolved(&silent).await;

    // A caller with less time than that gets its answer within its own
    // limit.
    let (outcome, took) = answer(&world, Gate::bash("npm install left-pad").max_wait(150)).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Timeout));
    assert!(took < Duration::from_millis(150), "{took:?}");

    // The quota is used up: said so, and nothing more is sent for a while.
    let (outcome, _) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Quota));
    assert_eq!(scripted.sends().len(), 5);
    let (outcome, _) = answer(&world, Gate::bash("npm install left-pad")).await;
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Quota));
    assert_eq!(scripted.sends().len(), 5, "no sixth event.send");

    // Back on the reference relay, the session still works. The envelopes
    // that were refused left no gap; the two that got no answer may have
    // reached a phone, so their sequence numbers stay used.
    world.stop_daemon().await;
    assert_eq!(send_seq(&world, &phone.device_id), 4);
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
