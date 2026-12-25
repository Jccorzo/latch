//! An in-process relay with the phone-facing endpoints only, and the
//! workstation behind it. The relay checks request signatures as a real one
//! does, so a signing bug fails the tests.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use latch_crypto::decision::DecisionError;
use latch_crypto::keys::{verify_signature, SigningIdentity};
use latch_crypto::pairing::{AcceptedPairing, PairingOffer};
use latch_crypto::session::Session;
use latch_proto::decision::{Decision, DecisionRef, GrantScope, PatternGrant, SignedDecision};
use latch_proto::encoding::b64_decode;
use latch_proto::event::*;
use latch_proto::ids::{new_id, unix_ms, EVENT_PREFIX};
use latch_proto::pairing::{DeviceDescription, PairingLink};
use latch_proto::phone::*;
use latch_proto::relay::DeliveryKind;

#[derive(Default)]
pub struct Inner {
    /// Open slots, and the answer once a phone gave one.
    slots: HashMap<String, Option<PairCompleteRequest>>,
    /// The workstation's offer for a slot. The workstation of these tests
    /// has no connection of its own, so the relay double reads the
    /// handshake for it the moment the phone's request arrives, as a
    /// connected workstation would.
    offers: HashMap<String, PairingOffer>,
    /// What reading the handshake gave, by slot.
    accepted: HashMap<String, AcceptedPairing>,
    /// What to hand the phone as the workstation's revealed value.
    pub reveal: Reveal,
    devices: HashMap<String, Device>,
    blobs: HashMap<String, Vec<u8>>,
    /// Events a decision may name.
    events: HashSet<String>,
    /// Decisions accepted: event, device, envelope.
    pub decisions: Vec<(String, String, Vec<u8>)>,
    /// "Session broken" notices devices posted: device, notice.
    pub notices: Vec<(String, latch_proto::notice::SessionBrokenNotice)>,
    /// Why requests were refused.
    pub refused: Vec<String>,
    /// The `after` of the newest events request.
    pub last_after: u64,
    /// Answer this many requests with status 500.
    pub fail: u32,
    /// Most entries in one answer to the events request.
    pub page: usize,
    /// Phone state file to copy at the moment each decision arrives.
    pub watch_state: Option<PathBuf>,
    pub state_snapshots: Vec<Vec<u8>>,
}

/// What the relay double does with the workstation's revealed value.
#[derive(Default, Clone)]
pub enum Reveal {
    /// Passes it on.
    #[default]
    Honest,
    /// Never passes anything on.
    Withheld,
    /// Passes these bytes on in its place.
    Replaced(Vec<u8>),
}

struct Device {
    auth_key: Vec<u8>,
    paired: bool,
    pairing_reveal: Option<Vec<u8>>,
    queue: Vec<QueuedEvent>,
    session_broken: Option<latch_proto::notice::SessionBrokenNotice>,
}

pub struct Relay {
    pub url: String,
    inner: Arc<Mutex<Inner>>,
    server: Arc<tiny_http::Server>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Relay {
    pub fn start() -> Relay {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let inner = Arc::new(Mutex::new(Inner { page: usize::MAX, ..Inner::default() }));
        let (s, i) = (server.clone(), inner.clone());
        let thread = std::thread::spawn(move || {
            for mut request in s.incoming_requests() {
                let (status, body) = i.lock().unwrap().handle(&mut request);
                let _ = request.respond(tiny_http::Response::from_data(body).with_status_code(status));
            }
        });
        Relay { url, inner, server, thread: Some(thread) }
    }

    pub fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    /// Queues an envelope as an event and returns its delivery counter.
    pub fn enqueue(&self, device_id: &str, event_id: &str, ciphertext: Vec<u8>) -> u64 {
        self.inner().events.insert(event_id.to_owned());
        self.enqueue_entry(device_id, EntryType::Event, event_id, ciphertext)
    }

    /// Queues an entry of any type. `name` is the event's identifier, or
    /// the message's for a message.
    pub fn enqueue_entry(&self, device_id: &str, entry: EntryType, name: &str, ciphertext: Vec<u8>) -> u64 {
        let mut inner = self.inner();
        let queue = &mut inner.devices.get_mut(device_id).unwrap().queue;
        let seq = queue.len() as u64 + 1;
        let is_message = entry == EntryType::Message;
        queue.push(QueuedEvent {
            seq,
            entry,
            event_id: if is_message { String::new() } else { name.to_owned() },
            message_id: is_message.then(|| name.to_owned()),
            kind: DeliveryKind::Alert,
            expires_at_unix_ms: unix_ms() + 60_000,
            ciphertext,
        });
        seq
    }

    /// Hands `notice` out with the device's events from now on.
    pub fn set_session_broken(&self, device_id: &str, notice: Option<latch_proto::notice::SessionBrokenNotice>) {
        self.inner().devices.get_mut(device_id).unwrap().session_broken = notice;
    }

    /// Says that an event is over, without a result.
    pub fn resolve(&self, device_id: &str, event_id: &str) {
        self.enqueue_entry(device_id, EntryType::Resolved, event_id, Vec::new());
    }

    pub fn put_blob(&self, id: &str, ciphertext: Vec<u8>) {
        self.inner().blobs.insert(id.to_owned(), ciphertext);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.server.unblock();
        let _ = self.thread.take().unwrap().join();
    }
}

impl Inner {
    fn handle(&mut self, request: &mut tiny_http::Request) -> (u16, Vec<u8>) {
        let mut body = Vec::new();
        request.as_reader().read_to_end(&mut body).unwrap();
        let method = request.method().as_str().to_owned();
        let url = request.url().to_owned();
        if self.fail > 0 {
            self.fail -= 1;
            return (500, b"broken on purpose".to_vec());
        }
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

        if let ("POST", ["v1", "pair", slot, "complete"]) = (method.as_str(), parts.as_slice()) {
            let parsed: PairCompleteRequest = serde_json::from_slice(&body).unwrap();
            return match self.slots.get_mut(*slot) {
                Some(answer @ None) => {
                    // The workstation reads the handshake, and only then
                    // lets go of its value.
                    let accepted = self.offers.remove(*slot).and_then(|offer| offer.accept(&parsed.handshake).ok());
                    let pairing_reveal = match (&self.reveal, &accepted) {
                        (Reveal::Honest, Some(accepted)) => Some(accepted.reveal.to_vec()),
                        (Reveal::Replaced(other), Some(_)) => Some(other.clone()),
                        _ => None,
                    };
                    if let Some(accepted) = accepted {
                        self.accepted.insert((*slot).to_owned(), accepted);
                    }
                    let device = Device {
                        auth_key: parsed.device.auth_key.clone(),
                        pairing_reveal,
                        paired: false,
                        queue: vec![],
                        session_broken: None,
                    };
                    self.devices.insert(parsed.device.device_id.clone(), device);
                    *answer = Some(parsed);
                    (204, vec![])
                }
                _ => (404, b"no such slot".to_vec()),
            };
        }

        let device_id = match self.authenticate(request, &method, &url, &body) {
            Ok(id) => id,
            Err(why) => {
                self.refused.push(why.to_owned());
                return (401, why.as_bytes().to_vec());
            }
        };
        match (method.as_str(), parts.as_slice()) {
            ("GET", ["v1", "devices", id, "events"]) if *id == device_id => {
                let after: u64 = query.strip_prefix("after=").unwrap().parse().unwrap();
                self.last_after = after;
                let device = &self.devices[&device_id];
                let mut events: Vec<QueuedEvent> = device.queue.iter().filter(|e| e.seq > after).cloned().collect();
                let more = events.len() > self.page;
                events.truncate(self.page);
                let response = DeviceEventsResponse {
                    events,
                    more,
                    paired: device.paired,
                    pairing_reveal: device.pairing_reveal.clone(),
                    session_broken: device.session_broken.clone(),
                    live_activity: None,
                };
                (200, serde_json::to_vec(&response).unwrap())
            }
            ("GET", ["v1", "events", event_id]) => {
                match self.devices[&device_id].queue.iter().find(|e| e.event_id == *event_id) {
                    Some(queued) => (200, serde_json::to_vec(queued).unwrap()),
                    None => (404, b"no such event".to_vec()),
                }
            }
            ("POST", ["v1", "devices", id, "session-broken"]) if *id == device_id => {
                let parsed: SessionBrokenRequest = serde_json::from_slice(&body).unwrap();
                self.notices.push((device_id, parsed.notice));
                (204, vec![])
            }
            ("POST", ["v1", "events", event_id, "decision"]) if self.events.contains(*event_id) => {
                let parsed: DecisionRequest = serde_json::from_slice(&body).unwrap();
                self.decisions.push(((*event_id).to_owned(), device_id, parsed.ciphertext));
                if let Some(path) = &self.watch_state {
                    self.state_snapshots.push(std::fs::read(path).unwrap());
                }
                (202, vec![])
            }
            ("GET", ["v1", "blobs", id]) if self.blobs.contains_key(*id) => (200, self.blobs[*id].clone()),
            _ => (404, b"not found".to_vec()),
        }
    }

    fn authenticate(
        &self,
        request: &tiny_http::Request,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<String, &'static str> {
        let header = |name: &str| {
            request
                .headers()
                .iter()
                .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
                .map(|h| h.value.as_str().to_owned())
                .ok_or("missing header")
        };
        let device_id = header(HEADER_DEVICE)?;
        let timestamp: u64 = header(HEADER_TIMESTAMP)?.parse().map_err(|_| "bad timestamp")?;
        let signature = b64_decode(&header(HEADER_SIGNATURE)?).map_err(|_| "bad signature encoding")?;
        if timestamp.abs_diff(unix_ms()) > MAX_CLOCK_SKEW_MS {
            return Err("clock skew");
        }
        let device = self.devices.get(&device_id).ok_or("unknown device")?;
        let input = request_signing_input(method, url, timestamp, &device_id, body);
        verify_signature(&device.auth_key, &input, &signature).map_err(|_| "bad signature")?;
        Ok(device_id)
    }
}

/// The workstation: it offers a pairing, then holds the other end of the
/// session.
pub struct Workstation {
    pub relay: Relay,
    /// The link to show to the phone.
    pub link: PairingLink,
    slot: String,
    pub peer: Option<Peer>,
    /// The workstation's identity key, whose public half is in the link.
    pub identity: SigningIdentity,
}

pub struct Peer {
    pub device: DeviceDescription,
    pub session: Session,
    pub code: String,
}

pub const WORKSTATION: &str = "wks_01TEST";

impl Workstation {
    pub fn start() -> Workstation {
        let relay = Relay::start();
        let slot = new_id("slot_");
        relay.inner().slots.insert(slot.clone(), None);
        let identity = SigningIdentity::generate();
        let offer = PairingOffer::new(&relay.url, &slot, WORKSTATION, "laptop", identity.public(), None);
        let link = offer.link().clone();
        // The offer answers one handshake, when the phone's request comes.
        relay.inner().offers.insert(slot.clone(), offer);
        Workstation { relay, link, slot, peer: None, identity }
    }

    /// Takes what reading the phone's handshake gave. The user has not
    /// confirmed the code yet.
    pub fn read_handshake(&mut self) {
        let answer = self.relay.inner().slots[&self.slot].clone().expect("no phone answered the slot");
        let accepted =
            self.relay.inner().accepted.remove(&self.slot).expect("the handshake was refused, or was already taken");
        assert_eq!(accepted.device.device_id, answer.device.device_id);
        assert_eq!(accepted.device.auth_key, answer.device.auth_key);
        assert_eq!(answer.push, Some(PushRegistration::None));
        self.peer = Some(Peer { device: accepted.device, session: accepted.session, code: accepted.code });
    }

    /// Accepts the pairing and sends the confirmation.
    pub fn accept(&mut self) {
        let device_id = self.device_id();
        self.relay.inner().devices.get_mut(&device_id).unwrap().paired = true;
        let envelope = self.seal(&WorkstationMessage::Paired {
            workstation_id: WORKSTATION.into(),
            workstation_label: "laptop".into(),
        });
        self.relay.enqueue(&device_id, "evt_paired", envelope);
    }

    pub fn has_answer(&self) -> bool {
        self.relay.inner().slots[&self.slot].is_some()
    }

    pub fn device_id(&self) -> String {
        self.peer.as_ref().unwrap().device.device_id.clone()
    }

    pub fn seal(&mut self, message: &WorkstationMessage) -> Vec<u8> {
        self.seal_text(&serde_json::to_vec(message).unwrap())
    }

    /// Signs `message` with the identity key and seals it.
    pub fn seal_text(&mut self, message: &[u8]) -> Vec<u8> {
        let identity = &self.identity;
        self.peer.as_mut().unwrap().session.seal_signed(message, &|input| identity.sign(input)).unwrap()
    }

    /// What someone can send who has the session's keys and not the
    /// workstation's identity key: an envelope that opens, with `payload`
    /// inside. The workstation's own session does not move.
    pub fn seal_without_identity(&self, payload: &[u8]) -> Vec<u8> {
        self.peer.as_ref().unwrap().session.clone().seal_with_nonce(payload, [7; 24]).unwrap()
    }

    pub fn seal_event(&mut self, event: &Event) -> Vec<u8> {
        self.seal(&WorkstationMessage::Event { event: Box::new(event.clone()) })
    }

    /// Tells the phone that its decision for an event was refused, in a
    /// message that is not an event. The event stays open. Returns the
    /// envelope and its place in the relay's counter.
    pub fn refuse(&mut self, decision: &Decision, reason: latch_proto::phone::RefusalReason) -> (u64, Vec<u8>) {
        let envelope = self.seal(&WorkstationMessage::DecisionResult {
            event_id: decision.event_id.clone(),
            outcome: DecisionOutcome::Refused,
            reason: Some(reason),
            event_over: false,
            decided_by: None,
            about: Some(DecisionRef::from(decision)),
        });
        let seq = self.relay.enqueue_entry(&self.device_id(), EntryType::Message, "msg_refusal", envelope.clone());
        (seq, envelope)
    }

    /// Tells the phone that an event is over, with the result for it.
    pub fn end(&mut self, event_id: &str, outcome: DecisionOutcome, decided_by: EndedBy) {
        let envelope = self.seal(&WorkstationMessage::DecisionResult {
            event_id: event_id.to_owned(),
            outcome,
            reason: None,
            event_over: true,
            decided_by: Some(decided_by),
            about: None,
        });
        self.relay.enqueue_entry(&self.device_id(), EntryType::Resolved, event_id, envelope);
    }

    pub fn send(&mut self, event: &Event) {
        let envelope = self.seal_event(event);
        self.relay.enqueue(&self.device_id(), &event.event_id, envelope);
    }

    /// Opens every decision the relay has accepted since the last call.
    pub fn decisions(&mut self) -> Vec<SignedDecision> {
        let taken = std::mem::take(&mut self.relay.inner().decisions);
        taken
            .into_iter()
            .map(|(event_id, device_id, envelope)| {
                assert_eq!(device_id, self.device_id());
                let plaintext = self.peer.as_mut().unwrap().session.open(&envelope).unwrap();
                let PhoneMessage::Decision { decision } = serde_json::from_slice(&plaintext).unwrap() else {
                    panic!("the phone sent something that is not a decision")
                };
                assert_eq!(decision.decision.event_id, event_id);
                *decision
            })
            .collect()
    }

    pub fn check(&self, event: &Event, decision: &SignedDecision) -> Result<(), DecisionError> {
        let device = &self.peer.as_ref().unwrap().device;
        latch_crypto::decision::check(event, decision, &device.device_id, &device.decision_key, unix_ms())
    }
}

pub fn event(event_type: EventType, command: &str, risk: RiskLevel) -> Event {
    let action = (event_type == EventType::ApprovalRequest).then(|| Action {
        tool: "bash".into(),
        command: Some(command.into()),
        args: latch_proto::json_text::JsonText::new(r#"{"timeout":60}"#).ok(),
        cwd: Some("/src/app".into()),
        risk_level: risk,
        risk_reasons: vec![],
        redacted: false,
    });
    // What a workstation suggests for a command: the command itself.
    let suggested_grants = if event_type == EventType::ApprovalRequest {
        vec![PatternGrant { pattern: command.into(), ttl_seconds: 900, scope: GrantScope::Session }]
    } else {
        Vec::new()
    };
    Event {
        schema_version: latch_proto::SCHEMA_VERSION.into(),
        event_id: new_id(EVENT_PREFIX),
        event_type,
        workstation: WorkstationRef { id: WORKSTATION.into(), label: "laptop".into() },
        agent: None,
        integrity: Integrity {
            action_sha256: action.as_ref().map(Action::digest),
            pre_image_tree_sha256: Some([7; 32]),
            issued_at_unix_ms: unix_ms(),
            expires_at_unix_ms: unix_ms() + 60_000,
        },
        action,
        diff_summary: None,
        loop_info: None,
        run_summary: None,
        // What a workstation suggests for a command: the command itself.
        suggested_grants,
        capabilities: Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true },
        attention: None,
        redacted: false,
    }
}

pub fn approval(command: &str, risk: RiskLevel) -> Event {
    event(EventType::ApprovalRequest, command, risk)
}
