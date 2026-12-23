//! A workstation and a phone, as the relay sees them.
//!
//! Both use the real `latch-crypto`: the pairing handshake, session
//! envelopes and signed decisions are the same ones the daemon and the apps
//! produce. Other crates' tests can use these types to drive a relay.

use std::collections::HashMap;
use std::time::Duration;

use latch_crypto::decision::SoftwareDecisionKey;
use latch_crypto::keys::{AgreementKeypair, SigningIdentity};
use latch_crypto::pairing::{self, PairingOffer, PendingCode};
use latch_crypto::session::Session;
use latch_proto::command::{Command, CommandKind, SignedCommand, MAX_COMMAND_LIFETIME_MS};
use latch_proto::decision::{Decision, DecisionKind, SignedDecision, UserPresence};
use latch_proto::encoding::b64_encode;
use latch_proto::event::{Action, AgentInfo, Capabilities, Event, EventType, Integrity, RiskLevel, WorkstationRef};
use latch_proto::ids::{
    device_id_for_key, new_id, unix_ms, COMMAND_PREFIX, EVENT_PREFIX, MESSAGE_PREFIX, WORKSTATION_PREFIX,
};
use latch_proto::pairing::{DeviceDescription, DevicePlatform, PairingLink};
use latch_proto::phone::{
    request_signing_input, DecisionRequest, DeviceEventsResponse, MessageRequest, PairCompleteRequest, PhoneMessage,
    PushRegistration, WorkstationMessage, HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use latch_proto::relay::{
    hello_signing_input, Delivery, DeliveryKind, ErrorCode, Quota, RelayDevice, RelayFrame, Urgency, WorkstationFrame,
};
use latch_proto::PROTOCOL_VERSION;

use crate::net::{HttpResponse, Net, Received, Socket, Url};

/// The relay's `challenge`.
#[derive(Debug, Clone)]
pub struct Challenge {
    /// Random bytes the hello signature must cover.
    pub nonce: Vec<u8>,
    /// Versions the relay accepts.
    pub protocol_versions: Vec<u32>,
}

/// The relay's `hello_ack`.
#[derive(Debug, Clone)]
pub struct HelloAck {
    /// Account the relay put this workstation in.
    pub account_id: String,
    /// Name of the account's plan.
    pub tier: String,
    /// Pushes used and allowed.
    pub quota: Quota,
    /// Entitlement names.
    pub features: Vec<String>,
    /// The relay's clock when it answered.
    pub server_time_unix_ms: u64,
    /// Devices paired with this workstation.
    pub devices: Vec<RelayDevice>,
    /// How many stored decisions and messages the relay sends first.
    pub backlog: u32,
}

/// Opens a WebSocket for a workstation and reads the `challenge`, which
/// must come first.
pub async fn open_socket(net: &Net, relay: &Url, workstation_id: &str) -> Result<(Socket, Challenge), String> {
    let mut socket = net.websocket(relay, workstation_id).await?;
    read_challenge(&mut socket).await.map(|challenge| (socket, challenge))
}

/// Reads the `challenge`, which must be the first frame on a socket.
pub async fn read_challenge(socket: &mut Socket) -> Result<Challenge, String> {
    match socket.recv().await? {
        Received::Frame(RelayFrame::Challenge { nonce, protocol_versions }) => {
            Ok(Challenge { nonce, protocol_versions })
        }
        Received::Frame(other) => Err(format!("the first frame was not challenge: {other:?}")),
        Received::Closed => Err("the relay closed the socket before sending challenge".to_owned()),
    }
}

/// What the relay answered to an `event.send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// `event.accepted`, with the quota it reported.
    Accepted(Quota),
    /// An `error` frame naming the event.
    Refused {
        /// The error code.
        code: ErrorCode,
        /// The relay's explanation.
        message: String,
    },
}

/// What the workstation keeps about one paired device.
pub struct PairedDevice {
    /// The workstation's end of the session.
    pub session: Session,
    /// The device's P-256 decision key, from inside the pairing handshake.
    pub decision_key: Vec<u8>,
}

/// A workstation: an identity key, a WebSocket and its sessions.
pub struct Workstation {
    /// The `wks_` identifier.
    pub id: String,
    /// Name shown on the phone.
    pub label: String,
    /// Ed25519 key that signs `hello`.
    pub identity: SigningIdentity,
    net: Net,
    relay: Url,
    socket: Option<Socket>,
    /// The last `hello_ack`.
    pub hello: HelloAck,
    /// Relay clock minus local clock, in milliseconds, at the last hello.
    clock_offset_ms: i64,
    /// Sessions with paired devices, by device identifier.
    pub devices: HashMap<String, PairedDevice>,
    next_ping: u64,
}

impl Workstation {
    /// Creates a workstation with a new identity and logs in.
    pub async fn connect(net: &Net, relay: &Url) -> Result<Workstation, String> {
        Self::connect_as(net, relay, new_id(WORKSTATION_PREFIX), SigningIdentity::generate()).await
    }

    /// Logs in with a given identifier and identity key.
    pub async fn connect_as(
        net: &Net,
        relay: &Url,
        id: String,
        identity: SigningIdentity,
    ) -> Result<Workstation, String> {
        let (socket, hello) = login(net, relay, &id, &identity).await?;
        let clock_offset_ms = hello.server_time_unix_ms as i64 - unix_ms() as i64;
        Ok(Workstation {
            label: "conformance workstation".to_owned(),
            id,
            identity,
            net: net.clone(),
            relay: relay.clone(),
            socket: Some(socket),
            hello,
            clock_offset_ms,
            devices: HashMap::new(),
            next_ping: 1,
        })
    }

    /// Closes the socket. Sessions are kept.
    pub async fn disconnect(&mut self) {
        if let Some(socket) = self.socket.take() {
            socket.close().await;
        }
    }

    /// Opens a new socket and logs in again with the same identity.
    pub async fn reconnect(&mut self) -> Result<(), String> {
        self.disconnect().await;
        let (socket, hello) = login(&self.net, &self.relay, &self.id, &self.identity).await?;
        self.clock_offset_ms = hello.server_time_unix_ms as i64 - unix_ms() as i64;
        self.hello = hello;
        self.socket = Some(socket);
        Ok(())
    }

    /// The current time by the relay's clock.
    pub fn relay_now(&self) -> u64 {
        (unix_ms() as i64 + self.clock_offset_ms).max(0) as u64
    }

    fn socket(&mut self) -> Result<&mut Socket, String> {
        self.socket.as_mut().ok_or_else(|| "the workstation is not connected".to_owned())
    }

    /// Sends one frame.
    pub async fn send(&mut self, frame: &WorkstationFrame) -> Result<(), String> {
        self.socket()?.send(frame).await
    }

    /// Sends arbitrary text as one WebSocket message.
    pub async fn send_text(&mut self, text: String) -> Result<(), String> {
        self.socket()?.send_text(text).await
    }

    /// Reads the next frame.
    pub async fn recv(&mut self) -> Result<Received, String> {
        self.socket()?.recv().await
    }

    /// Reads frames until `pick` returns a value. Frames it passes over are
    /// dropped. Fails if the socket closes first.
    pub async fn wait_for<T>(
        &mut self,
        what: &str,
        mut pick: impl FnMut(&RelayFrame) -> Option<T>,
    ) -> Result<T, String> {
        loop {
            match self.socket()?.recv().await.map_err(|e| format!("waiting for {what}: {e}"))? {
                Received::Frame(frame) => {
                    if let Some(value) = pick(&frame) {
                        return Ok(value);
                    }
                }
                Received::Closed => return Err(format!("the relay closed the socket while waiting for {what}")),
            }
        }
    }

    /// Sends a `ping` and returns every frame that arrived before its
    /// `pong`. Used to show that something did not arrive.
    pub async fn frames_until_pong(&mut self) -> Result<Vec<RelayFrame>, String> {
        let t = self.next_ping;
        self.next_ping += 1;
        self.send(&WorkstationFrame::Ping { t }).await?;
        let mut seen = Vec::new();
        loop {
            match self.socket()?.recv().await.map_err(|e| format!("waiting for pong: {e}"))? {
                Received::Frame(RelayFrame::Pong { t: echoed }) if echoed == t => return Ok(seen),
                Received::Frame(frame) => seen.push(frame),
                Received::Closed => return Err("the relay closed the socket while waiting for pong".to_owned()),
            }
        }
    }

    /// Asks for a pairing slot. Returns its identifier and expiry.
    pub async fn open_slot(&mut self) -> Result<(String, u64), String> {
        let request = new_id("req_");
        self.send(&WorkstationFrame::PairInit { request_id: request.clone() }).await?;
        self.wait_for("pair.slot", |frame| match frame {
            RelayFrame::PairSlot { request_id, slot_id, expires_at_unix_ms } if *request_id == request => {
                Some(Ok((slot_id.clone(), *expires_at_unix_ms)))
            }
            RelayFrame::Error { code, message, reference } if reference.as_deref() == Some(request.as_str()) => {
                Some(Err(format!("pair.init was refused: {code:?} {message}")))
            }
            _ => None,
        })
        .await?
    }

    /// Builds the pairing offer for a slot, as `latch pair` would before
    /// showing the QR code.
    pub fn offer(&self, slot_id: &str) -> PairingOffer {
        PairingOffer::new(&self.relay.origin(), slot_id, &self.id, &self.label, self.identity.public(), None)
    }

    /// Waits for the phone's answer to a slot.
    pub async fn wait_completed(&mut self, slot: &str) -> Result<(RelayDevice, Vec<u8>), String> {
        self.wait_for("pair.completed", |frame| match frame {
            RelayFrame::PairCompleted { slot_id, device, handshake } if slot_id == slot => {
                Some((device.clone(), handshake.clone()))
            }
            _ => None,
        })
        .await
    }

    /// Runs a whole pairing with `phone`: slot, handshake, code comparison
    /// and `pair.accept`. Afterwards both sides hold a session.
    pub async fn pair(&mut self, phone: &mut Phone) -> Result<(), String> {
        let (slot_id, _) = self.open_slot().await?;
        let offer = self.offer(&slot_id);
        let pending_code = phone.answer(&offer.link().to_app_url()).await?;
        let (device, handshake) = self.wait_completed(&slot_id).await?;
        let accepted = offer.accept(&handshake).map_err(|e| format!("the handshake did not verify: {e}"))?;
        // The handshake is read: the workstation reveals the value its link
        // committed to. The phone has no code before it has checked it.
        self.send(&WorkstationFrame::PairReveal { slot_id: slot_id.clone(), value: accepted.reveal.to_vec() }).await?;
        let seen = self.frames_until_pong().await?;
        if let Some(RelayFrame::Error { code, message, .. }) =
            seen.iter().find(|f| matches!(f, RelayFrame::Error { .. }))
        {
            return Err(format!("pair.reveal was refused: {code:?} {message}"));
        }
        let revealed = phone
            .events(0)
            .await?
            .pairing_reveal
            .ok_or("the events answer of a pending device has no pairing_reveal after pair.reveal")?;
        let phone_code = pending_code
            .reveal(&revealed)
            .map_err(|e| format!("the relay passed on a value that is not the one the workstation revealed: {e}"))?;
        if accepted.code != phone_code {
            return Err("the two sides computed different confirmation codes".to_owned());
        }
        // The description inside the handshake is the one to trust. What the
        // relay reported must agree with it.
        if device.device_id != accepted.device.device_id || device.auth_key != accepted.device.auth_key {
            return Err("pair.completed names a different device than the handshake".to_owned());
        }
        self.send(&WorkstationFrame::PairAccept { slot_id, device: device.clone() }).await?;
        self.devices.insert(
            device.device_id,
            PairedDevice { session: accepted.session, decision_key: accepted.device.decision_key.clone() },
        );
        // pair.accept has no answer. A ping shows the relay has handled it.
        let seen = self.frames_until_pong().await?;
        if let Some(RelayFrame::Error { code, message, .. }) =
            seen.iter().find(|f| matches!(f, RelayFrame::Error { .. }))
        {
            return Err(format!("pair.accept was refused: {code:?} {message}"));
        }
        Ok(())
    }

    /// Signs a message with the identity key and seals it for one device.
    pub fn seal(&mut self, device_id: &str, message: &WorkstationMessage) -> Result<Vec<u8>, String> {
        let device = self.devices.get_mut(device_id).ok_or_else(|| format!("no session with {device_id}"))?;
        let plaintext = serde_json::to_vec(message).expect("messages serialise");
        let identity = &self.identity;
        device.session.seal_signed(&plaintext, &|input| identity.sign(input)).map_err(|e| format!("cannot seal: {e}"))
    }

    /// Sends `event.send` with ready-made ciphertexts and waits for the
    /// relay's answer about that event.
    pub async fn send_deliveries(
        &mut self,
        event_id: &str,
        kind: DeliveryKind,
        expires_at_unix_ms: u64,
        deliveries: Vec<Delivery>,
    ) -> Result<SendOutcome, String> {
        self.send(&WorkstationFrame::EventSend {
            event_id: event_id.to_owned(),
            kind,
            urgency: Urgency::Normal,
            expires_at_unix_ms,
            deliveries,
            live_activity: None,
        })
        .await?;
        self.wait_for("event.accepted", |frame| match frame {
            RelayFrame::EventAccepted { event_id: id, quota } if id == event_id => {
                Some(SendOutcome::Accepted(quota.clone()))
            }
            RelayFrame::Error { code, message, reference } if reference.as_deref() == Some(event_id) => {
                Some(SendOutcome::Refused { code: code.clone(), message: message.clone() })
            }
            _ => None,
        })
        .await
    }

    /// Seals an event for one device and sends it as an alert.
    pub async fn send_event(&mut self, device_id: &str, event: &Event) -> Result<SendOutcome, String> {
        let message = WorkstationMessage::Event { event: Box::new(event.clone()) };
        let ciphertext = self.seal(device_id, &message)?;
        self.send_deliveries(
            &event.event_id,
            DeliveryKind::Alert,
            event.integrity.expires_at_unix_ms,
            vec![Delivery { device_id: device_id.to_owned(), ciphertext }],
        )
        .await
    }

    /// As [`Workstation::send_event`], failing unless the relay accepts.
    pub async fn deliver(&mut self, device_id: &str, event: &Event) -> Result<Quota, String> {
        match self.send_event(device_id, event).await? {
            SendOutcome::Accepted(quota) => Ok(quota),
            SendOutcome::Refused { code, message } => Err(format!("event.send was refused: {code:?} {message}")),
        }
    }

    /// An approval request for a shell command, valid for `ttl` by the
    /// relay's clock.
    pub fn approval_event(&self, ttl: Duration, risk: RiskLevel) -> Event {
        let action = Action {
            tool: "bash".to_owned(),
            command: Some("cargo test --workspace".to_owned()),
            args: latch_proto::json_text::JsonText::new(r#"{"timeout":120}"#).ok(),
            cwd: Some("/work/project".to_owned()),
            risk_level: risk,
            risk_reasons: Vec::new(),
            redacted: false,
        };
        let now = self.relay_now();
        Event {
            schema_version: latch_proto::SCHEMA_VERSION.to_owned(),
            event_id: new_id(EVENT_PREFIX),
            event_type: EventType::ApprovalRequest,
            workstation: WorkstationRef { id: self.id.clone(), label: self.label.clone() },
            agent: Some(AgentInfo {
                adapter: "A1".to_owned(),
                harness: "conformance".to_owned(),
                version: None,
                session_id: "session-1".to_owned(),
                repo_name: Some("project".to_owned()),
                worktree: None,
                launched_by: None,
                bypass_mode: false,
                agent_id: None,
                agent_type: None,
            }),
            integrity: Integrity {
                action_sha256: Some(action.digest()),
                pre_image_tree_sha256: None,
                issued_at_unix_ms: now,
                expires_at_unix_ms: now + ttl.as_millis() as u64,
            },
            action: Some(action),
            diff_summary: None,
            loop_info: None,
            run_summary: None,
            suggested_grants: Vec::new(),
            capabilities: Capabilities { can_block: true, can_steer: true, ..Capabilities::default() },
            attention: None,
            redacted: false,
        }
    }

    /// Waits for a `decision` frame about an event.
    pub async fn wait_decision(&mut self, event: &str) -> Result<(String, Vec<u8>), String> {
        self.wait_for("decision", |frame| match frame {
            RelayFrame::Decision { event_id, device_id, ciphertext, .. } if event_id == event => {
                Some((device_id.clone(), ciphertext.clone()))
            }
            _ => None,
        })
        .await
    }

    /// Tells the relay that the workstation is done with the decision it
    /// passed on under this number (`decision.ack`).
    pub async fn ack_decision(&mut self, seq: u64) -> Result<(), String> {
        self.send(&WorkstationFrame::DecisionAck { seq }).await
    }

    /// Whether the relay's `hello_ack` names a feature.
    pub fn relay_can(&self, feature: &str) -> bool {
        self.hello.features.iter().any(|f| f == feature)
    }

    fn open_from(&mut self, device_id: &str, ciphertext: &[u8]) -> Result<PhoneMessage, String> {
        let device = self.devices.get_mut(device_id).ok_or_else(|| format!("no session with {device_id}"))?;
        let plaintext = device.session.open(ciphertext).map_err(|e| format!("the envelope does not open: {e}"))?;
        serde_json::from_slice(&plaintext).map_err(|e| format!("the message is not readable: {e}"))
    }

    /// Opens a decision envelope from a device.
    pub fn open_decision(&mut self, device_id: &str, ciphertext: &[u8]) -> Result<SignedDecision, String> {
        match self.open_from(device_id, ciphertext)? {
            PhoneMessage::Decision { decision } => Ok(*decision),
            other => Err(format!("a message where a decision was expected: {other:?}")),
        }
    }

    /// Opens a command envelope from a device.
    pub fn open_command(&mut self, device_id: &str, ciphertext: &[u8]) -> Result<SignedCommand, String> {
        match self.open_from(device_id, ciphertext)? {
            PhoneMessage::Command { command } => Ok(*command),
            other => Err(format!("a message where a command was expected: {other:?}")),
        }
    }

    /// Tells the relay that the workstation is done with a message of a
    /// phone (`message.ack`).
    pub async fn ack_message(&mut self, device_id: &str, message_id: &str) -> Result<(), String> {
        let frame = WorkstationFrame::MessageAck { device_id: device_id.to_owned(), message_id: message_id.to_owned() };
        self.send(&frame).await
    }
}

/// Signs and sends `hello`, and reads `hello_ack`.
async fn login(net: &Net, relay: &Url, id: &str, identity: &SigningIdentity) -> Result<(Socket, HelloAck), String> {
    let (mut socket, challenge) = open_socket(net, relay, id).await?;
    if !challenge.protocol_versions.contains(&PROTOCOL_VERSION) {
        return Err(format!(
            "the relay accepts protocol versions {:?}, not {PROTOCOL_VERSION}",
            challenge.protocol_versions
        ));
    }
    socket.send(&hello_frame(&challenge.nonce, &relay.authority(), id, identity)).await?;
    match socket.recv().await? {
        Received::Frame(RelayFrame::HelloAck {
            account_id,
            tier,
            quota,
            features,
            server_time_unix_ms,
            devices,
            backlog,
        }) => Ok((socket, HelloAck { account_id, tier, quota, features, server_time_unix_ms, devices, backlog })),
        Received::Frame(RelayFrame::Error { code, message, .. }) => {
            Err(format!("hello was refused: {code:?} {message}"))
        }
        Received::Frame(other) => Err(format!("expected hello_ack, got {other:?}")),
        Received::Closed => Err("the relay closed the socket instead of answering hello".to_owned()),
    }
}

/// A correctly signed `hello` for the given nonce and relay host.
pub fn hello_frame(
    nonce: &[u8],
    relay_host: &str,
    workstation_id: &str,
    identity: &SigningIdentity,
) -> WorkstationFrame {
    let signature = identity.sign(&hello_signing_input(nonce, relay_host, workstation_id));
    WorkstationFrame::Hello {
        protocol_version: PROTOCOL_VERSION,
        workstation_id: workstation_id.to_owned(),
        identity_key: identity.public().to_vec(),
        signature: signature.to_vec(),
        client: Some(format!("latch-conformance/{}", env!("CARGO_PKG_VERSION"))),
    }
}

/// How to get a signed request wrong on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    /// Sign correctly.
    None,
    /// Leave out the three `Latch-*` headers.
    NoHeaders,
    /// Sign with a key the relay has never seen.
    WrongKey,
    /// Sign a different path than the one requested.
    WrongPath,
    /// Sign a different body than the one sent.
    WrongBody,
    /// Sign, correctly, a timestamp this many milliseconds from now.
    ClockOffsetMs(i64),
}

/// A phone: its three keys and, once paired, a session.
pub struct Phone {
    /// The `dev_` identifier: the one `auth` gives. A case that needs a
    /// phone to lie about it changes this field.
    pub device_id: String,
    /// Name shown on the workstation.
    pub label: String,
    /// Ed25519 key that signs requests to the relay.
    pub auth: SigningIdentity,
    /// P-256 key that signs decisions.
    pub decision_key: SoftwareDecisionKey,
    /// X25519 key used in the pairing handshake.
    pub agreement: AgreementKeypair,
    /// The phone's end of the session, once it has answered a link.
    pub session: Option<Session>,
    /// The workstation's identity key, from the link the phone answered.
    /// Every message from the workstation is verified with it.
    pub workstation_identity_key: Option<[u8; 32]>,
    net: Net,
    relay: Url,
}

impl Phone {
    /// A phone with new keys, and the device identifier its request key
    /// gives.
    pub fn new(net: &Net, relay: &Url) -> Phone {
        let auth = SigningIdentity::generate();
        Phone {
            device_id: device_id_for_key(&auth.public()),
            label: "conformance phone".to_owned(),
            auth,
            decision_key: SoftwareDecisionKey::generate(),
            agreement: AgreementKeypair::generate(),
            session: None,
            workstation_identity_key: None,
            net: net.clone(),
            relay: relay.clone(),
        }
    }

    /// What the phone tells the workstation about itself, inside the
    /// handshake.
    pub fn description(&self) -> DeviceDescription {
        DeviceDescription::new(&self.label, DevicePlatform::Test, self.decision_key.public_sec1(), &self.auth.public())
    }

    /// What the phone tells the relay about itself.
    pub fn relay_device(&self) -> RelayDevice {
        RelayDevice { device_id: self.device_id.clone(), auth_key: self.auth.public().to_vec() }
    }

    /// Builds the body of `POST /v1/pair/{slot}/complete` for a scanned link
    /// and keeps the session. Returns the body and what becomes the
    /// confirmation code once the workstation has revealed its value.
    pub fn prepare_answer(
        &mut self,
        link_text: &str,
    ) -> Result<(PairingLink, PairCompleteRequest, PendingCode), String> {
        // The phone only ever sees the link as text.
        let link = PairingLink::parse(link_text).map_err(|e| format!("the pairing link does not parse: {e}"))?;
        let response = pairing::respond(&link, &self.description(), self.agreement.private())
            .map_err(|e| format!("the phone could not answer the link: {e}"))?;
        self.session = Some(response.session);
        self.workstation_identity_key = Some(link.identity_key);
        let request = PairCompleteRequest {
            device: self.relay_device(),
            handshake: response.handshake,
            push: Some(PushRegistration::None),
        };
        Ok((link, request, response.pending_code))
    }

    /// Posts a pairing answer to a slot.
    pub async fn complete(&self, slot_id: &str, request: &PairCompleteRequest) -> Result<HttpResponse, String> {
        let url = self.relay.with_path(&format!("/v1/pair/{slot_id}/complete"));
        let body = serde_json::to_vec(request).expect("requests serialise");
        self.net.request("POST", &url, &[("content-type", "application/json".to_owned())], body).await
    }

    /// Scans a link and answers it. Returns what becomes the confirmation
    /// code once the workstation has revealed its value.
    pub async fn answer(&mut self, link_text: &str) -> Result<PendingCode, String> {
        let (link, request, code) = self.prepare_answer(link_text)?;
        let response = self.complete(&link.slot_id, &request).await?;
        if !response.ok() {
            return Err(format!("pair complete was refused: {}", response.describe()));
        }
        Ok(code)
    }

    /// Sends a request signed with the three `Latch-*` headers.
    pub async fn signed(&self, method: &str, path_and_query: &str, body: Vec<u8>) -> Result<HttpResponse, String> {
        self.signed_with(method, path_and_query, body, Tamper::None).await
    }

    /// As [`Phone::signed`], optionally signing wrongly on purpose.
    pub async fn signed_with(
        &self,
        method: &str,
        path_and_query: &str,
        body: Vec<u8>,
        tamper: Tamper,
    ) -> Result<HttpResponse, String> {
        let url = self.relay.with_path(path_and_query);
        let mut headers: Vec<(&str, String)> = Vec::new();
        if !body.is_empty() {
            headers.push(("content-type", "application/json".to_owned()));
        }
        if tamper != Tamper::NoHeaders {
            let timestamp = match tamper {
                Tamper::ClockOffsetMs(offset) => (unix_ms() as i64 + offset).max(0) as u64,
                _ => unix_ms(),
            };
            let signed_path = if tamper == Tamper::WrongPath { "/v1/devices/other/events" } else { path_and_query };
            let signed_body: &[u8] = if tamper == Tamper::WrongBody { b"something else" } else { &body };
            let input = request_signing_input(method, signed_path, timestamp, &self.device_id, signed_body);
            let signature = if tamper == Tamper::WrongKey {
                SigningIdentity::generate().sign(&input)
            } else {
                self.auth.sign(&input)
            };
            headers.push((HEADER_DEVICE, self.device_id.clone()));
            headers.push((HEADER_TIMESTAMP, timestamp.to_string()));
            headers.push((HEADER_SIGNATURE, b64_encode(&signature)));
        }
        self.net.request(method, &url, &headers, body).await
    }

    /// Sends a correctly signed request whose `Latch-Timestamp` is the one
    /// given, so that a case can send requests out of order, or the same
    /// request twice.
    pub async fn signed_at(
        &self,
        method: &str,
        path_and_query: &str,
        body: Vec<u8>,
        timestamp_unix_ms: u64,
    ) -> Result<HttpResponse, String> {
        let url = self.relay.with_path(path_and_query);
        let input = request_signing_input(method, path_and_query, timestamp_unix_ms, &self.device_id, &body);
        let mut headers: Vec<(&str, String)> = Vec::new();
        if !body.is_empty() {
            headers.push(("content-type", "application/json".to_owned()));
        }
        headers.push((HEADER_DEVICE, self.device_id.clone()));
        headers.push((HEADER_TIMESTAMP, timestamp_unix_ms.to_string()));
        headers.push((HEADER_SIGNATURE, b64_encode(&self.auth.sign(&input))));
        self.net.request(method, &url, &headers, body).await
    }

    /// The path of this device's event queue.
    pub fn events_path(&self, after: u64) -> String {
        format!("/v1/devices/{}/events?after={after}", self.device_id)
    }

    /// Fetches queued events after `after`.
    pub async fn events(&self, after: u64) -> Result<DeviceEventsResponse, String> {
        let response = self.signed("GET", &self.events_path(after), Vec::new()).await?;
        if !response.ok() {
            return Err(format!("the events request was refused: {}", response.describe()));
        }
        serde_json::from_slice(&response.body)
            .map_err(|e| format!("the events response is not a DeviceEventsResponse ({e}): {}", response.describe()))
    }

    /// Opens an envelope from the workstation, and verifies the signature
    /// of the workstation's identity key on the message inside.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<WorkstationMessage, String> {
        let session = self.session.as_mut().ok_or("the phone has no session")?;
        let identity_key = self.workstation_identity_key.ok_or("the phone has no session")?;
        let plaintext =
            session.open_signed(ciphertext, &identity_key).map_err(|e| format!("the envelope does not open: {e}"))?;
        serde_json::from_slice(&plaintext).map_err(|e| format!("the message is not readable: {e}"))
    }

    /// Signs a decision for an event and seals it for the workstation.
    pub fn seal_decision(
        &mut self,
        event: &Event,
        kind: DecisionKind,
        presence: UserPresence,
    ) -> Result<(SignedDecision, Vec<u8>), String> {
        let decision = Decision {
            event_id: event.event_id.clone(),
            workstation_id: event.workstation.id.clone(),
            device_id: self.device_id.clone(),
            decision: kind,
            steer_text: (kind == DecisionKind::Steer).then(|| "Run only the unit tests.".to_owned()),
            pattern_grant: None,
            edited_args: None,
            comments: Vec::new(),
            action_sha256: event.integrity.action_sha256,
            pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
            decided_at_unix_ms: unix_ms(),
            nonce: latch_crypto::keys::random_bytes::<16>().to_vec(),
            user_presence: presence,
        };
        let signed = self.decision_key.sign(decision);
        let message = PhoneMessage::Decision { decision: Box::new(signed.clone()) };
        let session = self.session.as_mut().ok_or("the phone has no session")?;
        let ciphertext = session
            .seal(&serde_json::to_vec(&message).expect("messages serialise"))
            .map_err(|e| format!("cannot seal: {e}"))?;
        Ok((signed, ciphertext))
    }

    /// Signs a stop for a session of the workstation and seals it.
    pub fn seal_stop(&mut self, workstation_id: &str) -> Result<(SignedCommand, MessageRequest), String> {
        let now = unix_ms();
        let signed = self.decision_key.sign_command(Command {
            command_id: new_id(COMMAND_PREFIX),
            workstation_id: workstation_id.to_owned(),
            device_id: self.device_id.clone(),
            command: CommandKind::Stop,
            harness: "conformance".to_owned(),
            session_id: "session".to_owned(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: now + MAX_COMMAND_LIFETIME_MS,
            nonce: latch_crypto::keys::random_bytes::<16>().to_vec(),
            user_presence: UserPresence::DeviceUnlocked,
        });
        let message = PhoneMessage::Command { command: Box::new(signed.clone()) };
        let session = self.session.as_mut().ok_or("the phone has no session")?;
        let ciphertext = session
            .seal(&serde_json::to_vec(&message).expect("messages serialise"))
            .map_err(|e| format!("cannot seal: {e}"))?;
        let expires_at_unix_ms = signed.command.expires_at_unix_ms;
        Ok((signed, MessageRequest { message_id: new_id(MESSAGE_PREFIX), expires_at_unix_ms, ciphertext }))
    }

    /// Posts a message for the workstation that answers no event.
    pub async fn post_message(&self, request: &MessageRequest) -> Result<HttpResponse, String> {
        let body = serde_json::to_vec(request).expect("requests serialise");
        self.signed("POST", &format!("/v1/devices/{}/messages", self.device_id), body).await
    }

    /// Posts a sealed decision for an event.
    pub async fn post_decision(&self, event_id: &str, ciphertext: Vec<u8>) -> Result<HttpResponse, String> {
        self.post_decision_with(event_id, ciphertext, Tamper::None).await
    }

    /// As [`Phone::post_decision`], optionally signing wrongly on purpose.
    pub async fn post_decision_with(
        &self,
        event_id: &str,
        ciphertext: Vec<u8>,
        tamper: Tamper,
    ) -> Result<HttpResponse, String> {
        let body = serde_json::to_vec(&DecisionRequest { ciphertext }).expect("requests serialise");
        self.signed_with("POST", &format!("/v1/events/{event_id}/decision"), body, tamper).await
    }
}
