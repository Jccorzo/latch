//! Shared by the tests: a workstation played with `latch-crypto` directly,
//! and a stand-in for the phone's hardware keystore.

#![allow(dead_code)]

use latch_crypto::keys::{random_bytes, SigningIdentity};
use latch_crypto::pairing::PairingOffer;
use latch_crypto::session::Session;
use latch_crypto_ffi::*;
use latch_proto::command::SignedCommand;
use latch_proto::decision::SignedDecision;
use latch_proto::event::{
    Action, AgentInfo, Capabilities, Event, EventType as ProtoEventType, Integrity, RiskLevel as ProtoRiskLevel,
    WorkstationRef,
};
use latch_proto::ids::{new_id, unix_ms, EVENT_PREFIX, SLOT_PREFIX, WORKSTATION_PREFIX};
use latch_proto::pairing::DeviceDescription;
use latch_proto::phone::{DecisionRequest, MessageRequest, PairCompleteRequest, PhoneMessage, WorkstationMessage};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;

pub const RELAY: &str = "https://relay.example";

/// Plays the phone's hardware keystore: a P-256 key that this library never
/// sees. It signs a message the way the platforms do, hashing it with
/// SHA-256 first.
pub struct Keystore(SigningKey);

impl Keystore {
    pub fn new() -> Self {
        loop {
            if let Ok(key) = SigningKey::from_slice(&random_bytes::<32>()) {
                return Keystore(key);
            }
        }
    }

    /// The public key as iOS exports it: `04 || X || Y`.
    pub fn public_sec1(&self) -> Vec<u8> {
        self.0.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    /// The public key as Android's `getEncoded()` returns it.
    pub fn public_x509(&self) -> Vec<u8> {
        self.0.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
    }

    pub fn sign_der(&self, message: &[u8]) -> Vec<u8> {
        let signature: DerSignature = self.0.sign(message);
        signature.as_bytes().to_vec()
    }

    pub fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.0.sign(message);
        signature.to_bytes().to_vec()
    }
}

/// The workstation's end of one pairing.
pub struct Workstation {
    pub session: Session,
    pub device: DeviceDescription,
    pub device_agreement_key: [u8; 32],
    pub workstation_id: String,
    /// The identity key whose public half was in the pairing link.
    pub identity: SigningIdentity,
}

/// A phone as the app would hold it: what it stores, and its keystore.
pub struct Phone {
    pub keystore: Keystore,
    pub keys_auth: Vec<u8>,
    pub keys_agreement: Vec<u8>,
    pub device_id: String,
    pub relay_url: String,
    /// The stored session state.
    pub state: Vec<u8>,
}

pub fn offer(relay: &str) -> PairingOffer {
    offer_from(relay, &SigningIdentity::generate())
}

/// An offer from the workstation that holds `identity`.
pub fn offer_from(relay: &str, identity: &SigningIdentity) -> PairingOffer {
    PairingOffer::new(relay, &new_id(SLOT_PREFIX), &new_id(WORKSTATION_PREFIX), "Test laptop", identity.public(), None)
}

pub fn device_info() -> DeviceInfo {
    DeviceInfo {
        label: "Test phone".into(),
        platform: Platform::Ios,
        app_version: Some("1.2.3".into()),
        replaces_device_id: None,
    }
}

/// Pairs a phone, through the binding, with a workstation, through
/// `latch-crypto`. The workstation has not yet sent anything.
pub fn pair() -> (Workstation, Phone) {
    pair_with(Keystore::new(), |keystore| keystore.public_sec1())
}

pub fn pair_with(keystore: Keystore, public_key: impl Fn(&Keystore) -> Vec<u8>) -> (Workstation, Phone) {
    let identity = SigningIdentity::generate();
    let offer = offer_from(RELAY, &identity);
    let keys = create_device_keys().unwrap();
    let (auth, agreement) = (keys.auth_key.clone(), keys.agreement_key.clone());
    let response =
        respond_to_pairing(offer.link().to_app_url(), keys, public_key(&keystore), device_info(), None).unwrap();
    let complete: PairCompleteRequest = serde_json::from_slice(&response.request.body).unwrap();
    let workstation_id = offer.link().workstation_id.clone();
    // Accepting uses the offer up. The workstation checks the phone's
    // identifier and both public keys here.
    let accepted = offer.accept(&complete.handshake).unwrap();
    // The phone has a code only once it holds the workstation's value.
    assert_eq!(pairing_code(response.pending_code.clone(), accepted.reveal.to_vec()).unwrap(), accepted.code);
    let workstation = Workstation {
        session: accepted.session,
        device: accepted.device,
        device_agreement_key: accepted.device_agreement_key,
        workstation_id,
        identity,
    };
    let phone = Phone {
        keystore,
        keys_auth: auth,
        keys_agreement: agreement,
        device_id: response.device_id,
        relay_url: response.relay_url,
        state: response.state,
    };
    (workstation, phone)
}

impl Workstation {
    pub fn seal(&mut self, message: &WorkstationMessage) -> Vec<u8> {
        self.seal_text(&serde_json::to_vec(message).unwrap())
    }

    /// Signs `message` with the identity key and seals it.
    pub fn seal_text(&mut self, message: &[u8]) -> Vec<u8> {
        let identity = &self.identity;
        self.session.seal_signed(message, &|input| identity.sign(input)).unwrap()
    }

    /// As `seal_text`, with the payload compressed.
    pub fn seal_text_compressed(&mut self, message: &[u8]) -> Vec<u8> {
        let identity = &self.identity;
        self.session.seal_signed_deflated(message, &|input| identity.sign(input)).unwrap()
    }

    /// What someone can send who has the session's keys and not the
    /// workstation's identity key: an envelope that opens, with `payload`
    /// inside. The workstation's own session does not move.
    pub fn seal_without_identity(&self, payload: &[u8]) -> Vec<u8> {
        self.session.clone().seal_with_nonce(payload, [7; 24]).unwrap()
    }

    pub fn seal_event(&mut self, event: &Event) -> Vec<u8> {
        self.seal(&WorkstationMessage::Event { event: Box::new(event.clone()) })
    }

    pub fn seal_paired(&mut self) -> Vec<u8> {
        self.seal(&WorkstationMessage::Paired {
            workstation_id: self.workstation_id.clone(),
            workstation_label: "Test laptop".into(),
        })
    }

    /// An approval request for a shell command, valid for a minute.
    pub fn event(&self, risk: ProtoRiskLevel) -> Event {
        let action = Action {
            tool: "bash".into(),
            command: Some("rm -rf build".into()),
            args: latch_proto::json_text::JsonText::new(r#"{"timeout":60}"#).ok(),
            cwd: Some("/src/app".into()),
            risk_level: risk,
            risk_reasons: vec![],
            redacted: false,
        };
        let now = unix_ms();
        Event {
            schema_version: latch_proto::SCHEMA_VERSION.into(),
            event_id: new_id(EVENT_PREFIX),
            event_type: ProtoEventType::ApprovalRequest,
            workstation: WorkstationRef { id: self.workstation_id.clone(), label: "Test laptop".into() },
            agent: Some(AgentInfo {
                adapter: "claude-code-hook".into(),
                harness: "claude-code".into(),
                version: None,
                session_id: "session-1".into(),
                repo_name: None,
                worktree: None,
                launched_by: None,
                bypass_mode: false,
                agent_id: None,
                agent_type: None,
            }),
            integrity: Integrity {
                action_sha256: Some(action.digest()),
                pre_image_tree_sha256: Some([7; 32]),
                issued_at_unix_ms: now,
                expires_at_unix_ms: now + 60_000,
            },
            action: Some(action),
            diff_summary: None,
            loop_info: None,
            run_summary: None,
            // The grant that `grant("npm test*", 900)` builds.
            suggested_grants: vec![latch_proto::decision::PatternGrant {
                pattern: "npm test*".into(),
                ttl_seconds: 900,
                scope: latch_proto::decision::GrantScope::Session,
            }],
            capabilities: Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true },
            attention: None,
            redacted: false,
        }
    }

    /// Opens a decision request body as the workstation would: decrypts the
    /// envelope and reads the signed decision.
    pub fn open_decision(&mut self, request_body: &[u8]) -> SignedDecision {
        let request: DecisionRequest = serde_json::from_slice(request_body).unwrap();
        let plaintext = self.session.open(&request.ciphertext).unwrap();
        let PhoneMessage::Decision { decision } = serde_json::from_slice(&plaintext).unwrap() else {
            panic!("not a decision")
        };
        *decision
    }

    /// Opens a command's request body as the workstation would, and returns
    /// what the relay sees of it as well.
    pub fn open_command(&mut self, request_body: &[u8]) -> (MessageRequest, SignedCommand) {
        let request: MessageRequest = serde_json::from_slice(request_body).unwrap();
        let plaintext = self.session.open(&request.ciphertext).unwrap();
        let PhoneMessage::Command { command } = serde_json::from_slice(&plaintext).unwrap() else {
            panic!("not a command")
        };
        (request, *command)
    }

    /// The workstation's own check of a decision.
    pub fn check(&self, event: &Event, signed: &SignedDecision) -> Result<(), latch_crypto::decision::DecisionError> {
        latch_crypto::decision::check(event, signed, &self.device.device_id, &self.device.decision_key, unix_ms())
    }
}

impl Phone {
    /// Opens an envelope and stores the new state, as the app must.
    pub fn open(&mut self, envelope: &[u8]) -> Result<IncomingMessage, LatchError> {
        let opened = open_envelope(self.state.clone(), envelope.to_vec())?;
        self.state = opened.new_state;
        Ok(opened.message)
    }

    /// Opens an envelope that must hold an event, and returns its JSON.
    pub fn open_event(&mut self, envelope: &[u8]) -> (EventSummary, String) {
        match self.open(envelope).unwrap() {
            IncomingMessage::Event { summary, event_json } => (summary, event_json),
            other => panic!("expected an event, got {other:?}"),
        }
    }

    pub fn prepare(
        &self,
        event_json: &str,
        kind: DecisionKind,
        options: DecisionOptions,
    ) -> Result<PreparedDecision, LatchError> {
        prepare_decision(self.state.clone(), event_json.to_owned(), kind, options)
    }

    /// Signs in the keystore, finishes, and stores the new state.
    pub fn sign_and_finish(&mut self, prepared: &PreparedDecision) -> Result<SealedDecision, LatchError> {
        let signature = self.keystore.sign_der(&prepared.signing_input);
        let sealed = finish_decision(self.state.clone(), prepared.prepared.clone(), signature, SignatureEncoding::Der)?;
        self.state = sealed.new_state.clone();
        Ok(sealed)
    }
}

pub fn options(presence: UserPresence) -> DecisionOptions {
    DecisionOptions {
        user_presence: presence,
        steer_text: None,
        pattern_grant: None,
        edited_args_json: None,
        comments: Vec::new(),
    }
}

pub fn grant(pattern: &str, ttl_seconds: u32) -> PatternGrant {
    PatternGrant { pattern: pattern.into(), ttl_seconds, scope: GrantScope::Session }
}

/// Options with exactly the field `kind` takes, and no other.
pub fn options_for(kind: DecisionKind, presence: UserPresence) -> DecisionOptions {
    let mut options = options(presence);
    match kind {
        DecisionKind::Steer | DecisionKind::RequestChanges => options.steer_text = Some("Do it another way.".into()),
        DecisionKind::ApprovePattern => options.pattern_grant = Some(grant("npm test*", 900)),
        DecisionKind::EditArgs => options.edited_args_json = Some("{\"timeout\":5}".into()),
        _ => {}
    }
    options
}

/// A file of the protocol specification, which lives next to this crate in
/// the repository.
pub fn protocol_file(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn event_json(event: &Event) -> String {
    serde_json::to_string(event).unwrap()
}
