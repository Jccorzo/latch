//! Shared by the tests: a workstation played with `latch-crypto` directly,
//! and a stand-in for the phone's hardware keystore.

#![allow(dead_code)]

use latch_crypto::keys::{random_bytes, SigningIdentity};
use latch_crypto::pairing::PairingOffer;
use latch_crypto::session::Session;
use latch_crypto_ffi::*;
use latch_proto::decision::SignedDecision;
use latch_proto::event::{
    Action, Capabilities, Event, EventType as ProtoEventType, Integrity, RiskLevel as ProtoRiskLevel, WorkstationRef,
};
use latch_proto::ids::{new_id, unix_ms, EVENT_PREFIX, SLOT_PREFIX, WORKSTATION_PREFIX};
use latch_proto::pairing::DeviceDescription;
use latch_proto::phone::{DecisionRequest, PairCompleteRequest, PhoneMessage, WorkstationMessage};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;

pub const RELAY: &str = "https://relay.example";

/// Plays the phone's hardware keystore: two P-256 keys that this library
/// never sees, the decision key and the presence key. It signs a message the
/// way the platforms do, hashing it with SHA-256 first. A real keystore asks
/// for a fingerprint or face before it uses the presence key; this one signs
/// whenever it is asked.
pub struct Keystore {
    decision: SigningKey,
    presence: SigningKey,
}

fn new_key() -> SigningKey {
    loop {
        if let Ok(key) = SigningKey::from_slice(&random_bytes::<32>()) {
            return key;
        }
    }
}

fn sec1(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

fn x509(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
}

impl Keystore {
    pub fn new() -> Self {
        Keystore { decision: new_key(), presence: new_key() }
    }

    /// The decision public key as iOS exports it: `04 || X || Y`.
    pub fn public_sec1(&self) -> Vec<u8> {
        sec1(&self.decision)
    }

    /// The decision public key as Android's `getEncoded()` returns it.
    pub fn public_x509(&self) -> Vec<u8> {
        x509(&self.decision)
    }

    /// The presence public key as iOS exports it.
    pub fn presence_sec1(&self) -> Vec<u8> {
        sec1(&self.presence)
    }

    /// The presence public key as Android's `getEncoded()` returns it.
    pub fn presence_x509(&self) -> Vec<u8> {
        x509(&self.presence)
    }

    fn key(&self, key: DecisionSigningKey) -> &SigningKey {
        match key {
            DecisionSigningKey::Decision => &self.decision,
            DecisionSigningKey::Presence => &self.presence,
        }
    }

    pub fn sign_der(&self, key: DecisionSigningKey, message: &[u8]) -> Vec<u8> {
        let signature: DerSignature = self.key(key).sign(message);
        signature.as_bytes().to_vec()
    }

    pub fn sign_raw(&self, key: DecisionSigningKey, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.key(key).sign(message);
        signature.to_bytes().to_vec()
    }
}

/// The workstation's end of one pairing.
pub struct Workstation {
    pub session: Session,
    pub device: DeviceDescription,
    pub device_agreement_key: [u8; 32],
    pub workstation_id: String,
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
    PairingOffer::new(
        relay,
        &new_id(SLOT_PREFIX),
        &new_id(WORKSTATION_PREFIX),
        "Test laptop",
        SigningIdentity::generate().public(),
        None,
    )
}

pub fn device_info() -> DeviceInfo {
    DeviceInfo { label: "Test phone".into(), platform: Platform::Ios, app_version: Some("1.2.3".into()) }
}

/// Pairs a phone, through the binding, with a workstation, through
/// `latch-crypto`. The workstation has not yet sent anything.
pub fn pair() -> (Workstation, Phone) {
    pair_with(Keystore::new(), |keystore| (keystore.public_sec1(), keystore.presence_sec1()))
}

/// Pairs with the two public keys in the form `public_keys` gives them:
/// the decision key first, then the presence key.
pub fn pair_with(keystore: Keystore, public_keys: impl Fn(&Keystore) -> (Vec<u8>, Vec<u8>)) -> (Workstation, Phone) {
    let offer = offer(RELAY);
    let keys = create_device_keys().unwrap();
    let (auth, agreement) = (keys.auth_key.clone(), keys.agreement_key.clone());
    let (decision_key, presence_key) = public_keys(&keystore);
    let response =
        respond_to_pairing(offer.link().to_app_url(), keys, decision_key, presence_key, device_info(), None).unwrap();
    let complete: PairCompleteRequest = serde_json::from_slice(&response.request.body).unwrap();
    let workstation_id = offer.link().workstation_id.clone();
    // Accepting uses the offer up. The workstation checks the phone's
    // identifier and both public keys here.
    let accepted = offer.accept(&complete.handshake).unwrap();
    assert_eq!(accepted.code, response.code);
    let workstation = Workstation {
        session: accepted.session,
        device: accepted.device,
        device_agreement_key: accepted.device_agreement_key,
        workstation_id,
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
        self.session.seal(&serde_json::to_vec(message).unwrap()).unwrap()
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
            args: Some(serde_json::json!({"timeout": 60})),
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
            agent: None,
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
            resolves_event_id: None,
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

    /// The workstation's own check of a decision.
    pub fn check(&self, event: &Event, signed: &SignedDecision) -> Result<(), latch_crypto::decision::DecisionError> {
        let keys = latch_crypto::decision::DevicePublicKeys::of(&self.device);
        latch_crypto::decision::check(event, signed, &self.device.device_id, keys.as_keys(), unix_ms())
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

    /// Signs in the keystore with the key the prepared decision names,
    /// finishes, and stores the new state.
    pub fn sign_and_finish(&mut self, prepared: &PreparedDecision) -> Result<SealedDecision, LatchError> {
        let signature = self.keystore.sign_der(prepared.signing_key, &prepared.signing_input);
        let sealed = finish_decision(self.state.clone(), prepared.prepared.clone(), signature, SignatureEncoding::Der)?;
        self.state = sealed.new_state.clone();
        Ok(sealed)
    }
}

pub fn options(presence: UserPresence) -> DecisionOptions {
    DecisionOptions { user_presence: presence, steer_text: None, pattern_grant: None, edited_args_json: None }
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
