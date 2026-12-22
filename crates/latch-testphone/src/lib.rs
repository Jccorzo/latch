//! A stand-in for the Latch phone app, for development and CI.
//!
//! [`TestPhone`] speaks the phone's side of the protocol as `latch-proto` and
//! `latch-crypto` define it: it answers a pairing link, fetches and opens
//! events, and sends signed, sealed decisions. [`auto`] answers events from a
//! fixed policy or a script.
//!
//! It is not a safe way to approve real work. Its two decision keys are in a
//! file on disk, not held in phone hardware, and "biometric" presence is just
//! a value the caller chooses: the presence key signs whenever it is asked.

pub mod auto;
mod error;
mod http;
mod store;

use std::path::Path;

use latch_crypto::decision::SoftwareDecisionKeys;
use latch_crypto::keys::{random_bytes, AgreementKeypair, SigningIdentity};
use latch_crypto::session::Session;
use latch_crypto::CryptoError;
use latch_proto::decision::{Decision, DecisionKind, PatternGrant, SignedDecision, UserPresence};
use latch_proto::event::{BlobRef, Event, EventType};
use latch_proto::ids::{new_id, unix_ms, DEVICE_PREFIX};
use latch_proto::pairing::{DeviceDescription, DevicePlatform, PairingLink};
use latch_proto::phone::{
    DecisionRequest, DeviceEventsResponse, PairCompleteRequest, PhoneMessage, PushRegistration, PushService,
    QueuedEvent, RefusalReason, WorkstationMessage,
};
use latch_proto::relay::RelayDevice;
use sha2::{Digest, Sha256};

pub use error::{Error, Result};
pub use store::PendingEvent;

use http::{path_segment, RelayClient, Signer};
use store::{State, Store};

/// Largest blob the phone downloads.
const MAX_BLOB: u64 = 64 * 1024 * 1024;

/// Why an envelope gave no usable message.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenError {
    /// The envelope could not be decrypted.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The envelope decrypted, but not to a message this version knows.
    #[error("the message is malformed: {0}")]
    Message(String),
}

/// One thing a poll found.
#[derive(Debug)]
pub enum Item {
    /// The workstation confirmed the pairing.
    Paired { workstation_id: String, workstation_label: String },
    /// A new event.
    Event(Box<Event>),
    /// The relay says this event was decided elsewhere.
    Resolved(String),
    /// The workstation refused the decision this phone sent for an event.
    /// The event still waits.
    DecisionRefused { event_id: String, reason: RefusalReason },
    /// A message of a type this version does not know. It was opened, so
    /// the session moved on; nothing else is done with it.
    UnknownMessage { message_type: String },
    /// An envelope that did not open. The session is unchanged by it.
    Failed { seq: u64, event_id: String, error: OpenError },
}

/// Result of [`TestPhone::poll`].
#[derive(Debug)]
pub struct Poll {
    /// What the relay says: false until the workstation accepts the pairing.
    /// [`TestPhone::is_paired`] is the workstation's own, encrypted word.
    pub paired: bool,
    pub items: Vec<Item>,
}

/// The parts of a decision that depend on its kind.
#[derive(Debug, Clone)]
pub struct DecideOptions {
    pub presence: UserPresence,
    pub steer_text: Option<String>,
    pub pattern_grant: Option<PatternGrant>,
    pub edited_args: Option<serde_json::Value>,
    /// Sign with the other of the two keys than the one `presence` calls
    /// for, as a phone with a fault would. The workstation must refuse it.
    pub sign_with_wrong_key: bool,
}

impl Default for DecideOptions {
    fn default() -> Self {
        DecideOptions {
            presence: UserPresence::DeviceUnlocked,
            steer_text: None,
            pattern_grant: None,
            edited_args: None,
            sign_with_wrong_key: false,
        }
    }
}

/// A paired (or pairing) phone, backed by a state directory.
///
/// The directory is locked while the value exists, so only one process at a
/// time can advance the session.
pub struct TestPhone {
    store: Store,
    state: State,
    session: Session,
    auth_key: SigningIdentity,
    decision_keys: SoftwareDecisionKeys,
    client: RelayClient,
}

impl TestPhone {
    /// Answers a pairing link and returns the phone with the six-digit code to
    /// show. The pairing is complete once the workstation accepts it, which
    /// [`TestPhone::poll`] reports.
    ///
    /// `state_dir` must be missing, empty, or hold a phone whose pairing was
    /// never accepted.
    pub fn pair(link_text: &str, state_dir: &Path, label: &str) -> Result<(Self, String)> {
        let link = PairingLink::parse(link_text.trim())?;
        let path = format!("/v1/pair/{}/complete", path_segment(&link.slot_id)?);
        let store = Store::create(state_dir)?;

        let agreement = AgreementKeypair::generate();
        let auth_key = SigningIdentity::generate();
        let decision_keys = SoftwareDecisionKeys::generate();
        let public = decision_keys.public();
        let device = DeviceDescription {
            device_id: new_id(DEVICE_PREFIX),
            label: label.to_owned(),
            platform: DevicePlatform::Test,
            decision_key: public.decision_key,
            presence_key: public.presence_key,
            auth_key: auth_key.public().to_vec(),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        };
        let response = latch_crypto::pairing::respond(&link, &device, &agreement.private)?;
        let state = State::new(
            &link,
            device.device_id.clone(),
            device.label,
            &agreement.private,
            &auth_key.to_bytes(),
            &decision_keys,
            response.session.to_bytes(),
        );
        // Saved before the request: once the workstation has the handshake,
        // these keys are the only ones that can use the session.
        store.save(&state)?;

        let client = RelayClient::new(&state.relay);
        let request = PairCompleteRequest {
            device: RelayDevice { device_id: device.device_id, auth_key: device.auth_key },
            handshake: response.handshake,
            push: Some(PushRegistration {
                service: PushService::None,
                token: None,
                live_activity_token: None,
                environment: None,
            }),
        };
        client.post_json(&path, &request, None)?;
        let phone = TestPhone { store, state, session: response.session, auth_key, decision_keys, client };
        Ok((phone, response.code))
    }

    /// Loads the phone saved in `state_dir`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let (store, state) = Store::open(state_dir)?;
        let key = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).map_err(|_| Error::BadState("key is not 32 bytes".into()));
        Ok(TestPhone {
            session: Session::from_bytes(&state.session)?,
            auth_key: SigningIdentity::from_bytes(&key(&state.auth_secret)?),
            decision_keys: SoftwareDecisionKeys::from_bytes(
                &key(&state.decision_secret)?,
                &key(&state.presence_secret)?,
            )?,
            client: RelayClient::new(&state.relay),
            store,
            state,
        })
    }

    pub fn device_id(&self) -> &str {
        &self.state.device_id
    }

    pub fn workstation_id(&self) -> &str {
        &self.state.workstation_id
    }

    pub fn workstation_label(&self) -> &str {
        &self.state.workstation_label
    }

    /// True once the workstation's confirmation was opened.
    pub fn is_paired(&self) -> bool {
        self.state.paired
    }

    /// Highest relay delivery counter processed.
    pub fn last_seq(&self) -> u64 {
        self.state.last_seq
    }

    /// Events that expect a decision and are neither resolved nor expired, as
    /// of the last poll.
    pub fn pending(&self) -> &[PendingEvent] {
        &self.state.pending
    }

    /// Looks up a pending event.
    pub fn pending_event(&self, event_id: &str) -> Option<&PendingEvent> {
        self.state.pending.iter().find(|p| p.event.event_id == event_id)
    }

    /// Makes a new state current, after it is safely on disk. If saving fails
    /// the phone keeps the old state, in memory as on disk.
    fn commit(&mut self, mut state: State, session: Session) -> Result<()> {
        state.session = session.to_bytes();
        self.store.save(&state)?;
        self.state = state;
        self.session = session;
        Ok(())
    }

    fn signer(&self) -> Signer<'_> {
        Signer { device_id: &self.state.device_id, key: &self.auth_key }
    }

    /// Fetches and opens what the relay holds for this phone.
    ///
    /// The state is saved after each envelope, so an error part way through
    /// loses nothing: what was opened is in [`TestPhone::pending`], and the
    /// rest is fetched again.
    pub fn poll(&mut self) -> Result<Poll> {
        let path = format!("/v1/devices/{}/events?after={}", self.state.device_id, self.state.last_seq);
        let mut response: DeviceEventsResponse = self.client.get_json(&path, &self.signer())?;
        // `last_seq` moves with each envelope, so they are taken in the
        // relay's order whatever order the response has.
        response.events.sort_by_key(|e| e.seq);

        let mut items = Vec::new();
        for queued in response.events {
            items.push(self.receive(queued)?);
        }

        let now = unix_ms();
        let mut state = self.state.clone();
        state
            .pending
            .retain(|p| !response.resolved.contains(&p.event.event_id) && now <= p.event.integrity.expires_at_unix_ms);
        if state.pending.len() != self.state.pending.len() {
            self.commit(state, self.session.clone())?;
        }
        items.extend(response.resolved.into_iter().map(Item::Resolved));
        Ok(Poll { paired: response.paired, items })
    }

    /// Opens one envelope and saves the result before returning it.
    fn receive(&mut self, queued: QueuedEvent) -> Result<Item> {
        let mut session = self.session.clone();
        let mut state = self.state.clone();
        // An envelope that fails now fails every time, so it is not asked for
        // again.
        state.last_seq = state.last_seq.max(queued.seq);
        let item = match open_message(&mut session, &queued.ciphertext) {
            Ok(WorkstationMessage::Paired { workstation_id, workstation_label }) => {
                state.paired = true;
                Item::Paired { workstation_id, workstation_label }
            }
            Ok(WorkstationMessage::Event { event }) => {
                if let (EventType::EventResolved, Some(id)) = (&event.event_type, &event.resolves_event_id) {
                    state.pending.retain(|p| p.event.event_id != *id);
                }
                if !event.event_type.accepted_decisions().is_empty() {
                    // A workstation may send an event again; the newest wins.
                    state.pending.retain(|p| p.event.event_id != event.event_id);
                    state.pending.push(PendingEvent { event: (*event).clone(), answered: None });
                }
                Item::Event(event)
            }
            Ok(WorkstationMessage::DecisionRefused { event_id, reason }) => {
                // The event waits for another answer.
                if let Some(pending) = state.pending.iter_mut().find(|p| p.event.event_id == event_id) {
                    pending.answered = None;
                }
                Item::DecisionRefused { event_id, reason }
            }
            Ok(WorkstationMessage::Unknown(message)) => {
                Item::UnknownMessage { message_type: message.type_name().to_owned() }
            }
            Err(error) => Item::Failed { seq: queued.seq, event_id: queued.event_id, error },
        };
        self.commit(state, session)?;
        Ok(item)
    }

    /// Seals `plaintext` and sends it where a decision for `event_id` goes.
    ///
    /// For tests of what a workstation does with a message it cannot read
    /// or does not know: [`TestPhone::decide`] is the way to send a
    /// decision.
    pub fn send_plaintext(&mut self, event_id: &str, plaintext: &[u8]) -> Result<()> {
        let path = format!("/v1/events/{}/decision", path_segment(event_id)?);
        let mut session = self.session.clone();
        let ciphertext = session.seal(plaintext)?;
        self.commit(self.state.clone(), session)?;
        self.client.post_json(&path, &DecisionRequest { ciphertext }, Some(&self.signer()))?;
        Ok(())
    }

    /// Signs, seals and sends a decision, and returns what was signed.
    ///
    /// The decision goes out even when the workstation will refuse it, for
    /// example a high-risk approval without biometric presence, so that tests
    /// can check the refusal.
    pub fn decide(&mut self, event: &Event, kind: DecisionKind, options: DecideOptions) -> Result<SignedDecision> {
        let decision = Decision {
            event_id: event.event_id.clone(),
            workstation_id: event.workstation.id.clone(),
            device_id: self.state.device_id.clone(),
            decision: kind,
            steer_text: options.steer_text,
            pattern_grant: options.pattern_grant,
            edited_args: options.edited_args,
            action_sha256: event.integrity.action_sha256,
            pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
            decided_at_unix_ms: unix_ms(),
            nonce: random_bytes::<16>().to_vec(),
            user_presence: options.presence,
        };
        // A decision marked biometric is signed with the presence key, every
        // other with the decision key.
        let biometric = options.presence == UserPresence::Biometric;
        let signed = if biometric != options.sign_with_wrong_key {
            self.decision_keys.presence_key().sign(decision)
        } else {
            self.decision_keys.decision_key().sign(decision)
        };
        let message = PhoneMessage::Decision { decision: Box::new(signed.clone()) };
        let plaintext = serde_json::to_vec(&message).map_err(|e| Error::BadState(e.to_string()))?;
        self.send_plaintext(&event.event_id, &plaintext)?;

        let mut state = self.state.clone();
        if let Some(pending) = state.pending.iter_mut().find(|p| p.event.event_id == event.event_id) {
            pending.answered = Some(kind);
            self.commit(state, self.session.clone())?;
        }
        Ok(signed)
    }

    /// Downloads a diff stored on the relay, checks its hash and decrypts it.
    pub fn fetch_blob(&self, blob: &BlobRef) -> Result<Vec<u8>> {
        let path = format!("/v1/blobs/{}", path_segment(&blob.blob_id)?);
        let ciphertext = self.client.get(&path, &self.signer(), MAX_BLOB)?;
        let digest: [u8; 32] = Sha256::digest(&ciphertext).into();
        if digest != blob.ciphertext_sha256 {
            return Err(Error::BlobHash);
        }
        Ok(latch_crypto::blob::open(&blob.key, &ciphertext)?)
    }
}

fn open_message(session: &mut Session, envelope: &[u8]) -> std::result::Result<WorkstationMessage, OpenError> {
    let plaintext = session.open(envelope)?;
    serde_json::from_slice(&plaintext).map_err(|e| OpenError::Message(e.to_string()))
}
