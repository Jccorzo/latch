//! A stand-in for the Latch phone app, for development and CI.
//!
//! [`TestPhone`] speaks the phone's side of the protocol as `latch-proto` and
//! `latch-crypto` define it: it answers a pairing link, fetches and opens
//! events, and sends signed, sealed decisions and stops. [`auto`] answers
//! events from a fixed policy or a script.
//!
//! It is not a safe way to approve real work. Its decision key is a file on
//! disk, not a key held in phone hardware, and "biometric" presence is just a
//! value the caller chooses.

pub mod auto;
mod error;
mod http;
mod store;

use std::path::Path;
use std::time::{Duration, Instant};

use latch_crypto::decision::SoftwareDecisionKey;
use latch_crypto::keys::{random_bytes, AgreementKeypair, SigningIdentity};
use latch_crypto::notice::{calls_for_notice, check_session_broken, notice_allowed, sign_session_broken};
use latch_crypto::session::{EnvelopeHeader, Role, Session};
use latch_crypto::CryptoError;
use latch_proto::card::{CardNews, CardRequest, CardState};
use latch_proto::command::{
    Command, CommandKind, CommandOutcome, CommandRefusal, SignedCommand, MAX_COMMAND_LIFETIME_MS,
};
use latch_proto::decision::{
    Decision, DecisionKind, DecisionRef, LineComment, PatternGrant, SignedDecision, UserPresence,
};
use latch_proto::event::{BlobRef, Event};
use latch_proto::ids::{new_id, unix_ms, COMMAND_PREFIX, MESSAGE_PREFIX};
use latch_proto::json_text::JsonText;
use latch_proto::pairing::{DeviceDescription, DevicePlatform, PairingLink};
use latch_proto::phone::{
    DecisionOutcome, DecisionRequest, DeviceEventsResponse, EndedBy, EntryType, MessageRequest, PairCompleteRequest,
    PhoneMessage, PushRegistration, QueuedEvent, RefusalReason, SessionBrokenRequest, WorkstationMessage,
};
use latch_proto::push::{PushBody, PushKind};
use latch_proto::relay::{DeliveryKind, RelayDevice};
use sha2::{Digest, Sha256};

pub use error::{Error, Result};
pub use store::{AgentSession, PendingEvent};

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
    /// The relay says this event is over. When the workstation told this
    /// phone how it ended, a [`Item::DecisionResult`] follows.
    Resolved(String),
    /// The workstation says what became of a decision this phone sent, or
    /// how an event ended. `event_over` says whether the event still waits
    /// for an answer. `about` names the decision: it may be an earlier one
    /// than the phone's last.
    DecisionResult {
        event_id: String,
        outcome: DecisionOutcome,
        reason: Option<RefusalReason>,
        event_over: bool,
        decided_by: Option<EndedBy>,
        about: Option<DecisionRef>,
    },
    /// The workstation says what became of a stop this phone sent.
    CommandResult {
        command_id: String,
        outcome: CommandOutcome,
        reason: Option<CommandRefusal>,
        until_unix_ms: Option<u64>,
    },
    /// A message of a type this version does not know. It was opened, so
    /// the session moved on; nothing else is done with it.
    UnknownMessage { message_type: String },
    /// An envelope that did not open. The session is unchanged by it.
    /// `notice_sent` says whether the phone told the workstation that it
    /// cannot use the session the envelope names.
    Failed { seq: u64, event_id: String, error: OpenError, notice_sent: bool },
    /// An envelope that decrypted with this session's keys and holds
    /// something the workstation's identity key did not sign for this
    /// place. The workstation did not send it: somebody who has the
    /// session's keys did. Nothing of it was read or kept, and the session
    /// is unchanged. A real app tells the user that the pairing may have
    /// been taken over, and that pairing again gives new keys.
    Forged { seq: u64, event_id: String },
    /// The workstation says, in a notice that verified, that it cannot use
    /// this pairing's session. The pairing is marked as broken; the user has
    /// to pair again.
    SessionBroken { sent_at_unix_ms: u64 },
    /// The relay handed out a "session broken" notice that does not count.
    /// It is ignored.
    NoticeIgnored { why: CryptoError },
    /// The relay handed out a state for the card that did not open. The
    /// card shows nothing of it.
    CardFailed { why: CryptoError },
    /// The relay handed out a state for the card that lies too far in the
    /// future by this phone's clock. The card shows nothing of it.
    CardClocksDiffer { said_at_unix_ms: u64 },
}

/// What this phone's card shows about its workstation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// How the agents are, as the workstation said it.
    pub state: CardState,
    /// Since when the workstation is away. The relay's word.
    pub away_since_unix_ms: Option<u64>,
    /// The state as the relay handed it out, still sealed.
    pub sealed: Vec<u8>,
}

/// Result of [`TestPhone::poll`].
#[derive(Debug)]
pub struct Poll {
    /// What the relay says: false until the workstation accepts the pairing.
    /// [`TestPhone::is_paired`] is the workstation's own, encrypted word.
    pub paired: bool,
    pub items: Vec<Item>,
    /// `None` when there is no card for this workstation: the phone does not
    /// want one ([`TestPhone::want_card`]), or none is needed.
    pub card: Option<Card>,
}

/// The parts of a decision that depend on its kind.
#[derive(Debug, Clone)]
pub struct DecideOptions {
    pub presence: UserPresence,
    pub steer_text: Option<String>,
    pub pattern_grant: Option<PatternGrant>,
    /// The replacement arguments as JSON text. The decision carries and
    /// signs exactly this text.
    pub edited_args: Option<JsonText>,
    /// Comments on lines of the event's diff, for `STEER` and
    /// `REQUEST_CHANGES`.
    pub comments: Vec<LineComment>,
}

impl Default for DecideOptions {
    fn default() -> Self {
        DecideOptions {
            presence: UserPresence::DeviceUnlocked,
            steer_text: None,
            pattern_grant: None,
            edited_args: None,
            comments: Vec::new(),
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
    decision_key: SoftwareDecisionKey,
    client: RelayClient,
    card: KeptCard,
}

/// What the phone keeps of the card, for as long as it runs.
#[derive(Debug, Clone, Default)]
struct KeptCard {
    /// What the card shows. `None`: there is no card.
    shown: Option<Card>,
    /// When the newest state was said that it took. It outlives the card: an
    /// older state must not bring one back.
    said_at_unix_ms: Option<u64>,
}

impl KeptCard {
    /// Takes a state that opened, by the rule of [`CardNews`].
    fn take(&mut self, card: Card, now: u64) -> CardNews {
        let said = card.state.said_at_unix_ms;
        let news = CardNews::of(said, self.said_at_unix_ms, now);
        match (news, &mut self.shown) {
            (CardNews::Newer, _) | (CardNews::Same, None) => {
                *self = KeptCard { shown: Some(card), said_at_unix_ms: Some(said) };
            }
            (CardNews::Same, Some(shown)) => shown.away_since_unix_ms = card.away_since_unix_ms,
            (CardNews::Older | CardNews::ClocksDiffer, _) => {}
        }
        news
    }
}

/// How long [`TestPhone::pair`] waits for the workstation's revealed value.
pub const REVEAL_WAIT: Duration = Duration::from_secs(30);

/// How often the phone asks the relay for the revealed value.
const REVEAL_POLL: Duration = Duration::from_millis(50);

impl TestPhone {
    /// Answers a pairing link and returns the phone with the six-digit code to
    /// show. The pairing is complete once the workstation accepts it, which
    /// [`TestPhone::poll`] reports.
    ///
    /// There is no code until the workstation has revealed the value its
    /// link committed to. This waits for that value for up to
    /// [`REVEAL_WAIT`] and checks it against the link. If the value is not
    /// the committed one, the error is [`Error::RevealMismatch`]; if none
    /// comes, [`Error::NoReveal`]. Either way no code exists and what this
    /// attempt saved is deleted.
    ///
    /// `state_dir` must be missing, empty, or hold a phone whose pairing was
    /// never accepted.
    pub fn pair(link_text: &str, state_dir: &Path, label: &str) -> Result<(Self, String)> {
        Self::pair_with(link_text, state_dir, label, None, REVEAL_WAIT)
    }

    /// As [`TestPhone::pair`], waiting for the revealed value for `wait`.
    pub fn pair_within(link_text: &str, state_dir: &Path, label: &str, wait: Duration) -> Result<(Self, String)> {
        Self::pair_with(link_text, state_dir, label, None, wait)
    }

    /// As [`TestPhone::pair`], for a phone that was paired with this
    /// workstation before under `replaces_device_id`. The new pairing has new
    /// keys and a new device identifier; the workstation removes the earlier
    /// device once its user has confirmed this one.
    pub fn pair_again(
        link_text: &str,
        state_dir: &Path,
        label: &str,
        replaces_device_id: &str,
    ) -> Result<(Self, String)> {
        Self::pair_with(link_text, state_dir, label, Some(replaces_device_id), REVEAL_WAIT)
    }

    fn pair_with(
        link_text: &str,
        state_dir: &Path,
        label: &str,
        replaces: Option<&str>,
        reveal_wait: Duration,
    ) -> Result<(Self, String)> {
        let link = PairingLink::parse(link_text.trim())?;
        let path = format!("/v1/pair/{}/complete", path_segment(&link.slot_id)?);
        let store = Store::create(state_dir)?;

        let agreement = AgreementKeypair::generate();
        let auth_key = SigningIdentity::generate();
        let decision_key = SoftwareDecisionKey::generate();
        // New keys for every pairing. The device identifier is the one the
        // request key gives.
        let device = DeviceDescription {
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            replaces_device_id: replaces.map(str::to_owned),
            ..DeviceDescription::new(label, DevicePlatform::Test, decision_key.public_sec1(), &auth_key.public())
        };
        let response = latch_crypto::pairing::respond(&link, &device, agreement.private())?;
        let state = State::new(
            &link,
            device.device_id.clone(),
            device.label,
            agreement.private(),
            &auth_key.to_bytes(),
            &decision_key,
            response.session.to_bytes(),
        );
        // Saved before the request: once the workstation has the handshake,
        // these keys are the only ones that can use the session.
        store.save(&state)?;

        let client = RelayClient::new(&state.relay);
        let request = PairCompleteRequest {
            device: RelayDevice { device_id: device.device_id, auth_key: device.auth_key },
            handshake: response.handshake,
            push: Some(PushRegistration::None),
        };
        client.post_json(&path, &request, None)?;
        let card = KeptCard::default();
        let phone = TestPhone { store, state, session: response.session, auth_key, decision_key, client, card };
        // No code yet. The workstation reveals its value once it has read
        // the handshake; the code needs that value, and the value must be
        // the one the link committed to.
        let code = phone.wait_for_reveal(reveal_wait).and_then(|value| Ok(response.pending_code.reveal(&value)?));
        match code {
            Ok(code) => Ok((phone, code)),
            Err(e) => {
                // The pairing is over. Nothing of it is kept.
                phone.store.discard()?;
                Err(match e {
                    Error::Crypto(CryptoError::RevealMismatch) => Error::RevealMismatch,
                    other => other,
                })
            }
        }
    }

    /// Asks the relay for the value the workstation revealed, until it is
    /// there or `wait` is over. Nothing the relay holds is consumed.
    fn wait_for_reveal(&self, wait: Duration) -> Result<Vec<u8>> {
        let deadline = Instant::now() + wait;
        let path = format!("/v1/devices/{}/events?after={}", self.state.device_id, self.state.last_seq);
        loop {
            match self.client.get_json::<DeviceEventsResponse>(&path, &self.signer()) {
                Ok(DeviceEventsResponse { pairing_reveal: Some(value), .. }) => return Ok(value),
                Ok(_) => {}
                Err(e) if e.is_temporary() => {}
                Err(e) => return Err(e),
            }
            if Instant::now() >= deadline {
                return Err(Error::NoReveal);
            }
            std::thread::sleep(REVEAL_POLL);
        }
    }

    /// Loads the phone saved in `state_dir`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let (store, state) = Store::open(state_dir)?;
        let key = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).map_err(|_| Error::BadState("key is not 32 bytes".into()));
        Ok(TestPhone {
            session: Session::from_bytes(&state.session)?,
            auth_key: SigningIdentity::from_bytes(&key(&state.auth_secret)?),
            decision_key: SoftwareDecisionKey::from_bytes(&key(&state.decision_secret)?)?,
            client: RelayClient::new(&state.relay),
            card: KeptCard::default(),
            store,
            state,
        })
    }

    pub fn device_id(&self) -> &str {
        &self.state.device_id
    }

    /// The identifier of this pairing's session.
    pub fn session_id(&self) -> [u8; 16] {
        self.session.session_id()
    }

    /// When the workstation said that this pairing's session is broken, if
    /// it did.
    pub fn broken_since(&self) -> Option<u64> {
        self.state.broken_since_unix_ms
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

    /// The agent session of the newest event that named one.
    pub fn last_session(&self) -> Option<&AgentSession> {
        self.state.last_session.as_ref()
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

    /// Fetches and opens what the relay holds for this phone, in as many
    /// answers as that takes.
    ///
    /// The state is saved after each envelope, so an error part way through
    /// loses nothing: what was opened is in [`TestPhone::pending`], and the
    /// rest is fetched again.
    pub fn poll(&mut self) -> Result<Poll> {
        let mut items = Vec::new();
        let response = loop {
            let after = self.state.last_seq;
            let path = format!("/v1/devices/{}/events?after={after}", self.state.device_id);
            let mut response: DeviceEventsResponse = self.client.get_json(&path, &self.signer())?;
            // The protocol promises rising numbers. `last_seq` moves with
            // each entry, whatever its type, so a relay that breaks the
            // promise would make the phone skip some.
            response.events.sort_by_key(|e| e.seq);
            for entry in std::mem::take(&mut response.events) {
                match entry.entry {
                    EntryType::Event | EntryType::Message => items.extend(self.receive(entry, true)?),
                    EntryType::Resolved => {
                        // The relay's word that the event is over. The
                        // result, if one came with it, is the workstation's.
                        // `last_seq` moves with the last step.
                        let mut state = self.state.clone();
                        state.pending.retain(|p| p.event.event_id != entry.event_id);
                        items.push(Item::Resolved(entry.event_id.clone()));
                        if entry.ciphertext.is_empty() {
                            state.last_seq = state.last_seq.max(entry.seq);
                            self.commit(state, self.session.clone())?;
                        } else {
                            self.commit(state, self.session.clone())?;
                            items.extend(self.receive(entry, true)?);
                        }
                    }
                    // An entry of a type this version does not know is
                    // skipped, and not asked for again.
                    EntryType::Unknown(_) => {
                        let mut state = self.state.clone();
                        state.last_seq = state.last_seq.max(entry.seq);
                        self.commit(state, self.session.clone())?;
                    }
                }
            }
            // A relay that says "more" and gives nothing new is not asked
            // again: the next poll will.
            if !response.more || self.state.last_seq == after {
                break response;
            }
        };
        // A notice counts only when the workstation's identity key signed it
        // and it names the session this phone holds now. Its one effect is
        // the mark.
        if let Some(notice) = &response.session_broken {
            match check_session_broken(notice, &self.session, &self.state.workstation_identity_key) {
                Ok(()) => {
                    if self.state.broken_since_unix_ms.is_none() {
                        let mut state = self.state.clone();
                        state.broken_since_unix_ms = Some(unix_ms());
                        self.commit(state, self.session.clone())?;
                    }
                    items.push(Item::SessionBroken { sent_at_unix_ms: notice.sent_at_unix_ms });
                }
                Err(why) => items.push(Item::NoticeIgnored { why }),
            }
        }

        let now = unix_ms();
        let mut state = self.state.clone();
        state.pending.retain(|p| now <= p.event.integrity.expires_at_unix_ms);
        if state.pending.len() != self.state.pending.len() {
            self.commit(state, self.session.clone())?;
        }
        match response.live_activity.map(|entry| (self.open_card(&entry.state), entry)) {
            Some((Ok(state), entry)) => {
                let said_at_unix_ms = state.said_at_unix_ms;
                let card = Card { state, away_since_unix_ms: entry.away_since_unix_ms, sealed: entry.state };
                if self.card.take(card, unix_ms()) == CardNews::ClocksDiffer {
                    items.push(Item::CardClocksDiffer { said_at_unix_ms });
                }
            }
            // No news. The card goes on with what it has.
            Some((Err(Error::Crypto(why)), _)) => items.push(Item::CardFailed { why }),
            Some((Err(error), _)) => return Err(error),
            // The answer is complete: no card is needed.
            None => self.card.shown = None,
        }
        Ok(Poll { paired: response.paired, items, card: self.card.shown.clone() })
    }

    /// Opens a sealed state for the card, in either form. When it was sealed
    /// with a later key than this phone holds, the phone takes that one and
    /// forgets its own, on disk too, before the state is shown: states from
    /// before do not open any more.
    pub fn open_card(&mut self, sealed: &[u8]) -> Result<CardState> {
        let opened = self.session.card_key().ok_or(CryptoError::Authentication)?.open(sealed)?;
        let mut session = self.session.clone();
        if session.follow_card_key(&opened)? {
            self.commit(self.state.clone(), session)?;
        }
        Ok(opened.state)
    }

    /// The step of the key for the card that this phone holds. `None`: it was
    /// paired before there was one.
    pub fn card_step(&self) -> Option<u32> {
        self.session.card_key().map(|key| key.step())
    }

    /// Tells the relay whether this phone wants the card. It registers for
    /// no push: the state comes with [`TestPhone::poll`].
    pub fn want_card(&self, wanted: bool) -> Result<()> {
        let push = PushRegistration::Fcm { token: None, app_id: None, live_activity: wanted };
        let path = format!("/v1/devices/{}/push-token", path_segment(&self.state.device_id)?);
        self.client.put_json(&path, &push, &self.signer())
    }

    /// Handles the body of a push, as an app's push handler would, and
    /// returns what it brought: usually one item, or none when there is
    /// nothing new in it.
    ///
    /// - With an envelope, the envelope is opened. Without one, the event is
    ///   fetched from the relay by its identifier; when the push is about a
    ///   message, the phone polls.
    /// - A push of kind `clear` takes the event off the list. That is the
    ///   relay's word, like an entry of type `resolved` in its answers.
    /// - A push of a kind this version does not know is handled the same
    ///   way. Nothing is shown on the strength of the push alone.
    /// - A body this version cannot read is a reason to poll.
    ///
    /// Nothing here moves [`TestPhone::last_seq`]: a push can overtake
    /// others, or be the only one that arrives. The next poll therefore gets
    /// the same envelope again. The session knows that it was opened, and
    /// the phone drops it.
    pub fn receive_push(&mut self, body: &[u8]) -> Result<Vec<Item>> {
        let Ok(push) = PushBody::from_json(body) else {
            return Ok(self.poll()?.items);
        };
        if push.device_id != self.state.device_id {
            return Err(Error::OtherDevice(push.device_id));
        }
        let mut items = Vec::new();
        if let (PushKind::Clear, Some(event_id)) = (&push.kind, &push.event_id) {
            let mut state = self.state.clone();
            state.pending.retain(|p| p.event.event_id != *event_id);
            self.commit(state, self.session.clone())?;
            items.push(Item::Resolved(event_id.clone()));
        }
        let queued = match (push.envelope, push.event_id) {
            (Some(ciphertext), event_id) => QueuedEvent {
                seq: push.seq,
                // The kind of the entry matters in the list only.
                entry: EntryType::Event,
                event_id: event_id.unwrap_or_default(),
                message_id: push.message_id,
                kind: DeliveryKind::Alert,
                expires_at_unix_ms: push.expires_at_unix_ms,
                ciphertext,
            },
            // The event is over: there is nothing to fetch.
            (None, Some(_)) if push.kind == PushKind::Clear => return Ok(items),
            (None, Some(event_id)) => {
                let path = format!("/v1/events/{}", path_segment(&event_id)?);
                match self.client.get_json(&path, &self.signer()) {
                    Ok(queued) => queued,
                    // Over by the time the phone asked.
                    Err(Error::Relay { status: 404, .. }) => return Ok(items),
                    Err(e) => return Err(e),
                }
            }
            (None, None) => return Ok(self.poll()?.items),
        };
        items.extend(self.receive(queued, false)?);
        Ok(items)
    }

    /// Opens one envelope and saves the result before returning it. Returns
    /// nothing for an envelope the session has opened before: a push and
    /// the relay's list both bring it. `listed` says that it comes from the
    /// list, which is the only thing that moves `last_seq`.
    fn receive(&mut self, queued: QueuedEvent, listed: bool) -> Result<Option<Item>> {
        let QueuedEvent { seq, event_id, message_id, ciphertext, .. } = queued;
        // The relay's name for what the envelope came in.
        let event_id = message_id.unwrap_or(event_id);
        let mut session = self.session.clone();
        let mut state = self.state.clone();
        if listed {
            // An envelope that fails now fails every time, so it is not
            // asked for again.
            state.last_seq = state.last_seq.max(seq);
        }
        let item = match open_message(&mut session, &ciphertext, &state.workstation_identity_key) {
            Ok(WorkstationMessage::Paired { workstation_id, workstation_label }) => {
                state.paired = true;
                Item::Paired { workstation_id, workstation_label }
            }
            Ok(WorkstationMessage::Event { event }) => {
                if let Some(agent) = &event.agent {
                    let (harness, session_id) = (agent.harness.clone(), agent.session_id.clone());
                    state.last_session = Some(AgentSession { harness, session_id });
                }
                if !event.event_type.accepted_decisions().is_empty() {
                    // A workstation may send an event again; the newest wins.
                    state.pending.retain(|p| p.event.event_id != event.event_id);
                    state.pending.push(PendingEvent { event: (*event).clone(), answered: None });
                }
                Item::Event(event)
            }
            Ok(WorkstationMessage::DecisionResult { event_id, outcome, reason, event_over, decided_by, about }) => {
                if event_over {
                    // The workstation's own word, signed: the event is done.
                    state.pending.retain(|p| p.event.event_id != event_id);
                } else if outcome != DecisionOutcome::Accepted {
                    // The event waits for another answer, unless one is on
                    // its way already: the result may be about an earlier
                    // decision than the last.
                    let pending = state.pending.iter_mut().find(|p| p.event.event_id == event_id);
                    if let Some(pending) = pending.filter(|p| about.is_none() || p.answered == about) {
                        pending.answered = None;
                    }
                }
                Item::DecisionResult { event_id, outcome, reason, event_over, decided_by, about }
            }
            Ok(WorkstationMessage::CommandResult { command_id, outcome, reason, until_unix_ms }) => {
                Item::CommandResult { command_id, outcome, reason, until_unix_ms }
            }
            Ok(WorkstationMessage::Unknown(message)) => {
                Item::UnknownMessage { message_type: message.type_name().to_owned() }
            }
            Err(OpenError::Crypto(CryptoError::MessageSignature)) => Item::Forged { seq, event_id },
            Err(OpenError::Crypto(CryptoError::Replay(_))) => {
                self.commit(state, self.session.clone())?;
                return Ok(None);
            }
            Err(error) => {
                // The two failures that mean "this session cannot be used"
                // are answered with a notice, at most once in ten minutes.
                let now = unix_ms();
                let mut notice_sent = false;
                if let OpenError::Crypto(e) = &error {
                    if calls_for_notice(e) && notice_allowed(state.last_notice_unix_ms, now) {
                        if let Ok(header) = EnvelopeHeader::parse(&ciphertext) {
                            notice_sent = self.send_session_broken(header.session_id, now).is_ok();
                        }
                        if notice_sent {
                            state.last_notice_unix_ms = Some(now);
                        }
                    }
                }
                Item::Failed { seq, event_id, error, notice_sent }
            }
        };
        self.commit(state, session)?;
        Ok(Some(item))
    }

    /// Signs a "session broken" notice about `session_id` with the request
    /// key and posts it for the workstation. [`TestPhone::poll`] does this
    /// by itself, within the limit of one notice in ten minutes; calling it
    /// directly is for tests.
    pub fn send_session_broken(&self, session_id: [u8; 16], now_unix_ms: u64) -> Result<()> {
        let notice = sign_session_broken(
            &self.auth_key,
            Role::Phone,
            &self.state.workstation_id,
            &self.state.device_id,
            session_id,
            now_unix_ms,
        );
        let path = format!("/v1/devices/{}/session-broken", path_segment(&self.state.device_id)?);
        self.client.post_json(&path, &SessionBrokenRequest { notice }, Some(&self.signer()))
    }

    /// Sends `envelope` as it is where a decision for `event_id` goes. For
    /// tests of what a workstation does with an envelope it cannot use.
    pub fn send_envelope(&self, event_id: &str, envelope: Vec<u8>) -> Result<()> {
        let path = format!("/v1/events/{}/decision", path_segment(event_id)?);
        self.client.post_json(&path, &DecisionRequest { ciphertext: envelope }, Some(&self.signer()))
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

    /// Signs and seals a decision without sending it, and returns what was
    /// signed and the envelope. The session moves on and is saved.
    /// [`TestPhone::send_envelope`] sends the envelope; sending the same one
    /// twice is how a test repeats a request.
    pub fn seal_decision(
        &mut self,
        event: &Event,
        kind: DecisionKind,
        options: DecideOptions,
    ) -> Result<(SignedDecision, Vec<u8>)> {
        let integrity = &event.integrity;
        self.seal_about(&event.event_id, integrity.action_sha256, integrity.pre_image_tree_sha256, kind, options)
    }

    /// Decides from the card: with what [`CardRequest`] holds and nothing
    /// else. It makes the decision [`TestPhone::decide`] makes. The digest is
    /// computed from the action as it stands on the card.
    ///
    /// A yes that a card must not offer ([`CardRequest::can_approve`]) is not
    /// signed. No workstation can tell where a decision was made, so nobody
    /// but the phone can hold to this.
    pub fn decide_on_card(
        &mut self,
        asked: &CardRequest,
        kind: DecisionKind,
        options: DecideOptions,
    ) -> Result<SignedDecision> {
        if kind != DecisionKind::Deny && !(kind == DecisionKind::Approve && asked.can_approve()) {
            return Err(Error::NotOnTheCard);
        }
        let (action, pre_image) = (asked.digest_to_sign(), asked.pre_image_tree_sha256);
        let (signed, envelope) = self.seal_about(&asked.event_id, action, pre_image, kind, options)?;
        self.send_envelope(&asked.event_id, envelope)?;
        Ok(signed)
    }

    fn seal_about(
        &mut self,
        event_id: &str,
        action_sha256: Option<[u8; 32]>,
        pre_image_tree_sha256: Option<[u8; 32]>,
        kind: DecisionKind,
        options: DecideOptions,
    ) -> Result<(SignedDecision, Vec<u8>)> {
        let decision = Decision {
            event_id: event_id.to_owned(),
            workstation_id: self.state.workstation_id.clone(),
            device_id: self.state.device_id.clone(),
            decision: kind,
            steer_text: options.steer_text,
            pattern_grant: options.pattern_grant,
            edited_args: options.edited_args,
            comments: options.comments,
            action_sha256,
            pre_image_tree_sha256,
            decided_at_unix_ms: unix_ms(),
            nonce: random_bytes::<16>().to_vec(),
            user_presence: options.presence,
        };
        let signed = self.decision_key.sign(decision);
        let message = PhoneMessage::Decision { decision: Box::new(signed.clone()) };
        let plaintext = serde_json::to_vec(&message).map_err(|e| Error::BadState(e.to_string()))?;
        let mut session = self.session.clone();
        let envelope = session.seal(&plaintext)?;
        self.commit(self.state.clone(), session)?;
        Ok((signed, envelope))
    }

    /// Signs, seals and sends a decision, and returns what was signed.
    ///
    /// The decision goes out even when the workstation will refuse it, for
    /// example a high-risk approval without biometric presence, so that tests
    /// can check the refusal.
    pub fn decide(&mut self, event: &Event, kind: DecisionKind, options: DecideOptions) -> Result<SignedDecision> {
        let (signed, envelope) = self.seal_decision(event, kind, options)?;
        self.send_envelope(&event.event_id, envelope)?;

        let mut state = self.state.clone();
        if let Some(pending) = state.pending.iter_mut().find(|p| p.event.event_id == event.event_id) {
            pending.answered = Some(DecisionRef::from(&signed.decision));
            self.commit(state, self.session.clone())?;
        }
        Ok(signed)
    }

    /// A stop for one agent session, as the phone would sign it now. A test
    /// changes a field of it to see how a workstation takes that.
    pub fn stop_command(&self, session: &AgentSession, presence: UserPresence) -> Command {
        let now = unix_ms();
        Command {
            command_id: new_id(COMMAND_PREFIX),
            workstation_id: self.state.workstation_id.clone(),
            device_id: self.state.device_id.clone(),
            command: CommandKind::Stop,
            harness: session.harness.clone(),
            session_id: session.session_id.clone(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: now + MAX_COMMAND_LIFETIME_MS,
            nonce: random_bytes::<16>().to_vec(),
            user_presence: presence,
        }
    }

    /// Signs and seals a command without sending it. The session moves on
    /// and is saved. [`TestPhone::send_message`] sends the message; sending
    /// the same one twice is how a phone repeats a request.
    pub fn seal_command(&mut self, command: Command) -> Result<(SignedCommand, MessageRequest)> {
        let signed = self.decision_key.sign_command(command);
        let message = PhoneMessage::Command { command: Box::new(signed.clone()) };
        let plaintext = serde_json::to_vec(&message).map_err(|e| Error::BadState(e.to_string()))?;
        let request = self.seal_message(&plaintext, signed.command.expires_at_unix_ms)?;
        Ok((signed, request))
    }

    /// Seals `plaintext` as a message that answers no event. For tests of
    /// what a workstation does with one it cannot read.
    pub fn seal_message(&mut self, plaintext: &[u8], expires_at_unix_ms: u64) -> Result<MessageRequest> {
        let mut session = self.session.clone();
        let ciphertext = session.seal(plaintext)?;
        self.commit(self.state.clone(), session)?;
        Ok(MessageRequest { message_id: new_id(MESSAGE_PREFIX), expires_at_unix_ms, ciphertext })
    }

    /// Sends a message for the workstation. Success means that the relay
    /// keeps it, not that the workstation has it.
    pub fn send_message(&self, request: &MessageRequest) -> Result<()> {
        let path = format!("/v1/devices/{}/messages", path_segment(&self.state.device_id)?);
        self.client.post_json(&path, request, Some(&self.signer()))
    }

    /// Stops an agent session: signs, seals and sends the command, and
    /// returns what was signed. What became of it comes as an
    /// [`Item::CommandResult`] with the same identifier.
    pub fn stop(&mut self, session: &AgentSession, presence: UserPresence) -> Result<SignedCommand> {
        let (signed, request) = self.seal_command(self.stop_command(session, presence))?;
        self.send_message(&request)?;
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

/// Opens an envelope from the workstation. The signature of the
/// workstation's identity key (the one from the pairing link) is verified
/// before the message is parsed, and before the session moves.
fn open_message(
    session: &mut Session,
    envelope: &[u8],
    identity_key: &[u8],
) -> std::result::Result<WorkstationMessage, OpenError> {
    let identity_key: [u8; 32] = identity_key.try_into().map_err(|_| CryptoError::MessageSignature)?;
    let plaintext = session.open_signed(envelope, &identity_key)?;
    serde_json::from_slice(&plaintext).map_err(|e| OpenError::Message(e.to_string()))
}

#[cfg(test)]
mod tests {
    use latch_proto::card::CardWork;
    use latch_proto::phone::MAX_CLOCK_SKEW_MS;

    use super::*;

    #[test]
    fn the_card_keeps_the_newest_state_and_none_from_the_future() {
        const NOW: u64 = 1_800_000_000_000;
        let card = |said_at_unix_ms: u64, away_since_unix_ms: Option<u64>| Card {
            state: CardState { said_at_unix_ms, work: CardWork::Done { since_unix_ms: 1 } },
            away_since_unix_ms,
            sealed: Vec::new(),
        };
        let mut kept = KeptCard::default();
        assert_eq!(kept.take(card(NOW + MAX_CLOCK_SKEW_MS + 1, None), NOW), CardNews::ClocksDiffer);
        assert!(kept.shown.is_none());
        assert_eq!(kept.take(card(NOW, None), NOW), CardNews::Newer);
        assert_eq!(kept.take(card(NOW, Some(7)), NOW), CardNews::Same);
        assert_eq!(kept.shown, Some(card(NOW, Some(7))));
        assert_eq!(kept.take(card(NOW - 1, None), NOW), CardNews::Older);
        assert_eq!(kept.take(card(NOW + MAX_CLOCK_SKEW_MS + 1, None), NOW), CardNews::ClocksDiffer);
        assert_eq!(kept.shown, Some(card(NOW, Some(7))));
        // Taken off, and an old one does not bring it back.
        kept.shown = None;
        assert_eq!(kept.take(card(NOW - 1, None), NOW), CardNews::Older);
        assert!(kept.shown.is_none());
        assert_eq!(kept.take(card(NOW, None), NOW), CardNews::Same);
        assert!(kept.shown.is_some());
        // The phone's clock was an hour ahead when it took that one.
        assert_eq!(kept.take(card(NOW - 3_600_000, None), NOW - 3_600_000), CardNews::Newer);
    }
}
