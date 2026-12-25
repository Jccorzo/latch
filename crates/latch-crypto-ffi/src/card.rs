//! The card on the lock screen: the key that opens its states, what a state
//! says, and an answer given on the card.
//!
//! The code that draws the card may run where the session is out of reach.
//! It gets [`card_key`], which opens the states of one pairing and is good
//! for nothing else, and calls [`open_card_state`]. It only reads.
//!
//! The workstation's key moves on once a day. The app follows, because only
//! it holds the session: it opens each state it gets with [`open_card`], which
//! says when the key moved, stores the new session state, and gives the
//! drawing code its copy with [`card_key_to_store`]. An answer is made by the
//! app too, with the session and the decision key, as every other decision:
//! [`prepare_card_decision`], then `finish_decision`.

use latch_crypto::card::CardKey;
use latch_proto::card::{
    CardNews as ProtoCardNews, CardPush as ProtoCardPush, CardQuestion as ProtoCardQuestion,
    CardRequest as ProtoCardRequest, CardState as ProtoCardState, CardText as ProtoCardText, CardWork as ProtoCardWork,
};

use crate::decision::{prepare, DecisionOptions, PreparedDecision, UserPresence};
use crate::error::{guard, LatchError};
use crate::message::{DecisionKind, EventType, RiskLevel};
use crate::state::PhoneState;

const NO_CARD: LatchError = LatchError::InvalidArgument("this pairing has no card");

/// The newest state of one workstation for the card, as the relay hands it
/// out.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CardEntry {
    /// The sealed state: pass it to [`open_card`].
    pub state: Vec<u8>,
    /// Present while the workstation is away: when the relay last heard from
    /// it, by the relay's clock. The relay's word, which nothing proves. The
    /// state is then what was true before that, and the card says so.
    pub away_since_unix_ms: Option<u64>,
}

/// A push to an Android app that is about the card.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CardPush {
    /// The device the push is for: it tells the app which pairing's card key
    /// opens the state.
    pub device_id: String,
    /// The newest state. Absent when the workstation needs no card any more:
    /// take it off the card.
    pub entry: Option<CardEntry>,
}

/// How the agents of one workstation are, and when it said so.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CardState {
    /// When the workstation said this, by its clock. It says which of two
    /// states is the newer one: ask [`card_news`], and never show a state in
    /// place of a newer one.
    pub said_at_unix_ms: u64,
    /// How the agents are.
    pub work: CardWork,
}

/// What a state is to a phone, beside the one it keeps for the same
/// workstation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CardNews {
    /// Show it and keep it.
    Newer,
    /// The same state again, perhaps in its other form. Keep the one there
    /// is, and take what the later answer or push says about
    /// `away_since_unix_ms`.
    Same,
    /// Drop it.
    Older,
    /// It lies in the future, by more than clocks may differ. Do not show it
    /// and do not keep it. Say that the clocks differ.
    ClocksDiffer,
}

/// How the agents of one workstation are.
// An app gets one at a time, and a box would change nothing for it.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CardWork {
    /// A request holds an agent, and a phone can answer it.
    WaitingForYou {
        /// How many requests wait.
        pending_count: u32,
        /// When the first of them runs out.
        first_expires_at_unix_ms: u64,
        /// How many agents work, those that wait among them.
        running_count: u32,
        /// When this stretch of work began.
        work_began_at_unix_ms: u64,
        /// What the request that waits longest asks.
        question: CardQuestion,
    },
    /// An agent asked something on the workstation itself, where only the
    /// workstation can answer.
    Blocked {
        /// How many agents work.
        running_count: u32,
        /// When this stretch of work began.
        work_began_at_unix_ms: u64,
    },
    /// An agent works.
    Running {
        /// How many agents work.
        running_count: u32,
        /// When this stretch of work began.
        work_began_at_unix_ms: u64,
    },
    /// The workstation does not know how its agents are. A status this
    /// version does not know is read as this too.
    Unknown {
        /// The last moment at which it did.
        since_unix_ms: u64,
        /// When the work began that it knew of, if it knew of any.
        work_began_at_unix_ms: Option<u64>,
    },
    /// Every agent was seen to stop.
    Done {
        /// When the last one stopped.
        since_unix_ms: u64,
    },
}

/// What a waiting request asks, or the word that this state does not say
/// it.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CardQuestion {
    /// It is not said here. The phone has the request itself, or asks the
    /// relay for it.
    NotHere,
    /// The request. The card goes on showing it until it is answered or
    /// over.
    Asked {
        /// The request.
        request: CardRequest,
    },
}

/// A waiting request, as far as a card knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CardRequest {
    /// The event. An answer names it: see [`prepare_card_decision`].
    pub event_id: String,
    /// What the event is about.
    pub event_type: EventType,
    /// When the request runs out. No answer is taken after it.
    pub expires_at_unix_ms: u64,
    /// The harness that asks.
    pub harness: String,
    /// The harness runs without its own approval prompts: nobody else is
    /// asked. Show it.
    pub bypass_mode: bool,
    /// The repository the agent works in, as the workstation names it.
    pub repo_name: Option<String>,
    /// The worktree or branch, as the workstation names it.
    pub worktree: Option<String>,
    /// The tool it wants to use. Absent when the event has no action.
    pub tool: Option<String>,
    /// How risky the action is. `High` when the event has no action.
    pub risk_level: RiskLevel,
    /// The digest a decision about this request names, 32 bytes. Where `text`
    /// is [`CardText::Whole`] this library computed it from `tool`, `command`,
    /// `args_json` and `cwd` as they stand here. The button for an answer
    /// keeps it, with `event_id`: see [`prepare_card_decision`]. Absent when
    /// the event has no action.
    pub action_sha256: Option<Vec<u8>>,
    /// Whether the card may offer a yes. `false` when `text` is not
    /// [`CardText::Whole`], and also when a text here holds a character that
    /// a person who reads it does not see. [`prepare_card_decision`] refuses
    /// a yes then. The app's rule for a notification can offer it less often,
    /// and never more.
    pub can_approve: bool,
    /// How much of what is asked stands here.
    pub text: CardText,
}

/// How much of a request a card holds. Nothing is ever cut: a text is here
/// whole, or the case says that it is not.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CardText {
    /// The whole action: nothing in it was replaced or cut, and the event
    /// holds no diff. Only here may a card offer a yes, and only when
    /// [`CardRequest::can_approve`] says so.
    Whole {
        /// The command.
        command: Option<String>,
        /// The tool's arguments as JSON text.
        args_json: Option<String>,
        /// The folder it would run in.
        cwd: Option<String>,
        /// Why the action has its risk level.
        risk_reasons: Vec<String>,
    },
    /// The command, and there is more to read in the event.
    Command {
        /// The command.
        command: String,
    },
    /// The file, and there is more to read in the event.
    Path {
        /// The file.
        path: String,
    },
    /// Neither: it does not fit, or it is no command and no file.
    NotHere,
}

impl CardState {
    fn from_proto(state: ProtoCardState) -> Self {
        let work = match state.work {
            ProtoCardWork::WaitingForYou {
                pending_count,
                first_expires_at_unix_ms,
                running_count,
                work_began_at_unix_ms,
                question,
            } => CardWork::WaitingForYou {
                pending_count,
                first_expires_at_unix_ms,
                running_count,
                work_began_at_unix_ms,
                question: match question {
                    ProtoCardQuestion::NotHere => CardQuestion::NotHere,
                    ProtoCardQuestion::Asked(request) => {
                        CardQuestion::Asked { request: CardRequest::from_proto(*request) }
                    }
                },
            },
            ProtoCardWork::Blocked { running_count, work_began_at_unix_ms } => {
                CardWork::Blocked { running_count, work_began_at_unix_ms }
            }
            ProtoCardWork::Running { running_count, work_began_at_unix_ms } => {
                CardWork::Running { running_count, work_began_at_unix_ms }
            }
            ProtoCardWork::Unknown { since_unix_ms, work_began_at_unix_ms } => {
                CardWork::Unknown { since_unix_ms, work_began_at_unix_ms }
            }
            ProtoCardWork::Done { since_unix_ms } => CardWork::Done { since_unix_ms },
        };
        CardState { said_at_unix_ms: state.said_at_unix_ms, work }
    }
}

impl CardRequest {
    fn from_proto(request: ProtoCardRequest) -> Self {
        CardRequest {
            action_sha256: request.digest_to_sign().map(Vec::from),
            can_approve: request.can_approve(),
            bypass_mode: request.bypass_mode,
            repo_name: request.repo_name,
            worktree: request.worktree,
            event_id: request.event_id,
            event_type: EventType::from_proto(&request.event_type),
            expires_at_unix_ms: request.expires_at_unix_ms,
            harness: request.harness,
            tool: request.tool,
            // As `latch_proto::event::required_presence` counts it.
            risk_level: request.risk_level.as_ref().map_or(RiskLevel::High, RiskLevel::from_proto),
            text: match request.text {
                ProtoCardText::Whole { command, args, cwd, risk_reasons } => {
                    CardText::Whole { command, args_json: args.map(|args| args.as_str().to_owned()), cwd, risk_reasons }
                }
                ProtoCardText::Command { command } => CardText::Command { command },
                ProtoCardText::Path { path } => CardText::Path { path },
                ProtoCardText::NotHere => CardText::NotHere,
            },
        }
    }
}

impl CardEntry {
    pub(crate) fn from_proto(entry: latch_proto::card::CardEntry) -> Self {
        CardEntry { state: entry.state, away_since_unix_ms: entry.away_since_unix_ms }
    }
}

/// A state of the card that the app opened.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OpenedCard {
    /// What it says.
    pub card: CardState,
    /// There when the workstation's key moved on: the session state with the
    /// new key in it. **Store it in place of the old one**, by the same rule
    /// as every other new state, and then see [`card_key_to_store`]. States
    /// sealed with an earlier key do not open any more after that.
    pub new_state: Option<Vec<u8>>,
}

impl std::fmt::Debug for OpenedCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The state holds keys.
        let new_state = self.new_state.as_ref().map(|_| "..");
        f.debug_struct("OpenedCard").field("card", &self.card).field("new_state", &new_state).finish()
    }
}

/// The key that opens the card's states of this pairing, as the session state
/// has it.
///
/// For the code that draws the card, where that can't have the session: what
/// it reads is a copy of these bytes, and nothing else lies there, not the
/// session state and not the authentication key. The key opens the states of
/// one workstation for this phone, from the step it is at and later ones. It
/// opens no envelope, and nothing can be sent or signed with it. Delete the
/// copy with the pairing.
///
/// Write the copy with [`card_key_to_store`], which knows whether it has to
/// be written.
///
/// `None` for a pairing made before phones could show the card: it shows
/// none until the phone is paired again.
///
/// Errors: `InvalidState`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn card_key(state: Vec<u8>) -> Result<Option<Vec<u8>>, LatchError> {
    guard(|| Ok(PhoneState::from_bytes(state)?.session.card_key().map(|key| key.to_bytes())))
}

/// What the app has to write now where the code that draws the card reads its
/// key. `None`: nothing, what lies there is right, or the pairing has no card.
///
/// - `state`: the session state **as it is stored**, not one that still has to
///   be.
/// - `stored`: the bytes that lie there now. `None` when there are none.
///
/// Call it when the app starts, after a pairing, and each time a state from
/// [`open_card`] was stored. Whatever a crash left there, the next call puts
/// it right: a missing copy, an older one, half a file, one of an earlier
/// pairing. A copy never goes back: one that is as far as the session or
/// further stays.
///
/// Only the app writes the copy, while it holds the lock of the session
/// state, and writes it whole: a new file, then a rename over the old one.
///
/// Errors: `InvalidState` (`state` is not one).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn card_key_to_store(state: Vec<u8>, stored: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, LatchError> {
    guard(|| {
        let stored = stored.map(zeroize::Zeroizing::new);
        let key = PhoneState::from_bytes(state)?.session.card_key();
        let there = stored.as_ref().map(|bytes| bytes.as_slice());
        Ok(key.filter(|key| key.replaces(there)).map(|key| key.to_bytes()))
    })
}

/// Opens a state of the card, for the app itself.
///
/// - `state`: the session state.
/// - `sealed`: the sealed state, in either of its two lengths.
///
/// Give it every state the app gets, from the relay's answer and from pushes.
/// When the workstation's key has moved on, [`OpenedCard::new_state`] is there
/// and has to be stored, or states that somebody recorded stay open to
/// whoever takes the phone's key.
///
/// A state that does not open is no news: go on with the one there is. What
/// one that opens is, says [`card_news`].
///
/// Errors: `InvalidState`, `InvalidArgument` (the pairing has no card),
/// `MalformedEnvelope`, `AuthenticationFailed` (another pairing's state, or a
/// changed one), `TooOld` (sealed before the key moved on), `TooFarAhead`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn open_card(state: Vec<u8>, sealed: Vec<u8>) -> Result<OpenedCard, LatchError> {
    guard(|| {
        let mut state = PhoneState::from_bytes(state)?;
        let opened = state.session.card_key().ok_or(NO_CARD)?.open(&sealed)?;
        let new_state = state.session.follow_card_key(&opened)?.then(|| {
            state.advance();
            state.to_bytes()
        });
        Ok(OpenedCard { card: CardState::from_proto(opened.state), new_state })
    })
}

/// Opens a state of the card, for the code that draws it.
///
/// - `card_key`: the copy of the pairing's card key.
/// - `sealed`: the sealed state, in either of its two lengths.
///
/// It writes nothing and asks for nothing to be written: when the key has
/// moved on, it finds the later one each time, until the app has stored it.
///
/// A state that does not open is no news: go on with the one there is. Of two
/// that open, [`card_news`] says which one counts.
///
/// Errors: `InvalidState` (`card_key` is not one), `MalformedEnvelope`,
/// `AuthenticationFailed` (another pairing's state, or a changed one),
/// `TooOld` (sealed before the key moved on), `TooFarAhead`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn open_card_state(card_key: Vec<u8>, sealed: Vec<u8>) -> Result<CardState, LatchError> {
    guard(|| {
        let card_key = zeroize::Zeroizing::new(card_key);
        let key = CardKey::from_bytes(&card_key).map_err(|_| LatchError::InvalidState)?;
        Ok(CardState::from_proto(key.open(&sealed)?.state))
    })
}

/// Says what a state that opened is to the phone: the rule by which an old
/// one never takes the place of a newer one.
///
/// - `said_at_unix_ms`: of the state that opened.
/// - `kept_said_at_unix_ms`: of the newest state of the same workstation that
///   the app took. Keep it also when the card is taken off. `None`: none yet.
/// - `now_unix_ms`: the phone's clock.
///
/// The app and the code that draws the card both ask this, and compare
/// nothing themselves.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn card_news(said_at_unix_ms: u64, kept_said_at_unix_ms: Option<u64>, now_unix_ms: u64) -> CardNews {
    match ProtoCardNews::of(said_at_unix_ms, kept_said_at_unix_ms, now_unix_ms) {
        ProtoCardNews::Newer => CardNews::Newer,
        ProtoCardNews::Same => CardNews::Same,
        ProtoCardNews::Older => CardNews::Older,
        ProtoCardNews::ClocksDiffer => CardNews::ClocksDiffer,
    }
}

/// Reads the data of a push to an Android app, given as one JSON object,
/// when it is about the card.
///
/// Try this one when `parse_push_body` says that the kind is `Unknown` or
/// refuses the push, or look at the member `k` first: it is `card`.
///
/// Errors: `InvalidArgument` (the push is not about the card).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn parse_card_push(body: Vec<u8>) -> Result<CardPush, LatchError> {
    guard(|| {
        let push = ProtoCardPush::from_json(&body)
            .map_err(|_| LatchError::InvalidArgument("the push is not one about the card"))?;
        Ok(CardPush { device_id: push.device_id, entry: push.entry.map(CardEntry::from_proto) })
    })
}

/// Builds the decision a user took on the card, and returns the bytes to
/// sign. Sign them, then call `finish_decision`, as for any other decision.
///
/// It is the decision `prepare_decision` makes from the event itself, and
/// the workstation checks it in the same way. The card knows less than the
/// event, so it takes two answers only: `Deny`, and `Approve` where
/// [`CardRequest::can_approve`] is true. For every other answer the user
/// opens the app.
///
/// - `event_id` and `action_sha256`: of the [`CardRequest`] that the button
///   was drawn for. They stand for what the user has read.
/// - `sealed`: a state that asks this, the one the card was drawn from or the
///   newest one. When it asks about another event, or about the same event
///   with another action, nothing is signed: draw the card again.
///
/// The session state is read, not changed.
///
/// Errors: `InvalidState`, `MalformedEnvelope`, `AuthenticationFailed`,
/// `TooOld` and `TooFarAhead` (`sealed` does not open with this pairing),
/// `InvalidArgument` (`sealed` asks something else than the button, or the
/// pairing has no card), `EventExpired`, `ClockBehind`,
/// `DecisionNotAccepted`, `PresenceRequired`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn prepare_card_decision(
    state: Vec<u8>,
    sealed: Vec<u8>,
    event_id: String,
    action_sha256: Option<Vec<u8>>,
    kind: DecisionKind,
    user_presence: UserPresence,
) -> Result<PreparedDecision, LatchError> {
    prepare_card_decision_at(state, sealed, event_id, action_sha256, kind, user_presence, crate::clock::now_unix_ms())
}

/// As [`prepare_card_decision`], with the time given by the caller instead
/// of read from the system clock. See
/// [`prepare_decision_at`](crate::prepare_decision_at).
///
/// Errors: as [`prepare_card_decision`].
pub fn prepare_card_decision_at(
    state: Vec<u8>,
    sealed: Vec<u8>,
    event_id: String,
    action_sha256: Option<Vec<u8>>,
    kind: DecisionKind,
    user_presence: UserPresence,
    now_unix_ms: u64,
) -> Result<PreparedDecision, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        let card = state.session.card_key().ok_or(NO_CARD)?.open(&sealed)?.state;
        let asked = match &card.work {
            ProtoCardWork::WaitingForYou { question: ProtoCardQuestion::Asked(asked), .. } => asked,
            _ => return Err(LatchError::InvalidArgument("the card asks nothing")),
        };
        if asked.event_id != event_id {
            return Err(LatchError::InvalidArgument("the card asks about another event"));
        }
        // The user said yes or no to what they read, not to what a state
        // says of the same event now.
        if asked.digest_to_sign().as_ref().map(<[u8; 32]>::as_slice) != action_sha256.as_deref() {
            return Err(LatchError::InvalidArgument("the card asks about another action"));
        }
        let is_offered = match kind {
            DecisionKind::Approve => asked.can_approve(),
            DecisionKind::Deny => asked.event_type == latch_proto::event::EventType::ApprovalRequest,
            _ => false,
        };
        if !is_offered {
            return Err(LatchError::DecisionNotAccepted);
        }
        let event = asked.event(state.session.workstation_id(), card.said_at_unix_ms);
        let options = DecisionOptions {
            user_presence,
            steer_text: None,
            pattern_grant: None,
            edited_args_json: None,
            comments: Vec::new(),
        };
        prepare(&state, event, kind, options, now_unix_ms)
    })
}
