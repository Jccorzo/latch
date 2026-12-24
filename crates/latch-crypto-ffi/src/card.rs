//! The card on the lock screen: the key that opens its states, what a state
//! says, and an answer given on the card.
//!
//! The code that draws the card may run where the session is out of reach.
//! It gets [`card_key`], which opens the states of one pairing and is good
//! for nothing else, and calls [`open_card_state`]. An answer is made by the
//! app itself, with the session and the decision key, as every other
//! decision: [`prepare_card_decision`], then `finish_decision`.

use latch_crypto::card::CardKey;
use latch_proto::card::{
    CardPush as ProtoCardPush, CardQuestion as ProtoCardQuestion, CardRequest as ProtoCardRequest,
    CardState as ProtoCardState, CardText as ProtoCardText, CardWork as ProtoCardWork,
};
use latch_proto::event::EventType as ProtoEventType;

use crate::decision::{prepare, DecisionOptions, PreparedDecision, UserPresence};
use crate::error::{guard, LatchError};
use crate::message::{DecisionKind, EventType, RiskLevel};
use crate::state::PhoneState;

/// The newest state of one workstation for the card, as the relay hands it
/// out.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CardEntry {
    /// The sealed state: pass it to [`open_card_state`].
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
    /// When the workstation said this, by its clock. Of two states of one
    /// workstation, the one with the higher value is the newer. Never show
    /// a state in place of a newer one.
    pub said_at_unix_ms: u64,
    /// How the agents are.
    pub work: CardWork,
}

/// How the agents of one workstation are.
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
    /// The tool it wants to use. Absent when the event has no action.
    pub tool: Option<String>,
    /// How risky the action is. `High` when the event has no action.
    pub risk_level: RiskLevel,
    /// How much of what is asked stands here.
    pub text: CardText,
}

/// How much of a request a card holds. Nothing is ever cut: a text is here
/// whole, or the case says that it is not.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CardText {
    /// All of it: nothing was hidden or cut, and the event holds nothing
    /// else to decide by. Only here may a card offer a yes, and only where
    /// the app's rule for a notification offers one.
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

/// The key that opens the card's states of this pairing.
///
/// Store it where the code that draws the card can read it, and nothing else
/// there: not the session state, not the authentication key. It opens the
/// states of one workstation for this phone. It opens no envelope, and
/// nothing can be sent or signed with it. It stays the same while the
/// pairing lasts; delete it with the pairing.
///
/// `None` for a pairing made before phones could show the card: it shows
/// none until the phone is paired again.
///
/// Errors: `InvalidState`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn card_key(state: Vec<u8>) -> Result<Option<Vec<u8>>, LatchError> {
    guard(|| Ok(PhoneState::from_bytes(state)?.session.card_key().map(|key| key.to_bytes())))
}

/// Opens a state of the card.
///
/// - `card_key`: what [`card_key`] returned for the pairing.
/// - `sealed`: the sealed state, in either of its two lengths.
///
/// A state that does not open is no news: go on with the one there is. An
/// old state opens as well as a new one: compare `said_at_unix_ms`.
///
/// Errors: `InvalidState` (`card_key` is not one), `MalformedEnvelope`,
/// `AuthenticationFailed` (another pairing's state, or a changed one).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn open_card_state(card_key: Vec<u8>, sealed: Vec<u8>) -> Result<CardState, LatchError> {
    guard(|| {
        let card_key = zeroize::Zeroizing::new(card_key);
        let key = CardKey::from_bytes(&card_key).map_err(|_| LatchError::InvalidState)?;
        Ok(CardState::from_proto(key.open(&sealed)?))
    })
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
/// event, so it takes two answers only: `Deny`, and `Approve` where the text
/// is [`CardText::Whole`]. For every other answer the user opens the app.
///
/// - `sealed`: the sealed state the card was drawn from when the user
///   touched it, not the newest one.
/// - `event_id`: the event the button was drawn for. It must be the one
///   `sealed` asks about.
///
/// The session state is read, not changed.
///
/// Errors: `InvalidState`, `MalformedEnvelope` and `AuthenticationFailed`
/// (`sealed` does not open with this pairing), `InvalidArgument` (`sealed`
/// does not ask about `event_id`, or the pairing has no card),
/// `EventExpired`, `ClockBehind`, `DecisionNotAccepted`, `PresenceRequired`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn prepare_card_decision(
    state: Vec<u8>,
    sealed: Vec<u8>,
    event_id: String,
    kind: DecisionKind,
    user_presence: UserPresence,
) -> Result<PreparedDecision, LatchError> {
    prepare_card_decision_at(state, sealed, event_id, kind, user_presence, crate::clock::now_unix_ms())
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
    kind: DecisionKind,
    user_presence: UserPresence,
    now_unix_ms: u64,
) -> Result<PreparedDecision, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        let key = state.session.card_key().ok_or(LatchError::InvalidArgument("this pairing has no card"))?;
        let card = key.open(&sealed)?;
        let asked = match &card.work {
            ProtoCardWork::WaitingForYou { question: ProtoCardQuestion::Asked(asked), .. } => asked,
            _ => return Err(LatchError::InvalidArgument("the card asks nothing")),
        };
        if asked.event_id != event_id {
            return Err(LatchError::InvalidArgument("the card asks about another event"));
        }
        let is_whole = matches!(asked.text, ProtoCardText::Whole { .. });
        let is_offered = asked.event_type == ProtoEventType::ApprovalRequest
            && match kind {
                DecisionKind::Approve => is_whole,
                DecisionKind::Deny => true,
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
