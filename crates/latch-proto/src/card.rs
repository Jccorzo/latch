//! The card: what a phone shows on its lock screen while agents work.
//!
//! On the iPhone and the iPad it is a Live Activity, on Android a Live
//! Update. It answers one question: does an agent need me? The workstation
//! says how its agents are in a [`CardState`], seals it for each phone that
//! wants the card (`latch_crypto::card`) and hands it to the relay in the
//! frame `live_activity.update`. The relay can't read it. It says beside it
//! only whether the workstation is connected ([`CardEntry`]).
//!
//! A state holds a status, counts and times. While a request waits it also
//! holds what the first one asks ([`CardQuestion`]), as far as that fits, so
//! that a phone can offer an answer on the card itself. Other people see a
//! lock screen: the phone decides what of it it draws, as it does for a
//! notification.
//!
//! Each state is sealed twice, in two forms of a constant length: the full
//! one, with room for the question, and the short one, which never holds
//! it. One push to an iPhone has room for one full form and four short
//! ones. Both forms are always sent, so neither their number nor their
//! length tells the relay whether there is a question.
//!
//! The rules are in `docs/protocol/05-phone-api.md`, "The card".

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::event::{action_digest, Action, Capabilities, Event, EventType, Integrity, RiskLevel, WorkstationRef};
use crate::ids::is_valid_id;
use crate::json_text::JsonText;
use crate::phone::MAX_CLOCK_SKEW_MS;
use crate::text::is_hidden;
use crate::ProtoError;

/// Most workstations in one push to a card of the iPhone ([`CardContent`]).
/// Apple takes 4096 bytes for a whole push. One full form, four short ones
/// and what stands around them leave 256 of those for the rest of the push.
pub const CARD_COMPUTERS_MAX: usize = 5;

/// Most devices one `live_activity.update` and one `live_activity.wanted`
/// name. A workstation pairs with at most 16.
pub const CARD_DEVICES_MAX: usize = 16;

/// What sealing adds to a state: one byte for the version of the form, four
/// for the step of the key, a nonce of 24 bytes and an authentication tag of
/// 16.
const SEALING_LEN: usize = 1 + 4 + 24 + 16;

/// Length of what is sealed in the full form: two bytes for the length of
/// the JSON text of a [`CardState`], the text, and zeros.
pub const CARD_FULL_PLAINTEXT_LEN: usize = 1152;

/// Length of what is sealed in the short form.
pub const CARD_SHORT_PLAINTEXT_LEN: usize = 256;

/// Length of a sealed state in its full form, in bytes: 1197, always.
pub const SEALED_CARD_FULL_LEN: usize = CARD_FULL_PLAINTEXT_LEN + SEALING_LEN;

/// Length of a sealed state in its short form, in bytes: 301, always.
pub const SEALED_CARD_SHORT_LEN: usize = CARD_SHORT_PLAINTEXT_LEN + SEALING_LEN;

/// The least time a workstation uses one key for the card, by its own clock,
/// before it steps to the next one: a day.
pub const CARD_STEP_MS: u64 = 24 * 60 * 60 * 1000;

/// How many steps past its own a phone follows the key for the card: 4096,
/// which is eleven years of a step each day. The step of a sealed state is
/// not proven until the state opens, so this bounds the work that a false
/// one can cause.
pub const CARD_STEPS_AHEAD_MAX: u32 = 4096;

/// How long a workstation goes without saying its state again, at the most:
/// ten minutes. A phone that heard nothing for much longer knows that
/// something is wrong.
pub const CARD_REPEAT_MS: u64 = 10 * 60 * 1000;

/// How often a workstation sends `ping`, at the least: every 30 seconds.
pub const PING_EVERY_MS: u64 = 30 * 1000;

/// A relay that heard nothing from a workstation for this long says that it
/// is away: 90 seconds, three pings.
pub const AWAY_AFTER_MS: u64 = 90 * 1000;

/// How long a relay keeps the state of a workstation that is away: an hour.
/// By then no phone shows it any more.
pub const CARD_KEEP_MS: u64 = 60 * 60 * 1000;

/// The fewest `live_activity.update` frames a relay takes from one
/// workstation in a minute before it may answer `rate_limited`: 30.
pub const MIN_CARD_UPDATES_PER_MINUTE: u32 = 30;

/// How the agents of one workstation are, and when it said so.
///
/// What a phone reads is always one of the forms of [`CardWork`]. A status
/// this version doesn't know, and a state in which something is missing that
/// its status needs, are read as [`CardWork::Unknown`]: the phone then says
/// that there is no news, and guesses nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "CardFields")]
pub struct CardState {
    /// When the workstation said this, by its clock. Each state of a
    /// workstation has a later time than the one before it, so that a phone
    /// can tell which of two is the newer one.
    pub said_at_unix_ms: u64,
    /// How the agents are.
    #[serde(flatten)]
    pub work: CardWork,
}

/// How the agents of one workstation are. The first of these that is true
/// counts, in this order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CardWork {
    /// A request holds an agent, and a phone can answer it.
    WaitingForYou {
        /// How many requests wait. Not zero.
        pending_count: u32,
        /// When the first of them runs out. It need not be the oldest.
        first_expires_at_unix_ms: u64,
        /// How many agents work, those that wait among them.
        running_count: u32,
        /// When this stretch of work began.
        work_began_at_unix_ms: u64,
        /// What the request that waits longest asks. The workstation goes on
        /// naming that request until it is answered or over, and only then
        /// the next, whatever came in between.
        question: CardQuestion,
    },
    /// An agent asked something on the workstation itself, where only the
    /// workstation can answer.
    Blocked { running_count: u32, work_began_at_unix_ms: u64 },
    /// An agent works. Not zero agents.
    Running { running_count: u32, work_began_at_unix_ms: u64 },
    /// The workstation does not know how its agents are.
    Unknown {
        /// The last moment at which it did.
        since_unix_ms: u64,
        /// When the work began that it knew of, if it knew of any.
        #[serde(skip_serializing_if = "Option::is_none")]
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
///
/// On the wire it is an object, or the text `not_here`. Anything a reader
/// cannot make sense of is read as `not_here`: the card then counts the
/// requests and offers no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardQuestion {
    /// It is not said here: this is the short form, or there was no room for
    /// it. The phone has the request itself, or asks the relay for it.
    NotHere,
    /// The request.
    Asked(Box<CardRequest>),
}

/// The word for [`CardQuestion::NotHere`].
const NOT_HERE: &str = "not_here";

/// A waiting request, as the card can show it.
///
/// It holds what a decision about it is made of: a phone copies `event_id`
/// and the two hashes into the decision as it does from the event itself.
/// Nothing about a decision changes: the workstation checks the one that
/// comes from a card like any other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CardRequest {
    pub event_id: String,
    pub event_type: EventType,
    /// When the request runs out.
    pub expires_at_unix_ms: u64,
    /// The harness that asks.
    pub harness: String,
    /// The harness runs without its own approval prompts, so this answer is
    /// the only one that anybody gives. Left out when it is not so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bypass_mode: bool,
    /// The repository the agent works in, as the event names it. The digest
    /// does not cover it, nor `worktree`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_name: Option<String>,
    /// The worktree or branch, as the event names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<String>,
    /// The tool it wants to use. Absent when the event has no action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Absent when the event has no action, which counts as `HIGH`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevel>,
    /// `integrity.action_sha256` of the event. Absent when it has none.
    #[serde(default, with = "crate::encoding::hex32_opt", skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub action_sha256: Option<[u8; 32]>,
    /// `integrity.pre_image_tree_sha256` of the event. Absent when it has
    /// none.
    #[serde(default, with = "crate::encoding::hex32_opt", skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub pre_image_tree_sha256: Option<[u8; 32]>,
    /// How much of what is asked stands here.
    #[serde(flatten)]
    pub text: CardText,
}

/// How much of a request a card holds. Nothing is ever cut: a text is here
/// whole, or the value says that it is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "text", rename_all = "snake_case")]
pub enum CardText {
    /// The whole action: with `tool` these are the members its digest
    /// covers, nothing in them was replaced or cut, and the event holds no
    /// diff. What the event has beside it and a card does not is in
    /// `docs/protocol/05-phone-api.md`, "The question". **Only here may a
    /// phone offer to let the action run**, and only when
    /// [`CardRequest::can_approve`] says so.
    Whole {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<String>")]
        args: Option<JsonText>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        /// Why the action has its risk level.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        risk_reasons: Vec<String>,
    },
    /// The command, and there is more to read in the event.
    Command { command: String },
    /// The file, and there is more to read in the event.
    Path { path: String },
    /// Neither: it does not fit, or it is no command and no file.
    NotHere,
}

/// The names under which the tools of the harnesses take the file they work
/// on.
const PATH_ARGUMENTS: [&str; 5] = ["file_path", "path", "notebook_path", "filePath", "absolute_path"];

/// The file a tool works on: the one argument that names it. `None` when
/// there is no such argument, or more than one.
fn path_argument(args: Option<&JsonText>) -> Option<String> {
    let args = args?.to_value();
    let mut found = PATH_ARGUMENTS.iter().filter_map(|name| args.get(name)?.as_str());
    let path = found.next()?;
    found.next().is_none().then(|| path.to_owned())
}

impl CardRequest {
    /// What a card can say about `event`, which is the event **as the phone
    /// gets it**: with its secrets replaced.
    pub fn of(event: &Event) -> Self {
        let (action, agent) = (event.action.as_ref(), event.agent.as_ref());
        let digest = event.integrity.action_sha256;
        let is_whole = event.event_type == EventType::ApprovalRequest
            && !event.redacted
            && event.diff_summary.is_none()
            && action.is_some_and(|action| !action.redacted && Some(action.digest()) == digest);
        CardRequest {
            event_id: event.event_id.clone(),
            event_type: event.event_type.clone(),
            expires_at_unix_ms: event.integrity.expires_at_unix_ms,
            harness: agent.map(|agent| agent.harness.clone()).unwrap_or_default(),
            bypass_mode: agent.is_some_and(|agent| agent.bypass_mode),
            repo_name: agent.and_then(|agent| agent.repo_name.clone()),
            worktree: agent.and_then(|agent| agent.worktree.clone()),
            tool: action.map(|action| action.tool.clone()),
            risk_level: action.map(|action| action.risk_level.clone()),
            action_sha256: digest,
            pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
            text: match action {
                Some(action) if is_whole => CardText::Whole {
                    command: action.command.clone(),
                    args: action.args.clone(),
                    cwd: action.cwd.clone(),
                    risk_reasons: action.risk_reasons.clone(),
                },
                Some(action) => CardText::subject(action.command.as_ref(), action.args.as_ref()),
                None => CardText::NotHere,
            },
        }
    }

    /// The event of this request as far as the card knows it: enough for the
    /// check a phone runs before it signs, and for nothing else. A card
    /// names only events that hold an agent, so the action can be held back.
    /// `said_at_unix_ms` is the time of the state, which is no earlier than
    /// the event.
    pub fn event(&self, workstation_id: &str, said_at_unix_ms: u64) -> Event {
        let (command, args, cwd, risk_reasons, is_whole) = match self.text.clone() {
            CardText::Whole { command, args, cwd, risk_reasons } => (command, args, cwd, risk_reasons, true),
            CardText::Command { command } => (Some(command), None, None, Vec::new(), false),
            CardText::Path { .. } | CardText::NotHere => (None, None, None, Vec::new(), false),
        };
        let action = self.tool.clone().map(|tool| Action {
            tool,
            command,
            args,
            cwd,
            // The strictest one when the card does not say it.
            risk_level: self.risk_level.clone().unwrap_or(RiskLevel::Critical),
            risk_reasons,
            redacted: !is_whole,
        });
        Event {
            schema_version: crate::SCHEMA_VERSION.to_owned(),
            event_id: self.event_id.clone(),
            event_type: self.event_type.clone(),
            workstation: WorkstationRef { id: workstation_id.to_owned(), label: String::new() },
            agent: None,
            action,
            diff_summary: None,
            loop_info: None,
            run_summary: None,
            attention: None,
            capabilities: Capabilities { can_block: true, ..Capabilities::default() },
            suggested_grants: Vec::new(),
            integrity: Integrity {
                action_sha256: self.digest_to_sign(),
                pre_image_tree_sha256: self.pre_image_tree_sha256,
                issued_at_unix_ms: said_at_unix_ms.min(self.expires_at_unix_ms),
                expires_at_unix_ms: self.expires_at_unix_ms,
            },
            redacted: !is_whole,
        }
    }

    /// The digest that a decision about this request names. Where the text is
    /// whole it is computed here, from the very members that a card shows, and
    /// not taken from the state: so nobody can show one action and have a yes
    /// to another signed. Any other text takes no yes, and the digest is what
    /// the workstation said.
    pub fn digest_to_sign(&self) -> Option<[u8; 32]> {
        match (&self.text, &self.tool) {
            (CardText::Whole { command, args, cwd, .. }, Some(tool)) => {
                let args = args.as_ref().map(JsonText::as_bytes);
                Some(action_digest(tool, command.as_deref(), args, cwd.as_deref()))
            }
            (CardText::Whole { .. }, None) => None,
            _ => self.action_sha256,
        }
    }

    /// Whether a card may offer to let the action run. It is the one rule
    /// for that, and what a phone offers can only be less: the request is an
    /// approval request, its text is whole, and a person who reads the texts
    /// sees all that is in them ([`is_hidden`]). A command and the arguments
    /// can have several lines; a name cannot.
    pub fn can_approve(&self) -> bool {
        let CardText::Whole { command, args, cwd, risk_reasons } = &self.text else { return false };
        let names = [&self.tool, &self.repo_name, &self.worktree, cwd].into_iter().flatten();
        self.event_type == EventType::ApprovalRequest
            && names.chain(risk_reasons).chain([&self.harness]).all(|name| !name.chars().any(is_hidden))
            && command.as_deref().is_none_or(shows_all)
            && args.as_ref().is_none_or(|args| shows_all_of(&args.to_value()))
    }

    /// Whether the text that claims to be whole is the one the digest is
    /// over. A question that is not sound is read as `not_here`, so nothing
    /// is offered for it.
    fn is_sound(&self) -> bool {
        let is_whole = matches!(self.text, CardText::Whole { .. });
        let digest = self.digest_to_sign();
        is_valid_id(&self.event_id) && digest == self.action_sha256 && (digest.is_some() || !is_whole)
    }
}

/// Whether somebody who reads `text`, which may have several lines, sees all
/// of it.
fn shows_all(text: &str) -> bool {
    !text.chars().any(|c| is_hidden(c) && !matches!(c, '\n' | '\t'))
}

/// The same for every text inside a JSON value. JSON can write a character
/// as its number, and what counts is the character.
fn shows_all_of(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => shows_all(text),
        serde_json::Value::Array(items) => items.iter().all(shows_all_of),
        serde_json::Value::Object(members) => members.iter().all(|(key, value)| shows_all(key) && shows_all_of(value)),
        _ => true,
    }
}

impl CardText {
    fn subject(command: Option<&String>, args: Option<&JsonText>) -> Self {
        match command {
            Some(command) => CardText::Command { command: command.clone() },
            None => path_argument(args).map_or(CardText::NotHere, |path| CardText::Path { path }),
        }
    }
}

impl CardQuestion {
    /// Says less. `false`: there is nothing left to leave out.
    fn say_less(&mut self) -> bool {
        let CardQuestion::Asked(request) = self else { return false };
        request.text = match &request.text {
            CardText::Whole { command, args, .. } => CardText::subject(command.as_ref(), args.as_ref()),
            CardText::Command { .. } | CardText::Path { .. } => CardText::NotHere,
            CardText::NotHere => {
                *self = CardQuestion::NotHere;
                return true;
            }
        };
        true
    }
}

impl Serialize for CardQuestion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            CardQuestion::NotHere => serializer.serialize_str(NOT_HERE),
            CardQuestion::Asked(request) => request.serialize(serializer),
        }
    }
}

/// What a waiting request asks, or the word that it is not said here.
#[allow(dead_code)]
#[derive(JsonSchema)]
#[serde(untagged)]
#[schemars(rename = "CardQuestion")]
enum CardQuestionForms {
    /// `not_here`: this state does not say it.
    NotHere(String),
    Asked(Box<CardRequest>),
}

impl CardState {
    /// The state without the question, which is what the short form holds.
    fn short(&self) -> Self {
        let mut state = self.clone();
        if let CardWork::WaitingForYou { question, .. } = &mut state.work {
            *question = CardQuestion::NotHere;
        }
        state
    }

    /// The text that is sealed in the full form: the state as JSON, with as
    /// much of the question as fits. What does not fit is left out whole,
    /// and the text says so.
    pub fn full_text(&self) -> String {
        let mut state = self.clone();
        loop {
            let text = serde_json::to_string(&state).expect("a state serialises");
            if text.len() + 2 <= CARD_FULL_PLAINTEXT_LEN {
                return text;
            }
            let CardWork::WaitingForYou { question, .. } = &mut state.work else { return text };
            if !question.say_less() {
                return text;
            }
        }
    }

    /// The text that is sealed in the short form: the state as JSON, without
    /// the question.
    pub fn short_text(&self) -> String {
        serde_json::to_string(&self.short()).expect("a state serialises")
    }
}

/// The members of a state on the wire, for reading and for the schema.
#[derive(Deserialize, JsonSchema)]
#[schemars(rename = "CardState")]
struct CardFields {
    /// When the workstation said this, by its clock. Later in every state
    /// than in the one before it.
    said_at_unix_ms: u64,
    /// `waiting_for_you`, `blocked`, `running`, `unknown` or `done`. Any
    /// other value is read as `unknown`.
    #[serde(default)]
    status: String,
    /// How many requests wait. With `waiting_for_you`, and not zero.
    #[serde(default)]
    pending_count: Option<u32>,
    /// How many agents work. With `waiting_for_you`, `blocked` and
    /// `running`.
    #[serde(default)]
    running_count: Option<u32>,
    /// When the first waiting request runs out. With `waiting_for_you`.
    #[serde(default)]
    first_expires_at_unix_ms: Option<u64>,
    /// When this stretch of work began. With `waiting_for_you`, `blocked`
    /// and `running`; with `unknown` when it is known.
    #[serde(default)]
    work_began_at_unix_ms: Option<u64>,
    /// With `unknown`: the last moment at which the workstation knew. With
    /// `done`: when the last agent stopped.
    #[serde(default)]
    since_unix_ms: Option<u64>,
    /// With `waiting_for_you`: what the request that waits longest asks, or
    /// the text `not_here`. Anything else is read as `not_here`.
    #[serde(default)]
    #[schemars(with = "Option<CardQuestionForms>")]
    question: Option<serde_json::Value>,
}

impl JsonSchema for CardState {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        CardFields::schema_name()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        CardFields::json_schema(generator)
    }
}

// It never fails: what makes no sense says nothing, and is read as that.
impl From<CardFields> for CardState {
    fn from(fields: CardFields) -> Self {
        let said = fields.said_at_unix_ms;
        let began = fields.work_began_at_unix_ms;
        let since_unix_ms = fields.since_unix_ms.unwrap_or(said).min(said);
        let running_count = fields.running_count.unwrap_or(1).max(1);
        let work = match (fields.status.as_str(), began) {
            ("waiting_for_you", Some(work_began_at_unix_ms)) => {
                match (fields.pending_count.filter(|count| *count > 0), fields.first_expires_at_unix_ms) {
                    (Some(pending_count), Some(first_expires_at_unix_ms)) => Some(CardWork::WaitingForYou {
                        pending_count,
                        first_expires_at_unix_ms,
                        running_count,
                        work_began_at_unix_ms,
                        question: fields
                            .question
                            .and_then(|question| serde_json::from_value::<CardRequest>(question).ok())
                            .filter(CardRequest::is_sound)
                            .map_or(CardQuestion::NotHere, |request| CardQuestion::Asked(Box::new(request))),
                    }),
                    _ => None,
                }
            }
            ("blocked", Some(work_began_at_unix_ms)) => {
                Some(CardWork::Blocked { running_count, work_began_at_unix_ms })
            }
            ("running", Some(work_began_at_unix_ms)) => {
                Some(CardWork::Running { running_count, work_began_at_unix_ms })
            }
            ("done", _) => Some(CardWork::Done { since_unix_ms }),
            _ => None,
        };
        let work = work.unwrap_or(CardWork::Unknown { since_unix_ms, work_began_at_unix_ms: began });
        CardState { said_at_unix_ms: said, work }
    }
}

/// What a state that a phone has opened is to it, beside the one it keeps
/// for the same workstation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardNews {
    /// It is newer, or there was none: show it and keep it.
    Newer,
    /// Both were said at the same time, so they are one state, perhaps in
    /// its other form. The phone keeps the one it has; what the later answer
    /// or push said about "away" counts.
    Same,
    /// It is older: drop it.
    Older,
    /// It says that it was said in the future, by more than clocks may
    /// differ. The phone does not show it and does not keep it, or nothing
    /// that comes later would count. It says that the clocks differ.
    ClocksDiffer,
}

impl CardNews {
    /// What a state said at `said_at_unix_ms` is at `now_unix_ms`, by the
    /// phone's clock, for a phone that keeps one said at `kept`.
    ///
    /// The kept one is looked at in the same way. When it lies that far in
    /// the future, because a clock was set back since, it does not stand in
    /// the way of any other.
    pub fn of(said_at_unix_ms: u64, kept: Option<u64>, now_unix_ms: u64) -> CardNews {
        let latest = now_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS);
        if said_at_unix_ms > latest {
            return CardNews::ClocksDiffer;
        }
        match kept.filter(|kept| *kept <= latest) {
            Some(kept) if kept > said_at_unix_ms => CardNews::Older,
            Some(kept) if kept == said_at_unix_ms => CardNews::Same,
            _ => CardNews::Newer,
        }
    }
}

/// The newest state of one workstation for one phone, as the relay hands it
/// out: in the answer to the events request, and in a push to a card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CardEntry {
    /// The sealed state, base64url: [`SEALED_CARD_FULL_LEN`] or
    /// [`SEALED_CARD_SHORT_LEN`] bytes. In the events answer and in a push
    /// for Android it is the full form.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub state: Vec<u8>,
    /// Present while the workstation is away: its connection ended, or
    /// nothing came on it for [`AWAY_AFTER_MS`]. The value is when the relay
    /// last heard from it, by the relay's clock. The relay's word, which
    /// nothing proves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub away_since_unix_ms: Option<u64>,
}

/// What a push to a card of the iPhone holds: the `content-state` of an APNs
/// push of type `liveactivity`. One card stands for every workstation of the
/// phone, so it holds the newest entry of each, [`CARD_COMPUTERS_MAX`] at
/// the most.
///
/// One of them is in the full form, the others in the short one. The full
/// one is the workstation whose event for this phone has been open longest,
/// which the relay knows from `event.send` and `event.resolved`; without
/// any open event, the one with the newest state. So the question on the
/// card changes only when the one on show is over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CardContent {
    pub computers: Vec<CardComputer>,
}

/// One workstation in a [`CardContent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CardComputer {
    /// The phone's identifier in the pairing with this workstation. It
    /// selects the key that opens the state.
    pub device_id: String,
    #[serde(flatten)]
    pub entry: CardEntry,
}

/// The value of `k` in a [`CardPush`].
pub const CARD_PUSH_KIND: &str = "card";

/// The data of a push to an Android app that is about the card and nothing
/// else. Every member is a string, because an FCM data message holds strings
/// only:
///
/// | Member | Field | Value |
/// |:--|:--|:--|
/// | `v` | – | `"1"`, as in [`crate::push::PushBody`] |
/// | `k` | – | `"card"` |
/// | `d` | `device_id` | The device the push is for: it selects the key |
/// | `l` | `state` | The sealed state, base64url. Left out when the workstation has no card for this phone any more |
/// | `a` | `away_since_unix_ms` | Since when the workstation is away, in decimal. Left out while it is connected |
///
/// It is no delivery: it has no number, nothing waits for it at the relay,
/// and one that is lost is made good by the next one or by the events
/// request. An app that doesn't know the kind handles the push as one
/// without a usable body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPush {
    pub device_id: String,
    pub entry: Option<CardEntry>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "CardPush")]
struct CardPushFields {
    /// `"1"`.
    v: String,
    /// `"card"`.
    k: String,
    /// The device the push is for.
    d: String,
    /// The sealed state, base64url.
    #[serde(default, with = "crate::encoding::b64_opt", skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    l: Option<Vec<u8>>,
    /// Since when the workstation is away, in decimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    a: Option<String>,
}

impl JsonSchema for CardPush {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        CardPushFields::schema_name()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        CardPushFields::json_schema(generator)
    }
}

impl CardPush {
    /// Reads the data of a push, written as one JSON object. An error means
    /// that the push is not about the card, or can't be read.
    pub fn from_json(text: &[u8]) -> Result<Self, ProtoError> {
        let err = ProtoError::PushBody;
        let fields: CardPushFields = serde_json::from_slice(text).map_err(|_| err("not a push about the card"))?;
        if fields.v != crate::push::PUSH_BODY_VERSION || fields.k != CARD_PUSH_KIND {
            return Err(err("not a push about the card"));
        }
        if !is_valid_id(&fields.d) {
            return Err(err("d is not an identifier"));
        }
        let away = fields.a.map(|text| crate::phone::parse_timestamp(&text).ok_or(err("a is not a time")));
        let away_since_unix_ms = away.transpose()?;
        let entry = match fields.l {
            Some(state) => Some(CardEntry { state, away_since_unix_ms }),
            None if away_since_unix_ms.is_some() => return Err(err("a without l")),
            None => None,
        };
        Ok(CardPush { device_id: fields.d, entry })
    }

    /// The data of the push as compact JSON text. An FCM message holds the
    /// same members as a map.
    pub fn to_json(&self) -> String {
        let fields = CardPushFields {
            v: crate::push::PUSH_BODY_VERSION.to_owned(),
            k: CARD_PUSH_KIND.to_owned(),
            d: self.device_id.clone(),
            l: self.entry.as_ref().map(|entry| entry.state.clone()),
            a: self.entry.as_ref().and_then(|entry| entry.away_since_unix_ms).map(|at| at.to_string()),
        };
        serde_json::to_string(&fields).expect("a push about the card serialises")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(json: serde_json::Value) -> CardWork {
        serde_json::from_value::<CardState>(json).unwrap().work
    }

    fn unknown(since_unix_ms: u64) -> CardWork {
        CardWork::Unknown { since_unix_ms, work_began_at_unix_ms: None }
    }

    #[test]
    fn every_state_is_written_and_read_back() {
        let began = 1_000;
        for (work, text) in [
            (
                CardWork::WaitingForYou {
                    pending_count: 2,
                    first_expires_at_unix_ms: 9_000,
                    running_count: 3,
                    work_began_at_unix_ms: began,
                    question: CardQuestion::NotHere,
                },
                r#"{"said_at_unix_ms":5000,"status":"waiting_for_you","pending_count":2,"first_expires_at_unix_ms":9000,"running_count":3,"work_began_at_unix_ms":1000,"question":"not_here"}"#,
            ),
            (
                CardWork::Blocked { running_count: 1, work_began_at_unix_ms: began },
                r#"{"said_at_unix_ms":5000,"status":"blocked","running_count":1,"work_began_at_unix_ms":1000}"#,
            ),
            (
                CardWork::Running { running_count: 1, work_began_at_unix_ms: began },
                r#"{"said_at_unix_ms":5000,"status":"running","running_count":1,"work_began_at_unix_ms":1000}"#,
            ),
            (unknown(4_000), r#"{"said_at_unix_ms":5000,"status":"unknown","since_unix_ms":4000}"#),
            (
                CardWork::Done { since_unix_ms: 4_000 },
                r#"{"said_at_unix_ms":5000,"status":"done","since_unix_ms":4000}"#,
            ),
        ] {
            let state = CardState { said_at_unix_ms: 5_000, work };
            assert_eq!(serde_json::to_string(&state).unwrap(), text);
            assert_eq!(serde_json::from_str::<CardState>(text).unwrap(), state);
        }
    }

    #[test]
    fn what_makes_no_sense_says_nothing() {
        let said = 5_000;
        for json in [
            serde_json::json!({"said_at_unix_ms": said, "status": "on_a_break", "running_count": 1}),
            serde_json::json!({"said_at_unix_ms": said}),
            serde_json::json!({"said_at_unix_ms": said, "status": "running", "running_count": 1}),
            serde_json::json!({"said_at_unix_ms": said, "status": "blocked"}),
        ] {
            assert_eq!(read(json.clone()), unknown(said), "{json}");
        }
        // A request without a number or without an end can't be shown.
        for (pending, first) in [(Some(0), Some(9_000)), (None, Some(9_000)), (Some(1), None)] {
            let json = serde_json::json!({
                "said_at_unix_ms": said, "status": "waiting_for_you", "work_began_at_unix_ms": 1_000,
                "pending_count": pending, "first_expires_at_unix_ms": first,
            });
            let work = CardWork::Unknown { since_unix_ms: said, work_began_at_unix_ms: Some(1_000) };
            assert_eq!(read(json.clone()), work, "{json}");
        }
        // Nobody knows anything about a time to come.
        let json = serde_json::json!({"said_at_unix_ms": said, "status": "done", "since_unix_ms": 6_000});
        assert_eq!(read(json), CardWork::Done { since_unix_ms: said });
        // An agent that works is at least one.
        let json = serde_json::json!({
            "said_at_unix_ms": said, "status": "running", "running_count": 0, "work_began_at_unix_ms": 1_000,
        });
        assert_eq!(read(json), CardWork::Running { running_count: 1, work_began_at_unix_ms: 1_000 });
        // Without its own time a state has no place among the others.
        assert!(serde_json::from_str::<CardState>(r#"{"status":"done"}"#).is_err());
    }

    #[test]
    fn a_push_about_the_card_has_one_form() {
        let entry = |away_since_unix_ms| CardEntry { state: vec![7; 3], away_since_unix_ms };
        for (entry, text) in [
            (Some(entry(None)), r#"{"v":"1","k":"card","d":"dev_1","l":"BwcH"}"#),
            (Some(entry(Some(5))), r#"{"v":"1","k":"card","d":"dev_1","l":"BwcH","a":"5"}"#),
            (None, r#"{"v":"1","k":"card","d":"dev_1"}"#),
        ] {
            let push = CardPush { device_id: "dev_1".into(), entry };
            assert_eq!(push.to_json(), text);
            assert_eq!(CardPush::from_json(text.as_bytes()).unwrap(), push);
            // A reader of deliveries takes it for a push without a body.
            assert!(crate::push::PushBody::from_json(text.as_bytes()).is_err());
        }
        for bad in [
            r#"{"v":"2","k":"card","d":"dev_1"}"#,
            r#"{"v":"1","k":"alert","d":"dev_1"}"#,
            r#"{"v":"1","k":"card","d":"dev/1"}"#,
            r#"{"v":"1","k":"card"}"#,
            r#"{"v":"1","k":"card","d":"dev_1","a":"5"}"#,
            r#"{"v":"1","k":"card","d":"dev_1","l":"BwcH","a":"soon"}"#,
            r#"{"v":"1","k":"card","d":"dev_1","l":"?"}"#,
        ] {
            assert!(CardPush::from_json(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// The JSON of a command that waits, as a phone gets it.
    fn event(change: impl FnOnce(&mut Event)) -> Event {
        let action = crate::event::Action {
            tool: "Bash".into(),
            command: Some("pnpm add zod@4".into()),
            args: Some(JsonText::from_value(&serde_json::json!({"command": "pnpm add zod@4"})).unwrap()),
            cwd: Some("/work/shop".into()),
            risk_level: RiskLevel::Medium,
            risk_reasons: vec!["package_install".into()],
            redacted: false,
        };
        let mut event: Event = serde_json::from_value(serde_json::json!({
            "schema_version": "1.0", "event_id": "evt_01JGXXXXXXXXXXXXXXXXXXXXXX", "event_type": "APPROVAL_REQUEST",
            "workstation": {"id": "wks_1", "label": "Mac"},
            "agent": {"adapter": "A1", "harness": "claude-code", "session_id": "s"},
            "integrity": {"action_sha256": hex::encode(action.digest()), "issued_at_unix_ms": 1, "expires_at_unix_ms": 9_000},
        }))
        .unwrap();
        event.action = Some(action);
        change(&mut event);
        event
    }

    fn waiting(event: &Event) -> CardState {
        let work = CardWork::WaitingForYou {
            pending_count: 1,
            first_expires_at_unix_ms: 9_000,
            running_count: 1,
            work_began_at_unix_ms: 1_000,
            question: CardQuestion::Asked(Box::new(CardRequest::of(event))),
        };
        CardState { said_at_unix_ms: 5_000, work }
    }

    fn request(text: &str) -> Option<CardRequest> {
        match serde_json::from_str::<CardState>(text).unwrap().work {
            CardWork::WaitingForYou { question: CardQuestion::Asked(request), .. } => Some(*request),
            CardWork::WaitingForYou { question: CardQuestion::NotHere, .. } => None,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_question_that_fits_is_there_whole_and_makes_the_same_decision() {
        let event = event(|_| {});
        let state = waiting(&event);
        assert_eq!(serde_json::from_str::<CardState>(&state.full_text()).unwrap(), state);
        let request = request(&state.full_text()).unwrap();
        assert_eq!(request.event_id, event.event_id);
        assert_eq!(request.action_sha256, event.integrity.action_sha256);
        let action = event.action.as_ref().unwrap();
        assert_eq!(
            request.text,
            CardText::Whole {
                command: action.command.clone(),
                args: action.args.clone(),
                cwd: action.cwd.clone(),
                risk_reasons: action.risk_reasons.clone(),
            }
        );
        // The short form of the same state never holds it.
        assert!(state.short_text().contains(r#""question":"not_here""#));
        assert_eq!(serde_json::from_str::<CardState>(&state.short_text()).unwrap(), state.short());
    }

    /// Two agents on one computer can ask the same in two folders with the
    /// same name, and one that asks nobody else is another matter than one
    /// that does.
    #[test]
    fn a_question_says_where_it_comes_from_and_that_nobody_else_is_asked() {
        let event = event(|event| {
            let agent = event.agent.as_mut().unwrap();
            agent.repo_name = Some("shop".into());
            agent.worktree = Some("fix/checkout".into());
            agent.bypass_mode = true;
        });
        let question =
            serde_json::from_str::<serde_json::Value>(&waiting(&event).full_text()).unwrap()["question"].take();
        assert_eq!(question["text"], "whole");
        assert_eq!(question["repo_name"], "shop");
        assert_eq!(question["worktree"], "fix/checkout");
        assert_eq!(question["bypass_mode"], true);
    }

    #[test]
    fn a_state_counts_by_its_time_as_far_as_clocks_can_agree() {
        const NOW: u64 = 1_800_000_000_000;
        const LATEST: u64 = NOW + MAX_CLOCK_SKEW_MS;
        let news = |said: u64, kept: Option<u64>| CardNews::of(said, kept, NOW);
        assert_eq!(news(1, None), CardNews::Newer);
        assert_eq!(news(LATEST, None), CardNews::Newer);
        assert_eq!(news(LATEST + 1, None), CardNews::ClocksDiffer);
        assert_eq!(news(u64::MAX, Some(u64::MAX)), CardNews::ClocksDiffer);
        assert_eq!(news(5, Some(4)), CardNews::Newer);
        assert_eq!(news(5, Some(5)), CardNews::Same);
        assert_eq!(news(5, Some(6)), CardNews::Older);
        assert_eq!(news(5, Some(LATEST)), CardNews::Older);
        // The clock that made the kept one was wrong, and was set back.
        assert_eq!(news(5, Some(LATEST + 1)), CardNews::Newer);
        assert_eq!(CardNews::of(u64::MAX, Some(1), u64::MAX), CardNews::Newer);
    }

    #[test]
    fn a_question_that_does_not_fit_says_so_and_is_never_cut() {
        let with_command = |command: String| {
            event(|event| {
                let action = event.action.as_mut().unwrap();
                action.args = Some(JsonText::from_value(&serde_json::json!({"command": &command})).unwrap());
                action.command = Some(command);
                event.integrity.action_sha256 = Some(action.digest());
            })
        };
        let (mut last, mut seen) = (0, Vec::new());
        for len in 1..2_000 {
            let command = "x".repeat(len);
            let text = waiting(&with_command(command.clone())).full_text();
            assert!(text.len() + 2 <= CARD_FULL_PLAINTEXT_LEN);
            let (step, name) = match request(&text).unwrap().text {
                CardText::Whole { command: Some(there), .. } => (0, (there == command).then_some("whole")),
                CardText::Command { command: there } => (1, (there == command).then_some("command")),
                CardText::NotHere => (2, Some("not_here")),
                other => panic!("{other:?}"),
            };
            assert!(step >= last, "a longer command says more than a shorter one");
            if step > last || seen.is_empty() {
                seen.push((name.expect("never cut"), len));
            }
            last = step;
        }
        assert_eq!(seen.iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["whole", "command", "not_here"]);
        assert!(seen[1].1 > 300, "what a notification can show fits: {seen:?}");
        // Not even the rest of the question fits.
        let huge = event(|event| event.agent.as_mut().unwrap().harness = "h".repeat(CARD_FULL_PLAINTEXT_LEN));
        assert_eq!(request(&waiting(&huge).full_text()), None);
    }

    #[test]
    fn a_text_is_whole_only_when_nothing_else_is_to_be_decided_by() {
        let text = |event: Event| CardRequest::of(&event).text;
        let command = CardText::Command { command: "pnpm add zod@4".into() };
        assert_eq!(text(event(|event| event.redacted = true)), command);
        assert_eq!(text(event(|event| event.action.as_mut().unwrap().redacted = true)), command);
        assert_eq!(text(event(|event| event.integrity.action_sha256 = Some([1; 32]))), command);
        let diff = serde_json::json!({"files_changed": 1, "insertions": 1, "deletions": 0, "paths": ["a"]});
        assert_eq!(text(event(|event| event.diff_summary = serde_json::from_value(diff).unwrap())), command);
        // A change of a file names the file.
        let edit = |args: serde_json::Value| {
            event(|event| {
                let action = event.action.as_mut().unwrap();
                action.command = None;
                action.redacted = true;
                action.args = Some(JsonText::from_value(&args).unwrap());
            })
        };
        let path = CardText::Path { path: "/work/shop/a.ts".into() };
        assert_eq!(text(edit(serde_json::json!({"file_path": "/work/shop/a.ts", "old_string": "a"}))), path);
        for none in [
            serde_json::json!({"url": "https://example.org"}),
            serde_json::json!({"path": "a", "file_path": "b"}),
            serde_json::json!({"path": 3}),
            serde_json::json!(["path"]),
        ] {
            assert_eq!(text(edit(none.clone())), CardText::NotHere, "{none}");
        }
        assert_eq!(text(event(|event| event.action = None)), CardText::NotHere);
    }

    #[test]
    fn a_question_that_makes_no_sense_is_not_here() {
        let good = serde_json::to_value(waiting(&event(|_| {}))).unwrap();
        assert!(request(&good.to_string()).is_some());
        for (name, change) in [
            ("event_id", serde_json::json!("a/b")),
            ("event_id", serde_json::json!(null)),
            ("text", serde_json::json!("most_of_it")),
            ("expires_at_unix_ms", serde_json::json!(null)),
            // One action beside the digest of another.
            ("command", serde_json::json!("pnpm add zod@3")),
            ("tool", serde_json::json!("Shell")),
            ("tool", serde_json::json!(null)),
            ("cwd", serde_json::json!("/work/other")),
            ("args", serde_json::json!("{}")),
            ("action_sha256", serde_json::json!("00".repeat(32))),
            ("action_sha256", serde_json::json!(null)),
        ] {
            let mut bad = good.clone();
            bad["question"][name] = change.clone();
            assert_eq!(request(&bad.to_string()), None, "{name}: {change}");
        }
        for question in [serde_json::json!("later"), serde_json::json!(null), serde_json::json!(7)] {
            let mut bad = good.clone();
            bad["question"] = question.clone();
            assert_eq!(request(&bad.to_string()), None, "{question}");
        }
    }

    #[test]
    fn a_push_has_room_for_one_full_form_and_four_short_ones() {
        // Every device identifier has the same length.
        let device_id = crate::ids::device_id_for_key(&[7; 32]);
        let computer = |len: usize| CardComputer {
            device_id: device_id.clone(),
            entry: CardEntry { state: vec![0xff; len], away_since_unix_ms: Some(9_999_999_999_999) },
        };
        let content = |full: usize, short: usize| {
            let mut computers = vec![computer(SEALED_CARD_FULL_LEN); full];
            computers.extend(vec![computer(SEALED_CARD_SHORT_LEN); short]);
            serde_json::to_string(&CardContent { computers }).unwrap().len()
        };
        let room = crate::push::APNS_PAYLOAD_MAX_BYTES - crate::push::PUSH_APS_MAX_BYTES;
        assert_eq!(content(1, CARD_COMPUTERS_MAX - 1), 3754);
        assert!(content(1, CARD_COMPUTERS_MAX - 1) <= room);
        assert_eq!(content(2, CARD_COMPUTERS_MAX - 2), 4948);
        assert!(content(2, CARD_COMPUTERS_MAX - 2) > room);
        let push = CardPush { device_id: device_id.clone(), entry: Some(computer(SEALED_CARD_FULL_LEN).entry) };
        assert!(push.to_json().len() <= crate::push::FCM_DATA_MAX_BYTES);
    }

    #[test]
    fn the_longest_state_without_a_question_fits_in_the_short_form() {
        let state = CardState {
            said_at_unix_ms: u64::MAX,
            work: CardWork::WaitingForYou {
                pending_count: u32::MAX,
                first_expires_at_unix_ms: u64::MAX,
                running_count: u32::MAX,
                work_began_at_unix_ms: u64::MAX,
                question: CardQuestion::NotHere,
            },
        };
        assert!(state.short_text().len() + 2 <= CARD_SHORT_PLAINTEXT_LEN, "{}", state.short_text().len());
    }
}
