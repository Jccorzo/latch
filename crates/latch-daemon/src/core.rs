//! The life of an event, as plain code: no sockets, no files, no clock.
//!
//! An event is registered when it is about to be sent to the phones. It then
//! ends in exactly one of these ways, whichever comes first:
//!
//! - a paired phone sends a decision that passes every check
//!   ([`Core::decide`]);
//! - a paired phone stops the event's session ([`Core::stop_session`]);
//! - the user decides on the workstation ([`Core::resolve_local`]);
//! - its time runs out ([`Core::expire`]);
//! - the caller that raised it takes it back ([`Core::take_back`]);
//! - it can no longer be answered: the relay did not take it, every device
//!   it was sent to was revoked, or the daemon stops ([`Core::withdraw`],
//!   [`Core::drop_device`], [`Core::shutdown`]).
//!
//! Each of these removes the event and returns a [`Resolution`], so an event
//! is answered at most once. Whoever calls passes the current time in.
//!
//! # The bypass-mode rule
//!
//! `ask` normally means "Latch has no decision; the harness asks the user
//! with its own prompt". A harness that runs with its permission prompts
//! turned off has no prompt: there, `ask` means the call runs without anyone
//! being asked. So when policy says an action needs a person, the session is
//! in bypass mode, and Latch cannot get an answer (nobody answered in time,
//! no phone is paired, the relay is unreachable, the quota is used up, the
//! phone is switched off with `away off`), the answer is `deny`, never `ask`.
//! [`no_decision`] is the one place that applies this rule.

use std::collections::{BTreeMap, HashSet, VecDeque};

use latch_crypto::decision::DecisionError;
use latch_policy::{Context, TimeoutAction};
use latch_proto::card::{CardQuestion, CardRequest};
use latch_proto::decision::{Decision, DecisionKind, DecisionRef, PatternGrant, SignedDecision};
use latch_proto::event::{Event, EventType, RiskLevel};
use latch_proto::local::{ActionInput, DecidedBy, GateOutcome, PendingSummary, Verdict};
use latch_proto::phone::{DecisionOutcome, EndedBy, RefusalReason, WorkstationMessage};
use serde_json::Value;

use crate::runs::Waiting;
use crate::stops::SessionName;

/// What the agent is told when the user stops its run from the phone.
pub(crate) const KILL_TEXT: &str = "The user stopped this run from their phone.";
/// What the agent is told when the user pauses its run from the phone.
const PAUSE_TEXT: &str = "The user paused this run from their phone.";

/// Most events that may wait for a decision at the same time.
pub const MAX_PENDING: usize = 256;
/// How many decided events are remembered, to tell a late second decision
/// from a decision for an event that never existed.
const REMEMBER_DECIDED: usize = 2048;

/// The text of an action's arguments that the digest covers: the arguments
/// the hook sent, written once, compactly. The daemon writes this text and
/// nobody else has to write the same bytes: the phone copies the digest and
/// never computes it.
pub fn args_text(args: &Value) -> String {
    args.to_string()
}

/// The digest that binds a decision to an action: over the tool, the command,
/// the text of the arguments and the working directory, as the hook sent
/// them.
pub fn action_digest(action: &ActionInput) -> [u8; 32] {
    let args = action.args.as_ref().map(args_text);
    latch_proto::event::action_digest(
        &action.tool,
        action.command.as_deref(),
        args.as_deref().map(str::as_bytes),
        action.cwd.as_deref(),
    )
}

/// The answer when Latch has no decision of its own. See the module
/// documentation for the bypass-mode rule.
///
/// `why` completes the sentence "Latch could not get an answer: ...". It is
/// shown to the agent only when the answer is `deny`. A timeout carries no
/// reason, so that the hook uses its own wording for it.
pub fn no_decision(cause: DecidedBy, bypass_mode: bool, event_id: Option<String>, why: &str) -> GateOutcome {
    if !bypass_mode {
        return GateOutcome { event_id, ..GateOutcome::new(Verdict::Ask, cause) };
    }
    let reason = (cause != DecidedBy::Timeout).then(|| {
        format!(
            "this action needs approval, and Latch could not get an answer: {why}. The session runs without \
             permission prompts, so the action was not run"
        )
    });
    GateOutcome { reason, event_id, ..GateOutcome::new(Verdict::Deny, cause) }
}

/// The answer when an event's time runs out.
pub fn timeout_outcome(on_timeout: OnTimeout, bypass_mode: bool, event_id: Option<String>) -> GateOutcome {
    match on_timeout {
        OnTimeout::Approval(TimeoutAction::Deny) => {
            GateOutcome { event_id, ..GateOutcome::new(Verdict::Deny, DecidedBy::Timeout) }
        }
        OnTimeout::Approval(TimeoutAction::FallbackLocal) | OnTimeout::CallerLimit => {
            no_decision(DecidedBy::Timeout, bypass_mode, event_id, "nobody answered in time")
        }
    }
}

/// What happens when an event's time runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnTimeout {
    /// The caller could not wait longer: hand the decision back to the
    /// harness.
    CallerLimit,
    /// The user's approval timeout passed: do what the configuration says.
    Approval(TimeoutAction),
}

/// The secret a caller chose for one request, so that it can take the
/// request back later. It is never printed: `Debug` shows no part of it.
#[derive(Clone, PartialEq, Eq)]
pub struct WithdrawKey(String);

impl WithdrawKey {
    /// Wraps a key the caller sent. `None` when it does not have the form
    /// of a key ([`latch_proto::local::is_valid_withdraw_key`]).
    pub fn new(key: &str) -> Option<WithdrawKey> {
        latch_proto::local::is_valid_withdraw_key(key).then(|| WithdrawKey(key.to_owned()))
    }

    /// Whether `other` is the same key. Every byte of both is looked at
    /// whatever the result, so the time taken does not tell how many
    /// characters of a guess were right.
    pub fn matches(&self, other: &WithdrawKey) -> bool {
        let (ours, theirs) = (self.0.as_bytes(), other.0.as_bytes());
        let mut difference = ours.len() ^ theirs.len();
        for at in 0..ours.len().max(theirs.len()) {
            let ours = ours.get(at).copied().unwrap_or(0);
            let theirs = theirs.get(at).copied().unwrap_or(0);
            difference |= usize::from(std::hint::black_box(ours ^ theirs));
        }
        std::hint::black_box(difference) == 0
    }
}

impl std::fmt::Debug for WithdrawKey {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("WithdrawKey(hidden)")
    }
}

/// Who raised an event: what a caller has to show to take it back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Raiser {
    /// The local connection the request came in on. `None` for an event
    /// that no local caller raised.
    pub connection: Option<u64>,
    /// The key the caller sent with the request, if it sent one.
    pub withdraw_key: Option<WithdrawKey>,
}

/// An event that waits for a decision.
#[derive(Debug, Clone)]
pub struct Pending {
    /// The event as it was sent: the shown action and the digest of the real
    /// one.
    pub event: Event,
    /// The action the hook waits to run, exactly as it was received. `None`
    /// for notices.
    pub held_action: Option<ActionInput>,
    /// The devices the event was sealed for.
    pub devices: Vec<String>,
    /// Where the action comes from. A pattern grant is stored for this
    /// session or repository.
    pub context: Context,
    /// A hook is waiting for the answer.
    pub has_waiter: bool,
    /// What to do when the event expires.
    pub on_timeout: OnTimeout,
    /// Who raised the event. Only that caller can take it back.
    pub raiser: Raiser,
}

impl Pending {
    fn bypass(&self) -> bool {
        self.context.bypass_mode
    }

    fn expires_at(&self) -> u64 {
        self.event.integrity.expires_at_unix_ms
    }
}

/// How an event ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ending {
    /// A phone decided.
    Decision {
        /// The device that decided.
        device_id: String,
        /// Its decision.
        about: DecisionRef,
    },
    /// A phone stopped the event's session.
    Stopped {
        /// The device that sent the command.
        device_id: String,
    },
    /// The user decided on the workstation.
    Local,
    /// Time ran out.
    Expired,
    /// The event could not be answered any more.
    Withdrawn,
}

/// What the phone asked for a whole session when it answered a notice that
/// nobody waits on. The session's next request for a decision carries it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    /// The session.
    pub session: SessionName,
    /// The device that decided.
    pub device_id: String,
    /// The run should stop, not only one action.
    pub stop_run: bool,
    /// Text for the agent.
    pub reason: Option<String>,
}

/// The one answer to an event.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    /// The event.
    pub event_id: String,
    /// The answer for the hook.
    pub outcome: GateOutcome,
    /// How the event ended.
    pub ending: Ending,
    /// A hook was waiting for this answer.
    pub had_waiter: bool,
    /// The devices the event was sealed for and that are still paired.
    /// Each is told how the event ended.
    pub devices: Vec<String>,
    /// A temporary allow rule to store, with the context it belongs to
    /// and the risk of the action it was given for: it never covers more.
    pub grant: Option<(PatternGrant, Context, RiskLevel)>,
    /// Something to do at the session's next request.
    pub directive: Option<Directive>,
    /// The session whose run the decision stopped (`KILL`). What was allowed
    /// for it before ends.
    pub stops: Option<SessionName>,
}

/// What a stop command found waiting ([`Core::stop_session`]).
#[derive(Debug, Default)]
pub struct Stopped {
    /// The session's events, all ended by the stop.
    pub ended: Vec<Resolution>,
    /// Whether a request of the agent was among them, and got the stop as
    /// its answer. If so: whether the harness lets Latch end the run.
    pub given: Option<bool>,
}

/// Whether a phone's stop can still be on its way that the relay took
/// before the decision that is looked at now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stops {
    /// Everything the relay announced after the login was read.
    AllRead,
    /// The relay did not send everything it announced, and the workstation
    /// has stopped waiting for the rest.
    MayBeMissing,
}

/// Why a decision was not applied. The event stays pending.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No such event is waiting, and none with this identifier was decided
    /// recently.
    #[error("no such event is pending")]
    UnknownEvent,
    /// The event already has its answer. The first valid decision won.
    #[error("the event was already decided")]
    AlreadyDecided,
    /// The decision comes from a device the event was not sent to.
    #[error("the event was not sent to this device")]
    NotAddressed,
    /// The decision failed a check.
    #[error("{0}")]
    Check(#[from] DecisionError),
    /// The action the hook holds is not the one the decision approves.
    #[error("the action held for release is not the one that was approved")]
    HeldActionChanged,
    /// The decision lets the action run, and the relay did not bring
    /// everything it announced after the login: a stop that is newer than
    /// the decision may be missing.
    #[error("the relay did not send all it announced")]
    BacklogUnfinished,
}

impl Refusal {
    /// The reason to tell the phone, when the decision failed a check. A
    /// decision for an event that is no longer waiting has no reason: the
    /// phone is told it came too late ([`Refusal::result`]). One for an
    /// event that was never sent to the device gets no answer at all: it is
    /// not this device's business.
    pub fn reason(&self) -> Option<RefusalReason> {
        match self {
            Refusal::Check(error) => Some(error.reason()),
            Refusal::HeldActionChanged => Some(RefusalReason::ActionChanged),
            Refusal::BacklogUnfinished => Some(RefusalReason::BacklogUnfinished),
            Refusal::UnknownEvent | Refusal::AlreadyDecided | Refusal::NotAddressed => None,
        }
    }

    /// What to tell the device that sent the decision, when there is
    /// something to tell.
    ///
    /// A decision that failed a check is `refused` and the event still
    /// waits. A decision for an event that is not waiting is `too_late`,
    /// and the event is over for this device; who ended it is not said,
    /// because the workstation does not keep that (the device was told when
    /// the event ended, if it was one of the event's devices).
    pub fn result(&self, decision: &Decision) -> Option<WorkstationMessage> {
        let event_id = decision.event_id.clone();
        let about = Some(DecisionRef::from(decision));
        match self {
            Refusal::Check(_) | Refusal::HeldActionChanged | Refusal::BacklogUnfinished => {
                Some(WorkstationMessage::DecisionResult {
                    event_id,
                    outcome: DecisionOutcome::Refused,
                    reason: self.reason(),
                    event_over: false,
                    decided_by: None,
                    about,
                })
            }
            Refusal::UnknownEvent | Refusal::AlreadyDecided => Some(WorkstationMessage::DecisionResult {
                event_id,
                outcome: DecisionOutcome::TooLate,
                reason: None,
                event_over: true,
                decided_by: None,
                about,
            }),
            Refusal::NotAddressed => None,
        }
    }
}

impl Resolution {
    /// How the event ended, as one of its devices is told it.
    ///
    /// Every device of the event gets a result, so that each can clear the
    /// event and say who decided. The device whose decision ended the event
    /// is told that its decision was accepted; the others, that the event
    /// is resolved. There is one exception to "accepted": a decision that
    /// edited the arguments, where a rule on the workstation then denied
    /// the edited action. That device is told `refused`, with the reason,
    /// and that the event is over.
    pub fn result_for(&self, device_id: &str) -> WorkstationMessage {
        let by_policy = self.outcome.decided_by == DecidedBy::Policy;
        let (outcome, reason, decided_by) = match &self.ending {
            Ending::Decision { device_id: decider, .. } if decider == device_id && by_policy => {
                (DecisionOutcome::Refused, Some(RefusalReason::DeniedByPolicy), EndedBy::Policy)
            }
            Ending::Decision { device_id: decider, .. } if decider == device_id => {
                (DecisionOutcome::Accepted, None, EndedBy::ThisDevice)
            }
            Ending::Decision { .. } if by_policy => (DecisionOutcome::Resolved, None, EndedBy::Policy),
            Ending::Decision { .. } => (DecisionOutcome::Resolved, None, EndedBy::OtherDevice),
            Ending::Stopped { device_id: by } if by == device_id => {
                (DecisionOutcome::Resolved, None, EndedBy::ThisDevice)
            }
            Ending::Stopped { .. } => (DecisionOutcome::Resolved, None, EndedBy::OtherDevice),
            Ending::Local => (DecisionOutcome::Resolved, None, EndedBy::Workstation),
            Ending::Expired => (DecisionOutcome::Resolved, None, EndedBy::Timeout),
            Ending::Withdrawn => (DecisionOutcome::Resolved, None, EndedBy::Withdrawn),
        };
        let about = match &self.ending {
            Ending::Decision { device_id: decider, about } if decider == device_id => Some(about.clone()),
            _ => None,
        };
        WorkstationMessage::DecisionResult {
            event_id: self.event_id.clone(),
            outcome,
            reason,
            event_over: true,
            decided_by: Some(decided_by),
            about,
        }
    }
}

/// Why a local `resolve` was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalRefusal {
    /// No such event is pending.
    NotFound,
    /// The event is past its time.
    Expired,
}

/// Why a `withdraw` was not applied. Nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeBackRefusal {
    /// The request named neither an event nor a key.
    Unnamed,
    /// No such event is waiting, or no waiting event was raised with the
    /// key.
    NotFound,
    /// The event waits, and the caller is not the one that raised it: it is
    /// on another connection and did not give the event's key.
    NotAllowed,
}

/// Every event that waits for a decision.
#[derive(Debug, Default)]
pub struct Core {
    pending: BTreeMap<String, Pending>,
    /// The waiting events in the order in which they came. Not by their
    /// times, nor by their identifiers, which hold a time: a clock can be set
    /// back.
    order: Vec<String>,
    decided: HashSet<String>,
    decided_order: VecDeque<String>,
}

impl Core {
    /// An empty set.
    pub fn new() -> Core {
        Core::default()
    }

    /// How many events are waiting.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether no event is waiting.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Whether this event is waiting.
    pub fn is_pending(&self, event_id: &str) -> bool {
        self.pending.contains_key(event_id)
    }

    /// The waiting event, if any.
    pub fn get(&self, event_id: &str) -> Option<&Pending> {
        self.pending.get(event_id)
    }

    /// Starts waiting for a decision on an event. Returns false, and stores
    /// nothing, when too many events are waiting already or the identifier
    /// is in use.
    pub fn register(&mut self, pending: Pending) -> bool {
        let id = &pending.event.event_id;
        if self.pending.len() >= MAX_PENDING || self.pending.contains_key(id) || self.decided.contains(id) {
            return false;
        }
        self.order.push(id.clone());
        self.pending.insert(id.clone(), pending);
        true
    }

    /// The events that hold a hook, in the order in which they came.
    fn held(&self) -> impl Iterator<Item = &Pending> {
        self.order.iter().filter_map(|id| self.pending.get(id)).filter(|pending| pending.has_waiter)
    }

    fn finish(&mut self, event_id: &str) -> Option<Pending> {
        let pending = self.pending.remove(event_id)?;
        self.order.retain(|id| id != event_id);
        if self.decided_order.len() >= REMEMBER_DECIDED {
            if let Some(oldest) = self.decided_order.pop_front() {
                self.decided.remove(&oldest);
            }
        }
        self.decided.insert(event_id.to_owned());
        self.decided_order.push_back(event_id.to_owned());
        Some(pending)
    }

    fn end(pending: &Pending, outcome: GateOutcome, ending: Ending) -> Resolution {
        Resolution {
            event_id: pending.event.event_id.clone(),
            outcome,
            ending,
            had_waiter: pending.has_waiter,
            devices: pending.devices.clone(),
            grant: None,
            directive: None,
            stops: None,
        }
    }

    /// Applies a decision that a device sent.
    ///
    /// `device_id` is the device whose session opened the envelope, and
    /// `decision_key` is that device's stored key. The event is found by the
    /// identifier inside the signed decision; the one on the relay's frame is
    /// not trusted.
    ///
    /// `edited_action_denied` is asked only for an `EDIT_ARGS` decision: it
    /// gets the action with the edited arguments and returns the reason when
    /// a deny rule blocks it.
    ///
    /// While `stops` may be missing, a decision that lets the action run is
    /// refused, after every other check. One that lets nothing run counts:
    /// "no" and "stop" are right whatever is missing.
    ///
    /// On refusal nothing changes: the event keeps waiting, and a later valid
    /// decision can still answer it.
    pub fn decide(
        &mut self,
        device_id: &str,
        decision_key: &[u8],
        signed: &SignedDecision,
        now_unix_ms: u64,
        stops: Stops,
        edited_action_denied: impl FnOnce(&ActionInput) -> Option<String>,
    ) -> Result<Resolution, Refusal> {
        let decision = &signed.decision;
        let event_id = decision.event_id.as_str();
        let Some(pending) = self.pending.get(event_id) else {
            return Err(if self.decided.contains(event_id) { Refusal::AlreadyDecided } else { Refusal::UnknownEvent });
        };
        if !pending.devices.iter().any(|d| d == device_id) {
            return Err(Refusal::NotAddressed);
        }
        latch_crypto::decision::check(&pending.event, signed, device_id, decision_key, now_unix_ms)?;
        // The check above compares the decision with the event. This one
        // compares it with what will actually run, at the moment of release.
        if decision.decision.allows_action() {
            if let Some(held) = &pending.held_action {
                if decision.action_sha256 != Some(action_digest(held)) {
                    return Err(Refusal::HeldActionChanged);
                }
            }
            if stops == Stops::MayBeMissing {
                return Err(Refusal::BacklogUnfinished);
            }
        }

        let id = Some(event_id.to_owned());
        let phone = |verdict, reason: Option<String>| GateOutcome {
            reason,
            event_id: id.clone(),
            ..GateOutcome::new(verdict, DecidedBy::Phone)
        };
        // Only the fields that belong to the decision's kind are read. The
        // check above has already refused a decision that carries others.
        let mut grant = None;
        let outcome = match decision.decision {
            DecisionKind::Approve | DecisionKind::Continue => phone(Verdict::Allow, None),
            DecisionKind::ApprovePattern => {
                grant =
                    decision.pattern_grant.clone().map(|g| (g, pending.context.clone(), pending.event.risk_level()));
                phone(Verdict::Allow, None)
            }
            DecisionKind::Deny => phone(Verdict::Deny, None),
            // The agent is given the text and the line comments as one
            // text, in the form the protocol fixes.
            DecisionKind::Steer | DecisionKind::RequestChanges => phone(
                Verdict::Deny,
                decision.steer_text.as_deref().map(|text| latch_proto::decision::agent_text(text, &decision.comments)),
            ),
            DecisionKind::EditArgs => {
                // The signature was verified over the text. Only now is the
                // text parsed, to judge the edited action and to hand the
                // arguments to the adapter.
                let edited = decision
                    .edited_args
                    .as_ref()
                    .map(|text| text.to_value())
                    .ok_or(Refusal::Check(DecisionError::Incomplete))?;
                let denied = pending.held_action.as_ref().and_then(|held| {
                    let mut action = held.clone();
                    // A command line is also an argument: keep the two the
                    // same when the phone edited it.
                    if let (Some(_), Some(command)) = (&action.command, edited.get("command").and_then(Value::as_str)) {
                        action.command = Some(command.to_owned());
                    }
                    action.args = Some(edited.clone());
                    edited_action_denied(&action)
                });
                match denied {
                    Some(reason) => GateOutcome {
                        reason: Some(format!("the arguments edited on the phone are {reason}")),
                        event_id: id.clone(),
                        ..GateOutcome::new(Verdict::Deny, DecidedBy::Policy)
                    },
                    None => GateOutcome { edited_args: Some(edited), ..phone(Verdict::Allow, None) },
                }
            }
            DecisionKind::Kill => GateOutcome { stop_run: true, ..phone(Verdict::Deny, Some(KILL_TEXT.into())) },
            DecisionKind::Pause => GateOutcome { stop_run: true, ..phone(Verdict::Deny, Some(PAUSE_TEXT.into())) },
            DecisionKind::Revert => {
                phone(Verdict::Deny, Some("The user asked to undo these changes from their phone.".into()))
            }
        };
        // An event from an adapter that cannot hold its action is a notice.
        // Its APPROVE means "seen": it ends the event and releases nothing.
        let outcome = if pending.event.is_acknowledge_only() {
            no_decision(DecidedBy::Phone, pending.bypass(), id.clone(), "the phone acknowledged a notice")
        } else {
            outcome
        };
        // Nobody waits on a loop notice. What the phone asked for is kept
        // for the session's next request.
        let directive = (!pending.has_waiter && pending.event.event_type == EventType::LoopDetected)
            .then(|| match decision.decision {
                DecisionKind::Kill | DecisionKind::Pause | DecisionKind::Steer => Some(Directive {
                    session: SessionName::of(&pending.context.harness, &pending.context.session_id),
                    device_id: device_id.to_owned(),
                    stop_run: outcome.stop_run,
                    reason: outcome.reason.clone(),
                }),
                _ => None,
            })
            .flatten();
        let stops = (decision.decision == DecisionKind::Kill)
            .then(|| SessionName::of(&pending.context.harness, &pending.context.session_id));
        let ending = Ending::Decision { device_id: device_id.to_owned(), about: DecisionRef::from(decision) };
        let pending = self.finish(event_id).expect("the event was found above");
        Ok(Resolution { grant, directive, stops, ..Self::end(&pending, outcome, ending) })
    }

    /// Ends every event of a session that a phone's stop answers: each
    /// request of the agent that waits, and a loop notice, whose question
    /// is what to do with the run. A notice of an action that is not held
    /// back stays: stopping the session answers nothing about it.
    ///
    /// The caller has checked the command.
    pub fn stop_session(&mut self, session: &SessionName, device_id: &str) -> Stopped {
        let answers = |pending: &Pending| pending.has_waiter || pending.event.event_type == EventType::LoopDetected;
        let of_session = |pending: &Pending| {
            // The event holds the names as the phone was shown them.
            let agent = pending.event.agent.as_ref();
            agent.is_some_and(|a| a.harness == session.harness && a.session_id == session.session_id)
        };
        let ids: Vec<String> =
            self.pending.iter().filter(|(_, p)| answers(p) && of_session(p)).map(|(id, _)| id.clone()).collect();
        let mut stopped = Stopped::default();
        for event_id in ids {
            let Some(pending) = self.finish(&event_id) else { continue };
            if pending.has_waiter {
                let ends_run = pending.event.capabilities.can_cancel;
                stopped.given = Some(ends_run || stopped.given.unwrap_or(false));
            }
            let outcome = GateOutcome {
                reason: Some(KILL_TEXT.to_owned()),
                event_id: Some(event_id),
                stop_run: true,
                ..GateOutcome::new(Verdict::Deny, DecidedBy::Phone)
            };
            stopped.ended.push(Self::end(&pending, outcome, Ending::Stopped { device_id: device_id.to_owned() }));
        }
        stopped
    }

    /// Applies a decision made on the workstation. Without `event_id`, the
    /// oldest waiting event.
    pub fn resolve_local(
        &mut self,
        event_id: Option<&str>,
        allow: bool,
        reason: Option<String>,
        now_unix_ms: u64,
    ) -> Result<Resolution, LocalRefusal> {
        let event_id = match event_id {
            Some(id) => id.to_owned(),
            // A notice waits for nobody, so it is never "the oldest request".
            None => self
                .pending
                .iter()
                .find(|(_, pending)| pending.has_waiter)
                .map(|(id, _)| id.clone())
                .ok_or(LocalRefusal::NotFound)?,
        };
        let pending = self.pending.get(&event_id).ok_or(LocalRefusal::NotFound)?;
        if now_unix_ms > pending.expires_at() {
            return Err(LocalRefusal::Expired);
        }
        let outcome = GateOutcome {
            reason: reason.filter(|r| !r.trim().is_empty()),
            event_id: Some(event_id.clone()),
            ..GateOutcome::new(if allow { Verdict::Allow } else { Verdict::Deny }, DecidedBy::Local)
        };
        let pending = self.finish(&event_id).expect("the event was found above");
        Ok(Self::end(&pending, outcome, Ending::Local))
    }

    /// Ends an event whose time has run out. Returns `None` when the event
    /// is not waiting, or `now` is before its end.
    pub fn expire(&mut self, event_id: &str, now_unix_ms: u64) -> Option<Resolution> {
        let pending = self.pending.get(event_id)?;
        if now_unix_ms < pending.expires_at() {
            return None;
        }
        let outcome = timeout_outcome(pending.on_timeout, pending.bypass(), Some(event_id.to_owned()));
        let pending = self.finish(event_id)?;
        Some(Self::end(&pending, outcome, Ending::Expired))
    }

    /// The waiting events whose time has run out at `now`.
    pub fn overdue(&self, now_unix_ms: u64) -> Vec<String> {
        self.pending.iter().filter(|(_, p)| now_unix_ms >= p.expires_at()).map(|(id, _)| id.clone()).collect()
    }

    /// Ends an event that can no longer be answered by a phone.
    pub fn withdraw(&mut self, event_id: &str, cause: DecidedBy, why: &str) -> Option<Resolution> {
        let pending = self.finish(event_id)?;
        let outcome = no_decision(cause, pending.bypass(), Some(event_id.to_owned()), why);
        Some(Self::end(&pending, outcome, Ending::Withdrawn))
    }

    /// Ends events because the adapter that raised them took them back: the
    /// harness got its answer some other way. The answer for a hook that
    /// still waits is `ask`, also in bypass mode, because the adapter
    /// itself says the question is settled.
    ///
    /// That is why only the raiser may do it. In a session without
    /// permission prompts `ask` lets the action run, and the identifiers of
    /// waiting events are no secret: `status` lists them for every program
    /// of the user. So the caller has to be the raiser, shown in one of two
    /// ways: `connection` is the connection the request came in on, or
    /// `key` is the key that came with the request.
    ///
    /// - With `event_id`: that event, when either proof holds.
    /// - With `key` alone: every waiting event that was raised with it.
    pub fn take_back(
        &mut self,
        event_id: Option<&str>,
        key: Option<&WithdrawKey>,
        connection: u64,
    ) -> Result<Vec<Resolution>, TakeBackRefusal> {
        let ids: Vec<String> = match (event_id, key) {
            (None, None) => return Err(TakeBackRefusal::Unnamed),
            (Some(event_id), key) => {
                let pending = self.pending.get(event_id).ok_or(TakeBackRefusal::NotFound)?;
                // Both proofs are looked at, whichever holds.
                let same_connection = pending.raiser.connection == Some(connection);
                let same_key = match (&pending.raiser.withdraw_key, key) {
                    (Some(ours), Some(theirs)) => ours.matches(theirs),
                    _ => false,
                };
                if !(same_connection | same_key) {
                    return Err(TakeBackRefusal::NotAllowed);
                }
                vec![event_id.to_owned()]
            }
            (None, Some(key)) => {
                // Every waiting event is compared, so that the time taken
                // does not depend on where a match is.
                let mut found = Vec::new();
                for (id, pending) in &self.pending {
                    if pending.raiser.withdraw_key.as_ref().is_some_and(|ours| ours.matches(key)) {
                        found.push(id.clone());
                    }
                }
                if found.is_empty() {
                    return Err(TakeBackRefusal::NotFound);
                }
                found
            }
        };
        let mut ended = Vec::new();
        for event_id in ids {
            let Some(pending) = self.finish(&event_id) else { continue };
            let outcome =
                GateOutcome { event_id: Some(event_id), ..GateOutcome::new(Verdict::Ask, DecidedBy::Withdrawn) };
            ended.push(Self::end(&pending, outcome, Ending::Withdrawn));
        }
        Ok(ended)
    }

    /// Forgets a device. Events that were sent to no other device end, since
    /// nobody is left to answer them.
    pub fn drop_device(&mut self, device_id: &str) -> Vec<Resolution> {
        let mut orphaned = Vec::new();
        for (id, pending) in &mut self.pending {
            let before = pending.devices.len();
            pending.devices.retain(|d| d != device_id);
            if before > 0 && pending.devices.is_empty() {
                orphaned.push(id.clone());
            }
        }
        orphaned
            .iter()
            .filter_map(|id| self.withdraw(id, DecidedBy::Offline, "the device it was sent to is no longer paired"))
            .collect()
    }

    /// Ends every waiting event, for when the daemon stops.
    pub fn shutdown(&mut self) -> Vec<Resolution> {
        let ids: Vec<String> = self.pending.keys().cloned().collect();
        ids.iter().filter_map(|id| self.withdraw(id, DecidedBy::Offline, "the Latch daemon is stopping")).collect()
    }

    /// What waits for a phone's answer, as `device_id` is told it on its
    /// card. The question is the event that came first, so another one
    /// takes its place only when it is over. A device it was not sent to is
    /// not told what it asks. `None` when no hook waits.
    pub fn waiting(&self, device_id: &str) -> Option<Waiting> {
        let waiting = || self.held();
        let first = waiting().next()?;
        let sessions: HashSet<_> =
            waiting().map(|p| p.event.agent.as_ref().map(|agent| (&agent.harness, &agent.session_id))).collect();
        Some(Waiting {
            count: u32::try_from(waiting().count()).unwrap_or(u32::MAX),
            sessions: u32::try_from(sessions.len()).unwrap_or(u32::MAX),
            first_expires_at_unix_ms: waiting().map(Pending::expires_at).min()?,
            oldest_issued_at_unix_ms: first.event.integrity.issued_at_unix_ms,
            question: if first.devices.iter().any(|id| id == device_id) {
                CardQuestion::Asked(Box::new(CardRequest::of(&first.event)))
            } else {
                CardQuestion::NotHere
            },
        })
    }

    /// The waiting events, oldest first, for `status`. Only events a hook is
    /// waiting on are listed. The command is the shown one, with secrets
    /// already taken out.
    pub fn summaries(&self) -> Vec<PendingSummary> {
        self.held()
            .map(|p| PendingSummary {
                event_id: p.event.event_id.clone(),
                harness: p.event.agent.as_ref().map(|a| a.harness.clone()).unwrap_or_default(),
                tool: p.event.action.as_ref().map(|a| a.tool.clone()).unwrap_or_default(),
                command: p.event.action.as_ref().and_then(|a| a.command.clone()),
                risk_level: p.event.risk_level(),
                expires_at_unix_ms: p.expires_at(),
                repository: p.event.agent.as_ref().and_then(|a| a.repo_name.clone()),
                cwd: p.event.action.as_ref().and_then(|a| a.cwd.clone()),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use latch_crypto::decision::SoftwareDecisionKey;
    use latch_proto::decision::{GrantScope, UserPresence};
    use latch_proto::event::{Action, AgentInfo, Capabilities, EventType, Integrity, WorkstationRef};
    use latch_proto::json_text::JsonText;
    use serde_json::json;

    use super::*;

    const T0: u64 = 1_000_000;
    const EXPIRES: u64 = T0 + 60_000;
    /// The connection the test requests come in on.
    const RAISER: u64 = 7;

    struct Phone {
        device_id: String,
        key: SoftwareDecisionKey,
    }

    impl Phone {
        fn new(device_id: &str) -> Phone {
            Phone { device_id: device_id.to_owned(), key: SoftwareDecisionKey::generate() }
        }

        fn public(&self) -> Vec<u8> {
            self.key.public_sec1()
        }

        /// A decision as a correct phone makes it: hashes copied from the
        /// event it was shown.
        fn decision(&self, event: &Event, kind: DecisionKind, presence: UserPresence) -> Decision {
            Decision {
                event_id: event.event_id.clone(),
                workstation_id: event.workstation.id.clone(),
                device_id: self.device_id.clone(),
                decision: kind,
                steer_text: None,
                comments: Vec::new(),
                pattern_grant: None,
                edited_args: None,
                action_sha256: event.integrity.action_sha256,
                pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
                decided_at_unix_ms: T0 + 5,
                nonce: vec![7; 16],
                user_presence: presence,
            }
        }

        fn sign(&self, decision: Decision) -> SignedDecision {
            self.key.sign(decision)
        }
    }

    fn held() -> ActionInput {
        ActionInput {
            tool: "Bash".into(),
            command: Some("npm run migrate".into()),
            args: Some(json!({"command": "npm run migrate"})),
            cwd: Some("/work/app".into()),
        }
    }

    fn pending(event_id: &str, risk: RiskLevel, devices: &[&str], bypass: bool) -> Pending {
        let action = held();
        let event = Event {
            schema_version: latch_proto::SCHEMA_VERSION.into(),
            event_id: event_id.into(),
            event_type: EventType::ApprovalRequest,
            workstation: WorkstationRef { id: "wks_1".into(), label: "laptop".into() },
            agent: Some(AgentInfo {
                adapter: "claude-code-hook".into(),
                harness: "claude-code".into(),
                version: None,
                session_id: "s1".into(),
                repo_name: None,
                worktree: None,
                launched_by: None,
                bypass_mode: bypass,
                agent_id: None,
                agent_type: None,
            }),
            action: Some(Action {
                tool: action.tool.clone(),
                command: action.command.clone(),
                args: action.args.as_ref().map(|args| JsonText::new(args_text(args)).unwrap()),
                cwd: action.cwd.clone(),
                risk_level: risk,
                risk_reasons: vec![],
                redacted: false,
            }),
            diff_summary: None,
            loop_info: None,
            run_summary: None,
            suggested_grants: Vec::new(),
            capabilities: Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false },
            integrity: Integrity {
                action_sha256: Some(action_digest(&action)),
                pre_image_tree_sha256: None,
                issued_at_unix_ms: T0,
                expires_at_unix_ms: EXPIRES,
            },
            attention: None,
            redacted: false,
        };
        Pending {
            event,
            held_action: Some(action),
            devices: devices.iter().map(|d| d.to_string()).collect(),
            context: Context {
                session_id: "s1".into(),
                harness: "claude-code".into(),
                bypass_mode: bypass,
                now_unix_ms: T0,
                ..Context::default()
            },
            has_waiter: true,
            on_timeout: OnTimeout::CallerLimit,
            raiser: Raiser { connection: Some(RAISER), withdraw_key: None },
        }
    }

    fn core_with(pending: Pending) -> (Core, Event) {
        let mut core = Core::new();
        let event = pending.event.clone();
        assert!(core.register(pending));
        (core, event)
    }

    fn never_denied(_: &ActionInput) -> Option<String> {
        None
    }

    #[test]
    fn the_digest_covers_every_part_of_the_action() {
        let base = action_digest(&held());
        let mut other = held();
        other.command = Some("npm run migrate --force".into());
        assert_ne!(action_digest(&other), base);
        let mut other = held();
        other.args = Some(json!({"command": "npm run migrate", "timeout": 5}));
        assert_ne!(action_digest(&other), base);
        let mut other = held();
        other.cwd = Some("/work/other".into());
        assert_ne!(action_digest(&other), base);
        let mut other = held();
        other.tool = "Shell".into();
        assert_ne!(action_digest(&other), base);
        assert_eq!(action_digest(&held()), base);
    }

    #[test]
    fn approve_allows_and_ends_the_event() {
        let phone = Phone::new("dev_a");
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::Medium, &["dev_a"], false));
        let signed = phone.sign(phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        let done = core.decide("dev_a", &phone.public(), &signed, T0 + 10, Stops::AllRead, never_denied).unwrap();
        assert_eq!(done.event_id, "evt_1");
        assert_eq!(done.outcome.verdict, Verdict::Allow);
        assert_eq!(done.outcome.decided_by, DecidedBy::Phone);
        assert_eq!(done.outcome.reason, None);
        assert_eq!(done.outcome.event_id.as_deref(), Some("evt_1"));
        assert!(done.had_waiter);
        assert_eq!(done.grant, None);
        assert_eq!(
            done.ending,
            Ending::Decision { device_id: "dev_a".into(), about: DecisionRef::from(&signed.decision) }
        );
        assert!(core.is_empty());
    }

    #[test]
    fn a_notice_can_only_be_acknowledged_and_releases_nothing() {
        let phone = Phone::new("dev_a");
        let mut notice = pending("evt_1", RiskLevel::Medium, &["dev_a"], false);
        notice.event.capabilities.can_block = false;
        notice.has_waiter = false;
        let (mut core, event) = core_with(notice);
        assert!(event.is_acknowledge_only());
        let deny = phone.sign(phone.decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked));
        let refused = core.decide("dev_a", &phone.public(), &deny, T0 + 10, Stops::AllRead, never_denied).unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::NotAccepted));
        // It is not a request that waits for an answer on the workstation.
        assert!(core.summaries().is_empty());
        assert_eq!(core.resolve_local(None, true, None, T0 + 10).unwrap_err(), LocalRefusal::NotFound);
        let seen = phone.sign(phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        let done = core.decide("dev_a", &phone.public(), &seen, T0 + 10, Stops::AllRead, never_denied).unwrap();
        assert_ne!(done.outcome.verdict, Verdict::Allow);
        assert!(!done.had_waiter);
        assert!(core.is_empty());
    }

    #[test]
    fn line_comments_reach_the_agent_in_the_fixed_form_or_not_at_all() {
        use latch_proto::decision::{DiffSide, LineComment};
        use latch_proto::event::DiffSummary;
        let phone = Phone::new("dev_a");
        let comment = |path: &str, text: &str| LineComment {
            path: path.into(),
            side: DiffSide::New,
            line: 12,
            text: text.into(),
        };
        let with_diff = |event_id: &str| {
            let mut pending = pending(event_id, RiskLevel::Medium, &["dev_a"], false);
            pending.event.diff_summary =
                Some(DiffSummary { files_changed: 1, paths: vec!["src/db.rs".into()], ..DiffSummary::default() });
            pending
        };
        // A comment on a file the event did not list is refused whole: the
        // agent is told nothing, and the event keeps waiting.
        let (mut core, event) = core_with(with_diff("evt_1"));
        let mut steer = phone.decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked);
        steer.steer_text = Some("Use a transaction.".into());
        steer.comments = vec![comment("src/db.rs", "Open it here."), comment("src/main.rs", "Delete this file.")];
        let refused = core
            .decide("dev_a", &phone.public(), &phone.sign(steer.clone()), T0 + 10, Stops::AllRead, never_denied)
            .unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::InvalidComments));
        assert_eq!(refused.reason(), Some(RefusalReason::InvalidComments));
        assert!(core.is_pending("evt_1"));
        // A comment added after the phone signed.
        steer.comments.pop();
        let mut signed = phone.sign(steer.clone());
        signed.decision.comments.push(comment("src/db.rs", "Also drop the table."));
        let refused =
            core.decide("dev_a", &phone.public(), &signed, T0 + 10, Stops::AllRead, never_denied).unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::BadSignature));
        // As signed, the text and the comment go to the agent together.
        let done =
            core.decide("dev_a", &phone.public(), &phone.sign(steer), T0 + 10, Stops::AllRead, never_denied).unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Deny);
        assert_eq!(
            done.outcome.reason.as_deref(),
            Some(
                "Use a transaction.\n\nComments on lines of the diff (\"old\" is the file before the change, \
                 \"new\" is the file after it):\n\nsrc/db.rs:12 (new)\n    Open it here."
            )
        );
        // An approval with a comment lets nothing run.
        let (mut core, event) = core_with(with_diff("evt_2"));
        let mut approve = phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        approve.comments = vec![comment("src/db.rs", "Fine.")];
        let refused = core
            .decide("dev_a", &phone.public(), &phone.sign(approve), T0 + 10, Stops::AllRead, never_denied)
            .unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::UnexpectedField));
        assert!(core.is_pending("evt_2"));
    }

    #[test]
    fn deny_and_steer_block_and_only_steer_carries_text() {
        let phone = Phone::new("dev_a");
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::Medium, &["dev_a"], false));
        // Text on a DENY is not a field of that kind: the decision is refused.
        let mut deny = phone.decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked);
        deny.steer_text = Some("smuggled".into());
        let refused = core
            .decide("dev_a", &phone.public(), &phone.sign(deny), T0 + 10, Stops::AllRead, never_denied)
            .unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::UnexpectedField));
        assert!(core.is_pending("evt_1"));
        let deny = phone.decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked);
        let done =
            core.decide("dev_a", &phone.public(), &phone.sign(deny), T0 + 10, Stops::AllRead, never_denied).unwrap();
        assert_eq!((done.outcome.verdict, done.outcome.reason), (Verdict::Deny, None));

        let (mut core, event) = core_with(pending("evt_2", RiskLevel::Critical, &["dev_a"], false));
        // Blocking needs no biometric check, whatever the risk.
        let mut steer = phone.decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked);
        steer.steer_text = Some("Use a transaction.".into());
        let done =
            core.decide("dev_a", &phone.public(), &phone.sign(steer), T0 + 10, Stops::AllRead, never_denied).unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Deny);
        assert_eq!(done.outcome.reason.as_deref(), Some("Use a transaction."));
        assert_eq!(done.outcome.decided_by, DecidedBy::Phone);
        assert_eq!(done.outcome.reason.as_deref(), Some("Use a transaction."));
    }

    #[test]
    fn approve_with_a_pattern_allows_and_hands_back_the_grant() {
        let phone = Phone::new("dev_a");
        let grant = PatternGrant { pattern: "npm run build".into(), ttl_seconds: 900, scope: GrantScope::Session };
        let suggesting = |event_id: &str| {
            let mut pending = pending(event_id, RiskLevel::Medium, &["dev_a"], false);
            pending.event.suggested_grants = vec![grant.clone()];
            pending
        };
        let try_grant = |core: &mut Core, event: &Event, kind: DecisionKind, grant: PatternGrant| {
            let mut decision = phone.decision(event, kind, UserPresence::DeviceUnlocked);
            decision.pattern_grant = Some(grant);
            core.decide("dev_a", &phone.public(), &phone.sign(decision), T0 + 10, Stops::AllRead, never_denied)
        };
        // What the phone may not do, first. A grant it made up, and the
        // suggestion with its pattern widened, its life lengthened or its
        // scope changed: each is refused, nothing runs, nothing is stored.
        let (mut core, event) = core_with(suggesting("evt_1"));
        let invented = [
            PatternGrant { pattern: "*".into(), ..grant.clone() },
            PatternGrant { pattern: "npm run *".into(), ..grant.clone() },
            PatternGrant { pattern: "npm run".into(), ..grant.clone() },
            PatternGrant { ttl_seconds: 901, ..grant.clone() },
            PatternGrant { ttl_seconds: 28_800, ..grant.clone() },
            PatternGrant { ttl_seconds: 86_400, ..grant.clone() },
            PatternGrant { ttl_seconds: 0, ..grant.clone() },
            PatternGrant { scope: GrantScope::Repository, ..grant.clone() },
            PatternGrant { scope: GrantScope::Worktree, ..grant.clone() },
        ];
        for other in invented {
            let refused = try_grant(&mut core, &event, DecisionKind::ApprovePattern, other.clone()).unwrap_err();
            assert_eq!(refused, Refusal::Check(DecisionError::InvalidGrant), "{other:?}");
            assert_eq!(refused.reason(), Some(RefusalReason::InvalidGrant));
            assert!(core.is_pending("evt_1"));
        }
        // The suggestion as it was given.
        let done = try_grant(&mut core, &event, DecisionKind::ApprovePattern, grant.clone()).unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Allow);
        let (stored, context, origin_risk) = done.grant.unwrap();
        assert_eq!(stored, grant);
        assert_eq!(context.session_id, "s1");
        // The grant is kept with the risk of the action it came from.
        assert_eq!(origin_risk, RiskLevel::Medium);

        // A grant on a plain APPROVE is not a field of that kind.
        let (mut core, event) = core_with(suggesting("evt_2"));
        let refused = try_grant(&mut core, &event, DecisionKind::Approve, grant.clone()).unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::UnexpectedField));
        assert!(core.is_pending("evt_2"));

        // An event that suggests nothing takes no grant at all.
        let (mut core, event) = core_with(pending("evt_3", RiskLevel::Medium, &["dev_a"], false));
        let refused = try_grant(&mut core, &event, DecisionKind::ApprovePattern, grant.clone()).unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::NotAccepted));
        // Nor does a critical one, even if it listed one.
        let mut critical = pending("evt_4", RiskLevel::Critical, &["dev_a"], false);
        critical.event.suggested_grants = vec![grant.clone()];
        let (mut core, event) = core_with(critical);
        let mut decision = phone.decision(&event, DecisionKind::ApprovePattern, UserPresence::Biometric);
        decision.pattern_grant = Some(grant.clone());
        let refused = core
            .decide("dev_a", &phone.public(), &phone.sign(decision), T0 + 10, Stops::AllRead, never_denied)
            .unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::NotAccepted));
        assert!(core.is_pending("evt_4"));
    }

    #[test]
    fn edited_arguments_are_returned_unless_a_deny_rule_blocks_them() {
        let phone = Phone::new("dev_a");
        // The phone writes the text its own way. The adapter gets its
        // value; the signature was over the text.
        let text = "{ \"command\" : \"npm run migrate -- --dry-run\", \"timeout\": 1e3 }";
        let edited = json!({"command": "npm run migrate -- --dry-run", "timeout": 1000.0});
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::Medium, &["dev_a"], false));
        let mut decision = phone.decision(&event, DecisionKind::EditArgs, UserPresence::DeviceUnlocked);
        decision.edited_args = Some(JsonText::new(text).unwrap());
        // The same arguments written again, under the signature of the
        // first text, are not what the phone signed.
        let mut rewritten = phone.sign(decision.clone());
        rewritten.decision.edited_args = Some(JsonText::from_value(&edited).unwrap());
        assert_eq!(
            core.decide("dev_a", &phone.public(), &rewritten, T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::BadSignature))
        );
        assert!(core.is_pending("evt_1"));
        let mut seen = None;
        let done = core
            .decide("dev_a", &phone.public(), &phone.sign(decision.clone()), T0 + 10, Stops::AllRead, |action| {
                seen = Some(action.clone());
                None
            })
            .unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Allow);
        assert_eq!(done.outcome.edited_args, Some(edited.clone()));
        // Policy saw the action as it would run: new arguments, new command.
        let seen = seen.unwrap();
        assert_eq!(seen.args, Some(edited));
        assert_eq!(seen.command.as_deref(), Some("npm run migrate -- --dry-run"));
        assert_eq!(seen.cwd.as_deref(), Some("/work/app"));

        let (mut core, _) = core_with(pending("evt_1", RiskLevel::Medium, &["dev_a"], false));
        let done = core
            .decide("dev_a", &phone.public(), &phone.sign(decision), T0 + 10, Stops::AllRead, |_| {
                Some("blocked by the deny rule `npm *`".into())
            })
            .unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Deny);
        assert_eq!(done.outcome.decided_by, DecidedBy::Policy);
        assert_eq!(done.outcome.edited_args, None);
        assert!(done.outcome.reason.unwrap().contains("deny rule"));
    }

    #[test]
    fn a_high_risk_approval_needs_biometric_presence() {
        let phone = Phone::new("dev_a");
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::High, &["dev_a"], false));
        let weak = phone.sign(phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(
            core.decide("dev_a", &phone.public(), &weak, T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::PresenceRequired))
        );
        // The refusal changed nothing: the event still waits, and a proper
        // approval answers it.
        assert!(core.is_pending("evt_1"));
        // The claim is signed: raising it afterwards breaks the signature.
        let mut claimed = weak.clone();
        claimed.decision.user_presence = UserPresence::Biometric;
        let refused =
            core.decide("dev_a", &phone.public(), &claimed, T0 + 15, Stops::AllRead, never_denied).unwrap_err();
        assert_eq!(refused, Refusal::Check(DecisionError::BadSignature));
        assert_eq!(refused.reason(), Some(RefusalReason::BadSignature));
        assert!(core.is_pending("evt_1"));
        let strong = phone.sign(phone.decision(&event, DecisionKind::Approve, UserPresence::Biometric));
        let done = core.decide("dev_a", &phone.public(), &strong, T0 + 20, Stops::AllRead, never_denied).unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Allow);
    }

    #[test]
    fn a_decision_for_a_changed_action_is_refused() {
        let phone = Phone::new("dev_a");
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::Medium, &["dev_a"], false));
        let mut decision = phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        decision.action_sha256 = Some([9; 32]);
        assert_eq!(
            core.decide("dev_a", &phone.public(), &phone.sign(decision), T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::ActionChanged))
        );
        let mut decision = phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        decision.pre_image_tree_sha256 = Some([9; 32]);
        assert_eq!(
            core.decide("dev_a", &phone.public(), &phone.sign(decision), T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::FilesChanged))
        );
        assert!(core.is_pending("evt_1"));
    }

    #[test]
    fn the_held_action_is_checked_again_at_release() {
        let phone = Phone::new("dev_a");
        // The event and the action held for the hook disagree, as they would
        // after a mix-up inside the daemon. The decision matches the event
        // and passes the first check; the second one stops it.
        let mut mixed = pending("evt_1", RiskLevel::Medium, &["dev_a"], false);
        mixed.held_action.as_mut().unwrap().command = Some("npm run migrate --force".into());
        let (mut core, event) = core_with(mixed);
        let approve = phone.sign(phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(
            core.decide("dev_a", &phone.public(), &approve, T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::HeldActionChanged)
        );
        // Blocking is always possible.
        let deny = phone.sign(phone.decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked));
        assert!(core.decide("dev_a", &phone.public(), &deny, T0 + 10, Stops::AllRead, never_denied).is_ok());
    }

    #[test]
    fn while_a_stop_may_be_missing_only_what_lets_nothing_run_counts() {
        let phone = Phone::new("dev_a");
        let approval = pending("evt_1", RiskLevel::Medium, &["dev_a"], false);
        let mut notice = pending("evt_1", RiskLevel::Medium, &["dev_a"], false);
        notice.event.event_type = EventType::LoopDetected;
        notice.event.capabilities.can_cancel = true;
        notice.has_waiter = false;
        let mut seen = Vec::new();
        for (event, kind) in [&approval, &notice].into_iter().flat_map(|p| DecisionKind::ALL.map(|kind| (p, kind))) {
            if !event.event.accepted_decisions().contains(&kind) {
                continue;
            }
            let (mut core, event) = core_with(event.clone());
            let mut decision = phone.decision(&event, kind, UserPresence::Biometric);
            decision.steer_text = kind.takes_steer_text().then(|| "Use the staging copy.".into());
            decision.edited_args =
                (kind == DecisionKind::EditArgs).then(|| JsonText::new(r#"{"command":"ls"}"#).unwrap());
            let signed = phone.sign(decision);
            let answer = core.decide("dev_a", &phone.public(), &signed, T0 + 10, Stops::MayBeMissing, never_denied);
            if kind.allows_action() {
                assert_eq!(answer, Err(Refusal::BacklogUnfinished), "{kind:?}");
                assert!(core.is_pending("evt_1"));
            } else {
                assert_ne!(answer.expect("counts").outcome.verdict, Verdict::Allow, "{kind:?}");
            }
            seen.push(kind);
        }
        for kind in [DecisionKind::Approve, DecisionKind::EditArgs, DecisionKind::Continue, DecisionKind::Kill] {
            assert!(seen.contains(&kind), "{kind:?} was not tried");
        }
        // Whatever else is wrong with a decision is said first.
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::High, &["dev_a"], false));
        let weak = phone.sign(phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(
            core.decide("dev_a", &phone.public(), &weak, T0 + 10, Stops::MayBeMissing, never_denied),
            Err(Refusal::Check(DecisionError::PresenceRequired))
        );
    }

    #[test]
    fn decisions_from_the_wrong_place_are_refused() {
        let phone = Phone::new("dev_a");
        let stranger = Phone::new("dev_x");
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::Medium, &["dev_a"], false));
        let approve = |p: &Phone| p.sign(p.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));

        // A device the event was not sent to, even with a valid signature.
        assert_eq!(
            core.decide("dev_x", &stranger.public(), &approve(&stranger), T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::NotAddressed)
        );
        // Signed by another key than the device's stored one.
        let mut forged = stranger.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        forged.device_id = "dev_a".into();
        assert_eq!(
            core.decide("dev_a", &phone.public(), &stranger.sign(forged), T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::BadSignature))
        );
        // The envelope came from dev_a, the decision inside names dev_x.
        assert_eq!(
            core.decide("dev_a", &phone.public(), &approve(&stranger), T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::WrongTarget))
        );
        // Another workstation.
        let mut elsewhere = phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        elsewhere.workstation_id = "wks_2".into();
        assert_eq!(
            core.decide("dev_a", &phone.public(), &phone.sign(elsewhere), T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::WrongTarget))
        );
        // An event that never existed.
        let mut unknown = phone.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        unknown.event_id = "evt_9".into();
        assert_eq!(
            core.decide("dev_a", &phone.public(), &phone.sign(unknown), T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::UnknownEvent)
        );
        // After its time.
        assert_eq!(
            core.decide("dev_a", &phone.public(), &approve(&phone), EXPIRES + 1, Stops::AllRead, never_denied),
            Err(Refusal::Check(DecisionError::Expired))
        );
        assert!(core.is_pending("evt_1"));
    }

    #[test]
    fn decisions_the_event_does_not_accept_are_refused() {
        let phone = Phone::new("dev_a");
        let mut no_steer = pending("evt_1", RiskLevel::Medium, &["dev_a"], false);
        no_steer.event.capabilities.can_steer = false;
        no_steer.event.capabilities.can_edit_args = false;
        let (mut core, event) = core_with(no_steer);
        let mut steer = phone.decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked);
        steer.steer_text = Some("do it differently".into());
        let mut edit = phone.decision(&event, DecisionKind::EditArgs, UserPresence::DeviceUnlocked);
        edit.edited_args = Some(JsonText::new("{}").unwrap());
        let kill = phone.decision(&event, DecisionKind::Kill, UserPresence::DeviceUnlocked);
        let revert = phone.decision(&event, DecisionKind::Revert, UserPresence::DeviceUnlocked);
        for decision in [steer, edit, kill, revert] {
            assert_eq!(
                core.decide("dev_a", &phone.public(), &phone.sign(decision), T0 + 10, Stops::AllRead, never_denied),
                Err(Refusal::Check(DecisionError::NotAccepted))
            );
        }
        // Fields that the kind needs must be there.
        let mut suggesting = pending("evt_2", RiskLevel::Medium, &["dev_a"], false);
        suggesting.event.suggested_grants =
            vec![PatternGrant { pattern: "npm test".into(), ttl_seconds: 900, scope: GrantScope::Session }];
        let (mut core, event) = core_with(suggesting);
        let empty_steer = phone.decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked);
        let no_grant = phone.decision(&event, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
        for decision in [empty_steer, no_grant] {
            assert_eq!(
                core.decide("dev_a", &phone.public(), &phone.sign(decision), T0 + 10, Stops::AllRead, never_denied),
                Err(Refusal::Check(DecisionError::Incomplete))
            );
        }
    }

    #[test]
    fn the_first_valid_decision_wins() {
        let first = Phone::new("dev_a");
        let second = Phone::new("dev_b");
        let (mut core, event) = core_with(pending("evt_1", RiskLevel::Medium, &["dev_a", "dev_b"], false));
        let deny = second.sign(second.decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked));
        let approve = first.sign(first.decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        let done = core.decide("dev_b", &second.public(), &deny, T0 + 10, Stops::AllRead, never_denied).unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Deny);
        assert_eq!(
            core.decide("dev_a", &first.public(), &approve, T0 + 11, Stops::AllRead, never_denied),
            Err(Refusal::AlreadyDecided)
        );
        // The same decision again is no better.
        assert_eq!(
            core.decide("dev_b", &second.public(), &deny, T0 + 12, Stops::AllRead, never_denied),
            Err(Refusal::AlreadyDecided)
        );
        // Nor is a local answer, or the clock.
        assert_eq!(core.resolve_local(Some("evt_1"), true, None, T0 + 13), Err(LocalRefusal::NotFound));
        assert_eq!(core.expire("evt_1", EXPIRES + 1), None);
        assert_eq!(core.withdraw("evt_1", DecidedBy::Offline, "x"), None);
        // An identifier that was used cannot be registered again.
        assert!(!core.register(pending("evt_1", RiskLevel::Medium, &["dev_a"], false)));
    }

    #[test]
    fn a_local_answer_takes_the_oldest_event_when_none_is_named() {
        let mut core = Core::new();
        for id in ["evt_02", "evt_01", "evt_03"] {
            assert!(core.register(pending(id, RiskLevel::High, &["dev_a"], false)));
        }
        let done = core.resolve_local(None, true, Some("  ".into()), T0 + 10).unwrap();
        assert_eq!(done.event_id, "evt_01");
        assert_eq!(done.ending, Ending::Local);
        assert_eq!(done.outcome.verdict, Verdict::Allow);
        assert_eq!(done.outcome.decided_by, DecidedBy::Local);
        assert_eq!(done.outcome.reason, None);
        let done = core.resolve_local(Some("evt_03"), false, Some("Not now.".into()), T0 + 10).unwrap();
        assert_eq!(done.outcome.verdict, Verdict::Deny);
        assert_eq!(done.outcome.reason.as_deref(), Some("Not now."));
        assert_eq!(core.resolve_local(Some("evt_03"), false, None, T0 + 10), Err(LocalRefusal::NotFound));
        assert_eq!(core.resolve_local(Some("evt_02"), true, None, EXPIRES + 1), Err(LocalRefusal::Expired));
        assert!(core.is_pending("evt_02"));
        assert_eq!(Core::new().resolve_local(None, true, None, T0), Err(LocalRefusal::NotFound));
    }

    #[test]
    fn at_the_deadline_the_answer_follows_the_configuration_and_the_bypass_rule() {
        let cases = [
            // (what ends the wait, bypass mode, verdict)
            (OnTimeout::CallerLimit, false, Verdict::Ask),
            (OnTimeout::CallerLimit, true, Verdict::Deny),
            (OnTimeout::Approval(TimeoutAction::FallbackLocal), false, Verdict::Ask),
            (OnTimeout::Approval(TimeoutAction::FallbackLocal), true, Verdict::Deny),
            (OnTimeout::Approval(TimeoutAction::Deny), false, Verdict::Deny),
            (OnTimeout::Approval(TimeoutAction::Deny), true, Verdict::Deny),
        ];
        for (on_timeout, bypass, verdict) in cases {
            let mut waiting = pending("evt_1", RiskLevel::High, &["dev_a"], bypass);
            waiting.on_timeout = on_timeout;
            let (mut core, _) = core_with(waiting);
            assert_eq!(core.expire("evt_1", EXPIRES - 1), None, "not yet");
            assert!(core.overdue(EXPIRES - 1).is_empty());
            assert_eq!(core.overdue(EXPIRES), ["evt_1"]);
            let done = core.expire("evt_1", EXPIRES).unwrap();
            assert_eq!(done.outcome.verdict, verdict, "{on_timeout:?} bypass={bypass}");
            assert_eq!(done.outcome.decided_by, DecidedBy::Timeout);
            // No reason: the hook has its own words for a timeout.
            assert_eq!(done.outcome.reason, None);
            assert_eq!(done.ending, Ending::Expired);
            assert!(core.is_empty());
        }
    }

    #[test]
    fn without_a_decision_the_answer_is_ask_except_in_bypass_mode() {
        for cause in [DecidedBy::Offline, DecidedBy::Quota, DecidedBy::Present, DecidedBy::Timeout] {
            let normal = no_decision(cause, false, None, "the relay cannot be reached");
            assert_eq!((normal.verdict, normal.decided_by, normal.reason), (Verdict::Ask, cause, None));
            let bypass = no_decision(cause, true, Some("evt_1".into()), "the relay cannot be reached");
            assert_eq!((bypass.verdict, bypass.decided_by), (Verdict::Deny, cause));
            assert_eq!(bypass.event_id.as_deref(), Some("evt_1"));
            match cause {
                DecidedBy::Timeout => assert_eq!(bypass.reason, None),
                _ => assert!(bypass.reason.unwrap().contains("the relay cannot be reached")),
            }
        }
    }

    #[test]
    fn only_the_raiser_takes_an_event_back() {
        let key = |text: &str| WithdrawKey::new(text).unwrap();
        let (ours, theirs) = (key(&"k".repeat(32)), key(&"x".repeat(32)));
        let with_key = |id: &str, bypass: bool| {
            let mut pending = pending(id, RiskLevel::High, &["dev_a"], bypass);
            pending.raiser.withdraw_key = Some(ours.clone());
            pending
        };
        let mut core = Core::new();
        assert!(core.register(with_key("evt_1", true)));
        assert!(core.register(pending("evt_2", RiskLevel::High, &["dev_a"], true)));
        assert!(core.register(with_key("evt_3", false)));

        // Another connection that only names the event, or gives another
        // key, changes nothing.
        let other = RAISER + 1;
        assert_eq!(core.take_back(Some("evt_1"), None, other), Err(TakeBackRefusal::NotAllowed));
        assert_eq!(core.take_back(Some("evt_1"), Some(&theirs), other), Err(TakeBackRefusal::NotAllowed));
        assert_eq!(core.take_back(Some("evt_2"), None, other), Err(TakeBackRefusal::NotAllowed));
        // An event raised without a key has none that could match.
        assert_eq!(core.take_back(Some("evt_2"), Some(&ours), other), Err(TakeBackRefusal::NotAllowed));
        assert_eq!(core.take_back(None, Some(&theirs), other), Err(TakeBackRefusal::NotFound));
        assert_eq!(core.take_back(Some("evt_9"), Some(&ours), RAISER), Err(TakeBackRefusal::NotFound));
        assert_eq!(core.take_back(None, None, RAISER), Err(TakeBackRefusal::Unnamed));
        assert_eq!(core.len(), 3);

        // The raising connection names its event: `ask`, also in bypass
        // mode, because the adapter itself says the question is settled.
        let done = core.take_back(Some("evt_2"), None, RAISER).unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!((done[0].outcome.verdict, done[0].outcome.decided_by), (Verdict::Ask, DecidedBy::Withdrawn));
        assert_eq!(done[0].ending, Ending::Withdrawn);
        // The key alone, from any connection, ends every event raised with it.
        let done = core.take_back(None, Some(&ours), other).unwrap();
        let ids: Vec<_> = done.iter().map(|r| r.event_id.as_str()).collect();
        assert_eq!(ids, ["evt_1", "evt_3"]);
        assert!(done.iter().all(|r| r.outcome.verdict == Verdict::Ask && r.had_waiter));
        assert!(core.is_empty());
        assert_eq!(core.take_back(None, Some(&ours), other), Err(TakeBackRefusal::NotFound));
    }

    #[test]
    fn a_withdraw_key_has_a_form_is_compared_whole_and_is_never_printed() {
        let secret = "s3cr3t-".repeat(5);
        let key = WithdrawKey::new(&secret).unwrap();
        assert!(key.matches(&WithdrawKey::new(&secret).unwrap()));
        // One character off, at either end, and a key that only starts the same.
        for other in [format!("X{}", &secret[1..]), format!("{}X", &secret[..secret.len() - 1]), format!("{secret}s")] {
            assert!(!key.matches(&WithdrawKey::new(&other).unwrap()), "{other}");
        }
        assert_eq!(WithdrawKey::new("too-short"), None);
        assert_eq!(WithdrawKey::new(&"a b".repeat(20)), None);
        // Nothing that prints the key, or an event that holds it, shows it.
        let mut waiting = pending("evt_1", RiskLevel::High, &["dev_a"], false);
        waiting.raiser.withdraw_key = Some(key.clone());
        assert!(!format!("{key:?} {waiting:?}").contains(&secret));
    }

    #[test]
    fn revoking_the_only_device_ends_its_events() {
        let mut core = Core::new();
        assert!(core.register(pending("evt_1", RiskLevel::High, &["dev_a"], false)));
        assert!(core.register(pending("evt_2", RiskLevel::High, &["dev_a", "dev_b"], false)));
        assert!(core.register(pending("evt_3", RiskLevel::High, &["dev_a"], true)));
        let ended = core.drop_device("dev_a");
        let verdicts: Vec<_> = ended.iter().map(|r| (r.event_id.as_str(), r.outcome.verdict)).collect();
        assert_eq!(verdicts, [("evt_1", Verdict::Ask), ("evt_3", Verdict::Deny)]);
        assert!(ended.iter().all(|r| r.outcome.decided_by == DecidedBy::Offline && r.ending == Ending::Withdrawn));
        // The other event still waits, and only for the device that is left.
        assert_eq!(core.get("evt_2").unwrap().devices, ["dev_b"]);
        let revoked = Phone::new("dev_a");
        let event = core.get("evt_2").unwrap().event.clone();
        let late = revoked.sign(revoked.decision(&event, DecisionKind::Approve, UserPresence::Biometric));
        assert_eq!(
            core.decide("dev_a", &revoked.public(), &late, T0 + 10, Stops::AllRead, never_denied),
            Err(Refusal::NotAddressed)
        );
    }

    #[test]
    fn a_stop_ends_what_waits_in_its_session_and_nothing_else() {
        let mut core = Core::new();
        assert!(core.register(pending("evt_1", RiskLevel::High, &["dev_a", "dev_b"], false)));
        let mut able = pending("evt_2", RiskLevel::Low, &["dev_a"], false);
        able.event.capabilities.can_cancel = true;
        assert!(core.register(able));
        // Another session of the same harness, and the same name under
        // another harness.
        for (event_id, harness, session_id) in [("evt_3", "claude-code", "s2"), ("evt_4", "codex", "s1")] {
            let mut other = pending(event_id, RiskLevel::High, &["dev_a"], false);
            let agent = other.event.agent.as_mut().unwrap();
            (agent.harness, agent.session_id) = (harness.into(), session_id.into());
            assert!(core.register(other));
        }
        // A notice of an action that already runs, and a loop notice.
        let mut notice = pending("evt_5", RiskLevel::High, &["dev_a"], false);
        notice.has_waiter = false;
        assert!(core.register(notice.clone()));
        notice.event.event_id = "evt_6".into();
        notice.event.event_type = EventType::LoopDetected;
        assert!(core.register(notice));

        let session = SessionName::of("claude-code", "s1");
        let stopped = core.stop_session(&session, "dev_a");
        assert_eq!(stopped.given, Some(true), "one of the two requests can end the run");
        let ended: Vec<&str> = stopped.ended.iter().map(|r| r.event_id.as_str()).collect();
        assert_eq!(ended, ["evt_1", "evt_2", "evt_6"]);
        for resolution in &stopped.ended {
            assert_eq!(resolution.outcome.verdict, Verdict::Deny);
            assert_eq!(resolution.outcome.decided_by, DecidedBy::Phone);
            assert!(resolution.outcome.stop_run && resolution.directive.is_none() && resolution.grant.is_none());
            assert_eq!(resolution.outcome.reason.as_deref(), Some(KILL_TEXT));
        }
        // Both phones learn who ended the request.
        let by = |device: &str| match stopped.ended[0].result_for(device) {
            WorkstationMessage::DecisionResult { outcome, event_over, decided_by, .. } => {
                (outcome, event_over, decided_by)
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(by("dev_a"), (DecisionOutcome::Resolved, true, Some(EndedBy::ThisDevice)));
        assert_eq!(by("dev_b"), (DecisionOutcome::Resolved, true, Some(EndedBy::OtherDevice)));
        assert_eq!(core.len(), 3);

        // An approval of the stopped request that comes later finds nothing.
        let phone = Phone::new("dev_a");
        let event = pending("evt_1", RiskLevel::High, &["dev_a"], false).event;
        let late = phone.sign(phone.decision(&event, DecisionKind::Approve, UserPresence::Biometric));
        let refused = core.decide("dev_a", &phone.public(), &late, T0 + 10, Stops::AllRead, never_denied);
        assert_eq!(refused, Err(Refusal::AlreadyDecided));
        // Nothing waits: nobody was given the stop.
        let again = core.stop_session(&session, "dev_a");
        assert!(again.given.is_none() && again.ended.is_empty());
    }

    #[test]
    fn stopping_ends_everything_and_status_lists_what_waits() {
        let mut core = Core::new();
        assert!(core.register(pending("evt_1", RiskLevel::High, &["dev_a"], false)));
        let mut notice = pending("evt_2", RiskLevel::Low, &["dev_a"], false);
        notice.has_waiter = false;
        assert!(core.register(notice));
        let listed = core.summaries();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].event_id, "evt_1");
        assert_eq!(listed[0].harness, "claude-code");
        assert_eq!(listed[0].tool, "Bash");
        assert_eq!(listed[0].command.as_deref(), Some("npm run migrate"));
        assert_eq!(listed[0].risk_level, RiskLevel::High);
        assert_eq!(listed[0].expires_at_unix_ms, EXPIRES);

        let ended = core.shutdown();
        assert_eq!(ended.len(), 2);
        assert_eq!(ended.iter().filter(|r| r.had_waiter).count(), 1);
        assert!(core.is_empty());
        assert_eq!(core.len(), 0);
    }

    /// The clock is set back while a question is on a phone's card. The next
    /// one has an earlier time and an identifier that sorts first, and it
    /// must not take the place of the one that somebody is reading.
    #[test]
    fn the_first_question_is_the_one_that_came_first() {
        let asked = |core: &Core| match core.waiting("dev_a").unwrap().question {
            CardQuestion::Asked(request) => request.event_id.clone(),
            CardQuestion::NotHere => panic!("it was sent to this phone"),
        };
        let (mut core, _) = core_with(pending("evt_5", RiskLevel::Medium, &["dev_a"], false));
        let mut later = pending("evt_1", RiskLevel::Medium, &["dev_a"], false);
        later.event.integrity.issued_at_unix_ms = T0 - 500_000;
        assert!(core.register(later));
        assert!(core.register(pending("evt_3", RiskLevel::Medium, &["dev_a"], false)));
        assert_eq!(asked(&core), "evt_5");
        let listed = |core: &Core| core.summaries().into_iter().map(|s| s.event_id).collect::<Vec<_>>();
        assert_eq!(listed(&core), ["evt_5", "evt_1", "evt_3"], "`latch status` says the same");
        core.expire("evt_5", EXPIRES).unwrap();
        assert_eq!((asked(&core), listed(&core)), ("evt_1".into(), vec!["evt_1".into(), "evt_3".into()]));
    }

    #[test]
    fn the_number_of_waiting_events_is_bounded() {
        let mut core = Core::new();
        for n in 0..MAX_PENDING {
            assert!(core.register(pending(&format!("evt_{n:04}"), RiskLevel::Medium, &["dev_a"], false)));
        }
        assert!(!core.register(pending("evt_extra", RiskLevel::Medium, &["dev_a"], false)));
        assert_eq!(core.len(), MAX_PENDING);
        assert!(core.expire("evt_0000", EXPIRES).is_some());
        assert!(core.register(pending("evt_extra", RiskLevel::Medium, &["dev_a"], false)));
    }
}
