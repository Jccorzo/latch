//! Answering events without a person, for CI.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use latch_proto::decision::{DecisionKind, UserPresence};
use latch_proto::event::{Event, EventType, RiskLevel};
use serde::Deserialize;

use crate::{DecideOptions, Error, Item, Result, TestPhone};

/// Text sent when a decision needs one and none was given.
const DEFAULT_TEXT: &str = "Denied by the test phone.";

/// How often one decision is sent again. Each attempt uses up a sequence
/// number, which the workstation has to step over
/// ([`latch_crypto::session::MAX_GAP`]).
const MAX_RETRIES: u32 = 5;

/// What to do with an event, in words that fit every event type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    Approve,
    Deny,
    Steer,
    Kill,
    Pause,
    Continue,
}

impl Verb {
    /// The decision that carries this verb out for one event:
    ///
    /// - `approve` continues a detected loop, and approves anything else;
    /// - `deny` requests changes to a diff, and kills a detected loop (or
    ///   steers it when the adapter cannot cancel);
    /// - `steer` requests changes to a diff, and steers anything else;
    /// - `kill`, `pause` and `continue` are sent as they are.
    ///
    /// `None` when the event takes no decision, or when `deny` has no way to
    /// be carried out.
    pub fn decision_for(self, event: &Event) -> Option<DecisionKind> {
        let kind = match (self, &event.event_type) {
            // An event of a type this version does not know takes no
            // decision, like a notice.
            (_, EventType::RunComplete | EventType::EventResolved | EventType::Attention | EventType::Unknown(_)) => {
                return None
            }
            (Verb::Approve, EventType::LoopDetected) => DecisionKind::Continue,
            (Verb::Approve, _) => DecisionKind::Approve,
            (Verb::Deny, EventType::ApprovalRequest) => DecisionKind::Deny,
            (Verb::Deny, EventType::LoopDetected) => match event.capabilities {
                c if c.can_cancel => DecisionKind::Kill,
                c if c.can_steer => DecisionKind::Steer,
                _ => return None,
            },
            (Verb::Deny | Verb::Steer, EventType::DiffReview) => DecisionKind::RequestChanges,
            (Verb::Steer, _) => DecisionKind::Steer,
            (Verb::Kill, _) => DecisionKind::Kill,
            (Verb::Pause, _) => DecisionKind::Pause,
            (Verb::Continue, _) => DecisionKind::Continue,
        };
        Some(kind)
    }
}

/// The text a decision of this kind carries: the given text, or the default
/// one, for the kinds that take text, and none for every other kind. A
/// workstation refuses a decision that carries a field its kind does not use.
pub fn text_for(kind: DecisionKind, text: Option<String>) -> Option<String> {
    kind.takes_steer_text().then(|| text.unwrap_or_else(|| DEFAULT_TEXT.to_owned()))
}

/// One rule of a script. Every condition that is present must hold; a rule
/// with no conditions matches every event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Tool name, compared without regard to ASCII case.
    pub tool: Option<String>,
    /// Text that must appear in the command.
    pub command_contains: Option<String>,
    /// Exact risk level.
    pub risk: Option<RiskLevel>,
    pub event_type: Option<EventType>,
    pub action: Verb,
    /// Required for `steer`.
    pub text: Option<String>,
    /// Overrides the responder's presence.
    pub presence: Option<UserPresence>,
    /// How long to wait before answering.
    #[serde(default)]
    pub delay_ms: u64,
}

impl Rule {
    fn matches(&self, event: &Event) -> bool {
        let action = event.action.as_ref();
        self.tool.as_ref().is_none_or(|t| action.is_some_and(|a| a.tool.eq_ignore_ascii_case(t)))
            && self.command_contains.as_ref().is_none_or(|text| {
                action.and_then(|a| a.command.as_ref()).is_some_and(|command| command.contains(text.as_str()))
            })
            && self.risk.as_ref().is_none_or(|r| action.is_some_and(|a| a.risk_level == *r))
            && self.event_type.as_ref().is_none_or(|t| event.event_type == *t)
    }
}

/// How the responder decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Policy {
    ApproveAll,
    DenyAll,
    /// The first matching rule answers. Events no rule matches stay
    /// unanswered.
    Script(Vec<Rule>),
}

/// An answer a policy chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub kind: DecisionKind,
    pub text: Option<String>,
    pub presence: Option<UserPresence>,
    pub delay: Duration,
}

impl Policy {
    /// Reads a script: a JSON list of [`Rule`]s.
    pub fn parse_script(json: &str) -> std::result::Result<Policy, String> {
        let rules: Vec<Rule> = serde_json::from_str(json).map_err(|e| e.to_string())?;
        for (i, rule) in rules.iter().enumerate() {
            if rule.action == Verb::Steer && rule.text.as_deref().is_none_or(|t| t.trim().is_empty()) {
                return Err(format!("rule {}: steer needs a text", i + 1));
            }
        }
        Ok(Policy::Script(rules))
    }

    /// The answer to one event, or `None` to leave it alone.
    pub fn reply(&self, event: &Event) -> Option<Reply> {
        let (verb, rule) = match self {
            Policy::ApproveAll => (Verb::Approve, None),
            Policy::DenyAll => (Verb::Deny, None),
            Policy::Script(rules) => {
                let rule = rules.iter().find(|r| r.matches(event))?;
                (rule.action, Some(rule))
            }
        };
        let kind = verb.decision_for(event)?;
        Some(Reply {
            kind,
            text: text_for(kind, rule.and_then(|r| r.text.clone())),
            presence: rule.and_then(|r| r.presence),
            delay: Duration::from_millis(rule.map_or(0, |r| r.delay_ms)),
        })
    }
}

/// When the responder stops, and how it behaves until then.
#[derive(Debug, Clone)]
pub struct AutoOptions {
    /// Stop after this many events, answered or not. Informational events are
    /// not counted.
    pub max_events: Option<u64>,
    /// Stop after this long without an event to handle.
    pub idle_timeout: Option<Duration>,
    pub poll_interval: Duration,
    /// Presence claimed by decisions whose rule does not name one.
    pub presence: UserPresence,
}

/// What the responder tells its caller as it goes.
#[derive(Debug)]
pub enum Report<'a> {
    /// Something a poll returned.
    Item(&'a Item),
    Answered {
        event: &'a Event,
        reply: &'a Reply,
    },
    /// No answer was sent: no rule matched, or the relay refused it.
    Unanswered {
        event: &'a Event,
        reason: String,
    },
    /// The relay could not be reached. The responder tries again.
    Retrying(&'a Error),
}

/// Counts of what the responder did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    pub answered: u64,
    pub unanswered: u64,
}

/// Answers events until a limit in `options` is reached. Events are answered
/// one at a time, so a rule's delay also holds up the events after it.
///
/// Temporary failures are retried. Any other error on a poll, such as a
/// revoked device, ends the loop.
pub fn run(
    phone: &mut TestPhone,
    policy: &Policy,
    options: &AutoOptions,
    mut report: impl FnMut(Report<'_>),
) -> Result<Summary> {
    let mut summary = Summary::default();
    // Events left unanswered on purpose, so that they are handled only once.
    let mut skipped: HashSet<String> = HashSet::new();
    let mut attempts: HashMap<String, u32> = HashMap::new();
    let mut last_active = Instant::now();
    let done = |s: &Summary| options.max_events.is_some_and(|max| s.answered + s.unanswered >= max);
    let idle = |since: Instant| options.idle_timeout.is_some_and(|limit| since.elapsed() >= limit);

    while !done(&summary) {
        match phone.poll() {
            Ok(poll) => {
                for item in &poll.items {
                    match item {
                        // Sent again by the workstation: handle it again.
                        Item::Event(event) => {
                            skipped.remove(&event.event_id);
                        }
                        // The same policy would give the same answer and be
                        // refused again, so the event is left alone.
                        Item::DecisionRefused { event_id, .. } => {
                            skipped.insert(event_id.clone());
                        }
                        _ => {}
                    }
                    report(Report::Item(item));
                }
            }
            Err(e) if e.is_temporary() => {
                report(Report::Retrying(&e));
                if idle(last_active) {
                    break;
                }
                std::thread::sleep(options.poll_interval);
                continue;
            }
            Err(e) => return Err(e),
        }

        let open: Vec<Event> = phone
            .pending()
            .iter()
            .filter(|p| p.answered.is_none() && !skipped.contains(&p.event.event_id))
            .map(|p| p.event.clone())
            .collect();
        for event in &open {
            if done(&summary) {
                break;
            }
            let Some(reply) = policy.reply(event) else {
                skipped.insert(event.event_id.clone());
                summary.unanswered += 1;
                report(Report::Unanswered { event, reason: "no rule applies".into() });
                last_active = Instant::now();
                continue;
            };
            std::thread::sleep(reply.delay);
            let decide = DecideOptions {
                presence: reply.presence.unwrap_or(options.presence),
                steer_text: reply.text.clone(),
                ..Default::default()
            };
            match phone.decide(event, reply.kind, decide) {
                Ok(_) => {
                    summary.answered += 1;
                    report(Report::Answered { event, reply: &reply });
                }
                // Still pending, so the next round tries again. This does not
                // count as activity, or a dead relay would never time out.
                Err(e) if e.is_temporary() && *attempts.entry(event.event_id.clone()).or_default() < MAX_RETRIES => {
                    *attempts.entry(event.event_id.clone()).or_default() += 1;
                    report(Report::Retrying(&e));
                    continue;
                }
                Err(e @ (Error::Network(_) | Error::Relay { .. } | Error::BadId(_) | Error::Crypto(_))) => {
                    skipped.insert(event.event_id.clone());
                    summary.unanswered += 1;
                    report(Report::Unanswered { event, reason: e.to_string() });
                }
                Err(e) => return Err(e),
            }
            last_active = Instant::now();
        }

        if done(&summary) || idle(last_active) {
            break;
        }
        std::thread::sleep(options.poll_interval);
    }
    Ok(summary)
}

#[cfg(test)]
mod text_tests {
    use super::*;

    #[test]
    fn text_goes_only_on_the_kinds_that_take_it() {
        for kind in DecisionKind::ALL {
            let given = text_for(kind, Some("use a transaction".into()));
            let default = text_for(kind, None);
            if kind.takes_steer_text() {
                assert_eq!(given.as_deref(), Some("use a transaction"), "{kind:?}");
                assert_eq!(default.as_deref(), Some(DEFAULT_TEXT), "{kind:?}");
            } else {
                assert_eq!((given, default), (None, None), "{kind:?}");
            }
        }
    }
}
