//! A workstation to test generated bindings against.
//!
//! It plays the workstation's side with `latch-crypto` directly and talks
//! over standard input and output, one line each way, bytes as hex. A smoke
//! test written in Swift or Kotlin starts it, plays the phone through the
//! generated binding, and so checks the binding end to end.
//!
//! On start it prints `link <pairing link>`. Then, per input line:
//!
//! | Input | Output |
//! |:--|:--|
//! | `accept <handshake>` | `code <six digits> <device id> <decision key> <revealed value>` |
//! | `paired` | `envelope <bytes>`: the pairing confirmation |
//! | `event <LOW, MEDIUM, HIGH or CRITICAL>` | `envelope <bytes>`: an approval request |
//! | `notice <LOW, MEDIUM, HIGH or CRITICAL>` | `envelope <bytes>`: an approval request whose agent cannot be held back |
//! | `decision <request body>` | `accepted <kind> <presence>` or `refused <why>` |
//! | `refuse` | `envelope <bytes>`: tells the phone that its last decision was refused for lack of a biometric check |
//! | `card <LOW, MEDIUM, HIGH or CRITICAL>` | `card <bytes>`: a sealed state of the card while a new approval request waits, a day after the last one: the key moves on first |
//! | `stop <request body>` | `envelope <bytes>`: the result of the stop, once its check has passed |
//!
//! Anything that goes wrong is answered with `error <why>`.

use std::io::{BufRead, Write};

use latch_crypto::keys::SigningIdentity;
use latch_crypto::pairing::{AcceptedPairing, PairingOffer};
use latch_proto::card::{CardQuestion, CardRequest, CardState, CardWork};
use latch_proto::command::CommandOutcome;
use latch_proto::decision::DecisionRef;
use latch_proto::event::{Action, AgentInfo, Capabilities, Event, EventType, Integrity, RiskLevel, WorkstationRef};
use latch_proto::ids::{new_id, unix_ms, EVENT_PREFIX, SLOT_PREFIX, WORKSTATION_PREFIX};
use latch_proto::pairing::PairingLink;
use latch_proto::phone::{
    DecisionOutcome, DecisionRequest, MessageRequest, PhoneMessage, RefusalReason, WorkstationMessage,
};

struct Workstation {
    /// The identity key: its public half is in the link, and it signs
    /// every message to the phone.
    identity: SigningIdentity,
    link: PairingLink,
    /// Answers one handshake, then it is used up.
    offer: Option<PairingOffer>,
    pairing: Option<AcceptedPairing>,
    event: Option<Event>,
    /// The last decision that was opened.
    decision: Option<DecisionRef>,
}

impl Workstation {
    fn seal(&mut self, message: &WorkstationMessage) -> Result<String, String> {
        let pairing = self.pairing.as_mut().ok_or("not paired yet")?;
        let plaintext = serde_json::to_vec(message).map_err(|e| e.to_string())?;
        let identity = &self.identity;
        let envelope =
            pairing.session.seal_signed(&plaintext, &|input| identity.sign(input)).map_err(|e| e.to_string())?;
        Ok(format!("envelope {}", hex::encode(envelope)))
    }

    fn event(&self, risk: RiskLevel, can_block: bool) -> Event {
        let action = Action {
            tool: "bash".into(),
            command: Some("rm -rf build".into()),
            args: None,
            cwd: Some("/src/app".into()),
            risk_level: risk,
            risk_reasons: vec![],
            redacted: false,
        };
        let now = unix_ms();
        Event {
            schema_version: latch_proto::SCHEMA_VERSION.into(),
            event_id: new_id(EVENT_PREFIX),
            event_type: EventType::ApprovalRequest,
            workstation: WorkstationRef { id: self.link.workstation_id.clone(), label: "Smoke test".into() },
            agent: Some(AgentInfo {
                adapter: "smoke".into(),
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
            // One grant the phone may take with `ApprovePattern`.
            suggested_grants: vec![latch_proto::decision::PatternGrant {
                pattern: "npm test*".into(),
                ttl_seconds: 900,
                scope: latch_proto::decision::GrantScope::Session,
            }],
            capabilities: Capabilities { can_block, can_steer: true, can_edit_args: false, can_cancel: true },
            attention: None,
            redacted: false,
        }
    }

    fn answer(&mut self, line: &str) -> Result<String, String> {
        let (command, argument) = line.split_once(' ').unwrap_or((line, ""));
        match command {
            "accept" => {
                let handshake = hex::decode(argument).map_err(|e| e.to_string())?;
                let offer = self.offer.take().ok_or("the offer was already used")?;
                let accepted = offer.accept(&handshake).map_err(|e| e.to_string())?;
                // The last word is the value the link committed to. The
                // workstation lets go of it here, after it has read the
                // handshake, and the phone needs it to work out its code.
                let answer = format!(
                    "code {} {} {} {}",
                    accepted.code,
                    accepted.device.device_id,
                    hex::encode(&accepted.device.decision_key),
                    hex::encode(accepted.reveal)
                );
                self.pairing = Some(accepted);
                Ok(answer)
            }
            "paired" => {
                let message = WorkstationMessage::Paired {
                    workstation_id: self.link.workstation_id.clone(),
                    workstation_label: self.link.workstation_label.clone(),
                };
                self.seal(&message)
            }
            "event" | "notice" => {
                let risk = serde_json::from_value(serde_json::Value::String(argument.to_owned()))
                    .map_err(|_| "the risk is LOW, MEDIUM, HIGH or CRITICAL")?;
                let event = self.event(risk, command == "event");
                self.event = Some(event.clone());
                self.seal(&WorkstationMessage::Event { event: Box::new(event) })
            }
            "card" => {
                let risk = serde_json::from_value(serde_json::Value::String(argument.to_owned()))
                    .map_err(|_| "the risk is LOW, MEDIUM, HIGH or CRITICAL")?;
                let event = self.event(risk, true);
                let work = CardWork::WaitingForYou {
                    pending_count: 1,
                    first_expires_at_unix_ms: event.integrity.expires_at_unix_ms,
                    running_count: 1,
                    work_began_at_unix_ms: event.integrity.issued_at_unix_ms,
                    question: CardQuestion::Asked(Box::new(CardRequest::of(&event))),
                };
                self.event = Some(event);
                let pairing = self.pairing.as_mut().ok_or("not paired yet")?;
                pairing.session.step_card_key();
                let key = pairing.session.card_key().ok_or("the pairing gave no card key")?;
                let sealed = key.seal(&CardState { said_at_unix_ms: unix_ms(), work }).map_err(|e| e.to_string())?;
                Ok(format!("card {}", hex::encode(sealed.full)))
            }
            "decision" => {
                let body = hex::decode(argument).map_err(|e| e.to_string())?;
                let request: DecisionRequest = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                let pairing = self.pairing.as_mut().ok_or("not paired yet")?;
                let event = self.event.as_ref().ok_or("no event was sent")?;
                let plaintext = pairing.session.open(&request.ciphertext).map_err(|e| e.to_string())?;
                let PhoneMessage::Decision { decision } =
                    serde_json::from_slice(&plaintext).map_err(|e| e.to_string())?
                else {
                    return Err("the phone sent a message of an unknown type".to_owned());
                };
                self.decision = Some(DecisionRef::from(&decision.decision));
                // The same check the daemon runs before it lets an action go.
                match latch_crypto::decision::check(
                    event,
                    &decision,
                    &pairing.device.device_id,
                    &pairing.device.decision_key,
                    unix_ms(),
                ) {
                    Ok(()) => Ok(format!(
                        "accepted {} {}",
                        decision.decision.decision.as_wire(),
                        decision.decision.user_presence.as_wire()
                    )),
                    Err(why) => Ok(format!("refused {why}")),
                }
            }
            "refuse" => {
                let event_id = self.event.as_ref().ok_or("no event was sent")?.event_id.clone();
                self.seal(&WorkstationMessage::DecisionResult {
                    event_id,
                    outcome: DecisionOutcome::Refused,
                    reason: Some(RefusalReason::PresenceRequired),
                    event_over: false,
                    decided_by: None,
                    about: self.decision.clone(),
                })
            }
            "stop" => {
                let body = hex::decode(argument).map_err(|e| e.to_string())?;
                let request: MessageRequest = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                let pairing = self.pairing.as_mut().ok_or("not paired yet")?;
                let plaintext = pairing.session.open(&request.ciphertext).map_err(|e| e.to_string())?;
                let PhoneMessage::Command { command } =
                    serde_json::from_slice(&plaintext).map_err(|e| e.to_string())?
                else {
                    return Err("the phone did not send a command".to_owned());
                };
                let device = &pairing.device;
                let workstation_id = &self.link.workstation_id;
                latch_crypto::command::check(
                    &command,
                    workstation_id,
                    &device.device_id,
                    &device.decision_key,
                    unix_ms(),
                )
                .map_err(|why| why.as_wire().to_owned())?;
                let (harness, session_id) = (&command.command.harness, &command.command.session_id);
                if (harness.as_str(), session_id.as_str()) != ("claude-code", "session-1") {
                    return Err(format!("the stop names {harness} {session_id}"));
                }
                self.seal(&WorkstationMessage::CommandResult {
                    command_id: command.command.command_id,
                    outcome: CommandOutcome::Kept,
                    reason: None,
                    until_unix_ms: Some(1_800_000_000_000),
                })
            }
            _ => Err("unknown command".into()),
        }
    }
}

fn main() {
    let identity = SigningIdentity::generate();
    let offer = PairingOffer::new(
        "https://relay.example",
        &new_id(SLOT_PREFIX),
        &new_id(WORKSTATION_PREFIX),
        "Smoke test",
        identity.public(),
        None,
    );
    let mut out = std::io::stdout().lock();
    let link = offer.link().clone();
    let _ = writeln!(out, "link {}", link.to_app_url());
    let _ = out.flush();
    let mut workstation =
        Workstation { identity, link, offer: Some(offer), pairing: None, event: None, decision: None };
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let answer = workstation.answer(line.trim()).unwrap_or_else(|why| format!("error {why}"));
        if writeln!(out, "{answer}").and_then(|()| out.flush()).is_err() {
            break;
        }
    }
}
