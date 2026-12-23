//! Commands: what a phone tells a workstation to do without being asked.
//!
//! A decision answers an event. A command answers nothing: the user picks up
//! the phone and stops an agent, whether or not that agent waits for them.
//! There is one command, [`CommandKind::Stop`].
//!
//! A command is signed with the phone's decision key, like a decision and
//! over other bytes ([`COMMAND_LABEL`]), and travels in an envelope of its
//! own as [`crate::phone::PhoneMessage::Command`]. The workstation answers
//! with [`crate::phone::WorkstationMessage::CommandResult`]. The rules are in
//! `docs/protocol/04-decisions.md`, "Stopping an agent at any time".

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::decision::{DecisionSignature, UserPresence};
use crate::encoding::put_field;
use crate::phone::MAX_CLOCK_SKEW_MS;

/// The longest life of a command, from `issued_at_unix_ms` to
/// `expires_at_unix_ms`: ten minutes. A stop that waited longer was meant
/// for something the user has forgotten: a laptop that wakes up the next
/// morning must not carry it out.
pub const MAX_COMMAND_LIFETIME_MS: u64 = 10 * 60 * 1000;

/// Longest `harness` and longest `session_id` of a command, in bytes of
/// UTF-8. The reference workstation cuts the names in an event to 256
/// characters, which is less.
pub const MAX_COMMAND_NAME_BYTES: usize = 2048;

/// What the workstation is told to do.
///
/// A closed enumeration, like [`crate::decision::DecisionKind`]: a
/// workstation does not guess at a command it does not know. It refuses it
/// with [`CommandRefusal::Unsupported`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandKind {
    /// End the run of one agent session, now or at the next thing it asks
    /// Latch.
    Stop,
}

impl CommandKind {
    /// Every command, in the order of the specification's table.
    pub const ALL: [CommandKind; 1] = [CommandKind::Stop];

    /// The name on the wire and in the signing input.
    pub fn as_wire(self) -> &'static str {
        match self {
            CommandKind::Stop => "STOP",
        }
    }
}

/// A command as the user gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Command {
    /// Chosen by the phone, new for every command
    /// (`latch_proto::ids::is_valid_id`). A workstation carries out a
    /// command with the same identifier once.
    pub command_id: String,
    /// The workstation the command is for.
    pub workstation_id: String,
    /// The device that sends it.
    pub device_id: String,
    /// What to do.
    pub command: CommandKind,
    /// `agent.harness` of an event of the session, exactly as the event
    /// gave it.
    pub harness: String,
    /// `agent.session_id` of the same event, exactly as the event gave it.
    pub session_id: String,
    /// The phone's clock when the user gave the command.
    pub issued_at_unix_ms: u64,
    /// When the command stops counting: at most
    /// [`MAX_COMMAND_LIFETIME_MS`] after `issued_at_unix_ms`.
    pub expires_at_unix_ms: u64,
    /// At least 16 random bytes, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub nonce: Vec<u8>,
    /// `device_unlocked` is enough for a stop.
    pub user_presence: UserPresence,
}

/// The label that starts [`Command::signing_input`], with its zero byte.
pub const COMMAND_LABEL: &[u8] = b"latch/v1/command\0";

impl Command {
    /// The exact bytes the phone signs and the workstation verifies.
    ///
    /// ```text
    /// "latch/v1/command" || 0x00
    /// || field(command_id)
    /// || field(workstation_id)
    /// || field(device_id)
    /// || field(command)
    /// || field(harness)
    /// || field(session_id)
    /// || issued_at_unix_ms (8 bytes, big-endian)
    /// || expires_at_unix_ms (8 bytes, big-endian)
    /// || field(nonce)
    /// || field(user_presence)
    /// ```
    ///
    /// `field(x)` is a four-byte big-endian length followed by `x`.
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(COMMAND_LABEL);
        put_field(&mut out, self.command_id.as_bytes());
        put_field(&mut out, self.workstation_id.as_bytes());
        put_field(&mut out, self.device_id.as_bytes());
        put_field(&mut out, self.command.as_wire().as_bytes());
        put_field(&mut out, self.harness.as_bytes());
        put_field(&mut out, self.session_id.as_bytes());
        out.extend_from_slice(&self.issued_at_unix_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix_ms.to_be_bytes());
        put_field(&mut out, &self.nonce);
        put_field(&mut out, self.user_presence.as_wire().as_bytes());
        out
    }

    /// The last moment, by the workstation's clock, at which this command
    /// still counts: its expiry and the allowance for clocks that differ
    /// ([`MAX_CLOCK_SKEW_MS`]).
    pub fn counts_until_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS)
    }
}

/// A command with the phone's signature over [`Command::signing_input`],
/// made with the decision key: ES256, ASN.1 DER, as for a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignedCommand {
    #[serde(flatten)]
    pub command: Command,
    pub signature: DecisionSignature,
}

/// What became of a command, as the device that sent it is told in a
/// [`crate::phone::WorkstationMessage::CommandResult`]. An open enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommandOutcome {
    /// The agent asked Latch something, was refused, and its harness was
    /// told to end the run.
    Stopped,
    /// The agent asked Latch something and was refused with the word that
    /// the user stopped it. Its harness gives Latch no way to end the run,
    /// so whether the agent stops is up to the agent.
    Told,
    /// The session asks nothing right now. The stop is kept, and the next
    /// thing the session asks before `until_unix_ms` is answered with it; a
    /// second result then says `stopped` or `told`. An agent that asks
    /// nothing until then is not stopped.
    Kept,
    /// The command was not carried out. `reason` says why.
    Refused,
    /// A value this version does not know, kept as it was read. The phone
    /// claims nothing about the agent.
    #[serde(untagged)]
    Unknown(String),
}

impl CommandOutcome {
    /// Every outcome this version knows.
    pub const ALL: [CommandOutcome; 4] =
        [CommandOutcome::Stopped, CommandOutcome::Told, CommandOutcome::Kept, CommandOutcome::Refused];
}

/// Why a workstation did not carry out a command. An open enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommandRefusal {
    /// The command names another workstation or device.
    WrongTarget,
    /// The signature does not verify under the device's decision key.
    BadSignature,
    /// The command's time was over when it arrived.
    Expired,
    /// The command says it was given in the future, by more than the
    /// allowance for clocks that differ.
    IssuedInFuture,
    /// The command ends before it begins, or lives longer than
    /// [`MAX_COMMAND_LIFETIME_MS`].
    InvalidLifetime,
    /// The command's `user_presence` is `none`.
    PresenceRequired,
    /// The nonce is too short, an identifier is not valid, or `harness` or
    /// `session_id` is empty or too long.
    Incomplete,
    /// The workstation does not know this command.
    Unsupported,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl CommandRefusal {
    /// The reasons `latch_crypto::command::check` gives, in the order its
    /// checks run. There is a test vector for each.
    pub const CHECKS: [CommandRefusal; 7] = [
        CommandRefusal::WrongTarget,
        CommandRefusal::BadSignature,
        CommandRefusal::Expired,
        CommandRefusal::IssuedInFuture,
        CommandRefusal::InvalidLifetime,
        CommandRefusal::PresenceRequired,
        CommandRefusal::Incomplete,
    ];

    /// Every reason this version knows.
    pub const ALL: [CommandRefusal; 8] = [
        CommandRefusal::WrongTarget,
        CommandRefusal::BadSignature,
        CommandRefusal::Expired,
        CommandRefusal::IssuedInFuture,
        CommandRefusal::InvalidLifetime,
        CommandRefusal::PresenceRequired,
        CommandRefusal::Incomplete,
        CommandRefusal::Unsupported,
    ];

    /// The name on the wire, which is also the name the vector files use.
    pub fn as_wire(&self) -> &str {
        match self {
            CommandRefusal::WrongTarget => "wrong_target",
            CommandRefusal::BadSignature => "bad_signature",
            CommandRefusal::Expired => "expired",
            CommandRefusal::IssuedInFuture => "issued_in_future",
            CommandRefusal::InvalidLifetime => "invalid_lifetime",
            CommandRefusal::PresenceRequired => "presence_required",
            CommandRefusal::Incomplete => "incomplete",
            CommandRefusal::Unsupported => "unsupported",
            CommandRefusal::Unknown(text) => text,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Command {
        Command {
            command_id: "cmd_1".into(),
            workstation_id: "wks_1".into(),
            device_id: "dev_1".into(),
            command: CommandKind::Stop,
            harness: "claude-code".into(),
            session_id: "s1".into(),
            issued_at_unix_ms: 1_000,
            expires_at_unix_ms: 2_000,
            nonce: vec![7; 16],
            user_presence: UserPresence::DeviceUnlocked,
        }
    }

    #[test]
    fn every_field_changes_the_signing_input() {
        type Change = fn(&mut Command);
        let changes: [Change; 9] = [
            |c| c.command_id.push('x'),
            |c| c.workstation_id.push('x'),
            |c| c.device_id.push('x'),
            |c| c.harness.push('x'),
            |c| c.session_id.push('x'),
            |c| c.issued_at_unix_ms += 1,
            |c| c.expires_at_unix_ms += 1,
            |c| c.nonce.push(1),
            |c| c.user_presence = UserPresence::Biometric,
        ];
        let mut inputs = vec![sample().signing_input()];
        for change in changes {
            let mut command = sample();
            change(&mut command);
            inputs.push(command.signing_input());
        }
        // Moving a character from one field to the next is another command.
        inputs.push(Command { harness: "claude-codes".into(), session_id: "1".into(), ..sample() }.signing_input());
        for (index, input) in inputs.iter().enumerate() {
            assert!(!inputs[..index].contains(input), "change {index} gives the same bytes as an earlier one");
        }
        assert!(inputs.iter().all(|input| input.starts_with(COMMAND_LABEL)));
        // No decision starts like this, so a signature on one is never a
        // signature on the other.
        assert!(!COMMAND_LABEL.starts_with(crate::decision::DECISION_LABEL));
        assert!(!crate::decision::DECISION_LABEL.starts_with(COMMAND_LABEL));
    }

    #[test]
    fn a_command_of_another_kind_is_not_read() {
        let json = serde_json::to_value(sample()).unwrap();
        assert_eq!(json["command"], "STOP");
        assert_eq!(serde_json::from_value::<Command>(json.clone()).unwrap(), sample());
        let mut other = json;
        other["command"] = "DELETE_EVERYTHING".into();
        assert!(serde_json::from_value::<Command>(other).is_err());
    }

    #[test]
    fn names_on_the_wire_are_the_ones_the_types_write() {
        for reason in CommandRefusal::ALL {
            assert_eq!(serde_json::to_value(&reason).unwrap(), reason.as_wire());
        }
        assert!(CommandRefusal::CHECKS.iter().all(|reason| CommandRefusal::ALL.contains(reason)));
        for kind in CommandKind::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_wire());
        }
        // Values of a later version are read and kept.
        let later: CommandOutcome = serde_json::from_str("\"later\"").unwrap();
        assert_eq!(later, CommandOutcome::Unknown("later".into()));
        let later: CommandRefusal = serde_json::from_str("\"later\"").unwrap();
        assert_eq!(later.as_wire(), "later");
    }
}
