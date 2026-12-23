//! Stopping an agent, in two steps, with the signature made outside.
//!
//! The steps are those of a decision: [`prepare_stop`] builds the command and
//! returns the bytes to sign, the app signs them in the keystore, and
//! [`finish_command`] checks the signature and only then seals the envelope.

use latch_crypto::command::{check, check_unsigned};
use latch_crypto::keys::random_bytes;
use latch_proto::command::{Command, CommandKind, CommandRefusal as ProtoRefusal, SignedCommand};
use latch_proto::command::{CommandOutcome as ProtoOutcome, MAX_COMMAND_LIFETIME_MS};
use latch_proto::decision::{DecisionSignature, SignatureAlg};
use latch_proto::ids::{new_id_at, COMMAND_PREFIX, MESSAGE_PREFIX};
use latch_proto::phone::{MessageRequest, PhoneMessage};
use serde::{Deserialize, Serialize};

use crate::decision::{signature_to_der, SignatureEncoding, UserPresence};
use crate::error::{guard, LatchError};
use crate::relay::{path_segment, RelayRequest};
use crate::state::PhoneState;

const PREPARED_VERSION: u8 = 1;

/// One agent session on the workstation.
///
/// The app does not build one: `EventSummary.agent_session` has it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AgentSession {
    /// The program that runs the agent, as the event names it.
    pub harness: String,
    /// Its identifier for the session, as the event names it.
    pub session_id: String,
}

/// A stop that waits for its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PreparedCommand {
    /// Sign exactly these bytes with the decision key, as for a decision:
    /// ECDSA over P-256 with SHA-256. Give the keystore the message, not a
    /// hash of it.
    pub signing_input: Vec<u8>,
    /// Hand this back to [`finish_command`] unchanged. It may be stored with
    /// its signature, as the session state is stored, until that call
    /// (`docs/bindings.md`, "An answer given without a connection").
    /// Without its signature it stays in memory.
    pub prepared: Vec<u8>,
}

/// A sealed command.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SealedCommand {
    /// **Store this in place of the state passed in, before sending
    /// `request`.**
    pub new_state: Vec<u8>,
    /// Keep this: the result (`IncomingMessage.CommandResult`) names it.
    pub command_id: String,
    /// When the command stops counting. Without a result by then, plus five
    /// minutes for clocks that differ, the workstation was not reached and
    /// the agent was not stopped.
    pub expires_at_unix_ms: u64,
    /// The envelope on its own. `request` already holds it.
    pub envelope: Vec<u8>,
    /// `POST /v1/devices/{device_id}/messages`. Sign it with `sign_request`
    /// and send it. 204 means that the relay keeps the command for the
    /// workstation, **not** that the agent stopped: say "sent" until the
    /// result arrives. If no answer comes, send this same request again with
    /// a fresh signature; do not seal the command a second time. If the
    /// relay refuses it, `parse_error_response` says whether to send it
    /// again or to take the seal back.
    pub request: RelayRequest,
}

/// What became of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CommandOutcome {
    /// The agent asked for something, was refused, and its run was ended.
    Stopped,
    /// The agent asked for something and was refused with the word that the
    /// user stopped it. Its program gives Latch no way to end the run: say
    /// "told to stop", not "stopped".
    Told,
    /// The agent asks for nothing right now. It gets the stop with the next
    /// thing it asks for, until `until_unix_ms`, and a second result then
    /// says so. Say "will stop at its next step".
    Kept,
    /// The command was not carried out: the agent goes on. `reason` says
    /// why.
    Refused,
    /// An outcome this version does not know. Say nothing about the agent.
    Unknown,
}

impl CommandOutcome {
    pub(crate) fn from_proto(outcome: ProtoOutcome) -> Self {
        match outcome {
            ProtoOutcome::Stopped => CommandOutcome::Stopped,
            ProtoOutcome::Told => CommandOutcome::Told,
            ProtoOutcome::Kept => CommandOutcome::Kept,
            ProtoOutcome::Refused => CommandOutcome::Refused,
            ProtoOutcome::Unknown(_) => CommandOutcome::Unknown,
        }
    }
}

/// Why the workstation did not carry out a command. The names are the
/// protocol's; see `docs/protocol/04-decisions.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CommandRefusal {
    /// The command names another workstation or device.
    WrongTarget,
    /// The signature does not verify under the decision key given at
    /// pairing. If the hardware key was replaced, pair again.
    BadSignature,
    /// The command's time was over when it arrived.
    Expired,
    /// This device's clock is more than five minutes ahead of the
    /// workstation's.
    IssuedInFuture,
    /// The command lives too long, or ends before it begins.
    InvalidLifetime,
    /// The command says that nobody unlocked the phone.
    PresenceRequired,
    /// The command misses a part, or names no session.
    Incomplete,
    /// The workstation is older than this command.
    Unsupported,
    /// A reason this version does not know.
    Unknown,
}

impl CommandRefusal {
    pub(crate) fn from_proto(reason: ProtoRefusal) -> Self {
        match reason {
            ProtoRefusal::WrongTarget => CommandRefusal::WrongTarget,
            ProtoRefusal::BadSignature => CommandRefusal::BadSignature,
            ProtoRefusal::Expired => CommandRefusal::Expired,
            ProtoRefusal::IssuedInFuture => CommandRefusal::IssuedInFuture,
            ProtoRefusal::InvalidLifetime => CommandRefusal::InvalidLifetime,
            ProtoRefusal::PresenceRequired => CommandRefusal::PresenceRequired,
            ProtoRefusal::Incomplete => CommandRefusal::Incomplete,
            ProtoRefusal::Unsupported => CommandRefusal::Unsupported,
            ProtoRefusal::Unknown(_) => CommandRefusal::Unknown,
        }
    }
}

/// What travels from [`prepare_stop`] to [`finish_command`].
#[derive(Serialize, Deserialize)]
struct Prepared {
    v: u8,
    command: Command,
}

/// The binding's error for each way the protocol's check refuses a command.
fn refusal(reason: ProtoRefusal) -> LatchError {
    match reason {
        ProtoRefusal::WrongTarget => LatchError::WrongSession,
        ProtoRefusal::BadSignature => LatchError::InvalidSignature,
        ProtoRefusal::Expired => LatchError::CommandExpired,
        ProtoRefusal::PresenceRequired => LatchError::PresenceRequired,
        ProtoRefusal::Incomplete => LatchError::InvalidArgument("the session has no name, or a name that is too long"),
        // `prepare_stop` sets both times from one clock.
        ProtoRefusal::IssuedInFuture
        | ProtoRefusal::InvalidLifetime
        | ProtoRefusal::Unsupported
        | ProtoRefusal::Unknown(_) => LatchError::InvalidArgument("the prepared command is damaged"),
    }
}

/// Builds a stop for one agent session and returns the bytes to sign.
///
/// It needs no event that waits: a stop works at any time. The session state
/// is read, not changed: there is no new state to store. The command counts
/// for ten minutes.
///
/// - `session`: `EventSummary.agent_session` of any event of the session,
///   unchanged.
/// - `user_presence`: `DeviceUnlocked` is enough. A stop needs no
///   biometrics.
///
/// Errors: `InvalidState`, `InvalidArgument` (the session has no name),
/// `PresenceRequired`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn prepare_stop(
    state: Vec<u8>,
    session: AgentSession,
    user_presence: UserPresence,
) -> Result<PreparedCommand, LatchError> {
    prepare_stop_at(state, session, user_presence, crate::clock::now_unix_ms())
}

/// As [`prepare_stop`], with the time given by the caller instead of read
/// from the system clock.
///
/// This form is not exported to Swift and Kotlin. It is what the JavaScript
/// binding calls, with the browser's clock.
///
/// Errors: as [`prepare_stop`].
pub fn prepare_stop_at(
    state: Vec<u8>,
    session: AgentSession,
    user_presence: UserPresence,
    now_unix_ms: u64,
) -> Result<PreparedCommand, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        let command = Command {
            command_id: new_id_at(COMMAND_PREFIX, now_unix_ms),
            workstation_id: state.session.workstation_id().to_owned(),
            device_id: state.session.device_id().to_owned(),
            command: CommandKind::Stop,
            harness: session.harness,
            session_id: session.session_id,
            issued_at_unix_ms: now_unix_ms,
            expires_at_unix_ms: now_unix_ms.saturating_add(MAX_COMMAND_LIFETIME_MS),
            nonce: random_bytes::<16>().to_vec(),
            user_presence: user_presence.into_proto(),
        };
        check_unsigned(&command, state.session.workstation_id(), state.session.device_id(), now_unix_ms)
            .map_err(refusal)?;
        let signing_input = command.signing_input();
        let prepared =
            serde_json::to_vec(&Prepared { v: PREPARED_VERSION, command }).map_err(|_| LatchError::Internal)?;
        Ok(PreparedCommand { signing_input, prepared })
    })
}

/// Checks the signature on a prepared command and seals it.
///
/// - `state`: the session state as stored now, not a copy kept from before
///   the command was signed.
/// - `prepared`: from [`prepare_stop`].
/// - `signature` and `encoding`: as for `finish_decision`.
///
/// Before anything is sealed, the command goes through the same check the
/// workstation runs. If it fails, the session has not moved and the state
/// passed in is still current.
///
/// Errors: `InvalidState`, `InvalidArgument` (`prepared` is damaged),
/// `InvalidSignature`, `WrongSession` (`state` is another session's),
/// `CommandExpired`, `PresenceRequired`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn finish_command(
    state: Vec<u8>,
    prepared: Vec<u8>,
    signature: Vec<u8>,
    encoding: SignatureEncoding,
) -> Result<SealedCommand, LatchError> {
    finish_command_at(state, prepared, signature, encoding, crate::clock::now_unix_ms())
}

/// As [`finish_command`], with the time given by the caller instead of read
/// from the system clock.
///
/// This form is not exported to Swift and Kotlin. It is what the JavaScript
/// binding calls, with the browser's clock.
///
/// Errors: as [`finish_command`].
pub fn finish_command_at(
    state: Vec<u8>,
    prepared: Vec<u8>,
    signature: Vec<u8>,
    encoding: SignatureEncoding,
    now_unix_ms: u64,
) -> Result<SealedCommand, LatchError> {
    guard(|| {
        let mut state = PhoneState::from_bytes(state)?;
        let damaged = LatchError::InvalidArgument("the prepared command is damaged");
        let prepared: Prepared = serde_json::from_slice(&prepared).map_err(|_| damaged)?;
        if prepared.v != PREPARED_VERSION {
            return Err(damaged);
        }
        let command = prepared.command;
        let (command_id, expires_at_unix_ms) = (command.command_id.clone(), command.expires_at_unix_ms);
        let signed = SignedCommand {
            command,
            signature: DecisionSignature { alg: SignatureAlg::Es256, sig: signature_to_der(&signature, encoding)? },
        };
        let (workstation_id, device_id) = (state.session.workstation_id(), state.session.device_id().to_owned());
        check(&signed, workstation_id, &device_id, &state.decision_public_key, now_unix_ms).map_err(refusal)?;
        let device = path_segment(&device_id).ok_or(LatchError::InvalidState)?;
        let path = format!("/v1/devices/{device}/messages");

        let message = PhoneMessage::Command { command: Box::new(signed) };
        let plaintext = serde_json::to_vec(&message).map_err(|_| LatchError::Internal)?;
        let envelope = state.session.seal(&plaintext)?;
        state.advance();
        // The relay sees this identifier and this time. The command's own
        // identifier stays inside the envelope.
        let request = MessageRequest {
            message_id: new_id_at(MESSAGE_PREFIX, now_unix_ms),
            expires_at_unix_ms,
            ciphertext: envelope.clone(),
        };
        let body = serde_json::to_vec(&request).map_err(|_| LatchError::Internal)?;
        Ok(SealedCommand {
            new_state: state.to_bytes(),
            command_id,
            expires_at_unix_ms,
            envelope,
            request: RelayRequest { method: "POST".into(), path, body },
        })
    })
}
