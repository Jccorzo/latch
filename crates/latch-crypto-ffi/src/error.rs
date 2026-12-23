//! The one error type that crosses the boundary.

use latch_crypto::CryptoError;

/// Why a call failed.
///
/// Swift sees an enum that conforms to `Error`; Kotlin sees a sealed class
/// `LatchException`. Each case carries a short English message for logs. A
/// message never holds a key, a signature, a session state or any text from
/// a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
#[cfg_attr(feature = "uniffi", uniffi(flat_error))]
pub enum LatchError {
    /// The text is not a Latch pairing link, or is a version this library
    /// does not read.
    #[error("the pairing link is not valid")]
    InvalidPairingLink,
    /// A key has the wrong length or is not a valid key of its kind.
    #[error("a key has the wrong length or is not a valid key")]
    InvalidKey,
    /// The session state is damaged, or another version wrote it.
    #[error("the session state is damaged or from another version")]
    InvalidState,
    /// An argument other than a key or the state is malformed.
    #[error("an argument is not valid: {0}")]
    InvalidArgument(&'static str),
    /// The pairing handshake message could not be built. The device
    /// description (label and app version) must fit in one message.
    #[error("the pairing handshake could not be built")]
    PairingFailed,
    /// The envelope is too short, or has a version or layout this library
    /// does not read. The session state is unchanged.
    #[error("the envelope is malformed: {0}")]
    MalformedEnvelope(&'static str),
    /// The envelope, event or prepared decision belongs to another session.
    #[error("this does not belong to the session")]
    WrongSession,
    /// Decryption failed: the data was changed, or was made with another
    /// key. The session state is unchanged.
    #[error("the data could not be authenticated")]
    AuthenticationFailed,
    /// This envelope was already opened. Drop it. The session state is
    /// unchanged.
    #[error("the envelope was already opened")]
    Replay,
    /// The envelope is older than the keys the session still keeps: it was
    /// skipped and more than 256 later envelopes were skipped after it, or
    /// it was opened long ago. It can never be opened. Drop it; the session
    /// works as before.
    #[error("the envelope is older than the keys the session keeps")]
    TooOld,
    /// The envelope is more than 65536 messages ahead of the last one
    /// opened. The session cannot catch up, and the user has to pair
    /// again. Pass the envelope to `session_broken_request`, which says
    /// whether to tell the workstation.
    #[error("the envelope is too far ahead of the last one opened")]
    TooFarAhead,
    /// The envelope names a session this phone does not hold for this
    /// pairing. The session state is unchanged. Pass the envelope to
    /// `session_broken_request`, which says whether to tell the
    /// workstation.
    #[error("the envelope names a session this phone does not hold")]
    UnknownSession,
    /// A "session broken" notice does not count: it is not signed by the
    /// workstation of this pairing, or it is about another pairing or
    /// another session. Ignore it: mark nothing and show nothing.
    #[error("the notice does not count and is ignored")]
    NoticeIgnored,
    /// The message does not fit in one envelope.
    #[error("the message is too large for one envelope")]
    TooLarge,
    /// The event's time to answer is over.
    #[error("the event has expired")]
    EventExpired,
    /// The stop was signed too late: it counts for ten minutes. Prepare a
    /// new one.
    #[error("the command has expired")]
    CommandExpired,
    /// This device's clock is more than five minutes behind the
    /// workstation's: what it signs now would be dated before the event it
    /// answers, and the workstation refuses that. Tell the user to set the
    /// clock.
    #[error("this device's clock is behind the workstation's")]
    ClockBehind,
    /// The event does not take this kind of decision.
    #[error("the event does not accept this decision")]
    DecisionNotAccepted,
    /// The decision lacks the field its kind takes: text that is not blank
    /// for `Steer` and `RequestChanges`, a grant for `ApprovePattern`,
    /// arguments for `EditArgs`.
    #[error("the decision is missing a field its kind needs")]
    DecisionIncomplete,
    /// The decision carries steer text, a pattern grant or edited arguments
    /// and its kind does not take that field. An empty text counts as
    /// carried. Leave the field out.
    #[error("the decision carries a field its kind does not take")]
    DecisionUnexpectedField,
    /// The pattern grant is not one of `EventSummary.suggested_grants`,
    /// unchanged. An app never builds a grant itself.
    #[error("the pattern grant is not one the event suggested")]
    InvalidGrant,
    /// A line comment names a path that is not in
    /// `EventSummary.comment_paths`, has line 0, has a text that is blank,
    /// too long or holds a control character, or the comments are over a
    /// limit of `comment_limits()`.
    #[error("a line comment is not about this event's diff, or the comments are over a limit")]
    InvalidComments,
    /// The decision's user presence is weaker than this event and kind
    /// need: `NotVerified` for any decision, or less than `Biometric` for
    /// one of `EventSummary.biometric_decisions`.
    #[error("this decision needs a stronger user presence")]
    PresenceRequired,
    /// The signature is not in the stated encoding, or was not made by the
    /// decision key given at pairing over the signing input. Nothing was
    /// sealed and the session state is unchanged.
    #[error("the signature is malformed or does not verify")]
    InvalidSignature,
    /// The value handed over as the workstation's reveal is not the one the
    /// pairing link committed to. Stop the pairing: show no code, delete
    /// the state and the keys of this attempt, and tell the user that
    /// somebody may be interfering. Report it; do not retry with another
    /// value.
    #[error("the revealed pairing value does not match the pairing link")]
    PairingRevealMismatch,
    /// The envelope decrypted with this pairing's keys, and what is inside
    /// is not signed by the workstation's identity key for this place in
    /// the session. The workstation did not send it: somebody who holds
    /// the session's keys did. Nothing of the message is returned and the
    /// session state is unchanged. Show nothing from it, drop the envelope,
    /// and report it to the user as a possible attack: the pairing's keys
    /// may have been copied, and pairing again gives new ones.
    #[error("the message is not signed by the workstation")]
    ForgedMessage,
    /// The downloaded blob is not the one the event names.
    #[error("the blob does not match the hash in its event")]
    BlobMismatch,
    /// A bug in this library. The call changed nothing.
    #[error("internal error")]
    Internal,
}

impl From<CryptoError> for LatchError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Handshake | CryptoError::PairingPayload => LatchError::PairingFailed,
            CryptoError::Envelope(what) => LatchError::MalformedEnvelope(what),
            CryptoError::WrongSession => LatchError::WrongSession,
            CryptoError::Authentication => LatchError::AuthenticationFailed,
            CryptoError::Replay(_) => LatchError::Replay,
            CryptoError::TooOld(_) => LatchError::TooOld,
            CryptoError::TooFarAhead => LatchError::TooFarAhead,
            // Only `commit_seal` gives this, and this library commits the
            // envelope it has just prepared.
            CryptoError::NotNext => LatchError::Internal,
            CryptoError::TooLarge => LatchError::TooLarge,
            // `DeviceKey` is the workstation's refusal of a phone's key at
            // pairing. A phone refuses the same keys before it sends them.
            CryptoError::Key | CryptoError::DeviceKey(_) => LatchError::InvalidKey,
            // The bindings derive the identifier from the key, so this is
            // reached only through an argument that names another device.
            CryptoError::DeviceId => LatchError::InvalidArgument("device_id"),
            CryptoError::RevealMismatch => LatchError::PairingRevealMismatch,
            CryptoError::Signature => LatchError::InvalidSignature,
            CryptoError::MessageSignature => LatchError::ForgedMessage,
            // The bindings hold the phone's end only: they never seal a
            // workstation's message, and open one only with the signed call.
            CryptoError::SignatureRequired => LatchError::Internal,
            CryptoError::State => LatchError::InvalidState,
            CryptoError::UnknownSession => LatchError::UnknownSession,
            CryptoError::Notice(_) => LatchError::NoticeIgnored,
        }
    }
}

/// Runs one exported call. A panic inside becomes [`LatchError::Internal`],
/// so nothing unwinds into Swift or Kotlin. The panic text is not passed on.
pub(crate) fn guard<T>(call: impl FnOnce() -> Result<T, LatchError>) -> Result<T, LatchError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).unwrap_or(Err(LatchError::Internal))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_becomes_an_internal_error() {
        let result: Result<(), LatchError> = guard(|| panic!("a detail that must not cross"));
        assert_eq!(result, Err(LatchError::Internal));
        assert_eq!(LatchError::Internal.to_string(), "internal error");
        assert_eq!(guard(|| Ok(7)), Ok(7));
    }

    #[test]
    fn every_crypto_error_has_a_case() {
        use CryptoError::*;
        let table = [
            (Handshake, LatchError::PairingFailed),
            (PairingPayload, LatchError::PairingFailed),
            (Envelope("too short"), LatchError::MalformedEnvelope("too short")),
            (WrongSession, LatchError::WrongSession),
            (Authentication, LatchError::AuthenticationFailed),
            (Replay(3), LatchError::Replay),
            (TooOld(3), LatchError::TooOld),
            (NotNext, LatchError::Internal),
            (TooFarAhead, LatchError::TooFarAhead),
            (TooLarge, LatchError::TooLarge),
            (Key, LatchError::InvalidKey),
            (DeviceKey("decision_key"), LatchError::InvalidKey),
            (DeviceKey("auth_key"), LatchError::InvalidKey),
            (DeviceId, LatchError::InvalidArgument("device_id")),
            (Signature, LatchError::InvalidSignature),
            (MessageSignature, LatchError::ForgedMessage),
            (SignatureRequired, LatchError::Internal),
            (State, LatchError::InvalidState),
            (UnknownSession, LatchError::UnknownSession),
            (Notice("it names another session"), LatchError::NoticeIgnored),
        ];
        for (from, to) in table {
            assert_eq!(LatchError::from(from), to);
        }
    }
}
