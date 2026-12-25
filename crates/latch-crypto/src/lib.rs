//! Cryptography for Latch.
//!
//! One implementation, used by the workstation daemon directly and by the
//! phone apps through generated bindings, so it is reviewed once.
//!
//! - [`pairing`]: a Noise handshake that turns a scanned QR code into a
//!   session.
//! - [`session`]: a symmetric ratchet and the envelope format.
//! - [`decision`]: signature and binding checks on a phone's decision.
//! - [`keys`]: long-term keys and request signatures.
//! - [`notice`]: the signed notice that says a session is broken.
//! - [`blob`]: encryption of diffs stored on the relay.
//!
//! The specification is in `docs/protocol/`. Nothing here has had an external
//! review yet; see `SECURITY.md`.

pub mod blob;
pub mod card;
pub mod command;
pub mod decision;
pub mod keys;
pub mod notice;
pub mod pairing;
pub mod session;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("pairing handshake failed")]
    Handshake,
    #[error("pairing payload is malformed")]
    PairingPayload,
    /// A public key in the phone's device description cannot be used. The
    /// text names the field: `decision_key` or `auth_key`.
    #[error("the device's {0} is not a usable public key")]
    DeviceKey(&'static str),
    /// The phone's device description names an identifier that is not the
    /// one its `auth_key` gives.
    #[error("the device identifier is not the one its key gives")]
    DeviceId,
    /// The value a workstation revealed during pairing is not the one its
    /// pairing link committed to. The pairing is abandoned.
    #[error("the revealed pairing value does not match the link")]
    RevealMismatch,
    #[error("envelope is malformed: {0}")]
    Envelope(&'static str),
    #[error("envelope does not belong to this session")]
    WrongSession,
    /// The envelope comes from the other side and carries a session
    /// identifier that is not this session's. The receiver does not hold the
    /// session it was sealed with.
    #[error("envelope names a session this side does not hold")]
    UnknownSession,
    #[error("envelope could not be authenticated")]
    Authentication,
    /// The sequence number was opened before.
    #[error("message {0} was already received")]
    Replay(u64),
    /// The sequence number is below the oldest skipped number whose key is
    /// still kept: the envelope was opened before, or it was skipped and its
    /// key has been discarded. It can never be opened; the session is not
    /// affected.
    #[error("message {0} is older than the keys this session still keeps")]
    TooOld(u64),
    /// The sequence number is more than [`session::MAX_GAP`] past the next
    /// expected one.
    #[error("message is too far ahead of the last one received")]
    TooFarAhead,
    /// [`session::Session::commit_seal`] was given an envelope that is not
    /// the next one the session sends.
    #[error("the prepared envelope is not the next one to send")]
    NotNext,
    #[error("message is too large")]
    TooLarge,
    #[error("key is malformed")]
    Key,
    #[error("signature is invalid")]
    Signature,
    #[error("session state is malformed")]
    State,
    /// An envelope from the workstation opened, and what it holds is not
    /// signed by the workstation's identity key for this session and this
    /// position. Whoever made it has the session's keys and is not the
    /// workstation. Nothing of it is shown, and the session is unchanged.
    #[error("the message is not signed by the workstation")]
    MessageSignature,
    /// A call that seals or opens without a signature was used in the
    /// direction that carries signed messages: a workstation seals with
    /// [`session::Session::seal_signed`], a phone opens with
    /// [`session::Session::open_signed`].
    #[error("messages from the workstation are signed: use the signed call")]
    SignatureRequired,
    /// A "session broken" notice is not about the session it was checked
    /// against. The text says how.
    #[error("the notice does not count: {0}")]
    Notice(&'static str),
}
