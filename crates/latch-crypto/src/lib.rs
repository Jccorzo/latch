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
//! - [`blob`]: encryption of diffs stored on the relay.
//!
//! The specification is in `docs/protocol/`. Nothing here has had an external
//! review yet; see `SECURITY.md`.

pub mod blob;
pub mod decision;
pub mod keys;
pub mod pairing;
pub mod session;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("pairing handshake failed")]
    Handshake,
    #[error("pairing payload is malformed")]
    PairingPayload,
    /// A public key in the phone's device description is not a usable key.
    /// The text names the field: `decision_key` or `auth_key`.
    #[error("the device's {0} is not a valid public key")]
    DeviceKey(&'static str),
    #[error("envelope is malformed: {0}")]
    Envelope(&'static str),
    #[error("envelope does not belong to this session")]
    WrongSession,
    #[error("envelope could not be authenticated")]
    Authentication,
    #[error("message {0} was already received or is too old")]
    Replay(u64),
    #[error("message is too far ahead of the last one received")]
    TooFarAhead,
    #[error("message is too large")]
    TooLarge,
    #[error("key is malformed")]
    Key,
    #[error("signature is invalid")]
    Signature,
    #[error("session state is malformed")]
    State,
}
