//! The session state blob the app stores.
//!
//! Layout (integers big-endian):
//!
//! ```text
//! offset  size  field
//!      0     4  the ASCII bytes "LPS2"
//!      4     8  generation: how many times the session has moved
//!     12    65  the decision public key given at pairing (SEC1, uncompressed)
//!     77    32  the workstation's Ed25519 identity key, from the pairing link
//!    109     n  the session as `latch-crypto` serialises it
//! ```
//!
//! The app treats the whole blob as opaque. The layout is written down so
//! that a later version of this library can read an older blob. A blob that
//! starts with "LPS1" (no identity key, and a session without an identifier)
//! is refused: nothing was released with it.

use latch_crypto::session::{Role, Session};
use zeroize::Zeroizing;

use crate::error::{guard, LatchError};
use crate::keys::DECISION_PUBLIC_KEY_LEN;

const MAGIC: &[u8; 4] = b"LPS2";
const IDENTITY_KEY_LEN: usize = 32;
const KEY_END: usize = 4 + 8 + DECISION_PUBLIC_KEY_LEN;
const HEADER_LEN: usize = KEY_END + IDENTITY_KEY_LEN;

/// One phone's end of a session, with what the binding adds to it.
pub(crate) struct PhoneState {
    pub generation: u64,
    pub decision_public_key: Vec<u8>,
    /// The key that signs what the workstation says outside the session.
    pub workstation_identity_key: [u8; IDENTITY_KEY_LEN],
    pub session: Session,
}

impl PhoneState {
    pub fn new(session: Session, decision_public_key: Vec<u8>, workstation_identity_key: [u8; 32]) -> Self {
        PhoneState { generation: 0, decision_public_key, workstation_identity_key, session }
    }

    /// Reads a blob. The input is wiped when this returns.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, LatchError> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() <= HEADER_LEN || &bytes[..4] != MAGIC {
            return Err(LatchError::InvalidState);
        }
        let generation = u64::from_be_bytes(bytes[4..12].try_into().map_err(|_| LatchError::InvalidState)?);
        let decision_public_key =
            crate::keys::decision_public_key(&bytes[12..KEY_END]).map_err(|_| LatchError::InvalidState)?;
        let workstation_identity_key: [u8; IDENTITY_KEY_LEN] =
            bytes[KEY_END..HEADER_LEN].try_into().map_err(|_| LatchError::InvalidState)?;
        let session = Session::from_bytes(&bytes[HEADER_LEN..]).map_err(|_| LatchError::InvalidState)?;
        if session.role() != Role::Phone {
            return Err(LatchError::InvalidState);
        }
        Ok(PhoneState { generation, decision_public_key, workstation_identity_key, session })
    }

    /// Counts one more seal or open.
    pub fn advance(&mut self) {
        self.generation = self.generation.saturating_add(1);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let session = Zeroizing::new(self.session.to_bytes());
        // Sized once, so the secret bytes are not copied by a reallocation.
        let mut out = Vec::with_capacity(HEADER_LEN + session.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.decision_public_key);
        out.extend_from_slice(&self.workstation_identity_key);
        out.extend_from_slice(&session);
        out
    }
}

/// What a session state says about itself. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SessionInfo {
    /// This phone's identifier in this pairing.
    pub device_id: String,
    /// The workstation the session is with.
    pub workstation_id: String,
    /// The session's identifier, 16 bytes. Not secret: it is in the header
    /// of every envelope of the session.
    pub session_id: Vec<u8>,
    /// The workstation's Ed25519 identity key from the pairing link, 32
    /// bytes. It verifies what the workstation signs.
    pub workstation_identity_key: Vec<u8>,
    /// The decision public key given at pairing, 65 bytes. Decisions are
    /// checked against it before they are sealed.
    pub decision_public_key: Vec<u8>,
    /// Goes up by one with every envelope opened and every decision sealed.
    /// Of two states of one session, the one with the higher number is the
    /// newer. Never store a state over one with a higher number.
    pub generation: u64,
}

/// Reads the public facts of a session state, and so checks that the blob
/// can be loaded.
///
/// Errors: `InvalidState`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn session_info(state: Vec<u8>) -> Result<SessionInfo, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        Ok(SessionInfo {
            device_id: state.session.device_id().to_owned(),
            workstation_id: state.session.workstation_id().to_owned(),
            session_id: state.session.session_id().to_vec(),
            workstation_identity_key: state.workstation_identity_key.to_vec(),
            decision_public_key: state.decision_public_key.clone(),
            generation: state.generation,
        })
    })
}
