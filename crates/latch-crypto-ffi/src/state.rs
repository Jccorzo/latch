//! The session state blob the app stores.
//!
//! Layout (integers big-endian):
//!
//! ```text
//! offset  size  field
//!      0     4  the ASCII bytes "LPS2"
//!      4     8  generation: how many times the session has moved
//!     12    65  the decision public key given at pairing (SEC1, uncompressed)
//!     77    65  the presence public key given at pairing (SEC1, uncompressed)
//!    142     n  the session as `latch-crypto` serialises it
//! ```
//!
//! The app treats the whole blob as opaque. The layout is written down so
//! that a later version of this library can read an older blob. "LPS1", the
//! layout of protocol version 0, had one key and is not read: a device of
//! that version has no presence key and must pair again.

use latch_crypto::decision::{validate_device_keys, DevicePublicKeys};
use latch_crypto::session::{Role, Session};
use zeroize::Zeroizing;

use crate::error::{guard, LatchError};
use crate::keys::DECISION_PUBLIC_KEY_LEN;

const MAGIC: &[u8; 4] = b"LPS2";
const KEYS_AT: usize = 4 + 8;
const HEADER_LEN: usize = KEYS_AT + 2 * DECISION_PUBLIC_KEY_LEN;

/// One phone's end of a session, with what the binding adds to it.
pub(crate) struct PhoneState {
    pub generation: u64,
    /// The phone's two decision public keys, as the workstation holds them.
    pub keys: DevicePublicKeys,
    pub session: Session,
}

impl PhoneState {
    pub fn new(session: Session, keys: DevicePublicKeys) -> Self {
        PhoneState { generation: 0, keys, session }
    }

    /// Reads a blob. The input is wiped when this returns.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, LatchError> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() <= HEADER_LEN || &bytes[..4] != MAGIC {
            return Err(LatchError::InvalidState);
        }
        let generation = u64::from_be_bytes(bytes[4..12].try_into().map_err(|_| LatchError::InvalidState)?);
        let (decision_key, presence_key) = bytes[KEYS_AT..HEADER_LEN].split_at(DECISION_PUBLIC_KEY_LEN);
        let keys = DevicePublicKeys { decision_key: decision_key.to_vec(), presence_key: presence_key.to_vec() };
        validate_device_keys(keys.as_keys()).map_err(|_| LatchError::InvalidState)?;
        let session = Session::from_bytes(&bytes[HEADER_LEN..]).map_err(|_| LatchError::InvalidState)?;
        if session.role() != Role::Phone {
            return Err(LatchError::InvalidState);
        }
        Ok(PhoneState { generation, keys, session })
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
        out.extend_from_slice(&self.keys.decision_key);
        out.extend_from_slice(&self.keys.presence_key);
        out.extend_from_slice(&session);
        out
    }
}

/// What a session state says about itself. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SessionInfo {
    /// This phone's identifier in this pairing.
    pub device_id: String,
    /// The workstation the session is with.
    pub workstation_id: String,
    /// The decision public key given at pairing, 65 bytes. A decision made
    /// without a biometric check is verified against it before it is sealed.
    pub decision_public_key: Vec<u8>,
    /// The presence public key given at pairing, 65 bytes. A decision made
    /// after a biometric check is verified against it before it is sealed.
    pub presence_public_key: Vec<u8>,
    /// Goes up by one with every envelope opened and every decision sealed.
    /// Of two states of one session, the one with the higher number is the
    /// newer. Never store a state over one with a higher number.
    pub generation: u64,
}

/// Reads the public facts of a session state, and so checks that the blob
/// can be loaded.
///
/// Errors: `InvalidState`.
#[uniffi::export]
pub fn session_info(state: Vec<u8>) -> Result<SessionInfo, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        Ok(SessionInfo {
            device_id: state.session.device_id().to_owned(),
            workstation_id: state.session.workstation_id().to_owned(),
            decision_public_key: state.keys.decision_key.clone(),
            presence_public_key: state.keys.presence_key.clone(),
            generation: state.generation,
        })
    })
}
