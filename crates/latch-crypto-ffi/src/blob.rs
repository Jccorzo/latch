//! Diffs stored on the relay.

use sha2::{Digest, Sha256};

use crate::error::{guard, LatchError};
use crate::message::parse_event;

/// Checks and decrypts a downloaded blob.
///
/// - `event_json`: the event that names the blob. Its key and hash are read
///   from there, so the app never handles the blob key.
/// - `ciphertext`: the body of the relay's answer to the blob request in the
///   event's summary.
///
/// Returns the diff as the workstation stored it.
///
/// Errors: `InvalidArgument` (not an event, or the event names no blob),
/// `BlobMismatch`, `InvalidKey`, `MalformedEnvelope`, `AuthenticationFailed`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn open_blob(event_json: String, ciphertext: Vec<u8>) -> Result<Vec<u8>, LatchError> {
    guard(|| {
        let event = parse_event(&event_json)?;
        let blob = event
            .diff_summary
            .as_ref()
            .and_then(|d| d.external_blob.as_ref())
            .ok_or(LatchError::InvalidArgument("the event names no blob"))?;
        let digest: [u8; 32] = Sha256::digest(&ciphertext).into();
        if digest != blob.ciphertext_sha256 {
            return Err(LatchError::BlobMismatch);
        }
        Ok(latch_crypto::blob::open(&blob.key, &ciphertext)?)
    })
}
