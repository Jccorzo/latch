//! The phone's keys.
//!
//! A phone has three. The decision key (P-256) is made and kept in the
//! phone's hardware keystore and never comes here; only its public half
//! does. The other two are made here and handed to the app to store.

use latch_crypto::decision::validate_decision_key;
use latch_crypto::keys::{AgreementKeypair, SigningIdentity};
use zeroize::Zeroizing;

use crate::error::{guard, LatchError};

/// Length of a P-256 public key as an uncompressed SEC1 point.
pub(crate) const DECISION_PUBLIC_KEY_LEN: usize = 65;

/// What comes before the point in the X.509 `SubjectPublicKeyInfo` encoding
/// of a P-256 public key. Java and Android return this form from
/// `PublicKey.getEncoded()`. The prefix is the same for every P-256 key:
/// the outer sequence, the algorithm (`id-ecPublicKey`, `prime256v1`) and
/// the header of a 66-byte bit string.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The two secret keys this library makes for a phone.
///
/// **Store both in the Keychain or Keystore-wrapped storage, for this device
/// only, and keep them out of backups.** Make a new set for every pairing,
/// also when pairing again with the same workstation, and never use one set
/// for two pairings: the device identifier is derived from the auth key, and
/// the relay refuses an identifier it already has.
#[derive(uniffi::Record)]
pub struct DeviceKeys {
    /// Ed25519 secret key, 32 bytes. Signs this phone's requests to the
    /// relay. Needed for every request, also in a notification extension.
    pub auth_key: Vec<u8>,
    /// X25519 secret key, 32 bytes. Used in the pairing handshake.
    pub agreement_key: Vec<u8>,
}

/// Makes the auth key and the agreement key from the system's random
/// source.
///
/// Errors: `Internal` if the system gives no random bytes.
#[uniffi::export]
pub fn create_device_keys() -> Result<DeviceKeys, LatchError> {
    guard(|| {
        let auth = SigningIdentity::generate();
        let agreement = AgreementKeypair::generate();
        let auth_key = Zeroizing::new(auth.to_bytes());
        Ok(DeviceKeys { auth_key: auth_key.to_vec(), agreement_key: agreement.private.to_vec() })
    })
}

/// Reads a 32-byte secret key. The caller's copy is not touched.
pub(crate) fn secret32(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, LatchError> {
    let key: [u8; 32] = bytes.try_into().map_err(|_| LatchError::InvalidKey)?;
    Ok(Zeroizing::new(key))
}

/// Reads the auth key.
pub(crate) fn auth_identity(bytes: &[u8]) -> Result<SigningIdentity, LatchError> {
    Ok(SigningIdentity::from_bytes(&*secret32(bytes)?))
}

/// Reads a decision public key and returns it as 65 bytes.
///
/// Two forms are accepted, and they cannot be confused: they differ in
/// length and in their first byte.
///
/// - 65 bytes: the uncompressed SEC1 point, `04 || X || Y`.
/// - 91 bytes: the X.509 `SubjectPublicKeyInfo` of a P-256 key.
///
/// The point goes through `latch_crypto::decision::validate_decision_key`,
/// the check the workstation applies at pairing, so a key the workstation
/// would refuse is refused here first.
pub(crate) fn decision_public_key(bytes: &[u8]) -> Result<Vec<u8>, LatchError> {
    let point = match bytes.len() {
        91 if bytes[..P256_SPKI_PREFIX.len()] == P256_SPKI_PREFIX => &bytes[P256_SPKI_PREFIX.len()..],
        _ => bytes,
    };
    validate_decision_key(point)?;
    Ok(point.to_vec())
}
