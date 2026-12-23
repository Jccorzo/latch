//! Long-term keys and the signatures made with them.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::CryptoError;

/// Fills an array from the operating system's random source.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("operating system random source");
    out
}

/// An Ed25519 signing key.
///
/// A workstation has one as its identity and signs its relay login with it.
/// A phone has one to sign its requests to the relay. Neither signs decisions:
/// that is the phone's P-256 key, held in hardware.
///
/// The secret is wiped when the value is dropped (`ed25519-dalek` does
/// that), and `Debug` prints the public key only.
pub struct SigningIdentity(SigningKey);

impl std::fmt::Debug for SigningIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningIdentity").field("public", &hex::encode(self.public())).finish_non_exhaustive()
    }
}

impl SigningIdentity {
    pub fn generate() -> Self {
        let mut seed = random_bytes::<32>();
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        SigningIdentity(key)
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        SigningIdentity(SigningKey::from_bytes(secret))
    }

    /// The secret key. Store it only in the operating system's keychain.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

/// Verifies an Ed25519 signature, rejecting weak keys and non-canonical
/// signatures.
pub fn verify_signature(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let public: &[u8; 32] = public.try_into().map_err(|_| CryptoError::Key)?;
    let signature: &[u8; 64] = signature.try_into().map_err(|_| CryptoError::Signature)?;
    let key = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::Key)?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature)).map_err(|_| CryptoError::Signature)
}

/// Checks that `public` is a usable Ed25519 public key: 32 bytes that decode
/// to a point on the curve, and not one of the eight weak (small-order)
/// points, which include the identity.
///
/// A signature made by a weak key verifies for almost any message, so such a
/// key must never be registered. [`verify_signature`] refuses the same keys.
pub fn validate_auth_key(public: &[u8]) -> Result<(), CryptoError> {
    let public: &[u8; 32] = public.try_into().map_err(|_| CryptoError::Key)?;
    let key = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::Key)?;
    if key.is_weak() {
        return Err(CryptoError::Key);
    }
    Ok(())
}

/// An X25519 key pair. The secret half is wiped when the value is dropped,
/// and `Debug` prints the public half only.
#[derive(Clone)]
pub struct AgreementKeypair {
    private: [u8; 32],
    /// The public key.
    pub public: [u8; 32],
}

impl AgreementKeypair {
    pub fn generate() -> Self {
        let mut private = random_bytes::<32>();
        let pair = Self::from_private(private);
        private.zeroize();
        pair
    }

    pub fn from_private(private: [u8; 32]) -> Self {
        let public = x25519_dalek::x25519(private, x25519_dalek::X25519_BASEPOINT_BYTES);
        AgreementKeypair { private, public }
    }

    /// The secret key. Store it only where the platform protects it, and
    /// wipe any copy made of it.
    pub fn private(&self) -> &[u8; 32] {
        &self.private
    }
}

impl std::fmt::Debug for AgreementKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgreementKeypair").field("public", &hex::encode(self.public)).finish_non_exhaustive()
    }
}

impl Drop for AgreementKeypair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let id = SigningIdentity::generate();
        let sig = id.sign(b"hello");
        assert_eq!(verify_signature(&id.public(), b"hello", &sig), Ok(()));
        assert_eq!(verify_signature(&id.public(), b"hellp", &sig), Err(CryptoError::Signature));
        let other = SigningIdentity::generate();
        assert_eq!(verify_signature(&other.public(), b"hello", &sig), Err(CryptoError::Signature));
        assert_eq!(verify_signature(&[0u8; 31], b"hello", &sig), Err(CryptoError::Key));
    }

    /// Whatever prints a key with `{:?}`, a log line or a failed assertion,
    /// must not print the secret.
    #[test]
    fn debug_output_holds_no_secret() {
        let secret = [0x5au8; 32];
        let identity = SigningIdentity::from_bytes(&secret);
        let pair = AgreementKeypair::from_private(secret);
        for text in [format!("{identity:?}"), format!("{identity:#?}"), format!("{pair:?}"), format!("{pair:#?}")] {
            assert!(!text.contains(&hex::encode(secret)), "{text}");
            assert!(!text.contains("90, 90") && !text.contains("5a5a"), "{text}");
        }
        assert!(format!("{identity:?}").contains(&hex::encode(identity.public())));
        assert!(format!("{pair:?}").contains(&hex::encode(pair.public)));
    }

    #[test]
    fn identity_round_trips() {
        let id = SigningIdentity::generate();
        let again = SigningIdentity::from_bytes(&id.to_bytes());
        assert_eq!(id.public(), again.public());
    }

    #[test]
    fn x25519_public_matches_rfc7748() {
        // RFC 7748 section 6.1, Alice's key pair.
        let private: [u8; 32] = hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .unwrap()
            .try_into()
            .unwrap();
        let pair = AgreementKeypair::from_private(private);
        assert_eq!(hex::encode(pair.public), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    }

    /// The eight points of small order on the curve, as encoded. A signature
    /// "made" by any of them verifies for almost every message.
    pub(crate) const WEAK_KEYS: [&str; 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];

    #[test]
    fn auth_key_validation() {
        assert_eq!(validate_auth_key(&SigningIdentity::generate().public()), Ok(()));
        assert_eq!(validate_auth_key(&SigningIdentity::from_bytes(&[7; 32]).public()), Ok(()));
        assert_eq!(validate_auth_key(&[0u8; 31]), Err(CryptoError::Key));
        assert_eq!(validate_auth_key(&[0u8; 33]), Err(CryptoError::Key));
        assert_eq!(validate_auth_key(&[]), Err(CryptoError::Key));
        for weak in WEAK_KEYS {
            assert_eq!(validate_auth_key(&hex::decode(weak).unwrap()), Err(CryptoError::Key), "{weak}");
        }
        // Bytes that are not the encoding of any point: y = 2 has no x.
        let mut no_point = [0u8; 32];
        no_point[0] = 2;
        assert_eq!(validate_auth_key(&no_point), Err(CryptoError::Key));
    }
}
