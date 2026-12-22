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
pub struct SigningIdentity(SigningKey);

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

/// An X25519 key pair.
#[derive(Clone)]
pub struct AgreementKeypair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl AgreementKeypair {
    pub fn generate() -> Self {
        Self::from_private(random_bytes::<32>())
    }

    pub fn from_private(private: [u8; 32]) -> Self {
        let public = x25519_dalek::x25519(private, x25519_dalek::X25519_BASEPOINT_BYTES);
        AgreementKeypair { private, public }
    }
}

impl Drop for AgreementKeypair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

#[cfg(test)]
mod tests {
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
}
