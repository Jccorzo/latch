//! Encryption of diffs too large for a push payload.
//!
//! Each blob has its own random key, which travels to the phone inside the
//! event's envelope. The relay stores only ciphertext.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};

use crate::keys::random_bytes;
use crate::CryptoError;

const AAD: &[u8] = b"latch/v0/blob";

/// A blob as it is stored on the relay, with the key that opens it.
///
/// The key is wiped when the value is dropped, and `Debug` does not print
/// it.
pub struct SealedBlob {
    key: [u8; 32],
    /// 24-byte nonce followed by ciphertext and tag.
    pub ciphertext: Vec<u8>,
    pub ciphertext_sha256: [u8; 32],
}

impl SealedBlob {
    /// The key that opens the blob. It travels to the phone inside the
    /// event's envelope and goes nowhere else.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Takes the stored bytes out, for the upload. The key is wiped.
    pub fn into_ciphertext(mut self) -> Vec<u8> {
        std::mem::take(&mut self.ciphertext)
    }
}

impl Drop for SealedBlob {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

impl std::fmt::Debug for SealedBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedBlob")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("ciphertext_sha256", &hex::encode(self.ciphertext_sha256))
            .finish_non_exhaustive()
    }
}

/// Encrypts a blob under a fresh random key and nonce.
pub fn seal(plaintext: &[u8]) -> SealedBlob {
    seal_with(&random_bytes::<32>(), &random_bytes::<24>(), plaintext)
}

/// As [`seal`], with a caller-chosen key and nonce. For test vectors only: a
/// key must never encrypt two blobs.
#[doc(hidden)]
pub fn seal_with(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> SealedBlob {
    let cipher = XChaCha20Poly1305::new(key.into());
    let body = cipher
        .encrypt(&XNonce::from(*nonce), Payload { msg: plaintext, aad: AAD })
        .expect("encryption of an in-memory buffer cannot fail");
    let mut ciphertext = Vec::with_capacity(24 + body.len());
    ciphertext.extend_from_slice(nonce);
    ciphertext.extend_from_slice(&body);
    let ciphertext_sha256 = Sha256::digest(&ciphertext).into();
    SealedBlob { key: *key, ciphertext, ciphertext_sha256 }
}

pub fn open(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key: &[u8; 32] = key.try_into().map_err(|_| CryptoError::Key)?;
    if ciphertext.len() < 24 + 16 {
        return Err(CryptoError::Envelope("blob is too short"));
    }
    let (nonce, body) = ciphertext.split_at(24);
    let nonce: [u8; 24] = nonce.try_into().expect("split at 24");
    XChaCha20Poly1305::new(key.into())
        .decrypt(&XNonce::from(nonce), Payload { msg: body, aad: AAD })
        .map_err(|_| CryptoError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let sealed = seal(b"diff --git a/x b/x");
        assert_eq!(open(sealed.key(), &sealed.ciphertext).unwrap(), b"diff --git a/x b/x");
        let mut bad = sealed.ciphertext.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(open(sealed.key(), &bad), Err(CryptoError::Authentication));
        assert_eq!(open(&[0u8; 32], &sealed.ciphertext), Err(CryptoError::Authentication));
    }

    #[test]
    fn debug_output_holds_no_key() {
        let sealed = seal_with(&[0x5a; 32], &[0x42; 24], b"diff");
        for text in [format!("{sealed:?}"), format!("{sealed:#?}")] {
            assert!(!text.contains("5a5a") && !text.contains("90, 90"), "{text}");
            assert!(text.contains(&hex::encode(sealed.ciphertext_sha256)), "{text}");
        }
        let ciphertext = sealed.ciphertext.clone();
        assert_eq!(sealed.into_ciphertext(), ciphertext);
    }

    #[test]
    fn seal_with_is_deterministic_and_opens() {
        let (key, nonce) = ([0x41; 32], [0x42; 24]);
        let a = seal_with(&key, &nonce, b"diff");
        let b = seal_with(&key, &nonce, b"diff");
        assert_eq!(a.ciphertext, b.ciphertext);
        assert_eq!(a.key(), &key);
        assert_eq!(&a.ciphertext[..24], &nonce);
        assert_eq!(a.ciphertext.len(), 24 + 4 + 16);
        assert_eq!(a.ciphertext_sha256, <[u8; 32]>::from(Sha256::digest(&a.ciphertext)));
        assert_eq!(open(&key, &a.ciphertext).unwrap(), b"diff");
        assert_ne!(seal_with(&key, &[0x43; 24], b"diff").ciphertext, a.ciphertext);
    }
}
