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

pub struct SealedBlob {
    pub key: [u8; 32],
    /// 24-byte nonce followed by ciphertext and tag.
    pub ciphertext: Vec<u8>,
    pub ciphertext_sha256: [u8; 32],
}

pub fn seal(plaintext: &[u8]) -> SealedBlob {
    let key = random_bytes::<32>();
    let nonce = random_bytes::<24>();
    let cipher = XChaCha20Poly1305::new((&key).into());
    let body = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: AAD })
        .expect("encryption of an in-memory buffer cannot fail");
    let mut ciphertext = Vec::with_capacity(24 + body.len());
    ciphertext.extend_from_slice(&nonce);
    ciphertext.extend_from_slice(&body);
    let ciphertext_sha256 = Sha256::digest(&ciphertext).into();
    SealedBlob { key, ciphertext, ciphertext_sha256 }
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
        assert_eq!(open(&sealed.key, &sealed.ciphertext).unwrap(), b"diff --git a/x b/x");
        let mut bad = sealed.ciphertext.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(open(&sealed.key, &bad), Err(CryptoError::Authentication));
        assert_eq!(open(&[0u8; 32], &sealed.ciphertext), Err(CryptoError::Authentication));
    }
}
