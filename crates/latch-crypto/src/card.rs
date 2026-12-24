//! The sealed state for the card on a phone's lock screen.
//!
//! A phone draws the card where it may not reach its sessions: on iOS, in
//! an extension without the keychain. So the card has a key of its own. It
//! comes from the pairing handshake, like the session, opens the states of
//! one workstation for one phone, and is good for nothing else: no envelope
//! opens with it, no message can be sealed with it, and no decision can be
//! signed with it.
//!
//! The key does not change while the pairing lasts. Whoever takes it can
//! open every state they kept, unlike with the envelopes of a session.
//! `docs/protocol/03-envelope.md`, "The sealed state of the card", says what
//! follows from that.
//!
//! ```text
//! offset  size  field
//!      0     1  version (1)
//!      1    24  nonce
//!     25     n  ciphertext and 16-byte tag
//! ```
//!
//! The plaintext is two bytes for the length of the text (big-endian), the
//! JSON text of a [`CardState`], and zeros: 1152 bytes in the full form, 256
//! in the short one. The associated data is `"latch/v1/card\0"`, the version
//! byte, the session identifier, and the length-prefixed identifiers of the
//! workstation and the device.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use latch_proto::card::{
    CardState, CARD_FULL_PLAINTEXT_LEN, CARD_SHORT_PLAINTEXT_LEN, SEALED_CARD_FULL_LEN, SEALED_CARD_SHORT_LEN,
};
use latch_proto::encoding::put_field;

use crate::keys::random_bytes;
use crate::session::{id_hex, key_b64, NONCE_LEN, SESSION_ID_LEN};
use crate::CryptoError;

/// The label the key is derived with in a pairing.
pub const CARD_KEY_LABEL: &[u8] = b"latch/v1/card-key";
/// The label that starts the associated data of a sealed state.
pub const CARD_LABEL: &[u8] = b"latch/v1/card\0";
/// The first byte of a sealed state.
pub const SEALED_CARD_VERSION: u8 = 1;

const STATE_VERSION: u8 = 1;

/// The key that seals the states of one workstation for one phone, with the
/// names it is bound to.
///
/// It is wiped when the value is dropped, and `Debug` does not print it. A
/// phone keeps it where the code that draws the card can read it, and
/// nothing else there.
#[derive(Clone, Serialize, Deserialize)]
pub struct CardKey {
    state_version: u8,
    workstation_id: String,
    device_id: String,
    #[serde(with = "id_hex")]
    session_id: [u8; SESSION_ID_LEN],
    #[serde(with = "key_b64")]
    key: [u8; 32],
}

/// One state in both of its forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCard {
    /// The full form, with the question if there is one and it fits.
    pub full: Vec<u8>,
    /// The short form, always without.
    pub short: Vec<u8>,
}

impl Drop for CardKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl std::fmt::Debug for CardKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardKey")
            .field("workstation_id", &self.workstation_id)
            .field("device_id", &self.device_id)
            .field("session_id", &hex::encode(self.session_id))
            .finish_non_exhaustive()
    }
}

impl CardKey {
    /// A key from its parts. An application gets one from
    /// [`crate::session::Session::card_key`]; this is for that and for test
    /// vectors.
    #[doc(hidden)]
    pub fn from_parts(workstation_id: &str, device_id: &str, session_id: [u8; SESSION_ID_LEN], key: [u8; 32]) -> Self {
        CardKey {
            state_version: STATE_VERSION,
            workstation_id: workstation_id.to_owned(),
            device_id: device_id.to_owned(),
            session_id,
            key,
        }
    }

    pub fn workstation_id(&self) -> &str {
        &self.workstation_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The bytes to store. They contain the key.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a card key serialises")
    }

    /// Reads what [`CardKey::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key: CardKey = serde_json::from_slice(bytes).map_err(|_| CryptoError::State)?;
        // `key` is dropped, and wiped, when the version is another one.
        if key.state_version != STATE_VERSION {
            return Err(CryptoError::State);
        }
        Ok(key)
    }

    fn associated_data(&self) -> Vec<u8> {
        let mut aad = CARD_LABEL.to_vec();
        aad.push(SEALED_CARD_VERSION);
        aad.extend_from_slice(&self.session_id);
        put_field(&mut aad, self.workstation_id.as_bytes());
        put_field(&mut aad, self.device_id.as_bytes());
        aad
    }

    /// Seals one state in both of its forms. Only a workstation does this.
    pub fn seal(&self, state: &CardState) -> Result<SealedCard, CryptoError> {
        self.seal_with_nonces(state, [random_bytes(), random_bytes()])
    }

    /// As [`CardKey::seal`], with caller-chosen nonces, for the full form
    /// and for the short one. For test vectors only.
    #[doc(hidden)]
    pub fn seal_with_nonces(
        &self,
        state: &CardState,
        [full, short]: [[u8; NONCE_LEN]; 2],
    ) -> Result<SealedCard, CryptoError> {
        Ok(SealedCard {
            full: self.seal_text(state.full_text().as_bytes(), CARD_FULL_PLAINTEXT_LEN, full)?,
            short: self.seal_text(state.short_text().as_bytes(), CARD_SHORT_PLAINTEXT_LEN, short)?,
        })
    }

    /// Seals a text as it is. For test vectors only.
    #[doc(hidden)]
    pub fn seal_text(&self, text: &[u8], plaintext_len: usize, nonce: [u8; NONCE_LEN]) -> Result<Vec<u8>, CryptoError> {
        if text.len() + 2 > plaintext_len {
            return Err(CryptoError::TooLarge);
        }
        let mut plaintext = Vec::with_capacity(plaintext_len);
        plaintext.extend_from_slice(&(text.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(text);
        plaintext.resize(plaintext_len, 0);
        let body = XChaCha20Poly1305::new((&self.key).into())
            .encrypt(&XNonce::from(nonce), Payload { msg: &plaintext, aad: &self.associated_data() })
            .expect("encryption of an in-memory buffer cannot fail");
        Ok([&[SEALED_CARD_VERSION][..], &nonce, &body].concat())
    }

    /// Opens a sealed state in either form.
    ///
    /// A state that does not open is no news: the phone goes on with what it
    /// has, which gets old. An old state opens as well as a new one; the
    /// phone compares `said_at_unix_ms` and keeps the later one.
    pub fn open(&self, sealed: &[u8]) -> Result<CardState, CryptoError> {
        if sealed.len() != SEALED_CARD_FULL_LEN && sealed.len() != SEALED_CARD_SHORT_LEN {
            return Err(CryptoError::Envelope("a sealed state has another length"));
        }
        if sealed[0] != SEALED_CARD_VERSION {
            return Err(CryptoError::Envelope("unsupported version"));
        }
        let (nonce, body) = sealed[1..].split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at 24");
        let plaintext = XChaCha20Poly1305::new((&self.key).into())
            .decrypt(&XNonce::from(nonce), Payload { msg: body, aad: &self.associated_data() })
            .map_err(|_| CryptoError::Authentication)?;
        let (len, rest) = plaintext.split_at(2);
        let len = usize::from(u16::from_be_bytes(len.try_into().expect("split at 2")));
        let text = rest.get(..len).ok_or(CryptoError::Envelope("bad plaintext framing"))?;
        if rest[len..].iter().any(|byte| *byte != 0) {
            return Err(CryptoError::Envelope("bad plaintext framing"));
        }
        serde_json::from_slice(text).map_err(|_| CryptoError::Envelope("not a state of the card"))
    }
}

#[cfg(test)]
mod tests {
    use latch_proto::card::CardWork;

    use super::*;

    fn key() -> CardKey {
        CardKey::from_parts("wks_1", "dev_1", [0x5d; 16], [0x31; 32])
    }

    fn state(said_at_unix_ms: u64) -> CardState {
        CardState { said_at_unix_ms, work: CardWork::Running { running_count: 1, work_began_at_unix_ms: 1 } }
    }

    #[test]
    fn a_state_opens_in_both_forms_and_has_one_length() {
        let states =
            [state(5_000), CardState { said_at_unix_ms: u64::MAX, work: CardWork::Done { since_unix_ms: u64::MAX } }];
        for state in states {
            let sealed = key().seal(&state).unwrap();
            assert_eq!((sealed.full.len(), sealed.short.len()), (1193, 297));
            assert_eq!(key().open(&sealed.full).unwrap(), state);
            assert_eq!(key().open(&sealed.short).unwrap(), state);
        }
        assert_ne!(key().seal(&state(1)).unwrap(), key().seal(&state(1)).unwrap(), "a new nonce each time");
    }

    #[test]
    fn a_changed_or_foreign_state_does_not_open() {
        let sealed = key().seal(&state(5_000)).unwrap().short;
        for at in [1, NONCE_LEN + 1, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert_eq!(key().open(&changed), Err(CryptoError::Authentication), "byte {at}");
        }
        for other in [
            CardKey::from_parts("wks_2", "dev_1", [0x5d; 16], [0x31; 32]),
            CardKey::from_parts("wks_1", "dev_2", [0x5d; 16], [0x31; 32]),
            CardKey::from_parts("wks_1", "dev_1", [0x5e; 16], [0x31; 32]),
            CardKey::from_parts("wks_1", "dev_1", [0x5d; 16], [0x32; 32]),
        ] {
            assert_eq!(other.open(&sealed), Err(CryptoError::Authentication), "{other:?}");
        }
        let mut version = sealed.clone();
        version[0] = 2;
        assert!(key().open(&version).is_err());
        assert!(key().open(&sealed[..sealed.len() - 1]).is_err());
        assert!(key().open(&[]).is_err());
    }

    #[test]
    fn a_plaintext_has_one_form() {
        let text = serde_json::to_vec(&state(5_000)).unwrap();
        assert!(key().open(&key().seal_text(&text, 256, [1; 24]).unwrap()).is_ok());
        assert_eq!(key().seal_text(&[b' '; 255], 256, [1; 24]), Err(CryptoError::TooLarge));
        // Something behind the text, and no state at all.
        let raw = |plaintext: Vec<u8>| {
            let body = XChaCha20Poly1305::new((&key().key).into())
                .encrypt(&XNonce::from([1; 24]), Payload { msg: &plaintext, aad: &key().associated_data() })
                .unwrap();
            [&[1][..], &[1; 24], &body].concat()
        };
        let mut plaintext = [&(text.len() as u16).to_be_bytes()[..], &text].concat();
        plaintext.resize(256, 0);
        assert!(key().open(&raw(plaintext.clone())).is_ok());
        plaintext[255] = 1;
        assert!(key().open(&raw(plaintext.clone())).is_err());
        plaintext[..2].copy_from_slice(&[0xff, 0xff]);
        assert!(key().open(&raw(plaintext)).is_err());
        assert!(key().open(&raw(vec![0; 256])).is_err());
    }

    #[test]
    fn a_key_is_stored_and_never_printed() {
        let key = key();
        let sealed = key.seal(&state(5_000)).unwrap();
        let bytes = key.to_bytes();
        assert_eq!(CardKey::from_bytes(&bytes).unwrap().open(&sealed.full).unwrap(), state(5_000));
        let other = String::from_utf8(bytes).unwrap().replace(r#""state_version":1"#, r#""state_version":2"#);
        assert_eq!(CardKey::from_bytes(other.as_bytes()).unwrap_err(), CryptoError::State);
        assert_eq!(CardKey::from_bytes(b"{}").unwrap_err(), CryptoError::State);
        for text in [format!("{key:?}"), format!("{key:#?}")] {
            assert!(!text.contains("3131") && !text.contains("49, 49"), "{text}");
        }
    }
}
