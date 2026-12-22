//! Session state, the symmetric ratchet, and the envelope format.
//!
//! A session exists between one workstation and one phone. Each direction has
//! a chain key. Sending a message derives a single-use message key from the
//! chain key and then replaces the chain key with its successor, so a key
//! stolen today cannot open yesterday's messages.
//!
//! Envelope layout (all integers big-endian):
//!
//! ```text
//! offset  size  field
//!      0     1  version (1)
//!      1     1  suite (1)
//!      2     1  direction (0 workstation to phone, 1 phone to workstation)
//!      3     4  epoch
//!      7     8  sequence number
//!     15    24  nonce
//!     39     n  ciphertext and 16-byte tag
//! ```
//!
//! The first 15 bytes, followed by the length-prefixed workstation and device
//! identifiers, are authenticated as associated data.
//!
//! The plaintext is framed before encryption as one compression byte (0, none),
//! a four-byte payload length, the payload, and zero padding up to a multiple
//! of 512 bytes, which hides the payload's exact length.

use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::keys::random_bytes;
use crate::CryptoError;

pub const ENVELOPE_VERSION: u8 = 1;
/// Suite 1: Noise `Xpsk1` pairing over X25519, HMAC-SHA-256 ratchet,
/// XChaCha20-Poly1305 envelopes.
pub const SUITE: u8 = 1;
pub const HEADER_LEN: usize = 15;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const PAD_BLOCK: usize = 512;
/// Largest payload one envelope may carry. Larger content goes in a blob.
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// How many messages may be skipped in one step, and how many skipped keys
/// are kept for late arrivals.
pub const MAX_SKIP: u64 = 256;

const COMPRESSION_NONE: u8 = 0;
const STATE_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Workstation,
    Phone,
}

impl Role {
    fn send_direction(self) -> u8 {
        match self {
            Role::Workstation => 0,
            Role::Phone => 1,
        }
    }
}

/// The cleartext part of an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub version: u8,
    pub suite: u8,
    pub direction: u8,
    pub epoch: u32,
    pub seq: u64,
}

impl EnvelopeHeader {
    pub fn parse(envelope: &[u8]) -> Result<Self, CryptoError> {
        if envelope.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
            return Err(CryptoError::Envelope("too short"));
        }
        let header = EnvelopeHeader {
            version: envelope[0],
            suite: envelope[1],
            direction: envelope[2],
            epoch: u32::from_be_bytes(envelope[3..7].try_into().expect("4 bytes")),
            seq: u64::from_be_bytes(envelope[7..15].try_into().expect("8 bytes")),
        };
        if header.version != ENVELOPE_VERSION {
            return Err(CryptoError::Envelope("unsupported version"));
        }
        if header.suite != SUITE {
            return Err(CryptoError::Envelope("unsupported suite"));
        }
        if header.direction > 1 {
            return Err(CryptoError::Envelope("bad direction"));
        }
        Ok(header)
    }

    fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = self.version;
        out[1] = self.suite;
        out[2] = self.direction;
        out[3..7].copy_from_slice(&self.epoch.to_be_bytes());
        out[7..15].copy_from_slice(&self.seq.to_be_bytes());
        out
    }
}

mod key_b64 {
    use latch_proto::encoding::{b64_decode, b64_encode};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64_encode(key))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        b64_decode(&text)
            .map_err(serde::de::Error::custom)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("key is not 32 bytes"))
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredKey(#[serde(with = "key_b64")] [u8; 32]);

#[derive(Clone, Serialize, Deserialize)]
struct Chain {
    key: StoredKey,
    next_seq: u64,
}

/// One end of a session. Holds secret chain keys: store the serialised form
/// only where the platform protects it (keychain, keystore).
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    state_version: u8,
    role: Role,
    workstation_id: String,
    device_id: String,
    epoch: u32,
    send: Chain,
    recv: Chain,
    /// Message keys for sequence numbers that were skipped and may still
    /// arrive.
    skipped: BTreeMap<u64, StoredKey>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.send.key.0.zeroize();
        self.recv.key.0.zeroize();
        for key in self.skipped.values_mut() {
            key.0.zeroize();
        }
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("role", &self.role)
            .field("workstation_id", &self.workstation_id)
            .field("device_id", &self.device_id)
            .field("epoch", &self.epoch)
            .field("send_seq", &self.send.next_seq)
            .field("recv_seq", &self.recv.next_seq)
            .finish_non_exhaustive()
    }
}

fn hmac(key: &[u8; 32], label: u8) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&[label]);
    mac.finalize().into_bytes().into()
}

/// Message key for the current chain position.
fn message_key(chain_key: &[u8; 32]) -> [u8; 32] {
    hmac(chain_key, 0x01)
}

/// Chain key for the next position.
fn next_chain_key(chain_key: &[u8; 32]) -> [u8; 32] {
    hmac(chain_key, 0x02)
}

fn associated_data(header: &[u8; HEADER_LEN], workstation_id: &str, device_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_LEN + 8 + workstation_id.len() + device_id.len());
    aad.extend_from_slice(header);
    latch_proto::encoding::put_field(&mut aad, workstation_id.as_bytes());
    latch_proto::encoding::put_field(&mut aad, device_id.as_bytes());
    aad
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let unpadded = 1 + 4 + payload.len();
    let padded = unpadded.div_ceil(PAD_BLOCK) * PAD_BLOCK;
    let mut out = Vec::with_capacity(padded);
    out.push(COMPRESSION_NONE);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(padded, 0);
    out
}

fn unframe(mut framed: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    if framed.len() < 5 || !framed.len().is_multiple_of(PAD_BLOCK) {
        return Err(CryptoError::Envelope("bad plaintext framing"));
    }
    if framed[0] != COMPRESSION_NONE {
        return Err(CryptoError::Envelope("unsupported compression"));
    }
    let len = u32::from_be_bytes(framed[1..5].try_into().expect("4 bytes")) as usize;
    if len > framed.len() - 5 {
        return Err(CryptoError::Envelope("bad payload length"));
    }
    if framed[5 + len..].iter().any(|b| *b != 0) {
        return Err(CryptoError::Envelope("non-zero padding"));
    }
    framed.truncate(5 + len);
    framed.drain(..5);
    Ok(framed)
}

impl Session {
    /// Builds a session from the two chain keys a pairing handshake produced.
    pub(crate) fn new(
        role: Role,
        workstation_id: String,
        device_id: String,
        workstation_to_phone: [u8; 32],
        phone_to_workstation: [u8; 32],
    ) -> Self {
        let (send, recv) = match role {
            Role::Workstation => (workstation_to_phone, phone_to_workstation),
            Role::Phone => (phone_to_workstation, workstation_to_phone),
        };
        Session {
            state_version: STATE_VERSION,
            role,
            workstation_id,
            device_id,
            epoch: 0,
            send: Chain { key: StoredKey(send), next_seq: 0 },
            recv: Chain { key: StoredKey(recv), next_seq: 0 },
            skipped: BTreeMap::new(),
        }
    }

    /// Builds a session from chosen chain keys, at sequence number 0 in both
    /// directions. For test vectors only: a real session comes from a
    /// pairing handshake ([`crate::pairing`]) or from stored state
    /// ([`Session::from_bytes`]).
    #[doc(hidden)]
    pub fn from_chain_keys(
        role: Role,
        workstation_id: &str,
        device_id: &str,
        workstation_to_phone: [u8; 32],
        phone_to_workstation: [u8; 32],
    ) -> Self {
        Session::new(role, workstation_id.to_owned(), device_id.to_owned(), workstation_to_phone, phone_to_workstation)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn workstation_id(&self) -> &str {
        &self.workstation_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Serialises the state. The result contains secret keys.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("session state serialises")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let session: Session = serde_json::from_slice(bytes).map_err(|_| CryptoError::State)?;
        if session.state_version != STATE_VERSION {
            return Err(CryptoError::State);
        }
        Ok(session)
    }

    /// Encrypts one message and advances the sending chain.
    pub fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.seal_with_nonce(payload, random_bytes::<NONCE_LEN>())
    }

    /// As [`Session::seal`], with a caller-chosen nonce. For test vectors only:
    /// production code must use a random nonce.
    #[doc(hidden)]
    pub fn seal_with_nonce(&mut self, payload: &[u8], nonce: [u8; NONCE_LEN]) -> Result<Vec<u8>, CryptoError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(CryptoError::TooLarge);
        }
        let header = EnvelopeHeader {
            version: ENVELOPE_VERSION,
            suite: SUITE,
            direction: self.role.send_direction(),
            epoch: self.epoch,
            seq: self.send.next_seq,
        }
        .to_bytes();
        let mut key = message_key(&self.send.key.0);
        let aad = associated_data(&header, &self.workstation_id, &self.device_id);
        let body = XChaCha20Poly1305::new((&key).into())
            .encrypt(&XNonce::from(nonce), Payload { msg: &frame(payload), aad: &aad })
            .expect("encryption of an in-memory buffer cannot fail");
        key.zeroize();

        self.send.key.0 = next_chain_key(&self.send.key.0);
        self.send.next_seq += 1;

        let mut envelope = Vec::with_capacity(HEADER_LEN + NONCE_LEN + body.len());
        envelope.extend_from_slice(&header);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&body);
        Ok(envelope)
    }

    /// Decrypts one message. The state changes only if the message is
    /// authentic, so a forged or corrupt envelope cannot desynchronise the
    /// session.
    pub fn open(&mut self, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let header = EnvelopeHeader::parse(envelope)?;
        if header.direction == self.role.send_direction() {
            return Err(CryptoError::WrongSession);
        }
        if header.epoch != self.epoch {
            return Err(CryptoError::WrongSession);
        }
        let header_bytes: [u8; HEADER_LEN] = envelope[..HEADER_LEN].try_into().expect("checked length");
        let nonce: [u8; NONCE_LEN] = envelope[HEADER_LEN..HEADER_LEN + NONCE_LEN].try_into().expect("checked length");
        let nonce = XNonce::from(nonce);
        let body = &envelope[HEADER_LEN + NONCE_LEN..];
        if body.len() > MAX_PAYLOAD + PAD_BLOCK + TAG_LEN {
            return Err(CryptoError::TooLarge);
        }
        let aad = associated_data(&header_bytes, &self.workstation_id, &self.device_id);
        let decrypt = |key: &[u8; 32]| {
            XChaCha20Poly1305::new(key.into())
                .decrypt(&nonce, Payload { msg: body, aad: &aad })
                .map_err(|_| CryptoError::Authentication)
        };

        if header.seq < self.recv.next_seq {
            // A late message: usable only if its key was kept.
            let key = self.skipped.get(&header.seq).ok_or(CryptoError::Replay(header.seq))?;
            let framed = decrypt(&key.0)?;
            let payload = unframe(framed)?;
            if let Some(mut used) = self.skipped.remove(&header.seq) {
                used.0.zeroize();
            }
            return Ok(payload);
        }

        let ahead = header.seq - self.recv.next_seq;
        if ahead > MAX_SKIP {
            return Err(CryptoError::TooFarAhead);
        }
        // Walk the chain forward on a copy, and commit only after the message
        // authenticates.
        let mut chain_key = self.recv.key.0;
        let mut newly_skipped: Vec<(u64, [u8; 32])> = Vec::with_capacity(ahead as usize);
        for seq in self.recv.next_seq..header.seq {
            newly_skipped.push((seq, message_key(&chain_key)));
            chain_key = next_chain_key(&chain_key);
        }
        let mut key = message_key(&chain_key);
        let result = decrypt(&key).and_then(unframe);
        key.zeroize();
        let payload = match result {
            Ok(payload) => payload,
            Err(e) => {
                chain_key.zeroize();
                for (_, k) in newly_skipped.iter_mut() {
                    k.zeroize();
                }
                return Err(e);
            }
        };

        self.recv.key.0 = next_chain_key(&chain_key);
        chain_key.zeroize();
        self.recv.next_seq = header.seq + 1;
        for (seq, k) in newly_skipped {
            self.skipped.insert(seq, StoredKey(k));
        }
        while self.skipped.len() as u64 > MAX_SKIP {
            if let Some((_, mut oldest)) = self.skipped.pop_first() {
                oldest.0.zeroize();
            }
        }
        Ok(payload)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn pair() -> (Session, Session) {
        let w2p = [0x11; 32];
        let p2w = [0x22; 32];
        (
            Session::new(Role::Workstation, "wks_1".into(), "dev_1".into(), w2p, p2w),
            Session::new(Role::Phone, "wks_1".into(), "dev_1".into(), w2p, p2w),
        )
    }

    #[test]
    fn round_trip_both_directions() {
        let (mut wks, mut phone) = pair();
        for i in 0..5u8 {
            let e = wks.seal(&[i; 10]).unwrap();
            assert_eq!(phone.open(&e).unwrap(), vec![i; 10]);
            let e = phone.seal(&[i; 700]).unwrap();
            assert_eq!(wks.open(&e).unwrap(), vec![i; 700]);
        }
    }

    #[test]
    fn length_is_hidden_within_a_block() {
        let (mut wks, _) = pair();
        let a = wks.seal(b"").unwrap();
        let b = wks.seal(&[1; 400]).unwrap();
        let c = wks.seal(&[1; 507]).unwrap();
        let d = wks.seal(&[1; 508]).unwrap();
        assert_eq!(a.len(), HEADER_LEN + NONCE_LEN + PAD_BLOCK + TAG_LEN);
        assert_eq!(a.len(), b.len());
        assert_eq!(a.len(), c.len());
        assert_eq!(d.len(), a.len() + PAD_BLOCK);
    }

    #[test]
    fn replay_is_rejected() {
        let (mut wks, mut phone) = pair();
        let e = wks.seal(b"once").unwrap();
        phone.open(&e).unwrap();
        assert_eq!(phone.open(&e), Err(CryptoError::Replay(0)));
    }

    #[test]
    fn out_of_order_within_window() {
        let (mut wks, mut phone) = pair();
        let e: Vec<Vec<u8>> = (0..4u8).map(|i| wks.seal(&[i]).unwrap()).collect();
        assert_eq!(phone.open(&e[2]).unwrap(), vec![2]);
        assert_eq!(phone.open(&e[0]).unwrap(), vec![0]);
        assert_eq!(phone.open(&e[3]).unwrap(), vec![3]);
        assert_eq!(phone.open(&e[1]).unwrap(), vec![1]);
        assert_eq!(phone.open(&e[1]), Err(CryptoError::Replay(1)));
    }

    #[test]
    fn too_far_ahead_is_rejected_without_changing_state() {
        let (mut wks, mut phone) = pair();
        let first = wks.seal(b"first").unwrap();
        let mut last = Vec::new();
        for _ in 0..=MAX_SKIP {
            last = wks.seal(b"later").unwrap();
        }
        assert_eq!(phone.open(&last), Err(CryptoError::TooFarAhead));
        assert_eq!(phone.open(&first).unwrap(), b"first");
        assert_eq!(phone.open(&last).unwrap(), b"later");
    }

    #[test]
    fn tampering_is_rejected_without_changing_state() {
        let (mut wks, mut phone) = pair();
        let good = wks.seal(b"payload").unwrap();
        for index in [0usize, 2, 5, 10, 20, 50, good.len() - 1] {
            let mut bad = good.clone();
            bad[index] ^= 0x01;
            assert!(phone.open(&bad).is_err(), "byte {index} was not authenticated");
        }
        let before = phone.to_bytes();
        let mut bad_seq = good.clone();
        bad_seq[14] = 3; // claim sequence number 3
        assert_eq!(phone.open(&bad_seq), Err(CryptoError::Authentication));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open(&good).unwrap(), b"payload");
    }

    #[test]
    fn wrong_session_is_rejected() {
        let (mut wks, _) = pair();
        let e = wks.seal(b"x").unwrap();
        // The sender cannot open its own message.
        assert_eq!(wks.open(&e), Err(CryptoError::WrongSession));
        // Same keys, different device identifier.
        let mut other = Session::new(Role::Phone, "wks_1".into(), "dev_2".into(), [0x11; 32], [0x22; 32]);
        assert_eq!(other.open(&e), Err(CryptoError::Authentication));
    }

    #[test]
    fn old_chain_keys_are_gone() {
        let (mut wks, mut phone) = pair();
        let first = wks.seal(b"old").unwrap();
        phone.open(&first).unwrap();
        // A fresh receiver built from the phone's current state cannot open
        // the earlier message: the key that opened it no longer exists.
        let mut later = Session::from_bytes(&phone.to_bytes()).unwrap();
        assert_eq!(later.open(&first), Err(CryptoError::Replay(0)));
        assert!(!String::from_utf8(phone.to_bytes())
            .unwrap()
            .contains(&latch_proto::encoding::b64_encode(&[0x11; 32])));
    }

    #[test]
    fn state_round_trips() {
        let (mut wks, mut phone) = pair();
        let e0 = wks.seal(b"0").unwrap();
        let e1 = wks.seal(b"1").unwrap();
        phone.open(&e1).unwrap();
        let mut restored = Session::from_bytes(&phone.to_bytes()).unwrap();
        assert_eq!(restored.open(&e0).unwrap(), b"0");
        let mut wks2 = Session::from_bytes(&wks.to_bytes()).unwrap();
        let e2 = wks2.seal(b"2").unwrap();
        assert_eq!(restored.open(&e2).unwrap(), b"2");
        assert!(matches!(Session::from_bytes(b"{}"), Err(CryptoError::State)));
    }

    #[test]
    fn oversized_payload_is_refused() {
        let (mut wks, _) = pair();
        assert_eq!(wks.seal(&vec![0; MAX_PAYLOAD + 1]), Err(CryptoError::TooLarge));
        assert!(wks.seal(&vec![0; MAX_PAYLOAD]).is_ok());
    }

    #[test]
    fn framing_rejects_bad_padding() {
        let mut framed = frame(b"abc");
        assert_eq!(unframe(framed.clone()).unwrap(), b"abc");
        framed[100] = 1;
        assert!(unframe(framed).is_err());
        let mut long = frame(b"abc");
        long[1..5].copy_from_slice(&600u32.to_be_bytes());
        assert!(unframe(long).is_err());
    }
}
