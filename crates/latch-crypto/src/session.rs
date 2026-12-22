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
//!      0     1  version (2)
//!      1     1  suite (1)
//!      2     1  direction (0 workstation to phone, 1 phone to workstation)
//!      3    16  session identifier
//!     19     4  epoch
//!     23     8  sequence number
//!     31    24  nonce
//!     55     n  ciphertext and 16-byte tag
//! ```
//!
//! The first 31 bytes, followed by the length-prefixed workstation and device
//! identifiers, are authenticated as associated data.
//!
//! The session identifier is not secret. It is fixed for the life of the
//! session and tells a receiver at once, before any key is tried, whether it
//! holds the session an envelope was sealed with.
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

pub const ENVELOPE_VERSION: u8 = 2;
/// Suite 1: Noise `Xpsk1` pairing over X25519, HMAC-SHA-256 ratchet,
/// XChaCha20-Poly1305 envelopes.
pub const SUITE: u8 = 1;
/// Length of a session identifier.
pub const SESSION_ID_LEN: usize = 16;
pub const HEADER_LEN: usize = 31;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const PAD_BLOCK: usize = 512;
/// Largest payload one envelope may carry. Larger content goes in a blob.
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// How far past the next expected sequence number an envelope may be. An
/// envelope further ahead is refused, because the receiver would have to
/// walk the chain that far before it can tell a real envelope from a forged
/// one.
pub const MAX_GAP: u64 = 65_536;
/// How many keys of skipped sequence numbers are kept for late arrivals.
/// When more are skipped, the keys with the lowest numbers are discarded and
/// those envelopes can never be opened.
pub const MAX_SKIP_STORED: u64 = 256;

const COMPRESSION_NONE: u8 = 0;
const STATE_VERSION: u8 = 3;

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
    /// The session the envelope was sealed with.
    pub session_id: [u8; SESSION_ID_LEN],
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
            session_id: envelope[3..19].try_into().expect("16 bytes"),
            epoch: u32::from_be_bytes(envelope[19..23].try_into().expect("4 bytes")),
            seq: u64::from_be_bytes(envelope[23..31].try_into().expect("8 bytes")),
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
        out[3..19].copy_from_slice(&self.session_id);
        out[19..23].copy_from_slice(&self.epoch.to_be_bytes());
        out[23..31].copy_from_slice(&self.seq.to_be_bytes());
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

mod id_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::SESSION_ID_LEN;

    pub fn serialize<S: Serializer>(id: &[u8; SESSION_ID_LEN], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(id))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; SESSION_ID_LEN], D::Error> {
        let text = String::deserialize(d)?;
        // Lowercase only, so that one identifier has one stored form.
        if text.len() != 2 * SESSION_ID_LEN || text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(serde::de::Error::custom("session_id is not 32 lowercase hex characters"));
        }
        hex::decode(&text)
            .map_err(serde::de::Error::custom)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("session_id is not 16 bytes"))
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
    /// Public. In the header of every envelope of this session.
    #[serde(with = "id_hex")]
    session_id: [u8; SESSION_ID_LEN],
    epoch: u32,
    send: Chain,
    recv: Chain,
    /// Message keys for sequence numbers that were skipped and may still
    /// arrive. Never more than [`MAX_SKIP_STORED`].
    skipped: BTreeMap<u64, StoredKey>,
    /// Every skipped sequence number below this one has had its key
    /// discarded unused. 0 while no key was ever discarded.
    recv_floor: u64,
}

/// An envelope that is sealed and not yet counted as sent.
///
/// [`Session::prepare_seal`] makes one without changing the session. The
/// sender hands `envelope` to the relay, sends the same bytes again until
/// the relay has taken them, and only then calls [`Session::commit_seal`].
/// A message the relay never took therefore leaves no gap in the sequence
/// numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEnvelope {
    /// The bytes to send.
    pub envelope: Vec<u8>,
    /// The sequence number in the envelope's header.
    pub seq: u64,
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
            .field("session_id", &hex::encode(self.session_id))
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
    /// Builds a session from the identifier and the two chain keys a pairing
    /// handshake produced.
    pub(crate) fn new(
        role: Role,
        workstation_id: String,
        device_id: String,
        session_id: [u8; SESSION_ID_LEN],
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
            session_id,
            epoch: 0,
            send: Chain { key: StoredKey(send), next_seq: 0 },
            recv: Chain { key: StoredKey(recv), next_seq: 0 },
            skipped: BTreeMap::new(),
            recv_floor: 0,
        }
    }

    /// Builds a session from a chosen identifier and chosen chain keys, at
    /// sequence number 0 in both directions. For test vectors only: a real
    /// session comes from a pairing handshake ([`crate::pairing`]) or from
    /// stored state ([`Session::from_bytes`]).
    #[doc(hidden)]
    pub fn from_chain_keys(
        role: Role,
        workstation_id: &str,
        device_id: &str,
        session_id: [u8; SESSION_ID_LEN],
        workstation_to_phone: [u8; 32],
        phone_to_workstation: [u8; 32],
    ) -> Self {
        Session::new(
            role,
            workstation_id.to_owned(),
            device_id.to_owned(),
            session_id,
            workstation_to_phone,
            phone_to_workstation,
        )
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

    /// The session's identifier: 16 bytes derived from the pairing
    /// handshake, the same on both sides, and not secret. It is in the header
    /// of every envelope.
    pub fn session_id(&self) -> [u8; SESSION_ID_LEN] {
        self.session_id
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

    /// Encrypts one message and advances the sending chain. The same as
    /// [`Session::prepare_seal`] followed at once by
    /// [`Session::commit_seal`]: use those two when the envelope may not
    /// reach the relay.
    pub fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.seal_with_nonce(payload, random_bytes::<NONCE_LEN>())
    }

    /// As [`Session::seal`], with a caller-chosen nonce. For test vectors only:
    /// production code must use a random nonce.
    #[doc(hidden)]
    pub fn seal_with_nonce(&mut self, payload: &[u8], nonce: [u8; NONCE_LEN]) -> Result<Vec<u8>, CryptoError> {
        let prepared = self.prepare_seal_with_nonce(payload, nonce)?;
        self.commit_seal(&prepared)?;
        Ok(prepared.envelope)
    }

    /// Encrypts one message with the next sending key and changes nothing in
    /// the session.
    ///
    /// Until [`Session::commit_seal`] is called, every call uses the same
    /// sequence number and key. Send only one of the envelopes prepared for
    /// a number: the receiver opens the first that arrives and refuses the
    /// others as replays.
    pub fn prepare_seal(&self, payload: &[u8]) -> Result<PreparedEnvelope, CryptoError> {
        self.prepare_seal_with_nonce(payload, random_bytes::<NONCE_LEN>())
    }

    /// As [`Session::prepare_seal`], with a caller-chosen nonce. For test
    /// vectors only: production code must use a random nonce.
    #[doc(hidden)]
    pub fn prepare_seal_with_nonce(
        &self,
        payload: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<PreparedEnvelope, CryptoError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(CryptoError::TooLarge);
        }
        let seq = self.send.next_seq;
        let header = EnvelopeHeader {
            version: ENVELOPE_VERSION,
            suite: SUITE,
            direction: self.role.send_direction(),
            session_id: self.session_id,
            epoch: self.epoch,
            seq,
        }
        .to_bytes();
        let mut key = message_key(&self.send.key.0);
        let aad = associated_data(&header, &self.workstation_id, &self.device_id);
        let body = XChaCha20Poly1305::new((&key).into())
            .encrypt(&XNonce::from(nonce), Payload { msg: &frame(payload), aad: &aad })
            .expect("encryption of an in-memory buffer cannot fail");
        key.zeroize();

        let mut envelope = Vec::with_capacity(HEADER_LEN + NONCE_LEN + body.len());
        envelope.extend_from_slice(&header);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&body);
        Ok(PreparedEnvelope { envelope, seq })
    }

    /// Counts a prepared envelope as sent: the sending chain moves on, and
    /// the key that sealed the envelope is gone.
    ///
    /// Fails with [`CryptoError::NotNext`], changing nothing, unless the
    /// envelope is the next one this session sends: its header must carry
    /// this session's sending direction, epoch and next sequence number.
    /// So an envelope cannot be committed twice, and one prepared before an
    /// earlier commit cannot be committed after it.
    pub fn commit_seal(&mut self, prepared: &PreparedEnvelope) -> Result<(), CryptoError> {
        let header = EnvelopeHeader::parse(&prepared.envelope).map_err(|_| CryptoError::NotNext)?;
        if prepared.seq != self.send.next_seq
            || header.seq != prepared.seq
            || header.direction != self.role.send_direction()
            || header.session_id != self.session_id
            || header.epoch != self.epoch
        {
            return Err(CryptoError::NotNext);
        }
        self.send.key.0 = next_chain_key(&self.send.key.0);
        self.send.next_seq += 1;
        Ok(())
    }

    /// Decrypts one message. The state changes only if the message is
    /// authentic, so a forged or corrupt envelope cannot desynchronise the
    /// session.
    ///
    /// An envelope that comes from the other side and names another session
    /// is refused with [`CryptoError::UnknownSession`] before any key is
    /// used.
    pub fn open(&mut self, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let header = EnvelopeHeader::parse(envelope)?;
        if header.direction == self.role.send_direction() {
            return Err(CryptoError::WrongSession);
        }
        if header.session_id != self.session_id {
            return Err(CryptoError::UnknownSession);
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
            let Some(key) = self.skipped.get(&header.seq) else {
                return Err(if header.seq < self.recv_floor {
                    CryptoError::TooOld(header.seq)
                } else {
                    CryptoError::Replay(header.seq)
                });
            };
            let framed = decrypt(&key.0)?;
            let payload = unframe(framed)?;
            if let Some(mut used) = self.skipped.remove(&header.seq) {
                used.0.zeroize();
            }
            return Ok(payload);
        }

        let ahead = header.seq - self.recv.next_seq;
        if ahead > MAX_GAP {
            return Err(CryptoError::TooFarAhead);
        }
        // Walk the chain forward on a copy, and commit only after the message
        // authenticates. Message keys are derived only for the skipped
        // numbers that will be kept: the last `MAX_SKIP_STORED` before this
        // envelope.
        let keep_from = header.seq.saturating_sub(MAX_SKIP_STORED).max(self.recv.next_seq);
        let mut chain_key = self.recv.key.0;
        let mut newly_skipped: Vec<(u64, [u8; 32])> = Vec::with_capacity((header.seq - keep_from) as usize);
        for seq in self.recv.next_seq..header.seq {
            if seq >= keep_from {
                newly_skipped.push((seq, message_key(&chain_key)));
            }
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

        if keep_from > self.recv.next_seq {
            // Some skipped numbers got no key at all.
            self.recv_floor = self.recv_floor.max(keep_from);
        }
        self.recv.key.0 = next_chain_key(&chain_key);
        chain_key.zeroize();
        self.recv.next_seq = header.seq + 1;
        for (seq, k) in newly_skipped {
            self.skipped.insert(seq, StoredKey(k));
        }
        while self.skipped.len() as u64 > MAX_SKIP_STORED {
            if let Some((seq, mut oldest)) = self.skipped.pop_first() {
                oldest.0.zeroize();
                self.recv_floor = self.recv_floor.max(seq + 1);
            }
        }
        Ok(payload)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The session identifier of the test sessions.
    pub(crate) const TEST_ID: [u8; SESSION_ID_LEN] = [0x5e; SESSION_ID_LEN];

    pub(crate) fn pair() -> (Session, Session) {
        let w2p = [0x11; 32];
        let p2w = [0x22; 32];
        (
            Session::new(Role::Workstation, "wks_1".into(), "dev_1".into(), TEST_ID, w2p, p2w),
            Session::new(Role::Phone, "wks_1".into(), "dev_1".into(), TEST_ID, w2p, p2w),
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

    /// The phone-side envelope for workstation message `seq`, built without
    /// sealing every message before it.
    fn sealed_at(seq: u64, payload: &[u8]) -> Vec<u8> {
        let mut key = [0x11; 32];
        for _ in 0..seq {
            key = next_chain_key(&key);
        }
        let mut wks = Session::new(Role::Workstation, "wks_1".into(), "dev_1".into(), TEST_ID, key, [0x22; 32]);
        wks.send.next_seq = seq;
        wks.seal(payload).unwrap()
    }

    #[test]
    fn too_far_ahead_is_rejected_without_changing_state() {
        let (mut wks, mut phone) = pair();
        let first = wks.seal(b"first").unwrap();
        let limit = sealed_at(MAX_GAP + 1, b"at the limit");
        let past = sealed_at(MAX_GAP + 2, b"past the limit");
        let before = phone.to_bytes();
        assert_eq!(phone.open(&past), Err(CryptoError::TooFarAhead));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open(&first).unwrap(), b"first");
        // Now 1 is expected, and MAX_GAP + 1 is exactly MAX_GAP ahead.
        assert_eq!(phone.open(&limit).unwrap(), b"at the limit");
        assert_eq!(phone.open(&past).unwrap(), b"past the limit");
    }

    #[test]
    fn a_long_gap_does_not_end_the_session() {
        let (mut wks, mut phone) = pair();
        let early: Vec<Vec<u8>> = (0..3u8).map(|i| wks.seal(&[i]).unwrap()).collect();
        let far = sealed_at(1000, b"far");
        assert_eq!(phone.open(&far).unwrap(), b"far");
        // Keys are kept for the 256 numbers just before the jump only.
        assert_eq!(phone.skipped.len() as u64, MAX_SKIP_STORED);
        assert_eq!(phone.skipped.keys().next(), Some(&(1000 - MAX_SKIP_STORED)));
        assert_eq!(phone.recv_floor, 1000 - MAX_SKIP_STORED);
        for (seq, envelope) in early.iter().enumerate() {
            assert_eq!(phone.open(envelope), Err(CryptoError::TooOld(seq as u64)));
        }
        assert_eq!(phone.open(&sealed_at(743, b"lost")), Err(CryptoError::TooOld(743)));
        assert_eq!(phone.open(&sealed_at(744, b"kept")).unwrap(), b"kept");
        assert_eq!(phone.open(&sealed_at(744, b"kept")), Err(CryptoError::Replay(744)));
        assert_eq!(phone.open(&far), Err(CryptoError::Replay(1000)));
        // The session carries on in both directions.
        assert_eq!(phone.open(&sealed_at(1001, b"next")).unwrap(), b"next");
        let reply = phone.seal(b"reply").unwrap();
        assert_eq!(wks.open(&reply).unwrap(), b"reply");
    }

    #[test]
    fn many_small_gaps_keep_only_the_newest_keys() {
        let (_, mut phone) = pair();
        // Every second message is lost: 0, 2, 4, ... are skipped.
        for n in 0..300u64 {
            phone.open(&sealed_at(2 * n + 1, b"x")).unwrap();
        }
        assert_eq!(phone.skipped.len() as u64, MAX_SKIP_STORED);
        // 300 were skipped, 256 are kept: the 44 lowest are gone.
        assert_eq!(phone.recv_floor, 2 * 43 + 1);
        assert_eq!(phone.open(&sealed_at(86, b"x")), Err(CryptoError::TooOld(86)));
        assert_eq!(phone.open(&sealed_at(88, b"late")).unwrap(), b"late");
        // 89 was opened in order and no discarded key is above it.
        assert_eq!(phone.open(&sealed_at(89, b"x")), Err(CryptoError::Replay(89)));
    }

    #[test]
    fn a_forged_envelope_far_ahead_changes_nothing() {
        let (mut wks, mut phone) = pair();
        let good = wks.seal(b"payload").unwrap();
        let before = phone.to_bytes();
        let mut forged = good.clone();
        forged[23..31].copy_from_slice(&MAX_GAP.to_be_bytes());
        assert_eq!(phone.open(&forged), Err(CryptoError::Authentication));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open(&good).unwrap(), b"payload");
    }

    #[test]
    fn a_prepared_envelope_changes_nothing_until_it_is_committed() {
        let (mut wks, mut phone) = pair();
        let before = wks.to_bytes();
        let first = wks.prepare_seal(b"one").unwrap();
        let again = wks.prepare_seal(b"one").unwrap();
        assert_eq!(wks.to_bytes(), before);
        assert_eq!((first.seq, again.seq), (0, 0));
        assert_ne!(first.envelope, again.envelope, "each prepared envelope has its own nonce");

        wks.commit_seal(&first).unwrap();
        // Neither the same envelope nor another for the same number commits
        // a second time.
        let committed = wks.to_bytes();
        assert_eq!(wks.commit_seal(&first), Err(CryptoError::NotNext));
        assert_eq!(wks.commit_seal(&again), Err(CryptoError::NotNext));
        assert_eq!(wks.to_bytes(), committed);

        let second = wks.prepare_seal(b"two").unwrap();
        assert_eq!(second.seq, 1);
        assert_eq!(phone.open(&first.envelope).unwrap(), b"one");
        assert_eq!(phone.open(&again.envelope), Err(CryptoError::Replay(0)));
        assert_eq!(phone.open(&second.envelope).unwrap(), b"two");
    }

    #[test]
    fn commit_refuses_an_envelope_that_is_not_this_sessions_next() {
        let (mut wks, mut phone) = pair();
        let from_phone = phone.prepare_seal(b"x").unwrap();
        assert_eq!(wks.commit_seal(&from_phone), Err(CryptoError::NotNext));
        let mut wrong_seq = wks.prepare_seal(b"x").unwrap();
        wrong_seq.seq = 1;
        assert_eq!(wks.commit_seal(&wrong_seq), Err(CryptoError::NotNext));
        let mut wrong_header = wks.prepare_seal(b"x").unwrap();
        wrong_header.envelope[30] = 1;
        assert_eq!(wks.commit_seal(&wrong_header), Err(CryptoError::NotNext));
        let mut other_session = wks.prepare_seal(b"x").unwrap();
        other_session.envelope[3] ^= 1;
        assert_eq!(wks.commit_seal(&other_session), Err(CryptoError::NotNext));
        let short = PreparedEnvelope { envelope: vec![ENVELOPE_VERSION, 1, 0], seq: 0 };
        assert_eq!(wks.commit_seal(&short), Err(CryptoError::NotNext));
        // An uncommitted message leaves no gap: the next one sealed is 0.
        let sealed = wks.seal(b"sent").unwrap();
        assert_eq!(EnvelopeHeader::parse(&sealed).unwrap().seq, 0);
        assert_eq!(phone.open(&sealed).unwrap(), b"sent");
    }

    /// Prints how long the longest allowed jump takes. Run it with
    /// `cargo test --release -p latch-crypto -- --ignored --nocapture longest_jump`.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn cost_of_the_longest_jump() {
        let far = sealed_at(MAX_GAP, b"far");
        let mut forged = far.clone();
        *forged.last_mut().unwrap() ^= 1;
        let mut best = (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..20 {
            let (_, mut phone) = pair();
            let start = std::time::Instant::now();
            assert_eq!(phone.open(&forged), Err(CryptoError::Authentication));
            best.0 = best.0.min(start.elapsed());
            let start = std::time::Instant::now();
            phone.open(&far).unwrap();
            best.1 = best.1.min(start.elapsed());
        }
        println!("jump of {MAX_GAP}: forged {:?}, genuine {:?}", best.0, best.1);
    }

    #[test]
    fn seal_is_prepare_then_commit() {
        let (mut a, _) = pair();
        let (mut b, _) = pair();
        let nonce = [7u8; NONCE_LEN];
        let sealed = a.seal_with_nonce(b"same", nonce).unwrap();
        let prepared = b.prepare_seal_with_nonce(b"same", nonce).unwrap();
        b.commit_seal(&prepared).unwrap();
        assert_eq!(sealed, prepared.envelope);
        assert_eq!(a.to_bytes(), b.to_bytes());
    }

    #[test]
    fn tampering_is_rejected_without_changing_state() {
        let (mut wks, mut phone) = pair();
        let good = wks.seal(b"payload").unwrap();
        for index in [0usize, 1, 2, 3, 18, 19, 22, 23, 30, 31, 54, 55, good.len() - 1] {
            let mut bad = good.clone();
            bad[index] ^= 0x01;
            assert!(phone.open(&bad).is_err(), "byte {index} was not authenticated");
        }
        let before = phone.to_bytes();
        let mut bad_seq = good.clone();
        bad_seq[30] = 3; // claim sequence number 3
        assert_eq!(phone.open(&bad_seq), Err(CryptoError::Authentication));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open(&good).unwrap(), b"payload");
    }

    #[test]
    fn an_envelope_of_another_session_is_known_at_once() {
        let (mut wks, mut phone) = pair();
        let good = wks.seal(b"x").unwrap();
        assert_eq!(EnvelopeHeader::parse(&good).unwrap().session_id, TEST_ID);
        assert_eq!(wks.session_id(), TEST_ID);

        // The same keys under another session identifier: refused by the
        // identifier alone, whatever else the envelope says.
        let mut stranger =
            Session::new(Role::Workstation, "wks_1".into(), "dev_1".into(), [0x5d; 16], [0x11; 32], [0x22; 32]);
        let foreign = stranger.seal(b"x").unwrap();
        let before = phone.to_bytes();
        assert_eq!(phone.open(&foreign), Err(CryptoError::UnknownSession));
        // Also when it is far ahead, and when its body is cut short.
        let mut far = foreign.clone();
        far[23..31].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(phone.open(&far), Err(CryptoError::UnknownSession));
        assert_eq!(phone.open(&foreign[..HEADER_LEN + NONCE_LEN + TAG_LEN]), Err(CryptoError::UnknownSession));
        assert_eq!(phone.to_bytes(), before);

        // The identifier is authenticated: an envelope whose identifier was
        // rewritten to the receiver's does not open.
        let mut rewritten = foreign.clone();
        rewritten[3..19].copy_from_slice(&TEST_ID);
        assert_eq!(phone.open(&rewritten), Err(CryptoError::Authentication));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open(&good).unwrap(), b"x");

        // An envelope from this side is still "wrong session": the direction
        // is looked at first.
        assert_eq!(stranger.open(&foreign), Err(CryptoError::WrongSession));
    }

    #[test]
    fn stored_state_keeps_the_session_identifier() {
        let (wks, _) = pair();
        let stored = String::from_utf8(wks.to_bytes()).unwrap();
        assert!(stored.contains(&format!("\"session_id\":\"{}\"", hex::encode(TEST_ID))), "{stored}");
        assert_eq!(Session::from_bytes(stored.as_bytes()).unwrap().session_id(), TEST_ID);
        // State of the version before has no identifier and is refused.
        let old = stored.replace("\"state_version\":3", "\"state_version\":2");
        assert_ne!(old, stored);
        assert_eq!(Session::from_bytes(old.as_bytes()).err(), Some(CryptoError::State));
        let without = stored.replace(&format!("\"session_id\":\"{}\",", hex::encode(TEST_ID)), "");
        assert_ne!(without, stored);
        assert_eq!(Session::from_bytes(without.as_bytes()).err(), Some(CryptoError::State));
        let upper = stored.replace(&hex::encode(TEST_ID), &hex::encode_upper(TEST_ID));
        assert_eq!(Session::from_bytes(upper.as_bytes()).err(), Some(CryptoError::State));
    }

    #[test]
    fn wrong_session_is_rejected() {
        let (mut wks, _) = pair();
        let e = wks.seal(b"x").unwrap();
        // The sender cannot open its own message.
        assert_eq!(wks.open(&e), Err(CryptoError::WrongSession));
        // Same keys, different device identifier.
        let mut other = Session::new(Role::Phone, "wks_1".into(), "dev_2".into(), TEST_ID, [0x11; 32], [0x22; 32]);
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
