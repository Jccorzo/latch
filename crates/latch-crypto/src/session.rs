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
//! The plaintext is framed before encryption as one compression byte, a
//! four-byte length, the payload, and zero padding up to a multiple of 512
//! bytes, which hides the payload's exact length. The compression byte is 0
//! when the payload follows as it is, and 1 when what follows is a raw
//! DEFLATE stream (RFC 1951) that decodes to the payload. A receiver reads
//! both; a decoded payload is never longer than [`MAX_PAYLOAD`], and the
//! decoder stops there.

use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

use latch_proto::phone::{workstation_message_signing_input, MESSAGE_SIGNATURE_LEN};

use crate::card::{CardChain, CardKey, OpenedCard};
use crate::keys::{random_bytes, verify_signature};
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
/// Longest message a workstation can send: the payload without the
/// signature that starts it.
pub const MAX_SIGNED_MESSAGE: usize = MAX_PAYLOAD - MESSAGE_SIGNATURE_LEN;
/// How far past the next expected sequence number an envelope may be. An
/// envelope further ahead is refused, because the receiver would have to
/// walk the chain that far before it can tell a real envelope from a forged
/// one.
pub const MAX_GAP: u64 = 65_536;
/// How many keys of skipped sequence numbers are kept for late arrivals.
/// When more are skipped, the keys with the lowest numbers are discarded and
/// those envelopes can never be opened.
pub const MAX_SKIP_STORED: u64 = 256;

/// Compression marker: the payload follows as it is.
pub const COMPRESSION_NONE: u8 = 0;
/// Compression marker: a raw DEFLATE stream (RFC 1951) follows, and its
/// output is the payload.
pub const COMPRESSION_DEFLATE: u8 = 1;
/// The effort the reference sender asks of its DEFLATE encoder, on the
/// scale of 0 to 10. A receiver does not depend on it.
const DEFLATE_LEVEL: u8 = 9;
/// Length of the header of a stored DEFLATE block.
const STORED_BLOCK_HEADER_LEN: usize = 5;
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

pub(crate) mod key_b64 {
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

pub(crate) mod id_hex {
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

impl Drop for StoredKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Chain {
    key: StoredKey,
    next_seq: u64,
}

/// One end of a session. Holds secret chain keys: store the serialised form
/// only where the platform protects it (keychain, keystore).
///
/// The keys are wiped when the value is dropped, and `Debug` prints none of
/// them. The type does not implement `Serialize` or `Deserialize`: a
/// session is written with [`Session::to_bytes`] and read back only with
/// [`Session::from_bytes`], which checks the version of the stored form.
#[derive(Clone)]
pub struct Session {
    state_version: u8,
    role: Role,
    workstation_id: String,
    device_id: String,
    /// Public. In the header of every envelope of this session.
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
    /// The key for the states of the card, and its step. `None` in a session
    /// that was paired before there was one: nothing in it can give both
    /// sides the same key later, so such a phone gets no card until it pairs
    /// again. It only ever moves forward.
    card_chain: Option<CardChain>,
}

/// The stored form of a [`Session`], field for field. It exists so that the
/// way a session is written and read stays private to this module: nothing
/// outside can build a `Session` from JSON and skip the version check.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Session")]
struct StoredSession {
    state_version: u8,
    role: Role,
    workstation_id: String,
    device_id: String,
    #[serde(with = "id_hex")]
    session_id: [u8; SESSION_ID_LEN],
    epoch: u32,
    send: Chain,
    recv: Chain,
    skipped: BTreeMap<u64, StoredKey>,
    recv_floor: u64,
    // An addition that changes nothing in the rest, so the version of the
    // stored form stays: a reader that does not know it goes on without a
    // card, and a state without it is a session without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    card_chain: Option<CardChain>,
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

/// The DEFLATE stream for `payload`. The first `stored_prefix` bytes go
/// into one stored block, as they are: a signature does not compress, and a
/// stored block costs five bytes whatever the rest of the stream does. The
/// remaining bytes are compressed.
fn deflate(payload: &[u8], stored_prefix: usize) -> Vec<u8> {
    let (head, tail) = payload.split_at(stored_prefix.min(payload.len()));
    let mut stream = Vec::new();
    if !head.is_empty() {
        let len = u16::try_from(head.len()).expect("a stored block holds at most 65535 bytes");
        // A block that is not the last (bit 0) and is stored (bits 1 and 2),
        // then its length and the complement of its length.
        stream.push(0x00);
        stream.extend_from_slice(&len.to_le_bytes());
        stream.extend_from_slice(&(!len).to_le_bytes());
        stream.extend_from_slice(head);
    }
    stream.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(tail, DEFLATE_LEVEL));
    stream
}

/// A raw DEFLATE stream for `payload`, as the reference sender makes one.
/// For test vectors: an application does not compress by hand.
#[doc(hidden)]
pub fn deflate_for_vectors(payload: &[u8]) -> Vec<u8> {
    deflate(payload, 0)
}

/// Decodes a DEFLATE stream that must be exactly `stream` and must give 1
/// to [`MAX_PAYLOAD`] bytes. The decoder writes into a buffer of that size
/// and stops when it is full, so a stream cannot make the receiver hold
/// more than that, whatever it claims to expand to.
fn inflate(stream: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    use miniz_oxide::inflate::core::{decompress, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;

    let mut out = vec![0u8; MAX_PAYLOAD];
    let mut decoder = Box::<DecompressorOxide>::default();
    let (status, consumed, written) =
        decompress(&mut decoder, stream, &mut out, 0, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
    match status {
        TINFLStatus::Done if consumed != stream.len() => Err(CryptoError::Envelope("bad compressed payload")),
        TINFLStatus::Done if written == 0 => Err(CryptoError::Envelope("empty compressed payload")),
        TINFLStatus::Done => {
            out.truncate(written);
            Ok(out)
        }
        TINFLStatus::HasMoreOutput => Err(CryptoError::Envelope("compressed payload too large")),
        _ => Err(CryptoError::Envelope("bad compressed payload")),
    }
}

/// Frames a payload in its compressed form: marker 1, the length of the
/// stream, the stream, padding.
fn frame_deflated(payload: &[u8], stored_prefix: usize) -> Result<Vec<u8>, CryptoError> {
    let stream = deflate(payload, stored_prefix);
    if payload.is_empty() {
        // A receiver refuses a stream that decodes to nothing.
        return Err(CryptoError::Envelope("empty compressed payload"));
    }
    if stream.len() > MAX_PAYLOAD {
        return Err(CryptoError::TooLarge);
    }
    let mut out = frame(&stream);
    out[0] = COMPRESSION_DEFLATE;
    Ok(out)
}

/// The length of the envelope that carries a framed plaintext of
/// `framed_len` bytes.
const fn envelope_len_for(framed_len: usize) -> usize {
    HEADER_LEN + NONCE_LEN + framed_len + TAG_LEN
}

/// The length of the envelope [`Session::seal_signed`] gives for a message
/// of `message_len` bytes.
pub const fn signed_envelope_len(message_len: usize) -> usize {
    envelope_len_for((5 + MESSAGE_SIGNATURE_LEN + message_len).div_ceil(PAD_BLOCK) * PAD_BLOCK)
}

/// The length of the envelope [`Session::seal_signed_deflated`] gives for
/// `message`. It depends on the message alone, not on the signature or the
/// session, so a workstation can ask before it seals whether compression
/// brings a message under a size limit.
pub fn deflated_envelope_len(message: &[u8]) -> usize {
    let stream = STORED_BLOCK_HEADER_LEN + MESSAGE_SIGNATURE_LEN + deflate(message, 0).len();
    envelope_len_for((5 + stream).div_ceil(PAD_BLOCK) * PAD_BLOCK)
}

fn unframe(mut framed: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    if framed.len() < 5 || !framed.len().is_multiple_of(PAD_BLOCK) {
        return Err(CryptoError::Envelope("bad plaintext framing"));
    }
    let compression = framed[0];
    if compression != COMPRESSION_NONE && compression != COMPRESSION_DEFLATE {
        return Err(CryptoError::Envelope("unsupported compression"));
    }
    let len = u32::from_be_bytes(framed[1..5].try_into().expect("4 bytes")) as usize;
    if len > framed.len() - 5 {
        return Err(CryptoError::Envelope("bad payload length"));
    }
    if framed[5 + len..].iter().any(|b| *b != 0) {
        return Err(CryptoError::Envelope("non-zero padding"));
    }
    if compression == COMPRESSION_DEFLATE {
        return inflate(&framed[5..5 + len]);
    }
    framed.truncate(5 + len);
    framed.drain(..5);
    Ok(framed)
}

/// What decides, after an envelope has authenticated, whether its payload
/// is accepted, and what of it the caller gets.
type Accept<'a> = dyn Fn(&EnvelopeHeader, Vec<u8>) -> Result<Vec<u8>, CryptoError> + 'a;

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
            card_chain: None,
        }
    }

    /// Gives a new session the key for the card, at step 0. A pairing does
    /// it; outside of one this is for tests.
    #[doc(hidden)]
    pub fn with_card_key(mut self, key: [u8; 32]) -> Self {
        self.card_chain = Some(CardChain::new(0, key));
        self
    }

    /// The key for the states of the card ([`crate::card`]), at the step this
    /// side is at. `None`: the phone was paired before the card had a key, and
    /// has to pair again.
    pub fn card_key(&self) -> Option<CardKey> {
        let chain = self.card_chain.as_ref()?;
        Some(CardKey::new(&self.workstation_id, &self.device_id, self.session_id, chain.clone()))
    }

    /// Moves the key for the card on to the next step and wipes the one it
    /// had. Only a workstation does this: a phone follows it. Store the
    /// session before anything is sealed with the new key.
    ///
    /// Returns whether it moved. It does not without a key, and not past the
    /// last step.
    pub fn step_card_key(&mut self) -> bool {
        let next = self.card_chain.as_ref().and_then(CardChain::next);
        let moved = next.is_some();
        // The old one is wiped when it is dropped here.
        self.card_chain = next.or(self.card_chain.take());
        moved
    }

    /// Moves the key for the card on to the step of a state that opened, and
    /// wipes the one it had: states of the steps before it do not open any
    /// more. Store the session then.
    ///
    /// Returns whether it moved. It never goes back: with a state of the step
    /// it is at, or of an earlier one, nothing changes.
    pub fn follow_card_key(&mut self, opened: &OpenedCard) -> Result<bool, CryptoError> {
        if opened.session_id() != self.session_id {
            return Err(CryptoError::WrongSession);
        }
        match &self.card_chain {
            Some(chain) if opened.step() > chain.step() => {
                self.card_chain = Some(chain.at(opened.step())?);
                Ok(true)
            }
            _ => Ok(false),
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
        let mut out = Vec::new();
        StoredSession::serialize(self, &mut serde_json::Serializer::new(&mut out)).expect("session state serialises");
        out
    }

    /// Reads a state written by [`Session::to_bytes`]. This is the only way
    /// to restore a session. A state of another version, or with anything
    /// after it, is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = serde_json::Deserializer::from_slice(bytes);
        let session = StoredSession::deserialize(&mut reader).map_err(|_| CryptoError::State)?;
        // `session` is dropped, and its keys wiped, on either failure.
        reader.end().map_err(|_| CryptoError::State)?;
        if session.state_version != STATE_VERSION {
            return Err(CryptoError::State);
        }
        Ok(session)
    }

    /// Encrypts one message of a phone and advances the sending chain. The
    /// same as [`Session::prepare_seal`] followed at once by
    /// [`Session::commit_seal`]: use those two when the envelope may not
    /// reach the relay.
    ///
    /// A workstation's session refuses this with
    /// [`CryptoError::SignatureRequired`]: its messages are signed, and it
    /// seals with [`Session::seal_signed`].
    pub fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.unsigned_sender()?;
        self.seal_with_nonce(payload, random_bytes::<NONCE_LEN>())
    }

    /// A phone sends its payload as it is. A workstation does not.
    fn unsigned_sender(&self) -> Result<(), CryptoError> {
        match self.role {
            Role::Phone => Ok(()),
            Role::Workstation => Err(CryptoError::SignatureRequired),
        }
    }

    /// Signs one message with the workstation's identity key, encrypts it
    /// and advances the sending chain. The same as
    /// [`Session::prepare_seal_signed`] followed at once by
    /// [`Session::commit_seal`].
    pub fn seal_signed(&mut self, message: &[u8], sign: &dyn Fn(&[u8]) -> [u8; 64]) -> Result<Vec<u8>, CryptoError> {
        let prepared = self.prepare_seal_signed(message, sign)?;
        self.commit_seal(&prepared)?;
        Ok(prepared.envelope)
    }

    /// As [`Session::seal_signed`], with the payload compressed: see
    /// [`Session::prepare_seal_signed_deflated`].
    pub fn seal_signed_deflated(
        &mut self,
        message: &[u8],
        sign: &dyn Fn(&[u8]) -> [u8; 64],
    ) -> Result<Vec<u8>, CryptoError> {
        let prepared = self.prepare_seal_signed_deflated(message, sign)?;
        self.commit_seal(&prepared)?;
        Ok(prepared.envelope)
    }

    /// As [`Session::prepare_seal_signed`], with the payload compressed:
    /// the framed plaintext starts with [`COMPRESSION_DEFLATE`] and holds a
    /// raw DEFLATE stream of the signature and the message. The signature
    /// covers the message as it is, not the stream, and a phone opens the
    /// envelope with the same call as any other.
    ///
    /// The envelope is [`deflated_envelope_len`] bytes long. Whether that is
    /// shorter than the plain form is the caller's question: this call
    /// compresses whatever it is given. Compression lets the length of an
    /// envelope depend on what the message says, which padding only blurs;
    /// the rule for when a workstation uses it is in
    /// `docs/protocol/03-envelope.md`.
    pub fn prepare_seal_signed_deflated(
        &self,
        message: &[u8],
        sign: &dyn Fn(&[u8]) -> [u8; 64],
    ) -> Result<PreparedEnvelope, CryptoError> {
        self.prepare_seal_signed_deflated_with_nonce(message, sign, random_bytes::<NONCE_LEN>())
    }

    /// As [`Session::prepare_seal_signed_deflated`], with a caller-chosen
    /// nonce. For test vectors only: production code must use a random
    /// nonce.
    #[doc(hidden)]
    pub fn prepare_seal_signed_deflated_with_nonce(
        &self,
        message: &[u8],
        sign: &dyn Fn(&[u8]) -> [u8; 64],
        nonce: [u8; NONCE_LEN],
    ) -> Result<PreparedEnvelope, CryptoError> {
        let payload = self.signed_payload(message, sign)?;
        self.prepare_framed(&frame_deflated(&payload, MESSAGE_SIGNATURE_LEN)?, nonce)
    }

    /// Signs and encrypts one message of a workstation with the next
    /// sending key, and changes nothing in the session.
    ///
    /// `sign` is given the bytes of
    /// [`latch_proto::phone::workstation_message_signing_input`] for this
    /// session, this envelope's sequence number and `message`, and returns
    /// the Ed25519 signature of the workstation's identity key over them.
    /// The payload of the envelope is that signature followed by `message`.
    /// The rest is as [`Session::prepare_seal`].
    ///
    /// Only a workstation's session does this; a phone's refuses with
    /// [`CryptoError::SignatureRequired`]. A message longer than
    /// [`MAX_SIGNED_MESSAGE`] is [`CryptoError::TooLarge`].
    pub fn prepare_seal_signed(
        &self,
        message: &[u8],
        sign: &dyn Fn(&[u8]) -> [u8; 64],
    ) -> Result<PreparedEnvelope, CryptoError> {
        self.prepare_seal_signed_with_nonce(message, sign, random_bytes::<NONCE_LEN>())
    }

    /// As [`Session::prepare_seal_signed`], with a caller-chosen nonce. For
    /// test vectors only: production code must use a random nonce.
    #[doc(hidden)]
    pub fn prepare_seal_signed_with_nonce(
        &self,
        message: &[u8],
        sign: &dyn Fn(&[u8]) -> [u8; 64],
        nonce: [u8; NONCE_LEN],
    ) -> Result<PreparedEnvelope, CryptoError> {
        let payload = self.signed_payload(message, sign)?;
        self.prepare_seal_with_nonce(&payload, nonce)
    }

    /// The payload of a workstation's envelope for `message` at the next
    /// sending position: the signature, then the message.
    fn signed_payload(&self, message: &[u8], sign: &dyn Fn(&[u8]) -> [u8; 64]) -> Result<Vec<u8>, CryptoError> {
        if self.role != Role::Workstation {
            return Err(CryptoError::SignatureRequired);
        }
        if message.len() > MAX_SIGNED_MESSAGE {
            return Err(CryptoError::TooLarge);
        }
        let input = workstation_message_signing_input(
            &self.workstation_id,
            &self.device_id,
            &self.session_id,
            self.epoch,
            self.send.next_seq,
            message,
        );
        let mut payload = Vec::with_capacity(MESSAGE_SIGNATURE_LEN + message.len());
        payload.extend_from_slice(&sign(&input));
        payload.extend_from_slice(message);
        Ok(payload)
    }

    /// Encrypts a payload as it is, whichever side this is, with a
    /// caller-chosen nonce. This is the envelope layer alone, for test
    /// vectors only: production code seals with [`Session::seal`] (a phone)
    /// or [`Session::seal_signed`] (a workstation), and with a random nonce.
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
    ///
    /// This is a phone's call. A workstation's session refuses it with
    /// [`CryptoError::SignatureRequired`] and uses
    /// [`Session::prepare_seal_signed`].
    pub fn prepare_seal(&self, payload: &[u8]) -> Result<PreparedEnvelope, CryptoError> {
        self.unsigned_sender()?;
        self.prepare_seal_with_nonce(payload, random_bytes::<NONCE_LEN>())
    }

    /// Prepares an envelope for a payload as it is, whichever side this is,
    /// with a caller-chosen nonce. The envelope layer alone, for test
    /// vectors only: see [`Session::seal_with_nonce`].
    #[doc(hidden)]
    pub fn prepare_seal_with_nonce(
        &self,
        payload: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<PreparedEnvelope, CryptoError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(CryptoError::TooLarge);
        }
        self.prepare_framed(&frame(payload), nonce)
    }

    /// Encrypts a framed plaintext with the next sending key.
    fn prepare_framed(&self, framed: &[u8], nonce: [u8; NONCE_LEN]) -> Result<PreparedEnvelope, CryptoError> {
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
            .encrypt(&XNonce::from(nonce), Payload { msg: framed, aad: &aad })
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

    /// Decrypts one message from a phone. The state changes only if the
    /// message is authentic, so a forged or corrupt envelope cannot
    /// desynchronise the session.
    ///
    /// An envelope that comes from the other side and names another session
    /// is refused with [`CryptoError::UnknownSession`] before any key is
    /// used.
    ///
    /// A phone's session refuses this with
    /// [`CryptoError::SignatureRequired`]: what a workstation sends is
    /// signed, and a phone opens it with [`Session::open_signed`].
    pub fn open(&mut self, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.role != Role::Workstation {
            return Err(CryptoError::SignatureRequired);
        }
        self.open_checked(envelope, &|_, payload| Ok(payload))
    }

    /// Decrypts one message from the workstation and verifies that the
    /// workstation's identity key signed it for this session and for the
    /// position in the envelope's header. Returns the message without its
    /// signature.
    ///
    /// `identity_key` is the key from the pairing link.
    ///
    /// The signature is verified before the session changes. A payload that
    /// decrypts and is not signed, or is signed by another key, for another
    /// session, another position or another message, gives
    /// [`CryptoError::MessageSignature`] and leaves the session exactly as it
    /// was: the sequence number is not used up, and the workstation's own
    /// message with that number still opens. The caller shows nothing of
    /// such a payload and reports it: only someone who holds this session's
    /// keys can make one.
    ///
    /// The other errors are those of [`Session::open`]. A workstation's
    /// session refuses this call with [`CryptoError::SignatureRequired`].
    pub fn open_signed(&mut self, envelope: &[u8], identity_key: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        if self.role != Role::Phone {
            return Err(CryptoError::SignatureRequired);
        }
        let (workstation_id, device_id) = (self.workstation_id.clone(), self.device_id.clone());
        self.open_checked(envelope, &|header, mut payload| {
            if payload.len() < MESSAGE_SIGNATURE_LEN {
                return Err(CryptoError::MessageSignature);
            }
            let message = payload.split_off(MESSAGE_SIGNATURE_LEN);
            let input = workstation_message_signing_input(
                &workstation_id,
                &device_id,
                &header.session_id,
                header.epoch,
                header.seq,
                &message,
            );
            verify_signature(identity_key, &input, &payload).map_err(|_| CryptoError::MessageSignature)?;
            Ok(message)
        })
    }

    /// Decrypts a payload as it is, whichever side this is, without looking
    /// for a signature. The envelope layer alone, for test vectors only:
    /// production code opens with [`Session::open`] (a workstation) or
    /// [`Session::open_signed`] (a phone).
    #[doc(hidden)]
    pub fn open_payload(&mut self, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.open_checked(envelope, &|_, payload| Ok(payload))
    }

    /// Decrypts one envelope. `accept` is given the header and the payload
    /// once the envelope has authenticated, and decides what the caller
    /// gets. The session changes only when it returns `Ok`.
    fn open_checked(&mut self, envelope: &[u8], accept: &Accept<'_>) -> Result<Vec<u8>, CryptoError> {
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
            let payload = accept(&header, unframe(framed)?)?;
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
        let result = decrypt(&key).and_then(unframe).and_then(|payload| accept(&header, payload));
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
    use crate::keys::SigningIdentity;

    // Most tests here are about the envelope layer: any payload, either
    // direction, no signature.
    impl Session {
        fn seal_raw(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
            self.seal_with_nonce(payload, random_bytes::<NONCE_LEN>())
        }

        fn prepare_raw(&self, payload: &[u8]) -> Result<PreparedEnvelope, CryptoError> {
            self.prepare_seal_with_nonce(payload, random_bytes::<NONCE_LEN>())
        }
    }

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
            let e = wks.seal_raw(&[i; 10]).unwrap();
            assert_eq!(phone.open_payload(&e).unwrap(), vec![i; 10]);
            let e = phone.seal_raw(&[i; 700]).unwrap();
            assert_eq!(wks.open_payload(&e).unwrap(), vec![i; 700]);
        }
    }

    #[test]
    fn length_is_hidden_within_a_block() {
        let (mut wks, _) = pair();
        let a = wks.seal_raw(b"").unwrap();
        let b = wks.seal_raw(&[1; 400]).unwrap();
        let c = wks.seal_raw(&[1; 507]).unwrap();
        let d = wks.seal_raw(&[1; 508]).unwrap();
        assert_eq!(a.len(), HEADER_LEN + NONCE_LEN + PAD_BLOCK + TAG_LEN);
        assert_eq!(a.len(), b.len());
        assert_eq!(a.len(), c.len());
        assert_eq!(d.len(), a.len() + PAD_BLOCK);
    }

    #[test]
    fn replay_is_rejected() {
        let (mut wks, mut phone) = pair();
        let e = wks.seal_raw(b"once").unwrap();
        phone.open_payload(&e).unwrap();
        assert_eq!(phone.open_payload(&e), Err(CryptoError::Replay(0)));
    }

    #[test]
    fn out_of_order_within_window() {
        let (mut wks, mut phone) = pair();
        let e: Vec<Vec<u8>> = (0..4u8).map(|i| wks.seal_raw(&[i]).unwrap()).collect();
        assert_eq!(phone.open_payload(&e[2]).unwrap(), vec![2]);
        assert_eq!(phone.open_payload(&e[0]).unwrap(), vec![0]);
        assert_eq!(phone.open_payload(&e[3]).unwrap(), vec![3]);
        assert_eq!(phone.open_payload(&e[1]).unwrap(), vec![1]);
        assert_eq!(phone.open_payload(&e[1]), Err(CryptoError::Replay(1)));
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
        wks.seal_raw(payload).unwrap()
    }

    #[test]
    fn too_far_ahead_is_rejected_without_changing_state() {
        let (mut wks, mut phone) = pair();
        let first = wks.seal_raw(b"first").unwrap();
        let limit = sealed_at(MAX_GAP + 1, b"at the limit");
        let past = sealed_at(MAX_GAP + 2, b"past the limit");
        let before = phone.to_bytes();
        assert_eq!(phone.open_payload(&past), Err(CryptoError::TooFarAhead));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open_payload(&first).unwrap(), b"first");
        // Now 1 is expected, and MAX_GAP + 1 is exactly MAX_GAP ahead.
        assert_eq!(phone.open_payload(&limit).unwrap(), b"at the limit");
        assert_eq!(phone.open_payload(&past).unwrap(), b"past the limit");
    }

    #[test]
    fn a_long_gap_does_not_end_the_session() {
        let (mut wks, mut phone) = pair();
        let early: Vec<Vec<u8>> = (0..3u8).map(|i| wks.seal_raw(&[i]).unwrap()).collect();
        let far = sealed_at(1000, b"far");
        assert_eq!(phone.open_payload(&far).unwrap(), b"far");
        // Keys are kept for the 256 numbers just before the jump only.
        assert_eq!(phone.skipped.len() as u64, MAX_SKIP_STORED);
        assert_eq!(phone.skipped.keys().next(), Some(&(1000 - MAX_SKIP_STORED)));
        assert_eq!(phone.recv_floor, 1000 - MAX_SKIP_STORED);
        for (seq, envelope) in early.iter().enumerate() {
            assert_eq!(phone.open_payload(envelope), Err(CryptoError::TooOld(seq as u64)));
        }
        assert_eq!(phone.open_payload(&sealed_at(743, b"lost")), Err(CryptoError::TooOld(743)));
        assert_eq!(phone.open_payload(&sealed_at(744, b"kept")).unwrap(), b"kept");
        assert_eq!(phone.open_payload(&sealed_at(744, b"kept")), Err(CryptoError::Replay(744)));
        assert_eq!(phone.open_payload(&far), Err(CryptoError::Replay(1000)));
        // The session carries on in both directions.
        assert_eq!(phone.open_payload(&sealed_at(1001, b"next")).unwrap(), b"next");
        let reply = phone.seal_raw(b"reply").unwrap();
        assert_eq!(wks.open_payload(&reply).unwrap(), b"reply");
    }

    #[test]
    fn many_small_gaps_keep_only_the_newest_keys() {
        let (_, mut phone) = pair();
        // Every second message is lost: 0, 2, 4, ... are skipped.
        for n in 0..300u64 {
            phone.open_payload(&sealed_at(2 * n + 1, b"x")).unwrap();
        }
        assert_eq!(phone.skipped.len() as u64, MAX_SKIP_STORED);
        // 300 were skipped, 256 are kept: the 44 lowest are gone.
        assert_eq!(phone.recv_floor, 2 * 43 + 1);
        assert_eq!(phone.open_payload(&sealed_at(86, b"x")), Err(CryptoError::TooOld(86)));
        assert_eq!(phone.open_payload(&sealed_at(88, b"late")).unwrap(), b"late");
        // 89 was opened in order and no discarded key is above it.
        assert_eq!(phone.open_payload(&sealed_at(89, b"x")), Err(CryptoError::Replay(89)));
    }

    #[test]
    fn a_forged_envelope_far_ahead_changes_nothing() {
        let (mut wks, mut phone) = pair();
        let good = wks.seal_raw(b"payload").unwrap();
        let before = phone.to_bytes();
        let mut forged = good.clone();
        forged[23..31].copy_from_slice(&MAX_GAP.to_be_bytes());
        assert_eq!(phone.open_payload(&forged), Err(CryptoError::Authentication));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open_payload(&good).unwrap(), b"payload");
    }

    #[test]
    fn a_prepared_envelope_changes_nothing_until_it_is_committed() {
        let (mut wks, mut phone) = pair();
        let before = wks.to_bytes();
        let first = wks.prepare_raw(b"one").unwrap();
        let again = wks.prepare_raw(b"one").unwrap();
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

        let second = wks.prepare_raw(b"two").unwrap();
        assert_eq!(second.seq, 1);
        assert_eq!(phone.open_payload(&first.envelope).unwrap(), b"one");
        assert_eq!(phone.open_payload(&again.envelope), Err(CryptoError::Replay(0)));
        assert_eq!(phone.open_payload(&second.envelope).unwrap(), b"two");
    }

    #[test]
    fn commit_refuses_an_envelope_that_is_not_this_sessions_next() {
        let (mut wks, mut phone) = pair();
        let from_phone = phone.prepare_raw(b"x").unwrap();
        assert_eq!(wks.commit_seal(&from_phone), Err(CryptoError::NotNext));
        let mut wrong_seq = wks.prepare_raw(b"x").unwrap();
        wrong_seq.seq = 1;
        assert_eq!(wks.commit_seal(&wrong_seq), Err(CryptoError::NotNext));
        let mut wrong_header = wks.prepare_raw(b"x").unwrap();
        wrong_header.envelope[30] = 1;
        assert_eq!(wks.commit_seal(&wrong_header), Err(CryptoError::NotNext));
        let mut other_session = wks.prepare_raw(b"x").unwrap();
        other_session.envelope[3] ^= 1;
        assert_eq!(wks.commit_seal(&other_session), Err(CryptoError::NotNext));
        let short = PreparedEnvelope { envelope: vec![ENVELOPE_VERSION, 1, 0], seq: 0 };
        assert_eq!(wks.commit_seal(&short), Err(CryptoError::NotNext));
        // An uncommitted message leaves no gap: the next one sealed is 0.
        let sealed = wks.seal_raw(b"sent").unwrap();
        assert_eq!(EnvelopeHeader::parse(&sealed).unwrap().seq, 0);
        assert_eq!(phone.open_payload(&sealed).unwrap(), b"sent");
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
            assert_eq!(phone.open_payload(&forged), Err(CryptoError::Authentication));
            best.0 = best.0.min(start.elapsed());
            let start = std::time::Instant::now();
            phone.open_payload(&far).unwrap();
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
        let good = wks.seal_raw(b"payload").unwrap();
        for index in [0usize, 1, 2, 3, 18, 19, 22, 23, 30, 31, 54, 55, good.len() - 1] {
            let mut bad = good.clone();
            bad[index] ^= 0x01;
            assert!(phone.open_payload(&bad).is_err(), "byte {index} was not authenticated");
        }
        let before = phone.to_bytes();
        let mut bad_seq = good.clone();
        bad_seq[30] = 3; // claim sequence number 3
        assert_eq!(phone.open_payload(&bad_seq), Err(CryptoError::Authentication));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open_payload(&good).unwrap(), b"payload");
    }

    #[test]
    fn an_envelope_of_another_session_is_known_at_once() {
        let (mut wks, mut phone) = pair();
        let good = wks.seal_raw(b"x").unwrap();
        assert_eq!(EnvelopeHeader::parse(&good).unwrap().session_id, TEST_ID);
        assert_eq!(wks.session_id(), TEST_ID);

        // The same keys under another session identifier: refused by the
        // identifier alone, whatever else the envelope says.
        let mut stranger =
            Session::new(Role::Workstation, "wks_1".into(), "dev_1".into(), [0x5d; 16], [0x11; 32], [0x22; 32]);
        let foreign = stranger.seal_raw(b"x").unwrap();
        let before = phone.to_bytes();
        assert_eq!(phone.open_payload(&foreign), Err(CryptoError::UnknownSession));
        // Also when it is far ahead, and when its body is cut short.
        let mut far = foreign.clone();
        far[23..31].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(phone.open_payload(&far), Err(CryptoError::UnknownSession));
        assert_eq!(phone.open_payload(&foreign[..HEADER_LEN + NONCE_LEN + TAG_LEN]), Err(CryptoError::UnknownSession));
        assert_eq!(phone.to_bytes(), before);

        // The identifier is authenticated: an envelope whose identifier was
        // rewritten to the receiver's does not open.
        let mut rewritten = foreign.clone();
        rewritten[3..19].copy_from_slice(&TEST_ID);
        assert_eq!(phone.open_payload(&rewritten), Err(CryptoError::Authentication));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open_payload(&good).unwrap(), b"x");

        // An envelope from this side is still "wrong session": the direction
        // is looked at first.
        assert_eq!(stranger.open_payload(&foreign), Err(CryptoError::WrongSession));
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
        let e = wks.seal_raw(b"x").unwrap();
        // The sender cannot open its own message.
        assert_eq!(wks.open_payload(&e), Err(CryptoError::WrongSession));
        // Same keys, different device identifier.
        let mut other = Session::new(Role::Phone, "wks_1".into(), "dev_2".into(), TEST_ID, [0x11; 32], [0x22; 32]);
        assert_eq!(other.open_payload(&e), Err(CryptoError::Authentication));
    }

    #[test]
    fn old_chain_keys_are_gone() {
        let (mut wks, mut phone) = pair();
        let first = wks.seal_raw(b"old").unwrap();
        phone.open_payload(&first).unwrap();
        // A fresh receiver built from the phone's current state cannot open
        // the earlier message: the key that opened it no longer exists.
        let mut later = Session::from_bytes(&phone.to_bytes()).unwrap();
        assert_eq!(later.open_payload(&first), Err(CryptoError::Replay(0)));
        assert!(!String::from_utf8(phone.to_bytes())
            .unwrap()
            .contains(&latch_proto::encoding::b64_encode(&[0x11; 32])));
    }

    /// A session is restored through `from_bytes` and nothing else, and
    /// `from_bytes` takes exactly one stored state of this version.
    #[test]
    fn a_stored_state_is_read_whole_or_not_at_all() {
        let (_, phone) = pair();
        let stored = phone.to_bytes();
        assert!(Session::from_bytes(&stored).is_ok());
        for extra in [&b" {}"[..], b"x", b"\0", b"{\"state_version\":0}"] {
            let longer = [&stored[..], extra].concat();
            assert_eq!(Session::from_bytes(&longer).err(), Some(CryptoError::State), "{extra:?}");
        }
        // White space after the state is not content.
        assert!(Session::from_bytes(&[&stored[..], b"\n"].concat()).is_ok());
        // Another version, written by an older or a later build.
        let text = String::from_utf8(stored).unwrap();
        // A state from before there was a key for the card, and one with it.
        assert!(!text.contains("card_chain") && phone.card_key().is_none());
        let with = phone.clone().with_card_key([0x31; 32]);
        let restored = Session::from_bytes(&with.to_bytes()).unwrap();
        assert_eq!(restored.card_key().unwrap().to_bytes(), with.card_key().unwrap().to_bytes());
        let version = format!("\"state_version\":{STATE_VERSION}");
        assert!(text.contains(&version));
        for other in [0, STATE_VERSION + 1, 255] {
            let changed = text.replace(&version, &format!("\"state_version\":{other}"));
            assert_eq!(Session::from_bytes(changed.as_bytes()).err(), Some(CryptoError::State), "{other}");
        }
    }

    /// `{:?}` of a session, in a log line or a failed assertion, prints no
    /// key: not the chain keys and not a key kept for a skipped number.
    #[test]
    fn debug_output_holds_no_key() {
        let (mut wks, mut phone) = pair();
        let first = wks.seal_with_nonce(b"one", [1; 24]).unwrap();
        let second = wks.seal_with_nonce(b"two", [2; 24]).unwrap();
        // Opening the second one first leaves a skipped key in the state.
        phone.open_payload(&second).unwrap();
        let stored: serde_json::Value = serde_json::from_slice(&phone.to_bytes()).unwrap();
        let mut keys = vec![
            stored["send"]["key"].as_str().unwrap().to_owned(),
            stored["recv"]["key"].as_str().unwrap().to_owned(),
        ];
        let skipped = stored["skipped"].as_object().unwrap();
        assert_eq!(skipped.len(), 1);
        keys.extend(skipped.values().map(|key| key.as_str().unwrap().to_owned()));
        for text in [format!("{phone:?}"), format!("{phone:#?}")] {
            for key in &keys {
                let bytes = latch_proto::encoding::b64_decode(key).unwrap();
                assert!(!text.contains(key.as_str()) && !text.contains(&hex::encode(&bytes)), "{text}");
            }
            assert!(!text.contains("key"), "{text}");
        }
        drop(first);
    }

    #[test]
    fn state_round_trips() {
        let (mut wks, mut phone) = pair();
        let e0 = wks.seal_raw(b"0").unwrap();
        let e1 = wks.seal_raw(b"1").unwrap();
        phone.open_payload(&e1).unwrap();
        let mut restored = Session::from_bytes(&phone.to_bytes()).unwrap();
        assert_eq!(restored.open_payload(&e0).unwrap(), b"0");
        let mut wks2 = Session::from_bytes(&wks.to_bytes()).unwrap();
        let e2 = wks2.seal_raw(b"2").unwrap();
        assert_eq!(restored.open_payload(&e2).unwrap(), b"2");
        assert!(matches!(Session::from_bytes(b"{}"), Err(CryptoError::State)));
    }

    #[test]
    fn oversized_payload_is_refused() {
        let (mut wks, _) = pair();
        assert_eq!(wks.seal_raw(&vec![0; MAX_PAYLOAD + 1]), Err(CryptoError::TooLarge));
        assert!(wks.seal_raw(&vec![0; MAX_PAYLOAD]).is_ok());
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

    // ----- messages signed by the workstation -----

    fn identity() -> SigningIdentity {
        SigningIdentity::from_bytes(&[0x33; 32])
    }

    #[test]
    fn a_signed_message_opens_and_an_unsigned_call_is_refused_in_that_direction() {
        let (mut wks, mut phone) = pair();
        let id = identity();
        let sign = |input: &[u8]| id.sign(input);
        for i in 0..3u8 {
            let envelope = wks.seal_signed(&[i; 20], &sign).unwrap();
            assert_eq!(phone.open_signed(&envelope, &id.public()).unwrap(), vec![i; 20]);
        }
        // A workstation cannot send without signing, and a phone cannot open
        // without verifying. Nothing moves when they try.
        let (wks_before, phone_before) = (wks.to_bytes(), phone.to_bytes());
        assert_eq!(wks.seal(b"x"), Err(CryptoError::SignatureRequired));
        assert_eq!(wks.prepare_seal(b"x").map(|_| ()), Err(CryptoError::SignatureRequired));
        let envelope = wks.clone().seal_signed(b"x", &sign).unwrap();
        assert_eq!(phone.open(&envelope), Err(CryptoError::SignatureRequired));
        // The other direction has no signature of this kind.
        assert_eq!(phone.seal_signed(b"x", &sign), Err(CryptoError::SignatureRequired));
        assert_eq!(phone.prepare_seal_signed(b"x", &sign).map(|_| ()), Err(CryptoError::SignatureRequired));
        let from_phone = phone.clone().seal(b"x").unwrap();
        assert_eq!(wks.open_signed(&from_phone, &id.public()), Err(CryptoError::SignatureRequired));
        assert_eq!((wks.to_bytes(), phone.to_bytes()), (wks_before, phone_before));
        // The phone's own messages are as before.
        let from_phone = phone.seal(b"decision").unwrap();
        assert_eq!(wks.open(&from_phone).unwrap(), b"decision");
    }

    #[test]
    fn the_signed_payload_is_the_signature_then_the_message() {
        let (mut wks, mut phone) = pair();
        let id = identity();
        let prepared = wks.prepare_seal_signed(b"{\"type\":\"x\"}", &|input| id.sign(input)).unwrap();
        let payload = phone.clone().open_payload(&prepared.envelope).unwrap();
        let input = workstation_message_signing_input("wks_1", "dev_1", &TEST_ID, 0, 0, b"{\"type\":\"x\"}");
        assert_eq!(payload[..64], id.sign(&input));
        assert_eq!(&payload[64..], b"{\"type\":\"x\"}");
        // Preparing changed nothing; committing moves the chain, and the
        // next message is signed for the next number.
        wks.commit_seal(&prepared).unwrap();
        assert_eq!(phone.open_signed(&prepared.envelope, &id.public()).unwrap(), b"{\"type\":\"x\"}");
        let next = wks.prepare_seal_signed(b"m", &|input| id.sign(input)).unwrap();
        assert_eq!(next.seq, 1);
        let payload = phone.clone().open_payload(&next.envelope).unwrap();
        assert_eq!(payload[..64], id.sign(&workstation_message_signing_input("wks_1", "dev_1", &TEST_ID, 0, 1, b"m")));
    }

    #[test]
    fn the_longest_message_leaves_room_for_the_signature() {
        let (wks, mut phone) = pair();
        let id = identity();
        let sign = |input: &[u8]| id.sign(input);
        assert_eq!(MAX_SIGNED_MESSAGE, MAX_PAYLOAD - 64);
        let longest = vec![b'a'; MAX_SIGNED_MESSAGE];
        let envelope = wks.prepare_seal_signed(&longest, &sign).unwrap().envelope;
        assert_eq!(phone.open_signed(&envelope, &id.public()).unwrap(), longest);
        let too_long = vec![b'a'; MAX_SIGNED_MESSAGE + 1];
        assert_eq!(wks.prepare_seal_signed(&too_long, &sign).map(|_| ()), Err(CryptoError::TooLarge));
    }

    /// What someone who holds the session keys, and not the identity key,
    /// can put into an envelope: any payload at all.
    fn forged(wks: &Session, payload: &[u8]) -> Vec<u8> {
        wks.prepare_raw(payload).unwrap().envelope
    }

    #[test]
    fn a_message_the_workstation_did_not_sign_is_refused_and_changes_nothing() {
        let (mut wks, mut phone) = pair();
        let id = identity();
        let other = SigningIdentity::from_bytes(&[0x44; 32]);
        let sign = |input: &[u8]| id.sign(input);
        // Two honest messages first, so that the forgeries are not at
        // position 0.
        for _ in 0..2 {
            let envelope = wks.seal_signed(b"honest", &sign).unwrap();
            phone.open_signed(&envelope, &id.public()).unwrap();
        }
        let message = b"{\"type\":\"event\"}".to_vec();
        let input = workstation_message_signing_input("wks_1", "dev_1", &TEST_ID, 0, 2, &message);
        let with = |signature: &[u8], message: &[u8]| [signature, message].concat();
        let good = id.sign(&input);
        let mut one_bit = good;
        one_bit[5] ^= 1;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("no signature, the JSON alone", message.clone()),
            ("an empty payload", Vec::new()),
            ("63 bytes", vec![7; 63]),
            ("a signature and no message that fits it", good.to_vec()),
            ("zeros where the signature goes", with(&[0; 64], &message)),
            ("signed by another key", with(&other.sign(&input), &message)),
            ("one bit of the signature changed", with(&one_bit, &message)),
            ("another message under the signature", with(&good, b"{\"type\":\"paired\"}")),
            ("one byte added to the message", with(&good, &[&message[..], b" "].concat())),
            (
                "signed for the position before",
                with(
                    &id.sign(&workstation_message_signing_input("wks_1", "dev_1", &TEST_ID, 0, 1, &message)),
                    &message,
                ),
            ),
            (
                "signed for the position after",
                with(
                    &id.sign(&workstation_message_signing_input("wks_1", "dev_1", &TEST_ID, 0, 3, &message)),
                    &message,
                ),
            ),
            (
                "signed for another session of the same two",
                with(
                    &id.sign(&workstation_message_signing_input("wks_1", "dev_1", &[0x5f; 16], 0, 2, &message)),
                    &message,
                ),
            ),
            (
                "signed for another device",
                with(
                    &id.sign(&workstation_message_signing_input("wks_1", "dev_2", &TEST_ID, 0, 2, &message)),
                    &message,
                ),
            ),
            (
                "signed for another workstation",
                with(
                    &id.sign(&workstation_message_signing_input("wks_2", "dev_1", &TEST_ID, 0, 2, &message)),
                    &message,
                ),
            ),
            (
                "signed for another epoch",
                with(
                    &id.sign(&workstation_message_signing_input("wks_1", "dev_1", &TEST_ID, 1, 2, &message)),
                    &message,
                ),
            ),
            ("the signature over the message alone", with(&id.sign(&message), &message)),
        ];
        let before = phone.to_bytes();
        for (what, payload) in &cases {
            let envelope = forged(&wks, payload);
            assert_eq!(phone.open_signed(&envelope, &id.public()), Err(CryptoError::MessageSignature), "{what}");
            assert_eq!(phone.to_bytes(), before, "{what}: the session changed");
        }
        // A key that is not a usable key verifies nothing.
        let honest = wks.prepare_seal_signed(&message, &sign).unwrap();
        for bad_key in [[0u8; 32], {
            let mut identity_point = [0u8; 32];
            identity_point[0] = 1;
            identity_point
        }] {
            assert_eq!(phone.open_signed(&honest.envelope, &bad_key), Err(CryptoError::MessageSignature));
        }
        assert_eq!(phone.open_signed(&honest.envelope, &other.public()), Err(CryptoError::MessageSignature));
        assert_eq!(phone.to_bytes(), before);
        // The forgeries did not use up the number: the workstation's own
        // message for it still opens, once.
        assert_eq!(phone.open_signed(&honest.envelope, &id.public()).unwrap(), message);
        assert_eq!(phone.open_signed(&honest.envelope, &id.public()), Err(CryptoError::Replay(2)));
    }

    #[test]
    fn a_signature_cannot_be_moved_to_another_position() {
        // The honest message for number 0 is taken out of its envelope and
        // sealed again, bytes unchanged, under number 1: by someone who has
        // the session keys.
        let (mut wks, mut phone) = pair();
        let id = identity();
        let first = wks.seal_signed(b"approve this", &|input| id.sign(input)).unwrap();
        let payload = phone.clone().open_payload(&first).unwrap();
        let moved = forged(&wks, &payload);
        assert_eq!(EnvelopeHeader::parse(&moved).unwrap().seq, 1);
        assert_eq!(phone.open_signed(&moved, &id.public()), Err(CryptoError::MessageSignature));
        // In its own place it opens.
        assert_eq!(phone.open_signed(&first, &id.public()).unwrap(), b"approve this");
    }

    #[test]
    fn a_forged_late_message_leaves_the_kept_key_in_place() {
        // Number 0 is skipped and its key kept. A forgery for it is
        // refused, and the real message still opens afterwards.
        let (mut wks, mut phone) = pair();
        let id = identity();
        let sign = |input: &[u8]| id.sign(input);
        let forgery = forged(&wks, &[&[9u8; 64][..], b"late"].concat());
        let late = wks.seal_signed(b"late", &sign).unwrap();
        let newer = wks.seal_signed(b"newer", &sign).unwrap();
        assert_eq!(phone.open_signed(&newer, &id.public()).unwrap(), b"newer");
        let before = phone.to_bytes();
        assert_eq!(phone.open_signed(&forgery, &id.public()), Err(CryptoError::MessageSignature));
        assert_eq!(phone.to_bytes(), before);
        assert_eq!(phone.open_signed(&late, &id.public()).unwrap(), b"late");
        assert_eq!(phone.open_signed(&forgery, &id.public()), Err(CryptoError::Replay(0)));
    }
    #[test]
    fn the_layout_numbers_of_the_push_limit_are_this_modules() {
        use latch_proto::push;
        assert_eq!(push::ENVELOPE_HEADER_LEN, HEADER_LEN);
        assert_eq!(push::ENVELOPE_NONCE_LEN, NONCE_LEN);
        assert_eq!(push::ENVELOPE_TAG_LEN, TAG_LEN);
        assert_eq!(push::ENVELOPE_PAD_BLOCK, PAD_BLOCK);
        assert_eq!(Some(push::ENVELOPE_FRAME_PREFIX_LEN), frame(b"x").iter().position(|b| *b == b'x'));
        assert_eq!(push::envelope_len(1), HEADER_LEN + NONCE_LEN + PAD_BLOCK + TAG_LEN);
    }

    /// What each service carries for `envelope` when every other member of
    /// the body is at its longest: the length of the whole APNs payload with
    /// an `aps` object of the largest size a relay may write, the bytes of
    /// the keys and values of the FCM data, and the length of the Web Push
    /// plaintext. With them, the APNs payload itself.
    fn longest_push(envelope: &[u8]) -> (usize, usize, usize, String) {
        use latch_proto::push::{fcm_data, web_push_body, PushBody, PushKind, PUSH_APS_MAX_BYTES, PUSH_KIND_MAX_LEN};
        let body = PushBody {
            version: "1".into(),
            kind: PushKind::Unknown("k".repeat(PUSH_KIND_MAX_LEN)),
            event_id: Some("e".repeat(latch_proto::ids::MAX_ID_LEN)),
            message_id: None,
            device_id: "d".repeat(latch_proto::ids::MAX_ID_LEN),
            seq: u64::MAX,
            expires_at_unix_ms: u64::MAX,
            envelope: Some(envelope.to_vec()),
        };
        // An `aps` object of exactly the largest size: `{"alert":"…"}`.
        let aps = format!(r#"{{"alert":"{}"}}"#, "t".repeat(PUSH_APS_MAX_BYTES - r#"{"alert":""}"#.len()));
        assert_eq!(aps.len(), PUSH_APS_MAX_BYTES);
        let text = web_push_body(&body);
        let apns = format!(r#"{{"aps":{aps},{}"#, &text[1..]);
        let fcm = fcm_data(&body).iter().map(|(key, value)| key.len() + value.len()).sum();
        (apns.len(), fcm, text.len(), apns)
    }

    #[test]
    fn a_message_of_exactly_the_push_limit_fits_a_push_and_one_byte_more_does_not() {
        use latch_proto::push::{
            PushBody, PushKind, PushSubject, APNS_PAYLOAD_MAX_BYTES, FCM_DATA_MAX_BYTES, PUSH_ENVELOPE_MAX_BYTES,
            PUSH_PLAINTEXT_MAX_BYTES, WEB_PUSH_PLAINTEXT_MAX_BYTES,
        };
        let (wks, mut phone) = pair();
        let id = identity();
        let sign = |input: &[u8]| id.sign(input);

        let fits = vec![b'm'; PUSH_PLAINTEXT_MAX_BYTES];
        let envelope = wks.prepare_seal_signed(&fits, &sign).unwrap().envelope;
        assert_eq!(envelope.len(), PUSH_ENVELOPE_MAX_BYTES);
        assert_eq!(envelope.len(), signed_envelope_len(fits.len()));
        let (apns, fcm, web_push, payload) = longest_push(&envelope);
        assert!(apns <= APNS_PAYLOAD_MAX_BYTES, "{apns} bytes");
        assert!(fcm <= FCM_DATA_MAX_BYTES, "{fcm} bytes");
        assert!(web_push <= WEB_PUSH_PLAINTEXT_MAX_BYTES, "{web_push} bytes");
        // What the phone reads from that payload opens to the message.
        let read = PushBody::from_json(payload.as_bytes()).unwrap();
        assert_eq!(phone.open_signed(&read.envelope.unwrap(), &id.public()).unwrap(), fits);

        // One byte more is one padding block more, and too much for each of
        // the three services.
        let over = vec![b'm'; PUSH_PLAINTEXT_MAX_BYTES + 1];
        let envelope = wks.prepare_seal_signed(&over, &sign).unwrap().envelope;
        assert_eq!(envelope.len(), PUSH_ENVELOPE_MAX_BYTES + PAD_BLOCK);
        let (apns, fcm, web_push, _) = longest_push(&envelope);
        assert!(apns > APNS_PAYLOAD_MAX_BYTES && fcm > FCM_DATA_MAX_BYTES && web_push > WEB_PUSH_PLAINTEXT_MAX_BYTES);
        // A relay leaves such an envelope out of the body.
        let body = PushBody::new(PushKind::Alert, PushSubject::Event("evt_1"), "dev_1", 1, 2, Some(&envelope));
        assert_eq!(body.envelope, None);
    }

    /// A message that compresses well: a small unified diff, repeated.
    fn compressible(len: usize) -> Vec<u8> {
        let unit = b"@@ -1,4 +1,4 @@\n fn main() {\n-    println!(\"old\");\n+    println!(\"new\");\n }\n";
        unit.iter().copied().cycle().take(len).collect()
    }

    /// An envelope from `sender` whose framed plaintext is `marker`, the
    /// length of `stream`, `stream` and padding.
    fn framed_envelope(sender: &Session, marker: u8, stream: &[u8]) -> Vec<u8> {
        let mut framed = frame(stream);
        framed[0] = marker;
        sender.prepare_framed(&framed, random_bytes::<NONCE_LEN>()).unwrap().envelope
    }

    #[test]
    fn a_compressed_message_opens_like_any_other_and_has_the_length_that_was_foretold() {
        let (mut wks, mut phone) = pair();
        let id = identity();
        let sign = |input: &[u8]| id.sign(input);
        for len in [0usize, 1, 300, 2491, 2492, 6000, MAX_SIGNED_MESSAGE] {
            let message = compressible(len);
            let envelope = wks.seal_signed_deflated(&message, &sign).unwrap();
            assert_eq!(envelope.len(), deflated_envelope_len(&message), "{len}");
            assert_eq!(phone.open_signed(&envelope, &id.public()).unwrap(), message, "{len}");
        }
        // The plain form and the compressed form follow each other in one
        // session.
        let plain = wks.seal_signed(b"plain", &sign).unwrap();
        assert_eq!(plain.len(), signed_envelope_len(5));
        assert_eq!(phone.open_signed(&plain, &id.public()).unwrap(), b"plain");
        // 6000 bytes of diff take twelve blocks as they are and one compressed.
        let message = compressible(6000);
        assert_eq!(signed_envelope_len(message.len()), envelope_len_for(12 * PAD_BLOCK));
        assert_eq!(deflated_envelope_len(&message), envelope_len_for(PAD_BLOCK));
    }

    #[test]
    fn the_signature_is_stored_and_the_message_is_compressed() {
        let message = compressible(1000);
        let stream = deflate(&[&[0xaa; 64][..], &message].concat(), MESSAGE_SIGNATURE_LEN);
        assert_eq!(stream[..5], [0x00, 0x40, 0x00, 0xbf, 0xff]);
        assert_eq!(stream[5..69], [0xaa; 64]);
        assert_eq!(stream[69..], deflate(&message, 0)[..]);
        assert_eq!(inflate(&stream).unwrap(), [&[0xaa; 64][..], &message].concat());
        // A phone compresses nothing today, but what it would send is read.
        let (mut wks, phone) = pair();
        let envelope = framed_envelope(&phone, COMPRESSION_DEFLATE, &deflate(&message, 0));
        assert_eq!(wks.open(&envelope).unwrap(), message);
    }

    #[test]
    fn a_compressed_payload_that_is_not_sound_is_refused_and_changes_nothing() {
        let (wks, phone) = pair();
        let good = deflate(b"some payload, some payload, some payload", 0);
        let bad = |name: &'static str| Err::<Vec<u8>, _>(CryptoError::Envelope(name));
        let mut flipped = good.clone();
        flipped[0] ^= 0x06; // the block type becomes one that does not exist
        type Case = (&'static str, u8, Vec<u8>, Result<Vec<u8>, CryptoError>);
        let cases: Vec<Case> = vec![
            ("a marker nobody defined", 2, good.clone(), bad("unsupported compression")),
            ("marker 255", 0xff, good.clone(), bad("unsupported compression")),
            ("a stream with a broken block header", 1, flipped, bad("bad compressed payload")),
            ("a stream cut short", 1, good[..good.len() - 3].to_vec(), bad("bad compressed payload")),
            ("bytes after the end of the stream", 1, [&good[..], &[0u8]].concat(), bad("bad compressed payload")),
            ("no stream at all", 1, Vec::new(), bad("bad compressed payload")),
            ("a stream that decodes to nothing", 1, vec![0x03, 0x00], bad("empty compressed payload")),
            ("a stored block of nothing", 1, vec![0x01, 0x00, 0x00, 0xff, 0xff], bad("empty compressed payload")),
            (
                "one byte over the largest payload",
                1,
                deflate(&vec![0u8; MAX_PAYLOAD + 1], 0),
                bad("compressed payload too large"),
            ),
            (
                "ten megabytes from ten kilobytes",
                1,
                deflate(&vec![0u8; 10_000_000], 0),
                bad("compressed payload too large"),
            ),
            ("exactly the largest payload", 1, deflate(&vec![7u8; MAX_PAYLOAD], 0), Ok(vec![7u8; MAX_PAYLOAD])),
        ];
        for (name, marker, stream, expected) in cases {
            assert!(stream.len() <= MAX_PAYLOAD, "{name}: the stream itself is small");
            let envelope = framed_envelope(&wks, marker, &stream);
            let mut receiver = phone.clone();
            let before = receiver.to_bytes();
            let opened = receiver.open_payload(&envelope);
            assert_eq!(opened, expected, "{name}");
            if opened.is_err() {
                assert_eq!(receiver.to_bytes(), before, "{name}: the session moved");
            }
        }
    }

    #[test]
    fn an_empty_payload_is_not_compressed() {
        assert_eq!(frame_deflated(b"", 0), Err(CryptoError::Envelope("empty compressed payload")));
        // Data that does not compress grows by a few bytes; past the largest
        // payload it is refused and nothing is sealed.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let noise: Vec<u8> = (0..MAX_PAYLOAD)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        assert_eq!(frame_deflated(&noise, 0), Err(CryptoError::TooLarge));
    }
}
