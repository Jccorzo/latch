//! The envelope and blob formats written out a second time, from primitives.
//!
//! `latch-crypto` only produces well-formed envelopes. The vectors also need
//! envelopes that are authentic but wrong inside (bad padding, an unknown
//! compression byte), and those can only be made by hand. Building the good
//! envelopes by hand as well, and comparing them with the library's output,
//! checks that the written specification and the code describe the same
//! bytes.
//!
//! Nothing here is for production use.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Size of one padding block.
pub const PAD_BLOCK: usize = 512;

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Message key for a chain position: `HMAC-SHA-256(chain_key, 0x01)`.
pub fn message_key(chain_key: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(chain_key, &[0x01])
}

/// Chain key for the next position: `HMAC-SHA-256(chain_key, 0x02)`.
pub fn next_chain_key(chain_key: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(chain_key, &[0x02])
}

/// The chain key at position `seq`, starting from the key at position 0.
pub fn chain_key_at(initial: &[u8; 32], seq: u64) -> [u8; 32] {
    let mut key = *initial;
    for _ in 0..seq {
        key = next_chain_key(&key);
    }
    key
}

/// The 31-byte envelope header for version 2, suite 1.
pub fn header(direction: u8, session_id: &[u8; 16], epoch: u32, seq: u64) -> [u8; 31] {
    let mut out = [0u8; 31];
    out[0] = 2;
    out[1] = 1;
    out[2] = direction;
    out[3..19].copy_from_slice(session_id);
    out[19..23].copy_from_slice(&epoch.to_be_bytes());
    out[23..31].copy_from_slice(&seq.to_be_bytes());
    out
}

/// Associated data: the header, then the two identifiers, each with a
/// four-byte big-endian length.
pub fn associated_data(header: &[u8; 31], workstation_id: &str, device_id: &str) -> Vec<u8> {
    let mut out = header.to_vec();
    for id in [workstation_id, device_id] {
        out.extend_from_slice(&(id.len() as u32).to_be_bytes());
        out.extend_from_slice(id.as_bytes());
    }
    out
}

/// Frames a payload: compression byte 0, four-byte length, payload, zero
/// padding to a multiple of 512 bytes.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    let padded = out.len().div_ceil(PAD_BLOCK) * PAD_BLOCK;
    out.resize(padded, 0);
    out
}

/// Frames a DEFLATE stream: compression byte 1, the four-byte length of the
/// stream, the stream, zero padding to a multiple of 512 bytes.
pub fn frame_compressed(stream: &[u8]) -> Vec<u8> {
    let mut out = frame(stream);
    out[0] = 1;
    out
}

/// Seals already-framed plaintext into an envelope. The caller chooses the
/// framed bytes, so this can produce envelopes with deliberately bad framing.
pub fn seal_framed(message_key: &[u8; 32], header: &[u8; 31], nonce: &[u8; 24], aad: &[u8], framed: &[u8]) -> Vec<u8> {
    let body = XChaCha20Poly1305::new(message_key.into())
        .encrypt(&XNonce::from(*nonce), Payload { msg: framed, aad })
        .expect("encryption of an in-memory buffer cannot fail");
    let mut envelope = header.to_vec();
    envelope.extend_from_slice(nonce);
    envelope.extend_from_slice(&body);
    envelope
}

/// Frames the text of a state for the card: its length in two bytes, the
/// text, and zeros up to `len` bytes.
pub fn frame_card(text: &[u8], len: usize) -> Vec<u8> {
    assert!(text.len() + 2 <= len, "the text fits");
    let mut out = (text.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(text);
    out.resize(len, 0);
    out
}

/// HKDF-Expand for 32 bytes of output (RFC 5869): one block, so one HMAC
/// over the label and the byte 1.
fn expand(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    hmac_sha256(prk, &[info, &[1]].concat())
}

/// The chain key of the card's next step.
pub fn next_card_key(chain_key: &[u8; 32]) -> [u8; 32] {
    expand(chain_key, b"latch/v1/card-next")
}

/// The key that seals the states of a step.
pub fn card_seal_key(chain_key: &[u8; 32]) -> [u8; 32] {
    expand(chain_key, b"latch/v1/card-seal")
}

/// Seals a framed state: the version byte, the step, the nonce, the
/// ciphertext and its tag.
pub fn seal_card(key: &[u8; 32], step: u32, nonce: &[u8; 24], aad: &[u8], framed: &[u8]) -> Vec<u8> {
    let body = XChaCha20Poly1305::new(key.into())
        .encrypt(&XNonce::from(*nonce), Payload { msg: framed, aad })
        .expect("encryption of an in-memory buffer cannot fail");
    let mut out = vec![1u8];
    out.extend_from_slice(&step.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&body);
    out
}

/// Associated data of every blob.
pub const BLOB_AAD: &[u8] = b"latch/v0/blob";

/// Encrypts a blob with a chosen key and nonce: the 24-byte nonce, then the
/// XChaCha20-Poly1305 ciphertext and tag.
pub fn seal_blob(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let body = XChaCha20Poly1305::new(key.into())
        .encrypt(&XNonce::from(*nonce), Payload { msg: plaintext, aad: BLOB_AAD })
        .expect("encryption of an in-memory buffer cannot fail");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&body);
    out
}
