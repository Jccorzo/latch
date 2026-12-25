//! The specification, implemented a second time from primitives.
//!
//! `docs/protocol/01-pairing.md` describes the pairing handshake step by
//! step. This file follows that text, using only X25519, ChaCha20-Poly1305,
//! SHA-256, HMAC and HKDF, and does not call `snow` or the pairing code in
//! `latch-crypto`. It then compares its results with the committed vectors.
//! If the written description and the code ever disagree, these tests fail.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use latch_crypto::session::Role;
use latch_vectors::parts::{join, unhex, unhex_n};
use latch_vectors::vectors::envelope;
use latch_vectors::{docs_dir, Vectors};
use sha2::{Digest, Sha256};

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// The Noise `SymmetricState` for ChaChaPoly and SHA-256.
struct Symmetric {
    h: [u8; 32],
    ck: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl Symmetric {
    fn new(protocol_name: &str) -> Self {
        // The name is longer than 32 bytes, so h is its hash.
        assert!(protocol_name.len() > 32);
        let h: [u8; 32] = Sha256::digest(protocol_name.as_bytes()).into();
        Symmetric { h, ck: h, k: None, n: 0 }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    /// Noise HKDF: up to three outputs from the chaining key and input.
    fn hkdf(&self, input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let temp = hmac(&self.ck, input);
        let out1 = hmac(&temp, &[0x01]);
        let out2 = hmac(&temp, &[out1.as_slice(), &[0x02]].concat());
        let out3 = hmac(&temp, &[out2.as_slice(), &[0x03]].concat());
        (out1, out2, out3)
    }

    fn mix_key(&mut self, input: &[u8]) {
        let (ck, k, _) = self.hkdf(input);
        self.ck = ck;
        self.k = Some(k);
        self.n = 0;
    }

    fn mix_key_and_hash(&mut self, input: &[u8]) {
        let (ck, temp_h, k) = self.hkdf(input);
        self.ck = ck;
        self.mix_hash(&temp_h);
        self.k = Some(k);
        self.n = 0;
    }

    fn nonce(&self) -> Nonce {
        // Four zero bytes, then the counter as eight little-endian bytes.
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.n.to_le_bytes());
        Nonce::from(nonce)
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let key = self.k.expect("a key is set before anything is encrypted in this pattern");
        let out = ChaCha20Poly1305::new((&key).into())
            .encrypt(&self.nonce(), Payload { msg: plaintext, aad: &self.h })
            .expect("encryption cannot fail");
        self.n += 1;
        self.mix_hash(&out);
        out
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let key = self.k.expect("a key is set before anything is decrypted in this pattern");
        let out = ChaCha20Poly1305::new((&key).into())
            .decrypt(&self.nonce(), Payload { msg: ciphertext, aad: &self.h })
            .ok()?;
        self.n += 1;
        self.mix_hash(ciphertext);
        Some(out)
    }

    /// The two raw keys of the Noise `Split()` step.
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let (k1, k2, _) = self.hkdf(&[]);
        (k1, k2)
    }
}

struct Keys {
    phone_to_workstation: [u8; 32],
    workstation_to_phone: [u8; 32],
    code_key: [u8; 32],
    session_id: [u8; 16],
    card_key: [u8; 32],
}

/// The six-digit code, as section "The six-digit code" states it: a hash of
/// a label, the code key and the value the workstation revealed.
fn code(code_key: &[u8; 32], revealed: &[u8]) -> String {
    let mut input = b"latch/v1/pair-code\0".to_vec();
    for field in [&code_key[..], revealed] {
        input.extend_from_slice(&(field.len() as u32).to_be_bytes());
        input.extend_from_slice(field);
    }
    let hash = Sha256::digest(&input);
    format!("{:06}", u32::from_be_bytes(hash[..4].try_into().unwrap()) % 1_000_000)
}

/// The commitment a link carries for a value.
fn commitment(value: &[u8]) -> Vec<u8> {
    let mut input = b"latch/v1/pair-commit\0".to_vec();
    input.extend_from_slice(&(value.len() as u32).to_be_bytes());
    input.extend_from_slice(value);
    Sha256::digest(&input).to_vec()
}

/// Key derivation after the handshake, as section "Key derivation" states it.
fn derive(state: &Symmetric) -> Keys {
    let (k1, k2) = state.split();
    let ikm = [k1, k2].concat();
    let hkdf = Hkdf::<Sha256>::new(Some(&state.h), &ikm);
    let mut chains = [0u8; 64];
    hkdf.expand(b"latch/v0/session", &mut chains).unwrap();
    let mut code_key = [0u8; 32];
    hkdf.expand(b"latch/v1/sas", &mut code_key).unwrap();
    let mut session_id = [0u8; 16];
    hkdf.expand(b"latch/v1/session-id", &mut session_id).unwrap();
    let mut card_key = [0u8; 32];
    hkdf.expand(b"latch/v1/card-key", &mut card_key).unwrap();
    Keys {
        session_id,
        phone_to_workstation: chains[..32].try_into().unwrap(),
        workstation_to_phone: chains[32..].try_into().unwrap(),
        code_key,
        card_key,
    }
}

fn dh(private: [u8; 32], public: [u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(private, public)
}

const PROTOCOL_NAME: &str = "Noise_Xpsk1_25519_ChaChaPoly_SHA256";

#[test]
fn phone_side_of_the_handshake_matches_the_vector() {
    let file = Vectors::load(&docs_dir()).unwrap().pairing;
    let v = &file.vectors[0];
    let prologue = join(&v.expected.prologue_parts).unwrap();
    let pairing_public: [u8; 32] = unhex_n(&v.expected.pairing_public_hex).unwrap();
    let psk: [u8; 32] = unhex_n(&v.inputs.pairing_secret_hex).unwrap();
    let s_private: [u8; 32] = unhex_n(&v.inputs.device_agreement_private_hex).unwrap();
    let e_private: [u8; 32] = unhex_n(&v.inputs.device_ephemeral_private_hex).unwrap();
    let s_public: [u8; 32] = unhex_n(&v.expected.device_agreement_public_hex).unwrap();
    let e_public: [u8; 32] = unhex_n(&v.expected.device_ephemeral_public_hex).unwrap();

    let mut state = Symmetric::new(PROTOCOL_NAME);
    state.mix_hash(&prologue);
    state.mix_hash(&pairing_public); // pre-message: the responder's static key
    let mut message = Vec::new();
    // e
    message.extend_from_slice(&e_public);
    state.mix_hash(&e_public);
    state.mix_key(&e_public); // because the pattern has a psk modifier
                              // es
    state.mix_key(&dh(e_private, pairing_public));
    // s
    message.extend(state.encrypt_and_hash(&s_public));
    // ss
    state.mix_key(&dh(s_private, pairing_public));
    // psk
    state.mix_key_and_hash(&psk);
    // payload
    message.extend(state.encrypt_and_hash(v.expected.handshake_payload.as_bytes()));

    assert_eq!(hex::encode(&message), v.expected.handshake_hex, "handshake message");
    let keys = derive(&state);
    // The phone has a code key and no code. The link it scanned commits to
    // the value the workstation will reveal: parameter `c` of the link is
    // the hash of that value.
    assert_eq!(hex::encode(keys.code_key), v.expected.code_key_hex, "code key");
    let revealed = unhex(&v.inputs.reveal_hex).unwrap();
    let in_link = format!("&c={}", latch_proto::encoding::b64_encode(&commitment(&revealed)));
    assert!(v.expected.app_url.contains(&in_link), "the link carries the commitment");
    assert_eq!(hex::encode(commitment(&revealed)), v.expected.commitment_hex);
    assert_eq!(code(&keys.code_key, &revealed), v.expected.code, "six-digit code");
    // Every value the phone must refuse fails that one comparison.
    assert!(file.reveal_rejections.len() >= 6);
    for refused in &file.reveal_rejections {
        let value = unhex(&refused.value_hex).unwrap();
        assert_ne!(hex::encode(commitment(&value)), v.expected.commitment_hex, "{}", refused.name);
        assert_eq!(refused.expected_error, "reveal_mismatch");
    }
    assert_eq!(hex::encode(keys.session_id), v.expected.session_id_hex, "session identifier");
    assert_eq!(hex::encode(keys.card_key), v.expected.card_key_hex, "card key");

    // The derived chain keys must be the ones the library's sessions use:
    // sessions built from them open and reproduce the vector's envelopes.
    let mut workstation = envelope::session(
        Role::Workstation,
        &v.inputs.workstation_id,
        &v.inputs.device.device_id,
        &keys.session_id,
        &keys.workstation_to_phone,
        &keys.phone_to_workstation,
    );
    let mut phone = envelope::session(
        Role::Phone,
        &v.inputs.workstation_id,
        &v.inputs.device.device_id,
        &keys.session_id,
        &keys.workstation_to_phone,
        &keys.phone_to_workstation,
    );
    assert!(!v.expected.envelopes.is_empty());
    // What the workstation sends is signed by the identity key in the link.
    let identity_key: [u8; 32] = {
        let link = latch_proto::pairing::PairingLink::parse(&v.expected.app_url).unwrap();
        link.identity_key
    };
    let mut signed = 0;
    for published in &v.expected.envelopes {
        let from_workstation = published.sender == "workstation";
        let (sender, receiver) =
            if from_workstation { (&mut workstation, &mut phone) } else { (&mut phone, &mut workstation) };
        let payload = unhex(&published.payload_hex).unwrap();
        if from_workstation {
            let input = message_signing_input(
                &v.inputs.workstation_id,
                &v.inputs.device.device_id,
                &keys.session_id,
                0,
                published.seq,
                published.message.as_bytes(),
            );
            let key = ed25519_dalek::VerifyingKey::from_bytes(&identity_key).unwrap();
            let signature: [u8; 64] = unhex_n(published.signature_hex.as_ref().unwrap()).unwrap();
            key.verify_strict(&input, &ed25519_dalek::Signature::from_bytes(&signature)).unwrap();
            assert_eq!(payload, [&signature[..], published.message.as_bytes()].concat());
            signed += 1;
        } else {
            assert_eq!(published.signature_hex, None);
            assert_eq!(payload, published.message.as_bytes());
        }
        // The envelope around that payload.
        let sealed = sender.seal_with_nonce(&payload, unhex_n(&published.nonce_hex).unwrap()).unwrap();
        assert_eq!(
            hex::encode(&sealed),
            published.envelope_hex,
            "envelope {} from {}",
            published.seq,
            published.sender
        );
        assert_eq!(receiver.open_payload(&unhex(&published.envelope_hex).unwrap()).unwrap(), payload);
    }
    assert_eq!(signed, 2);
}

#[test]
fn workstation_side_of_the_handshake_matches_the_vector() {
    let file = Vectors::load(&docs_dir()).unwrap().pairing;
    let v = &file.vectors[0];
    let prologue = join(&v.expected.prologue_parts).unwrap();
    let pairing_private: [u8; 32] = unhex_n(&v.inputs.pairing_private_hex).unwrap();
    let pairing_public: [u8; 32] = unhex_n(&v.expected.pairing_public_hex).unwrap();
    let psk: [u8; 32] = unhex_n(&v.inputs.pairing_secret_hex).unwrap();
    let message = unhex(&v.expected.handshake_hex).unwrap();

    let mut state = Symmetric::new(PROTOCOL_NAME);
    state.mix_hash(&prologue);
    state.mix_hash(&pairing_public);
    // e
    let e_public: [u8; 32] = message[..32].try_into().unwrap();
    state.mix_hash(&e_public);
    state.mix_key(&e_public);
    // es
    state.mix_key(&dh(pairing_private, e_public));
    // s
    let s_public: [u8; 32] = state.decrypt_and_hash(&message[32..80]).expect("static key decrypts").try_into().unwrap();
    assert_eq!(hex::encode(s_public), v.expected.device_agreement_public_hex);
    // ss
    state.mix_key(&dh(pairing_private, s_public));
    // psk
    state.mix_key_and_hash(&psk);
    // payload
    let payload = state.decrypt_and_hash(&message[80..]).expect("payload decrypts");
    assert_eq!(String::from_utf8(payload).unwrap(), v.expected.handshake_payload);
    let revealed = unhex(&v.inputs.reveal_hex).unwrap();
    assert_eq!(code(&derive(&state).code_key, &revealed), v.expected.code);

    // A wrong pre-shared key must fail at the payload, not before: the
    // static key is encrypted before the psk is mixed in.
    let mut state = Symmetric::new(PROTOCOL_NAME);
    state.mix_hash(&prologue);
    state.mix_hash(&pairing_public);
    state.mix_hash(&e_public);
    state.mix_key(&e_public);
    state.mix_key(&dh(pairing_private, e_public));
    let s_public: [u8; 32] = state.decrypt_and_hash(&message[32..80]).unwrap().try_into().unwrap();
    state.mix_key(&dh(pairing_private, s_public));
    state.mix_key_and_hash(&[0u8; 32]);
    assert!(state.decrypt_and_hash(&message[80..]).is_none());
}

#[test]
fn the_referrer_does_not_change_the_handshake() {
    let file = Vectors::load(&docs_dir()).unwrap().pairing;
    let (plain, referred) = (&file.vectors[0], &file.vectors[1]);
    assert!(plain.inputs.referrer.is_none() && referred.inputs.referrer.is_some());
    assert_ne!(plain.expected.app_url, referred.expected.app_url);
    assert_eq!(plain.expected.handshake_hex, referred.expected.handshake_hex);
    assert_eq!(plain.expected.code, referred.expected.code);
}

#[test]
fn identifiers_have_the_documented_layout() {
    // 02-relay.md, "Identifiers": a prefix, then 26 Crockford base32
    // characters holding 48 bits of Unix milliseconds and 80 random bits.
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let before = latch_proto::ids::unix_ms();
    let id = latch_proto::ids::new_id(latch_proto::ids::EVENT_PREFIX);
    let after = latch_proto::ids::unix_ms();
    let tail = id.strip_prefix("evt_").expect("prefix");
    assert_eq!(tail.len(), 26);
    let mut value: u128 = 0;
    for (index, byte) in tail.bytes().enumerate() {
        let digit = ALPHABET.iter().position(|a| *a == byte).expect("Crockford base32 character");
        if index == 0 {
            // 26 characters hold 130 bits; the top two are always zero.
            assert!(digit < 8, "the first character is at most 7");
        }
        value = (value << 5) | digit as u128;
    }
    let timestamp = (value >> 80) as u64;
    assert!((before..=after).contains(&timestamp), "{timestamp} is not between {before} and {after}");
}

#[test]
fn device_identifiers_follow_from_the_auth_key() {
    // 00-conventions.md, "Device identifiers": `dev_` and the first 20
    // bytes, in lowercase hex, of SHA-256 over the label, a zero byte, the
    // four-byte length 32 and the key.
    let file = Vectors::load(&docs_dir()).unwrap();
    assert!(file.identifiers.device_ids.len() >= 2);
    for case in &file.identifiers.device_ids {
        let auth_key: [u8; 32] = unhex_n(&case.auth_key_hex).unwrap();
        let mut input = b"latch/v1/device-id\0".to_vec();
        input.extend_from_slice(&[0, 0, 0, 32]);
        input.extend_from_slice(&auth_key);
        let hash = Sha256::digest(&input);
        let id: String = "dev_"
            .chars()
            .chain(hash[..20].iter().flat_map(|b| format!("{b:02x}").chars().collect::<Vec<_>>()))
            .collect();
        assert_eq!(id, case.device_id);
        assert_eq!(id.len(), 44);
    }
    // The phone of the pairing vector is the first case, and its
    // description carries that identifier.
    let pairing = &file.pairing.vectors[0];
    assert_eq!(pairing.inputs.device.device_id, file.identifiers.device_ids[0].device_id);
    assert_eq!(hex::encode(&pairing.inputs.device.auth_key), file.identifiers.device_ids[0].auth_key_hex);
}

#[test]
fn ed25519_public_keys_follow_rfc_8032() {
    // The vectors' Ed25519 keys come from `latch-crypto`. Derive the same
    // public keys with the primitive directly.
    let file = Vectors::load(&docs_dir()).unwrap();
    let hello = &file.relay_hello.vectors[0];
    let secret: [u8; 32] = unhex_n(&hello.identity_secret_hex).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&secret);
    assert_eq!(hex::encode(key.verifying_key().to_bytes()), hello.identity_public_hex);
    use ed25519_dalek::Signer;
    let signature = key.sign(&unhex(&hello.signing_input_hex).unwrap());
    assert_eq!(hex::encode(signature.to_bytes()), hello.signature_hex);
}

#[test]
fn the_websocket_address_names_the_workstation_as_documented() {
    // 02-relay.md, "The WebSocket address": the query is split at `&`, a
    // name from its value at the first `=`; exactly one pair is named
    // `workstation_id`, and its value, as written, is an identifier.
    fn named(path_and_query: &str) -> Option<&str> {
        let (path, query) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
        assert_eq!(path, "/v1/ws");
        let values: Vec<&str> = query
            .split('&')
            .filter_map(|pair| match pair.split_once('=') {
                Some(("workstation_id", value)) => Some(value),
                None if pair == "workstation_id" => Some(""),
                _ => None,
            })
            .collect();
        let [id] = values[..] else { return None };
        let identifier = (1..=64).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            && id != "."
            && id != "..";
        identifier.then_some(id)
    }
    let file = Vectors::load(&docs_dir()).unwrap().relay_hello;
    for address in &file.websocket_addresses {
        assert_eq!(named(&address.path_and_query), Some(address.workstation_id.as_str()), "{}", address.path_and_query);
    }
    for refused in &file.websocket_address_rejections {
        assert_eq!(named(&refused.text), None, "{}", refused.text);
    }
    for mismatch in &file.websocket_hello_mismatches {
        let address = named(&mismatch.path_and_query).expect("the address of a mismatch is sound");
        assert_ne!(address, mismatch.hello_workstation_id);
        assert_eq!((mismatch.expected_error_code.as_str(), mismatch.expected_close_code), ("bad_request", 4001));
    }
    // The login of the file is opened at the address of its workstation,
    // and the address is nowhere in what is signed.
    let login = &file.vectors[0];
    assert_eq!(login.websocket_path_and_query, format!("/v1/ws?workstation_id={}", login.workstation_id));
    assert_eq!(named(&login.websocket_path_and_query), Some(login.workstation_id.as_str()));
    let signed = unhex(&login.signing_input_hex).unwrap();
    assert!(!signed.windows(6).any(|w| w == b"/v1/ws"));
}

/// 03-envelope.md, "Messages from the workstation are signed": the label,
/// the two identifiers with their lengths, the 16-byte session identifier,
/// the epoch, the sequence number, and the message with its length.
fn message_signing_input(
    workstation_id: &str,
    device_id: &str,
    session_id: &[u8; 16],
    epoch: u32,
    seq: u64,
    message: &[u8],
) -> Vec<u8> {
    let mut input = b"latch/v1/workstation-message\0".to_vec();
    for field in [workstation_id.as_bytes(), device_id.as_bytes()] {
        input.extend_from_slice(&(field.len() as u32).to_be_bytes());
        input.extend_from_slice(field);
    }
    input.extend_from_slice(session_id);
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(&seq.to_be_bytes());
    input.extend_from_slice(&(message.len() as u32).to_be_bytes());
    input.extend_from_slice(message);
    input
}

#[test]
fn messages_from_the_workstation_are_signed_as_documented() {
    let file = Vectors::load(&docs_dir()).unwrap().envelope;
    let signed = &file.signed_messages;
    let session_id: [u8; 16] = unhex_n(&file.session_id_hex).unwrap();
    let public: [u8; 32] = unhex_n(&signed.identity_public_hex).unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&public).unwrap();
    // What a phone does with a payload it took out of an envelope with
    // this sequence number, with the primitive alone.
    let verifies = |seq: u64, payload: &[u8]| -> Option<Vec<u8>> {
        if payload.len() < 64 {
            return None;
        }
        let (signature, message) = payload.split_at(64);
        let input = message_signing_input(&file.workstation_id, &file.device_id, &session_id, 0, seq, message);
        let signature = ed25519_dalek::Signature::from_bytes(signature.try_into().unwrap());
        key.verify_strict(&input, &signature).ok().map(|()| message.to_vec())
    };
    // The payload inside an envelope, opened with the envelope layer alone.
    let payload_of = |envelope_hex: &str, opened_before: &[&str]| {
        let mut phone = envelope::session(
            Role::Phone,
            &file.workstation_id,
            &file.device_id,
            &session_id,
            &unhex_n(&file.workstation_to_phone_chain_key_hex).unwrap(),
            &unhex_n(&file.phone_to_workstation_chain_key_hex).unwrap(),
        );
        for earlier in opened_before {
            phone.open_payload(&unhex(earlier).unwrap()).unwrap();
        }
        phone.open_payload(&unhex(envelope_hex).unwrap()).unwrap()
    };

    assert!(signed.messages.len() >= 4);
    let mut earlier: Vec<&str> = Vec::new();
    for m in &signed.messages {
        let input =
            message_signing_input(&file.workstation_id, &file.device_id, &session_id, 0, m.seq, m.message.as_bytes());
        assert_eq!(hex::encode(&input), m.signing_input_hex, "{}", m.name);
        assert_eq!(join(&m.signing_input_parts).unwrap(), input, "{}", m.name);
        let payload = payload_of(&m.envelope_hex, &earlier);
        assert_eq!(hex::encode(&payload), m.payload_hex, "{}", m.name);
        assert_eq!(hex::encode(&payload[..64]), m.signature_hex, "{}", m.name);
        assert_eq!(verifies(m.seq, &payload).as_deref(), Some(m.message.as_bytes()), "{}", m.name);
        // The same payload at any other position does not verify.
        assert_eq!(verifies(m.seq + 1, &payload), None, "{}", m.name);
        earlier.push(&m.envelope_hex);
    }
    // Every type of message is signed, the one this version does not know
    // included.
    let types: Vec<String> = signed
        .messages
        .iter()
        .map(|m| serde_json::from_str::<serde_json::Value>(&m.message).unwrap()["type"].as_str().unwrap().to_owned())
        .collect();
    for wanted in ["paired", "event", "decision_result", "future_message"] {
        assert!(types.iter().any(|t| t == wanted), "no signed message of type {wanted}");
    }

    assert!(signed.rejections.len() >= 12);
    for r in &signed.rejections {
        let payload = payload_of(&r.envelope_hex, &[]);
        assert_eq!(hex::encode(&payload), r.payload_hex, "{}", r.name);
        assert_eq!(verifies(0, &payload), None, "{}", r.name);
        assert_eq!(r.expected_error, "message_signature", "{}", r.name);
    }
}

#[test]
fn a_session_broken_notice_is_signed_as_documented() {
    // 03-envelope.md, "A session that is broken": the label, the two
    // identifiers with their lengths, one byte for the sender, the 16-byte
    // session identifier and the time, signed with Ed25519.
    let file = Vectors::load(&docs_dir()).unwrap().notice;
    assert_eq!(file.vectors.len(), 2);
    for v in &file.vectors {
        let n = &v.notice;
        let (secret, public, sender) = match v.receiver.as_str() {
            "phone" => (&file.identity_secret_hex, &file.identity_public_hex, 1u8),
            _ => (&file.auth_secret_hex, &file.auth_public_hex, 2u8),
        };
        let mut input = b"latch/v1/session-broken\0".to_vec();
        for id in [&n.workstation_id, &n.device_id] {
            input.extend_from_slice(&(id.len() as u32).to_be_bytes());
            input.extend_from_slice(id.as_bytes());
        }
        input.push(sender);
        input.extend_from_slice(&n.session_id);
        input.extend_from_slice(&n.sent_at_unix_ms.to_be_bytes());
        assert_eq!(hex::encode(&input), v.signing_input_hex, "{}", v.name);

        use ed25519_dalek::Signer;
        let key = ed25519_dalek::SigningKey::from_bytes(&unhex_n(secret).unwrap());
        assert_eq!(hex::encode(key.verifying_key().to_bytes()), *public);
        assert_eq!(hex::encode(key.sign(&input).to_bytes()), v.signature_hex, "{}", v.name);
        assert_eq!(n.signature, key.sign(&input).to_bytes());
    }
}

#[test]
fn the_envelope_header_carries_the_session_identifier() {
    // 03-envelope.md, "Envelope layout": version 2, suite 1, direction,
    // 16 bytes of session identifier, epoch, sequence number.
    let file = Vectors::load(&docs_dir()).unwrap().envelope;
    let id = unhex(&file.session_id_hex).unwrap();
    assert_eq!(id.len(), 16);
    for v in &file.seal {
        let envelope = unhex(&v.envelope_hex).unwrap();
        assert_eq!(envelope[0], 2, "version");
        assert_eq!(envelope[1], 1, "suite");
        assert_eq!(envelope[2], u8::from(v.sender == "phone"), "direction");
        assert_eq!(&envelope[3..19], &id[..], "session identifier");
        assert_eq!(&envelope[19..23], &[0, 0, 0, 0], "epoch");
        assert_eq!(&envelope[23..31], &v.seq.to_be_bytes(), "sequence number");
        assert_eq!(hex::encode(&envelope[31..55]), v.nonce_hex, "nonce");
        assert_eq!(envelope.len(), 31 + 24 + v.framed_len + 16);
    }
}

/// A length-prefixed field, or the four bytes that stand for an absent one.
/// The rule for a browser's push endpoint, written from
/// `docs/protocol/05-phone-api.md` with string operations only.
fn endpoint_is_valid(endpoint: &str) -> bool {
    let plain = |b: u8| (0x21..=0x7e).contains(&b) && !b"\"<>\\^`{|}".contains(&b);
    if endpoint.len() > 2048 || !endpoint.bytes().all(plain) {
        return false;
    }
    let Some(rest) = endpoint.strip_prefix("https://") else { return false };
    if rest.contains('#') {
        return false;
    }
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let number = |label: &&str| {
        let label = label.to_ascii_lowercase();
        label.bytes().all(|b| b.is_ascii_digit())
            || label.strip_prefix("0x").is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    // Two labels or more, each a DNS label: this leaves out a port, a user
    // name, an IPv6 address and a single name. A last label that is a
    // number leaves out an IPv4 address in any spelling.
    labels.len() >= 2 && host.len() <= 253 && labels.iter().all(label_ok) && !labels.last().is_some_and(number)
}

/// Base64url without padding, decoded by hand. `None` for anything else.
fn b64url(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let mut bits = 0u32;
        for &c in chunk {
            bits = bits << 6 | value(c)?;
        }
        match chunk.len() {
            4 => out.extend_from_slice(&bits.to_be_bytes()[1..]),
            // The bits that do not fill a byte must be zero.
            3 if bits & 0b11 == 0 => out.extend_from_slice(&(bits >> 2).to_be_bytes()[2..]),
            2 if bits & 0b1111 == 0 => out.push((bits >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

/// A push registration read as the specification's table says, from the
/// JSON alone: `service` names the form, the form's members are the only
/// known members allowed, and each has the form the table gives. A
/// browser's four are all there. `live_activity_token`, which an earlier
/// version had, belongs to no service.
fn registration_is_valid(json: &str) -> bool {
    let Ok(serde_json::Value::Object(object)) = serde_json::from_str::<serde_json::Value>(json) else { return false };
    let known = [
        "token",
        "app_id",
        "live_activity",
        "live_activity_token",
        "environment",
        "endpoint",
        "p256dh",
        "auth",
        "key_id",
    ];
    let present: Vec<&str> =
        known.into_iter().filter(|name| object.get(*name).is_some_and(|value| !value.is_null())).collect();
    let text = |name: &str| object.get(name).and_then(|value| value.as_str());
    let allowed: &[&str] = match text("service") {
        Some("apns") => &["token", "app_id", "live_activity", "environment"],
        Some("fcm") => &["token", "app_id", "live_activity"],
        Some("web_push") => &["endpoint", "p256dh", "auth", "key_id"],
        Some("none") => &[],
        _ => return false,
    };
    if !present.iter().all(|name| allowed.contains(name)) {
        return false;
    }
    let token = |value: &serde_json::Value| {
        value.as_str().is_some_and(|t| (1..=4096).contains(&t.len()) && t.bytes().all(|b| (0x21..=0x7e).contains(&b)))
    };
    let word = |value: &serde_json::Value, longest: usize, other: &str| {
        value.as_str().is_some_and(|t| {
            (1..=longest).contains(&t.len()) && t.chars().all(|c| c.is_ascii_alphanumeric() || other.contains(c))
        })
    };
    // An identifier, as 00-conventions.md has it.
    let id = |value: &serde_json::Value| word(value, 64, "._-") && !matches!(value.as_str(), Some("." | ".."));
    let given = |name: &str| object.get(name).filter(|value| !value.is_null());
    if !given("token").is_none_or(token) || !given("app_id").is_none_or(|v| word(v, 155, "._-")) {
        return false;
    }
    if let Some(activities) = given("live_activity") {
        // An Android app draws the card itself: it has no tokens for it.
        let listed = activities["updates"].as_array().is_some_and(|updates| !updates.is_empty());
        if text("service") == Some("fcm") && (listed || !activities["start_token"].is_null()) {
            return false;
        }
        let start = activities.get("start_token").filter(|value| !value.is_null());
        let updates = match activities.get("updates") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(updates)) => updates.clone(),
            Some(_) => return false,
        };
        let names: std::collections::BTreeSet<String> = updates.iter().map(|u| u["activity_id"].to_string()).collect();
        let sound = |u: &serde_json::Value| id(&u["activity_id"]) && token(&u["token"]);
        if !start.is_none_or(token) || updates.len() > 8 || names.len() < updates.len() || !updates.iter().all(sound) {
            return false;
        }
    }
    if text("service") != Some("web_push") {
        return true;
    }
    let bytes = |name: &str| text(name).and_then(b64url);
    text("endpoint").is_some_and(endpoint_is_valid)
        && bytes("p256dh").is_some_and(|key| key.len() == 65 && key[0] == 4)
        && bytes("auth").is_some_and(|secret| secret.len() == 16)
        && given("key_id").is_some_and(id)
}

#[test]
fn push_registrations_follow_the_documented_forms_and_order() {
    let file = Vectors::load(&docs_dir()).unwrap().push;
    for case in &file.registrations {
        assert!(registration_is_valid(&case.json), "{}", case.name);
    }
    for rejection in &file.rejections {
        assert!(!registration_is_valid(&rejection.json), "{}", rejection.name);
    }
    for endpoint in &file.endpoints {
        assert!(endpoint_is_valid(endpoint), "{endpoint}");
    }
    for refused in &file.endpoint_rejections {
        assert!(!endpoint_is_valid(&refused.text), "{:?}", refused.text);
    }
    // The order rule: a greater timestamp replaces; the same timestamp with
    // the same registration is the same request again; anything else is
    // stale.
    for case in &file.order {
        let value = |json: &str| serde_json::from_str::<serde_json::Value>(json).unwrap();
        let held = case.held.as_deref().map(value);
        let expected = if case.timestamp_unix_ms > case.held_timestamp_unix_ms {
            "newer"
        } else if case.timestamp_unix_ms == case.held_timestamp_unix_ms && held == Some(value(&case.registration)) {
            "same"
        } else {
            "stale"
        };
        assert_eq!(case.expected, expected, "{}", case.description);
    }
}

fn opt_field(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        Some(bytes) => {
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        None => out.extend_from_slice(&[0xff; 4]),
    }
}

#[test]
fn the_action_digest_covers_the_text_of_the_arguments() {
    // 07-events.md, "The action digest", from the committed JSON alone: the
    // action is read as plain JSON, and `args` is the content of a string.
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(docs_dir().join("vectors/action-digest.json")).unwrap()).unwrap();
    let cases = raw["actions"].as_array().unwrap();
    assert!(cases.len() >= 12);
    let mut with_args = 0;
    for case in cases {
        let action: serde_json::Value = serde_json::from_str(case["action_json"].as_str().unwrap()).unwrap();
        let text = |name: &str| action[name].as_str().map(str::as_bytes);
        // The arguments are never a JSON value in the action.
        assert!(action["args"].is_string() || action["args"].is_null() || action.get("args").is_none());
        with_args += usize::from(action["args"].is_string());
        let mut input = b"latch/v1/action\0".to_vec();
        opt_field(&mut input, Some(text("tool").unwrap()));
        opt_field(&mut input, text("command"));
        opt_field(&mut input, text("args"));
        opt_field(&mut input, text("cwd"));
        assert_eq!(hex::encode(&input), case["digest_input_hex"].as_str().unwrap(), "{}", case["name"]);
        assert_eq!(hex::encode(Sha256::digest(&input)), case["sha256_hex"].as_str().unwrap(), "{}", case["name"]);
    }
    assert!(with_args >= 9);
}

#[test]
fn a_decision_is_signed_over_the_text_of_its_edited_arguments() {
    // 04-decisions.md, "The signing input", from the committed JSON alone.
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(docs_dir().join("vectors/decision.json")).unwrap()).unwrap();
    let public = unhex(raw["decision_public_sec1_hex"].as_str().unwrap()).unwrap();
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&public).unwrap();
    let decode = |text: &str| latch_proto::encoding::b64_decode(text).unwrap();
    let mut edits = 0;
    let mut commented = 0;
    let mut granted = 0;
    for case in raw["vectors"].as_array().unwrap() {
        let d = &case["signed"];
        let text = |name: &str| d[name].as_str().map(str::as_bytes);
        let hash = |name: &str| d[name].as_str().map(|hex| unhex(hex).unwrap());
        // A grant as bytes: the form it is signed in, and compared in.
        let encode = |g: &serde_json::Value| {
            let mut bytes = Vec::new();
            opt_field(&mut bytes, g["pattern"].as_str().map(str::as_bytes));
            bytes.extend_from_slice(&(g["ttl_seconds"].as_u64().unwrap() as u32).to_be_bytes());
            bytes.push(match g["scope"].as_str().unwrap() {
                "session" => 0,
                "repository" => 1,
                "worktree" => 2,
                other => panic!("scope {other}"),
            });
            bytes
        };
        let grant = d.get("pattern_grant").filter(|g| !g.is_null()).map(encode);
        // An accepted grant is one of the first eight the event suggests,
        // byte for byte.
        if let Some(grant) = &grant {
            let event = &raw["events"][case["event"].as_str().unwrap()];
            let suggested: Vec<Vec<u8>> =
                event["suggested_grants"].as_array().unwrap().iter().take(8).map(encode).collect();
            assert!(suggested.contains(grant), "{}: the grant is not a suggestion", case["name"]);
            granted += 1;
        }
        let mut input = b"latch/v1/decision\0".to_vec();
        opt_field(&mut input, Some(text("event_id").unwrap()));
        opt_field(&mut input, Some(text("workstation_id").unwrap()));
        opt_field(&mut input, Some(text("device_id").unwrap()));
        opt_field(&mut input, Some(text("decision").unwrap()));
        opt_field(&mut input, text("steer_text"));
        opt_field(&mut input, grant.as_deref());
        // The content of the string, as it is: not parsed, not rewritten.
        assert!(d.get("edited_args").is_none_or(|e| e.is_string() || e.is_null()));
        opt_field(&mut input, text("edited_args"));
        edits += usize::from(d["edited_args"].is_string());
        // Line comments: absent when there are none; else their number,
        // then path, side, line and text of each.
        let comments = d.get("comments").and_then(|c| c.as_array()).filter(|c| !c.is_empty()).map(|list| {
            let mut bytes = (list.len() as u32).to_be_bytes().to_vec();
            for c in list {
                opt_field(&mut bytes, Some(c["path"].as_str().unwrap().as_bytes()));
                bytes.push(match c["side"].as_str().unwrap() {
                    "old" => 0,
                    "new" => 1,
                    other => panic!("side {other}"),
                });
                bytes.extend_from_slice(&(c["line"].as_u64().unwrap() as u32).to_be_bytes());
                opt_field(&mut bytes, Some(c["text"].as_str().unwrap().as_bytes()));
            }
            bytes
        });
        commented += usize::from(comments.is_some());
        opt_field(&mut input, comments.as_deref());
        opt_field(&mut input, hash("action_sha256").as_deref());
        opt_field(&mut input, hash("pre_image_tree_sha256").as_deref());
        input.extend_from_slice(&d["decided_at_unix_ms"].as_u64().unwrap().to_be_bytes());
        opt_field(&mut input, Some(&decode(d["nonce"].as_str().unwrap())));
        opt_field(&mut input, Some(text("user_presence").unwrap()));
        assert_eq!(hex::encode(&input), case["signing_input_hex"].as_str().unwrap(), "{}", case["name"]);

        use p256::ecdsa::signature::Verifier;
        let signature =
            p256::ecdsa::DerSignature::from_bytes(&decode(d["signature"]["sig"].as_str().unwrap())).unwrap();
        key.verify(&input, &signature).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
    assert!(edits >= 4, "too few decisions with edited arguments");
    assert!(commented >= 4, "too few decisions with comments");
    assert!(granted >= 6, "too few decisions with a grant");

    // The text the agent is given, from the rules in 04-decisions.md.
    for case in raw["agent_text"].as_array().unwrap() {
        let mut text = case["steer_text"].as_str().unwrap().to_owned();
        let comments = case["comments"].as_array().unwrap();
        if !comments.is_empty() {
            text.push_str(
                "\n\nComments on lines of the diff (\"old\" is the file before the change, \"new\" is the file after it):",
            );
        }
        for c in comments {
            text.push_str(&format!(
                "\n\n{}:{} ({})",
                c["path"].as_str().unwrap(),
                c["line"],
                c["side"].as_str().unwrap()
            ));
            for line in c["text"].as_str().unwrap().split('\n') {
                text.push_str("\n    ");
                text.push_str(line.strip_suffix('\r').unwrap_or(line));
            }
        }
        assert_eq!(text, case["text"].as_str().unwrap(), "{}", case["name"]);
    }
    assert!(raw["agent_text"].as_array().unwrap().len() >= 3);
}

#[test]
fn a_command_is_signed_as_documented() {
    // 04-decisions.md, "Stopping an agent at any time", from the committed
    // JSON alone.
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(docs_dir().join("vectors/command.json")).unwrap()).unwrap();
    let public = unhex(raw["decision_public_sec1_hex"].as_str().unwrap()).unwrap();
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&public).unwrap();
    let decode = |text: &str| latch_proto::encoding::b64_decode(text).unwrap();
    let cases = raw["vectors"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for case in cases {
        let c = &case["signed"];
        let mut input = b"latch/v1/command\0".to_vec();
        for name in ["command_id", "workstation_id", "device_id", "command", "harness", "session_id"] {
            opt_field(&mut input, Some(c[name].as_str().unwrap().as_bytes()));
        }
        for name in ["issued_at_unix_ms", "expires_at_unix_ms"] {
            input.extend_from_slice(&c[name].as_u64().unwrap().to_be_bytes());
        }
        opt_field(&mut input, Some(&decode(c["nonce"].as_str().unwrap())));
        opt_field(&mut input, Some(c["user_presence"].as_str().unwrap().as_bytes()));
        assert_eq!(hex::encode(&input), case["signing_input_hex"].as_str().unwrap(), "{}", case["name"]);
        let signature =
            p256::ecdsa::DerSignature::from_bytes(&decode(c["signature"]["sig"].as_str().unwrap())).unwrap();
        p256::ecdsa::signature::Verifier::verify(&key, &input, &signature).unwrap();
    }
}

/// The sealed states and the questions of `card.json`, read as plain JSON.
fn card_file() -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(docs_dir().join("vectors/card.json")).unwrap()).unwrap()
}

#[test]
fn a_state_of_the_card_opens_as_documented() {
    // 03-envelope.md, "The sealed state of the card": the associated data, the
    // two lengths, the cipher and the framing, from the text alone.
    let file = card_file();
    let text = |name: &str| file[name].as_str().unwrap();
    let expand = |chain: &[u8; 32], label: &[u8]| -> [u8; 32] {
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::from_prk(chain).unwrap().expand(label, &mut out).unwrap();
        out
    };
    let after = |chain: [u8; 32], steps: u32| (0..steps).fold(chain, |key, _| expand(&key, b"latch/v1/card-next"));
    // The chain, from its first key alone.
    let first: [u8; 32] = unhex_n(file["steps"][0]["chain_key_hex"].as_str().unwrap()).unwrap();
    for keys in file["steps"].as_array().unwrap() {
        let chain = after(first, keys["step"].as_u64().unwrap() as u32);
        assert_eq!(keys["chain_key_hex"].as_str().unwrap(), hex::encode(chain));
        assert_eq!(keys["seal_key_hex"].as_str().unwrap(), hex::encode(expand(&chain, b"latch/v1/card-seal")));
    }
    let held_step = file["held_step"].as_u64().unwrap() as u32;
    let held = after(first, held_step);

    let open = |sealed: &[u8]| -> Option<(u32, serde_json::Value)> {
        if ![1197, 301].contains(&sealed.len()) || sealed[0] != 1 {
            return None;
        }
        let step = u32::from_be_bytes(sealed[1..5].try_into().unwrap());
        let ahead = step.checked_sub(held_step).filter(|ahead| *ahead <= 4096)?;
        let key = expand(&after(held, ahead), b"latch/v1/card-seal");
        let mut aad = b"latch/v1/card\0\x01".to_vec();
        aad.extend(&sealed[1..5]);
        aad.extend(unhex(text("session_id_hex")).unwrap());
        opt_field(&mut aad, Some(text("workstation_id").as_bytes()));
        opt_field(&mut aad, Some(text("device_id").as_bytes()));
        let nonce: [u8; 24] = sealed[5..29].try_into().unwrap();
        let payload = Payload { msg: &sealed[29..], aad: &aad };
        let framed = XChaCha20Poly1305::new(&key.into()).decrypt(&nonce.into(), payload).ok()?;
        let len = usize::from(u16::from_be_bytes([framed[0], framed[1]]));
        let (text, zeros) = framed[2..].split_at_checked(len)?;
        if zeros.iter().any(|byte| *byte != 0) {
            return None;
        }
        let state: serde_json::Value = serde_json::from_slice(text).ok()?;
        state["said_at_unix_ms"].is_u64().then_some((step, state))
    };
    let sealed_bytes = |case: &serde_json::Value| unhex(case["sealed_hex"].as_str().unwrap()).unwrap();
    for case in file["sealed"].as_array().unwrap() {
        let wanted: serde_json::Value = serde_json::from_str(case["text"].as_str().unwrap()).unwrap();
        let step = case["step"].as_u64().unwrap() as u32;
        assert_eq!(open(&sealed_bytes(case)), Some((step, wanted)), "{}", case["name"]);
    }
    for case in file["rejections"].as_array().unwrap() {
        assert_eq!(open(&sealed_bytes(case)), None, "{}", case["name"]);
    }
}

#[test]
fn a_question_that_is_whole_is_all_the_digest_covers() {
    // 05-phone-api.md, "The question": `tool`, `command`, `args` and `cwd` of
    // a `whole` question are what `action_sha256` is over, so whoever reads
    // them on a card has read all that a yes lets run.
    let file = card_file();
    let digest = |question: &serde_json::Value| {
        let member = |name: &str| question[name].as_str().map(str::as_bytes);
        let mut input = b"latch/v1/action\0".to_vec();
        opt_field(&mut input, Some(member("tool").unwrap_or_default()));
        for name in ["command", "args", "cwd"] {
            opt_field(&mut input, member(name));
        }
        hex::encode(Sha256::digest(&input))
    };
    let mut whole = 0;
    for case in file["questions"].as_array().unwrap() {
        let state: serde_json::Value = serde_json::from_str(case["full_text"].as_str().unwrap()).unwrap();
        let question = &state["question"];
        let event: serde_json::Value = serde_json::from_str(case["event"].as_str().unwrap()).unwrap();
        // What a decision has to name is always the event's own.
        assert_eq!(question["event_id"], event["event_id"], "{}", case["name"]);
        assert_eq!(question["action_sha256"], event["integrity"]["action_sha256"], "{}", case["name"]);
        let covers = question["action_sha256"].as_str() == Some(&*digest(question));
        assert_eq!(covers, question["text"] == "whole", "{}", case["name"]);
        whole += usize::from(covers);
    }
    assert_eq!(whole, 1);

    // "Answering from the card": a phone computes the digest from what it
    // shows. In a false question that is not the digest beside it, and the
    // question is not there for an answer.
    let false_questions = file["false_questions"].as_array().unwrap();
    assert_eq!(false_questions.len(), 7);
    for case in false_questions {
        let [text, reads_as] = ["text", "reads_as"]
            .map(|name| serde_json::from_str::<serde_json::Value>(case[name].as_str().unwrap()).unwrap());
        let question = &text["question"];
        assert_eq!(question["text"], "whole", "{}", case["name"]);
        let is_an_action = question["tool"].is_string();
        assert!(!is_an_action || question["action_sha256"].as_str() != Some(&*digest(question)), "{}", case["name"]);
        assert_eq!(reads_as["question"], "not_here", "{}", case["name"]);
    }
}
