//! Vectors for the pairing link and the pairing handshake.

use latch_crypto::keys::{AgreementKeypair, SigningIdentity};
use latch_crypto::pairing::{respond_with_ephemeral, PairingOffer};
use latch_crypto::session::Session;
use latch_proto::decision::{DecisionKind, UserPresence};
use latch_proto::encoding::b64_encode;
use latch_proto::event::RiskLevel;
use latch_proto::pairing::{DeviceDescription, DevicePlatform, PairingLink};
use latch_proto::phone::{workstation_message_signing_input, PhoneMessage, WorkstationMessage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fixtures;
use crate::parts::{crypto_error_name, join, proto_error_name, unhex, unhex_n, Part, Parts};

/// Contents of `vectors/pairing.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Complete pairings.
    pub vectors: Vec<PairingVector>,
    /// Handshake messages the workstation of the first vector MUST refuse.
    pub handshake_rejections: Vec<HandshakeRejection>,
    /// Values the phone of the first vector MUST refuse when they arrive
    /// as the workstation's revealed value: it shows no code and abandons
    /// the pairing.
    pub reveal_rejections: Vec<RevealRejection>,
    /// Unusual links that MUST parse.
    pub link_acceptances: Vec<LinkAcceptance>,
    /// Links that MUST NOT parse.
    pub link_rejections: Vec<LinkRejection>,
}

/// One complete pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// What each side starts with.
    pub inputs: PairingInputs,
    /// What each side must compute.
    pub expected: PairingExpected,
}

/// Inputs of a pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingInputs {
    /// Base URL of the relay.
    pub relay: String,
    /// The slot the relay issued.
    pub slot_id: String,
    /// The workstation's identifier.
    pub workstation_id: String,
    /// The workstation's label.
    pub workstation_label: String,
    /// Optional attribution slug.
    pub referrer: Option<String>,
    /// Site used for the web form of the link.
    pub web_site: String,
    /// Workstation identity: Ed25519 secret key (fake).
    pub workstation_identity_secret_hex: String,
    /// Single-use pairing key: X25519 private key (fake).
    pub pairing_private_hex: String,
    /// Single-use pairing secret, the Noise pre-shared key (fake).
    pub pairing_secret_hex: String,
    /// The random value the workstation commits to in the link and reveals
    /// once it has read the handshake, 32 bytes (fake).
    pub reveal_hex: String,
    /// What the phone says about itself.
    pub device: DeviceDescription,
    /// The phone's long-term X25519 private key (fake).
    pub device_agreement_private_hex: String,
    /// The phone's ephemeral X25519 private key for this handshake (fake).
    /// A real phone generates a new random one for every handshake.
    pub device_ephemeral_private_hex: String,
}

/// Outputs of a pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingExpected {
    /// Ed25519 public key of the workstation identity (link parameter `i`).
    pub workstation_identity_public_hex: String,
    /// X25519 public key of the pairing key (link parameter `k`).
    pub pairing_public_hex: String,
    /// The phone's long-term X25519 public key.
    pub device_agreement_public_hex: String,
    /// The phone's ephemeral X25519 public key.
    pub device_ephemeral_public_hex: String,
    /// The input of the hash that commits to the reveal value, split into
    /// fields.
    pub commitment_parts: Vec<Part>,
    /// The commitment: SHA-256 of those bytes (link parameter `c`).
    pub commitment_hex: String,
    /// The link in its `latch://` form.
    pub app_url: String,
    /// The link in its `https://` form.
    pub web_url: String,
    /// The Noise prologue, split into fields.
    pub prologue_parts: Vec<Part>,
    /// The handshake payload: the device description as JSON text.
    pub handshake_payload: String,
    /// The handshake message, split into its three parts.
    pub handshake_parts: Vec<Part>,
    /// The handshake message.
    pub handshake_hex: String,
    /// The code key: 32 bytes from the handshake's secret output. Each
    /// side holds it until it has the reveal value.
    pub code_key_hex: String,
    /// The input of the hash that gives the code, split into fields: the
    /// code key and the reveal value.
    pub code_parts: Vec<Part>,
    /// The six-digit code both sides show: the first four bytes of the
    /// SHA-256 of those bytes, as a big-endian number, modulo 1000000.
    pub code: String,
    /// The session identifier both sides derive: 16 bytes, not secret, in
    /// the header of every envelope of the session.
    pub session_id_hex: String,
    /// The card key both sides derive, 32 bytes: the chain key of step 0,
    /// from which the keys for the states of the phone's card come, and
    /// nothing else.
    pub card_key_hex: String,
    /// The first envelopes of the new session, in the order they are sealed.
    pub envelopes: Vec<PairingEnvelope>,
}

/// An envelope sealed with a session that pairing produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingEnvelope {
    /// `workstation` or `phone`.
    pub sender: String,
    /// Sequence number in that direction.
    pub seq: u64,
    /// The 24-byte nonce (fixed for the vector).
    pub nonce_hex: String,
    /// The message: JSON text.
    pub message: String,
    /// From the workstation only: the Ed25519 signature of its identity key
    /// (the `i` of the link) over the message's signing input
    /// (`docs/protocol/03-envelope.md`).
    pub signature_hex: Option<String>,
    /// The payload of the envelope: from the workstation, the signature
    /// followed by the message; from the phone, the message.
    pub payload_hex: String,
    /// The envelope.
    pub envelope_hex: String,
}

/// A handshake message that must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The message the workstation receives.
    pub handshake_hex: String,
    /// The error the workstation reports.
    pub expected_error: String,
}

/// A value that is not the one the link committed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The value handed to the phone as the workstation's reveal.
    pub value_hex: String,
    /// The error the phone reports.
    pub expected_error: String,
}

/// The fields of a parsed link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedLink {
    /// Parameter `r`.
    pub relay: String,
    /// Parameter `s`.
    pub slot_id: String,
    /// Parameter `w`.
    pub workstation_id: String,
    /// Parameter `n`.
    pub workstation_label: String,
    /// Parameter `k`, decoded.
    pub pairing_key_hex: String,
    /// Parameter `p`, decoded.
    pub pairing_secret_hex: String,
    /// Parameter `i`, decoded.
    pub identity_key_hex: String,
    /// Parameter `c`, decoded.
    pub commitment_hex: String,
    /// Parameter `ref`.
    pub referrer: Option<String>,
}

impl From<&PairingLink> for ParsedLink {
    fn from(link: &PairingLink) -> Self {
        ParsedLink {
            relay: link.relay.clone(),
            slot_id: link.slot_id.clone(),
            workstation_id: link.workstation_id.clone(),
            workstation_label: link.workstation_label.clone(),
            pairing_key_hex: hex::encode(link.pairing_key),
            pairing_secret_hex: hex::encode(link.pairing_secret()),
            identity_key_hex: hex::encode(link.identity_key),
            commitment_hex: hex::encode(link.commitment),
            referrer: link.referrer.clone(),
        }
    }
}

/// A link that must parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkAcceptance {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The link text.
    pub url: String,
    /// What it parses to.
    pub parsed: ParsedLink,
}

/// A link that must not parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The link text.
    pub url: String,
    /// The error the parser reports.
    pub expected_error: String,
}

/// The Noise prologue, built from the rules in `docs/protocol/01-pairing.md`.
pub fn prologue_parts(link: &PairingLink) -> Parts {
    Parts::new()
        .raw("tag", b"latch/v1/pair\0")
        .field("slot_id", link.slot_id.as_bytes())
        .field("workstation_id", link.workstation_id.as_bytes())
        .field("identity_key", &link.identity_key)
        .field("commitment", &link.commitment)
}

/// The input of the hash that commits to a reveal value.
pub fn commitment_parts(value: &[u8]) -> Parts {
    Parts::new().raw("tag", b"latch/v1/pair-commit\0").field("value", value)
}

/// The input of the hash that gives the six-digit code.
pub fn code_parts(code_key: &[u8], value: &[u8]) -> Parts {
    Parts::new().raw("tag", b"latch/v1/pair-code\0").field("code_key", code_key).field("value", value)
}

/// The six digits from the hash of [`code_parts`], by the rule in the
/// document and without the pairing code of `latch-crypto`.
pub fn code_from_parts(parts: &Parts) -> String {
    let hash = Sha256::digest(parts.bytes());
    format!("{:06}", u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % 1_000_000)
}

/// The card key of a session, out of its stored form.
fn card_key_hex(session: &Session) -> Option<String> {
    let stored: serde_json::Value = serde_json::from_slice(&session.card_key()?.to_bytes()).ok()?;
    latch_proto::encoding::b64_decode(stored["chain"]["key"].as_str()?).ok().map(hex::encode)
}

fn offer(inputs: &PairingInputs) -> Result<PairingOffer, String> {
    let identity = SigningIdentity::from_bytes(&unhex_n(&inputs.workstation_identity_secret_hex)?);
    Ok(PairingOffer::with_secrets(
        &inputs.relay,
        &inputs.slot_id,
        &inputs.workstation_id,
        &inputs.workstation_label,
        identity.public(),
        inputs.referrer.clone(),
        unhex_n(&inputs.pairing_private_hex)?,
        unhex_n(&inputs.pairing_secret_hex)?,
        unhex_n(&inputs.reveal_hex)?,
    ))
}

/// The compressed SEC1 form of an uncompressed P-256 point: `02` or `03`,
/// by the parity of y, then x.
fn compressed(uncompressed: &[u8]) -> Vec<u8> {
    let mut out = vec![0x02 | (uncompressed[64] & 1)];
    out.extend_from_slice(&uncompressed[1..33]);
    out
}

/// The encodings of the eight points of small order on the Ed25519 curve.
/// Number 0 is the identity, 1 has order 2, 2 and 3 have order 4, and 4 to 7
/// have order 8.
pub const WEAK_ED25519_KEYS: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
];

fn weak_auth_key(number: usize) -> Vec<u8> {
    hex::decode(WEAK_ED25519_KEYS[number]).expect("constant is hex")
}

fn base_inputs(referrer: Option<&str>) -> PairingInputs {
    PairingInputs {
        relay: fixtures::RELAY_URL.into(),
        slot_id: fixtures::slot_id(),
        workstation_id: fixtures::workstation_id(),
        workstation_label: fixtures::WORKSTATION_LABEL.into(),
        referrer: referrer.map(str::to_owned),
        web_site: fixtures::WEB_SITE.into(),
        workstation_identity_secret_hex: hex::encode(fixtures::IDENTITY_SECRET),
        pairing_private_hex: hex::encode(fixtures::PAIRING_PRIVATE),
        pairing_secret_hex: hex::encode(fixtures::PAIRING_SECRET),
        reveal_hex: hex::encode(fixtures::PAIRING_REVEAL),
        device: fixtures::device_description(),
        device_agreement_private_hex: hex::encode(fixtures::PHONE_AGREEMENT_PRIVATE),
        device_ephemeral_private_hex: hex::encode(fixtures::PHONE_EPHEMERAL_PRIVATE),
    }
}

/// The messages sealed after the example pairing, in order: who sends, and
/// the JSON text.
pub fn first_messages() -> Vec<(&'static str, String)> {
    let event = fixtures::approval_event(RiskLevel::Medium);
    let decision =
        fixtures::decision_key().sign(fixtures::decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
    let paired = WorkstationMessage::Paired {
        workstation_id: fixtures::workstation_id(),
        workstation_label: fixtures::WORKSTATION_LABEL.into(),
    };
    let stop = fixtures::decision_key().sign_command(super::command::stop());
    vec![
        ("workstation", json(&paired)),
        ("workstation", json(&WorkstationMessage::Event { event: Box::new(event) })),
        ("phone", json(&PhoneMessage::Decision { decision: Box::new(decision) })),
        ("phone", json(&PhoneMessage::Command { command: Box::new(stop) })),
    ]
}

/// Compact JSON text of a message.
fn json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("message serialises")
}

fn pairing_vector(name: &str, description: &str, inputs: PairingInputs, with_envelopes: bool) -> PairingVector {
    let offer = offer(&inputs).expect("fixture inputs are valid");
    let link = offer.link().clone();
    let agreement = AgreementKeypair::from_private(fixtures::PHONE_AGREEMENT_PRIVATE);
    let ephemeral = AgreementKeypair::from_private(fixtures::PHONE_EPHEMERAL_PRIVATE);
    let response = respond_with_ephemeral(&link, &inputs.device, agreement.private(), ephemeral.private())
        .expect("fixture handshake succeeds");
    let accepted = offer.accept(&response.handshake).expect("fixture handshake is accepted");
    // The phone holds the code key until the value arrives.
    let code_key = response.pending_code.to_bytes()[..32].to_vec();
    let code = response.pending_code.reveal(&accepted.reveal).expect("the workstation reveals what it committed to");
    assert_eq!(accepted.code, code);
    let code_parts = code_parts(&code_key, &accepted.reveal);
    assert_eq!(code_from_parts(&code_parts), code);
    let commitment_parts = commitment_parts(&accepted.reveal);
    assert_eq!(Sha256::digest(commitment_parts.bytes()).as_slice(), link.commitment);

    let handshake = &response.handshake;
    let handshake_parts = Parts::new()
        .raw("e: the phone's ephemeral public key, in clear", &handshake[..32])
        .raw("s: the phone's agreement public key, encrypted, with tag", &handshake[32..80])
        .raw("payload: the device description, encrypted, with tag", &handshake[80..]);

    let session_id_hex = hex::encode(accepted.session.session_id());
    let card_key_hex = card_key_hex(&accepted.session).expect("a new session has a card key");
    let mut envelopes = Vec::new();
    if with_envelopes {
        let (mut workstation, mut phone) = (accepted.session, response.session);
        let identity =
            SigningIdentity::from_bytes(&unhex_n(&inputs.workstation_identity_secret_hex).expect("fixture hex"));
        let mut seqs = [0u64; 2];
        for (index, (sender, message)) in first_messages().into_iter().enumerate() {
            let nonce: [u8; 24] = fixtures::counting(0x50 + 0x20 * index as u8);
            let (signature, envelope, seq) = if sender == "workstation" {
                // What the workstation sends is signed by the key in the link.
                let input = workstation_message_signing_input(
                    &link.workstation_id,
                    &inputs.device.device_id,
                    &workstation.session_id(),
                    0,
                    seqs[0],
                    message.as_bytes(),
                );
                let signature = identity.sign(&input);
                let prepared = workstation
                    .prepare_seal_signed_with_nonce(message.as_bytes(), &|bytes| identity.sign(bytes), nonce)
                    .expect("message fits");
                workstation.commit_seal(&prepared).expect("the envelope is the next one");
                (Some(signature), prepared.envelope, &mut seqs[0])
            } else {
                (None, phone.seal_with_nonce(message.as_bytes(), nonce).expect("payload fits"), &mut seqs[1])
            };
            let payload = match &signature {
                Some(signature) => [&signature[..], message.as_bytes()].concat(),
                None => message.clone().into_bytes(),
            };
            envelopes.push(PairingEnvelope {
                sender: sender.into(),
                seq: *seq,
                nonce_hex: hex::encode(nonce),
                message,
                signature_hex: signature.map(hex::encode),
                payload_hex: hex::encode(payload),
                envelope_hex: hex::encode(envelope),
            });
            *seq += 1;
        }
    }

    PairingVector {
        name: name.into(),
        description: description.into(),
        expected: PairingExpected {
            workstation_identity_public_hex: hex::encode(link.identity_key),
            pairing_public_hex: hex::encode(link.pairing_key),
            device_agreement_public_hex: hex::encode(agreement.public),
            device_ephemeral_public_hex: hex::encode(ephemeral.public),
            commitment_parts: commitment_parts.into_vec(),
            commitment_hex: hex::encode(link.commitment),
            app_url: link.to_app_url(),
            web_url: link.to_web_url(&inputs.web_site),
            prologue_parts: prologue_parts(&link).into_vec(),
            handshake_payload: String::from_utf8(serde_json::to_vec(&inputs.device).expect("device serialises"))
                .expect("JSON is UTF-8"),
            handshake_parts: handshake_parts.into_vec(),
            handshake_hex: hex::encode(handshake),
            code_key_hex: hex::encode(&code_key),
            code_parts: code_parts.into_vec(),
            code,
            session_id_hex,
            card_key_hex,
            envelopes,
        },
        inputs,
    }
}

/// Builds the file.
pub fn generate() -> PairingFile {
    let base = base_inputs(None);
    let main = pairing_vector(
        "pairing",
        "A complete pairing, then the first four envelopes of the session: the workstation confirms the pairing, \
         sends an event, and the phone returns a decision and then stops the agent.",
        base.clone(),
        true,
    );
    let with_referrer = pairing_vector(
        "pairing_with_referrer",
        "The same pairing started from an embedding application. The link gains a `ref` parameter. The referrer \
         is not part of the handshake, so the handshake message and the code are unchanged.",
        base_inputs(Some("example-ade")),
        false,
    );

    let mut again = base.clone();
    again.device.replaces_device_id = Some(fixtures::other_device_id());
    let replacing = pairing_vector(
        "pairing_that_replaces_a_device",
        "The phone pairs again with a workstation it was paired with before. It has made new keys, so it has a new \
         device identifier, and it names its earlier identifier in `replaces_device_id`. The workstation removes \
         the earlier device after the user has confirmed this pairing, and only if that device is one it has.",
        again,
        false,
    );

    // Handshake messages the workstation must refuse. Each is a real message
    // from a phone that got one thing wrong.
    let offer = offer(&base).expect("fixture inputs are valid");
    let link = offer.link().clone();
    let respond = |link: &PairingLink, device: &DeviceDescription| {
        respond_with_ephemeral(link, device, &fixtures::PHONE_AGREEMENT_PRIVATE, &fixtures::PHONE_EPHEMERAL_PRIVATE)
            .expect("the phone side always produces a message")
            .handshake
    };
    let good = respond(&link, &base.device);
    let changed_link = |change: &dyn Fn(&mut PairingLink)| {
        let mut other = link.clone();
        change(&mut other);
        respond(&other, &base.device)
    };
    let changed_device = |change: &dyn Fn(&mut DeviceDescription)| {
        let mut other = base.device.clone();
        change(&mut other);
        // Sent as it is: the library's own `respond` refuses to send a
        // description that `accept` refuses.
        latch_crypto::pairing::respond_with_raw_payload(
            &link,
            &serde_json::to_vec(&other).expect("device serialises"),
            &other.device_id,
            &fixtures::PHONE_AGREEMENT_PRIVATE,
            &fixtures::PHONE_EPHEMERAL_PRIVATE,
        )
        .expect("the phone side always produces a message")
        .handshake
    };
    let changed_payload = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut payload = serde_json::to_value(&base.device).expect("device serialises");
        change(&mut payload);
        latch_crypto::pairing::respond_with_raw_payload(
            &link,
            &serde_json::to_vec(&payload).expect("JSON serialises"),
            &base.device.device_id,
            &fixtures::PHONE_AGREEMENT_PRIVATE,
            &fixtures::PHONE_EPHEMERAL_PRIVATE,
        )
        .expect("the phone side always produces a message")
        .handshake
    };
    let flipped = |index: usize| {
        let mut bad = good.clone();
        bad[index] ^= 0x01;
        bad
    };
    let reject = |name: &str, description: &str, handshake: Vec<u8>, expected_error: &str| HandshakeRejection {
        name: name.into(),
        description: description.into(),
        handshake_hex: hex::encode(handshake),
        expected_error: expected_error.into(),
    };
    let handshake_rejections = vec![
        reject(
            "wrong_pairing_secret",
            "The phone used a pairing secret that differs in one bit.",
            changed_link(&|l| {
                let mut secret = *l.pairing_secret();
                secret[0] ^= 1;
                l.set_pairing_secret(secret);
            }),
            "handshake",
        ),
        reject(
            "wrong_pairing_key",
            "The phone used another pairing public key.",
            changed_link(&|l| l.pairing_key = AgreementKeypair::from_private([0x0a; 32]).public),
            "handshake",
        ),
        reject(
            "other_slot",
            "The phone's link named another slot. The slot is in the prologue.",
            changed_link(&|l| l.slot_id = fixtures::id(latch_proto::ids::SLOT_PREFIX, 9)),
            "handshake",
        ),
        reject(
            "other_workstation_id",
            "The phone's link named another workstation. The identifier is in the prologue.",
            changed_link(&|l| l.workstation_id = fixtures::id(latch_proto::ids::WORKSTATION_PREFIX, 9)),
            "handshake",
        ),
        reject(
            "other_identity_key",
            "The phone's link carried another workstation identity key. The key is in the prologue.",
            changed_link(&|l| l.identity_key[0] ^= 1),
            "handshake",
        ),
        reject(
            "other_commitment",
            "The phone's link carried another commitment: that of a value somebody else chose. The commitment is \
             in the prologue, so a link that was changed on its way to the phone gives a handshake the workstation \
             refuses.",
            changed_link(&|l| l.commitment = latch_crypto::pairing::commitment(&[0x0c; 32])),
            "handshake",
        ),
        reject("ephemeral_altered", "One bit of the clear ephemeral key is flipped.", flipped(0), "handshake"),
        reject("static_altered", "One bit of the encrypted static key is flipped.", flipped(40), "handshake"),
        reject("payload_altered", "One bit of the encrypted payload is flipped.", flipped(good.len() - 1), "handshake"),
        reject("truncated", "The last byte is missing.", good[..good.len() - 1].to_vec(), "handshake"),
        reject("empty", "An empty message.", Vec::new(), "handshake"),
        reject(
            "decision_key_wrong_length",
            "The handshake is sound, but the device description's decision key is 33 bytes, not 65.",
            changed_device(&|d| d.decision_key.truncate(33)),
            "device_key: decision_key",
        ),
        reject(
            "decision_key_compressed",
            "The decision key is the right point in its compressed form: 33 bytes that start with 02 or 03. Only \
             the uncompressed form is accepted.",
            changed_device(&|d| d.decision_key = compressed(&d.decision_key)),
            "device_key: decision_key",
        ),
        reject(
            "decision_key_not_on_curve",
            "The decision key is 65 bytes that start with 04, but one bit of the y coordinate is flipped, so the \
             point is not on the P-256 curve.",
            changed_device(&|d| d.decision_key[64] ^= 0x01),
            "device_key: decision_key",
        ),
        reject(
            "decision_key_hybrid_form",
            "The decision key is the right point in the SEC1 hybrid form: 65 bytes that start with 06 or 07. The \
             first byte must be 04.",
            changed_device(&|d| d.decision_key[0] = 0x06 | (d.decision_key[64] & 1)),
            "device_key: decision_key",
        ),
        reject(
            "decision_key_all_zero",
            "The decision key is 65 zero bytes.",
            changed_device(&|d| d.decision_key = vec![0; 65]),
            "device_key: decision_key",
        ),
        reject(
            "decision_key_missing",
            "The device description has no decision_key field. The payload is then not a device description.",
            changed_payload(&|payload| {
                payload.as_object_mut().expect("the description is an object").remove("decision_key");
            }),
            "pairing_payload",
        ),
        reject(
            "decision_key_and_auth_key_both_bad",
            "Two faults. The decision key is checked first.",
            changed_device(&|d| {
                d.decision_key = vec![0; 65];
                d.auth_key = vec![0; 32];
            }),
            "device_key: decision_key",
        ),
        reject(
            "auth_key_wrong_length",
            "The handshake is sound, but the device description's auth key is 31 bytes, not 32.",
            changed_device(&|d| d.auth_key.truncate(31)),
            "device_key: auth_key",
        ),
        reject(
            "auth_key_identity_point",
            "The auth key is the encoding of the identity point of the Ed25519 curve (01 followed by 31 zero \
             bytes). It has order 1.",
            changed_device(&|d| d.auth_key = weak_auth_key(0)),
            "device_key: auth_key",
        ),
        reject(
            "auth_key_order_two",
            "The auth key is the point of order 2.",
            changed_device(&|d| d.auth_key = weak_auth_key(1)),
            "device_key: auth_key",
        ),
        reject(
            "auth_key_order_four",
            "The auth key is 32 zero bytes, a point of order 4.",
            changed_device(&|d| d.auth_key = weak_auth_key(2)),
            "device_key: auth_key",
        ),
        reject(
            "auth_key_order_eight",
            "The auth key is a point of order 8.",
            changed_device(&|d| d.auth_key = weak_auth_key(4)),
            "device_key: auth_key",
        ),
        reject(
            "auth_key_not_a_point",
            "The auth key is 32 bytes that are not the encoding of any point: 02 followed by 31 zero bytes.",
            changed_device(&|d| {
                d.auth_key = vec![0; 32];
                d.auth_key[0] = 2;
            }),
            "device_key: auth_key",
        ),
        reject(
            "device_id_empty",
            "The handshake is sound, but the device identifier is empty.",
            changed_device(&|d| d.device_id.clear()),
            "pairing_payload",
        ),
        reject(
            "device_id_with_slash",
            "The device identifier holds a character outside `A-Z a-z 0-9 _ - .`.",
            changed_device(&|d| d.device_id = "dev_1/../dev_2".into()),
            "pairing_payload",
        ),
        reject(
            "platform_text_not_plain",
            "The platform is one this version does not know, which is allowed, but its text holds a space and a \
             control character. An unknown platform is shown to the user, so it must be an identifier.",
            changed_device(&|d| d.platform = DevicePlatform::Unknown("vision os\u{1b}[2J".into())),
            "pairing_payload",
        ),
        reject(
            "device_id_too_long",
            "The device identifier is 65 characters. The limit is 64.",
            changed_device(&|d| d.device_id = "d".repeat(65)),
            "pairing_payload",
        ),
        reject(
            "device_id_chosen",
            "The handshake is sound and both keys are good, but the device identifier is one the phone chose: a \
             prefix and 26 characters, as other identifiers are generated. It is not the identifier the auth key \
             gives.",
            changed_device(&|d| d.device_id = fixtures::id(latch_proto::ids::DEVICE_PREFIX, 2)),
            "device_id",
        ),
        reject(
            "device_id_of_another_key",
            "The device identifier is the one that another auth key gives.",
            changed_device(&|d| d.device_id = fixtures::other_device_id()),
            "device_id",
        ),
        reject(
            "device_id_upper_case",
            "The device identifier is the right one written in capital letters. The comparison is byte for byte.",
            changed_device(&|d| d.device_id = d.device_id.to_uppercase().replace("DEV_", "dev_")),
            "device_id",
        ),
        reject(
            "device_id_shortened",
            "The device identifier is the right one without its last two characters.",
            changed_device(&|d| {
                d.device_id.truncate(d.device_id.len() - 2);
            }),
            "device_id",
        ),
        reject(
            "replaces_device_id_not_plain",
            "The description names an earlier device to replace, with a character outside `A-Z a-z 0-9 _ - .`.",
            changed_device(&|d| d.replaces_device_id = Some("dev_1/../dev_2".into())),
            "pairing_payload",
        ),
        reject(
            "replaces_device_id_is_its_own",
            "The description says the device replaces itself.",
            changed_device(&|d| d.replaces_device_id = Some(d.device_id.clone())),
            "pairing_payload",
        ),
    ];

    let app_url = main.expected.app_url.clone();
    let parameters = app_url.strip_prefix("latch://pair?").expect("app form").to_owned();
    let parsed = ParsedLink::from(&link);
    let accept = |name: &str, description: &str, url: String, change: &dyn Fn(&mut ParsedLink)| {
        let mut parsed = parsed.clone();
        change(&mut parsed);
        LinkAcceptance { name: name.into(), description: description.into(), url, parsed }
    };
    // The link of the main vector with another relay value, or other identifiers.
    let with_relay = |relay: &str| {
        let mut other = link.clone();
        other.relay = relay.into();
        other.to_app_url()
    };
    let with_ids = |slot: &str, workstation: &str| {
        let mut other = link.clone();
        other.slot_id = slot.into();
        other.workstation_id = workstation.into();
        other.to_app_url()
    };
    let long_id = format!("wks.A-z_0{}", "9".repeat(55));
    assert_eq!(long_id.len(), latch_proto::ids::MAX_ID_LEN);
    let label_encoded = "n=Test+laptop+%26+caf%C3%A9";
    assert!(parameters.contains(label_encoded), "label encoding changed: {parameters}");
    let link_acceptances = vec![
        accept(
            "unknown_parameter",
            "A parameter the parser does not know is ignored.",
            format!("{app_url}&zz=1"),
            &|_| {},
        ),
        accept(
            "repeated_parameter",
            "When a parameter appears twice, the last value is used.",
            format!("{app_url}&n=Second"),
            &|p| p.workstation_label = "Second".into(),
        ),
        accept(
            "no_label",
            "The label is the only optional text parameter. Without it the label is empty.",
            format!("latch://pair?{}", parameters.replace(&format!("{label_encoded}&"), "")),
            &|p| p.workstation_label = String::new(),
        ),
        accept(
            "percent_encoded_space_and_lowercase_hex",
            "A space may be written as %20 instead of +, and percent escapes may use lowercase hex.",
            format!("latch://pair?{}", parameters.replace(label_encoded, "n=Test%20laptop%20%26%20caf%c3%a9")),
            &|_| {},
        ),
        accept(
            "web_form_with_query_and_trailing_slash",
            "The web form may have a trailing slash after /pair and a query before the fragment. Only the \
             fragment is read.",
            format!("{}/pair/?utm=x#{parameters}", fixtures::WEB_SITE),
            &|_| {},
        ),
        accept(
            "http_relay",
            "The relay URL may use http when its host is this machine: 127.0.0.0/8, localhost or [::1]. That is \
             for a relay on a development machine.",
            with_relay("http://127.0.0.1:8787"),
            &|p| p.relay = "http://127.0.0.1:8787".into(),
        ),
        accept(
            "http_relay_localhost",
            "The name localhost counts as this machine, in any letter case.",
            with_relay("http://LocalHost:8787"),
            &|p| p.relay = "http://LocalHost:8787".into(),
        ),
        accept(
            "http_relay_ipv6_loopback",
            "The IPv6 loopback address, in square brackets.",
            with_relay("http://[::1]:8787"),
            &|p| p.relay = "http://[::1]:8787".into(),
        ),
        accept(
            "relay_with_port_and_path",
            "The relay URL may have a port and a path. It is kept as written.",
            with_relay("https://relay.example:8443/latch"),
            &|p| p.relay = "https://relay.example:8443/latch".into(),
        ),
        accept(
            "identifiers_at_the_limits",
            "A slot of one character and a workstation identifier of 64 characters that uses every kind of \
             character an identifier may hold.",
            with_ids("s", &long_id),
            &|p| {
                p.slot_id = "s".into();
                p.workstation_id = long_id.clone();
            },
        ),
    ];

    let key_b64 = b64_encode(&link.pairing_key);
    let reject_link = |name: &str, description: &str, url: String| {
        let error = PairingLink::parse(&url).expect_err("link fixture must be refused");
        LinkRejection {
            name: name.into(),
            description: description.into(),
            url,
            expected_error: proto_error_name(&error),
        }
    };
    let without = |parameter: &str| {
        let kept: Vec<&str> = parameters.split('&').filter(|pair| !pair.starts_with(parameter)).collect();
        format!("latch://pair?{}", kept.join("&"))
    };
    let link_rejections = vec![
        reject_link(
            "version_0",
            "The link version is 0, the format before the commitment. Only 1 is defined, and an older link is \
             not read as if it were a new one.",
            app_url.replace("?v=1&", "?v=0&"),
        ),
        reject_link(
            "version_0_without_commitment",
            "A link exactly as version 0 wrote it: no commitment.",
            without("c=").replace("?v=1&", "?v=0&"),
        ),
        reject_link("version_2", "The link version is 2. Only 1 is defined.", app_url.replace("?v=1&", "?v=2&")),
        reject_link("no_version", "The version parameter is missing.", without("v=")),
        reject_link(
            "no_commitment",
            "The commitment is missing. Without it a phone could not check the value the workstation reveals, so \
             there is no pairing without it.",
            without("c="),
        ),
        reject_link(
            "short_commitment",
            "The commitment is 31 bytes.",
            app_url.replace(
                &format!("c={}", latch_proto::encoding::b64_encode(&link.commitment)),
                &format!("c={}", latch_proto::encoding::b64_encode(&link.commitment[..31])),
            ),
        ),
        reject_link("no_relay", "The relay parameter is missing.", without("r=")),
        reject_link("no_slot", "The slot parameter is missing.", without("s=")),
        reject_link("no_workstation", "The workstation parameter is missing.", without("w=")),
        reject_link("no_pairing_key", "The pairing key is missing.", without("k=")),
        reject_link("no_pairing_secret", "The pairing secret is missing.", without("p=")),
        reject_link("no_identity_key", "The identity key is missing.", without("i=")),
        reject_link(
            "relay_not_http",
            "The relay URL does not start with https:// or http://.",
            with_relay("ftp://relay.example"),
        ),
        reject_link(
            "relay_http_not_loopback",
            "The relay URL uses http and its host is not this machine.",
            with_relay("http://relay.example"),
        ),
        reject_link(
            "relay_http_private_address",
            "An address on a local network is not this machine. Plain http is refused.",
            with_relay("http://192.168.1.20:8787"),
        ),
        reject_link(
            "relay_http_name_that_starts_with_localhost",
            "Only the exact name localhost counts as this machine.",
            with_relay("http://localhost.example:8787"),
        ),
        reject_link(
            "relay_http_short_ipv4",
            "127.1 is a spelling of 127.0.0.1 to some URL libraries and a DNS name to others. An IPv4 address \
             must be four decimal numbers.",
            with_relay("http://127.1:8787"),
        ),
        reject_link(
            "relay_with_user_info",
            "The relay URL has a user name before the host. A reader could take the text before @ for the host.",
            with_relay("https://relay.example@other.example"),
        ),
        reject_link(
            "relay_with_password",
            "The relay URL has a user name and a password.",
            with_relay("https://user:secret@relay.example"),
        ),
        reject_link("relay_with_query", "The relay URL has a query.", with_relay("https://relay.example/?next=x")),
        reject_link("relay_with_fragment", "The relay URL has a fragment.", with_relay("https://relay.example#x")),
        reject_link("relay_without_host", "The relay URL has no host.", with_relay("https://")),
        reject_link("relay_without_host_with_path", "The relay URL has a path and no host.", with_relay("https:///v1")),
        reject_link(
            "relay_bad_port",
            "The relay URL has a port over 65535.",
            with_relay("https://relay.example:99999"),
        ),
        reject_link(
            "relay_host_with_bad_character",
            "The host of the relay URL holds a character a DNS name may not hold.",
            with_relay("https://relay_1.example"),
        ),
        reject_link(
            "relay_host_not_ascii",
            "The host of the relay URL is not ASCII. An international name must be written in its xn-- form.",
            with_relay("https://b\u{fc}cher.example"),
        ),
        reject_link("relay_with_space", "The relay URL holds a space.", with_relay("https://relay.example/a b")),
        reject_link(
            "relay_with_backslash",
            "The relay URL holds a backslash, which some URL libraries read as a slash.",
            with_relay("https://relay.example\\@other.example"),
        ),
        reject_link(
            "relay_scheme_in_upper_case",
            "The scheme of the relay URL must be written in lower case.",
            with_relay("HTTPS://relay.example"),
        ),
        reject_link("empty_relay", "The relay parameter is present and empty.", with_relay("")),
        reject_link(
            "empty_slot",
            "The slot parameter is present and empty.",
            with_ids("", &fixtures::workstation_id()),
        ),
        reject_link(
            "empty_workstation",
            "The workstation parameter is present and empty.",
            with_ids(&fixtures::slot_id(), ""),
        ),
        reject_link(
            "slot_with_slash",
            "The slot holds a slash. A slot is one segment of a URL path on the relay.",
            with_ids("slot/../x", &fixtures::workstation_id()),
        ),
        reject_link(
            "slot_is_dot_dot",
            "The slot is `..`, which a URL library reads as the parent directory.",
            with_ids("..", &fixtures::workstation_id()),
        ),
        reject_link(
            "slot_too_long",
            "The slot is 65 characters. The limit is 64.",
            with_ids(&"s".repeat(65), &fixtures::workstation_id()),
        ),
        reject_link(
            "workstation_with_space",
            "The workstation identifier holds a space.",
            with_ids(&fixtures::slot_id(), "wks 1"),
        ),
        reject_link(
            "workstation_not_ascii",
            "The workstation identifier holds a letter outside ASCII.",
            with_ids(&fixtures::slot_id(), "wks_caf\u{e9}"),
        ),
        reject_link(
            "short_key",
            "The pairing key decodes to 31 bytes.",
            app_url.replace(&key_b64, &b64_encode(&link.pairing_key[..31])),
        ),
        reject_link(
            "key_with_padding",
            "The pairing key is base64url with a padding character. Padding is not accepted.",
            app_url.replace(&key_b64, &format!("{key_b64}%3D")),
        ),
        reject_link(
            "key_in_standard_base64",
            "A key written in the standard base64 alphabet (+ and /) instead of base64url (- and _).",
            app_url.replace(&key_b64, &format!("{}8", "%2F".repeat(42))),
        ),
        reject_link(
            "web_form_over_http",
            "The web form must be https.",
            main.expected.web_url.replace("https://", "http://"),
        ),
        reject_link(
            "web_form_other_path",
            "The path of the web form must end in /pair.",
            main.expected.web_url.replace("/pair#", "/other#"),
        ),
        reject_link(
            "web_form_parameters_in_query",
            "The web form with its parameters in the query, not the fragment.",
            main.expected.web_url.replace("/pair#", "/pair?"),
        ),
        reject_link(
            "web_form_without_host",
            "The web form has no host: the address is https:///pair.",
            format!("https:///pair#{parameters}"),
        ),
        reject_link(
            "web_form_pair_is_the_host",
            "The web form has a host named pair and no /pair path.",
            format!("https://pair#{parameters}"),
        ),
        reject_link(
            "web_form_with_user_info",
            "The web form has a user name before the host.",
            format!("https://latch.example@other.example/pair#{parameters}"),
        ),
        reject_link(
            "app_form_with_fragment",
            "The app form followed by a fragment. Nothing may follow the parameters.",
            format!("{app_url}#x"),
        ),
        reject_link("other_scheme", "Not a pairing link at all.", "https://latch.example/".into()),
    ];

    // Values a phone must not take for the workstation's reveal.
    let reveal = fixtures::PAIRING_REVEAL;
    let reject_reveal = |name: &str, description: &str, value: Vec<u8>| RevealRejection {
        name: name.into(),
        description: description.into(),
        value_hex: hex::encode(value),
        expected_error: "reveal_mismatch".into(),
    };
    let mut one_bit = reveal;
    one_bit[31] ^= 0x01;
    let reveal_rejections = vec![
        reject_reveal(
            "another_value",
            "32 bytes that are not the value the link committed to. A relay that makes up a value, or passes on \
             the value of another pairing, is caught here.",
            vec![0x0c; 32],
        ),
        reject_reveal("one_bit_changed", "The right value with its last bit flipped.", one_bit.to_vec()),
        reject_reveal(
            "the_commitment_itself",
            "The commitment from the link, sent back as if it were the value.",
            link.commitment.to_vec(),
        ),
        reject_reveal("too_short", "The first 31 bytes of the right value.", reveal[..31].to_vec()),
        reject_reveal("too_long", "The right value followed by one zero byte.", [&reveal[..], &[0]].concat()),
        reject_reveal("empty", "No bytes at all.", Vec::new()),
    ];

    PairingFile {
        description: "The pairing link and the pairing handshake (docs/protocol/01-pairing.md).".into(),
        notes: vec![
            "The handshake is Noise_Xpsk1_25519_ChaChaPoly_SHA256, one message from phone to workstation.".into(),
            "With the inputs given, every output is fixed, because the vector also fixes the phone's ephemeral key. \
             A real phone uses a new random ephemeral key each time."
                .into(),
            "The chain keys are not listed. An implementation is correct when it produces the same code, the \
             same session identifier and the same card key, and can open and reproduce the envelopes."
                .into(),
            "The handshake rejections are checked by the workstation of the vector named `pairing`.".into(),
            "For a refused link, expected_error names the reason the reference parser gives. Another parser must \
             refuse the link; it need not use the same words."
                .into(),
            "A handshake rejection with the error `device_key: ...` is a sound handshake whose device description \
             carries a public key that is not usable. `pairing_payload` is a sound handshake whose device \
             description cannot be read or names the device with an invalid identifier."
                .into(),
            "An offer answers one handshake. To check the rejections, build the workstation's offer again from \
             the inputs for each one."
                .into(),
            "The reveal rejections are checked by the phone of the vector named `pairing`, after it has sent its \
             handshake message. A phone takes one value: after a refusal the pairing is over, and it does not \
             try another value."
                .into(),
            "The code key is listed, although a real one is secret until the code is shown, so that the hash that \
             gives the code can be checked on its own."
                .into(),
            "All keys are fake test values.".into(),
        ],
        vectors: vec![main, with_referrer, replacing],
        handshake_rejections,
        reveal_rejections,
        link_acceptances,
        link_rejections,
    }
}

/// Checks every case in the file against the libraries.
pub fn verify(file: &PairingFile) -> Result<(), String> {
    for v in &file.vectors {
        let at = &v.name;
        let offer = offer(&v.inputs)?;
        let link = offer.link();
        let e = &v.expected;
        if hex::encode(link.identity_key) != e.workstation_identity_public_hex
            || hex::encode(link.pairing_key) != e.pairing_public_hex
        {
            return Err(format!("{at}: public keys differ"));
        }
        if link.to_app_url() != e.app_url || link.to_web_url(&v.inputs.web_site) != e.web_url {
            return Err(format!("{at}: link text differs"));
        }
        // The phone only ever has the link as text.
        for url in [&e.app_url, &e.web_url] {
            let parsed = PairingLink::parse(url).map_err(|err| format!("{at}: link does not parse: {err}"))?;
            if parsed != *link {
                return Err(format!("{at}: parsed link differs"));
            }
        }
        let prologue = join(&e.prologue_parts)?;
        if prologue != prologue_parts(link).bytes() {
            return Err(format!("{at}: prologue differs"));
        }
        let reveal = unhex(&v.inputs.reveal_hex)?;
        if join(&e.commitment_parts)? != commitment_parts(&reveal).bytes()
            || hex::encode(link.commitment) != e.commitment_hex
            || hex::encode(Sha256::digest(join(&e.commitment_parts)?)) != e.commitment_hex
        {
            return Err(format!("{at}: commitment differs"));
        }
        if serde_json::to_string(&v.inputs.device).map_err(|err| err.to_string())? != e.handshake_payload {
            return Err(format!("{at}: handshake payload differs"));
        }

        let agreement = AgreementKeypair::from_private(unhex_n(&v.inputs.device_agreement_private_hex)?);
        let ephemeral = AgreementKeypair::from_private(unhex_n(&v.inputs.device_ephemeral_private_hex)?);
        if hex::encode(agreement.public) != e.device_agreement_public_hex
            || hex::encode(ephemeral.public) != e.device_ephemeral_public_hex
        {
            return Err(format!("{at}: device public keys differ"));
        }
        let parsed = PairingLink::parse(&e.app_url).map_err(|err| err.to_string())?;
        let response = respond_with_ephemeral(&parsed, &v.inputs.device, agreement.private(), ephemeral.private())
            .map_err(|err| format!("{at}: phone side failed: {err}"))?;
        let handshake = unhex(&e.handshake_hex)?;
        if response.handshake != handshake || join(&e.handshake_parts)? != handshake {
            return Err(format!("{at}: handshake message differs"));
        }
        let accepted = offer.accept(&handshake).map_err(|err| format!("{at}: workstation refused: {err}"))?;
        if accepted.reveal.as_slice() != reveal {
            return Err(format!("{at}: the workstation reveals another value"));
        }
        let code_key = response.pending_code.to_bytes()[..32].to_vec();
        if hex::encode(&code_key) != e.code_key_hex || join(&e.code_parts)? != code_parts(&code_key, &reveal).bytes() {
            return Err(format!("{at}: code key or code input differs"));
        }
        let phone_code = response
            .pending_code
            .reveal(&accepted.reveal)
            .map_err(|err| format!("{at}: the phone refused the revealed value: {err}"))?;
        if accepted.code != e.code || phone_code != e.code || code_from_parts(&code_parts(&code_key, &reveal)) != e.code
        {
            return Err(format!("{at}: code differs"));
        }
        if hex::encode(accepted.session.session_id()) != e.session_id_hex
            || hex::encode(response.session.session_id()) != e.session_id_hex
        {
            return Err(format!("{at}: session identifier differs"));
        }
        if [&accepted.session, &response.session].map(card_key_hex)
            != [Some(e.card_key_hex.clone()), Some(e.card_key_hex.clone())]
        {
            return Err(format!("{at}: card key differs"));
        }
        if accepted.device != v.inputs.device || accepted.device_agreement_key != agreement.public {
            return Err(format!("{at}: the workstation learned something else about the device"));
        }

        let (mut workstation, mut phone) = (accepted.session, response.session);
        let identity = SigningIdentity::from_bytes(&unhex_n(&v.inputs.workstation_identity_secret_hex)?);
        // The key the phone read from the link it scanned.
        let link_identity_key = PairingLink::parse(&e.app_url).map_err(|err| err.to_string())?.identity_key;
        for envelope in &e.envelopes {
            let (sender, receiver) = match envelope.sender.as_str() {
                "workstation" => (&mut workstation, &mut phone),
                "phone" => (&mut phone, &mut workstation),
                other => return Err(format!("{at}: unknown sender {other}")),
            };
            let from_workstation = envelope.sender == "workstation";
            let nonce = unhex_n(&envelope.nonce_hex)?;
            let sealed = if from_workstation {
                let prepared = sender
                    .prepare_seal_signed_with_nonce(envelope.message.as_bytes(), &|bytes| identity.sign(bytes), nonce)
                    .map_err(|err| err.to_string())?;
                sender.commit_seal(&prepared).map_err(|err| err.to_string())?;
                prepared.envelope
            } else {
                sender.seal_with_nonce(envelope.message.as_bytes(), nonce).map_err(|err| err.to_string())?
            };
            if hex::encode(&sealed) != envelope.envelope_hex {
                return Err(format!("{at}: envelope {} from {} differs", envelope.seq, envelope.sender));
            }
            if hex::encode(receiver.clone().open_payload(&sealed).map_err(|err| err.to_string())?)
                != envelope.payload_hex
            {
                return Err(format!("{at}: the envelope holds another payload"));
            }
            if from_workstation != envelope.signature_hex.is_some() {
                return Err(format!("{at}: a message from the workstation is signed, and no other"));
            }
            // The phone verifies with the key from the link it scanned.
            let opened = if from_workstation {
                receiver.open_signed(&sealed, &link_identity_key)
            } else {
                receiver.open(&sealed)
            }
            .map_err(|err| format!("{at}: peer cannot open: {err}"))?;
            if opened != envelope.message.as_bytes() {
                return Err(format!("{at}: peer opened another message"));
            }
            // The payloads are real messages: they must parse as such.
            let parses = if envelope.sender == "workstation" {
                serde_json::from_slice::<WorkstationMessage>(&opened).is_ok()
            } else {
                serde_json::from_slice::<PhoneMessage>(&opened).is_ok()
            };
            if !parses {
                return Err(format!("{at}: envelope {} from {} is not a message", envelope.seq, envelope.sender));
            }
        }
    }

    let base = file.vectors.first().ok_or("no pairing vector")?;
    for r in &file.handshake_rejections {
        // An offer answers one handshake, so each case gets its own.
        match offer(&base.inputs)?.accept(&unhex(&r.handshake_hex)?) {
            Ok(_) => return Err(format!("{}: accepted, but must be refused", r.name)),
            Err(e) if crypto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!(
                    "{}: refused with {}, expected {}",
                    r.name,
                    crypto_error_name(&e),
                    r.expected_error
                ))
            }
        }
    }
    for r in &file.reveal_rejections {
        // A pending code is used up by one value, so each case gets its own.
        let link = PairingLink::parse(&base.expected.app_url).map_err(|e| e.to_string())?;
        let response = respond_with_ephemeral(
            &link,
            &base.inputs.device,
            &unhex_n(&base.inputs.device_agreement_private_hex)?,
            &unhex_n(&base.inputs.device_ephemeral_private_hex)?,
        )
        .map_err(|e| e.to_string())?;
        match response.pending_code.reveal(&unhex(&r.value_hex)?) {
            Ok(code) => return Err(format!("{}: gave the code {code}, but must be refused", r.name)),
            Err(e) if crypto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!(
                    "{}: refused with {}, expected {}",
                    r.name,
                    crypto_error_name(&e),
                    r.expected_error
                ))
            }
        }
    }
    for a in &file.link_acceptances {
        let parsed = PairingLink::parse(&a.url).map_err(|e| format!("{}: refused: {e}", a.name))?;
        if ParsedLink::from(&parsed) != a.parsed {
            return Err(format!("{}: parsed to other values", a.name));
        }
    }
    for r in &file.link_rejections {
        match PairingLink::parse(&r.url) {
            Ok(_) => return Err(format!("{}: parsed, but must be refused", r.name)),
            Err(e) if proto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!("{}: refused with {}, expected {}", r.name, proto_error_name(&e), r.expected_error))
            }
        }
    }
    Ok(())
}
