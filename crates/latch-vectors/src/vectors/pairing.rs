//! Vectors for the pairing link and the pairing handshake.

use latch_crypto::keys::{AgreementKeypair, SigningIdentity};
use latch_crypto::pairing::{respond_with_ephemeral, PairingOffer};
use latch_proto::decision::{DecisionKind, UserPresence};
use latch_proto::encoding::b64_encode;
use latch_proto::event::RiskLevel;
use latch_proto::pairing::{DeviceDescription, PairingLink};
use latch_proto::phone::{PhoneMessage, WorkstationMessage};
use serde::{Deserialize, Serialize};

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
    /// The six-digit code both sides show.
    pub code: String,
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
    /// The payload: one message as JSON text.
    pub payload: String,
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
            pairing_secret_hex: hex::encode(link.pairing_secret),
            identity_key_hex: hex::encode(link.identity_key),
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
pub fn prologue_parts(slot_id: &str, workstation_id: &str, identity_key: &[u8; 32]) -> Parts {
    Parts::new()
        .raw("tag", b"latch/v0/pair\0")
        .field("slot_id", slot_id.as_bytes())
        .field("workstation_id", workstation_id.as_bytes())
        .field("identity_key", identity_key)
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
    ))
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
    vec![
        ("workstation", json(&paired)),
        ("workstation", json(&WorkstationMessage::Event { event: Box::new(event) })),
        ("phone", json(&PhoneMessage::Decision { decision: Box::new(decision) })),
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
    let response = respond_with_ephemeral(&link, &inputs.device, &agreement.private, &ephemeral.private)
        .expect("fixture handshake succeeds");
    let accepted = offer.accept(&response.handshake).expect("fixture handshake is accepted");
    assert_eq!(accepted.code, response.code);

    let handshake = &response.handshake;
    let handshake_parts = Parts::new()
        .raw("e: the phone's ephemeral public key, in clear", &handshake[..32])
        .raw("s: the phone's agreement public key, encrypted, with tag", &handshake[32..80])
        .raw("payload: the device description, encrypted, with tag", &handshake[80..]);

    let mut envelopes = Vec::new();
    if with_envelopes {
        let (mut workstation, mut phone) = (accepted.session, response.session);
        let mut seqs = [0u64; 2];
        for (index, (sender, payload)) in first_messages().into_iter().enumerate() {
            let nonce: [u8; 24] = fixtures::counting(0x50 + 0x20 * index as u8);
            let (session, seq) =
                if sender == "workstation" { (&mut workstation, &mut seqs[0]) } else { (&mut phone, &mut seqs[1]) };
            let envelope = session.seal_with_nonce(payload.as_bytes(), nonce).expect("payload fits");
            envelopes.push(PairingEnvelope {
                sender: sender.into(),
                seq: *seq,
                nonce_hex: hex::encode(nonce),
                payload,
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
            app_url: link.to_app_url(),
            web_url: link.to_web_url(&inputs.web_site),
            prologue_parts: prologue_parts(&link.slot_id, &link.workstation_id, &link.identity_key).into_vec(),
            handshake_payload: String::from_utf8(serde_json::to_vec(&inputs.device).expect("device serialises"))
                .expect("JSON is UTF-8"),
            handshake_parts: handshake_parts.into_vec(),
            handshake_hex: hex::encode(handshake),
            code: response.code,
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
        "A complete pairing, then the first three envelopes of the session: the workstation confirms the pairing, \
         sends an event, and the phone returns a decision.",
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
        respond(&link, &other)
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
            changed_link(&|l| l.pairing_secret[0] ^= 1),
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
        reject("ephemeral_altered", "One bit of the clear ephemeral key is flipped.", flipped(0), "handshake"),
        reject("static_altered", "One bit of the encrypted static key is flipped.", flipped(40), "handshake"),
        reject("payload_altered", "One bit of the encrypted payload is flipped.", flipped(good.len() - 1), "handshake"),
        reject("truncated", "The last byte is missing.", good[..good.len() - 1].to_vec(), "handshake"),
        reject("empty", "An empty message.", Vec::new(), "handshake"),
        reject(
            "decision_key_wrong_length",
            "The handshake is sound, but the device description's decision key is 33 bytes, not 65.",
            changed_device(&|d| d.decision_key.truncate(33)),
            "pairing_payload",
        ),
        reject(
            "auth_key_wrong_length",
            "The handshake is sound, but the device description's auth key is 31 bytes, not 32.",
            changed_device(&|d| d.auth_key.truncate(31)),
            "pairing_payload",
        ),
        reject(
            "device_id_empty",
            "The handshake is sound, but the device identifier is empty.",
            changed_device(&|d| d.device_id.clear()),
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
            "The relay URL may use http, for a relay on a development machine.",
            format!(
                "latch://pair?{}",
                parameters.replace("r=https%3A%2F%2Frelay.example", "r=http%3A%2F%2F127.0.0.1%3A8787")
            ),
            &|p| p.relay = "http://127.0.0.1:8787".into(),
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
        reject_link("version_1", "The link version is 1. Only 0 is defined.", app_url.replace("?v=0&", "?v=1&")),
        reject_link("no_version", "The version parameter is missing.", without("v=")),
        reject_link("no_relay", "The relay parameter is missing.", without("r=")),
        reject_link("no_slot", "The slot parameter is missing.", without("s=")),
        reject_link("no_workstation", "The workstation parameter is missing.", without("w=")),
        reject_link("no_pairing_key", "The pairing key is missing.", without("k=")),
        reject_link("no_pairing_secret", "The pairing secret is missing.", without("p=")),
        reject_link("no_identity_key", "The identity key is missing.", without("i=")),
        reject_link(
            "relay_not_http",
            "The relay URL does not start with https:// or http://.",
            app_url.replace("r=https%3A%2F%2F", "r=ftp%3A%2F%2F"),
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
        reject_link("other_scheme", "Not a pairing link at all.", "https://latch.example/".into()),
    ];

    PairingFile {
        description: "The pairing link and the pairing handshake (docs/protocol/01-pairing.md).".into(),
        notes: vec![
            "The handshake is Noise_Xpsk1_25519_ChaChaPoly_SHA256, one message from phone to workstation.".into(),
            "With the inputs given, every output is fixed, because the vector also fixes the phone's ephemeral key. \
             A real phone uses a new random ephemeral key each time."
                .into(),
            "The chain keys are not listed. An implementation is correct when it produces the same code and can \
             open and reproduce the envelopes."
                .into(),
            "The handshake rejections are checked by the workstation of the vector named `pairing`.".into(),
            "For a refused link, expected_error names the reason the reference parser gives. Another parser must \
             refuse the link; it need not use the same words."
                .into(),
            "All keys are fake test values.".into(),
        ],
        vectors: vec![main, with_referrer],
        handshake_rejections,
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
        if prologue != prologue_parts(&link.slot_id, &link.workstation_id, &link.identity_key).bytes() {
            return Err(format!("{at}: prologue differs"));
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
        let response = respond_with_ephemeral(&parsed, &v.inputs.device, &agreement.private, &ephemeral.private)
            .map_err(|err| format!("{at}: phone side failed: {err}"))?;
        let handshake = unhex(&e.handshake_hex)?;
        if response.handshake != handshake || join(&e.handshake_parts)? != handshake {
            return Err(format!("{at}: handshake message differs"));
        }
        let accepted = offer.accept(&handshake).map_err(|err| format!("{at}: workstation refused: {err}"))?;
        if accepted.code != e.code || response.code != e.code {
            return Err(format!("{at}: code differs"));
        }
        if accepted.device != v.inputs.device || accepted.device_agreement_key != agreement.public {
            return Err(format!("{at}: the workstation learned something else about the device"));
        }

        let (mut workstation, mut phone) = (accepted.session, response.session);
        for envelope in &e.envelopes {
            let (sender, receiver) = match envelope.sender.as_str() {
                "workstation" => (&mut workstation, &mut phone),
                "phone" => (&mut phone, &mut workstation),
                other => return Err(format!("{at}: unknown sender {other}")),
            };
            let sealed = sender
                .seal_with_nonce(envelope.payload.as_bytes(), unhex_n(&envelope.nonce_hex)?)
                .map_err(|err| err.to_string())?;
            if hex::encode(&sealed) != envelope.envelope_hex {
                return Err(format!("{at}: envelope {} from {} differs", envelope.seq, envelope.sender));
            }
            let opened = receiver.open(&sealed).map_err(|err| format!("{at}: peer cannot open: {err}"))?;
            if opened != envelope.payload.as_bytes() {
                return Err(format!("{at}: peer opened another payload"));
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
    let offer = offer(&base.inputs)?;
    for r in &file.handshake_rejections {
        match offer.accept(&unhex(&r.handshake_hex)?) {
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
