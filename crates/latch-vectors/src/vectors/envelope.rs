//! Vectors for envelopes and the ratchet.

use latch_crypto::session::{Role, Session};
use serde::{Deserialize, Serialize};

use crate::fixtures;
use crate::manual;
use crate::parts::{crypto_error_name, join, unhex, unhex_n, Part, Parts};

/// Contents of `vectors/envelope.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Workstation identifier of the session.
    pub workstation_id: String,
    /// Device identifier of the session.
    pub device_id: String,
    /// The session's identifier, 16 bytes (a chosen value: a real one comes
    /// from the pairing handshake).
    pub session_id_hex: String,
    /// Chain key at position 0, workstation to phone (fake).
    pub workstation_to_phone_chain_key_hex: String,
    /// Chain key at position 0, phone to workstation (fake).
    pub phone_to_workstation_chain_key_hex: String,
    /// Envelopes sealed in order, with every intermediate value.
    pub seal: Vec<SealVector>,
    /// Envelopes delivered in a given order to one receiver.
    pub sequences: Vec<Sequence>,
    /// Envelopes that MUST be refused, each delivered to a fresh receiver.
    pub rejections: Vec<EnvelopeRejection>,
}

/// One sealed envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// `workstation` or `phone`.
    pub sender: String,
    /// Sequence number.
    pub seq: u64,
    /// The sender's chain key before sealing.
    pub chain_key_hex: String,
    /// `HMAC-SHA-256(chain_key, 0x01)`.
    pub message_key_hex: String,
    /// `HMAC-SHA-256(chain_key, 0x02)`: the chain key after sealing.
    pub next_chain_key_hex: String,
    /// The 24-byte nonce.
    pub nonce_hex: String,
    /// The payload.
    pub payload_hex: String,
    /// The payload as text, when it is text.
    pub payload_text: Option<String>,
    /// The 31 header bytes, split into fields.
    pub header_parts: Vec<Part>,
    /// The associated data, split into fields.
    pub associated_data_parts: Vec<Part>,
    /// Length of the framed plaintext, a multiple of 512.
    pub framed_len: usize,
    /// The framed plaintext without its zero padding: compression byte,
    /// length, payload.
    pub framed_unpadded_hex: String,
    /// The whole envelope.
    pub envelope_hex: String,
}

/// A delivery order and what each step must do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sequence {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// `workstation` or `phone`. The receiver starts from the chain keys at
    /// position 0.
    pub receiver: String,
    /// Envelopes in the order they arrive.
    pub steps: Vec<Step>,
}

/// One delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// What this step shows.
    pub note: String,
    /// The sequence number in the envelope header.
    pub seq: u64,
    /// The envelope.
    pub envelope_hex: String,
    /// The payload `open` returns, or null when it must fail.
    pub payload_hex: Option<String>,
    /// The error `open` returns, or null when it must succeed.
    pub expected_error: Option<String>,
    /// The receiver's next expected sequence number after this step.
    pub recv_next_seq_after: u64,
    /// Sequence numbers whose keys the receiver holds after this step, as
    /// inclusive ranges.
    pub skipped_after: Vec<[u64; 2]>,
    /// The receiver's floor after this step: every skipped number below it
    /// has had its key discarded, and a late envelope below it is refused
    /// with `too_old`.
    pub recv_floor_after: u64,
}

/// One envelope that must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// `workstation` or `phone`.
    pub receiver: String,
    /// The workstation identifier the receiver's session holds.
    pub receiver_workstation_id: String,
    /// The device identifier the receiver's session holds.
    pub receiver_device_id: String,
    /// The session identifier the receiver's session holds.
    pub receiver_session_id_hex: String,
    /// Envelopes the receiver opens successfully first.
    pub opened_first_hex: Vec<String>,
    /// The envelope that must be refused.
    pub envelope_hex: String,
    /// The error `open` returns. The receiver's state MUST be unchanged.
    pub expected_error: String,
    /// Whether the receiver answers this refusal with a "session broken"
    /// notice (subject to the limit of one in ten minutes).
    pub calls_for_notice: bool,
    /// An envelope that MUST still open after the refusal.
    pub then_opens: Option<ThenOpens>,
}

/// An envelope and its payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThenOpens {
    /// The envelope.
    pub envelope_hex: String,
    /// The payload it holds.
    pub payload_hex: String,
}

fn role(name: &str) -> Result<Role, String> {
    match name {
        "workstation" => Ok(Role::Workstation),
        "phone" => Ok(Role::Phone),
        other => Err(format!("unknown role {other}")),
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Workstation => "workstation",
        Role::Phone => "phone",
    }
}

fn direction(sender: Role) -> u8 {
    match sender {
        Role::Workstation => 0,
        Role::Phone => 1,
    }
}

/// Builds a session at position 0 from an identifier and two chain keys.
pub fn session(
    role: Role,
    workstation_id: &str,
    device_id: &str,
    session_id: &[u8; 16],
    workstation_to_phone: &[u8; 32],
    phone_to_workstation: &[u8; 32],
) -> Session {
    Session::from_chain_keys(role, workstation_id, device_id, *session_id, *workstation_to_phone, *phone_to_workstation)
}

/// The receiving half of a session's stored state: the next expected
/// sequence number, the sequence numbers with a kept key, and the floor.
pub fn receive_state(session: &Session) -> (u64, Vec<[u64; 2]>, u64) {
    let state: serde_json::Value = serde_json::from_slice(&session.to_bytes()).expect("state is JSON");
    let next = state["recv"]["next_seq"].as_u64().expect("recv.next_seq");
    let floor = state["recv_floor"].as_u64().expect("recv_floor");
    let mut kept: Vec<u64> = state["skipped"]
        .as_object()
        .expect("skipped is an object")
        .keys()
        .map(|k| k.parse().expect("skipped keys are numbers"))
        .collect();
    kept.sort_unstable();
    let mut ranges: Vec<[u64; 2]> = Vec::new();
    for seq in kept {
        match ranges.last_mut() {
            Some(last) if last[1] + 1 == seq => last[1] = seq,
            _ => ranges.push([seq, seq]),
        }
    }
    (next, ranges, floor)
}

/// Nonce used for message `seq` from `sender` in this file: sixteen bytes of
/// `0x30` (workstation) or `0x31` (phone), then the sequence number.
pub fn nonce_for(sender: Role, seq: u64) -> [u8; 24] {
    let mut nonce = [0x30 + direction(sender); 24];
    nonce[16..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Payload of message `seq` from `sender` in this file.
pub fn payload_for(sender: Role, seq: u64) -> Vec<u8> {
    match (sender, seq) {
        (Role::Workstation, 0) => br#"{"type":"example","text":"first message"}"#.to_vec(),
        (Role::Workstation, 1) => Vec::new(),
        (Role::Workstation, 2) => vec![b'a'; 507],
        (Role::Workstation, 3) => vec![b'b'; 508],
        (Role::Phone, 0) => br#"{"type":"example","text":"first reply"}"#.to_vec(),
        (Role::Phone, 1) => "caf\u{e9}".as_bytes().to_vec(),
        (_, n) => format!("message {n}").into_bytes(),
    }
}

/// The envelopes `sender` produces for sequence numbers `0..count`, made with
/// the library.
fn stream(sender: Role, count: u64) -> Vec<Vec<u8>> {
    let mut session = session(
        sender,
        &fixtures::workstation_id(),
        &fixtures::device_id(),
        &fixtures::SESSION_ID,
        &fixtures::CHAIN_WORKSTATION_TO_PHONE,
        &fixtures::CHAIN_PHONE_TO_WORKSTATION,
    );
    (0..count)
        .map(|seq| session.seal_with_nonce(&payload_for(sender, seq), nonce_for(sender, seq)).expect("payload fits"))
        .collect()
}

/// The envelope for message `seq` from the workstation, built by hand from
/// the chain key at an earlier position. The library can only reach a
/// sequence number by sealing every message before it.
fn far_envelope(from: &([u8; 32], u64), seq: u64) -> Vec<u8> {
    let chain_key = manual::chain_key_at(&from.0, seq - from.1);
    let header = manual::header(direction(Role::Workstation), &fixtures::SESSION_ID, 0, seq);
    let aad = manual::associated_data(&header, &fixtures::workstation_id(), &fixtures::device_id());
    manual::seal_framed(
        &manual::message_key(&chain_key),
        &header,
        &nonce_for(Role::Workstation, seq),
        &aad,
        &manual::frame(&payload_for(Role::Workstation, seq)),
    )
}

fn initial_chain(sender: Role) -> [u8; 32] {
    match sender {
        Role::Workstation => fixtures::CHAIN_WORKSTATION_TO_PHONE,
        Role::Phone => fixtures::CHAIN_PHONE_TO_WORKSTATION,
    }
}

fn header_parts(sender: Role, seq: u64) -> Parts {
    Parts::new()
        .raw("version", &[2])
        .raw("suite", &[1])
        .raw("direction", &[direction(sender)])
        .raw("session identifier", &fixtures::SESSION_ID)
        .raw("epoch", &0u32.to_be_bytes())
        .raw("sequence number", &seq.to_be_bytes())
}

fn seal_vector(sender: Role, seq: u64, description: &str, envelope: &[u8]) -> SealVector {
    let workstation_id = fixtures::workstation_id();
    let device_id = fixtures::device_id();
    let chain_key = manual::chain_key_at(&initial_chain(sender), seq);
    let payload = payload_for(sender, seq);
    let framed = manual::frame(&payload);
    let header = header_parts(sender, seq);
    let aad = Parts::new()
        .raw("header", &header.bytes())
        .field("workstation_id", workstation_id.as_bytes())
        .field("device_id", device_id.as_bytes());
    SealVector {
        name: format!("{}_seq_{seq}", role_name(sender)),
        description: description.into(),
        sender: role_name(sender).into(),
        seq,
        chain_key_hex: hex::encode(chain_key),
        message_key_hex: hex::encode(manual::message_key(&chain_key)),
        next_chain_key_hex: hex::encode(manual::next_chain_key(&chain_key)),
        nonce_hex: hex::encode(nonce_for(sender, seq)),
        payload_hex: hex::encode(&payload),
        payload_text: String::from_utf8(payload.clone()).ok(),
        header_parts: header.into_vec(),
        associated_data_parts: aad.into_vec(),
        framed_len: framed.len(),
        framed_unpadded_hex: hex::encode(&framed[..5 + payload.len()]),
        envelope_hex: hex::encode(envelope),
    }
}

struct Scenario {
    receiver: Session,
    steps: Vec<Step>,
}

impl Scenario {
    fn new(receiver: Role) -> Self {
        Scenario {
            receiver: session(
                receiver,
                &fixtures::workstation_id(),
                &fixtures::device_id(),
                &fixtures::SESSION_ID,
                &fixtures::CHAIN_WORKSTATION_TO_PHONE,
                &fixtures::CHAIN_PHONE_TO_WORKSTATION,
            ),
            steps: Vec::new(),
        }
    }

    fn deliver(mut self, note: &str, seq: u64, envelope: &[u8]) -> Self {
        let result = self.receiver.open(envelope);
        let (next, skipped, floor) = receive_state(&self.receiver);
        self.steps.push(Step {
            note: note.into(),
            seq,
            envelope_hex: hex::encode(envelope),
            payload_hex: result.as_ref().ok().map(hex::encode),
            expected_error: result.as_ref().err().map(crypto_error_name),
            recv_next_seq_after: next,
            skipped_after: skipped,
            recv_floor_after: floor,
        });
        self
    }

    fn finish(self, name: &str, description: &str) -> Sequence {
        Sequence {
            name: name.into(),
            description: description.into(),
            receiver: role_name(self.receiver.role()).into(),
            steps: self.steps,
        }
    }
}

/// Builds the file.
///
/// The file is built once per process and then copied: its long jumps walk
/// the chain some 400,000 steps in all, which is slow in a debug build.
/// Nothing in it is random, so a second build would give the same bytes;
/// the test that compares the committed file with a fresh build checks that
/// across processes.
pub fn generate() -> EnvelopeFile {
    static FILE: std::sync::OnceLock<EnvelopeFile> = std::sync::OnceLock::new();
    FILE.get_or_init(build).clone()
}

fn build() -> EnvelopeFile {
    let workstation_id = fixtures::workstation_id();
    let device_id = fixtures::device_id();
    let from_workstation = stream(Role::Workstation, 259);
    let from_phone = stream(Role::Phone, 2);
    // Workstation messages 65279, 65280, 65535, 65536 and 65537.
    let base = (manual::chain_key_at(&fixtures::CHAIN_WORKSTATION_TO_PHONE, 65_279), 65_279);
    let far: Vec<Vec<u8>> =
        [65_279, 65_280, 65_535, 65_536, 65_537].iter().map(|seq| far_envelope(&base, *seq)).collect();
    // Workstation messages 9743, 9744, 10000 and 10001.
    let mid_base = (manual::chain_key_at(&fixtures::CHAIN_WORKSTATION_TO_PHONE, 9_743), 9_743);
    let mid: Vec<Vec<u8>> = [9_743, 9_744, 10_000, 10_001].iter().map(|seq| far_envelope(&mid_base, *seq)).collect();
    let w = |seq: u64| from_workstation[seq as usize].as_slice();
    let p = |seq: u64| from_phone[seq as usize].as_slice();

    let seal = vec![
        seal_vector(Role::Workstation, 0, "A short JSON payload. One 512-byte block.", w(0)),
        seal_vector(Role::Workstation, 1, "An empty payload still fills one block.", w(1)),
        seal_vector(Role::Workstation, 2, "507 bytes: the largest payload that fits one block.", w(2)),
        seal_vector(Role::Workstation, 3, "508 bytes: one byte more needs a second block.", w(3)),
        seal_vector(Role::Phone, 0, "The other direction uses the other chain key and direction byte 1.", p(0)),
        seal_vector(Role::Phone, 1, "Non-ASCII payload bytes.", p(1)),
    ];

    let sequences = vec![
        Scenario::new(Role::Phone)
            .deliver("Message 2 arrives first. Keys for 0 and 1 are kept.", 2, w(2))
            .deliver("Message 0 arrives late and opens with its kept key, which is then deleted.", 0, w(0))
            .deliver("Message 3 is the next in order.", 3, w(3))
            .deliver("Message 2 again: its key is gone.", 2, w(2))
            .deliver("Message 0 again: its kept key was deleted when it was used.", 0, w(0))
            .deliver("Message 1 arrives last.", 1, w(1))
            .deliver("Message 1 again.", 1, w(1))
            .finish("out_of_order", "Four messages delivered as 2, 0, 3, 1, with replays in between."),
        Scenario::new(Role::Workstation)
            .deliver("Message 1 from the phone arrives first.", 1, p(1))
            .deliver("Message 0 arrives late.", 0, p(0))
            .finish("out_of_order_to_workstation", "The same rules apply in the phone-to-workstation direction."),
        Scenario::new(Role::Phone)
            .deliver("256 ahead. Keys for 0 to 255 are kept: exactly as many as may be stored.", 256, w(256))
            .deliver(
                "Skipping 257 as well would make 257 kept keys. The key with the lowest number, 0, is discarded, and \
                 the floor becomes 1.",
                258,
                w(258),
            )
            .deliver("Message 0 can never be opened now. The session is not affected.", 0, w(0))
            .deliver("Message 1 still can.", 1, w(1))
            .deliver("So can 257.", 257, w(257))
            .deliver("Message 256 again: it was opened, and it is not below the floor.", 256, w(256))
            .finish("jump_of_256", "A jump that fills the store of skipped keys exactly, and then one more skip."),
        Scenario::new(Role::Phone)
            .deliver(
                "257 ahead: accepted. Only the 256 numbers just before it get a key, 1 to 256. Number 0 gets none.",
                257,
                w(257),
            )
            .deliver("Message 0 has no key.", 0, w(0))
            .deliver("Message 1 opens.", 1, w(1))
            .finish("jump_of_257", "One more than the store holds: the session carries on and the oldest is lost."),
        Scenario::new(Role::Phone)
            .deliver(
                "10000 ahead: a phone that was off while the workstation sent ten thousand messages. The receiver \
                 walks the chain 10000 steps and keeps keys for 9744 to 9999.",
                10_000,
                &mid[2],
            )
            .deliver("The next message in order opens as usual.", 10_001, &mid[3])
            .deliver("Inside the stored window: 9744 opens.", 9_744, &mid[1])
            .deliver("Outside it: 9743 has no key.", 9_743, &mid[0])
            .deliver("Message 10000 again: a replay.", 10_000, &mid[2])
            .finish("jump_of_10000", "A long gap well inside the limit: the session carries on."),
        Scenario::new(Role::Phone)
            .deliver(
                "65536 ahead, the largest jump allowed. The receiver walks the chain 65536 steps and keeps keys for \
                 65280 to 65535.",
                65_536,
                &far[3],
            )
            .deliver("Inside the stored window: 65280 opens.", 65_280, &far[1])
            .deliver("Outside it: 65279 has no key.", 65_279, &far[0])
            .deliver("So has every earlier message.", 0, w(0))
            .deliver("The next message in order opens as usual.", 65_537, &far[4])
            .deliver("Message 65535, also inside the window.", 65_535, &far[2])
            .finish("jump_of_65536", "The longest jump, and late envelopes inside and outside the stored window."),
        Scenario::new(Role::Phone)
            .deliver("65537 ahead: refused before any key is derived. Nothing changes.", 65_537, &far[4])
            .deliver("Message 0 opens.", 0, w(0))
            .deliver("Now 65537 is exactly 65536 ahead of the next expected number, 1, and opens.", 65_537, &far[4])
            .deliver("Message 1 is below the floor.", 1, w(1))
            .finish("jump_of_65537", "One past the longest jump is refused, and the session is unchanged by it."),
    ];

    let good = w(0).to_vec();
    let then_good = Some(ThenOpens {
        envelope_hex: hex::encode(&good),
        payload_hex: hex::encode(payload_for(Role::Workstation, 0)),
    });
    let reject = |name: &str, description: &str, envelope: Vec<u8>, expected_error: &str| EnvelopeRejection {
        name: name.into(),
        description: description.into(),
        receiver: "phone".into(),
        receiver_workstation_id: workstation_id.clone(),
        receiver_device_id: device_id.clone(),
        receiver_session_id_hex: hex::encode(fixtures::SESSION_ID),
        opened_first_hex: Vec::new(),
        envelope_hex: hex::encode(envelope),
        calls_for_notice: matches!(expected_error, "unknown_session" | "too_far_ahead"),
        expected_error: expected_error.into(),
        then_opens: then_good.clone(),
    };
    let with_byte = |index: usize, value: u8| {
        let mut envelope = good.clone();
        envelope[index] = value;
        envelope
    };
    let flipped = |index: usize| {
        let mut envelope = good.clone();
        envelope[index] ^= 0x01;
        envelope
    };

    // Envelopes that authenticate but hold badly framed plaintext. They use
    // the genuine key for workstation message 0.
    let key0 = manual::message_key(&fixtures::CHAIN_WORKSTATION_TO_PHONE);
    let header0 = manual::header(0, &fixtures::SESSION_ID, 0, 0);
    let aad0 = manual::associated_data(&header0, &workstation_id, &device_id);
    let nonce0 = nonce_for(Role::Workstation, 0);
    let framed_bad = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut framed = manual::frame(b"abc");
        change(&mut framed);
        manual::seal_framed(&key0, &header0, &nonce0, &aad0, &framed)
    };

    let mut rejections = vec![
        reject("header_version", "Byte 0 (version) is 3.", with_byte(0, 3), "envelope: unsupported version"),
        reject(
            "header_version_before",
            "Byte 0 (version) is 1, the version whose header had no session identifier. There is no reading of \
             older envelopes.",
            with_byte(0, 1),
            "envelope: unsupported version",
        ),
        reject("header_suite", "Byte 1 (suite) is 2.", with_byte(1, 2), "envelope: unsupported suite"),
        reject(
            "header_direction_is_receivers_own",
            "Byte 2 (direction) is 1, the direction the phone itself sends in.",
            with_byte(2, 1),
            "wrong_session",
        ),
        reject("header_direction_unknown", "Byte 2 (direction) is 2.", with_byte(2, 2), "envelope: bad direction"),
        reject("header_epoch", "The epoch is 1. The session is at epoch 0.", with_byte(22, 1), "wrong_session"),
        reject(
            "header_sequence_number",
            "The sequence number was changed from 0 to 3. The receiver derives the key for 3, and authentication \
             fails. It must not keep the keys for 0, 1 and 2 that it derived on the way.",
            with_byte(30, 3),
            "authentication",
        ),
        reject("nonce_altered", "One bit of the nonce is flipped.", flipped(31), "authentication"),
        reject("ciphertext_altered", "One bit of the first ciphertext byte is flipped.", flipped(55), "authentication"),
        reject("tag_altered", "One bit of the last tag byte is flipped.", flipped(good.len() - 1), "authentication"),
        reject(
            "last_byte_missing",
            "The envelope is one byte short.",
            good[..good.len() - 1].to_vec(),
            "authentication",
        ),
        reject(
            "too_short",
            "70 bytes: one less than a header, a nonce and a tag.",
            good[..70].to_vec(),
            "envelope: too short",
        ),
        reject(
            "padding_not_zero",
            "Authentic, but one padding byte is 1.",
            framed_bad(&|f| f[100] = 1),
            "envelope: non-zero padding",
        ),
        reject(
            "compression_unknown",
            "Authentic, but the compression byte is 1. Only 0 is defined.",
            framed_bad(&|f| f[0] = 1),
            "envelope: unsupported compression",
        ),
        reject(
            "length_past_end",
            "Authentic, but the payload length field says 508 in a 512-byte frame, which has room for 507.",
            framed_bad(&|f| f[1..5].copy_from_slice(&508u32.to_be_bytes())),
            "envelope: bad payload length",
        ),
        reject(
            "frame_not_padded",
            "Authentic, but the framed plaintext is 8 bytes, not a multiple of 512.",
            framed_bad(&|f| f.truncate(8)),
            "envelope: bad plaintext framing",
        ),
        reject(
            "frame_empty",
            "Authentic, but the plaintext is empty.",
            framed_bad(&|f| f.clear()),
            "envelope: bad plaintext framing",
        ),
    ];

    let mut wrong_device = reject(
        "receiver_has_another_device_id",
        "A genuine envelope, opened by a session with the same keys and another device identifier. The \
         identifiers are part of the associated data.",
        good.clone(),
        "authentication",
    );
    wrong_device.receiver_device_id = fixtures::other_device_id();
    wrong_device.then_opens = None;
    rejections.push(wrong_device);

    let mut wrong_workstation = reject(
        "receiver_has_another_workstation_id",
        "A genuine envelope, opened by a session with the same keys and another workstation identifier.",
        good.clone(),
        "authentication",
    );
    wrong_workstation.receiver_workstation_id = fixtures::id(latch_proto::ids::WORKSTATION_PREFIX, 9);
    wrong_workstation.then_opens = None;
    rejections.push(wrong_workstation);

    let mut replay = reject("replay", "The same envelope delivered twice.", good.clone(), "replay: 0");
    replay.opened_first_hex = vec![hex::encode(&good)];
    replay.then_opens = None;
    rejections.push(replay);

    let mut own =
        reject("sender_opens_its_own", "The workstation opens an envelope it sealed.", good.clone(), "wrong_session");
    own.receiver = "workstation".into();
    own.then_opens = None;
    rejections.push(own);

    let mut reflected = p(0).to_vec();
    reflected[2] = 0;
    rejections.push(reject(
        "reflected",
        "An envelope the phone sealed, with its direction byte changed to 0 and sent back to the phone.",
        reflected,
        "authentication",
    ));

    rejections.push(reject(
        "too_far_ahead",
        "A genuine envelope with sequence number 65537, when the receiver expects 0.",
        far[4].clone(),
        "too_far_ahead",
    ));

    let mut forged = good.clone();
    forged[23..31].copy_from_slice(&65_536u64.to_be_bytes());
    rejections.push(reject(
        "forged_far_ahead",
        "Message 0 with its sequence number changed to 65536, the furthest a receiver will go. The receiver walks \
         the chain 65536 steps, authentication fails, and it must keep none of what it derived on the way.",
        forged,
        "authentication",
    ));

    // The session identifier.
    let other_id = fixtures::OTHER_SESSION_ID;
    let mut foreign_session = session(
        Role::Workstation,
        &workstation_id,
        &device_id,
        &other_id,
        &fixtures::CHAIN_WORKSTATION_TO_PHONE,
        &fixtures::CHAIN_PHONE_TO_WORKSTATION,
    );
    let foreign = foreign_session
        .seal_with_nonce(&payload_for(Role::Workstation, 0), nonce_for(Role::Workstation, 0))
        .expect("payload fits");
    rejections.push(reject(
        "session_unknown",
        "A genuine envelope of another session between the same two parties: the same chain keys, another session \
         identifier. The receiver holds no such session and says so without using a key.",
        foreign.clone(),
        "unknown_session",
    ));
    let mut foreign_far = foreign.clone();
    foreign_far[23..31].copy_from_slice(&u64::MAX.to_be_bytes());
    rejections.push(reject(
        "session_unknown_and_far_ahead",
        "The same, with the largest sequence number. The session identifier is looked at before the sequence \
         number.",
        foreign_far,
        "unknown_session",
    ));
    let mut foreign_epoch = foreign.clone();
    foreign_epoch[22] = 1;
    rejections.push(reject(
        "session_unknown_and_another_epoch",
        "The same, with epoch 1. The session identifier is looked at before the epoch.",
        foreign_epoch,
        "unknown_session",
    ));
    rejections.push(reject(
        "session_unknown_bit",
        "Message 0 with one bit of its session identifier flipped.",
        flipped(18),
        "unknown_session",
    ));
    let mut renamed = foreign.clone();
    renamed[3..19].copy_from_slice(&fixtures::SESSION_ID);
    rejections.push(reject(
        "session_identifier_rewritten",
        "The envelope of the other session with its identifier overwritten by the receiver's. The identifier is \
         part of the associated data, so the envelope does not authenticate.",
        renamed,
        "authentication",
    ));
    let mut own_foreign = reject(
        "own_direction_and_another_session",
        "An envelope in the receiver's own sending direction that names another session. The direction is looked \
         at first: this is not a reason for a notice.",
        {
            let mut envelope = p(0).to_vec();
            envelope[3] ^= 1;
            envelope
        },
        "wrong_session",
    );
    own_foreign.then_opens = then_good.clone();
    rejections.push(own_foreign);

    let mut too_old = reject(
        "too_old",
        "Message 0, after message 257 was opened: its key was never kept.",
        good.clone(),
        "too_old: 0",
    );
    too_old.opened_first_hex = vec![hex::encode(w(257))];
    too_old.then_opens = Some(ThenOpens {
        envelope_hex: hex::encode(w(1)),
        payload_hex: hex::encode(payload_for(Role::Workstation, 1)),
    });
    rejections.push(too_old);

    EnvelopeFile {
        description: "Envelope sealing and opening, and the ratchet (docs/protocol/03-envelope.md).".into(),
        notes: vec![
            "A session starts with the two chain keys given here at position 0, epoch 0, and has the session \
             identifier given here."
                .into(),
            "`calls_for_notice` is true for the two refusals that are answered with a \"session broken\" notice: \
             unknown_session and too_far_ahead. See notice.json."
                .into(),
            "Message n from the workstation uses nonce 30 (16 times) followed by n as 8 big-endian bytes; from the \
             phone, 31 (16 times) followed by n. Fixed nonces are for vectors only: a real sender uses 24 random \
             bytes."
                .into(),
            "The body of an envelope is XChaCha20-Poly1305(message_key, nonce, framed plaintext, associated data)."
                .into(),
            "The envelopes in `seal` are reused in `sequences` and `rejections`.".into(),
            "A receiver accepts an envelope up to 65536 past the next expected number, and keeps the keys of at most \
             256 skipped numbers, the highest ones. `recv_floor_after` is one more than the highest skipped number \
             whose key was discarded, or 0."
                .into(),
            "`Session::prepare_seal` produces the same bytes as `seal` for the same nonce. Nothing in this file \
             depends on which was used."
                .into(),
            "Every refusal MUST leave the receiver's state exactly as it was.".into(),
            "Not in this file, because of size: a body longer than 66064 bytes is refused with too_large before \
             any key is derived."
                .into(),
            "All keys are fake test values.".into(),
        ],
        workstation_id,
        device_id,
        session_id_hex: hex::encode(fixtures::SESSION_ID),
        workstation_to_phone_chain_key_hex: hex::encode(fixtures::CHAIN_WORKSTATION_TO_PHONE),
        phone_to_workstation_chain_key_hex: hex::encode(fixtures::CHAIN_PHONE_TO_WORKSTATION),
        seal,
        sequences,
        rejections,
    }
}

fn fresh(
    file: &EnvelopeFile,
    receiver: Role,
    workstation_id: &str,
    device_id: &str,
    session_id_hex: &str,
) -> Result<Session, String> {
    Ok(session(
        receiver,
        workstation_id,
        device_id,
        &unhex_n(session_id_hex)?,
        &unhex_n(&file.workstation_to_phone_chain_key_hex)?,
        &unhex_n(&file.phone_to_workstation_chain_key_hex)?,
    ))
}

/// Checks every case in the file against `latch-crypto`.
pub fn verify(file: &EnvelopeFile) -> Result<(), String> {
    // Sealing: the library must reproduce each envelope, the peer must open
    // it, and the hand-built envelope from the published key must be equal.
    for sender in [Role::Workstation, Role::Phone] {
        let receiver_role = if sender == Role::Workstation { Role::Phone } else { Role::Workstation };
        let mut sending = fresh(file, sender, &file.workstation_id, &file.device_id, &file.session_id_hex)?;
        let mut receiving = fresh(file, receiver_role, &file.workstation_id, &file.device_id, &file.session_id_hex)?;
        for (expected_seq, v) in file.seal.iter().filter(|v| v.sender == role_name(sender)).enumerate() {
            if v.seq != expected_seq as u64 {
                return Err(format!("{}: seal vectors must be in sequence order", v.name));
            }
            let payload = unhex(&v.payload_hex)?;
            let nonce: [u8; 24] = unhex_n(&v.nonce_hex)?;
            let envelope = sending.seal_with_nonce(&payload, nonce).map_err(|e| format!("{}: {e}", v.name))?;
            if hex::encode(&envelope) != v.envelope_hex {
                return Err(format!("{}: the library seals to different bytes", v.name));
            }
            let opened = receiving.open(&envelope).map_err(|e| format!("{}: peer cannot open: {e}", v.name))?;
            if opened != payload {
                return Err(format!("{}: peer opened another payload", v.name));
            }
            if v.payload_text.as_ref().is_some_and(|text| text.as_bytes() != payload) {
                return Err(format!("{}: payload_text differs from payload_hex", v.name));
            }

            let chain_key: [u8; 32] = unhex_n(&v.chain_key_hex)?;
            let message_key: [u8; 32] = unhex_n(&v.message_key_hex)?;
            if manual::message_key(&chain_key) != message_key
                || hex::encode(manual::next_chain_key(&chain_key)) != v.next_chain_key_hex
            {
                return Err(format!("{}: key derivation differs", v.name));
            }
            let header: [u8; 31] =
                join(&v.header_parts)?.try_into().map_err(|_| format!("{}: header is not 31 bytes", v.name))?;
            if header != manual::header(direction(sender), &unhex_n(&file.session_id_hex)?, 0, v.seq) {
                return Err(format!("{}: the header is not the documented one", v.name));
            }
            let aad = join(&v.associated_data_parts)?;
            if aad != manual::associated_data(&header, &file.workstation_id, &file.device_id) {
                return Err(format!("{}: associated data differs", v.name));
            }
            let framed = manual::frame(&payload);
            if framed.len() != v.framed_len || hex::encode(&framed[..5 + payload.len()]) != v.framed_unpadded_hex {
                return Err(format!("{}: framing differs", v.name));
            }
            if manual::seal_framed(&message_key, &header, &nonce, &aad, &framed) != envelope {
                return Err(format!("{}: the hand-built envelope differs from the library's", v.name));
            }
        }
    }

    for sequence in &file.sequences {
        let mut receiver =
            fresh(file, role(&sequence.receiver)?, &file.workstation_id, &file.device_id, &file.session_id_hex)?;
        for (index, step) in sequence.steps.iter().enumerate() {
            let at = format!("{} step {}", sequence.name, index + 1);
            let before = receiver.to_bytes();
            let result = receiver.open(&unhex(&step.envelope_hex)?);
            match (&result, &step.payload_hex, &step.expected_error) {
                (Ok(payload), Some(expected), None) if hex::encode(payload) == *expected => {}
                (Err(e), None, Some(expected)) if crypto_error_name(e) == *expected => {
                    if receiver.to_bytes() != before {
                        return Err(format!("{at}: a refused envelope changed the state"));
                    }
                }
                _ => return Err(format!("{at}: got {:?}", result.map(hex::encode).map_err(|e| crypto_error_name(&e)))),
            }
            let (next, skipped, floor) = receive_state(&receiver);
            if next != step.recv_next_seq_after || skipped != step.skipped_after || floor != step.recv_floor_after {
                return Err(format!("{at}: receiver state is next={next} skipped={skipped:?} floor={floor}"));
            }
        }
    }

    for r in &file.rejections {
        let mut receiver = fresh(
            file,
            role(&r.receiver)?,
            &r.receiver_workstation_id,
            &r.receiver_device_id,
            &r.receiver_session_id_hex,
        )?;
        for first in &r.opened_first_hex {
            receiver.open(&unhex(first)?).map_err(|e| format!("{}: setup envelope failed: {e}", r.name))?;
        }
        let before = receiver.to_bytes();
        match receiver.open(&unhex(&r.envelope_hex)?) {
            Ok(_) => return Err(format!("{}: opened, but must be refused", r.name)),
            Err(e) if crypto_error_name(&e) == r.expected_error => {
                if latch_crypto::notice::calls_for_notice(&e) != r.calls_for_notice {
                    return Err(format!("{}: calls_for_notice is wrong", r.name));
                }
            }
            Err(e) => {
                return Err(format!(
                    "{}: refused with {}, expected {}",
                    r.name,
                    crypto_error_name(&e),
                    r.expected_error
                ))
            }
        }
        if receiver.to_bytes() != before {
            return Err(format!("{}: a refused envelope changed the state", r.name));
        }
        if let Some(then) = &r.then_opens {
            let payload = receiver
                .open(&unhex(&then.envelope_hex)?)
                .map_err(|e| format!("{}: then_opens failed: {e}", r.name))?;
            if hex::encode(payload) != then.payload_hex {
                return Err(format!("{}: then_opens gave another payload", r.name));
            }
        }
    }
    Ok(())
}
