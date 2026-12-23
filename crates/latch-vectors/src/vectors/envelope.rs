//! Vectors for envelopes and the ratchet.

use latch_crypto::session::{Role, Session};
use latch_proto::command::{CommandOutcome, CommandRefusal};
use latch_proto::decision::DecisionKind;
use latch_proto::phone::{
    workstation_message_signing_input, DecisionOutcome, EndedBy, RefusalReason, WorkstationMessage,
};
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
    /// Envelopes whose payload is compressed, each delivered to a new
    /// receiver.
    pub compressed: Vec<CompressedVector>,
    /// What travels in the direction workstation to phone: messages signed
    /// by the workstation's identity key, and payloads a phone MUST refuse
    /// although their envelope opens.
    pub signed_messages: SignedMessages,
}

/// One envelope with a compressed payload: sequence number 0 of a new
/// session with this file's identifiers and chain keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressedVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// `workstation` or `phone`: who sealed it. The other one opens it.
    pub sender: String,
    /// The 24-byte nonce.
    pub nonce_hex: String,
    /// The raw DEFLATE stream (RFC 1951).
    pub stream_hex: String,
    /// The framed plaintext without its zero padding: compression byte 1,
    /// the length of the stream, the stream.
    pub framed_unpadded_hex: String,
    /// Length of the payload the stream decodes to.
    pub payload_len: usize,
    /// SHA-256 of the payload.
    pub payload_sha256_hex: String,
    /// The payload, or null when it is too long to print here. It is then
    /// `payload_len` bytes of the value 0x61.
    pub payload_hex: Option<String>,
    /// The whole envelope.
    pub envelope_hex: String,
}

/// Messages signed by the workstation's identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMessages {
    /// What the section holds.
    pub description: String,
    /// Ed25519 secret key of the workstation's identity (fake).
    pub identity_secret_hex: String,
    /// Ed25519 public key: the `i` of the pairing link.
    pub identity_public_hex: String,
    /// Messages the workstation signs and seals, in order, in a new session
    /// with this file's identifiers and chain keys.
    pub messages: Vec<SignedMessage>,
    /// Envelopes that authenticate and whose payload is not a message the
    /// workstation signed for that place. Each is delivered to a new phone
    /// session, which MUST refuse it and stay exactly as it was.
    pub rejections: Vec<SignedRejection>,
}

/// One signed message and its envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMessage {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The sequence number in the envelope's header.
    pub seq: u64,
    /// The 24-byte nonce (fixed for the vector).
    pub nonce_hex: String,
    /// The message: the JSON text of a `WorkstationMessage`.
    pub message: String,
    /// The signed bytes, split into named parts.
    pub signing_input_parts: Vec<Part>,
    /// The signed bytes.
    pub signing_input_hex: String,
    /// The 64-byte Ed25519 signature.
    pub signature_hex: String,
    /// The payload of the envelope: the signature, then the message.
    pub payload_hex: String,
    /// The compression byte of the framed plaintext: 0 when the payload
    /// follows as it is, 1 when a DEFLATE stream of the payload follows.
    pub compression: u8,
    /// The framed plaintext without its zero padding: the compression
    /// byte, a length, and the payload or the stream.
    pub framed_unpadded_hex: String,
    /// The envelope.
    pub envelope_hex: String,
}

/// An envelope whose payload a phone must refuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The payload inside the envelope.
    pub payload_hex: String,
    /// The envelope. It carries sequence number 0 and authenticates.
    pub envelope_hex: String,
    /// The error. The phone's session MUST be unchanged, and the first of
    /// `messages`, which has the same sequence number, MUST still open.
    pub expected_error: String,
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
        let result = self.receiver.open_payload(envelope);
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

    let compressed_bad =
        |stream: &[u8]| manual::seal_framed(&key0, &header0, &nonce0, &aad0, &manual::frame_compressed(stream));
    let sound_stream = latch_crypto::session::deflate_for_vectors(SOUND_PAYLOAD);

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
            "Authentic, but the compression byte is 2. Only 0 and 1 are defined.",
            framed_bad(&|f| f[0] = 2),
            "envelope: unsupported compression",
        ),
        reject(
            "compression_unknown_255",
            "Authentic, but the compression byte is 255.",
            framed_bad(&|f| f[0] = 255),
            "envelope: unsupported compression",
        ),
        reject(
            "compressed_not_a_stream",
            "The compression byte is 1 and what follows is the three letters `abc`, which is not a DEFLATE stream.",
            framed_bad(&|f| f[0] = 1),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_reserved_block_type",
            "The stream starts a block of type 3, which DEFLATE does not define.",
            compressed_bad(&[0x07, 0x00]),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_stored_length_mismatch",
            "A stored block whose length and its complement do not agree.",
            compressed_bad(&[0x01, 0x05, 0x00, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o']),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_cut_short",
            "A sound stream without its last two bytes.",
            compressed_bad(&sound_stream[..sound_stream.len() - 2]),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_trailing_byte",
            "A sound stream, and one more byte inside the length the frame gives. The stream must end where the              length says.",
            compressed_bad(&[&sound_stream[..], &[0x00]].concat()),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_two_streams",
            "A sound stream twice. Only the first would be read; nothing may follow it.",
            compressed_bad(&[&sound_stream[..], &sound_stream[..]].concat()),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_distance_before_start",
            "A match that copies from before the start of the output.",
            compressed_bad(&[0x03, 0x02, 0x00]),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_no_stream",
            "The compression byte is 1 and the length is 0.",
            compressed_bad(&[]),
            "envelope: bad compressed payload",
        ),
        reject(
            "compressed_empty_output",
            "A sound stream that decodes to no bytes: one block that holds only its end mark. An empty payload              is sent with compression byte 0.",
            compressed_bad(&[0x03, 0x00]),
            "envelope: empty compressed payload",
        ),
        reject(
            "compressed_empty_stored_block",
            "A sound stream that decodes to no bytes: one stored block of length 0.",
            compressed_bad(&[0x01, 0x00, 0x00, 0xff, 0xff]),
            "envelope: empty compressed payload",
        ),
        reject(
            "compressed_output_one_over_the_limit",
            "A sound stream that decodes to 65537 bytes, one more than the largest payload.",
            compressed_bad(&latch_crypto::session::deflate_for_vectors(&vec![b'a'; 65_537])),
            "envelope: compressed payload too large",
        ),
        reject(
            "compressed_output_far_over_the_limit",
            "A sound stream of about a thousand bytes that decodes to 1048576. A receiver stops at 65536 bytes              of output and holds no more than that.",
            compressed_bad(&latch_crypto::session::deflate_for_vectors(&vec![b'a'; 1 << 20])),
            "envelope: compressed payload too large",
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

    let signed_messages = signed_messages();
    let compressed = compressed_vectors();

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
            "The compression byte is 0 or 1. With 1, the length is that of a raw DEFLATE stream (RFC 1951), and              the stream decodes to the payload: 1 to 65536 bytes, with nothing after the end of the stream but              the zero padding. `compressed` holds envelopes that open; the rejections named `compressed_...`              authenticate and hold a stream a receiver refuses. The streams in this file are what the reference              sender's encoder gives. Another encoder gives other bytes for the same payload, and a receiver              only has to decode. Envelopes in `compressed` use nonce 34 (16 times) followed by their index."
                .into(),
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
            "`seal`, `sequences` and `rejections` are about the envelope alone: their payloads are any bytes, in              either direction. What a workstation really puts into an envelope is in `signed_messages`: a 64-byte              Ed25519 signature by its identity key, then the message. A phone verifies the signature before it              reads the message, and before its session changes."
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
        compressed,
        signed_messages,
    }
}

/// The payload of the sound stream that the `compressed_...` rejections
/// start from.
const SOUND_PAYLOAD: &[u8] = b"a payload, a payload, a payload, and again a payload";

/// Envelopes with a compressed payload that open.
fn compressed_vectors() -> Vec<CompressedVector> {
    use sha2::Digest;
    let diff = fixtures::long_diff(40).into_bytes();
    let largest = vec![b'a'; 65_536];
    let deflate = latch_crypto::session::deflate_for_vectors;
    // name, description, sender, stream, payload, whether the payload is printed
    type Case = (&'static str, &'static str, Role, Vec<u8>, Vec<u8>, bool);
    let cases: Vec<Case> = vec![
        (
            "stored_block",
            "A stream written by hand: one stored block that holds `hello`.",
            Role::Workstation,
            [&[0x01, 0x05, 0x00, 0xfa, 0xff][..], b"hello"].concat(),
            b"hello".to_vec(),
            true,
        ),
        (
            "fixed_codes",
            "A stream written by hand: one block with the fixed codes that holds the letter `a`.",
            Role::Workstation,
            vec![0x4b, 0x04, 0x00],
            b"a".to_vec(),
            true,
        ),
        (
            "fixed_codes_with_a_match",
            "A stream written by hand: the letter `a`, then a match of length 3 at distance 1. It decodes to              `aaaa`.",
            Role::Workstation,
            vec![0x4b, 0x04, 0x02, 0x00],
            b"aaaa".to_vec(),
            true,
        ),
        (
            "two_blocks",
            "A stream written by hand: a stored block that is not the last, then a block with the fixed codes. \
             The reference sender writes a signed message this way: the signature stored, the message compressed.",
            Role::Workstation,
            [&[0x00, 0x05, 0x00, 0xfa, 0xff][..], b"hello", &[0x4b, 0x04, 0x00]].concat(),
            b"helloa".to_vec(),
            true,
        ),
        (
            "text",
            "A short text with repetition, from the reference encoder.",
            Role::Workstation,
            deflate(SOUND_PAYLOAD),
            SOUND_PAYLOAD.to_vec(),
            true,
        ),
        (
            "diff",
            "A unified diff of 40 lines, from the reference encoder: a block with its own codes.",
            Role::Workstation,
            deflate(&diff),
            diff.clone(),
            true,
        ),
        (
            "from_phone",
            "The other direction. A phone has no reason to compress today; a workstation reads it all the same.",
            Role::Phone,
            deflate(SOUND_PAYLOAD),
            SOUND_PAYLOAD.to_vec(),
            true,
        ),
        (
            "largest_payload",
            "A stream that decodes to exactly 65536 bytes, the largest payload.",
            Role::Workstation,
            deflate(&largest),
            largest.clone(),
            false,
        ),
    ];
    cases
        .into_iter()
        .enumerate()
        .map(|(index, (name, description, sender, stream, payload, printed))| {
            let mut nonce = [0x34u8; 24];
            nonce[16..].copy_from_slice(&(index as u64).to_be_bytes());
            let header = manual::header(direction(sender), &fixtures::SESSION_ID, 0, 0);
            let aad = manual::associated_data(&header, &fixtures::workstation_id(), &fixtures::device_id());
            let framed = manual::frame_compressed(&stream);
            let envelope =
                manual::seal_framed(&manual::message_key(&initial_chain(sender)), &header, &nonce, &aad, &framed);
            CompressedVector {
                name: name.into(),
                description: description.into(),
                sender: role_name(sender).into(),
                nonce_hex: hex::encode(nonce),
                framed_unpadded_hex: hex::encode(&framed[..5 + stream.len()]),
                stream_hex: hex::encode(&stream),
                payload_len: payload.len(),
                payload_sha256_hex: hex::encode(sha2::Sha256::digest(&payload)),
                payload_hex: printed.then(|| hex::encode(&payload)),
                envelope_hex: hex::encode(envelope),
            }
        })
        .collect()
}

/// Checks the `compressed` section against `latch-crypto`.
fn verify_compressed(file: &EnvelopeFile) -> Result<(), String> {
    use sha2::Digest;
    let session_id: [u8; 16] = unhex_n(&file.session_id_hex)?;
    for v in &file.compressed {
        let at = format!("compressed.{}", v.name);
        let sender = role(&v.sender)?;
        let receiver = if sender == Role::Workstation { Role::Phone } else { Role::Workstation };
        let stream = unhex(&v.stream_hex)?;
        // The envelope is the documented one for this stream.
        let chain: [u8; 32] = unhex_n(match sender {
            Role::Workstation => &file.workstation_to_phone_chain_key_hex,
            Role::Phone => &file.phone_to_workstation_chain_key_hex,
        })?;
        let header = manual::header(direction(sender), &session_id, 0, 0);
        let aad = manual::associated_data(&header, &file.workstation_id, &file.device_id);
        let framed = manual::frame_compressed(&stream);
        if hex::encode(&framed[..5 + stream.len()]) != v.framed_unpadded_hex {
            return Err(format!("{at}: framing differs"));
        }
        let envelope =
            manual::seal_framed(&manual::message_key(&chain), &header, &unhex_n(&v.nonce_hex)?, &aad, &framed);
        if hex::encode(&envelope) != v.envelope_hex {
            return Err(format!("{at}: the hand-built envelope differs"));
        }
        // The library opens it to the payload.
        let mut session = fresh(file, receiver, &file.workstation_id, &file.device_id, &file.session_id_hex)?;
        let payload = session.open_payload(&envelope).map_err(|e| format!("{at}: refused: {e}"))?;
        let expected = match &v.payload_hex {
            Some(text) => unhex(text)?,
            None => vec![b'a'; v.payload_len],
        };
        if payload != expected
            || payload.len() != v.payload_len
            || hex::encode(sha2::Sha256::digest(&payload)) != v.payload_sha256_hex
        {
            return Err(format!("{at}: opened to another payload"));
        }
    }
    if file.compressed.is_empty() {
        return Err("compressed: no case".into());
    }
    Ok(())
}

/// Nonce of the signed message at `seq`, and of rejection `index`: sixteen
/// bytes of `0x32` or `0x33`, then the number.
fn signed_nonce(rejection: bool, number: u64) -> [u8; 24] {
    let mut nonce = [0x32 + u8::from(rejection); 24];
    nonce[16..].copy_from_slice(&number.to_be_bytes());
    nonce
}

/// The signing input of a message, built from the rules in
/// `docs/protocol/03-envelope.md` and not by calling the library.
pub fn message_signing_parts(
    workstation_id: &str,
    device_id: &str,
    session_id: &[u8; 16],
    epoch: u32,
    seq: u64,
    message: &[u8],
) -> Parts {
    Parts::new()
        .raw("tag", b"latch/v1/workstation-message\0")
        .field("workstation_id", workstation_id.as_bytes())
        .field("device_id", device_id.as_bytes())
        .raw("session_id", session_id)
        .raw("epoch", &epoch.to_be_bytes())
        .raw("seq", &seq.to_be_bytes())
        .field("message", message)
}

fn new_session(role: Role) -> Session {
    session(
        role,
        &fixtures::workstation_id(),
        &fixtures::device_id(),
        &fixtures::SESSION_ID,
        &fixtures::CHAIN_WORKSTATION_TO_PHONE,
        &fixtures::CHAIN_PHONE_TO_WORKSTATION,
    )
}

/// Name of the signed message that is sealed compressed.
const COMPRESSED_MESSAGE: &str = "event_compressed";

fn signed_messages() -> SignedMessages {
    let identity = fixtures::identity();
    let other = latch_crypto::keys::SigningIdentity::from_bytes(&fixtures::OTHER_SIGNING_SECRET);
    let (workstation_id, device_id) = (fixtures::workstation_id(), fixtures::device_id());
    let json = |message: &WorkstationMessage| serde_json::to_string(message).expect("messages serialise");
    let texts = [
        (
            "paired",
            "The first message of a session.",
            json(&WorkstationMessage::Paired {
                workstation_id: workstation_id.clone(),
                workstation_label: fixtures::WORKSTATION_LABEL.into(),
            }),
        ),
        (
            "event",
            "An approval request.",
            json(&WorkstationMessage::Event {
                event: Box::new(fixtures::approval_event(latch_proto::event::RiskLevel::Medium)),
            }),
        ),
        (
            "decision_refused",
            "The workstation did not accept a decision of this device, and the event still waits.",
            json(&WorkstationMessage::DecisionResult {
                event_id: fixtures::event_id(),
                outcome: DecisionOutcome::Refused,
                reason: Some(RefusalReason::PresenceRequired),
                event_over: false,
                decided_by: None,
                about: Some(fixtures::decision_ref(DecisionKind::Approve)),
            }),
        ),
        (
            "decision_accepted",
            "The workstation carried out the decision of this device, and the event is over.",
            json(&WorkstationMessage::DecisionResult {
                event_id: fixtures::event_id(),
                outcome: DecisionOutcome::Accepted,
                reason: None,
                event_over: true,
                decided_by: Some(EndedBy::ThisDevice),
                about: Some(fixtures::decision_ref(DecisionKind::Approve)),
            }),
        ),
        (
            "event_over",
            "The event is over, and another device decided it.",
            json(&WorkstationMessage::DecisionResult {
                event_id: fixtures::event_id(),
                outcome: DecisionOutcome::Resolved,
                reason: None,
                event_over: true,
                decided_by: Some(EndedBy::OtherDevice),
                about: None,
            }),
        ),
        (
            "unknown_type",
            "A message of a type this version does not know is signed like any other, and verified before its \
             type is read.",
            r#"{"type":"future_message","text":"hello"}"#.to_owned(),
        ),
        (
            COMPRESSED_MESSAGE,
            "An approval request with a diff. As it is, the message is too long for a push; compressed, its \
             envelope fits. The signature covers the message as it is, and sits in the stream in a stored block.",
            json(&WorkstationMessage::Event { event: Box::new(fixtures::approval_event_with_long_inline_diff()) }),
        ),
        (
            "command_kept",
            "The agent this device stopped asks for nothing right now. The stop is kept for one hour.",
            json(&WorkstationMessage::CommandResult {
                command_id: fixtures::command_id(),
                outcome: CommandOutcome::Kept,
                reason: None,
                until_unix_ms: Some(fixtures::DECIDED_AT + 3_600_000),
            }),
        ),
        (
            "command_stopped",
            "The agent asked for something, was refused, and its run was ended.",
            json(&WorkstationMessage::CommandResult {
                command_id: fixtures::command_id(),
                outcome: CommandOutcome::Stopped,
                reason: None,
                until_unix_ms: None,
            }),
        ),
        (
            "command_refused",
            "The workstation did not carry out the command: it came too late.",
            json(&WorkstationMessage::CommandResult {
                command_id: fixtures::command_id(),
                outcome: CommandOutcome::Refused,
                reason: Some(CommandRefusal::Expired),
                until_unix_ms: None,
            }),
        ),
    ];
    let mut workstation = new_session(Role::Workstation);
    let mut messages = Vec::new();
    for (seq, (name, description, message)) in texts.into_iter().enumerate() {
        let seq = seq as u64;
        let parts =
            message_signing_parts(&workstation_id, &device_id, &fixtures::SESSION_ID, 0, seq, message.as_bytes());
        let input = parts.bytes();
        let signature = identity.sign(&input);
        let nonce = signed_nonce(false, seq);
        let compressed = name == COMPRESSED_MESSAGE;
        let prepared = if compressed {
            workstation.prepare_seal_signed_deflated_with_nonce(
                message.as_bytes(),
                &|bytes| identity.sign(bytes),
                nonce,
            )
        } else {
            workstation.prepare_seal_signed_with_nonce(message.as_bytes(), &|bytes| identity.sign(bytes), nonce)
        }
        .expect("message fits");
        workstation.commit_seal(&prepared).expect("the envelope is the next one");
        assert_eq!(prepared.seq, seq);
        let payload = [&signature[..], message.as_bytes()].concat();
        let framed = if compressed {
            // The signature in a stored block that is not the last, then the
            // message compressed.
            let stream = [
                &[0x00, 0x40, 0x00, 0xbf, 0xff][..],
                &signature,
                &latch_crypto::session::deflate_for_vectors(message.as_bytes()),
            ]
            .concat();
            let mut framed = vec![1u8];
            framed.extend_from_slice(&(stream.len() as u32).to_be_bytes());
            framed.extend_from_slice(&stream);
            framed
        } else {
            manual::frame(&payload)[..5 + payload.len()].to_vec()
        };
        messages.push(SignedMessage {
            name: name.into(),
            description: description.into(),
            seq,
            nonce_hex: hex::encode(nonce),
            signing_input_parts: parts.into_vec(),
            signing_input_hex: hex::encode(&input),
            signature_hex: hex::encode(signature),
            payload_hex: hex::encode(&payload),
            compression: u8::from(compressed),
            framed_unpadded_hex: hex::encode(&framed),
            envelope_hex: hex::encode(prepared.envelope),
            message,
        });
    }

    // What someone can seal who holds the session's keys and not the
    // identity key: any payload, at sequence number 0.
    let first = messages[0].message.clone().into_bytes();
    let second = messages[1].message.clone().into_bytes();
    let sign_for = |workstation: &str, device: &str, session_id: &[u8; 16], epoch: u32, seq: u64, message: &[u8]| {
        identity.sign(&workstation_message_signing_input(workstation, device, session_id, epoch, seq, message)).to_vec()
    };
    let good = sign_for(&workstation_id, &device_id, &fixtures::SESSION_ID, 0, 0, &first);
    let mut one_bit = good.clone();
    one_bit[0] ^= 0x01;
    let other_input =
        workstation_message_signing_input(&workstation_id, &device_id, &fixtures::SESSION_ID, 0, 0, &first);
    let with = |signature: &[u8], message: &[u8]| [signature, message].concat();
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("unsigned", "The message alone, with no signature before it.", first.clone()),
        ("empty", "An empty payload.", Vec::new()),
        ("too_short", "63 bytes: shorter than a signature.", vec![0x7b; 63]),
        ("zero_signature", "64 zero bytes where the signature goes.", with(&[0; 64], &first)),
        ("other_key", "Signed by a key that is not the workstation's identity key.", {
            with(&other.sign(&other_input), &first)
        }),
        ("altered_signature", "One bit of the signature is changed.", with(&one_bit, &first)),
        ("other_message", "The signature of the first message, before the text of the second.", with(&good, &second)),
        ("altered_message", "One space is added after the message.", with(&good, &[&first[..], b" "].concat())),
        (
            "moved_from_position_1",
            "The whole payload of the second message, which was signed for sequence number 1, in an envelope \
             with sequence number 0.",
            unhex(&messages[1].payload_hex).expect("own hex"),
        ),
        (
            "signed_for_another_session",
            "Signed for a session of the same workstation and device with another identifier.",
            with(&sign_for(&workstation_id, &device_id, &fixtures::OTHER_SESSION_ID, 0, 0, &first), &first),
        ),
        (
            "signed_for_another_device",
            "Signed for another device of the same workstation.",
            with(&sign_for(&workstation_id, "dev_other", &fixtures::SESSION_ID, 0, 0, &first), &first),
        ),
        (
            "signed_for_another_workstation",
            "Signed with another workstation identifier.",
            with(&sign_for("wks_other", &device_id, &fixtures::SESSION_ID, 0, 0, &first), &first),
        ),
        (
            "signed_for_another_epoch",
            "Signed for epoch 1.",
            with(&sign_for(&workstation_id, &device_id, &fixtures::SESSION_ID, 1, 0, &first), &first),
        ),
        (
            "signature_over_the_message_alone",
            "An Ed25519 signature by the identity key over the message, without the label and the other fields.",
            with(&identity.sign(&first), &first),
        ),
    ];
    let rejections = cases
        .into_iter()
        .enumerate()
        .map(|(index, (name, description, payload))| {
            let envelope = new_session(Role::Workstation)
                .seal_with_nonce(&payload, signed_nonce(true, index as u64))
                .expect("payload fits");
            SignedRejection {
                name: name.into(),
                description: description.into(),
                payload_hex: hex::encode(&payload),
                envelope_hex: hex::encode(envelope),
                expected_error: "message_signature".into(),
            }
        })
        .collect();

    SignedMessages {
        description: "In the direction workstation to phone, the payload of an envelope is a 64-byte Ed25519 \
                      signature by the workstation's identity key followed by the message. The signature covers \
                      the label, both identifiers, the session identifier, the epoch, the envelope's sequence \
                      number and the message. Signed messages use nonce 32 (16 times) followed by the sequence \
                      number; rejections use 33 (16 times) followed by their index."
            .into(),
        identity_secret_hex: hex::encode(fixtures::IDENTITY_SECRET),
        identity_public_hex: hex::encode(identity.public()),
        messages,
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
            let opened = receiving.open_payload(&envelope).map_err(|e| format!("{}: peer cannot open: {e}", v.name))?;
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
            let result = receiver.open_payload(&unhex(&step.envelope_hex)?);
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
            receiver.open_payload(&unhex(first)?).map_err(|e| format!("{}: setup envelope failed: {e}", r.name))?;
        }
        let before = receiver.to_bytes();
        match receiver.open_payload(&unhex(&r.envelope_hex)?) {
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
                .open_payload(&unhex(&then.envelope_hex)?)
                .map_err(|e| format!("{}: then_opens failed: {e}", r.name))?;
            if hex::encode(payload) != then.payload_hex {
                return Err(format!("{}: then_opens gave another payload", r.name));
            }
        }
    }
    verify_compressed(file)?;
    verify_signed(file)?;
    Ok(())
}

/// Checks the `signed_messages` section against `latch-crypto`.
fn verify_signed(file: &EnvelopeFile) -> Result<(), String> {
    let signed = &file.signed_messages;
    let identity = latch_crypto::keys::SigningIdentity::from_bytes(&unhex_n(&signed.identity_secret_hex)?);
    let public: [u8; 32] = unhex_n(&signed.identity_public_hex)?;
    if identity.public() != public {
        return Err("signed_messages: public key differs".into());
    }
    let session_id: [u8; 16] = unhex_n(&file.session_id_hex)?;
    let new = |role: Role| fresh(file, role, &file.workstation_id, &file.device_id, &file.session_id_hex);
    let (mut workstation, mut phone) = (new(Role::Workstation)?, new(Role::Phone)?);
    for (index, m) in signed.messages.iter().enumerate() {
        let at = format!("signed_messages.{}", m.name);
        if m.seq != index as u64 {
            return Err(format!("{at}: messages must be in sequence order"));
        }
        let input = workstation_message_signing_input(
            &file.workstation_id,
            &file.device_id,
            &session_id,
            0,
            m.seq,
            m.message.as_bytes(),
        );
        if hex::encode(&input) != m.signing_input_hex || join(&m.signing_input_parts)? != input {
            return Err(format!("{at}: signing input differs"));
        }
        let signature = identity.sign(&input);
        if hex::encode(signature) != m.signature_hex {
            return Err(format!("{at}: signature differs"));
        }
        if hex::encode([&signature[..], m.message.as_bytes()].concat()) != m.payload_hex {
            return Err(format!("{at}: the payload is not the signature followed by the message"));
        }
        let sign = |bytes: &[u8]| identity.sign(bytes);
        let nonce: [u8; 24] = unhex_n(&m.nonce_hex)?;
        let prepared = match m.compression {
            0 => workstation.prepare_seal_signed_with_nonce(m.message.as_bytes(), &sign, nonce),
            1 => workstation.prepare_seal_signed_deflated_with_nonce(m.message.as_bytes(), &sign, nonce),
            other => return Err(format!("{at}: compression {other}")),
        }
        .map_err(|e| format!("{at}: {e}"))?;
        workstation.commit_seal(&prepared).map_err(|e| format!("{at}: {e}"))?;
        if hex::encode(&prepared.envelope) != m.envelope_hex {
            return Err(format!("{at}: the library seals to different bytes"));
        }
        // The envelope is the documented one for the framed plaintext
        // given: the compression byte, the length of what follows, and the
        // payload or its stream.
        let mut framed = unhex(&m.framed_unpadded_hex)?;
        let rest = framed.len().checked_sub(5).ok_or_else(|| format!("{at}: framed plaintext too short"))?;
        if framed[0] != m.compression || framed[1..5] != (rest as u32).to_be_bytes() {
            return Err(format!("{at}: framing differs"));
        }
        if m.compression == 0 && hex::encode(&framed[5..]) != m.payload_hex {
            return Err(format!("{at}: the framed plaintext does not hold the payload"));
        }
        if m.compression == 1 && (framed[5..10] != [0x00, 0x40, 0x00, 0xbf, 0xff] || framed[10..74] != signature) {
            return Err(format!("{at}: the stream does not start with the stored signature"));
        }
        framed.resize(framed.len().div_ceil(manual::PAD_BLOCK) * manual::PAD_BLOCK, 0);
        let chain = manual::chain_key_at(&unhex_n(&file.workstation_to_phone_chain_key_hex)?, m.seq);
        let header = manual::header(0, &session_id, 0, m.seq);
        let aad = manual::associated_data(&header, &file.workstation_id, &file.device_id);
        if manual::seal_framed(&manual::message_key(&chain), &header, &nonce, &aad, &framed) != prepared.envelope {
            return Err(format!("{at}: the hand-built envelope differs from the library's"));
        }
        let opened = phone.open_signed(&prepared.envelope, &public).map_err(|e| format!("{at}: phone refuses: {e}"))?;
        if opened != m.message.as_bytes() {
            return Err(format!("{at}: the phone read another message"));
        }
        // The messages are real ones: they parse, the last as an unknown type.
        if serde_json::from_slice::<WorkstationMessage>(&opened).is_err() {
            return Err(format!("{at}: not a workstation message"));
        }
    }
    let Some(first) = signed.messages.first() else {
        return Err("signed_messages: no message".into());
    };
    for r in &signed.rejections {
        let at = format!("signed_messages.{}", r.name);
        let mut phone = new(Role::Phone)?;
        let envelope = unhex(&r.envelope_hex)?;
        // The envelope itself is sound: it holds the payload given.
        if hex::encode(phone.clone().open_payload(&envelope).map_err(|e| format!("{at}: {e}"))?) != r.payload_hex {
            return Err(format!("{at}: the envelope holds another payload"));
        }
        let before = phone.to_bytes();
        match phone.open_signed(&envelope, &public) {
            Ok(_) => return Err(format!("{at}: accepted, but must be refused")),
            Err(e) if crypto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!("{at}: refused with {}, expected {}", crypto_error_name(&e), r.expected_error))
            }
        }
        if phone.to_bytes() != before {
            return Err(format!("{at}: a refused message changed the state"));
        }
        let opened = phone
            .open_signed(&unhex(&first.envelope_hex)?, &public)
            .map_err(|e| format!("{at}: the workstation's own message no longer opens: {e}"))?;
        if opened != first.message.as_bytes() {
            return Err(format!("{at}: the workstation's own message reads differently"));
        }
    }
    Ok(())
}
