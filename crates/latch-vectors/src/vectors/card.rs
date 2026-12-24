//! `vectors/card.json`: the sealed state of the card, what a phone reads
//! out of a state, what a state says of a waiting request, and the push
//! that carries one to an Android app.

use latch_crypto::card::CardKey;
use latch_proto::card::{
    CardEntry, CardPush, CardQuestion, CardRequest, CardState, CardWork, CARD_FULL_PLAINTEXT_LEN,
    CARD_SHORT_PLAINTEXT_LEN,
};
use latch_proto::event::{Event, EventType, RiskLevel};
use latch_proto::json_text::JsonText;
use serde::{Deserialize, Serialize};

use crate::parts::{crypto_error_name, join, proto_error_name, unhex, unhex_n, Part, Parts};
use crate::{fixtures, manual};

/// The key of the vectors (fake).
pub const CARD_KEY: [u8; 32] = [0x44; 32];
/// Two minutes after the example request was made.
const SAID_AT: u64 = fixtures::ISSUED_AT + 120_000;
/// Ten minutes before it.
const WORK_BEGAN: u64 = fixtures::ISSUED_AT - 600_000;

/// Contents of `vectors/card.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Workstation identifier the key is bound to.
    pub workstation_id: String,
    /// Device identifier the key is bound to.
    pub device_id: String,
    /// Identifier of the session the key came with.
    pub session_id_hex: String,
    /// The card key (fake). `pairing.json` has the one its handshake gives.
    pub card_key_hex: String,
    /// The associated data of every sealed state, split into fields.
    pub associated_data_parts: Vec<Part>,
    /// States that MUST open.
    pub sealed: Vec<SealedVector>,
    /// Sealed states that MUST NOT open.
    pub rejections: Vec<SealedRejection>,
    /// Texts of a state, and what a phone reads.
    pub reading: Vec<ReadingCase>,
    /// Waiting requests, and what the two forms of a state say of them.
    pub questions: Vec<QuestionCase>,
    /// Pushes an Android app MUST read.
    pub pushes: Vec<PushCase>,
    /// Pushes that are not about the card, or can't be read.
    pub push_rejections: Vec<PushRejection>,
}

/// One sealed state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedVector {
    /// Short name.
    pub name: String,
    /// `full` or `short`.
    pub form: String,
    /// The 24-byte nonce.
    pub nonce_hex: String,
    /// The JSON text of the state. In the plaintext, its length stands
    /// before it in two bytes, and zeros fill the rest.
    pub text: String,
    /// Length of the plaintext.
    pub plaintext_len: usize,
    /// The sealed state.
    pub sealed_hex: String,
}

/// One sealed state that must not open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The bytes.
    pub sealed_hex: String,
    /// The error the check returns.
    pub expected_error: String,
}

/// One text of a state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadingCase {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The text as it was sealed.
    pub text: String,
    /// The same state as this version writes what it read.
    pub reads_as: String,
}

/// One waiting request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionCase {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The event as the phone gets it, as JSON text.
    pub event: String,
    /// The text of the full form.
    pub full_text: String,
    /// The text of the short form.
    pub short_text: String,
}

/// One push to an Android app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushCase {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The data of the push, as one JSON object.
    pub json: String,
    /// The device it is for.
    pub device_id: String,
    /// The sealed state, or null when there is no card any more.
    pub state_hex: Option<String>,
    /// Since when the workstation is away, or null.
    pub away_since_unix_ms: Option<u64>,
}

/// One push that is no push about the card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRejection {
    /// Short name.
    pub name: String,
    /// The data of the push, as one JSON object.
    pub json: String,
    /// The error the reader returns.
    pub expected_error: String,
}

fn associated_data(workstation_id: &str, device_id: &str, session_id: &[u8; 16]) -> Parts {
    Parts::new()
        .raw("label", b"latch/v1/card\0")
        .raw("version", &[1])
        .raw("session_id", session_id)
        .field("workstation_id", workstation_id.as_bytes())
        .field("device_id", device_id.as_bytes())
}

fn waiting(question: CardQuestion) -> CardState {
    let work = CardWork::WaitingForYou {
        pending_count: 1,
        first_expires_at_unix_ms: fixtures::EXPIRES_AT,
        running_count: 2,
        work_began_at_unix_ms: WORK_BEGAN,
        question,
    };
    CardState { said_at_unix_ms: SAID_AT, work }
}

/// The state while `event` waits.
fn asks(event: &Event) -> CardState {
    waiting(CardQuestion::Asked(Box::new(CardRequest::of(event))))
}

/// The state in the examples: the example approval request waits.
pub fn example_state() -> CardState {
    asks(&fixtures::approval_event(RiskLevel::Medium))
}

/// The example state, sealed in its full form and in its short one.
pub fn example_sealed() -> [Vec<u8>; 2] {
    let state = example_state();
    let sealed = key().seal_with_nonces(&state, [[0x66; 24], [0x67; 24]]).expect("the example fits");
    [sealed.full, sealed.short]
}

fn key() -> CardKey {
    CardKey::from_parts(&fixtures::workstation_id(), &fixtures::device_id(), fixtures::SESSION_ID, CARD_KEY)
}

fn events() -> Vec<(&'static str, &'static str, Event)> {
    let base = || fixtures::approval_event(RiskLevel::Medium);
    let with_command = |command: String| {
        let mut event = base();
        let action = event.action.as_mut().expect("an approval has an action");
        action.command = Some(command);
        event.integrity.action_sha256 = Some(action.digest());
        event
    };
    let mut edit = base();
    edit.diff_summary = fixtures::diff_event_inline().diff_summary;
    let action = edit.action.as_mut().expect("an approval has an action");
    action.tool = "edit".into();
    action.command = None;
    action.args = Some(JsonText::new(r#"{"file_path":"/src/billing-service/src/retry.rs"}"#).expect("JSON text"));
    edit.integrity.action_sha256 = Some(action.digest());
    let mut hidden = with_command("curl -H 'authorization: <redacted>' https://api.example/v1/jobs".into());
    // The digest covers the text without its secret replaced.
    hidden.integrity.action_sha256 = Some([0x3d; 32]);
    hidden.redacted = true;
    hidden.action.as_mut().expect("an approval has an action").redacted = true;
    let loop_event = fixtures::loop_event();
    assert_eq!(loop_event.event_type, EventType::LoopDetected);
    vec![
        ("whole", "Everything the digest covers fits: a phone may offer to let the action run.", base()),
        (
            "with_a_diff",
            "The event holds a diff, which a card does not: the file is named, and the diff is read in the app.",
            edit,
        ),
        (
            "with_a_secret_hidden",
            "Something in the command was replaced, so it is not all of the command. It is shown, and a phone offers \
             no yes.",
            hidden,
        ),
        (
            "command_fits_alone",
            "The action does not fit whole and its command does.",
            with_command(format!("echo {}", "a".repeat(560))),
        ),
        (
            "command_does_not_fit",
            "Not even the command fits. It is never cut: the state says that the text is not here.",
            with_command(format!("echo {}", "a".repeat(900))),
        ),
        ("no_action", "A detected loop has no action, and so no risk level: it counts as HIGH.", loop_event),
    ]
}

fn read(text: &str) -> Result<CardState, String> {
    serde_json::from_str(text).map_err(|e| format!("not a state: {e}"))
}

fn write(state: &CardState) -> String {
    serde_json::to_string(state).expect("a state serialises")
}

/// Builds the file.
pub fn generate() -> CardFile {
    let (workstation_id, device_id) = (fixtures::workstation_id(), fixtures::device_id());
    let parts = associated_data(&workstation_id, &device_id, &fixtures::SESSION_ID);
    let aad = parts.bytes();
    let seal = |key: &[u8; 32], aad: &[u8], text: &[u8], len: usize| {
        manual::seal_card(key, &[0x66; 24], aad, &manual::frame_card(text, len))
    };

    let state = |work: CardWork| CardState { said_at_unix_ms: SAID_AT, work };
    let work_began_at_unix_ms = WORK_BEGAN;
    let states = [
        ("waiting_for_you", example_state()),
        ("blocked", state(CardWork::Blocked { running_count: 1, work_began_at_unix_ms })),
        ("running", state(CardWork::Running { running_count: 2, work_began_at_unix_ms })),
        (
            "unknown",
            state(CardWork::Unknown {
                since_unix_ms: SAID_AT - 60_000,
                work_began_at_unix_ms: Some(work_began_at_unix_ms),
            }),
        ),
        ("done", state(CardWork::Done { since_unix_ms: SAID_AT - 5_000 })),
    ];
    let mut sealed = Vec::new();
    for (index, (name, state)) in states.iter().enumerate() {
        for (form, text, plaintext_len) in [
            ("full", state.full_text(), CARD_FULL_PLAINTEXT_LEN),
            ("short", state.short_text(), CARD_SHORT_PLAINTEXT_LEN),
        ] {
            let nonce = [0x70 + sealed.len() as u8; 24];
            let framed = manual::frame_card(text.as_bytes(), plaintext_len);
            sealed.push(SealedVector {
                name: format!("{name}_{form}"),
                form: form.into(),
                nonce_hex: hex::encode(nonce),
                sealed_hex: hex::encode(manual::seal_card(&CARD_KEY, &nonce, &aad, &framed)),
                text,
                plaintext_len,
            });
        }
        assert!(index < 5);
    }

    let text = states[2].1.short_text();
    let good = seal(&CARD_KEY, &aad, text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN);
    let mut version = good.clone();
    version[0] = 2;
    let mut changed = good.clone();
    changed[40] ^= 1;
    let foreign = |workstation: &str, device: &str, session: [u8; 16]| {
        let aad = associated_data(workstation, device, &session).bytes();
        seal(&CARD_KEY, &aad, text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN)
    };
    let framed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut framed = manual::frame_card(text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN);
        change(&mut framed);
        manual::seal_card(&CARD_KEY, &[0x66; 24], &aad, &framed)
    };
    let reject = |name: &str, description: &str, sealed: &[u8], error: &str| SealedRejection {
        name: name.into(),
        description: description.into(),
        sealed_hex: hex::encode(sealed),
        expected_error: error.into(),
    };
    let length = "envelope: a sealed state has another length";
    let framing = "envelope: bad plaintext framing";
    let rejections = vec![
        reject("empty", "No bytes.", &[], length),
        reject("one_byte_short", "The last byte is missing.", &good[..good.len() - 1], length),
        reject("one_byte_more", "A byte follows.", &[&good[..], &[0]].concat(), length),
        reject("another_version", "The first byte is 2.", &version, "envelope: unsupported version"),
        reject("altered", "One bit of the ciphertext is another.", &changed, "authentication"),
        reject(
            "another_key",
            "Sealed with another key.",
            &seal(&[0x45; 32], &aad, text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN),
            "authentication",
        ),
        reject(
            "another_workstation",
            "Sealed with the key and another workstation's name.",
            &foreign(&fixtures::id("wks_", 2), &device_id, fixtures::SESSION_ID),
            "authentication",
        ),
        reject(
            "another_device",
            "Sealed with the key and another device's name.",
            &foreign(&workstation_id, &fixtures::other_device_id(), fixtures::SESSION_ID),
            "authentication",
        ),
        reject(
            "another_session",
            "Sealed with the key and another session's name.",
            &foreign(&workstation_id, &device_id, fixtures::OTHER_SESSION_ID),
            "authentication",
        ),
        reject("text_too_long", "The length says more than there is.", &framed(&|f| f[0] = 0xff), framing),
        reject(
            "not_filled_with_zeros",
            "A byte behind the text is not zero.",
            &framed(&|f| *f.last_mut().expect("not empty") = 1),
            framing,
        ),
        reject(
            "not_a_state",
            "The text is JSON and has no time.",
            &seal(&CARD_KEY, &aad, br#"{"status":"done"}"#, CARD_SHORT_PLAINTEXT_LEN),
            "envelope: not a state of the card",
        ),
    ];

    let reading = [
        (
            "another_status",
            "A status this version does not know is read as unknown, since the time of the state.",
            format!(r#"{{"said_at_unix_ms":{SAID_AT},"status":"on_a_break","running_count":1}}"#),
        ),
        (
            "waiting_without_a_number",
            "What a status needs is missing: read as unknown.",
            format!(
                r#"{{"said_at_unix_ms":{SAID_AT},"status":"waiting_for_you","first_expires_at_unix_ms":{},"work_began_at_unix_ms":{WORK_BEGAN}}}"#,
                fixtures::EXPIRES_AT
            ),
        ),
        (
            "running_without_a_beginning",
            "The same for an agent that works.",
            format!(r#"{{"said_at_unix_ms":{SAID_AT},"status":"running","running_count":1}}"#),
        ),
        (
            "an_end_to_come",
            "A time later than the state itself counts as the time of the state.",
            format!(r#"{{"said_at_unix_ms":{SAID_AT},"status":"done","since_unix_ms":{}}}"#, SAID_AT + 1),
        ),
        (
            "another_member",
            "A member this version does not know is ignored.",
            format!(
                r#"{{"said_at_unix_ms":{SAID_AT},"status":"done","since_unix_ms":{SAID_AT},"mood":"good"}}"#
            ),
        ),
        (
            "a_question_with_another_text",
            "The text is said to be whole and is not the one the digest is over: the question is not here.",
            write(&example_state()).replace("migrate deploy", "migrate status"),
        ),
        (
            "a_question_of_another_kind",
            "A form of `text` this version does not know: the question is not here.",
            write(&example_state()).replace(r#""text":"whole""#, r#""text":"summary""#),
        ),
    ]
    .into_iter()
    .map(|(name, description, text)| ReadingCase {
        name: name.into(),
        description: description.into(),
        reads_as: write(&read(&text).expect("the example is a state")),
        text,
    })
    .collect();

    let questions = events()
        .into_iter()
        .map(|(name, description, event)| QuestionCase {
            name: name.into(),
            description: description.into(),
            event: serde_json::to_string(&event).expect("an event serialises"),
            full_text: asks(&event).full_text(),
            short_text: asks(&event).short_text(),
        })
        .collect();

    let [full, _] = example_sealed();
    let push = |name: &str, description: &str, entry: Option<CardEntry>| PushCase {
        name: name.into(),
        description: description.into(),
        state_hex: entry.as_ref().map(|entry| hex::encode(&entry.state)),
        away_since_unix_ms: entry.as_ref().and_then(|entry| entry.away_since_unix_ms),
        json: CardPush { device_id: fixtures::device_id(), entry }.to_json(),
        device_id: fixtures::device_id(),
    };
    let pushes = vec![
        push("state", "A new state.", Some(CardEntry { state: full.clone(), away_since_unix_ms: None })),
        push(
            "away",
            "The workstation is away: its last state, and since when.",
            Some(CardEntry { state: full, away_since_unix_ms: Some(SAID_AT + 90_000) }),
        ),
        push("no_card", "The workstation needs no card any more.", None),
    ];
    let push_rejections = [
        ("another_version", format!(r#"{{"v":"2","k":"card","d":"{device_id}"}}"#), "not a push about the card"),
        ("another_kind", format!(r#"{{"v":"1","k":"alert","d":"{device_id}"}}"#), "not a push about the card"),
        ("no_device", r#"{"v":"1","k":"card"}"#.to_owned(), "not a push about the card"),
        ("bad_device", r#"{"v":"1","k":"card","d":"a/b"}"#.to_owned(), "d is not an identifier"),
        ("away_without_a_state", format!(r#"{{"v":"1","k":"card","d":"{device_id}","a":"5"}}"#), "a without l"),
    ]
    .map(|(name, json, error)| PushRejection { name: name.into(), json, expected_error: format!("push_body: {error}") })
    .to_vec();

    CardFile {
        description: "The sealed state of the card: how a workstation tells a phone how its agents are, for the \
                      phone's lock screen."
            .into(),
        notes: vec![
            "All keys are fake: one byte repeated.".into(),
            "A sealed state is the version byte 1, the 24-byte nonce, and the XChaCha20-Poly1305 ciphertext with its \
             16-byte tag. The plaintext is the length of the text in two bytes, big-endian, the text, and zeros up to \
             plaintext_len."
                .into(),
            "A phone compares what it read, not the text: the order of members in a JSON object means nothing.".into(),
            "Only a question whose text is `whole` may be answered with a yes from the card, and only where the \
             phone's rule for a notification allows it."
                .into(),
        ],
        workstation_id,
        device_id,
        session_id_hex: hex::encode(fixtures::SESSION_ID),
        card_key_hex: hex::encode(CARD_KEY),
        associated_data_parts: parts.into_vec(),
        sealed,
        rejections,
        reading,
        questions,
        pushes,
        push_rejections,
    }
}

/// Checks a loaded file.
pub fn verify(file: &CardFile) -> Result<(), String> {
    let session_id = unhex_n(&file.session_id_hex)?;
    let raw_key: [u8; 32] = unhex_n(&file.card_key_hex)?;
    let key = CardKey::from_parts(&file.workstation_id, &file.device_id, session_id, raw_key);
    let aad = join(&file.associated_data_parts)?;
    for v in &file.sealed {
        let nonce: [u8; 24] = unhex_n(&v.nonce_hex)?;
        let sealed = unhex(&v.sealed_hex)?;
        let framed = manual::frame_card(v.text.as_bytes(), v.plaintext_len);
        if manual::seal_card(&raw_key, &nonce, &aad, &framed) != sealed {
            return Err(format!("{}: the sealed state differs", v.name));
        }
        let state = key.open(&sealed).map_err(|e| format!("{}: does not open: {e}", v.name))?;
        if state != read(&v.text)? {
            return Err(format!("{}: another state", v.name));
        }
        // The library seals the same bytes.
        let both = key.seal_with_nonces(&state, [nonce, nonce]).map_err(|e| format!("{}: {e}", v.name))?;
        let library = match v.form.as_str() {
            "full" => both.full,
            "short" => both.short,
            other => return Err(format!("{}: unknown form {other}", v.name)),
        };
        if library != sealed {
            return Err(format!("{}: the library seals something else", v.name));
        }
    }
    for r in &file.rejections {
        let error = match key.open(&unhex(&r.sealed_hex)?) {
            Ok(_) => return Err(format!("{}: opened", r.name)),
            Err(error) => crypto_error_name(&error),
        };
        if error != r.expected_error {
            return Err(format!("{}: refused with {error}", r.name));
        }
    }
    for case in &file.reading {
        if read(&case.text)? != read(&case.reads_as)? || write(&read(&case.text)?) != case.reads_as {
            return Err(format!("{}: read as something else", case.name));
        }
    }
    for case in &file.questions {
        let event: Event = serde_json::from_str(&case.event).map_err(|e| format!("{}: {e}", case.name))?;
        let state = asks(&event);
        if state.full_text() != case.full_text || state.short_text() != case.short_text {
            return Err(format!("{}: another text", case.name));
        }
        if read(&case.short_text)? != waiting(CardQuestion::NotHere) {
            return Err(format!("{}: the short form says more", case.name));
        }
    }
    for case in &file.pushes {
        let push = CardPush::from_json(case.json.as_bytes()).map_err(|e| format!("{}: {e}", case.name))?;
        let state_hex = push.entry.as_ref().map(|entry| hex::encode(&entry.state));
        let away = push.entry.as_ref().and_then(|entry| entry.away_since_unix_ms);
        if (&push.device_id, state_hex, away) != (&case.device_id, case.state_hex.clone(), case.away_since_unix_ms) {
            return Err(format!("{}: read as something else", case.name));
        }
    }
    for case in &file.push_rejections {
        match CardPush::from_json(case.json.as_bytes()) {
            Ok(_) => return Err(format!("{}: read", case.name)),
            Err(error) if proto_error_name(&error) != case.expected_error => {
                return Err(format!("{}: refused with {}", case.name, proto_error_name(&error)))
            }
            Err(_) => {}
        }
    }
    Ok(())
}
