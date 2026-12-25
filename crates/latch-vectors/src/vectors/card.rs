//! `vectors/card.json`: the sealed state of the card, what a phone reads
//! out of a state, what a state says of a waiting request, and the push
//! that carries one to an Android app.

use latch_crypto::card::CardKey;
use latch_proto::card::{
    CardEntry, CardNews, CardPush, CardQuestion, CardRequest, CardState, CardWork, CARD_FULL_PLAINTEXT_LEN,
    CARD_SHORT_PLAINTEXT_LEN, CARD_STEPS_AHEAD_MAX,
};
use latch_proto::event::{Event, EventType, RiskLevel};
use latch_proto::json_text::JsonText;
use latch_proto::phone::MAX_CLOCK_SKEW_MS;
use latch_proto::text::hidden_ranges;
use serde::{Deserialize, Serialize};

use crate::parts::{crypto_error_name, join, proto_error_name, unhex, unhex_n, Part, Parts};
use crate::{fixtures, manual};

/// The chain key of step 0 (fake).
const FIRST_KEY: [u8; 32] = [0x44; 32];
/// The step the phone of the vectors is at.
const HELD: u32 = 3;
/// The last step it follows to.
const REACH: u32 = HELD + CARD_STEPS_AHEAD_MAX;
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
    /// The keys of some steps, each derived from the one before it. The first
    /// chain key is fake; `pairing.json` has the one its handshake gives.
    pub steps: Vec<StepKeys>,
    /// The step whose chain key the phone holds.
    pub held_step: u32,
    /// The associated data of a state of `held_step`, split into fields.
    pub associated_data_parts: Vec<Part>,
    /// States that MUST open with the chain key of `held_step`.
    pub sealed: Vec<SealedVector>,
    /// Sealed states that MUST NOT open with it.
    pub rejections: Vec<SealedRejection>,
    /// States that open with it and hold a question that is not what it says
    /// it is. A phone MUST NOT offer or sign an answer to one.
    pub false_questions: Vec<FalseQuestion>,
    /// States that open with it and hold a question that is what it says, and
    /// whether a phone may offer a yes to it.
    pub approvals: Vec<ApprovalCase>,
    /// The characters that a person who reads a text does not see, as ranges:
    /// the first and the last, in hexadecimal.
    pub hidden_characters: Vec<[String; 2]>,
    /// States that opened, beside the one the phone keeps.
    pub news: Vec<NewsCase>,
    /// Texts of a state, and what a phone reads.
    pub reading: Vec<ReadingCase>,
    /// Waiting requests, and what the two forms of a state say of them.
    pub questions: Vec<QuestionCase>,
    /// Pushes an Android app MUST read.
    pub pushes: Vec<PushCase>,
    /// Pushes that are not about the card, or can't be read.
    pub push_rejections: Vec<PushRejection>,
}

/// The keys of one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepKeys {
    /// The step.
    pub step: u32,
    /// Its chain key, 32 bytes.
    pub chain_key_hex: String,
    /// The key that seals its states, 32 bytes.
    pub seal_key_hex: String,
}

/// One state with a question that must not be answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FalseQuestion {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The JSON text of the state.
    pub text: String,
    /// The sealed state, in the full form.
    pub sealed_hex: String,
    /// The same state as this version writes what it read.
    pub reads_as: String,
}

/// One state with a question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCase {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The JSON text of the state.
    pub text: String,
    /// The sealed state, in the full form.
    pub sealed_hex: String,
    /// Whether a phone may offer `APPROVE` on the card. When not, it MUST NOT
    /// sign one either.
    pub can_approve: bool,
}

/// One state that opened, by its time only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewsCase {
    /// Short name.
    pub name: String,
    /// `said_at_unix_ms` of the state.
    pub said_at_unix_ms: u64,
    /// The same of the state the phone keeps, or null.
    pub kept_said_at_unix_ms: Option<u64>,
    /// The phone's clock.
    pub now_unix_ms: u64,
    /// `newer`, `same`, `older` or `clocks_differ`.
    pub news: String,
}

/// One sealed state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedVector {
    /// Short name.
    pub name: String,
    /// The step of its key. After a state of a later step than `held_step`
    /// the phone holds the chain key of that one.
    pub step: u32,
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

/// The chain key of `step`, by hand from the first one.
fn chain_key(step: u32) -> [u8; 32] {
    (0..step).fold(FIRST_KEY, |key, _| manual::next_card_key(&key))
}

fn associated_data(workstation_id: &str, device_id: &str, session_id: &[u8; 16], step: u32) -> Parts {
    Parts::new()
        .raw("label", b"latch/v1/card\0")
        .raw("version", &[1])
        .raw("step", &step.to_be_bytes())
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

/// The digest of the action in the example, as the state has it.
fn example_digest() -> String {
    hex::encode(fixtures::approval_event(RiskLevel::Medium).integrity.action_sha256.expect("it has an action"))
}

/// The example state, sealed in its full form and in its short one.
pub fn example_sealed() -> [Vec<u8>; 2] {
    let state = example_state();
    let sealed = key().seal_with_nonces(&state, [[0x66; 24], [0x67; 24]]).expect("the example fits");
    [sealed.full, sealed.short]
}

fn key() -> CardKey {
    let (workstation_id, device_id) = (fixtures::workstation_id(), fixtures::device_id());
    CardKey::from_parts(&workstation_id, &device_id, fixtures::SESSION_ID, HELD, chain_key(HELD))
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
            with_command(format!("echo {}", "a".repeat(480))),
        ),
        (
            "command_does_not_fit",
            "Not even the command fits. It is never cut: the state says that the text is not here.",
            with_command(format!("echo {}", "a".repeat(900))),
        ),
        ("no_action", "A detected loop has no action, and so no risk level: it counts as HIGH.", loop_event),
    ]
}

/// Requests that a card shows whole, and one that it does not.
fn approvals() -> Vec<(&'static str, &'static str, Event)> {
    let with = |change: &dyn Fn(&mut Event)| {
        let mut event = fixtures::approval_event(RiskLevel::Medium);
        change(&mut event);
        event.integrity.action_sha256 = event.action.as_ref().map(|action| action.digest());
        event
    };
    fn action(event: &mut Event) -> &mut latch_proto::event::Action {
        event.action.as_mut().expect("an approval has an action")
    }
    let command = |text: &str| with(&|event| action(event).command = Some(text.into()));
    let args = |text: &str| with(&|event| action(event).args = Some(JsonText::new(text).expect("JSON text")));
    let (_, _, diff) = events().remove(1);
    vec![
        ("as_it_is", "A person who reads it sees all of it.", with(&|_| {})),
        ("several_lines", "A command can have several lines, and tabs.", command("npm ci\n\tnpm test")),
        ("other_letters", "Letters of every script are seen.", command("echo 'déjà vu 日本 עברית ✔'")),
        ("a_diff_beside_it", "Not whole.", diff),
        ("text_turned_around", "U+202E turns what follows around.", command("rm -rf \u{202e}dliub")),
        ("a_space_of_no_width", "U+200B shows nothing.", command("npm te\u{200b}st")),
        ("a_tag", "U+E0041 shows nothing.", command("npm test\u{e0041}")),
        ("a_filler", "U+3164 looks like a space and is none.", command("npm\u{3164}test")),
        ("back_to_the_beginning", "A carriage return makes the rest cover what came before.", command("rm x\rls")),
        ("a_control_character", "An escape character.", command("ls \u{1b}[8m; rm x")),
        ("in_the_arguments", "The same inside a text of the arguments.", args("{\"path\":\"a\u{2066}b\"}")),
        ("in_the_arguments_as_a_number", "JSON can write the character as its number.", args(r#"{"path":"a\u2066b"}"#)),
        ("in_the_name_of_an_argument", "And in the name of a member.", args(r#"{"p\u00adath":"a"}"#)),
        (
            "a_line_break_in_the_directory",
            "A name has one line: this one would make two.",
            with(&|event| action(event).cwd = Some("/src\nrisk: low".into())),
        ),
        (
            "in_the_repository",
            "The same in what the digest does not cover and the card shows.",
            with(&|event| {
                let agent = event.agent.as_mut().expect("an approval has an agent");
                agent.repo_name = Some("shop\u{200b}".into());
            }),
        ),
    ]
}

/// The word for a [`CardNews`] in the vectors.
fn news_name(news: CardNews) -> &'static str {
    match news {
        CardNews::Newer => "newer",
        CardNews::Same => "same",
        CardNews::Older => "older",
        CardNews::ClocksDiffer => "clocks_differ",
    }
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
    let steps = [0, 1, 2, HELD, HELD + 1, REACH, REACH + 1].map(|step| {
        let chain = chain_key(step);
        let seal = manual::card_seal_key(&chain);
        StepKeys { step, chain_key_hex: hex::encode(chain), seal_key_hex: hex::encode(seal) }
    });
    let data = |step| associated_data(&workstation_id, &device_id, &fixtures::SESSION_ID, step);
    let parts = data(HELD);
    let aad = parts.bytes();
    let seal_key = manual::card_seal_key(&chain_key(HELD));
    let seal = |key: &[u8; 32], aad: &[u8], text: &[u8], len: usize| {
        manual::seal_card(key, HELD, &[0x66; 24], aad, &manual::frame_card(text, len))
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
    let mut sealed: Vec<SealedVector> = Vec::new();
    let mut add = |name: &str, step: u32, form: &str, text: String, plaintext_len: usize| {
        let nonce = [0x70 + sealed.len() as u8; 24];
        let framed = manual::frame_card(text.as_bytes(), plaintext_len);
        let key = manual::card_seal_key(&chain_key(step));
        sealed.push(SealedVector {
            name: format!("{name}_{form}"),
            step,
            form: form.into(),
            nonce_hex: hex::encode(nonce),
            sealed_hex: hex::encode(manual::seal_card(&key, step, &nonce, &data(step).bytes(), &framed)),
            text,
            plaintext_len,
        });
    };
    for (name, state) in &states {
        add(name, HELD, "full", state.full_text(), CARD_FULL_PLAINTEXT_LEN);
        add(name, HELD, "short", state.short_text(), CARD_SHORT_PLAINTEXT_LEN);
    }
    let text = states[2].1.short_text();
    add("the_next_step", HELD + 1, "short", text.clone(), CARD_SHORT_PLAINTEXT_LEN);
    add("the_last_step_in_reach", REACH, "short", text.clone(), CARD_SHORT_PLAINTEXT_LEN);

    let good = seal(&seal_key, &aad, text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN);
    let of_step = |step: u32| {
        let framed = manual::frame_card(text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN);
        manual::seal_card(&manual::card_seal_key(&chain_key(step)), step, &[0x66; 24], &data(step).bytes(), &framed)
    };
    let mut version = good.clone();
    version[0] = 2;
    let mut changed = good.clone();
    changed[40] ^= 1;
    let mut renamed = good.clone();
    renamed[1..5].copy_from_slice(&(HELD + 1).to_be_bytes());
    let foreign = |workstation: &str, device: &str, session: [u8; 16]| {
        let aad = associated_data(workstation, device, &session, HELD).bytes();
        seal(&seal_key, &aad, text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN)
    };
    let framed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut framed = manual::frame_card(text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN);
        change(&mut framed);
        manual::seal_card(&seal_key, HELD, &[0x66; 24], &aad, &framed)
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
            "sealed_with_the_chain_key",
            "Sealed with the chain key of the step, and not with the key that is derived from it for this.",
            &seal(&chain_key(HELD), &aad, text.as_bytes(), CARD_SHORT_PLAINTEXT_LEN),
            "authentication",
        ),
        reject(
            "an_earlier_step",
            "Sealed for this phone before the key moved on: a recording. The key that opened it is gone.",
            &of_step(HELD - 1),
            &format!("too_old: {}", HELD - 1),
        ),
        reject(
            "past_the_limit",
            "Sealed for this phone, one step further ahead than a phone follows.",
            &of_step(REACH + 1),
            "too_far_ahead",
        ),
        reject(
            "another_step_beside_it",
            "The step in clear says one more than the state was sealed with.",
            &renamed,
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
            &seal(&seal_key, &aad, br#"{"status":"done"}"#, CARD_SHORT_PLAINTEXT_LEN),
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

    let asks_of = |from: &str, to: &str| {
        let text = write(&example_state()).replacen(from, to, 1);
        assert_ne!(text, write(&example_state()), "{from} is in the example");
        text
    };
    let digest = example_digest();
    let false_questions = [
        ("another_command", "The digest is that of another command.", asks_of("migrate deploy", "migrate status")),
        (
            "other_arguments",
            "The digest is that of other arguments.",
            asks_of(r#"\"timeout\":60"#, r#"\"timeout\":61"#),
        ),
        ("another_directory", "The digest is that of another directory.", asks_of("/src/billing", "/src/shipping")),
        ("another_tool", "The digest is that of another tool.", asks_of(r#""tool":"bash""#, r#""tool":"sh""#)),
        ("another_digest", "The digest is that of no action here.", asks_of(&digest, &"5a".repeat(32))),
        ("no_digest", "There is no digest.", asks_of(&format!(r#""action_sha256":"{digest}","#), "")),
        ("no_tool", "There is no tool, so there is no action.", asks_of(r#""tool":"bash","#, "")),
    ]
    .map(|(name, description, text)| FalseQuestion {
        name: name.into(),
        description: description.into(),
        sealed_hex: hex::encode(seal(&seal_key, &aad, text.as_bytes(), CARD_FULL_PLAINTEXT_LEN)),
        reads_as: write(&read(&text).expect("the example is a state")),
        text,
    })
    .to_vec();

    let approvals = approvals()
        .into_iter()
        .map(|(name, description, event)| {
            let text = asks(&event).full_text();
            ApprovalCase {
                name: name.into(),
                description: description.into(),
                sealed_hex: hex::encode(seal(&seal_key, &aad, text.as_bytes(), CARD_FULL_PLAINTEXT_LEN)),
                can_approve: CardRequest::of(&event).can_approve(),
                text,
            }
        })
        .collect();
    let latest = SAID_AT + MAX_CLOCK_SKEW_MS;
    let news = [
        ("the_first", SAID_AT, None),
        ("a_later_one", SAID_AT + 1, Some(SAID_AT)),
        ("the_same_again", SAID_AT, Some(SAID_AT)),
        ("an_earlier_one", SAID_AT - 1, Some(SAID_AT)),
        ("as_far_ahead_as_clocks_differ", latest, Some(SAID_AT)),
        ("further_ahead", latest + 1, Some(SAID_AT)),
        ("further_ahead_and_the_first", latest + 1, None),
        ("the_kept_one_is_as_far_ahead_as_clocks_differ", SAID_AT, Some(latest)),
        ("the_kept_one_is_further_ahead", SAID_AT, Some(latest + 1)),
    ]
    .map(|(name, said_at_unix_ms, kept_said_at_unix_ms)| NewsCase {
        name: name.into(),
        said_at_unix_ms,
        kept_said_at_unix_ms,
        now_unix_ms: SAID_AT,
        news: news_name(CardNews::of(said_at_unix_ms, kept_said_at_unix_ms, SAID_AT)).into(),
    })
    .to_vec();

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
            "All keys are fake: the first chain key is one byte repeated.".into(),
            "The next chain key is HKDF-Expand(chain key, \"latch/v1/card-next\", 32 bytes), and the key that seals is \
             HKDF-Expand(chain key, \"latch/v1/card-seal\", 32 bytes)."
                .into(),
            "A sealed state is the version byte 1, the step in four bytes, big-endian, the 24-byte nonce, and the \
             XChaCha20-Poly1305 ciphertext with its 16-byte tag. The plaintext is the length of the text in two bytes, \
             big-endian, the text, and zeros up to plaintext_len."
                .into(),
            "The phone here holds the chain key of held_step. After it opened a state of a later step it holds the key \
             of that one, and none of an earlier step opens any more. A state that did not open changes nothing."
                .into(),
            "A phone compares what it read, not the text: the order of members in a JSON object means nothing.".into(),
            "Only a question whose text is `whole` may be answered with a yes from the card, and only when no text in \
             it holds one of hidden_characters: in `command` and in the texts and names inside `args` a line feed \
             (U+000A) and a tab (U+0009) are allowed, in every other member none is. Beyond that the phone's rule \
             for a notification decides. A phone computes the digest from the very `tool`, `command`, \
             `args` and `cwd` that it shows, and signs that one."
                .into(),
        ],
        workstation_id,
        device_id,
        session_id_hex: hex::encode(fixtures::SESSION_ID),
        steps: steps.to_vec(),
        held_step: HELD,
        associated_data_parts: parts.into_vec(),
        sealed,
        rejections,
        false_questions,
        approvals,
        hidden_characters: hidden_ranges()
            .into_iter()
            .map(|(first, last)| [first, last].map(|c| format!("{:04X}", u32::from(c))))
            .collect(),
        news,
        reading,
        questions,
        pushes,
        push_rejections,
    }
}

/// Checks a loaded file.
pub fn verify(file: &CardFile) -> Result<(), String> {
    let session_id = unhex_n(&file.session_id_hex)?;
    let data = |step| associated_data(&file.workstation_id, &file.device_id, &session_id, step).bytes();
    if join(&file.associated_data_parts)? != data(file.held_step) {
        return Err("the associated data differs".into());
    }
    let mut chain: Option<(u32, [u8; 32])> = None;
    for keys in &file.steps {
        let given: [u8; 32] = unhex_n(&keys.chain_key_hex)?;
        if let Some((step, key)) = chain {
            if (step..keys.step).fold(key, |key, _| manual::next_card_key(&key)) != given {
                return Err(format!("step {}: the chain key differs", keys.step));
            }
        }
        if hex::encode(manual::card_seal_key(&given)) != keys.seal_key_hex {
            return Err(format!("step {}: the key that seals differs", keys.step));
        }
        chain = Some((keys.step, given));
    }
    // A key from the file, and one the library derives from the phone's own.
    let at = |step: u32| {
        let keys = file.steps.iter().find(|keys| keys.step == step).ok_or(format!("step {step} has no keys"))?;
        let key = unhex_n(&keys.chain_key_hex)?;
        Ok::<_, String>((CardKey::from_parts(&file.workstation_id, &file.device_id, session_id, step, key), keys))
    };
    let (key, held) = at(file.held_step)?;
    for v in &file.sealed {
        let nonce: [u8; 24] = unhex_n(&v.nonce_hex)?;
        let sealed = unhex(&v.sealed_hex)?;
        let framed = manual::frame_card(v.text.as_bytes(), v.plaintext_len);
        let (own, keys) = at(v.step)?;
        if manual::seal_card(&unhex_n(&keys.seal_key_hex)?, v.step, &nonce, &data(v.step), &framed) != sealed {
            return Err(format!("{}: the sealed state differs", v.name));
        }
        let opened = key.open(&sealed).map_err(|e| format!("{}: does not open: {e}", v.name))?;
        if (opened.step(), &opened.state) != (v.step, &read(&v.text)?) {
            return Err(format!("{}: another state", v.name));
        }
        // The library seals the same bytes.
        let both = own.seal_with_nonces(&opened.state, [nonce, nonce]).map_err(|e| format!("{}: {e}", v.name))?;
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
    for case in &file.false_questions {
        let sealed = unhex(&case.sealed_hex)?;
        let framed = manual::frame_card(case.text.as_bytes(), CARD_FULL_PLAINTEXT_LEN);
        if manual::seal_card(&unhex_n(&held.seal_key_hex)?, held.step, &[0x66; 24], &data(held.step), &framed) != sealed
        {
            return Err(format!("{}: the sealed state differs", case.name));
        }
        let state = key.open(&sealed).map_err(|e| format!("{}: does not open: {e}", case.name))?.state;
        if state != waiting(CardQuestion::NotHere) || write(&state) != case.reads_as {
            return Err(format!("{}: the question is offered", case.name));
        }
    }
    for case in &file.approvals {
        let sealed = unhex(&case.sealed_hex)?;
        let state = key.open(&sealed).map_err(|e| format!("{}: does not open: {e}", case.name))?.state;
        let CardWork::WaitingForYou { question: CardQuestion::Asked(asked), .. } = &state.work else {
            return Err(format!("{}: the question is not here", case.name));
        };
        if state != read(&case.text)? || asked.can_approve() != case.can_approve {
            return Err(format!("{}: another answer is offered", case.name));
        }
    }
    let ranges =
        hidden_ranges().into_iter().map(|(first, last)| [first, last].map(|c| format!("{:04X}", u32::from(c))));
    if !ranges.eq(file.hidden_characters.iter().cloned()) {
        return Err("other characters are hidden".into());
    }
    for case in &file.news {
        let news = CardNews::of(case.said_at_unix_ms, case.kept_said_at_unix_ms, case.now_unix_ms);
        if news_name(news) != case.news {
            return Err(format!("{}: it is {}", case.name, news_name(news)));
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
