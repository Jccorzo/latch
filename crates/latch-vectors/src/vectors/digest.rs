//! Vectors for JSON text and the action digest.

use latch_proto::event::Action;
use latch_proto::json_text::{self, JsonText, JSON_TEXT_MAX_DEPTH};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::parts::{join, unhex, Part, Parts};

/// Contents of `vectors/action-digest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DigestFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// The deepest nesting a JSON text may have.
    pub json_text_max_depth: usize,
    /// Texts that MUST be accepted as JSON text, and kept byte for byte.
    pub json_text_accepted: Vec<TextVector>,
    /// Texts that MUST be refused as JSON text.
    pub json_text_refused: Vec<RefusedText>,
    /// Actions and their digests.
    pub actions: Vec<ActionVector>,
    /// Action JSON that MUST NOT be read as an action.
    pub unreadable_actions: Vec<UnreadableAction>,
    /// Groups of action names that MUST have equal digests.
    pub equal_digests: Vec<Vec<String>>,
    /// Groups of action names whose digests MUST all differ.
    pub different_digests: Vec<Vec<String>>,
}

/// One text that is JSON text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The text.
    pub text: String,
    /// The bytes that are hashed or signed for it: the text as UTF-8.
    pub bytes_hex: String,
}

/// One text that is not JSON text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedText {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The text.
    pub text: String,
    /// Why it is refused: `not_json`, `duplicate_key` or `too_deep`.
    pub expected_error: String,
}

/// One action digest case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The action as JSON text. Its `args`, when present, is a JSON string
    /// that holds the text of the arguments.
    pub action_json: String,
    /// The text of `args`, when the action has arguments.
    pub args_text: Option<String>,
    /// The bytes that are hashed, split into named parts.
    pub digest_input_parts: Vec<Part>,
    /// The bytes that are hashed.
    pub digest_input_hex: String,
    /// SHA-256 of the input.
    pub sha256_hex: String,
}

/// One text that is not an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadableAction {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The JSON text a receiver is given.
    pub action_json: String,
}

fn accepted(name: &str, description: &str, text: &str) -> TextVector {
    let kept = JsonText::new(text).expect("the case is JSON text");
    TextVector {
        name: name.into(),
        description: description.into(),
        text: text.into(),
        bytes_hex: hex::encode(kept.as_bytes()),
    }
}

fn refused(name: &str, description: &str, text: &str) -> RefusedText {
    let error = json_text::check(text).expect_err("the case is not JSON text");
    RefusedText {
        name: name.into(),
        description: description.into(),
        text: text.into(),
        expected_error: error.name().into(),
    }
}

/// The digest input for an action, built from the rules in
/// `docs/protocol/07-events.md` and not by calling `Action::digest`.
pub fn digest_parts(action: &Action) -> Parts {
    Parts::new()
        .raw("tag", b"latch/v1/action\0")
        .field("tool", action.tool.as_bytes())
        .opt_field("command", action.command.as_deref().map(str::as_bytes))
        .opt_field("args (the text, as UTF-8)", action.args.as_ref().map(JsonText::as_bytes))
        .opt_field("cwd", action.cwd.as_deref().map(str::as_bytes))
}

/// The JSON of an action with these arguments, written the way the type
/// writes it.
fn action_json(tool: &str, command: Option<&str>, args: Option<&str>, cwd: Option<&str>, risk: &str) -> String {
    let mut map = serde_json::Map::new();
    map.insert("tool".into(), tool.into());
    if let Some(command) = command {
        map.insert("command".into(), command.into());
    }
    if let Some(args) = args {
        map.insert("args".into(), args.into());
    }
    if let Some(cwd) = cwd {
        map.insert("cwd".into(), cwd.into());
    }
    map.insert("risk_level".into(), risk.into());
    serde_json::Value::Object(map).to_string()
}

fn action_case(name: &str, description: &str, action_json: &str) -> ActionVector {
    let action: Action = serde_json::from_str(action_json).expect("action case parses");
    let parts = digest_parts(&action);
    let input = parts.bytes();
    ActionVector {
        name: name.into(),
        description: description.into(),
        action_json: action_json.into(),
        args_text: action.args.as_ref().map(|args| args.as_str().to_owned()),
        digest_input_hex: hex::encode(&input),
        sha256_hex: hex::encode(Sha256::digest(&input)),
        digest_input_parts: parts.into_vec(),
    }
}

const COMMAND: &str = "pnpm prisma migrate deploy";
const CWD: &str = "/src/billing-service";
const ARGS: &str = r#"{"background":false,"timeout":60}"#;

/// The `full` action with other arguments.
fn full_with(name: &str, description: &str, args: &str) -> ActionVector {
    action_case(name, description, &action_json("bash", Some(COMMAND), Some(args), Some(CWD), "HIGH"))
}

/// Builds the file.
pub fn generate() -> DigestFile {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let json_text_accepted = vec![
        accepted("object", "An object, written compactly.", ARGS),
        accepted(
            "key_order_is_kept",
            "Keys in an order no sorting gives. The text is kept as it is; nothing sorts it.",
            r#"{"b":1,"a":2,"B":3,"aa":4}"#,
        ),
        accepted(
            "white_space_is_kept",
            "White space between tokens and around the value is part of the text.",
            " {\n\t\"a\" : [ 1 , 2 ] ,\r\n  \"b\" : null }\n",
        ),
        accepted(
            "number_forms",
            "Number forms that programs read alike and write differently: a fraction of zero, an exponent in \
             both letter cases, trailing zeros, a negative zero, and zero with an exponent.",
            "[1.0,1e3,1E3,1e+3,10e2,2.50,-0,-0.0,0e0,1.5e-7]",
        ),
        accepted(
            "large_integers",
            "Integers that do not fit in 64 bits, or in the 53 bits a double holds exactly. A parser may read \
             them as approximate values; the text is what is hashed.",
            "[9007199254740993,18446744073709551616,-9223372036854775809,123456789012345678901234567890]",
        ),
        accepted(
            "long_fraction",
            "More digits than a double holds, and the largest double.",
            "[0.1000000000000000055511151231257827,3.141592653589793238462643383279,1.7976931348623157e308]",
        ),
        accepted(
            "non_ascii",
            "Characters outside ASCII, written as they are: two bytes, three bytes and four bytes in UTF-8, and \
             U+2028, which some languages treat as a line end.",
            "{\"caf\u{e9}\":\"\u{65e5}\u{672c}\u{8a9e} \u{1F600} \u{2028}\"}",
        ),
        accepted(
            "escapes",
            "The same kinds of character written as escapes, with hex digits in both cases, a surrogate pair, an \
             escaped slash and the short escapes. The escapes are kept as written.",
            r#"{"caf\u00e9":"\u65E5\u672c \ud83d\ude00 \u2028 \/ \" \\ \b\f\n\r\t \u0000"}"#,
        ),
        accepted(
            "combining_characters_are_not_normalised",
            "Two keys that look the same on a screen: one is U+00E9, the other is e followed by U+0301. They are \
             different keys, and nothing normalises the text.",
            "{\"\u{e9}\":1,\"e\u{301}\":2}",
        ),
        accepted(
            "same_key_in_different_objects",
            "The same key in two objects, and in an object inside the other, is not a duplicate.",
            r#"[{"a":1},{"a":{"a":2}}]"#,
        ),
        accepted("scalar", "A text does not have to be an object.", "\"just a string\""),
        accepted("null", "The value null is JSON text. (EDIT_ARGS refuses it; see vectors/decision.json.)", "null"),
        accepted("empty_object", "The empty object.", "{}"),
        accepted("deepest", "Arrays nested 64 deep, the limit.", &nested(JSON_TEXT_MAX_DEPTH)),
    ];

    let json_text_refused = vec![
        refused("duplicate_key", "The same key twice in one object.", r#"{"timeout":60,"timeout":6000}"#),
        refused("duplicate_key_same_value", "The same key twice, with the same value.", r#"{"a":1,"a":1}"#),
        refused(
            "duplicate_key_nested",
            "The same key twice in an object deep inside the text.",
            r#"{"env":[{"name":"A"},{"name":"B","name":"C"}]}"#,
        ),
        refused(
            "duplicate_key_by_escape",
            "The same key twice, once written with an escape. Keys are compared after escapes are resolved.",
            r#"{"command":"ls","\u0063ommand":"rm -rf /"}"#,
        ),
        refused("duplicate_empty_key", "The empty key twice.", r#"{"":1,"":2}"#),
        refused("empty", "The empty text.", ""),
        refused("white_space_only", "White space and no value.", " \n"),
        refused("cut_short", "An object that does not end.", r#"{"a":1"#),
        refused("two_values", "Two values.", r#"{"a":1} {"b":2}"#),
        refused("text_after_the_value", "Something after the value.", r#"{"a":1};"#),
        refused("trailing_comma", "A comma before the closing bracket.", r#"{"a":[1,2,],"b":1}"#),
        refused("single_quotes", "Strings in single quotes.", "{'a':1}"),
        refused("bare_key", "A key without quotes.", "{a:1}"),
        refused("comment", "A comment.", "{\"a\":1} // one"),
        refused("leading_zero", "A number with a leading zero.", "[01]"),
        refused("plus_sign", "A number with a plus sign.", "[+1]"),
        refused("hex_number", "A number in hexadecimal.", "[0x10]"),
        refused("bare_fraction", "A number that starts with the decimal point.", "[.5]"),
        refused("nan", "NaN is not JSON.", "[NaN]"),
        refused("infinity", "Infinity is not JSON.", "[-Infinity]"),
        refused(
            "number_too_large",
            "A number that no 64-bit float holds: read as a double it would be infinite.",
            "[1e400]",
        ),
        refused("lone_high_surrogate", "An escape that is the first half of a surrogate pair, alone.", r#""\ud83d""#),
        refused("lone_low_surrogate", "An escape that is the second half of a surrogate pair, alone.", r#""\ude00""#),
        refused("unknown_escape", "An escape JSON does not have.", r#""\x41""#),
        refused("control_character", "A tab inside a string, not escaped.", "\"a\tb\""),
        refused("byte_order_mark", "A byte order mark before the value.", "\u{feff}{}"),
        refused("capitalised_literal", "True is not true.", "[True]"),
        refused("too_deep", "Arrays nested 65 deep, one more than the limit.", &nested(JSON_TEXT_MAX_DEPTH + 1)),
        refused(
            "too_deep_objects",
            "Objects nested 65 deep.",
            &format!("{}1{}", "{\"a\":".repeat(JSON_TEXT_MAX_DEPTH + 1), "}".repeat(JSON_TEXT_MAX_DEPTH + 1)),
        ),
    ];

    let actions = vec![
        full_with("full", "Every hashed field present.", ARGS),
        action_case(
            "full_other_risk",
            "The same action with different risk fields. Risk fields are not hashed.",
            &action_json("bash", Some(COMMAND), Some(ARGS), Some(CWD), "LOW"),
        ),
        full_with(
            "full_other_key_order",
            "The same arguments with their keys in the other order. The text differs, so the digest differs.",
            r#"{"timeout":60,"background":false}"#,
        ),
        full_with(
            "full_with_white_space",
            "The same arguments with spaces. The text differs, so the digest differs.",
            r#"{"background": false, "timeout": 60}"#,
        ),
        full_with(
            "full_number_with_fraction",
            "The same arguments with 60 written as 60.0.",
            r#"{"background":false,"timeout":60.0}"#,
        ),
        full_with(
            "full_number_with_exponent",
            "The same arguments with 60 written as 6e1.",
            r#"{"background":false,"timeout":6e1}"#,
        ),
        full_with(
            "full_escaped_key",
            "The same arguments with one letter of a key written as an escape.",
            r#"{"background":false,"\u0074imeout":60}"#,
        ),
        action_case(
            "other_command",
            "One character of the command differs.",
            &action_json("bash", Some("pnpm prisma migrate deploy "), Some(ARGS), Some(CWD), "HIGH"),
        ),
        full_with("other_args", "One argument value differs.", r#"{"background":false,"timeout":61}"#),
        action_case(
            "tool_only",
            "Only the tool name. Command, arguments and working directory are absent.",
            r#"{"tool":"read_file","risk_level":"LOW"}"#,
        ),
        action_case(
            "empty_command",
            "An empty command is not the same as an absent one.",
            r#"{"tool":"read_file","command":"","risk_level":"LOW"}"#,
        ),
        action_case(
            "null_fields",
            "A JSON null for `command`, `args` or `cwd` is read as absent, so this equals `tool_only`.",
            r#"{"tool":"read_file","command":null,"args":null,"cwd":null,"risk_level":"LOW"}"#,
        ),
        action_case(
            "args_text_null",
            "Arguments whose text is `null` are present: the field holds a text. This differs from `tool_only`.",
            &action_json("read_file", None, Some("null"), None, "LOW"),
        ),
        action_case(
            "empty_object_args",
            "An empty object for `args` is present and differs from absent.",
            &action_json("read_file", None, Some("{}"), None, "LOW"),
        ),
        action_case(
            "structured_args",
            "Nested arguments with non-ASCII text, a large integer and number forms. The hashed bytes are the \
             text as UTF-8.",
            &action_json(
                "write_file",
                None,
                Some(
                    "{\"path\":\"docs/caf\u{e9}.md\",\"options\":{\"mode\":420,\"create\":true,\"size\":\
                     12345678901234567890123,\"ratio\":1.0,\"scale\":1e3,\"zero\":-0},\"lines\":[\"one\",\"two\"]}",
                ),
                Some("/src/site"),
                "MEDIUM",
            ),
        ),
    ];

    let unreadable = |name: &str, description: &str, action_json: &str| UnreadableAction {
        name: name.into(),
        description: description.into(),
        action_json: action_json.into(),
    };
    let unreadable_actions = vec![
        unreadable(
            "args_as_a_json_object",
            "`args` is a JSON object where the text belongs. This is the form of earlier drafts; it is refused, \
             so that nobody hashes a value they wrote out themselves.",
            r#"{"tool":"bash","args":{"background":false,"timeout":60},"risk_level":"LOW"}"#,
        ),
        unreadable(
            "args_with_a_duplicate_key",
            "The text of `args` has the same key twice.",
            &action_json("bash", None, Some(r#"{"timeout":60,"timeout":6000}"#), None, "LOW"),
        ),
        unreadable(
            "args_not_json",
            "The text of `args` is not JSON.",
            &action_json("bash", None, Some("timeout=60"), None, "LOW"),
        ),
        unreadable(
            "args_empty_text",
            "The text of `args` is empty.",
            &action_json("bash", None, Some(""), None, "LOW"),
        ),
    ];

    DigestFile {
        description: "JSON text (docs/protocol/00-conventions.md) and the action digest (docs/protocol/07-events.md)."
            .into(),
        notes: vec![
            "The digest is SHA-256 over the concatenation of digest_input_parts.".into(),
            "A field written as `name: length` is the four-byte big-endian length of the field that follows. \
             A field written as `name: absent` is the four bytes ff ff ff ff that stand for a missing optional field."
                .into(),
            "Tool arguments are JSON carried as text. The digest covers the bytes of the text as it was carried. \
             An implementation MUST NOT parse the arguments and write them again before it hashes them: the \
             cases whose names start with `full_` are one value written in different ways, and each has its own \
             digest."
                .into(),
            "An implementation passes the JSON text cases when it accepts every text in json_text_accepted and \
             keeps it byte for byte, and refuses every text in json_text_refused. The reason in expected_error is \
             for the reader; implementations need not tell the reasons apart."
                .into(),
        ],
        json_text_max_depth: JSON_TEXT_MAX_DEPTH,
        json_text_accepted,
        json_text_refused,
        actions,
        unreadable_actions,
        equal_digests: vec![
            vec!["full".into(), "full_other_risk".into()],
            vec!["tool_only".into(), "null_fields".into()],
        ],
        different_digests: vec![
            vec![
                "full".into(),
                "full_other_key_order".into(),
                "full_with_white_space".into(),
                "full_number_with_fraction".into(),
                "full_number_with_exponent".into(),
                "full_escaped_key".into(),
                "other_command".into(),
                "other_args".into(),
            ],
            vec!["tool_only".into(), "empty_command".into(), "args_text_null".into(), "empty_object_args".into()],
        ],
    }
}

/// Checks every case in the file against `latch-proto`.
pub fn verify(file: &DigestFile) -> Result<(), String> {
    if file.json_text_max_depth != JSON_TEXT_MAX_DEPTH {
        return Err("json_text_max_depth differs".into());
    }
    for case in &file.json_text_accepted {
        let kept = JsonText::new(case.text.clone()).map_err(|e| format!("{}: refused: {e}", case.name))?;
        if kept.as_str() != case.text || hex::encode(kept.as_bytes()) != case.bytes_hex {
            return Err(format!("{}: the text was not kept byte for byte", case.name));
        }
        // On the wire it is a JSON string, and it comes back unchanged.
        let wire = serde_json::to_string(&kept).map_err(|e| e.to_string())?;
        let back: JsonText = serde_json::from_str(&wire).map_err(|e| format!("{}: not read back: {e}", case.name))?;
        if back.as_str() != case.text {
            return Err(format!("{}: the text changed on the wire", case.name));
        }
    }
    for case in &file.json_text_refused {
        match json_text::check(&case.text) {
            Ok(()) => return Err(format!("{}: accepted, but must be refused", case.name)),
            Err(e) if e.name() != case.expected_error => {
                return Err(format!("{}: refused with {}, expected {}", case.name, e.name(), case.expected_error));
            }
            Err(_) => {}
        }
        // The same text inside a JSON string is not read either.
        let wire = serde_json::to_string(&case.text).map_err(|e| e.to_string())?;
        if serde_json::from_str::<JsonText>(&wire).is_ok() {
            return Err(format!("{}: read from the wire, but must be refused", case.name));
        }
    }
    let mut digests = std::collections::BTreeMap::new();
    for case in &file.actions {
        let action: Action = serde_json::from_str(&case.action_json)
            .map_err(|e| format!("{}: action does not parse: {e}", case.name))?;
        let digest = action.digest();
        if hex::encode(digest) != case.sha256_hex {
            return Err(format!("{}: digest differs", case.name));
        }
        let input = unhex(&case.digest_input_hex)?;
        if join(&case.digest_input_parts)? != input {
            return Err(format!("{}: parts do not join to the input", case.name));
        }
        if Sha256::digest(&input).as_slice() != digest {
            return Err(format!("{}: published input does not hash to the digest", case.name));
        }
        if action.args.as_ref().map(JsonText::as_str) != case.args_text.as_deref() {
            return Err(format!("{}: the text of args differs", case.name));
        }
        // Written and read again, the action has the same digest: the text
        // of the arguments does not change on the way.
        let again: Action = serde_json::from_str(&serde_json::to_string(&action).map_err(|e| e.to_string())?)
            .map_err(|e| format!("{}: {e}", case.name))?;
        if again.digest() != digest {
            return Err(format!("{}: the digest changed in a round trip", case.name));
        }
        digests.insert(case.name.clone(), digest);
    }
    for case in &file.unreadable_actions {
        if serde_json::from_str::<Action>(&case.action_json).is_ok() {
            return Err(format!("{}: read as an action, but must be refused", case.name));
        }
    }
    let lookup = |name: &String| digests.get(name).ok_or_else(|| format!("no action named {name}"));
    for group in &file.equal_digests {
        for name in group {
            if lookup(name)? != lookup(&group[0])? {
                return Err(format!("{name} and {} must have equal digests", group[0]));
            }
        }
    }
    for group in &file.different_digests {
        let mut seen = std::collections::BTreeSet::new();
        for name in group {
            if !seen.insert(lookup(name)?) {
                return Err(format!("{name} shares a digest with another action in its group"));
            }
        }
    }
    Ok(())
}
