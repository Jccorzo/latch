//! Vectors for canonical JSON and the action digest.

use latch_proto::encoding::canonical_json;
use latch_proto::event::Action;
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
    /// JSON texts and their canonical form.
    pub canonical_json: Vec<CanonicalVector>,
    /// Actions and their digests.
    pub actions: Vec<ActionVector>,
    /// Groups of action names that MUST have equal digests.
    pub equal_digests: Vec<Vec<String>>,
    /// Groups of action names whose digests MUST all differ.
    pub different_digests: Vec<Vec<String>>,
}

/// One canonical JSON case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// JSON text as it might arrive.
    pub input: String,
    /// The canonical bytes, as text. Always valid UTF-8.
    pub canonical: String,
}

/// One action digest case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The action as JSON text.
    pub action_json: String,
    /// Canonical form of `args`, when the action has arguments.
    pub canonical_args: Option<String>,
    /// The bytes that are hashed, split into named parts.
    pub digest_input_parts: Vec<Part>,
    /// The bytes that are hashed.
    pub digest_input_hex: String,
    /// SHA-256 of the input.
    pub sha256_hex: String,
}

fn canonical_case(name: &str, description: &str, input: &str) -> CanonicalVector {
    let value: serde_json::Value = serde_json::from_str(input).expect("canonical JSON case parses");
    let canonical = String::from_utf8(canonical_json(&value)).expect("canonical JSON is UTF-8");
    CanonicalVector { name: name.into(), description: description.into(), input: input.into(), canonical }
}

/// The digest input for an action, built from the rules in
/// `docs/protocol/07-events.md` and not by calling `Action::digest`.
pub fn digest_parts(action: &Action) -> Parts {
    let args = action.args.as_ref().map(canonical_json);
    Parts::new()
        .raw("tag", b"latch/v0/action\0")
        .field("tool", action.tool.as_bytes())
        .opt_field("command", action.command.as_deref().map(str::as_bytes))
        .opt_field("args (canonical JSON)", args.as_deref())
        .opt_field("cwd", action.cwd.as_deref().map(str::as_bytes))
}

fn action_case(name: &str, description: &str, action_json: &str) -> ActionVector {
    let action: Action = serde_json::from_str(action_json).expect("action case parses");
    let parts = digest_parts(&action);
    let input = parts.bytes();
    ActionVector {
        name: name.into(),
        description: description.into(),
        action_json: action_json.into(),
        canonical_args: action
            .args
            .as_ref()
            .map(|args| String::from_utf8(canonical_json(args)).expect("canonical JSON is UTF-8")),
        digest_input_hex: hex::encode(&input),
        sha256_hex: hex::encode(Sha256::digest(&input)),
        digest_input_parts: parts.into_vec(),
    }
}

/// Builds the file.
pub fn generate() -> DigestFile {
    let canonical_json = vec![
        canonical_case(
            "sorted_keys",
            "Object keys are sorted. Whitespace between tokens is removed. Array order is kept.",
            r#"{ "b": 1, "a": { "d": [3, 1, 2], "c": "x" } }"#,
        ),
        canonical_case(
            "key_order_is_by_utf8_bytes",
            "Keys are compared as UTF-8 byte strings: upper case before lower case, a prefix before a longer key, \
             and U+FFFF before U+1F600 (the opposite of an ordering by UTF-16 code units).",
            "{\"\u{1F600}\":7,\"\u{FFFF}\":6,\"\u{e9}\":5,\"b\":4,\"aa\":3,\"a\":2,\"B\":1}",
        ),
        canonical_case(
            "string_escapes",
            "Only the quotation mark, the backslash and control characters below U+0020 are escaped. \\b \\t \\n \
             \\f \\r use the short form; other control characters use \\u00xx with lowercase hex. A slash and \
             non-ASCII characters are written as they are, whatever escape the input used.",
            r#"["quote \" backslash \\ slash \/", "tab \t newline \n cr \r bs \b ff \f", "\u0001 \u001f", "\u00e9 \u2028 \ud83d\ude00"]"#,
        ),
        canonical_case(
            "integers",
            "Integers that fit in 64 bits are written in decimal with no exponent and no leading zeros.",
            r#"[0, -1, 60, 18446744073709551615, -9223372036854775808]"#,
        ),
        canonical_case(
            "numbers_with_a_fraction_or_exponent",
            "A number written with a fraction or an exponent is read as a 64-bit float and written in the shortest \
             form that reads back as the same float, always with a fraction or an exponent. 1.0 stays 1.0 and \
             does not become 1; 1e2 becomes 100.0. Avoid such numbers in tool arguments where possible.",
            r#"[1.0, 1e2, 0.1, 2.50, -0.0, 1.5e-7, 1e21, 123456789012345680000]"#,
        ),
        canonical_case(
            "literals_and_empty_containers",
            "true, false, null, the empty object, the empty array and the empty string.",
            r#"{"t": true, "f": false, "n": null, "o": {}, "a": [], "s": ""}"#,
        ),
        canonical_case("duplicate_keys", "When a key appears twice, the last value is kept.", r#"{"a": 1, "a": 2}"#),
    ];

    let actions = vec![
        action_case(
            "full",
            "Every hashed field present.",
            r#"{"tool":"bash","command":"pnpm prisma migrate deploy","args":{"background":false,"timeout":60},"cwd":"/src/billing-service","risk_level":"HIGH","risk_reasons":["database_migration"]}"#,
        ),
        action_case(
            "full_other_key_order",
            "The same action with its argument keys in another order and extra whitespace.",
            r#"{"tool":"bash","command":"pnpm prisma migrate deploy","args":{ "timeout": 60, "background": false },"cwd":"/src/billing-service","risk_level":"HIGH","risk_reasons":["database_migration"]}"#,
        ),
        action_case(
            "full_other_risk",
            "The same action with different risk fields. Risk fields are not hashed.",
            r#"{"tool":"bash","command":"pnpm prisma migrate deploy","args":{"background":false,"timeout":60},"cwd":"/src/billing-service","risk_level":"LOW"}"#,
        ),
        action_case(
            "other_command",
            "One character of the command differs.",
            r#"{"tool":"bash","command":"pnpm prisma migrate deploy ","args":{"background":false,"timeout":60},"cwd":"/src/billing-service","risk_level":"HIGH"}"#,
        ),
        action_case(
            "other_args",
            "One argument value differs.",
            r#"{"tool":"bash","command":"pnpm prisma migrate deploy","args":{"background":false,"timeout":61},"cwd":"/src/billing-service","risk_level":"HIGH"}"#,
        ),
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
            "null_args",
            "A JSON null for `args` is read as absent, so this equals `tool_only`.",
            r#"{"tool":"read_file","command":null,"args":null,"cwd":null,"risk_level":"LOW"}"#,
        ),
        action_case(
            "empty_object_args",
            "An empty object for `args` is present and differs from absent.",
            r#"{"tool":"read_file","args":{},"risk_level":"LOW"}"#,
        ),
        action_case(
            "structured_args",
            "Nested arguments with non-ASCII text.",
            "{\"tool\":\"write_file\",\"args\":{\"path\":\"docs/caf\u{e9}.md\",\"options\":{\"mode\":420,\"create\":true},\"lines\":[\"one\",\"two\"]},\"cwd\":\"/src/site\",\"risk_level\":\"MEDIUM\"}",
        ),
    ];

    DigestFile {
        description: "Canonical JSON and the action digest (docs/protocol/07-events.md).".into(),
        notes: vec![
            "The digest is SHA-256 over the concatenation of digest_input_parts.".into(),
            "A field written as `name: length` is the four-byte big-endian length of the field that follows. \
             A field written as `name: absent` is the four bytes ff ff ff ff that stand for a missing optional field."
                .into(),
            "The canonical JSON cases record what the reference implementation does. Numbers with a fraction or an \
             exponent depend on float formatting; see docs/protocol/open-items.md."
                .into(),
        ],
        canonical_json,
        actions,
        equal_digests: vec![
            vec!["full".into(), "full_other_key_order".into(), "full_other_risk".into()],
            vec!["tool_only".into(), "null_args".into()],
        ],
        different_digests: vec![
            vec!["full".into(), "other_command".into(), "other_args".into()],
            vec!["tool_only".into(), "empty_command".into(), "empty_object_args".into()],
        ],
    }
}

/// Checks every case in the file against `latch-proto`.
pub fn verify(file: &DigestFile) -> Result<(), String> {
    for case in &file.canonical_json {
        let value: serde_json::Value =
            serde_json::from_str(&case.input).map_err(|e| format!("{}: input does not parse: {e}", case.name))?;
        if canonical_json(&value) != case.canonical.as_bytes() {
            return Err(format!("{}: canonical form differs", case.name));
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
        let canonical = action.args.as_ref().map(|a| String::from_utf8_lossy(&canonical_json(a)).into_owned());
        if canonical != case.canonical_args {
            return Err(format!("{}: canonical args differ", case.name));
        }
        digests.insert(case.name.clone(), digest);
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
