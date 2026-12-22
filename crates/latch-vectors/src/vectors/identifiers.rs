//! Vectors for identifiers: how a generated identifier is laid out, and
//! which texts are accepted as an identifier at all.

use latch_proto::ids;
use serde::{Deserialize, Serialize};

use crate::parts::unhex_n;

/// Contents of `vectors/identifiers.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifiersFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Identifiers built from a stated time and stated random bytes.
    pub generated: Vec<GeneratedId>,
    /// Texts that MUST be accepted as an identifier.
    pub accepted: Vec<IdText>,
    /// Texts that MUST be refused as an identifier.
    pub refused: Vec<IdText>,
}

/// One identifier with the values it was built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedId {
    /// What the case shows.
    pub description: String,
    /// The prefix, with its underscore.
    pub prefix: String,
    /// Unix milliseconds. Only the low 48 bits are used.
    pub unix_ms: u64,
    /// The ten random bytes.
    pub random_hex: String,
    /// The identifier.
    pub id: String,
}

/// A text and why it is in the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdText {
    /// What the case shows.
    pub description: String,
    /// The text.
    pub text: String,
}

/// The layout from `docs/protocol/00-conventions.md`, written a second time:
/// 48 bits of time and 80 random bits as one 128-bit number, most significant
/// bit first, in 26 Crockford base32 characters.
fn layout(prefix: &str, unix_ms: u64, random: [u8; 10]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut value = u128::from(unix_ms & 0xffff_ffff_ffff);
    for byte in random {
        value = (value << 8) | u128::from(byte);
    }
    let mut out = String::from(prefix);
    for index in (0..26).rev() {
        out.push(ALPHABET[((value >> (5 * index)) & 31) as usize] as char);
    }
    out
}

/// Builds the file.
pub fn generate() -> IdentifiersFile {
    let made = |description: &str, prefix: &str, unix_ms: u64, random: [u8; 10]| GeneratedId {
        description: description.into(),
        prefix: prefix.into(),
        unix_ms,
        random_hex: hex::encode(random),
        id: ids::encode(prefix, unix_ms, random),
    };
    let counting: [u8; 10] = crate::fixtures::counting(0x10);
    let generated = vec![
        made("An event identifier.", ids::EVENT_PREFIX, crate::fixtures::ISSUED_AT, counting),
        made(
            "The same time and random bytes under each other prefix.",
            ids::WORKSTATION_PREFIX,
            crate::fixtures::ISSUED_AT,
            counting,
        ),
        made("A device identifier.", ids::DEVICE_PREFIX, crate::fixtures::ISSUED_AT, counting),
        made("A slot identifier.", ids::SLOT_PREFIX, crate::fixtures::ISSUED_AT, counting),
        made("A blob identifier.", ids::BLOB_PREFIX, crate::fixtures::ISSUED_AT, counting),
        made("Time zero and zero random bytes: 26 zeros.", ids::EVENT_PREFIX, 0, [0; 10]),
        made(
            "The largest time and all random bits set. The first character is 7, because 26 characters hold 130 \
             bits and the value has 128.",
            ids::EVENT_PREFIX,
            0xffff_ffff_ffff,
            [0xff; 10],
        ),
        made(
            "A time over 48 bits: the bits above the 48th are dropped.",
            ids::EVENT_PREFIX,
            (1 << 48) | crate::fixtures::ISSUED_AT,
            counting,
        ),
        made(
            "One millisecond later. Identifiers sort by time.",
            ids::EVENT_PREFIX,
            crate::fixtures::ISSUED_AT + 1,
            [0; 10],
        ),
    ];

    let text = |description: &str, text: &str| IdText { description: description.into(), text: text.into() };
    let accepted = vec![
        text("A generated identifier.", &crate::fixtures::workstation_id()),
        text("One character.", "a"),
        text("Sixty-four characters, the longest.", &"x".repeat(ids::MAX_ID_LEN)),
        text("Every kind of character: letters in both cases, digits, underscore, hyphen, dot.", "Wks_01-a.b"),
        text("An identifier need not have a known prefix.", "phone-7"),
        text("Dots are allowed when the text is not only one or two of them.", "..."),
        text("A leading dot.", ".hidden"),
    ];
    let refused = vec![
        text("Empty.", ""),
        text("Sixty-five characters.", &"x".repeat(ids::MAX_ID_LEN + 1)),
        text("A single dot: a URL library reads it as this directory.", "."),
        text("Two dots: a URL library reads them as the parent directory.", ".."),
        text("A slash.", "dev_1/dev_2"),
        text("A backslash.", "dev_1\\dev_2"),
        text("A space.", "dev 1"),
        text("A percent escape.", "dev%2F1"),
        text("A question mark.", "dev_1?x"),
        text("A number sign.", "dev_1#x"),
        text("A colon.", "dev:1"),
        text("An at sign.", "dev@1"),
        text("A plus sign.", "dev+1"),
        text("A line feed at the end.", "dev_1\n"),
        text("A zero byte.", "dev_1\0"),
        text("A letter outside ASCII.", "dev_caf\u{e9}"),
        text("A full-width digit.", "dev_\u{ff11}"),
    ];

    IdentifiersFile {
        description: "Identifiers (docs/protocol/00-conventions.md).".into(),
        notes: vec![
            "A generated identifier is a prefix and 26 Crockford base32 characters (alphabet \
             0123456789ABCDEFGHJKMNPQRSTVWXYZ). The characters hold one 128-bit number, most significant bit \
             first: 48 bits of Unix milliseconds, then 80 random bits."
                .into(),
            "A received identifier does not have to be laid out like that. It has to be 1 to 64 characters from \
             A-Z a-z 0-9 _ - . and not `.` or `..`. Every implementation applies this one rule to an identifier it \
             receives, and refuses the message otherwise."
                .into(),
            "Identifiers are compared byte for byte. Letter case matters.".into(),
        ],
        generated,
        accepted,
        refused,
    }
}

/// Checks every case in the file against `latch-proto`.
pub fn verify(file: &IdentifiersFile) -> Result<(), String> {
    for g in &file.generated {
        let random: [u8; 10] = unhex_n(&g.random_hex)?;
        if ids::encode(&g.prefix, g.unix_ms, random) != g.id {
            return Err(format!("{}: the library builds another identifier", g.id));
        }
        if layout(&g.prefix, g.unix_ms, random) != g.id {
            return Err(format!("{}: the documented layout gives another identifier", g.id));
        }
        if !ids::is_valid_id(&g.id) {
            return Err(format!("{}: a generated identifier is refused", g.id));
        }
    }
    for a in &file.accepted {
        if !ids::is_valid_id(&a.text) {
            return Err(format!("{:?}: refused, but must be accepted", a.text));
        }
    }
    for r in &file.refused {
        if ids::is_valid_id(&r.text) {
            return Err(format!("{:?}: accepted, but must be refused", r.text));
        }
    }
    Ok(())
}
