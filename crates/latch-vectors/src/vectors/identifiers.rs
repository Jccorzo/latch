//! Vectors for identifiers: how a generated identifier is laid out, which
//! texts are accepted as an identifier at all, and which device identifier a
//! key gives.

use latch_proto::ids;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::parts::{join, unhex, unhex_n, Part, Parts};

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
    /// Device identifiers with the key each is derived from.
    pub device_ids: Vec<DeviceId>,
    /// Pairs of a device identifier and a key that MUST be refused wherever
    /// the two are learned together: the identifier is not the key's.
    pub device_id_mismatches: Vec<DeviceIdMismatch>,
}

/// A device identifier and how it follows from the device's `auth_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceId {
    /// What the case shows.
    pub description: String,
    /// The Ed25519 public key (`auth_key`), 32 bytes.
    pub auth_key_hex: String,
    /// The bytes that are hashed, in parts.
    pub hash_input_parts: Vec<Part>,
    /// SHA-256 of those bytes.
    pub sha256_hex: String,
    /// `dev_` and the first 20 bytes of the hash in lowercase hex.
    pub device_id: String,
}

/// A device identifier that does not belong to the key next to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdMismatch {
    /// What the case shows.
    pub description: String,
    /// The key as it was presented. Not always 32 bytes.
    pub auth_key_hex: String,
    /// The identifier that was claimed with it.
    pub device_id: String,
}

/// The hash input of a device identifier, from the specification.
fn device_id_parts(auth_key: &[u8]) -> Parts {
    Parts::new().raw("label, with its zero byte", b"latch/v1/device-id\0").field("auth_key", auth_key)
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

    let device = |description: &str, auth_key: [u8; 32]| {
        let parts = device_id_parts(&auth_key);
        let hash = Sha256::digest(parts.bytes());
        DeviceId {
            description: description.into(),
            auth_key_hex: hex::encode(auth_key),
            hash_input_parts: parts.into_vec(),
            sha256_hex: hex::encode(hash),
            device_id: ids::device_id_for_key(&auth_key),
        }
    };
    let phone_key = crate::fixtures::phone_auth().public();
    let other_key = latch_crypto::keys::SigningIdentity::from_bytes(&crate::fixtures::OTHER_SIGNING_SECRET).public();
    let device_ids = vec![
        device("The phone in every example.", phone_key),
        device("The second phone of the examples.", other_key),
        device(
            "The function is defined for any 32 bytes. Whether the bytes are a usable key is a separate check.",
            [0; 32],
        ),
    ];
    let right = ids::device_id_for_key(&phone_key);
    let mismatch = |description: &str, auth_key: &[u8], device_id: &str| DeviceIdMismatch {
        description: description.into(),
        auth_key_hex: hex::encode(auth_key),
        device_id: device_id.into(),
    };
    let device_id_mismatches = vec![
        mismatch("The identifier of another key.", &phone_key, &ids::device_id_for_key(&other_key)),
        mismatch(
            "An identifier in the generated shape: a prefix and 26 Crockford base32 characters.",
            &phone_key,
            &crate::fixtures::id(ids::DEVICE_PREFIX, 2),
        ),
        mismatch("A name the device chose.", &phone_key, "dev_my-phone"),
        mismatch(
            "The right characters in capital letters.",
            &phone_key,
            &right.to_uppercase().replace("DEV_", ids::DEVICE_PREFIX),
        ),
        mismatch("The right identifier without its prefix.", &phone_key, &right[ids::DEVICE_PREFIX.len()..]),
        mismatch("The right identifier cut to 32 hexadecimal characters.", &phone_key, &right[..4 + 32]),
        mismatch("The whole hash, 64 hexadecimal characters, in place of the first 40.", &phone_key, &{
            let hash = Sha256::digest(device_id_parts(&phone_key).bytes());
            format!("{}{}", ids::DEVICE_PREFIX, hex::encode(hash))
        }),
        mismatch("The key is 31 bytes. A key that is not 32 bytes matches no identifier.", &phone_key[..31], &right),
        mismatch("The key and the identifier are both empty.", &[], ""),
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
            "A device identifier is not generated. It is `dev_` and 40 lowercase hexadecimal characters: the first \
             20 bytes of SHA-256 over the label `latch/v1/device-id`, a zero byte, and the 32-byte auth_key with \
             its four-byte length. Whoever learns a device identifier together with its auth_key computes the \
             identifier from the key and refuses the pair when the two differ."
                .into(),
        ],
        generated,
        accepted,
        refused,
        device_ids,
        device_id_mismatches,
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
    for d in &file.device_ids {
        let auth_key: [u8; 32] = unhex_n(&d.auth_key_hex)?;
        if ids::device_id_for_key(&auth_key) != d.device_id || !ids::device_id_matches_key(&d.device_id, &auth_key) {
            return Err(format!("{}: the library derives another device identifier", d.device_id));
        }
        // The specification, written a second time.
        let input = join(&d.hash_input_parts)?;
        if input != device_id_parts(&auth_key).bytes() {
            return Err(format!("{}: the hash input is not the documented one", d.device_id));
        }
        let hash = Sha256::digest(&input);
        if hex::encode(hash) != d.sha256_hex || format!("dev_{}", hex::encode(&hash[..20])) != d.device_id {
            return Err(format!("{}: the documented derivation gives another device identifier", d.device_id));
        }
        if !ids::is_valid_id(&d.device_id) {
            return Err(format!("{}: a device identifier is refused as an identifier", d.device_id));
        }
    }
    for m in &file.device_id_mismatches {
        if ids::device_id_matches_key(&m.device_id, &unhex(&m.auth_key_hex)?) {
            return Err(format!("{:?}: accepted for a key it does not belong to", m.device_id));
        }
    }
    Ok(())
}
