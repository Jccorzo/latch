//! Identifier generation.
//!
//! Identifiers are a short prefix and 26 Crockford base32 characters: 48 bits
//! of Unix milliseconds followed by 80 random bits, so they sort by creation
//! time. They are opaque to the relay.
//!
//! A device identifier is the exception: it is not generated, it is derived
//! from the device's request-signing key ([`device_id_for_key`]), so that an
//! identifier and a key can always be checked against each other.
//!
//! Identifiers that arrive from somewhere else (a pairing link, a relay frame,
//! a URL path) are not required to have that shape. They only have to pass
//! [`is_valid_id`], which is the one rule every part of the system applies.

use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::encoding::put_field;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub const EVENT_PREFIX: &str = "evt_";
pub const WORKSTATION_PREFIX: &str = "wks_";
pub const DEVICE_PREFIX: &str = "dev_";
pub const SLOT_PREFIX: &str = "slot_";
pub const BLOB_PREFIX: &str = "blob_";
pub const MESSAGE_PREFIX: &str = "msg_";
pub const COMMAND_PREFIX: &str = "cmd_";

/// Longest identifier [`is_valid_id`] accepts, in bytes.
pub const MAX_ID_LEN: usize = 64;

/// The one rule for an identifier that comes from outside: 1 to 64 characters
/// from `A-Z a-z 0-9 _ - .`, and not `.` or `..`.
///
/// Identifiers appear as one segment of a URL path, in signing inputs and in
/// logs, so anything else is refused everywhere: by the pairing link parser,
/// by the workstation when a phone names itself, by relays and by phones. The
/// two dot-only names are refused because a URL library reads them as "this
/// directory" and "parent directory".
pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id != "."
        && id != ".."
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Label of the hash that gives a device identifier.
pub const DEVICE_ID_LABEL: &[u8] = b"latch/v1/device-id\0";
/// How many bytes of that hash a device identifier keeps (160 bits).
pub const DEVICE_ID_HASH_BYTES: usize = 20;

/// The device identifier that belongs to a request-signing key (`auth_key`).
///
/// It is `dev_` followed by 40 lowercase hexadecimal characters: the first 20
/// bytes of `SHA-256("latch/v1/device-id\0" || field(auth_key))`. A phone
/// makes a new `auth_key` for every pairing, so it has one identifier for each
/// workstation it is paired with.
pub fn device_id_for_key(auth_key: &[u8; 32]) -> String {
    let mut input = Vec::with_capacity(DEVICE_ID_LABEL.len() + 4 + auth_key.len());
    input.extend_from_slice(DEVICE_ID_LABEL);
    put_field(&mut input, auth_key);
    let hash = Sha256::digest(&input);
    format!("{DEVICE_PREFIX}{}", hex::encode(&hash[..DEVICE_ID_HASH_BYTES]))
}

/// Whether `device_id` is exactly the identifier that `auth_key` gives.
///
/// Everything that learns an identifier together with its key calls this: the
/// workstation when it opens a pairing message, a relay when a device
/// registers, and a phone when it builds its own description. A key that is
/// not 32 bytes long matches nothing.
pub fn device_id_matches_key(device_id: &str, auth_key: &[u8]) -> bool {
    match <&[u8; 32]>::try_from(auth_key) {
        Ok(key) => device_id_for_key(key) == device_id,
        Err(_) => false,
    }
}

pub fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Returns a new identifier with the given prefix.
pub fn new_id(prefix: &str) -> String {
    new_id_at(prefix, unix_ms())
}

/// As [`new_id`], with the time given by the caller: for a platform without
/// a system clock, such as a browser's WebAssembly.
pub fn new_id_at(prefix: &str, now_unix_ms: u64) -> String {
    let mut random = [0u8; 10];
    getrandom::fill(&mut random).expect("operating system random source");
    encode(prefix, now_unix_ms, random)
}

/// Builds an identifier from a chosen time and chosen random bytes. For test
/// vectors only: production code uses [`new_id`].
#[doc(hidden)]
pub fn encode(prefix: &str, ms: u64, random: [u8; 10]) -> String {
    let mut value: u128 = ((ms as u128) & 0xFFFF_FFFF_FFFF) << 80;
    let mut tail: u128 = 0;
    for byte in random {
        tail = (tail << 8) | byte as u128;
    }
    value |= tail;
    let mut chars = [0u8; 26];
    for (i, slot) in chars.iter_mut().enumerate() {
        let shift = 5 * (25 - i);
        *slot = ALPHABET[((value >> shift) & 0x1F) as usize];
    }
    let mut out = String::with_capacity(prefix.len() + 26);
    out.push_str(prefix);
    out.push_str(std::str::from_utf8(&chars).expect("ascii"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_have_prefix_and_length() {
        let id = new_id(EVENT_PREFIX);
        assert!(id.starts_with("evt_"));
        assert_eq!(id.len(), 4 + 26);
    }

    #[test]
    fn ids_sort_by_time() {
        let a = encode("x_", 1_000, [0xFF; 10]);
        let b = encode("x_", 1_001, [0x00; 10]);
        assert!(a < b);
    }

    #[test]
    fn generated_ids_pass_the_shared_rule() {
        for prefix in [
            EVENT_PREFIX,
            WORKSTATION_PREFIX,
            DEVICE_PREFIX,
            SLOT_PREFIX,
            BLOB_PREFIX,
            MESSAGE_PREFIX,
            COMMAND_PREFIX,
        ] {
            assert!(is_valid_id(&new_id(prefix)));
        }
    }

    #[test]
    fn the_shared_rule_refuses_what_cannot_be_a_path_segment() {
        for good in ["a", "wks_01ABC", "a.b-c_d", "...", "0", &"x".repeat(MAX_ID_LEN)] {
            assert!(is_valid_id(good), "{good:?} was refused");
        }
        let too_long = "x".repeat(MAX_ID_LEN + 1);
        for bad in ["", ".", "..", "a/b", "a b", "a?b", "a#b", "a%2fb", "a\u{e9}", "a\n", "a:b", "a@b", &too_long] {
            assert!(!is_valid_id(bad), "{bad:?} was accepted");
        }
    }

    #[test]
    fn a_device_identifier_comes_from_its_key_and_nothing_else() {
        let id = device_id_for_key(&[0x06; 32]);
        assert_eq!(id.len(), 4 + 40);
        assert!(id.starts_with(DEVICE_PREFIX) && is_valid_id(&id));
        assert!(id[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(id, device_id_for_key(&[0x06; 32]));
        assert!(device_id_matches_key(&id, &[0x06; 32]));
        // Another key, a chosen name, another spelling, a key of another length.
        assert!(!device_id_matches_key(&id, &[0x07; 32]));
        assert!(!device_id_matches_key("dev_1", &[0x06; 32]));
        assert!(!device_id_matches_key(&id.to_uppercase(), &[0x06; 32]));
        assert!(!device_id_matches_key(&id[..id.len() - 1], &[0x06; 32]));
        assert!(!device_id_matches_key(&id, &[0x06; 31]));
        assert!(!device_id_matches_key(&id, &[0x06; 33]));
        assert!(!device_id_matches_key(&new_id(DEVICE_PREFIX), &[0x06; 32]));
    }

    #[test]
    fn encoding_is_stable() {
        assert_eq!(encode("", 0, [0; 10]), "00000000000000000000000000");
        assert_eq!(encode("", 0, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), "00000000000000000000000001");
        assert_eq!(encode("", 1, [0; 10]), "00000000010000000000000000");
    }
}
