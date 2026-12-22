//! Identifier generation.
//!
//! Identifiers are a short prefix and 26 Crockford base32 characters: 48 bits
//! of Unix milliseconds followed by 80 random bits, so they sort by creation
//! time. They are opaque to the relay.
//!
//! Identifiers that arrive from somewhere else (a pairing link, a relay frame,
//! a URL path) are not required to have that shape. They only have to pass
//! [`is_valid_id`], which is the one rule every part of the system applies.

use std::time::{SystemTime, UNIX_EPOCH};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub const EVENT_PREFIX: &str = "evt_";
pub const WORKSTATION_PREFIX: &str = "wks_";
pub const DEVICE_PREFIX: &str = "dev_";
pub const SLOT_PREFIX: &str = "slot_";
pub const BLOB_PREFIX: &str = "blob_";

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

pub fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Returns a new identifier with the given prefix.
pub fn new_id(prefix: &str) -> String {
    let mut random = [0u8; 10];
    getrandom::fill(&mut random).expect("operating system random source");
    encode(prefix, unix_ms(), random)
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
        for prefix in [EVENT_PREFIX, WORKSTATION_PREFIX, DEVICE_PREFIX, SLOT_PREFIX, BLOB_PREFIX] {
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
    fn encoding_is_stable() {
        assert_eq!(encode("", 0, [0; 10]), "00000000000000000000000000");
        assert_eq!(encode("", 0, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), "00000000000000000000000001");
        assert_eq!(encode("", 1, [0; 10]), "00000000010000000000000000");
    }
}
