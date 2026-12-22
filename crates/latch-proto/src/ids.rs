//! Identifier generation.
//!
//! Identifiers are a short prefix and 26 Crockford base32 characters: 48 bits
//! of Unix milliseconds followed by 80 random bits, so they sort by creation
//! time. They are opaque to the relay.

use std::time::{SystemTime, UNIX_EPOCH};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub const EVENT_PREFIX: &str = "evt_";
pub const WORKSTATION_PREFIX: &str = "wks_";
pub const DEVICE_PREFIX: &str = "dev_";
pub const SLOT_PREFIX: &str = "slot_";
pub const BLOB_PREFIX: &str = "blob_";

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Returns a new identifier with the given prefix.
pub fn new_id(prefix: &str) -> String {
    let mut random = [0u8; 10];
    getrandom::fill(&mut random).expect("operating system random source");
    encode(prefix, unix_ms(), random)
}

fn encode(prefix: &str, ms: u64, random: [u8; 10]) -> String {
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
    fn encoding_is_stable() {
        assert_eq!(encode("", 0, [0; 10]), "00000000000000000000000000");
        assert_eq!(encode("", 0, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), "00000000000000000000000001");
        assert_eq!(encode("", 1, [0; 10]), "00000000010000000000000000");
    }
}
