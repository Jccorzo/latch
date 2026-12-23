//! A P-256 signature in its two encodings, and the way from one to the
//! other.
//!
//! Platforms disagree on the form: a browser's `crypto.subtle.sign` gives
//! the raw form, iOS and Android give DER, and the protocol carries DER.
//! These two functions are the only place where the forms are converted.
//! Both are strict: for one signature there is exactly one raw form and
//! exactly one DER form, and anything else is refused.
//!
//! There is no "low S" rule. A decision is checked with both values of `s`
//! accepted (`docs/protocol/04-decisions.md`), and a hardware keystore
//! returns either, so both pass through here unchanged.

use p256::ecdsa::{DerSignature, Signature};

use crate::error::LatchError;

/// Length of the raw form: `r || s`, 32 bytes each, big-endian.
pub const P256_RAW_SIGNATURE_LEN: usize = 64;

/// Converts a raw signature (`r || s`, exactly 64 bytes, also called IEEE
/// P1363) to DER.
///
/// Errors: `InvalidSignature` when the input is not 64 bytes, or `r` or `s`
/// is zero or not below the group order.
pub fn p256_signature_raw_to_der(raw: &[u8]) -> Result<Vec<u8>, LatchError> {
    if raw.len() != P256_RAW_SIGNATURE_LEN {
        return Err(LatchError::InvalidSignature);
    }
    // `from_slice` refuses a zero or out-of-range integer.
    let signature = Signature::from_slice(raw).map_err(|_| LatchError::InvalidSignature)?;
    Ok(signature.to_der().as_bytes().to_vec())
}

/// Converts a DER signature (ASN.1 `SEQUENCE { r INTEGER, s INTEGER }`,
/// also called X9.62) to the raw form.
///
/// Errors: `InvalidSignature` when the input is not the one DER encoding of
/// a signature: bytes after the end, a length in the long form where the
/// short one fits, an integer with a leading zero it does not need or
/// without one it needs, a negative integer, an integer that is zero or not
/// below the group order, or anything that is not a sequence of exactly two
/// integers.
pub fn p256_signature_der_to_raw(der: &[u8]) -> Result<Vec<u8>, LatchError> {
    let parsed = DerSignature::from_bytes(der).map_err(|_| LatchError::InvalidSignature)?;
    let signature = Signature::try_from(parsed).map_err(|_| LatchError::InvalidSignature)?;
    // Whatever the parser let through: the input must be, byte for byte,
    // what this signature is written as.
    if signature.to_der().as_bytes() != der {
        return Err(LatchError::InvalidSignature);
    }
    Ok(signature.to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The order of the P-256 group, big-endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6,
        0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];

    fn raw(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
        [&r[..], &s[..]].concat()
    }

    fn small(value: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[31] = value;
        out
    }

    /// `n - 1`: the largest integer a signature may hold.
    fn n_minus_one() -> [u8; 32] {
        let mut out = N;
        out[31] -= 1;
        out
    }

    const BAD: Result<Vec<u8>, LatchError> = Err(LatchError::InvalidSignature);

    #[test]
    fn the_two_forms_convert_into_each_other() {
        let high = [0x80u8; 32];
        let cases: [(Vec<u8>, Vec<u8>); 4] = [
            // Small integers: one byte each in DER.
            (raw(&small(1), &small(2)), vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
            // An integer below 0x80 in its first byte needs no padding.
            (raw(&small(0x7f), &small(0x7f)), vec![0x30, 0x06, 0x02, 0x01, 0x7f, 0x02, 0x01, 0x7f]),
            // 0x80 as the first byte: DER adds a zero so that the integer
            // is not negative.
            (raw(&small(0x80), &small(0xff)), vec![0x30, 0x08, 0x02, 0x02, 0x00, 0x80, 0x02, 0x02, 0x00, 0xff]),
            // Two full-length integers with the top bit set: 33 bytes each,
            // 70 in the sequence.
            (raw(&high, &high), {
                let mut der = vec![0x30, 0x46];
                for _ in 0..2 {
                    der.extend_from_slice(&[0x02, 0x21, 0x00]);
                    der.extend_from_slice(&high);
                }
                der
            }),
        ];
        for (raw, der) in cases {
            assert_eq!(p256_signature_raw_to_der(&raw).unwrap(), der);
            assert_eq!(p256_signature_der_to_raw(&der).unwrap(), raw);
        }
        // The largest values, and both halves of the range of `s`: there is
        // no low-S rule in either direction.
        let largest = raw(&n_minus_one(), &n_minus_one());
        let der = p256_signature_raw_to_der(&largest).unwrap();
        assert_eq!(der.len(), 72);
        assert_eq!(p256_signature_der_to_raw(&der).unwrap(), largest);
        let low_s = raw(&small(5), &small(1));
        let high_s = raw(&small(5), &n_minus_one());
        for signature in [low_s, high_s] {
            let der = p256_signature_raw_to_der(&signature).unwrap();
            assert_eq!(p256_signature_der_to_raw(&der).unwrap(), signature);
        }
    }

    #[test]
    fn a_real_signature_survives_both_ways_and_still_verifies() {
        use p256::ecdsa::signature::{Signer, Verifier};
        use p256::ecdsa::{SigningKey, VerifyingKey};

        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let verifying = VerifyingKey::from(&key);
        for message in [&b"one"[..], b"two", b"three", b"four"] {
            let signature: Signature = key.sign(message);
            let raw = signature.to_bytes().to_vec();
            let der = p256_signature_raw_to_der(&raw).unwrap();
            assert_eq!(der, signature.to_der().as_bytes());
            let back = p256_signature_der_to_raw(&der).unwrap();
            assert_eq!(back, raw);
            verifying.verify(message, &Signature::from_slice(&back).unwrap()).unwrap();
        }
    }

    #[test]
    fn a_raw_signature_of_the_wrong_length_or_range_is_refused() {
        for len in [0, 1, 32, 63, 65, 70, 72, 128] {
            assert_eq!(p256_signature_raw_to_der(&vec![1u8; len]), BAD, "{len} bytes");
        }
        // Zero, and values at or above the group order.
        assert_eq!(p256_signature_raw_to_der(&raw(&[0; 32], &small(1))), BAD);
        assert_eq!(p256_signature_raw_to_der(&raw(&small(1), &[0; 32])), BAD);
        assert_eq!(p256_signature_raw_to_der(&raw(&N, &small(1))), BAD);
        assert_eq!(p256_signature_raw_to_der(&raw(&small(1), &N)), BAD);
        assert_eq!(p256_signature_raw_to_der(&[0xff; 64]), BAD);
        // A DER signature is not a raw one, even when it is 64 bytes long.
        let der = p256_signature_raw_to_der(&raw(&small(1), &small(2))).unwrap();
        assert_eq!(p256_signature_raw_to_der(&der), BAD);
    }

    #[test]
    fn der_that_is_not_the_one_encoding_is_refused() {
        let good = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        assert!(p256_signature_der_to_raw(&good).is_ok());
        let padded_r = [0x80u8; 32];

        let refused: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("cut short", good[..7].to_vec()),
            ("a byte after the end", [&good[..], &[0x00]].concat()),
            ("two signatures in a row", [&good[..], &good[..]].concat()),
            ("the sequence length in the long form", vec![0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
            ("an indefinite length", vec![0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00, 0x00]),
            ("an integer length in the long form", vec![0x30, 0x07, 0x02, 0x81, 0x01, 0x01, 0x02, 0x01, 0x02]),
            ("a leading zero that is not needed", vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02]),
            ("two leading zeros", vec![0x30, 0x09, 0x02, 0x03, 0x00, 0x00, 0x80, 0x02, 0x02, 0x00, 0x80]),
            ("a negative integer (no zero before 0x80)", vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x02]),
            ("an empty integer", vec![0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x02]),
            ("r is zero", vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x02]),
            ("s is zero", vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00]),
            ("one integer only", vec![0x30, 0x03, 0x02, 0x01, 0x01]),
            ("three integers", vec![0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03]),
            ("a sequence length that is too long", vec![0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
            ("a sequence length that is too short", vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
            ("not a sequence", vec![0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
            ("an octet string where an integer goes", vec![0x30, 0x06, 0x04, 0x01, 0x01, 0x02, 0x01, 0x02]),
            ("the raw form", raw(&small(1), &small(2))),
            ("r is the group order", {
                let mut der = vec![0x30, 0x26, 0x02, 0x21, 0x00];
                der.extend_from_slice(&N);
                der.extend_from_slice(&[0x02, 0x01, 0x01]);
                der
            }),
            ("r is 33 bytes with the top bit set and no zero", {
                let mut der = vec![0x30, 0x26, 0x02, 0x21, 0x80];
                der.extend_from_slice(&padded_r);
                der.extend_from_slice(&[0x02, 0x01, 0x01]);
                der
            }),
            ("r is longer than any integer of the curve", {
                let mut der = vec![0x30, 0x27, 0x02, 0x22, 0x00, 0x01];
                der.extend_from_slice(&padded_r);
                der.extend_from_slice(&[0x02, 0x01, 0x01]);
                der
            }),
        ];
        for (name, der) in refused {
            assert_eq!(p256_signature_der_to_raw(&der), BAD, "{name}");
        }
    }
}
