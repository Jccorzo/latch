//! Signature checks.
//!
//! This is the only module that calls into `latch-crypto`, and it calls one
//! function: [`latch_crypto::keys::verify_signature`]. The relay verifies who
//! is talking to it. It cannot open an envelope or sign a decision.

use latch_crypto::keys::verify_signature;
use latch_proto::phone::{parse_timestamp, request_signing_input, MAX_CLOCK_SKEW_MS};
use latch_proto::relay::{hello_signing_input, ErrorCode};

use crate::state::Refusal;

/// Checks a workstation's answer to a `challenge`.
pub(crate) fn check_hello(
    nonce: &[u8],
    relay_host: &str,
    workstation_id: &str,
    identity_key: &[u8],
    signature: &[u8],
) -> Result<(), Refusal> {
    let input = hello_signing_input(nonce, relay_host, workstation_id);
    verify_signature(identity_key, &input, signature)
        .map_err(|_| Refusal::new(ErrorCode::Unauthorized, "hello signature does not verify"))
}

/// Verifies an Ed25519 signature. Used for "session broken" notices, which
/// the relay checks before it stores or forwards them.
pub(crate) fn verify(key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), ()> {
    verify_signature(key, message, signature).map_err(|_| ())
}

/// The three `Latch-*` headers of a phone request, as text.
pub(crate) struct SignedHeaders<'a> {
    pub device_id: &'a str,
    pub timestamp: &'a str,
    pub signature: &'a str,
}

/// Checks the timestamp and signature of a phone request against the
/// device's registered key. Returns the timestamp, which is then known to
/// be the one the device signed.
pub(crate) fn check_device_request(
    headers: &SignedHeaders<'_>,
    auth_key: &[u8],
    method: &str,
    path_and_query: &str,
    body: &[u8],
    now_unix_ms: u64,
) -> Result<u64, Refusal> {
    let unauthorized = |message: &str| Refusal::new(ErrorCode::Unauthorized, message);
    // Plain decimal digits only: `+17` and `017` are refused before the
    // signature is looked at.
    let timestamp =
        parse_timestamp(headers.timestamp).ok_or_else(|| unauthorized("timestamp is not plain decimal digits"))?;
    if timestamp.abs_diff(now_unix_ms) > MAX_CLOCK_SKEW_MS {
        return Err(unauthorized("timestamp is too far from the relay's clock"));
    }
    let signature =
        latch_proto::encoding::b64_decode(headers.signature).map_err(|_| unauthorized("signature is not base64url"))?;
    let input = request_signing_input(method, path_and_query, timestamp, headers.device_id, body);
    verify_signature(auth_key, &input, &signature).map_err(|_| unauthorized("request signature does not verify"))?;
    Ok(timestamp)
}

#[cfg(test)]
mod tests {
    use latch_crypto::keys::SigningIdentity;
    use latch_proto::encoding::b64_encode;

    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn hello_signature_covers_nonce_host_and_workstation() {
        let identity = SigningIdentity::generate();
        let signature = identity.sign(&hello_signing_input(b"nonce", "relay.example", "wks_1"));
        let check = |nonce: &[u8], host: &str, id: &str| check_hello(nonce, host, id, &identity.public(), &signature);
        assert!(check(b"nonce", "relay.example", "wks_1").is_ok());
        assert_eq!(check(b"other", "relay.example", "wks_1").unwrap_err().code, ErrorCode::Unauthorized);
        assert!(check(b"nonce", "relay.example:8787", "wks_1").is_err());
        assert!(check(b"nonce", "relay.example", "wks_2").is_err());
        let other = SigningIdentity::generate();
        assert!(check_hello(b"nonce", "relay.example", "wks_1", &other.public(), &signature).is_err());
        assert!(check_hello(b"nonce", "relay.example", "wks_1", &[0; 5], &signature).is_err());
    }

    #[test]
    fn device_request_signature_and_clock_skew() {
        let key = SigningIdentity::generate();
        let path = "/v1/devices/dev_1/events?after=3";
        let sign = |timestamp: u64, body: &[u8]| {
            b64_encode(&key.sign(&request_signing_input("GET", path, timestamp, "dev_1", body)))
        };
        let check = |timestamp: &str, signature: &str, method: &str, path: &str, body: &[u8]| {
            let headers = SignedHeaders { device_id: "dev_1", timestamp, signature };
            check_device_request(&headers, &key.public(), method, path, body, NOW)
        };
        let now = NOW.to_string();
        let good = sign(NOW, b"");
        assert!(check(&now, &good, "GET", path, b"").is_ok());
        assert!(check(&now, &good, "POST", path, b"").is_err());
        assert!(check(&now, &good, "GET", "/v1/devices/dev_1/events?after=4", b"").is_err());
        assert!(check(&now, &good, "GET", path, b"x").is_err());
        assert!(check(&now, "not base64 !", "GET", path, b"").is_err());
        assert!(check("soon", &good, "GET", path, b"").is_err());

        // The same number in another spelling is refused, though the
        // signature covers the number and would verify.
        for spelling in [format!("+{NOW}"), format!("0{NOW}"), format!(" {NOW}"), format!("{NOW} "), format!("{NOW}.0")]
        {
            assert!(check(&spelling, &good, "GET", path, b"").is_err(), "{spelling:?} was accepted");
        }

        // Exactly at the limit is accepted; one millisecond past it is not,
        // in either direction, even with a valid signature.
        for (timestamp, ok) in [
            (NOW - MAX_CLOCK_SKEW_MS, true),
            (NOW + MAX_CLOCK_SKEW_MS, true),
            (NOW - MAX_CLOCK_SKEW_MS - 1, false),
            (NOW + MAX_CLOCK_SKEW_MS + 1, false),
        ] {
            let result = check(&timestamp.to_string(), &sign(timestamp, b""), "GET", path, b"");
            assert_eq!(result.is_ok(), ok, "timestamp {timestamp}");
        }
    }
}
