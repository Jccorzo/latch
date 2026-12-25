//! Byte strings broken into named parts, and stable names for errors.

use latch_crypto::decision::DecisionError;
use latch_crypto::CryptoError;
use latch_proto::ProtoError;
use serde::{Deserialize, Serialize};

/// One named piece of a longer byte string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    /// What the bytes are.
    pub field: String,
    /// The bytes, lowercase hex.
    pub hex: String,
}

/// Builds a byte string from named parts, so that the breakdown published
/// with a vector is the same data the vector was built from.
#[derive(Debug, Default)]
pub struct Parts(Vec<Part>);

impl Parts {
    /// An empty list.
    pub fn new() -> Self {
        Parts(Vec::new())
    }

    /// Appends bytes as they are.
    pub fn raw(mut self, field: &str, bytes: &[u8]) -> Self {
        self.0.push(Part { field: field.to_owned(), hex: hex::encode(bytes) });
        self
    }

    /// Appends a four-byte big-endian length, then the bytes.
    pub fn field(self, field: &str, bytes: &[u8]) -> Self {
        let len = (bytes.len() as u32).to_be_bytes();
        self.raw(&format!("{field}: length"), &len).raw(field, bytes)
    }

    /// Appends an optional field: a present one as [`Parts::field`], an
    /// absent one as the four bytes `ff ff ff ff`.
    pub fn opt_field(self, field: &str, bytes: Option<&[u8]>) -> Self {
        match bytes {
            Some(bytes) => self.field(field, bytes),
            None => self.raw(&format!("{field}: absent"), &u32::MAX.to_be_bytes()),
        }
    }

    /// All parts joined.
    pub fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|part| hex::decode(&part.hex).expect("parts hold valid hex")).collect()
    }

    /// The parts.
    pub fn into_vec(self) -> Vec<Part> {
        self.0
    }
}

/// Joins the parts of a published breakdown back into bytes.
pub fn join(parts: &[Part]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for part in parts {
        out.extend(unhex(&part.hex)?);
    }
    Ok(out)
}

/// Decodes lowercase hex from a vector file.
pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|e| format!("bad hex in vector file: {e}"))
}

/// Decodes hex that must be exactly `N` bytes.
pub fn unhex_n<const N: usize>(text: &str) -> Result<[u8; N], String> {
    unhex(text)?.try_into().map_err(|_| format!("expected {N} bytes of hex"))
}

/// Renders parts as a table with offsets, for the documentation. A part
/// longer than 96 bytes shows its first 32 bytes and how many follow.
pub fn render(parts: &[Part]) -> String {
    const BYTES_PER_LINE: usize = 16;
    const LONG: usize = 96;
    const SHOWN_OF_LONG: usize = 32;
    let width = parts.iter().map(|part| part.field.len()).max().unwrap_or(0).max("field".len());
    let mut out = format!("offset  length  {:<width$}  bytes\n", "field");
    let mut offset = 0;
    for part in parts {
        let bytes = hex::decode(&part.hex).expect("parts hold valid hex");
        let shown = if bytes.len() > LONG { &bytes[..SHOWN_OF_LONG] } else { &bytes[..] };
        let mut lines: Vec<String> = shown
            .chunks(BYTES_PER_LINE)
            .map(|chunk| chunk.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(" "))
            .collect();
        if shown.len() < bytes.len() {
            lines.push(format!("... {} more bytes", bytes.len() - shown.len()));
        }
        let mut lines = lines.into_iter();
        let first = lines.next().unwrap_or_default();
        out.push_str(format!("{offset:>6}  {:>6}  {:<width$}  {first}", bytes.len(), part.field).trim_end());
        out.push('\n');
        for line in lines {
            out.push_str(&format!("{:>6}  {:>6}  {:<width$}  {line}\n", "", "", ""));
        }
        offset += bytes.len();
    }
    out.push_str(format!("{offset:>6}          (end)").as_str());
    out.push('\n');
    out
}

/// The name a vector file uses for a `latch-crypto` error.
pub fn crypto_error_name(error: &CryptoError) -> String {
    match error {
        CryptoError::Handshake => "handshake".into(),
        CryptoError::PairingPayload => "pairing_payload".into(),
        CryptoError::Envelope(detail) => format!("envelope: {detail}"),
        CryptoError::WrongSession => "wrong_session".into(),
        CryptoError::MessageSignature => "message_signature".into(),
        CryptoError::SignatureRequired => "signature_required".into(),
        CryptoError::Authentication => "authentication".into(),
        CryptoError::Replay(seq) => format!("replay: {seq}"),
        CryptoError::TooOld(seq) => format!("too_old: {seq}"),
        CryptoError::TooFarAhead => "too_far_ahead".into(),
        CryptoError::NotNext => "not_next".into(),
        CryptoError::TooLarge => "too_large".into(),
        CryptoError::DeviceKey(which) => format!("device_key: {which}"),
        CryptoError::UnknownSession => "unknown_session".into(),
        CryptoError::Notice(_) => "notice".into(),
        CryptoError::DeviceId => "device_id".into(),
        CryptoError::RevealMismatch => "reveal_mismatch".into(),
        CryptoError::Key => "key".into(),
        CryptoError::Signature => "signature".into(),
        CryptoError::State => "state".into(),
    }
}

/// The name a vector file uses for a decision check failure.
pub fn decision_error_name(error: &DecisionError) -> &'static str {
    match error {
        DecisionError::WrongTarget => "wrong_target",
        DecisionError::BadSignature => "bad_signature",
        DecisionError::ActionChanged => "action_changed",
        DecisionError::FilesChanged => "files_changed",
        DecisionError::Expired => "expired",
        DecisionError::DecidedBeforeIssued => "decided_before_issued",
        DecisionError::NotAccepted => "not_accepted",
        DecisionError::PresenceRequired => "presence_required",
        DecisionError::Incomplete => "incomplete",
        DecisionError::UnexpectedField => "unexpected_field",
        DecisionError::InvalidGrant => "invalid_grant",
        DecisionError::InvalidComments => "invalid_comments",
    }
}

/// The name a vector file uses for a `latch-proto` error.
pub fn proto_error_name(error: &ProtoError) -> String {
    match error {
        ProtoError::PairingLink(detail) => format!("pairing_link: {detail}"),
        ProtoError::Encoding(_) => "encoding".into(),
        ProtoError::RelayUrl(detail) => format!("relay_url: {detail}"),
        ProtoError::WebSocketAddress(detail) => format!("websocket_address: {detail}"),
        ProtoError::PushRegistration(detail) => format!("push_registration: {detail}"),
        ProtoError::PushBody(detail) => format!("push_body: {detail}"),
        ProtoError::WebPushKey(detail) => format!("web_push_key: {detail}"),
        ProtoError::CardUpdate(detail) => format!("card_update: {detail}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_match_the_library_encoding() {
        let mut expected = b"tag\0".to_vec();
        latch_proto::encoding::put_field(&mut expected, b"abc");
        latch_proto::encoding::put_opt_field(&mut expected, None);
        latch_proto::encoding::put_opt_field(&mut expected, Some(b""));
        let parts = Parts::new().raw("tag", b"tag\0").field("a", b"abc").opt_field("b", None).opt_field("c", Some(b""));
        assert_eq!(parts.bytes(), expected);
        assert_eq!(join(&parts.into_vec()).unwrap(), expected);
    }

    #[test]
    fn render_shows_offsets_and_wraps_long_values() {
        let parts = Parts::new().raw("tag", b"ab").field("value", &[7u8; 20]).into_vec();
        let text = render(&parts);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "offset  length  field          bytes");
        assert_eq!(lines[1], "     0       2  tag            61 62");
        assert_eq!(lines[2], "     2       4  value: length  00 00 00 14");
        assert!(lines[3].starts_with("     6      20  value          07 07"));
        assert_eq!(lines[4].trim(), "07 07 07 07");
        assert_eq!(lines[5].trim(), "26          (end)");
    }

    #[test]
    fn render_shortens_long_values() {
        let text = render(&Parts::new().raw("body", &[0xab; 200]).into_vec());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[1].starts_with("     0     200  body   ab ab"));
        assert_eq!(lines[3].trim(), "... 168 more bytes");
        assert_eq!(lines[4].trim(), "200          (end)");
    }
}
