//! The "session broken" notice.
//!
//! An envelope names the session it was sealed with. A party that receives
//! one it cannot use tells the other side with this notice. The notice cannot
//! travel inside the session, which is the thing that is broken, so it is
//! sent in clear and signed with the sender's long-lived key: the
//! workstation's identity key, or the phone's request key (`auth_key`).
//!
//! A verified notice has one effect: the receiver marks that pairing as
//! broken and tells the user to pair again. It deletes nothing and starts
//! nothing. The checks are in `latch_crypto::notice`; the rules are in
//! `docs/protocol/03-envelope.md`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::encoding::put_field;

/// Label of the signing input of a "session broken" notice.
pub const SESSION_BROKEN_LABEL: &[u8] = b"latch/v1/session-broken\0";
/// Length of a session identifier, in bytes.
pub const SESSION_ID_LEN: usize = 16;
/// The shortest time between two notices that one party sends about one
/// device: ten minutes. An envelope that would cause a notice sooner causes
/// none.
pub const SESSION_BROKEN_MIN_INTERVAL_MS: u64 = 10 * 60 * 1000;

/// Which side of a pairing sent a notice. A closed enumeration: a notice
/// with any other value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NoticeSender {
    /// Signed with the workstation's identity key.
    Workstation,
    /// Signed with the phone's request key (`auth_key`).
    Phone,
}

impl NoticeSender {
    /// The byte that stands for the sender in the signing input.
    pub fn signing_byte(self) -> u8 {
        match self {
            NoticeSender::Workstation => 0x01,
            NoticeSender::Phone => 0x02,
        }
    }

    /// The other side.
    pub fn peer(self) -> NoticeSender {
        match self {
            NoticeSender::Workstation => NoticeSender::Phone,
            NoticeSender::Phone => NoticeSender::Workstation,
        }
    }
}

/// "I received an envelope of this session and cannot use it."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionBrokenNotice {
    /// The workstation of the pairing.
    pub workstation_id: String,
    /// The device of the pairing.
    pub device_id: String,
    /// Who sends the notice and signed it.
    pub sender: NoticeSender,
    /// The session identifier in the header of the envelope the sender could
    /// not use: 16 bytes, as 32 lowercase hex characters.
    #[serde(with = "crate::encoding::hex16")]
    #[schemars(with = "String")]
    pub session_id: [u8; SESSION_ID_LEN],
    /// The sender's clock when it signed.
    pub sent_at_unix_ms: u64,
    /// Ed25519 signature over [`SessionBrokenNotice::signing_input`], 64
    /// bytes, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub signature: Vec<u8>,
}

impl SessionBrokenNotice {
    /// The bytes that are signed:
    ///
    /// ```text
    /// "latch/v1/session-broken" || 0x00
    /// || field(workstation_id) || field(device_id)
    /// || sender (1 byte: 01 workstation, 02 phone)
    /// || session_id (16 bytes)
    /// || sent_at_unix_ms (8 bytes, big-endian)
    /// ```
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SESSION_BROKEN_LABEL.len() + 8 + 64 + 64 + 1 + SESSION_ID_LEN + 8);
        out.extend_from_slice(SESSION_BROKEN_LABEL);
        put_field(&mut out, self.workstation_id.as_bytes());
        put_field(&mut out, self.device_id.as_bytes());
        out.push(self.sender.signing_byte());
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.sent_at_unix_ms.to_be_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice() -> SessionBrokenNotice {
        SessionBrokenNotice {
            workstation_id: "wks_1".into(),
            device_id: "dev_1".into(),
            sender: NoticeSender::Phone,
            session_id: [0xab; 16],
            sent_at_unix_ms: 1_800_000_000_000,
            signature: vec![7; 64],
        }
    }

    #[test]
    fn the_wire_form_is_the_documented_one() {
        let text = serde_json::to_string(&notice()).unwrap();
        assert!(text.starts_with(
            r#"{"workstation_id":"wks_1","device_id":"dev_1","sender":"phone","session_id":"abababababababababababababababab","sent_at_unix_ms":1800000000000,"signature":""#
        ));
        assert_eq!(serde_json::from_str::<SessionBrokenNotice>(&text).unwrap(), notice());
        // The sender is a closed enumeration, and the identifier has one length.
        assert!(serde_json::from_str::<SessionBrokenNotice>(&text.replace("\"phone\"", "\"relay\"")).is_err());
        assert!(serde_json::from_str::<SessionBrokenNotice>(&text.replace("abab", "ab")).is_err());
    }

    #[test]
    fn every_field_but_the_signature_is_in_the_signing_input() {
        let base = notice().signing_input();
        assert!(base.starts_with(b"latch/v1/session-broken\0"));
        assert_eq!(base.len(), 24 + (4 + 5) + (4 + 5) + 1 + 16 + 8);
        let changed: [fn(&mut SessionBrokenNotice); 5] = [
            |n| n.workstation_id = "wks_2".into(),
            |n| n.device_id = "dev_2".into(),
            |n| n.sender = NoticeSender::Workstation,
            |n| n.session_id[15] ^= 1,
            |n| n.sent_at_unix_ms += 1,
        ];
        for change in changed {
            let mut other = notice();
            change(&mut other);
            assert_ne!(other.signing_input(), base);
        }
        let mut other = notice();
        other.signature = vec![8; 64];
        assert_eq!(other.signing_input(), base);
        // The two identifiers cannot run into each other.
        let mut a = notice();
        a.workstation_id = "wks_1d".into();
        a.device_id = "ev_1".into();
        assert_ne!(a.signing_input(), base);
    }
}
