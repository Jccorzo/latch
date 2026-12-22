//! The pairing link shown as a QR code, and the payload the phone returns.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::encoding::{b64_decode, b64_encode};
use crate::ProtoError;

/// Version of the pairing link format.
pub const PAIRING_LINK_VERSION: u32 = 0;

/// Everything the phone needs to pair, carried in a QR code.
///
/// Two spellings carry the same parameters:
///
/// - `latch://pair?<parameters>` for the installed app;
/// - `https://<host>/pair#<parameters>` for the App Clip and Instant App. The
///   parameters sit in the fragment so that they are not sent to the web
///   server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingLink {
    /// Base URL of the relay, such as `https://relay.example`.
    pub relay: String,
    pub slot_id: String,
    pub workstation_id: String,
    pub workstation_label: String,
    /// Single-use X25519 public key for this pairing attempt.
    pub pairing_key: [u8; 32],
    /// Single-use 32-byte secret mixed into the handshake.
    pub pairing_secret: [u8; 32],
    /// The workstation's long-term Ed25519 public key.
    pub identity_key: [u8; 32],
    /// Slug of the ADE that started the pairing, for partner attribution.
    pub referrer: Option<String>,
}

impl PairingLink {
    fn parameters(&self) -> String {
        let mut q = form_urlencoded::Serializer::new(String::new());
        q.append_pair("v", &PAIRING_LINK_VERSION.to_string());
        q.append_pair("r", &self.relay);
        q.append_pair("s", &self.slot_id);
        q.append_pair("w", &self.workstation_id);
        q.append_pair("n", &self.workstation_label);
        q.append_pair("k", &b64_encode(&self.pairing_key));
        q.append_pair("p", &b64_encode(&self.pairing_secret));
        q.append_pair("i", &b64_encode(&self.identity_key));
        if let Some(referrer) = &self.referrer {
            q.append_pair("ref", referrer);
        }
        q.finish()
    }

    /// The `latch://pair?...` form.
    pub fn to_app_url(&self) -> String {
        format!("latch://pair?{}", self.parameters())
    }

    /// The `https://<host>/pair#...` form.
    pub fn to_web_url(&self, site: &str) -> String {
        format!("{}/pair#{}", site.trim_end_matches('/'), self.parameters())
    }

    /// Parses either form.
    pub fn parse(url: &str) -> Result<Self, ProtoError> {
        let err = |m: &str| ProtoError::PairingLink(m.to_owned());
        let parameters = if let Some(rest) = url.strip_prefix("latch://pair?") {
            rest
        } else if let Some((before, fragment)) = url.split_once('#') {
            let path = before.split('?').next().unwrap_or(before);
            if !(before.starts_with("https://") && path.trim_end_matches('/').ends_with("/pair")) {
                return Err(err("not a pairing URL"));
            }
            fragment
        } else {
            return Err(err("not a pairing URL"));
        };

        let mut relay = None;
        let mut slot_id = None;
        let mut workstation_id = None;
        let mut label = None;
        let mut pairing_key = None;
        let mut pairing_secret = None;
        let mut identity_key = None;
        let mut referrer = None;
        let mut version = None;
        for (key, value) in form_urlencoded::parse(parameters.as_bytes()) {
            let value = value.into_owned();
            match key.as_ref() {
                "v" => version = Some(value),
                "r" => relay = Some(value),
                "s" => slot_id = Some(value),
                "w" => workstation_id = Some(value),
                "n" => label = Some(value),
                "k" => pairing_key = Some(key32(&value)?),
                "p" => pairing_secret = Some(key32(&value)?),
                "i" => identity_key = Some(key32(&value)?),
                "ref" => referrer = Some(value),
                _ => {} // unknown parameters are ignored so the format can grow
            }
        }
        if version.as_deref() != Some("0") {
            return Err(err("unsupported pairing link version"));
        }
        let relay = relay.ok_or_else(|| err("missing relay"))?;
        if !(relay.starts_with("https://") || relay.starts_with("http://")) {
            return Err(err("relay must be an http or https URL"));
        }
        Ok(PairingLink {
            relay,
            slot_id: slot_id.ok_or_else(|| err("missing slot"))?,
            workstation_id: workstation_id.ok_or_else(|| err("missing workstation"))?,
            workstation_label: label.unwrap_or_default(),
            pairing_key: pairing_key.ok_or_else(|| err("missing pairing key"))?,
            pairing_secret: pairing_secret.ok_or_else(|| err("missing pairing secret"))?,
            identity_key: identity_key.ok_or_else(|| err("missing identity key"))?,
            referrer,
        })
    }
}

fn key32(text: &str) -> Result<[u8; 32], ProtoError> {
    let bytes = b64_decode(text)?;
    bytes
        .try_into()
        .map_err(|_| ProtoError::PairingLink("key is not 32 bytes".into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    Ios,
    Android,
    /// The command-line test phone.
    Test,
}

/// What the phone tells the workstation about itself. It travels encrypted
/// inside the pairing handshake message, so the relay cannot read or alter it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceDescription {
    pub device_id: String,
    pub label: String,
    pub platform: DevicePlatform,
    /// P-256 public key that signs decisions: SEC1 uncompressed point, 65
    /// bytes, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub decision_key: Vec<u8>,
    /// Ed25519 public key that signs the phone's requests to the relay, 32
    /// bytes, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub auth_key: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> PairingLink {
        PairingLink {
            relay: "https://relay.example".into(),
            slot_id: "slot_01ABC".into(),
            workstation_id: "wks_01DEF".into(),
            workstation_label: "Work MacBook & co".into(),
            pairing_key: [1; 32],
            pairing_secret: [2; 32],
            identity_key: [3; 32],
            referrer: Some("conductor".into()),
        }
    }

    #[test]
    fn app_url_round_trips() {
        let url = link().to_app_url();
        assert!(url.starts_with("latch://pair?v=0&"));
        assert_eq!(PairingLink::parse(&url).unwrap(), link());
    }

    #[test]
    fn web_url_round_trips_and_keeps_secret_in_fragment() {
        let url = link().to_web_url("https://latch.example/");
        let (before, _) = url.split_once('#').unwrap();
        assert_eq!(before, "https://latch.example/pair");
        assert_eq!(PairingLink::parse(&url).unwrap(), link());
    }

    #[test]
    fn rejects_bad_links() {
        assert!(PairingLink::parse("https://latch.example/other#v=0").is_err());
        assert!(PairingLink::parse("http://latch.example/pair#v=0").is_err());
        assert!(PairingLink::parse("latch://pair?v=1&r=https://x&s=a&w=b").is_err());
        let short_key = link().to_app_url().replace(&b64_encode(&[1; 32]), "AQID");
        assert!(PairingLink::parse(&short_key).is_err());
        let bad_relay = link().to_app_url().replace("https%3A%2F%2Frelay.example", "ftp%3A%2F%2Fx");
        assert!(PairingLink::parse(&bad_relay).is_err());
    }
}
