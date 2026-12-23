//! The pairing link shown as a QR code, and the payload the phone returns.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::encoding::{b64_decode, b64_encode};
use crate::url::UrlError;
use crate::ProtoError;

/// Version of the pairing link format.
pub const PAIRING_LINK_VERSION: u32 = 1;

/// Everything the phone needs to pair, carried in a QR code.
///
/// Two spellings carry the same parameters:
///
/// - `latch://pair?<parameters>` for the installed app;
/// - `https://<host>/pair#<parameters>` for the App Clip and Instant App. The
///   parameters sit in the fragment so that they are not sent to the web
///   server.
///
/// A link holds the pairing secret. The secret is wiped when the link is
/// dropped, `Debug` does not print it, and it is read through
/// [`PairingLink::pairing_secret`].
#[derive(Clone, PartialEq, Eq)]
pub struct PairingLink {
    /// Base URL of the relay, such as `https://relay.example`. See
    /// [`validate_relay_url`] for what is accepted.
    pub relay: String,
    /// The slot the relay issued. Passes [`crate::ids::is_valid_id`].
    pub slot_id: String,
    /// The workstation's identifier. Passes [`crate::ids::is_valid_id`].
    pub workstation_id: String,
    pub workstation_label: String,
    /// Single-use X25519 public key for this pairing attempt.
    pub pairing_key: [u8; 32],
    /// Single-use 32-byte secret mixed into the handshake.
    pairing_secret: [u8; 32],
    /// The workstation's long-term Ed25519 public key.
    pub identity_key: [u8; 32],
    /// A hash that commits the workstation to a random value it keeps
    /// until the phone has answered. The six-digit code depends on that
    /// value, and the phone checks the value against this hash before it
    /// shows a code (`docs/protocol/01-pairing.md`, "The six-digit code").
    pub commitment: [u8; 32],
    /// Slug of the ADE that started the pairing, for partner attribution.
    pub referrer: Option<String>,
}

impl Drop for PairingLink {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.pairing_secret);
    }
}

impl std::fmt::Debug for PairingLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingLink")
            .field("relay", &self.relay)
            .field("slot_id", &self.slot_id)
            .field("workstation_id", &self.workstation_id)
            .field("workstation_label", &self.workstation_label)
            .field("pairing_key", &hex::encode(self.pairing_key))
            .field("identity_key", &hex::encode(self.identity_key))
            .field("commitment", &hex::encode(self.commitment))
            .field("referrer", &self.referrer)
            .finish_non_exhaustive()
    }
}

impl PairingLink {
    /// Puts a link together from its parts. Nothing is checked here:
    /// [`PairingLink::validate`] applies the rules, and
    /// [`PairingLink::parse`] applies them to every link it reads.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        relay: &str,
        slot_id: &str,
        workstation_id: &str,
        workstation_label: &str,
        pairing_key: [u8; 32],
        pairing_secret: [u8; 32],
        identity_key: [u8; 32],
        commitment: [u8; 32],
        referrer: Option<String>,
    ) -> Self {
        PairingLink {
            relay: relay.to_owned(),
            slot_id: slot_id.to_owned(),
            workstation_id: workstation_id.to_owned(),
            workstation_label: workstation_label.to_owned(),
            pairing_key,
            pairing_secret,
            identity_key,
            commitment,
            referrer,
        }
    }

    /// The single-use secret of this pairing attempt. Whoever holds it and
    /// the rest of the link can answer the pairing: do not log it, and wipe
    /// any copy made of it.
    pub fn pairing_secret(&self) -> &[u8; 32] {
        &self.pairing_secret
    }

    /// Replaces the secret. For tests and test vectors, which need a link
    /// that is wrong in one place.
    #[doc(hidden)]
    pub fn set_pairing_secret(&mut self, pairing_secret: [u8; 32]) {
        self.pairing_secret = pairing_secret;
    }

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
        q.append_pair("c", &b64_encode(&self.commitment));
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

    /// Parses either form, and refuses a link that fails [`PairingLink::validate`].
    ///
    /// A link is untrusted input: anyone can print a QR code. The rules are in
    /// `docs/protocol/01-pairing.md`, and `vectors/pairing.json` lists links
    /// that must parse and links that must not.
    pub fn parse(url: &str) -> Result<Self, ProtoError> {
        let err = |m: &str| ProtoError::PairingLink(m.to_owned());
        let parameters = if let Some(rest) = url.strip_prefix("latch://pair?") {
            if rest.contains('#') {
                return Err(err("the app form has no fragment"));
            }
            rest
        } else if let Some((address, fragment)) = url.split_once('#') {
            check_web_address(address)?;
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
        let mut commitment = None;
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
                "c" => commitment = Some(key32(&value)?),
                "ref" => referrer = Some(value),
                _ => {} // unknown parameters are ignored so the format can grow
            }
        }
        // There is one version. A link of the version before it has no
        // commitment and is refused, not read as if it had one.
        if version.as_deref() != Some("1") {
            return Err(err("unsupported pairing link version"));
        }
        let link = PairingLink {
            relay: relay.ok_or_else(|| err("missing relay"))?,
            slot_id: slot_id.ok_or_else(|| err("missing slot"))?,
            workstation_id: workstation_id.ok_or_else(|| err("missing workstation"))?,
            workstation_label: label.unwrap_or_default(),
            pairing_key: pairing_key.ok_or_else(|| err("missing pairing key"))?,
            pairing_secret: pairing_secret.ok_or_else(|| err("missing pairing secret"))?,
            identity_key: identity_key.ok_or_else(|| err("missing identity key"))?,
            commitment: commitment.ok_or_else(|| err("missing commitment"))?,
            referrer,
        };
        link.validate()?;
        Ok(link)
    }

    /// Checks the parts of a link that have a rule: the relay URL
    /// ([`validate_relay_url`]) and the two identifiers
    /// ([`crate::ids::is_valid_id`]).
    ///
    /// [`PairingLink::parse`] applies this to every link it reads. A
    /// workstation should call it on a link it built before showing it, so
    /// that it never shows a QR code that every phone will refuse.
    pub fn validate(&self) -> Result<(), ProtoError> {
        let err = |m: &str| ProtoError::PairingLink(m.to_owned());
        validate_relay_url(&self.relay)?;
        if !crate::ids::is_valid_id(&self.slot_id) {
            return Err(err("slot is not a valid identifier"));
        }
        if !crate::ids::is_valid_id(&self.workstation_id) {
            return Err(err("workstation is not a valid identifier"));
        }
        Ok(())
    }
}

/// Checks the base URL of a relay, as carried in a pairing link.
///
/// - It is `https://host[:port]`, with an optional path.
/// - `http://` is accepted only when the host is on the same machine:
///   `localhost`, an address in `127.0.0.0/8`, or `[::1]`. That is for a relay
///   on a development machine.
/// - The host is a DNS name in ASCII, an IPv4 address written as four decimal
///   numbers, or an IPv6 address in square brackets.
/// - It has no user name or password, no query and no fragment.
/// - The scheme is written in lower case.
pub fn validate_relay_url(relay: &str) -> Result<(), ProtoError> {
    let err = |m: &str| ProtoError::PairingLink(m.to_owned());
    let url = crate::url::parse(relay, &["https", "http"]).map_err(|e| {
        err(match e {
            UrlError::Scheme => "relay must be an http or https URL",
            UrlError::Characters => "relay has a character a URL may not hold",
            UrlError::UserInfo => "relay must not have a user name or password",
            UrlError::Host => "relay has no usable host",
            UrlError::Port => "relay has a bad port",
        })
    })?;
    if url.has_query || url.has_fragment {
        return Err(err("relay must not have a query or fragment"));
    }
    if url.scheme == "http" && !url.loopback {
        return Err(err("relay must be https unless its host is this machine"));
    }
    Ok(())
}

/// Checks the part of the web form before `#`: `https://<host>...`, with a
/// real host and a path that ends in `/pair`.
fn check_web_address(address: &str) -> Result<(), ProtoError> {
    let not_a_link = || ProtoError::PairingLink("not a pairing URL".to_owned());
    let url = crate::url::parse(address, &["https"]).map_err(|_| not_a_link())?;
    if url.path.trim_end_matches('/').ends_with("/pair") {
        Ok(())
    } else {
        Err(not_a_link())
    }
}

fn key32(text: &str) -> Result<[u8; 32], ProtoError> {
    let bytes = b64_decode(text)?;
    bytes.try_into().map_err(|_| ProtoError::PairingLink("key is not 32 bytes".into()))
}

/// What kind of device paired. The device's own word, for display only. An
/// open enumeration: a platform this version does not know is kept and
/// shown as its text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    Ios,
    Android,
    /// A browser.
    Web,
    /// The command-line test phone.
    Test,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl DevicePlatform {
    /// The text on the wire.
    pub fn as_wire(&self) -> &str {
        match self {
            DevicePlatform::Ios => "ios",
            DevicePlatform::Android => "android",
            DevicePlatform::Web => "web",
            DevicePlatform::Test => "test",
            DevicePlatform::Unknown(text) => text,
        }
    }
}

/// What the phone tells the workstation about itself. It travels encrypted
/// inside the pairing handshake message, so the relay cannot read or alter it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceDescription {
    /// The identifier that `auth_key` gives
    /// ([`crate::ids::device_id_for_key`]). A description whose identifier is
    /// anything else is refused.
    pub device_id: String,
    pub label: String,
    pub platform: DevicePlatform,
    /// P-256 public key that signs every decision of this device: SEC1
    /// uncompressed point, 65 bytes, base64url.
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
    /// The identifier this phone had in an earlier pairing with the same
    /// workstation, when it pairs again. The workstation removes that
    /// earlier device once the user has confirmed the new pairing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_device_id: Option<String>,
}

impl DeviceDescription {
    /// Describes a device whose request-signing key is `auth_key`. The
    /// identifier is derived from the key; there is no way to choose it.
    pub fn new(label: &str, platform: DevicePlatform, decision_key: Vec<u8>, auth_key: &[u8; 32]) -> Self {
        DeviceDescription {
            device_id: crate::ids::device_id_for_key(auth_key),
            label: label.to_owned(),
            platform,
            decision_key,
            auth_key: auth_key.to_vec(),
            app_version: None,
            replaces_device_id: None,
        }
    }

    /// Whether `device_id` is the identifier that `auth_key` gives.
    pub fn id_matches_key(&self) -> bool {
        crate::ids::device_id_matches_key(&self.device_id, &self.auth_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> PairingLink {
        PairingLink::new(
            "https://relay.example",
            "slot_01ABC",
            "wks_01DEF",
            "Work MacBook & co",
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            Some("conductor".into()),
        )
    }

    /// A link is printed by logs and failed assertions. The secret is not
    /// in what they print, in either form of `{:?}`.
    #[test]
    fn debug_output_holds_no_secret() {
        let mut link = link();
        link.set_pairing_secret([0x5a; 32]);
        for text in [format!("{link:?}"), format!("{link:#?}")] {
            assert!(!text.contains(&hex::encode([0x5au8; 32])), "{text}");
            assert!(!text.contains(&b64_encode(&[0x5a; 32])), "{text}");
            assert!(!text.contains("90, 90") && !text.contains("secret"), "{text}");
            // What is not secret is still there, to make a log useful.
            assert!(text.contains("slot_01ABC") && text.contains(&hex::encode([1u8; 32])), "{text}");
        }
        assert_eq!(link.pairing_secret(), &[0x5a; 32]);
        // The secret still travels in the link itself.
        assert!(link.to_app_url().contains(&b64_encode(&[0x5a; 32])));
    }

    #[test]
    fn app_url_round_trips() {
        let url = link().to_app_url();
        assert!(url.starts_with("latch://pair?v=1&"));
        assert_eq!(PairingLink::parse(&url).unwrap(), link());
    }

    #[test]
    fn a_link_without_a_commitment_or_of_the_version_before_is_refused() {
        let url = link().to_app_url();
        let commitment = format!("&c={}", b64_encode(&link().commitment));
        assert!(url.contains(&commitment));
        // The version before had no commitment. Neither it, nor a link that
        // claims this version and leaves the commitment out, is read.
        let without = url.replace(&commitment, "");
        assert!(PairingLink::parse(&without).is_err());
        let old = without.replace("pair?v=1&", "pair?v=0&");
        assert!(PairingLink::parse(&old).is_err());
        assert!(PairingLink::parse(&url.replace("pair?v=1&", "pair?v=0&")).is_err());
        assert!(PairingLink::parse(&url.replace("pair?v=1&", "pair?v=2&")).is_err());
        assert!(PairingLink::parse(&url.replace("pair?v=1&", "pair?")).is_err());
        // A commitment of another length.
        let short = url.replace(&commitment, "&c=AQID");
        assert!(PairingLink::parse(&short).is_err());
        let empty = url.replace(&commitment, "&c=");
        assert!(PairingLink::parse(&empty).is_err());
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
        assert!(PairingLink::parse("latch://pair?v=0&r=https://x&s=a&w=b").is_err());
        let short_key = link().to_app_url().replace(&b64_encode(&[1; 32]), "AQID");
        assert!(PairingLink::parse(&short_key).is_err());
        let bad_relay = link().to_app_url().replace("https%3A%2F%2Frelay.example", "ftp%3A%2F%2Fx");
        assert!(PairingLink::parse(&bad_relay).is_err());
    }

    fn with(change: impl Fn(&mut PairingLink)) -> Result<PairingLink, ProtoError> {
        let mut changed = link();
        change(&mut changed);
        PairingLink::parse(&changed.to_app_url())
    }

    #[test]
    fn identifiers_must_pass_the_shared_rule() {
        assert!(with(|l| l.slot_id = "slot.1-A_b".into()).is_ok());
        for bad in ["", "..", "a/b", "a b", "slot?x", &"s".repeat(65)] {
            assert!(with(|l| l.slot_id = bad.into()).is_err(), "slot {bad:?}");
            assert!(with(|l| l.workstation_id = bad.into()).is_err(), "workstation {bad:?}");
        }
        // Present with no value is not the same as a valid identifier.
        let empty_slot = link().to_app_url().replace("s=slot_01ABC", "s=");
        assert!(PairingLink::parse(&empty_slot).is_err());
    }

    #[test]
    fn relay_must_be_https_or_http_on_this_machine() {
        for good in [
            "https://relay.example",
            "https://relay.example:8443",
            "https://relay.example/latch",
            "https://192.0.2.7",
            "http://localhost:8787",
            "http://127.0.0.1:8787",
            "http://127.8.9.10",
            "http://[::1]:8787",
        ] {
            assert!(with(|l| l.relay = good.into()).is_ok(), "{good}");
        }
        for bad in [
            "http://relay.example",
            "http://192.168.1.20:8787",
            "http://localhost.example",
            "http://127.1",
            "https://relay.example@other.example",
            "https://user:pw@relay.example",
            "https://relay.example?x=1",
            "https://relay.example/#frag",
            "https://",
            "https:///v1",
            "https://relay.example:99999",
            "HTTPS://relay.example",
            "https://relay.example/a b",
            "wss://relay.example",
        ] {
            assert!(with(|l| l.relay = bad.into()).is_err(), "{bad}");
            assert!(validate_relay_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn web_form_needs_a_real_host_and_the_pair_path() {
        let parameters = link().to_app_url().replace("latch://pair?", "");
        for good in
            ["https://latch.example/pair", "https://latch.example/app/pair/", "https://latch.example/pair?utm=x"]
        {
            assert_eq!(PairingLink::parse(&format!("{good}#{parameters}")).unwrap(), link(), "{good}");
        }
        for bad in [
            "https://pair",
            "https:///pair",
            "https://user@latch.example/pair",
            "https://latch.example/xpair",
            "https://latch.example/pair/more",
            "https://latch.example:0/pair",
            "http://localhost/pair",
        ] {
            assert!(PairingLink::parse(&format!("{bad}#{parameters}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn app_form_has_no_fragment() {
        let url = format!("{}#ignored", link().to_app_url());
        assert!(PairingLink::parse(&url).is_err());
    }

    #[test]
    fn validate_is_what_parse_applies() {
        assert!(link().validate().is_ok());
        let mut bad = link();
        bad.relay = "http://relay.example".into();
        assert!(bad.validate().is_err());
        assert!(PairingLink::parse(&bad.to_app_url()).is_err());
    }
}
