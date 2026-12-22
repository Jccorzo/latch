//! Pairing: from a scanned link to a session.

use latch_proto::ids::is_valid_id;
use latch_proto::pairing::{DeviceDescription, DevicePlatform, PairingLink};
use latch_proto::phone::{
    PairCompleteRequest, PushEnvironment as ProtoPushEnvironment, PushRegistration as ProtoPushRegistration,
    PushService as ProtoPushService,
};
use latch_proto::relay::RelayDevice;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{guard, LatchError};
use crate::keys::{auth_identity, secret32, DeviceKeys};
use crate::relay::{http_request, HttpRequest, RelayRequest};
use crate::state::PhoneState;

/// What a pairing link says, for showing to the user before pairing.
///
/// The link's secret is not here. To pair, give the link text itself to
/// [`respond_to_pairing`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingLinkInfo {
    /// Base URL of the relay. It is `https://`, or `http://` only when the
    /// host is the phone itself (`localhost`, `127.x.x.x`, `[::1]`), which
    /// is for a development relay.
    pub relay_url: String,
    /// The pairing slot on the relay. Single use.
    pub slot_id: String,
    /// The workstation's identifier.
    pub workstation_id: String,
    /// The workstation's name for itself. May be empty.
    pub workstation_label: String,
    /// The workstation's long-term Ed25519 public key, 32 bytes.
    pub workstation_identity_key: Vec<u8>,
    /// The tool that started the pairing, when the link names one.
    pub referrer: Option<String>,
}

/// Parses a link. `PairingLink::parse` applies every rule of the protocol
/// to it: the relay URL, the two identifiers, the three keys. Nothing is
/// added or forgiven here, white space around the text included, so that
/// this library and the workstation agree on what a link is. The caller
/// wipes the secret when done.
fn parse_link(text: &str) -> Result<PairingLink, LatchError> {
    PairingLink::parse(text).map_err(|_| LatchError::InvalidPairingLink)
}

/// Reads a pairing link: `latch://pair?...` or `https://<host>/pair#...`.
///
/// A link is untrusted input: anyone can print a QR code. A link that is
/// refused must not be used for anything, and its relay must not be
/// contacted. The text is read as it is: white space before or after it is
/// not removed, and makes the link invalid.
///
/// Errors: `InvalidPairingLink`.
#[uniffi::export]
pub fn parse_pairing_link(link: String) -> Result<PairingLinkInfo, LatchError> {
    guard(|| {
        let text = Zeroizing::new(link);
        let mut link = parse_link(&text)?;
        link.pairing_secret.zeroize();
        Ok(PairingLinkInfo {
            relay_url: link.relay,
            slot_id: link.slot_id,
            workstation_id: link.workstation_id,
            workstation_label: link.workstation_label,
            workstation_identity_key: link.identity_key.to_vec(),
            referrer: link.referrer,
        })
    })
}

/// The phone's operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Platform {
    /// iOS and iPadOS.
    Ios,
    /// Android.
    Android,
}

/// What the phone tells the workstation about itself. It travels encrypted
/// inside the handshake; the relay cannot read it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceInfo {
    /// A name the user will recognise, such as the phone's name.
    pub label: String,
    /// The phone's operating system.
    pub platform: Platform,
    /// The app's version, for the workstation's device list.
    #[uniffi(default = None)]
    pub app_version: Option<String>,
    /// When this phone pairs again with a workstation it was paired with
    /// before: the `device_id` it had in that earlier pairing, if the app
    /// still knows it. The workstation removes the earlier device once its
    /// user has confirmed the new pairing. Leave it out for a first pairing.
    #[uniffi(default = None)]
    pub replaces_device_id: Option<String>,
}

/// Which service delivers pushes to this phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PushService {
    /// Apple Push Notification service.
    Apns,
    /// Firebase Cloud Messaging.
    Fcm,
    /// No push service. The phone polls.
    NoPush,
}

/// Which side of the push service the token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PushEnvironment {
    /// The development side.
    Sandbox,
    /// The production side.
    Production,
}

/// The phone's push tokens. The relay reads these; they are not secret from
/// it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PushRegistration {
    /// The service the tokens belong to.
    pub service: PushService,
    /// The token for alerts and background pushes.
    #[uniffi(default = None)]
    pub token: Option<String>,
    /// The token for Live Activity updates.
    #[uniffi(default = None)]
    pub live_activity_token: Option<String>,
    /// Which side of the service the tokens are for.
    #[uniffi(default = None)]
    pub environment: Option<PushEnvironment>,
}

impl PushRegistration {
    pub(crate) fn into_proto(self) -> ProtoPushRegistration {
        ProtoPushRegistration {
            service: match self.service {
                PushService::Apns => ProtoPushService::Apns,
                PushService::Fcm => ProtoPushService::Fcm,
                PushService::NoPush => ProtoPushService::None,
            },
            token: self.token,
            live_activity_token: self.live_activity_token,
            environment: self.environment.map(|e| match e {
                PushEnvironment::Sandbox => ProtoPushEnvironment::Sandbox,
                PushEnvironment::Production => ProtoPushEnvironment::Production,
            }),
        }
    }
}

/// The phone's answer to a pairing link.
#[derive(uniffi::Record)]
pub struct PairingResponse {
    /// This phone's identifier in this pairing, made here. Not secret.
    pub device_id: String,
    /// The workstation's identifier.
    pub workstation_id: String,
    /// The workstation's name for itself. May be empty.
    pub workstation_label: String,
    /// Base URL of the relay, for [`crate::sign_request`].
    pub relay_url: String,
    /// What becomes the six-digit code. There is no code yet: the
    /// workstation first reveals the value its link committed to, which the
    /// relay hands over as `EventsResponse.pairing_reveal`. Give both to
    /// [`pairing_code`]. Keep these bytes in memory only, for this one
    /// pairing attempt.
    pub pending_code: Vec<u8>,
    /// The first session state. **Store it, with the keys, before sending
    /// `request`.**
    pub state: Vec<u8>,
    /// The handshake message on its own. `request` already holds it.
    pub handshake: Vec<u8>,
    /// `POST /v1/pair/{slot}/complete`, ready to send. It is not signed: the
    /// slot is what authorises it. The relay answers 204 once; after that the
    /// slot is used up, so do not send this again once it was answered.
    pub request: HttpRequest,
}

/// Answers a pairing link.
///
/// - `link`: the scanned text.
/// - `keys`: from [`crate::create_device_keys`], made for this pairing.
/// - `decision_public_key`: the public half of the P-256 key the hardware
///   keystore holds. Either the 65-byte uncompressed point (`04 || X || Y`,
///   what iOS exports) or the 91-byte X.509 form (what Android's
///   `getEncoded()` returns).
/// - `push`: the phone's push tokens, when it has them already.
///
/// Nothing is sent. After sending `request`, ask the relay for events
/// until `EventsResponse.pairing_reveal` is there, and pass it to
/// [`pairing_code`] to get the six digits to show. The pairing is complete
/// once the workstation's user confirms the code; the phone learns that
/// from a `Paired` message.
///
/// Errors: `InvalidPairingLink`, `InvalidKey`, `PairingFailed`.
#[uniffi::export]
pub fn respond_to_pairing(
    link: String,
    keys: DeviceKeys,
    decision_public_key: Vec<u8>,
    device: DeviceInfo,
    push: Option<PushRegistration>,
) -> Result<PairingResponse, LatchError> {
    guard(|| {
        let text = Zeroizing::new(link);
        let auth_key = Zeroizing::new(keys.auth_key);
        let agreement_key = Zeroizing::new(keys.agreement_key);

        let auth = auth_identity(&auth_key)?;
        let agreement = secret32(&agreement_key)?;
        let decision_key = crate::keys::decision_public_key(&decision_public_key)?;
        let mut link = parse_link(&text)?;

        if device.replaces_device_id.as_deref().is_some_and(|id| !is_valid_id(id)) {
            return Err(LatchError::InvalidArgument("replaces_device_id"));
        }
        let platform = match device.platform {
            Platform::Ios => DevicePlatform::Ios,
            Platform::Android => DevicePlatform::Android,
        };
        // The device identifier is the one the request key gives. Nothing
        // here lets the app choose it.
        let description = DeviceDescription {
            app_version: device.app_version,
            replaces_device_id: device.replaces_device_id,
            ..DeviceDescription::new(&device.label, platform, decision_key.clone(), &auth.public())
        };
        let response = latch_crypto::pairing::respond(&link, &description, &agreement);
        link.pairing_secret.zeroize();
        let response = response?;

        let complete = PairCompleteRequest {
            device: RelayDevice { device_id: description.device_id.clone(), auth_key: description.auth_key },
            handshake: response.handshake.clone(),
            push: push.map(PushRegistration::into_proto),
        };
        let request = RelayRequest {
            method: "POST".into(),
            path: format!("/v1/pair/{}/complete", link.slot_id),
            body: serde_json::to_vec(&complete).map_err(|_| LatchError::Internal)?,
        };
        Ok(PairingResponse {
            request: http_request(&link.relay, &request, None)?,
            state: PhoneState::new(response.session, decision_key, link.identity_key).to_bytes(),
            device_id: description.device_id,
            workstation_id: link.workstation_id,
            workstation_label: link.workstation_label,
            relay_url: link.relay,
            pending_code: response.pending_code.to_bytes().to_vec(),
            handshake: response.handshake,
        })
    })
}

/// Checks the value the workstation revealed and gives the six-digit code.
///
/// - `pending_code`: `PairingResponse.pending_code` of this attempt.
/// - `pairing_reveal`: `EventsResponse.pairing_reveal`.
///
/// The code is the only thing an app shows the user during pairing, and
/// this is the only function that makes one: it cannot be shown before the
/// value has been checked against the commitment in the pairing link. The
/// user compares the code with the one on the workstation and confirms
/// there.
///
/// Errors: `PairingRevealMismatch` when the value is not the one the link
/// committed to. The pairing is then over: show no code, delete the state
/// and the keys of this attempt, and tell the user that the pairing was
/// stopped because somebody may be interfering with it. Do not try another
/// value. `InvalidArgument` when `pending_code` is not what
/// [`respond_to_pairing`] returned.
#[uniffi::export]
pub fn pairing_code(pending_code: Vec<u8>, pairing_reveal: Vec<u8>) -> Result<String, LatchError> {
    guard(|| {
        let bytes = Zeroizing::new(pending_code);
        let pending = latch_crypto::pairing::PendingCode::from_bytes(&bytes)
            .map_err(|_| LatchError::InvalidArgument("pending_code"))?;
        Ok(pending.reveal(&pairing_reveal)?)
    })
}
