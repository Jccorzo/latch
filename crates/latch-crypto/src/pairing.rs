//! Pairing: turning a scanned QR code into a session.
//!
//! The handshake is `Noise_Xpsk1_25519_ChaChaPoly_SHA256` from the Noise
//! Protocol Framework, as implemented by the `snow` crate. It is one message,
//! from phone to workstation:
//!
//! - The workstation is the responder. Its static key for the handshake is a
//!   single-use X25519 key generated for this pairing attempt and shown in
//!   the QR code.
//! - The phone is the initiator. Its static key is its long-term agreement
//!   key, which the handshake delivers encrypted.
//! - The pre-shared key is the 32-byte secret from the QR code, so only
//!   someone who saw the code can complete the handshake.
//! - The prologue binds the slot, the workstation identifier and the
//!   workstation's long-term identity key.
//!
//! Both chain keys, the key for the card ([`crate::card`]) and the short
//! confirmation code are derived from the
//! handshake's secret output, so neither can be computed from what the relay
//! sees.
//!
//! The code also depends on a random value that the workstation commits to
//! in the link and reveals only after it has read the phone's message
//! ([`AcceptedPairing::reveal`], [`PendingCode::reveal`]). Whoever sends
//! the workstation a handshake has to choose it before the value is known,
//! so nobody can try handshakes until one gives a wanted code.

use hkdf::Hkdf;
use latch_proto::encoding::put_field;
use latch_proto::pairing::{DeviceDescription, DevicePlatform, PairingLink};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::card::CARD_KEY_LABEL;
use crate::keys::{random_bytes, AgreementKeypair};
use crate::session::{Role, Session, SESSION_ID_LEN};
use crate::CryptoError;

pub const NOISE_PATTERN: &str = "Noise_Xpsk1_25519_ChaChaPoly_SHA256";

/// Largest handshake message accepted.
const MAX_HANDSHAKE: usize = 4096;

/// Label of the Noise prologue, with its zero byte.
pub const PROLOGUE_LABEL: &[u8] = b"latch/v1/pair\0";

/// Label of the hash that commits to the workstation's reveal value, with
/// its zero byte.
pub const COMMITMENT_LABEL: &[u8] = b"latch/v1/pair-commit\0";

/// HKDF `info` of the code key.
pub const CODE_KEY_LABEL: &[u8] = b"latch/v1/sas";

/// Label of the hash that gives the six-digit code, with its zero byte.
pub const CODE_LABEL: &[u8] = b"latch/v1/pair-code\0";

/// Length of the value the workstation commits to and later reveals.
pub const REVEAL_LEN: usize = 32;

fn prologue(link: &PairingLink) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PROLOGUE_LABEL);
    put_field(&mut out, link.slot_id.as_bytes());
    put_field(&mut out, link.workstation_id.as_bytes());
    put_field(&mut out, &link.identity_key);
    put_field(&mut out, &link.commitment);
    out
}

/// HKDF `info` of a session identifier.
pub const SESSION_ID_LABEL: &[u8] = b"latch/v1/session-id";

/// The commitment a pairing link carries for a reveal value:
/// `SHA-256("latch/v1/pair-commit\0" || field(value))`.
pub fn commitment(value: &[u8; REVEAL_LEN]) -> [u8; 32] {
    let mut input = Vec::with_capacity(COMMITMENT_LABEL.len() + 4 + REVEAL_LEN);
    input.extend_from_slice(COMMITMENT_LABEL);
    put_field(&mut input, value);
    Sha256::digest(&input).into()
}

/// The six digits for a code key and a reveal value: the first four bytes
/// of `SHA-256("latch/v1/pair-code\0" || field(code_key) || field(value))`
/// as a big-endian number, modulo one million.
fn code_for(code_key: &[u8; 32], value: &[u8; REVEAL_LEN]) -> String {
    let mut input = Vec::with_capacity(CODE_LABEL.len() + 8 + 32 + REVEAL_LEN);
    input.extend_from_slice(CODE_LABEL);
    put_field(&mut input, code_key);
    put_field(&mut input, value);
    let hash = Sha256::digest(&input);
    input.zeroize();
    let number = u32::from_be_bytes(hash[..4].try_into().expect("4 bytes"));
    format!("{:06}", number % 1_000_000)
}

struct Derived {
    session_id: [u8; SESSION_ID_LEN],
    workstation_to_phone: [u8; 32],
    phone_to_workstation: [u8; 32],
    code_key: [u8; 32],
    card_key: [u8; 32],
}

/// The phone's half of the six-digit code, held from the moment it sends
/// its pairing message until the workstation reveals its value.
///
/// There is no way to get a code out of this except [`PendingCode::reveal`],
/// which checks the revealed value against the commitment from the link
/// first. A phone therefore cannot show a code before that check.
pub struct PendingCode {
    code_key: [u8; 32],
    commitment: [u8; 32],
}

impl PendingCode {
    /// Length of [`PendingCode::to_bytes`].
    pub const LEN: usize = 64;

    /// Checks the value the workstation revealed and gives the code.
    ///
    /// The value must be exactly [`REVEAL_LEN`] bytes and must hash to the
    /// commitment that was in the pairing link. If it does not, the error
    /// is [`CryptoError::RevealMismatch`] and the pairing MUST be abandoned:
    /// no code is shown, and the session from this handshake is thrown
    /// away. This uses the pending code up either way.
    pub fn reveal(self, value: &[u8]) -> Result<String, CryptoError> {
        let value: &[u8; REVEAL_LEN] = value.try_into().map_err(|_| CryptoError::RevealMismatch)?;
        if commitment(value) != self.commitment {
            return Err(CryptoError::RevealMismatch);
        }
        Ok(code_for(&self.code_key, value))
    }

    /// The pending code as bytes, for a caller that must keep it outside
    /// this type until the value arrives. The first half is secret until
    /// the code has been shown.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..32].copy_from_slice(&self.code_key);
        out[32..].copy_from_slice(&self.commitment);
        out
    }

    /// Reads what [`PendingCode::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().map_err(|_| CryptoError::State)?;
        Ok(PendingCode {
            code_key: bytes[..32].try_into().expect("32 bytes"),
            commitment: bytes[32..].try_into().expect("32 bytes"),
        })
    }
}

impl Drop for PendingCode {
    fn drop(&mut self) {
        self.code_key.zeroize();
    }
}

impl std::fmt::Debug for PendingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingCode(..)")
    }
}

fn derive(handshake: &mut snow::HandshakeState) -> Derived {
    let hash = handshake.get_handshake_hash().to_vec();
    let (mut k1, mut k2) = handshake.dangerously_get_raw_split();
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(&k1);
    ikm[32..].copy_from_slice(&k2);
    k1.zeroize();
    k2.zeroize();
    let hkdf = Hkdf::<Sha256>::new(Some(&hash), &ikm);
    ikm.zeroize();

    let mut chains = [0u8; 64];
    hkdf.expand(b"latch/v0/session", &mut chains).expect("64 bytes is a valid HKDF length");
    let mut code_key = [0u8; 32];
    hkdf.expand(CODE_KEY_LABEL, &mut code_key).expect("32 bytes is a valid HKDF length");
    let mut card_key = [0u8; 32];
    hkdf.expand(CARD_KEY_LABEL, &mut card_key).expect("32 bytes is a valid HKDF length");
    let mut session_id = [0u8; SESSION_ID_LEN];
    hkdf.expand(SESSION_ID_LABEL, &mut session_id).expect("16 bytes is a valid HKDF length");

    let derived = Derived {
        session_id,
        phone_to_workstation: chains[..32].try_into().expect("32 bytes"),
        workstation_to_phone: chains[32..].try_into().expect("32 bytes"),
        code_key,
        card_key,
    };
    card_key.zeroize();
    chains.zeroize();
    derived
}

/// The workstation's side of one pairing attempt.
///
/// An offer is single use: [`PairingOffer::accept`] takes it by value, so the
/// same single-use key and secret can never process a second handshake.
///
/// The offer holds the value its link commits to. Nothing gives that value
/// out before a handshake has been read: it comes back in
/// [`AcceptedPairing::reveal`], and only when the handshake was sound.
pub struct PairingOffer {
    link: PairingLink,
    pairing_key: AgreementKeypair,
    reveal: [u8; REVEAL_LEN],
}

impl Drop for PairingOffer {
    fn drop(&mut self) {
        self.reveal.zeroize();
    }
}

impl std::fmt::Debug for PairingOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingOffer").field("slot_id", &self.link.slot_id).finish_non_exhaustive()
    }
}

/// What the workstation learns when a phone answers.
#[derive(Debug)]
pub struct AcceptedPairing {
    pub device: DeviceDescription,
    /// The phone's long-term X25519 public key.
    pub device_agreement_key: [u8; 32],
    pub session: Session,
    /// Six digits. The user confirms that the phone shows the same code
    /// before the workstation trusts the device.
    pub code: String,
    /// The value the link committed to. The workstation sends it to the
    /// phone now (`pair.reveal`), and not before: the phone needs it to
    /// work out the same code. It is no longer secret once sent.
    pub reveal: [u8; REVEAL_LEN],
}

impl PairingOffer {
    /// Starts a pairing attempt with a fresh single-use key and secret.
    pub fn new(
        relay: &str,
        slot_id: &str,
        workstation_id: &str,
        workstation_label: &str,
        identity_key: [u8; 32],
        referrer: Option<String>,
    ) -> Self {
        Self::with_secrets(
            relay,
            slot_id,
            workstation_id,
            workstation_label,
            identity_key,
            referrer,
            random_bytes::<32>(),
            random_bytes::<32>(),
            random_bytes::<REVEAL_LEN>(),
        )
    }

    /// As [`PairingOffer::new`], with caller-chosen secrets. For test vectors
    /// only.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn with_secrets(
        relay: &str,
        slot_id: &str,
        workstation_id: &str,
        workstation_label: &str,
        identity_key: [u8; 32],
        referrer: Option<String>,
        pairing_private: [u8; 32],
        pairing_secret: [u8; 32],
        reveal: [u8; REVEAL_LEN],
    ) -> Self {
        let pairing_key = AgreementKeypair::from_private(pairing_private);
        let link = PairingLink::new(
            relay,
            slot_id,
            workstation_id,
            workstation_label,
            pairing_key.public,
            pairing_secret,
            identity_key,
            commitment(&reveal),
            referrer,
        );
        PairingOffer { link, pairing_key, reveal }
    }

    /// The link to show as a QR code.
    pub fn link(&self) -> &PairingLink {
        &self.link
    }

    /// Processes the phone's handshake message.
    ///
    /// This uses the offer up, whether it succeeds or fails: an offer answers
    /// one handshake. The relay's slot is single use as well, so after a
    /// failure the user starts pairing again with a new offer and a new QR
    /// code. Take what you need from [`PairingOffer::link`] before calling.
    ///
    /// The device description inside the handshake is checked before
    /// anything is returned:
    ///
    /// - `device_id` passes `latch_proto::ids::is_valid_id`, or the error is
    ///   [`CryptoError::PairingPayload`];
    /// - a `platform` this version does not know is accepted and kept, if
    ///   its text passes `latch_proto::ids::is_valid_id`; if not, the error
    ///   is [`CryptoError::PairingPayload`];
    /// - `decision_key` passes [`crate::decision::validate_decision_key`] and
    ///   `auth_key` passes [`crate::keys::validate_auth_key`], or the error
    ///   is [`CryptoError::DeviceKey`], which names the field;
    /// - `device_id` is the identifier that `auth_key` gives
    ///   (`latch_proto::ids::device_id_for_key`), or the error is
    ///   [`CryptoError::DeviceId`];
    /// - `replaces_device_id`, when present, passes
    ///   `latch_proto::ids::is_valid_id` and is not `device_id` itself, or
    ///   the error is [`CryptoError::PairingPayload`].
    ///
    /// The checks are those of [`check_description`].
    ///
    /// A second call on the same offer does not compile:
    ///
    /// ```compile_fail,E0382
    /// use latch_crypto::pairing::PairingOffer;
    ///
    /// let offer = PairingOffer::new("https://relay.example", "slot_1", "wks_1", "laptop", [9; 32], None);
    /// let _ = offer.accept(&[]);
    /// let _ = offer.accept(&[]); // the offer was used up by the first call
    /// ```
    pub fn accept(self, handshake: &[u8]) -> Result<AcceptedPairing, CryptoError> {
        if handshake.len() > MAX_HANDSHAKE {
            return Err(CryptoError::Handshake);
        }
        let params: snow::params::NoiseParams = NOISE_PATTERN.parse().map_err(|_| CryptoError::Handshake)?;
        let prologue = prologue(&self.link);
        let mut state = snow::Builder::new(params)
            .local_private_key(self.pairing_key.private())
            .and_then(|b| b.psk(1, self.link.pairing_secret()))
            .and_then(|b| b.prologue(&prologue))
            .and_then(|b| b.build_responder())
            .map_err(|_| CryptoError::Handshake)?;
        let mut payload = vec![0u8; handshake.len()];
        let len = state.read_message(handshake, &mut payload).map_err(|_| CryptoError::Handshake)?;
        payload.truncate(len);
        let device: DeviceDescription = serde_json::from_slice(&payload).map_err(|_| CryptoError::PairingPayload)?;
        check_description(&device)?;
        let device_agreement_key: [u8; 32] =
            state.get_remote_static().and_then(|k| k.try_into().ok()).ok_or(CryptoError::Handshake)?;
        let derived = derive(&mut state);
        let session = Session::new(
            Role::Workstation,
            self.link.workstation_id.clone(),
            device.device_id.clone(),
            derived.session_id,
            derived.workstation_to_phone,
            derived.phone_to_workstation,
        )
        .with_card_key(derived.card_key);
        let mut code_key = derived.code_key;
        let code = code_for(&code_key, &self.reveal);
        code_key.zeroize();
        Ok(AcceptedPairing { device, device_agreement_key, session, code, reveal: self.reveal })
    }
}

/// Checks what a device says about itself in a pairing message.
///
/// The workstation runs this on what it decrypted, and the phone runs it on
/// what it is about to send ([`respond`]), so both apply the same rules. See
/// [`PairingOffer::accept`] for the list and the errors.
pub fn check_description(device: &DeviceDescription) -> Result<(), CryptoError> {
    if !latch_proto::ids::is_valid_id(&device.device_id) {
        return Err(CryptoError::PairingPayload);
    }
    // A platform this version does not know is kept and shown, so its
    // text must be plain.
    if let DevicePlatform::Unknown(text) = &device.platform {
        if !latch_proto::ids::is_valid_id(text) {
            return Err(CryptoError::PairingPayload);
        }
    }
    crate::decision::validate_decision_key(&device.decision_key).map_err(|_| CryptoError::DeviceKey("decision_key"))?;
    crate::keys::validate_auth_key(&device.auth_key).map_err(|_| CryptoError::DeviceKey("auth_key"))?;
    if !device.id_matches_key() {
        return Err(CryptoError::DeviceId);
    }
    if let Some(replaced) = &device.replaces_device_id {
        if !latch_proto::ids::is_valid_id(replaced) || *replaced == device.device_id {
            return Err(CryptoError::PairingPayload);
        }
    }
    Ok(())
}

/// What the phone produces after scanning a link.
#[derive(Debug)]
pub struct PairingResponse {
    /// The handshake message to send through the relay.
    pub handshake: Vec<u8>,
    pub session: Session,
    /// What becomes the six digits once the workstation has revealed its
    /// value. There is no code before that.
    pub pending_code: PendingCode,
}

/// The phone's side: answers a scanned link.
///
/// `device` must pass [`check_description`]: a phone cannot send a
/// description the workstation would refuse, and in particular cannot name
/// itself with an identifier other than the one its `auth_key` gives.
pub fn respond(
    link: &PairingLink,
    device: &DeviceDescription,
    device_agreement_private: &[u8; 32],
) -> Result<PairingResponse, CryptoError> {
    respond_inner(link, device, device_agreement_private, None)
}

/// As [`respond`], with a fixed ephemeral key. For test vectors only.
#[doc(hidden)]
pub fn respond_with_ephemeral(
    link: &PairingLink,
    device: &DeviceDescription,
    device_agreement_private: &[u8; 32],
    ephemeral_private: &[u8; 32],
) -> Result<PairingResponse, CryptoError> {
    respond_inner(link, device, device_agreement_private, Some(ephemeral_private))
}

/// Sends `payload` as it is, in place of a device description. For test
/// vectors only: it makes handshakes that are sound and carry a payload no
/// phone should send, such as a description with a field missing. The
/// returned session uses `device_id`.
#[doc(hidden)]
pub fn respond_with_raw_payload(
    link: &PairingLink,
    payload: &[u8],
    device_id: &str,
    device_agreement_private: &[u8; 32],
    ephemeral_private: &[u8; 32],
) -> Result<PairingResponse, CryptoError> {
    respond_raw(link, payload, device_id, device_agreement_private, Some(ephemeral_private))
}

fn respond_inner(
    link: &PairingLink,
    device: &DeviceDescription,
    device_agreement_private: &[u8; 32],
    ephemeral_private: Option<&[u8; 32]>,
) -> Result<PairingResponse, CryptoError> {
    check_description(device)?;
    let payload = serde_json::to_vec(device).map_err(|_| CryptoError::PairingPayload)?;
    respond_raw(link, &payload, &device.device_id, device_agreement_private, ephemeral_private)
}

fn respond_raw(
    link: &PairingLink,
    payload: &[u8],
    device_id: &str,
    device_agreement_private: &[u8; 32],
    ephemeral_private: Option<&[u8; 32]>,
) -> Result<PairingResponse, CryptoError> {
    let params: snow::params::NoiseParams = NOISE_PATTERN.parse().map_err(|_| CryptoError::Handshake)?;
    let prologue = prologue(link);
    let mut builder = snow::Builder::new(params)
        .local_private_key(device_agreement_private)
        .and_then(|b| b.remote_public_key(&link.pairing_key))
        .and_then(|b| b.psk(1, link.pairing_secret()))
        .and_then(|b| b.prologue(&prologue))
        .map_err(|_| CryptoError::Handshake)?;
    if let Some(ephemeral) = ephemeral_private {
        builder = builder.fixed_ephemeral_key_for_testing_only(ephemeral);
    }
    let mut state = builder.build_initiator().map_err(|_| CryptoError::Handshake)?;
    let mut message = vec![0u8; payload.len() + 256];
    let len = state.write_message(payload, &mut message).map_err(|_| CryptoError::Handshake)?;
    message.truncate(len);
    if message.len() > MAX_HANDSHAKE {
        return Err(CryptoError::Handshake);
    }
    let derived = derive(&mut state);
    let session = Session::new(
        Role::Phone,
        link.workstation_id.clone(),
        device_id.to_owned(),
        derived.session_id,
        derived.workstation_to_phone,
        derived.phone_to_workstation,
    )
    .with_card_key(derived.card_key);
    let pending_code = PendingCode { code_key: derived.code_key, commitment: link.commitment };
    Ok(PairingResponse { handshake: message, session, pending_code })
}

#[cfg(test)]
pub(crate) mod tests {
    use latch_proto::pairing::DevicePlatform;

    use super::*;
    use crate::keys::SigningIdentity;

    /// A device description with real public keys, made from fixed secrets.
    pub(crate) fn device() -> DeviceDescription {
        let decision_key = p256::ecdsa::SigningKey::from_slice(&[4; 32]).unwrap();
        DeviceDescription::new(
            "Test phone",
            DevicePlatform::Test,
            decision_key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            &SigningIdentity::from_bytes(&[5; 32]).public(),
        )
    }

    /// The secret half of the test workstation's identity key.
    const IDENTITY_SECRET: [u8; 32] = [9; 32];

    fn offer() -> PairingOffer {
        let identity = SigningIdentity::from_bytes(&IDENTITY_SECRET).public();
        PairingOffer::new("https://relay.example", "slot_1", "wks_1", "laptop", identity, None)
    }

    /// The error from pairing with a device description changed by `change`.
    fn accept_changed(change: impl Fn(&mut DeviceDescription)) -> Result<AcceptedPairing, CryptoError> {
        let offer = offer();
        let mut described = device();
        change(&mut described);
        // Sent as it is: `respond` refuses to send what `accept` refuses.
        let payload = serde_json::to_vec(&described).unwrap();
        let private = *AgreementKeypair::generate().private();
        let response = respond_raw(offer.link(), &payload, &described.device_id, &private, None).unwrap();
        offer.accept(&response.handshake)
    }

    #[test]
    fn a_device_identifier_that_its_key_does_not_give_is_refused() {
        let own = device().device_id;
        assert_eq!(own, latch_proto::ids::device_id_for_key(&SigningIdentity::from_bytes(&[5; 32]).public()));
        let of_another_key = latch_proto::ids::device_id_for_key(&SigningIdentity::from_bytes(&[6; 32]).public());
        for claimed in ["dev_01TEST", "dev_1", of_another_key.as_str(), &own.to_uppercase(), &own[..own.len() - 2]] {
            let refused = accept_changed(|d| d.device_id = claimed.into());
            assert_eq!(refused.unwrap_err(), CryptoError::DeviceId, "{claimed}");
            // The phone's side refuses to send it in the first place.
            let mut described = device();
            described.device_id = claimed.into();
            let sent = respond(offer().link(), &described, AgreementKeypair::generate().private());
            assert_eq!(sent.unwrap_err(), CryptoError::DeviceId, "{claimed}");
        }
        // The key changed and the identifier did not.
        let other_key = SigningIdentity::from_bytes(&[6; 32]).public().to_vec();
        assert_eq!(accept_changed(|d| d.auth_key = other_key.clone()).unwrap_err(), CryptoError::DeviceId);
    }

    #[test]
    fn the_device_a_pairing_replaces_is_named_by_a_plain_identifier_that_is_not_its_own() {
        let old = latch_proto::ids::device_id_for_key(&SigningIdentity::from_bytes(&[6; 32]).public());
        let accepted = accept_changed(|d| d.replaces_device_id = Some(old.clone())).unwrap();
        assert_eq!(accepted.device.replaces_device_id, Some(old));
        assert_eq!(accept_changed(|_| {}).unwrap().device.replaces_device_id, None);
        let own = device().device_id;
        for bad in ["", "..", "dev/1", "dev 1", &"d".repeat(65), own.as_str()] {
            let refused = accept_changed(|d| d.replaces_device_id = Some(bad.into()));
            assert_eq!(refused.unwrap_err(), CryptoError::PairingPayload, "{bad:?}");
        }
    }

    #[test]
    fn the_phone_cannot_send_a_description_the_workstation_would_refuse() {
        let private = *AgreementKeypair::generate().private();
        let mut bad_key = device();
        bad_key.decision_key = vec![4; 65];
        assert_eq!(respond(offer().link(), &bad_key, &private).unwrap_err(), CryptoError::DeviceKey("decision_key"));
        let mut bad_replaced = device();
        bad_replaced.replaces_device_id = Some("a/b".into());
        assert_eq!(respond(offer().link(), &bad_replaced, &private).unwrap_err(), CryptoError::PairingPayload);
    }

    #[test]
    fn pairing_produces_matching_sessions_and_codes() {
        let offer = offer();
        let phone_key = AgreementKeypair::generate();
        // The phone only ever sees the link as text.
        let link = PairingLink::parse(&offer.link().to_app_url()).unwrap();
        let response = respond(&link, &device(), phone_key.private()).unwrap();
        let accepted = offer.accept(&response.handshake).unwrap();

        assert_eq!(accepted.device, device());
        assert_eq!(accepted.device_agreement_key, phone_key.public);
        // The phone has no code until the workstation's value arrives.
        assert_eq!(commitment(&accepted.reveal), link.commitment);
        assert_eq!(response.pending_code.reveal(&accepted.reveal).unwrap(), accepted.code);
        assert_eq!(accepted.code.len(), 6);
        // Both hold the key for the card, and another pairing gives another.
        let key = |session: &Session| session.card_key().unwrap().to_bytes();
        assert_eq!(key(&accepted.session), key(&response.session));
        let again = respond(&link, &device(), AgreementKeypair::generate().private()).unwrap();
        let chain =
            |session: &Session| serde_json::from_slice::<serde_json::Value>(&key(session)).unwrap()["chain"].clone();
        assert!(chain(&again.session)["key"].is_string() && chain(&again.session)["step"] == 0);
        assert_ne!(chain(&again.session)["key"], chain(&response.session)["key"]);
        assert!(accepted.code.bytes().all(|b| b.is_ascii_digit()));

        let (mut wks, mut phone) = (accepted.session, response.session);
        // Both sides give the session the same identifier.
        assert_eq!(wks.session_id(), phone.session_id());
        assert_ne!(wks.session_id(), [0; 16]);
        // The key in the link is the one that verifies what the workstation
        // sends from now on. A session with the same keys and another
        // signer is not the workstation.
        let identity = SigningIdentity::from_bytes(&IDENTITY_SECRET);
        assert_eq!(link.identity_key, identity.public());
        let e = wks.seal_signed(b"to phone", &|input| identity.sign(input)).unwrap();
        assert_eq!(crate::session::EnvelopeHeader::parse(&e).unwrap().session_id, wks.session_id());
        let stranger = SigningIdentity::generate();
        let forged = wks.clone().seal_signed(b"to phone", &|input| stranger.sign(input)).unwrap();
        assert_eq!(phone.open_signed(&forged, &link.identity_key), Err(CryptoError::MessageSignature));
        assert_eq!(phone.open_signed(&e, &link.identity_key).unwrap(), b"to phone");
        let e = phone.seal(b"to workstation").unwrap();
        assert_eq!(wks.open(&e).unwrap(), b"to workstation");
    }

    #[test]
    fn wrong_secret_fails() {
        let offer = offer();
        let mut link = offer.link().clone();
        let mut secret = *link.pairing_secret();
        secret[0] ^= 1;
        link.set_pairing_secret(secret);
        let response = respond(&link, &device(), AgreementKeypair::generate().private()).unwrap();
        assert_eq!(offer.accept(&response.handshake).unwrap_err(), CryptoError::Handshake);
    }

    #[test]
    fn changed_binding_fails() {
        for change in 0..3 {
            let offer = offer();
            let mut link = offer.link().clone();
            match change {
                0 => link.slot_id.push('x'),
                1 => link.workstation_id.push('x'),
                _ => link.identity_key[0] ^= 1,
            }
            let response = respond(&link, &device(), AgreementKeypair::generate().private()).unwrap();
            assert_eq!(offer.accept(&response.handshake).unwrap_err(), CryptoError::Handshake);
        }
    }

    /// An offer that can be built again with the same secrets, to try several
    /// handshakes against what is one offer on the wire.
    fn fixed_offer() -> PairingOffer {
        PairingOffer::with_secrets(
            "https://relay.example",
            "slot_1",
            "wks_1",
            "laptop",
            [9; 32],
            None,
            [7; 32],
            [8; 32],
            [6; 32],
        )
    }

    #[test]
    fn a_revealed_value_that_the_link_did_not_commit_to_gives_no_code() {
        let pending = || {
            let offer = fixed_offer();
            let response = respond(offer.link(), &device(), AgreementKeypair::generate().private()).unwrap();
            (response.pending_code, offer.accept(&response.handshake).unwrap())
        };
        // Another value, a value of another length, no value.
        let mut other = [6u8; 32];
        other[31] ^= 1;
        let refused: [&[u8]; 6] = [&other, &[0; 32], &[6; 31], &[6; 33], &[], &commitment(&[6; 32])];
        for value in refused {
            let (pending_code, _) = pending();
            assert_eq!(pending_code.reveal(value), Err(CryptoError::RevealMismatch), "{}", hex::encode(value));
        }
        // The right one.
        let (pending_code, accepted) = pending();
        assert_eq!(accepted.reveal, [6; 32]);
        assert_eq!(pending_code.reveal(&accepted.reveal).unwrap(), accepted.code);
    }

    #[test]
    fn a_link_with_another_commitment_makes_a_handshake_the_workstation_refuses() {
        // Somebody who shows the phone the same link with a commitment of
        // their own value gets nowhere: the commitment is in the prologue.
        let offer = fixed_offer();
        let mut link = offer.link().clone();
        link.commitment = commitment(&[1; 32]);
        let response = respond(&link, &device(), AgreementKeypair::generate().private()).unwrap();
        assert_eq!(offer.accept(&response.handshake).unwrap_err(), CryptoError::Handshake);
    }

    #[test]
    fn the_code_depends_on_the_handshake_and_on_the_revealed_value() {
        // Same handshake secrets, another value: another code (but for one
        // chance in a million, which these fixed inputs do not hit).
        let phone = AgreementKeypair::generate();
        let ephemeral = [3u8; 32];
        let with_value = |value: [u8; 32]| {
            let offer = PairingOffer::with_secrets(
                "https://relay.example",
                "slot_1",
                "wks_1",
                "laptop",
                [9; 32],
                None,
                [7; 32],
                [8; 32],
                value,
            );
            let response = respond_with_ephemeral(offer.link(), &device(), phone.private(), &ephemeral).unwrap();
            offer.accept(&response.handshake).unwrap().code
        };
        assert_eq!(with_value([6; 32]), with_value([6; 32]));
        assert_ne!(with_value([6; 32]), with_value([5; 32]));
        // The code function itself: every input counts.
        let base = code_for(&[1; 32], &[2; 32]);
        assert_ne!(base, code_for(&[3; 32], &[2; 32]));
        assert_ne!(base, code_for(&[1; 32], &[4; 32]));
        // And the commitment is not the value, and differs with it.
        assert_ne!(commitment(&[2; 32]), [2; 32]);
        assert_ne!(commitment(&[2; 32]), commitment(&[3; 32]));
    }

    #[test]
    fn a_failed_handshake_reveals_nothing() {
        // `accept` gives the value back only inside a sound pairing. A
        // refused handshake uses the offer up and the value goes with it:
        // there is nothing to send, and no second handshake to read.
        let offer = fixed_offer();
        let response = respond(offer.link(), &device(), AgreementKeypair::generate().private()).unwrap();
        let mut bad = response.handshake.clone();
        bad[40] ^= 1;
        assert_eq!(offer.accept(&bad).unwrap_err(), CryptoError::Handshake);
        // The link shows the commitment and never the value.
        let offer = fixed_offer();
        assert!(!offer.link().to_app_url().contains(&latch_proto::encoding::b64_encode(&[6; 32])));
        assert!(!format!("{offer:?}").contains("6, 6"));
    }

    #[test]
    fn a_pending_code_survives_being_stored_and_shows_nothing() {
        let offer = fixed_offer();
        let response = respond(offer.link(), &device(), AgreementKeypair::generate().private()).unwrap();
        let accepted = offer.accept(&response.handshake).unwrap();
        let bytes = response.pending_code.to_bytes();
        assert_eq!(format!("{:?}", response.pending_code), "PendingCode(..)");
        let restored = PendingCode::from_bytes(&bytes).unwrap();
        assert_eq!(restored.reveal(&accepted.reveal).unwrap(), accepted.code);
        assert_eq!(PendingCode::from_bytes(&bytes[..63]).unwrap_err(), CryptoError::State);
    }

    #[test]
    fn tampered_handshake_fails() {
        let response = respond(fixed_offer().link(), &device(), AgreementKeypair::generate().private()).unwrap();
        for index in [0, 31, 40, response.handshake.len() - 1] {
            let mut bad = response.handshake.clone();
            bad[index] ^= 1;
            assert!(fixed_offer().accept(&bad).is_err(), "byte {index} was not authenticated");
        }
        assert!(fixed_offer().accept(&[]).is_err());
        assert!(fixed_offer().accept(&vec![0; MAX_HANDSHAKE + 1]).is_err());
        assert!(fixed_offer().accept(&response.handshake).is_ok());
    }

    #[test]
    fn a_second_phone_gets_a_different_code_and_session() {
        let offer = offer();
        let a = respond(offer.link(), &device(), AgreementKeypair::generate().private()).unwrap();
        let b = respond(offer.link(), &device(), AgreementKeypair::generate().private()).unwrap();
        let accepted = offer.accept(&a.handshake).unwrap();
        let mut wks = accepted.session;
        let mut other_phone = b.session;
        let identity = SigningIdentity::from_bytes(&IDENTITY_SECRET);
        let e = wks.seal_signed(b"secret", &|input| identity.sign(input)).unwrap();
        // Another handshake gives another session identifier, so the phone
        // that was not accepted knows at once that it holds no such session.
        assert_ne!(wks.session_id(), other_phone.session_id());
        assert_eq!(other_phone.open_signed(&e, &identity.public()), Err(CryptoError::UnknownSession));
    }

    #[test]
    fn an_offer_answers_one_handshake_and_a_new_offer_has_new_secrets() {
        // `accept` takes the offer by value, so a second call on the same
        // offer does not compile. What can be tested at run time is that the
        // next offer shares nothing with the one that was used: a handshake
        // made for the first link is refused by the second offer.
        let first = offer();
        let first_link = first.link().clone();
        let phone = AgreementKeypair::generate();
        let answer = respond(&first_link, &device(), phone.private()).unwrap();
        first.accept(&answer.handshake).unwrap();

        let second = offer();
        assert_ne!(second.link().pairing_key, first_link.pairing_key);
        assert_ne!(second.link().pairing_secret(), first_link.pairing_secret());
        assert_eq!(second.accept(&answer.handshake).unwrap_err(), CryptoError::Handshake);
    }

    #[test]
    fn malformed_device_description_is_rejected() {
        assert!(accept_changed(|_| {}).is_ok());
        for bad_id in ["", "..", "dev/1", "dev 1", &"d".repeat(65)] {
            assert_eq!(accept_changed(|d| d.device_id = bad_id.into()).unwrap_err(), CryptoError::PairingPayload);
        }
    }

    #[test]
    fn a_platform_this_version_does_not_know_is_kept_if_its_text_is_plain() {
        use latch_proto::pairing::DevicePlatform;
        let unknown = DevicePlatform::Unknown("visionos".into());
        let accepted = accept_changed(|d| d.platform = DevicePlatform::Unknown("visionos".into())).unwrap();
        assert_eq!(accepted.device.platform, unknown);
        assert_eq!(accept_changed(|d| d.platform = DevicePlatform::Web).unwrap().device.platform, DevicePlatform::Web);
        for text in ["", "vision os", "watch\u{1b}[2J", "x\u{202e}", &"p".repeat(65)] {
            let result = accept_changed(|d| d.platform = DevicePlatform::Unknown(text.to_owned()));
            assert_eq!(result.unwrap_err(), CryptoError::PairingPayload, "{text:?}");
        }
    }

    #[test]
    fn a_decision_key_that_is_not_an_uncompressed_p256_point_is_rejected() {
        let refused = CryptoError::DeviceKey("decision_key");
        let good = device().decision_key;
        let compressed = p256::ecdsa::VerifyingKey::from_sec1_bytes(&good).unwrap().to_sec1_point(true);
        let mut off_curve = good.clone();
        off_curve[40] ^= 0x10;
        let mut hybrid = good.clone();
        hybrid[0] = 0x06 | (good[64] & 1);
        for bad in [
            vec![4; 65],
            vec![0; 65],
            vec![4; 33],
            compressed.as_bytes().to_vec(),
            off_curve,
            hybrid,
            good[..64].to_vec(),
            vec![0],
            vec![],
        ] {
            assert_eq!(accept_changed(|d| d.decision_key = bad.clone()).unwrap_err(), refused, "{}", hex::encode(&bad));
        }
    }

    #[test]
    fn an_auth_key_that_is_not_a_usable_ed25519_key_is_rejected() {
        let refused = CryptoError::DeviceKey("auth_key");
        let mut no_point = vec![0u8; 32];
        no_point[0] = 2;
        let mut cases = vec![vec![5; 31], vec![5; 33], vec![], no_point];
        cases.extend(crate::keys::tests::WEAK_KEYS.iter().map(|k| hex::decode(k).unwrap()));
        for bad in cases {
            assert_eq!(accept_changed(|d| d.auth_key = bad.clone()).unwrap_err(), refused, "{}", hex::encode(&bad));
        }
    }

    #[test]
    fn the_decision_key_is_checked_before_the_auth_key() {
        let both = accept_changed(|d| {
            d.decision_key = vec![4; 65];
            d.auth_key = vec![0; 32];
        });
        assert_eq!(both.unwrap_err(), CryptoError::DeviceKey("decision_key"));
    }
}
