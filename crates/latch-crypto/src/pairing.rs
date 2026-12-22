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
//! Both chain keys and the short confirmation code are derived from the
//! handshake's secret output, so neither can be computed from what the relay
//! sees.

use hkdf::Hkdf;
use latch_proto::encoding::put_field;
use latch_proto::pairing::{DeviceDescription, PairingLink};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::keys::{random_bytes, AgreementKeypair};
use crate::session::{Role, Session};
use crate::CryptoError;

pub const NOISE_PATTERN: &str = "Noise_Xpsk1_25519_ChaChaPoly_SHA256";

/// Largest handshake message accepted.
const MAX_HANDSHAKE: usize = 4096;

fn prologue(link: &PairingLink) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"latch/v0/pair\0");
    put_field(&mut out, link.slot_id.as_bytes());
    put_field(&mut out, link.workstation_id.as_bytes());
    put_field(&mut out, &link.identity_key);
    out
}

struct Derived {
    workstation_to_phone: [u8; 32],
    phone_to_workstation: [u8; 32],
    code: String,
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
    let mut code_bytes = [0u8; 4];
    hkdf.expand(b"latch/v0/sas", &mut code_bytes).expect("4 bytes is a valid HKDF length");

    let derived = Derived {
        phone_to_workstation: chains[..32].try_into().expect("32 bytes"),
        workstation_to_phone: chains[32..].try_into().expect("32 bytes"),
        code: format!("{:06}", u32::from_be_bytes(code_bytes) % 1_000_000),
    };
    chains.zeroize();
    derived
}

/// The workstation's side of one pairing attempt.
pub struct PairingOffer {
    link: PairingLink,
    pairing_key: AgreementKeypair,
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
    ) -> Self {
        let pairing_key = AgreementKeypair::from_private(pairing_private);
        let link = PairingLink {
            relay: relay.to_owned(),
            slot_id: slot_id.to_owned(),
            workstation_id: workstation_id.to_owned(),
            workstation_label: workstation_label.to_owned(),
            pairing_key: pairing_key.public,
            pairing_secret,
            identity_key,
            referrer,
        };
        PairingOffer { link, pairing_key }
    }

    /// The link to show as a QR code.
    pub fn link(&self) -> &PairingLink {
        &self.link
    }

    /// Processes the phone's handshake message.
    pub fn accept(&self, handshake: &[u8]) -> Result<AcceptedPairing, CryptoError> {
        if handshake.len() > MAX_HANDSHAKE {
            return Err(CryptoError::Handshake);
        }
        let params: snow::params::NoiseParams = NOISE_PATTERN.parse().map_err(|_| CryptoError::Handshake)?;
        let prologue = prologue(&self.link);
        let mut state = snow::Builder::new(params)
            .local_private_key(&self.pairing_key.private)
            .and_then(|b| b.psk(1, &self.link.pairing_secret))
            .and_then(|b| b.prologue(&prologue))
            .and_then(|b| b.build_responder())
            .map_err(|_| CryptoError::Handshake)?;
        let mut payload = vec![0u8; handshake.len()];
        let len = state.read_message(handshake, &mut payload).map_err(|_| CryptoError::Handshake)?;
        payload.truncate(len);
        let device: DeviceDescription = serde_json::from_slice(&payload).map_err(|_| CryptoError::PairingPayload)?;
        if device.decision_key.len() != 65 || device.auth_key.len() != 32 || device.device_id.is_empty() {
            return Err(CryptoError::PairingPayload);
        }
        let device_agreement_key: [u8; 32] = state
            .get_remote_static()
            .and_then(|k| k.try_into().ok())
            .ok_or(CryptoError::Handshake)?;
        let derived = derive(&mut state);
        let session = Session::new(
            Role::Workstation,
            self.link.workstation_id.clone(),
            device.device_id.clone(),
            derived.workstation_to_phone,
            derived.phone_to_workstation,
        );
        Ok(AcceptedPairing { device, device_agreement_key, session, code: derived.code })
    }
}

/// What the phone produces after scanning a link.
#[derive(Debug)]
pub struct PairingResponse {
    /// The handshake message to send through the relay.
    pub handshake: Vec<u8>,
    pub session: Session,
    /// Six digits to show the user.
    pub code: String,
}

/// The phone's side: answers a scanned link.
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

fn respond_inner(
    link: &PairingLink,
    device: &DeviceDescription,
    device_agreement_private: &[u8; 32],
    ephemeral_private: Option<&[u8; 32]>,
) -> Result<PairingResponse, CryptoError> {
    let params: snow::params::NoiseParams = NOISE_PATTERN.parse().map_err(|_| CryptoError::Handshake)?;
    let prologue = prologue(link);
    let mut builder = snow::Builder::new(params)
        .local_private_key(device_agreement_private)
        .and_then(|b| b.remote_public_key(&link.pairing_key))
        .and_then(|b| b.psk(1, &link.pairing_secret))
        .and_then(|b| b.prologue(&prologue))
        .map_err(|_| CryptoError::Handshake)?;
    if let Some(ephemeral) = ephemeral_private {
        builder = builder.fixed_ephemeral_key_for_testing_only(ephemeral);
    }
    let mut state = builder.build_initiator().map_err(|_| CryptoError::Handshake)?;
    let payload = serde_json::to_vec(device).map_err(|_| CryptoError::PairingPayload)?;
    let mut message = vec![0u8; payload.len() + 256];
    let len = state.write_message(&payload, &mut message).map_err(|_| CryptoError::Handshake)?;
    message.truncate(len);
    if message.len() > MAX_HANDSHAKE {
        return Err(CryptoError::Handshake);
    }
    let derived = derive(&mut state);
    let session = Session::new(
        Role::Phone,
        link.workstation_id.clone(),
        device.device_id.clone(),
        derived.workstation_to_phone,
        derived.phone_to_workstation,
    );
    Ok(PairingResponse { handshake: message, session, code: derived.code })
}

#[cfg(test)]
pub(crate) mod tests {
    use latch_proto::pairing::DevicePlatform;

    use super::*;

    pub(crate) fn device() -> DeviceDescription {
        DeviceDescription {
            device_id: "dev_01TEST".into(),
            label: "Test phone".into(),
            platform: DevicePlatform::Test,
            decision_key: vec![4; 65],
            auth_key: vec![5; 32],
            app_version: None,
        }
    }

    fn offer() -> PairingOffer {
        PairingOffer::new("https://relay.example", "slot_1", "wks_1", "laptop", [9; 32], None)
    }

    #[test]
    fn pairing_produces_matching_sessions_and_codes() {
        let offer = offer();
        let phone_key = AgreementKeypair::generate();
        // The phone only ever sees the link as text.
        let link = PairingLink::parse(&offer.link().to_app_url()).unwrap();
        let response = respond(&link, &device(), &phone_key.private).unwrap();
        let accepted = offer.accept(&response.handshake).unwrap();

        assert_eq!(accepted.device, device());
        assert_eq!(accepted.device_agreement_key, phone_key.public);
        assert_eq!(accepted.code, response.code);
        assert_eq!(accepted.code.len(), 6);

        let (mut wks, mut phone) = (accepted.session, response.session);
        let e = wks.seal(b"to phone").unwrap();
        assert_eq!(phone.open(&e).unwrap(), b"to phone");
        let e = phone.seal(b"to workstation").unwrap();
        assert_eq!(wks.open(&e).unwrap(), b"to workstation");
    }

    #[test]
    fn wrong_secret_fails() {
        let offer = offer();
        let mut link = offer.link().clone();
        link.pairing_secret[0] ^= 1;
        let response = respond(&link, &device(), &AgreementKeypair::generate().private).unwrap();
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
            let response = respond(&link, &device(), &AgreementKeypair::generate().private).unwrap();
            assert_eq!(offer.accept(&response.handshake).unwrap_err(), CryptoError::Handshake);
        }
    }

    #[test]
    fn tampered_handshake_fails() {
        let offer = offer();
        let response = respond(offer.link(), &device(), &AgreementKeypair::generate().private).unwrap();
        for index in [0, 31, 40, response.handshake.len() - 1] {
            let mut bad = response.handshake.clone();
            bad[index] ^= 1;
            assert!(offer.accept(&bad).is_err(), "byte {index} was not authenticated");
        }
        assert!(offer.accept(&[]).is_err());
    }

    #[test]
    fn a_second_phone_gets_a_different_code_and_session() {
        let offer = offer();
        let a = respond(offer.link(), &device(), &AgreementKeypair::generate().private).unwrap();
        let b = respond(offer.link(), &device(), &AgreementKeypair::generate().private).unwrap();
        let accepted = offer.accept(&a.handshake).unwrap();
        let mut wks = accepted.session;
        let mut other_phone = b.session;
        let e = wks.seal(b"secret").unwrap();
        assert!(other_phone.open(&e).is_err());
    }

    #[test]
    fn malformed_device_description_is_rejected() {
        let offer = offer();
        let mut bad = device();
        bad.decision_key = vec![4; 33];
        let response = respond(offer.link(), &bad, &AgreementKeypair::generate().private).unwrap();
        assert_eq!(offer.accept(&response.handshake).unwrap_err(), CryptoError::PairingPayload);
    }
}
