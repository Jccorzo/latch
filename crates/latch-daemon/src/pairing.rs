//! Pairing with a phone, driven by `pair.start`, `pair.wait` and
//! `pair.confirm`.
//!
//! 1. `pair.start` asks the relay for a slot and makes a single-use offer.
//!    The link that comes out of it holds the pairing secret: it is returned
//!    to the caller and never logged.
//! 2. The phone answers through the relay (`pair.completed`). The offer is
//!    used exactly once and then dropped. What the phone says about itself is
//!    taken from the decrypted handshake only; the relay's copy is compared
//!    with it, and any difference refuses the pairing ([`vet`]). Opening the
//!    handshake has already checked that the device identifier is the one
//!    the device's request key gives.
//!    When the answer passes, the value the link committed to is sent to
//!    the relay for the phone (`pair.reveal`). The phone has no code to
//!    show before it has checked that value. The value is not sent before
//!    a handshake was read, and not for an answer that was refused. It is
//!    sent again after a new login, and when the relay delivers the same
//!    answer again: the first copy may have been lost with a connection,
//!    and the relay keeps the first value it gets.
//! 3. `pair.wait` returns the six-digit code for the user to compare.
//! 4. `pair.confirm` stores the device, tells the relay (`pair.accept`) and
//!    sends `Paired` as the first envelope of the new session. Only when the
//!    relay has taken that envelope is the device used. If anything fails on
//!    the way, the device is removed again and the relay is told to revoke
//!    it.
//! 5. A phone that pairs again has new keys and a new identifier, and names
//!    the identifier it had before (`replaces_device_id`). When that names a
//!    device paired here, `pair.wait` says so, and once the new pairing is
//!    confirmed and complete the earlier device is revoked. A pairing that
//!    is declined or fails removes nothing.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use latch_crypto::pairing::{AcceptedPairing, PairingOffer};
use latch_proto::ids::{new_id, unix_ms};
use latch_proto::local::{LocalErrorCode, Outcome};
use latch_proto::relay::{RelayDevice, WorkstationFrame};
use serde_json::json;
use tokio::sync::{oneshot, watch};

use crate::engine::{Again, Device, Engine, SlotRequest, MAX_DEVICES};
use crate::store::{valid_device_id, DeviceRecord};

/// Most pairing attempts that may be open at the same time.
const MAX_SLOTS: usize = 8;
/// Longest device label and referrer kept.
const MAX_LABEL_CHARS: usize = 64;

enum Stage {
    /// No phone has answered yet.
    Waiting,
    /// A phone answered and passed the checks. The user compares the codes.
    Answered {
        accepted: Box<AcceptedPairing>,
        /// The handshake that was read, to know the same answer when the
        /// relay delivers it again.
        handshake: Vec<u8>,
    },
    /// `pair.confirm` is at work.
    Confirming,
    /// The attempt failed. The code and the text are for the caller.
    Failed(LocalErrorCode, &'static str),
}

/// One pairing attempt.
pub(crate) struct Slot {
    /// Taken out when the phone answers, so it is used at most once.
    offer: Option<PairingOffer>,
    pub(crate) expires_at_unix_ms: u64,
    stage: Stage,
    /// The relay put off the frame that belongs to the stage: the value for
    /// the phone, or the `pair.accept`.
    again: Again,
    changed: watch::Sender<()>,
}

impl Slot {
    fn new(offer: PairingOffer, expires_at_unix_ms: u64) -> Slot {
        Slot {
            offer: Some(offer),
            expires_at_unix_ms,
            stage: Stage::Waiting,
            again: Again::default(),
            changed: watch::channel(()).0,
        }
    }

    /// Ends the attempt because the daemon or the relay refused the
    /// pairing.
    pub(crate) fn fail(&mut self, why: &'static str) {
        self.fail_with(LocalErrorCode::PairingRefused, why);
    }

    /// Ends the attempt, with the error code its caller gets.
    pub(crate) fn fail_with(&mut self, code: LocalErrorCode, why: &'static str) {
        self.offer = None;
        self.stage = Stage::Failed(code, why);
        self.changed.send_replace(());
    }

    /// The frame that gives the phone its value, while the codes are being
    /// compared, and at no other time.
    pub(crate) fn reveal(&self, slot_id: &str) -> Option<WorkstationFrame> {
        match &self.stage {
            Stage::Answered { accepted, .. } => {
                Some(WorkstationFrame::PairReveal { slot_id: slot_id.to_owned(), value: accepted.reveal.to_vec() })
            }
            _ => None,
        }
    }

    /// The relay said "later" to a frame about this slot. That is no word
    /// against the pairing: nothing ends.
    pub(crate) fn put_off(&mut self) {
        self.again.put_off();
    }

    /// The value for the phone, when the relay put it off and the wait is
    /// over.
    pub(crate) fn reveal_when_due(&mut self, slot_id: &str) -> Option<WorkstationFrame> {
        self.again.is_due().then(|| self.reveal(slot_id)).flatten()
    }

    /// Whether this is the answer that was accepted before, delivered again.
    /// It is only compared, never read: the offer was used once.
    fn answered_with(&self, from_relay: &RelayDevice, again: &[u8]) -> bool {
        match &self.stage {
            Stage::Answered { accepted, handshake } => {
                accepted.device.device_id == from_relay.device_id
                    && accepted.device.auth_key == from_relay.auth_key
                    && handshake == again
            }
            _ => false,
        }
    }
}

fn error(code: LocalErrorCode, message: impl Into<String>) -> Outcome {
    Outcome::Error { code, message: message.into() }
}

/// Text chosen by the phone, made safe to show: no control characters, and
/// not longer than a label needs to be.
fn untrusted_label(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_LABEL_CHARS).collect::<String>().trim().to_owned()
}

/// Checks a phone's answer before the user is asked to compare codes.
///
/// `from_relay` is what the relay says about the device. `accepted` is what
/// the phone itself said, inside the encrypted handshake; opening the
/// handshake has already checked the identifier's form and both keys.
pub(crate) fn vet(
    from_relay: &RelayDevice,
    accepted: &AcceptedPairing,
    already_paired: bool,
    paired_devices: usize,
) -> Result<(), &'static str> {
    let device = &accepted.device;
    if !valid_device_id(&device.device_id) {
        return Err("the phone's device identifier cannot be used");
    }
    if from_relay.device_id != device.device_id || from_relay.auth_key != device.auth_key {
        return Err("the relay and the phone disagree about the device");
    }
    if already_paired {
        return Err("a device with this identifier is already paired");
    }
    if paired_devices >= MAX_DEVICES {
        return Err("too many devices are paired; revoke one first");
    }
    Ok(())
}

impl Engine {
    pub(crate) async fn pair_start(&self, referrer: Option<String>) -> Outcome {
        let Some(relay) = &self.settings.relay else {
            return error(LocalErrorCode::RelayUnavailable, "no relay is configured");
        };
        if !self.link.is_connected() {
            return error(LocalErrorCode::RelayUnavailable, "the relay cannot be reached");
        }
        if referrer.as_ref().is_some_and(|r| r.chars().count() > MAX_LABEL_CHARS || r.chars().any(char::is_control)) {
            return error(LocalErrorCode::BadRequest, "the referrer is too long or has control characters");
        }
        let request_id = new_id("req_");
        let (answer, answered) = oneshot::channel();
        {
            let now = unix_ms();
            let mut state = self.state();
            state.slots.retain(|_, slot| now <= slot.expires_at_unix_ms);
            if state.slots.len() >= MAX_SLOTS {
                return error(LocalErrorCode::BadRequest, "too many pairing attempts are open; wait for one to expire");
            }
            if state.devices.len() >= MAX_DEVICES {
                return error(LocalErrorCode::PairingRefused, "too many devices are paired; revoke one first");
            }
            state.slot_requests.insert(request_id.clone(), SlotRequest { answer, again: Again::default() });
        }
        let sent = self.link.send(&WorkstationFrame::PairInit { request_id: request_id.clone() });
        let slot = match sent {
            Ok(()) => tokio::time::timeout(self.settings.relay_request_timeout, answered).await,
            Err(_) => Ok(Ok(Err("the relay cannot be reached"))),
        };
        let (slot_id, expires_at_unix_ms) = match slot {
            Ok(Ok(Ok(slot))) => slot,
            Ok(Ok(Err(why))) => {
                self.state().slot_requests.remove(&request_id);
                return error(LocalErrorCode::RelayUnavailable, why);
            }
            Ok(Err(_)) | Err(_) => {
                let request = self.state().slot_requests.remove(&request_id);
                let why = match request.is_some_and(|request| request.again.was_put_off()) {
                    true => "the relay is busy and opened no pairing slot; try again in a moment",
                    false => "the relay did not open a pairing slot in time",
                };
                return error(LocalErrorCode::RelayUnavailable, why);
            }
        };
        let offer = PairingOffer::new(
            &relay.base_url(),
            &slot_id,
            &self.identity.workstation_id,
            &self.identity.label,
            self.identity.key.public(),
            referrer,
        );
        let app_url = offer.link().to_app_url();
        self.state().slots.insert(slot_id.clone(), Slot::new(offer, expires_at_unix_ms));
        self.log.info("pair.started", &[("slot_id", json!(slot_id))]);
        Outcome::PairStarted { slot_id, app_url, expires_at_unix_ms }
    }

    /// A phone answered a slot.
    pub(crate) fn on_pair_completed(&self, slot_id: String, from_relay: RelayDevice, handshake: Vec<u8>) {
        let (offer, again) = match self.state().slots.get_mut(&slot_id) {
            Some(Slot { offer, stage: Stage::Waiting, .. }) => (offer.take(), None),
            Some(slot) if slot.answered_with(&from_relay, &handshake) => (None, slot.reveal(&slot_id)),
            _ => (None, None),
        };
        if let Some(reveal) = again {
            // The relay did not get the value, or is not sure that its
            // frame arrived. The same answer gets the same value.
            self.log.info("pair.revealed_again", &[("slot_id", json!(slot_id))]);
            let _ = self.link.send(&reveal);
            return;
        }
        let Some(offer) = offer else {
            // Not a slot of ours, or one that was answered before. A second
            // answer never gets a second look.
            return self.log.warn("pair.unexpected_answer", &[("slot_id", json!(slot_id))]);
        };
        // The one use of the offer. It is dropped right after.
        let accepted = offer.accept(&handshake);
        let checked = match accepted {
            Err(_) => Err("the phone's answer could not be read"),
            Ok(accepted) => {
                let state = self.state();
                let already = state.devices.contains_key(&accepted.device.device_id);
                vet(&from_relay, &accepted, already, state.devices.len()).map(|()| accepted)
            }
        };
        let mut state = self.state();
        let Some(slot) = state.slots.get_mut(&slot_id) else { return };
        let answer = match checked {
            Ok(accepted) => {
                self.log.info(
                    "pair.answered",
                    &[("slot_id", json!(slot_id)), ("device_id", json!(accepted.device.device_id))],
                );
                slot.stage = Stage::Answered { accepted: Box::new(accepted), handshake };
                slot.changed.send_replace(());
                // The handshake is read and the offer is gone, so the value
                // the link committed to can go to the phone now. Without it
                // the phone shows no code, and there is nothing for the user
                // to compare.
                slot.reveal(&slot_id).expect("the slot was just answered")
            }
            Err(why) => {
                self.log.warn("pair.refused", &[("slot_id", json!(slot_id)), ("why", json!(why))]);
                slot.fail(why);
                WorkstationFrame::PairReject { slot_id }
            }
        };
        drop(state);
        // A value that does not arrive goes out again after the next login.
        let _ = self.link.send(&answer);
    }

    pub(crate) async fn pair_wait(&self, slot_id: &str) -> Outcome {
        let not_found = || error(LocalErrorCode::NotFound, "no such pairing attempt");
        let (mut changed, expires_at) = match self.state().slots.get(slot_id) {
            Some(slot) => (slot.changed.subscribe(), slot.expires_at_unix_ms),
            None => return not_found(),
        };
        loop {
            {
                // One lock for the whole look: the slot and the device list.
                let state = self.state();
                match state.slots.get(slot_id).map(|slot| &slot.stage) {
                    None => return not_found(),
                    Some(Stage::Answered { accepted, .. }) => {
                        // Only a device that is paired here can be replaced.
                        let replaces = accepted.device.replaces_device_id.as_ref();
                        let replaces = replaces.and_then(|id| state.devices.get(id)).map(|d| d.summary());
                        return Outcome::PairCode {
                            slot_id: slot_id.to_owned(),
                            code: accepted.code.clone(),
                            device_label: untrusted_label(&accepted.device.label),
                            platform: accepted.device.platform.clone(),
                            replaces,
                        };
                    }
                    Some(Stage::Failed(code, why)) => return error(*code, *why),
                    Some(Stage::Confirming) => {
                        return error(LocalErrorCode::BadRequest, "this pairing is already being confirmed");
                    }
                    Some(Stage::Waiting) => {}
                }
            }
            let now = unix_ms();
            if now >= expires_at {
                return error(LocalErrorCode::Expired, "no phone answered before the pairing link expired");
            }
            let remaining = std::time::Duration::from_millis(expires_at - now);
            // Woken by a change, by the slot going away, or by the expiry.
            let _ = tokio::time::timeout(remaining, changed.changed()).await;
        }
    }

    pub(crate) async fn pair_confirm(self: &Arc<Self>, slot_id: &str, accept: bool) -> Outcome {
        let accepted = {
            let mut state = self.state();
            let Some(slot) = state.slots.get_mut(slot_id) else {
                return error(LocalErrorCode::NotFound, "no such pairing attempt");
            };
            match std::mem::replace(&mut slot.stage, Stage::Confirming) {
                Stage::Answered { accepted, .. } => {
                    // From here on "later" is about the `pair.accept`.
                    slot.again = Again::default();
                    *accepted
                }
                other => {
                    let (code, message) = match &other {
                        Stage::Failed(code, why) => (*code, *why),
                        Stage::Confirming => (LocalErrorCode::BadRequest, "this pairing is already being confirmed"),
                        _ => (LocalErrorCode::BadRequest, "no phone has answered this pairing yet"),
                    };
                    slot.stage = other;
                    return error(code, message);
                }
            }
        };
        if !accept {
            self.state().slots.remove(slot_id);
            let _ = self.link.send(&WorkstationFrame::PairReject { slot_id: slot_id.to_owned() });
            self.log.info("pair.rejected", &[("slot_id", json!(slot_id))]);
            return Outcome::Ok;
        }

        let AcceptedPairing { device: described, device_agreement_key, session, .. } = accepted;
        let device_id = described.device_id.clone();
        let replaces = described.replaces_device_id.clone();
        let record = DeviceRecord::new(
            described.device_id,
            untrusted_label(&described.label),
            described.platform,
            described.decision_key,
            described.auth_key.clone(),
            device_agreement_key.to_vec(),
            described.app_version.as_deref().map(untrusted_label),
            unix_ms(),
            &session,
        );
        let summary = record.summary();
        let device = Device::new(record.clone(), session);
        let failed = |code, why: &str| {
            self.state().slots.remove(slot_id);
            let _ = self.link.send(&WorkstationFrame::PairReject { slot_id: slot_id.to_owned() });
            self.log.warn("pair.failed", &[("slot_id", json!(slot_id)), ("why", json!(why))]);
            error(code, why)
        };
        {
            // Checked again here: another pairing may have finished since
            // the phone answered. The device takes its place in the list
            // before its file is written, so that the file of a device that
            // is already paired can never be overwritten.
            let mut state = self.state();
            if state.devices.contains_key(&device_id) {
                drop(state);
                return failed(LocalErrorCode::PairingRefused, "a device with this identifier is already paired");
            }
            if state.devices.len() >= MAX_DEVICES {
                drop(state);
                return failed(LocalErrorCode::PairingRefused, "too many devices are paired; revoke one first");
            }
            state.devices.insert(device_id.clone(), device.clone());
        }
        if self.save("device", move |store| store.save_device(&record)).await.is_none() {
            self.state().devices.remove(&device_id);
            return failed(LocalErrorCode::Internal, "the device could not be saved; see the log");
        }

        // Tell the relay, and send the first envelope. The relay answers
        // `pair.accept` only when it fails, so the answer to the envelope is
        // what shows that both arrived.
        let accept_frame = WorkstationFrame::PairAccept {
            slot_id: slot_id.to_owned(),
            device: RelayDevice { device_id: device_id.clone(), auth_key: described.auth_key },
        };
        let mut refused_by_relay = false;
        let mut why = match self.send_paired(&device, accept_frame).await {
            Err(why) => Some(why),
            Ok((event_id, acked)) => match tokio::time::timeout(self.settings.relay_request_timeout, acked).await {
                Ok(Ok(Ok(()))) => None,
                Ok(Ok(Err(_))) => {
                    refused_by_relay = true;
                    Some("the relay refused the pairing")
                }
                Ok(Err(_)) | Err(_) => {
                    self.forget_sent(&event_id);
                    Some("the relay did not confirm the pairing in time")
                }
            },
        };
        // A relay that put off the `pair.accept` does not know the device,
        // and refuses the envelope for it. It said nothing against the
        // pairing.
        let put_off = self.state().slots.get(slot_id).is_some_and(|slot| slot.again.was_put_off());
        if why.is_some() && put_off {
            refused_by_relay = false;
            why = Some("the relay is busy and did not take the pairing; pair again in a moment");
        }
        if let Some(why) = why {
            self.undo_pairing(&device).await;
            self.state().slots.remove(slot_id);
            self.log.warn("pair.failed", &[("slot_id", json!(slot_id)), ("why", json!(why))]);
            let code = match refused_by_relay {
                true => LocalErrorCode::PairingRefused,
                false => LocalErrorCode::RelayUnavailable,
            };
            return error(code, why);
        }
        {
            let mut state = self.state();
            state.relay_knows.insert(device_id.clone());
            state.slots.remove(slot_id);
        }
        self.log.info("pair.done", &[("slot_id", json!(slot_id)), ("device_id", json!(device_id))]);
        // The user confirmed the new device and the relay has it. Only now
        // is the device it replaces removed, and only if it is one of ours.
        let mut replaced_device_id = None;
        if let Some(earlier) = replaces.filter(|earlier| *earlier != device_id) {
            if self.state().devices.contains_key(&earlier) {
                match self.revoke(&earlier).await {
                    Outcome::Error { message, .. } => {
                        self.log.warn("pair.replace_failed", &[("device_id", json!(earlier)), ("why", json!(message))]);
                    }
                    _ => self.log.info("pair.replaced", &[("device_id", json!(earlier)), ("by", json!(device_id))]),
                }
                // Named even when its key file could not be deleted: the
                // device is no longer used.
                replaced_device_id = Some(earlier);
            }
        }
        Outcome::PairDone { device: summary, replaced_device_id }
    }

    /// Drops a pairing attempt whose caller went away before it confirmed
    /// or declined. A confirmation that is already at work is left alone.
    pub(crate) fn pair_abandon(&self, slot_id: &str) {
        {
            let mut state = self.state();
            match state.slots.get(slot_id).map(|slot| &slot.stage) {
                None | Some(Stage::Confirming) => return,
                Some(_) => state.slots.remove(slot_id),
            };
        }
        let _ = self.link.send(&WorkstationFrame::PairReject { slot_id: slot_id.to_owned() });
        self.log.info("pair.abandoned", &[("slot_id", json!(slot_id))]);
    }

    /// Removes a device whose pairing did not complete, here and on the
    /// relay (which may or may not have taken the `pair.accept`).
    async fn undo_pairing(&self, device: &Device) {
        let device_id = device.record.device_id.clone();
        device.revoked.store(true, Ordering::SeqCst);
        let saved = {
            let mut state = self.state();
            state.devices.remove(&device_id);
            state.relay_knows.remove(&device_id);
            if !state.pending_revokes.contains(&device_id) {
                state.pending_revokes.push(device_id.clone());
            }
            state.saved(unix_ms())
        };
        drop(device.chain.lock().await);
        let id = device_id.clone();
        self.save("device", move |store| store.delete_device(&id)).await;
        self.save("state", move |store| store.save_state(&saved)).await;
        let _ = self.link.send(&WorkstationFrame::DeviceRevoke { device_id });
    }
}

#[cfg(test)]
mod tests {
    use latch_crypto::decision::SoftwareDecisionKey;
    use latch_crypto::keys::{AgreementKeypair, SigningIdentity};
    use latch_crypto::pairing::respond;
    use latch_proto::pairing::{DeviceDescription, DevicePlatform};

    use super::*;

    /// A device with new keys, and the identifier its request key gives.
    fn description() -> DeviceDescription {
        DeviceDescription::new(
            "Test phone",
            DevicePlatform::Test,
            SoftwareDecisionKey::generate().public_sec1(),
            &SigningIdentity::generate().public(),
        )
    }

    /// Runs the real handshake for a device that describes itself as given.
    fn answer(device: &DeviceDescription) -> AcceptedPairing {
        let offer = PairingOffer::new("https://relay.example", "slot_1", "wks_1", "laptop", [9; 32], None);
        let phone = respond(offer.link(), device, AgreementKeypair::generate().private()).unwrap();
        offer.accept(&phone.handshake).unwrap()
    }

    /// What opening the handshake says about a description sent as it is,
    /// without the phone side's own check.
    fn opened(device: &DeviceDescription) -> Result<AcceptedPairing, latch_crypto::CryptoError> {
        let offer = PairingOffer::new("https://relay.example", "slot_1", "wks_1", "laptop", [9; 32], None);
        let payload = serde_json::to_vec(device).unwrap();
        let private = *AgreementKeypair::generate().private();
        let phone = latch_crypto::pairing::respond_with_raw_payload(
            offer.link(),
            &payload,
            &device.device_id,
            &private,
            AgreementKeypair::generate().private(),
        )
        .unwrap();
        offer.accept(&phone.handshake)
    }

    fn relay_copy(device: &DeviceDescription) -> RelayDevice {
        RelayDevice { device_id: device.device_id.clone(), auth_key: device.auth_key.clone() }
    }

    #[test]
    fn an_honest_answer_passes() {
        let device = description();
        assert_eq!(vet(&relay_copy(&device), &answer(&device), false, 0), Ok(()));
        assert_eq!(vet(&relay_copy(&device), &answer(&device), false, MAX_DEVICES - 1), Ok(()));
    }

    #[test]
    fn the_relay_and_the_handshake_must_agree() {
        let device = description();
        let accepted = answer(&device);
        // A relay that names another device, or swaps in its own key.
        let mut other_id = relay_copy(&device);
        other_id.device_id = description().device_id;
        let mut other_key = relay_copy(&device);
        other_key.auth_key = SigningIdentity::generate().public().to_vec();
        for lying in [other_id, other_key] {
            assert_eq!(vet(&lying, &accepted, false, 0), Err("the relay and the phone disagree about the device"));
        }
    }

    #[test]
    fn a_device_cannot_be_paired_twice_or_past_the_limit() {
        let device = description();
        let accepted = answer(&device);
        assert_eq!(
            vet(&relay_copy(&device), &accepted, true, 1),
            Err("a device with this identifier is already paired")
        );
        assert_eq!(
            vet(&relay_copy(&device), &accepted, false, MAX_DEVICES),
            Err("too many devices are paired; revoke one first")
        );
    }

    #[test]
    fn identifiers_and_keys_that_cannot_be_used_are_refused() {
        // Opening the handshake refuses these: an identifier that is not
        // plain, and one that is plain and not the one the key gives.
        for bad_id in ["../dev", "dev 1", &"d".repeat(65)] {
            let mut device = description();
            device.device_id = bad_id.to_owned();
            assert_eq!(opened(&device).unwrap_err(), latch_crypto::CryptoError::PairingPayload, "{bad_id:?}");
        }
        for chosen in ["dev_1", ".dev", description().device_id.as_str()] {
            let mut device = description();
            device.device_id = chosen.to_owned();
            assert_eq!(opened(&device).unwrap_err(), latch_crypto::CryptoError::DeviceId, "{chosen:?}");
        }
        // 65 bytes that are not a point on the curve.
        let mut device = description();
        device.decision_key = vec![4; 65];
        assert!(opened(&device).is_err());
        let mut device = description();
        device.auth_key = vec![0; 32];
        assert!(opened(&device).is_err());
        // The identifier a key gives can always be a file name here.
        assert!(valid_device_id(&description().device_id));
        assert!(!valid_device_id(".dev"));
    }

    #[test]
    fn labels_from_the_phone_are_made_safe_to_show() {
        assert_eq!(untrusted_label("  Pixel\u{1b}[31m 9\n"), "Pixel[31m 9");
        assert_eq!(untrusted_label(&"x".repeat(500)).len(), MAX_LABEL_CHARS);
        assert_eq!(untrusted_label("\u{7}"), "");
    }
}
