//! Pairing with a phone, driven by `pair.start`, `pair.wait` and
//! `pair.confirm`.
//!
//! 1. `pair.start` asks the relay for a slot and makes a single-use offer.
//!    The link that comes out of it holds the pairing secret: it is returned
//!    to the caller and never logged.
//! 2. The phone answers through the relay (`pair.completed`). The offer is
//!    used exactly once and then dropped. What the phone says about itself is
//!    taken from the decrypted handshake only; the relay's copy is compared
//!    with it, and any difference refuses the pairing ([`vet`]).
//! 3. `pair.wait` returns the six-digit code for the user to compare.
//! 4. `pair.confirm` stores the device, tells the relay (`pair.accept`) and
//!    sends `Paired` as the first envelope of the new session. Only when the
//!    relay has taken that envelope is the device used. If anything fails on
//!    the way, the device is removed again and the relay is told to revoke
//!    it.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use latch_crypto::pairing::{AcceptedPairing, PairingOffer};
use latch_proto::ids::{new_id, unix_ms};
use latch_proto::local::{LocalErrorCode, Outcome};
use latch_proto::relay::{RelayDevice, WorkstationFrame};
use serde_json::json;
use tokio::sync::{oneshot, watch};

use crate::engine::{Device, Engine, MAX_DEVICES};
use crate::store::{valid_device_id, DeviceRecord};

/// Most pairing attempts that may be open at the same time.
const MAX_SLOTS: usize = 8;
/// Longest device label and referrer kept.
const MAX_LABEL_CHARS: usize = 64;

enum Stage {
    /// No phone has answered yet.
    Waiting,
    /// A phone answered and passed the checks. The user compares the codes.
    Answered(Box<AcceptedPairing>),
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
    changed: watch::Sender<()>,
}

impl Slot {
    fn new(offer: PairingOffer, expires_at_unix_ms: u64) -> Slot {
        Slot { offer: Some(offer), expires_at_unix_ms, stage: Stage::Waiting, changed: watch::channel(()).0 }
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
            state.slot_requests.insert(request_id.clone(), answer);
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
                self.state().slot_requests.remove(&request_id);
                return error(LocalErrorCode::RelayUnavailable, "the relay did not open a pairing slot in time");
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
        let offer = match self.state().slots.get_mut(&slot_id) {
            Some(Slot { offer, stage: Stage::Waiting, .. }) => offer.take(),
            _ => None,
        };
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
        match checked {
            Ok(accepted) => {
                self.log.info(
                    "pair.answered",
                    &[("slot_id", json!(slot_id)), ("device_id", json!(accepted.device.device_id))],
                );
                slot.stage = Stage::Answered(Box::new(accepted));
                slot.changed.send_replace(());
            }
            Err(why) => {
                self.log.warn("pair.refused", &[("slot_id", json!(slot_id)), ("why", json!(why))]);
                slot.fail(why);
                drop(state);
                let _ = self.link.send(&WorkstationFrame::PairReject { slot_id });
            }
        }
    }

    pub(crate) async fn pair_wait(&self, slot_id: &str) -> Outcome {
        let not_found = || error(LocalErrorCode::NotFound, "no such pairing attempt");
        let (mut changed, expires_at) = match self.state().slots.get(slot_id) {
            Some(slot) => (slot.changed.subscribe(), slot.expires_at_unix_ms),
            None => return not_found(),
        };
        loop {
            match self.state().slots.get(slot_id).map(|slot| &slot.stage) {
                None => return not_found(),
                Some(Stage::Answered(accepted)) => {
                    return Outcome::PairCode {
                        slot_id: slot_id.to_owned(),
                        code: accepted.code.clone(),
                        device_label: untrusted_label(&accepted.device.label),
                        platform: accepted.device.platform.clone(),
                    };
                }
                Some(Stage::Failed(code, why)) => return error(*code, *why),
                Some(Stage::Confirming) => {
                    return error(LocalErrorCode::BadRequest, "this pairing is already being confirmed");
                }
                Some(Stage::Waiting) => {}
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
                Stage::Answered(accepted) => *accepted,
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
        let record = DeviceRecord::new(
            described.device_id,
            untrusted_label(&described.label),
            described.platform,
            described.decision_key,
            described.presence_key,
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
        let why = match self.send_paired(&device, accept_frame).await {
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
        Outcome::PairDone { device: summary }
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
    use latch_crypto::decision::SoftwareDecisionKeys;
    use latch_crypto::keys::{AgreementKeypair, SigningIdentity};
    use latch_crypto::pairing::respond;
    use latch_proto::pairing::{DeviceDescription, DevicePlatform};

    use super::*;

    fn description(device_id: &str) -> DeviceDescription {
        let keys = SoftwareDecisionKeys::generate().public();
        DeviceDescription {
            device_id: device_id.to_owned(),
            label: "Test phone".into(),
            platform: DevicePlatform::Test,
            decision_key: keys.decision_key,
            presence_key: keys.presence_key,
            auth_key: SigningIdentity::generate().public().to_vec(),
            app_version: None,
        }
    }

    /// Runs the real handshake for a device that describes itself as given.
    fn answer(device: &DeviceDescription) -> AcceptedPairing {
        let offer = PairingOffer::new("https://relay.example", "slot_1", "wks_1", "laptop", [9; 32], None);
        let phone = respond(offer.link(), device, &AgreementKeypair::generate().private).unwrap();
        offer.accept(&phone.handshake).unwrap()
    }

    fn relay_copy(device: &DeviceDescription) -> RelayDevice {
        RelayDevice { device_id: device.device_id.clone(), auth_key: device.auth_key.clone() }
    }

    #[test]
    fn an_honest_answer_passes() {
        let device = description("dev_1");
        assert_eq!(vet(&relay_copy(&device), &answer(&device), false, 0), Ok(()));
        assert_eq!(vet(&relay_copy(&device), &answer(&device), false, MAX_DEVICES - 1), Ok(()));
    }

    #[test]
    fn the_relay_and_the_handshake_must_agree() {
        let device = description("dev_1");
        let accepted = answer(&device);
        // A relay that names another device, or swaps in its own key.
        let mut other_id = relay_copy(&device);
        other_id.device_id = "dev_2".into();
        let mut other_key = relay_copy(&device);
        other_key.auth_key = SigningIdentity::generate().public().to_vec();
        for lying in [other_id, other_key] {
            assert_eq!(vet(&lying, &accepted, false, 0), Err("the relay and the phone disagree about the device"));
        }
    }

    #[test]
    fn a_device_cannot_be_paired_twice_or_past_the_limit() {
        let device = description("dev_1");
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
        let handshake = |device: &DeviceDescription| {
            let offer = PairingOffer::new("https://relay.example", "slot_1", "wks_1", "laptop", [9; 32], None);
            let phone = respond(offer.link(), device, &AgreementKeypair::generate().private).unwrap();
            offer.accept(&phone.handshake).map(|_| ())
        };
        // Opening the handshake refuses these.
        for bad_id in ["../dev", "dev 1", &"d".repeat(65)] {
            assert!(handshake(&description(bad_id)).is_err(), "{bad_id:?}");
        }
        // 65 bytes that are not a point on the curve.
        let mut device = description("dev_1");
        device.decision_key = vec![4; 65];
        assert!(handshake(&device).is_err());
        // One key given for both purposes.
        let mut device = description("dev_1");
        device.presence_key = device.decision_key.clone();
        assert!(handshake(&device).is_err());
        let mut device = description("dev_1");
        device.auth_key = vec![0; 32];
        assert!(handshake(&device).is_err());
        // An identifier the protocol allows and that cannot be a file name
        // here.
        let device = description(".dev");
        assert_eq!(
            vet(&relay_copy(&device), &answer(&device), false, 0),
            Err("the phone's device identifier cannot be used")
        );
    }

    #[test]
    fn labels_from_the_phone_are_made_safe_to_show() {
        assert_eq!(untrusted_label("  Pixel\u{1b}[31m 9\n"), "Pixel[31m 9");
        assert_eq!(untrusted_label(&"x".repeat(500)).len(), MAX_LABEL_CHARS);
        assert_eq!(untrusted_label("\u{7}"), "");
    }
}
