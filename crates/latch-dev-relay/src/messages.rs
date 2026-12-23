//! Messages from phones to their workstation (`POST
//! /v1/devices/{device_id}/messages`), and the daily count of messages in
//! both directions.
//!
//! A message has two states. It is **waiting** from the moment the relay
//! takes it until the workstation acknowledges it, and goes out again after
//! every login meanwhile, or until its time is over. Then it is **done**, and
//! only its identifier and the hash of its bytes are kept, so that the
//! phone's request sent again is answered as the first time and stored once.
//! It is forgotten a day after its time, or when its device is revoked.

use std::collections::{BTreeMap, HashMap};

use latch_proto::ids::is_valid_id;
use latch_proto::phone::MessageRequest;
use latch_proto::relay::{ErrorCode, RelayFrame, MAX_MESSAGE_LIFETIME_MS, MAX_UNACKNOWLEDGED_MESSAGES};
use sha2::{Digest, Sha256};

use crate::state::Refusal;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// What the relay still has to do with a message.
enum Stage {
    /// The workstation has not acknowledged it.
    Waiting(Vec<u8>),
    /// The workstation is done with it, or its time is over.
    Done,
}

struct Taken {
    device_id: String,
    workstation_id: String,
    message_id: String,
    sha256: [u8; 32],
    expires_at_unix_ms: u64,
    stage: Stage,
}

/// The messages of phones, by the relay's number for each: the order in
/// which decisions and messages arrived, over the whole relay.
#[derive(Default)]
pub(crate) struct PhoneMessages(BTreeMap<u64, Taken>);

/// What the relay did with a phone's message.
#[derive(Debug, PartialEq)]
pub(crate) enum Taking {
    /// Stored for the first time. The frame goes to the workstation.
    New(RelayFrame),
    /// The same request again: it was stored before.
    Again,
}

fn frame(message: &Taken) -> Option<RelayFrame> {
    match &message.stage {
        Stage::Waiting(ciphertext) => Some(RelayFrame::Message {
            device_id: message.device_id.clone(),
            message_id: message.message_id.clone(),
            ciphertext: ciphertext.clone(),
        }),
        Stage::Done => None,
    }
}

impl PhoneMessages {
    /// Takes a message of a paired device. `seq` is its place in the order
    /// of arrival, used only for [`Taking::New`]. `may_pass` is asked last,
    /// for a message that would be stored: it counts the message and says
    /// whether the day has room for it.
    pub(crate) fn take(
        &mut self,
        now: u64,
        seq: u64,
        workstation_id: &str,
        device_id: &str,
        request: MessageRequest,
        may_pass: impl FnOnce() -> bool,
    ) -> Result<Taking, Refusal> {
        let MessageRequest { message_id, expires_at_unix_ms, ciphertext } = request;
        if !is_valid_id(&message_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "message_id is not a valid identifier"));
        }
        let sha256: [u8; 32] = Sha256::digest(&ciphertext).into();
        let of_device = || self.0.values().filter(|m| m.device_id == device_id);
        if let Some(known) = of_device().find(|m| m.message_id == message_id) {
            if known.sha256 != sha256 || known.expires_at_unix_ms != expires_at_unix_ms {
                return Err(Refusal::new(ErrorCode::BadRequest, "this message_id was used for another message"));
            }
            return Ok(Taking::Again);
        }
        if expires_at_unix_ms <= now {
            return Err(Refusal::new(ErrorCode::Expired, "the message has expired"));
        }
        if expires_at_unix_ms > now.saturating_add(MAX_MESSAGE_LIFETIME_MS) {
            return Err(Refusal::new(ErrorCode::BadRequest, "expires_at_unix_ms is more than a day ahead"));
        }
        if of_device().filter(|m| matches!(m.stage, Stage::Waiting(_))).count() >= MAX_UNACKNOWLEDGED_MESSAGES {
            return Err(Refusal::new(
                ErrorCode::RateLimited,
                "the workstation has not yet acknowledged the earlier messages of this device",
            ));
        }
        if !may_pass() {
            return Err(Refusal::new(ErrorCode::RateLimited, "this device has sent its messages for today"));
        }
        let message = Taken {
            device_id: device_id.to_owned(),
            workstation_id: workstation_id.to_owned(),
            message_id,
            sha256,
            expires_at_unix_ms,
            stage: Stage::Waiting(ciphertext),
        };
        let new = frame(&message).expect("the message waits");
        self.0.insert(seq, message);
        Ok(Taking::New(new))
    }

    /// What `workstation_id` has not acknowledged, each with its place in
    /// the order of arrival.
    pub(crate) fn waiting_for(&self, workstation_id: &str) -> Vec<(u64, RelayFrame)> {
        let of_workstation = self.0.iter().filter(|(_, m)| m.workstation_id == workstation_id);
        of_workstation.filter_map(|(seq, m)| Some((*seq, frame(m)?))).collect()
    }

    /// The workstation is done with a message. Returns whether the relay
    /// was still waiting for that.
    pub(crate) fn acknowledge(&mut self, workstation_id: &str, device_id: &str, message_id: &str) -> bool {
        let named = self
            .0
            .values_mut()
            .find(|m| m.workstation_id == workstation_id && m.device_id == device_id && m.message_id == message_id);
        match named {
            Some(message) if matches!(message.stage, Stage::Waiting(_)) => {
                message.stage = Stage::Done;
                true
            }
            _ => false,
        }
    }

    /// Forgets the messages of a device that is no longer paired.
    pub(crate) fn forget_device(&mut self, device_id: &str) {
        self.0.retain(|_, m| m.device_id != device_id);
    }

    /// Drops the bytes of every message whose time is over, and forgets it
    /// a day later. In between, a phone that saw no answer and asks again is
    /// told what is true: that the message was taken.
    pub(crate) fn prune(&mut self, now: u64) {
        self.0.retain(|_, m| now <= m.expires_at_unix_ms.saturating_add(DAY_MS));
        for message in self.0.values_mut().filter(|m| now > m.expires_at_unix_ms) {
            message.stage = Stage::Done;
        }
    }
}

/// Where a message goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Direction {
    /// `message.send`.
    ToPhone,
    /// `POST /v1/devices/{device_id}/messages`.
    ToWorkstation,
}

/// How many messages were taken for each device in each direction today. A
/// day is one of UTC.
#[derive(Default)]
pub(crate) struct DailyCounts {
    day: u64,
    taken: HashMap<(String, Direction), u32>,
}

impl DailyCounts {
    /// Counts one message, unless `limit` were taken today already. Returns
    /// whether it may pass.
    pub(crate) fn take(&mut self, now: u64, device_id: &str, direction: Direction, limit: u32) -> bool {
        let today = now / DAY_MS;
        if self.day != today {
            self.day = today;
            self.taken.clear();
        }
        let taken = self.taken.entry((device_id.to_owned(), direction)).or_insert(0);
        if *taken >= limit {
            return false;
        }
        *taken += 1;
        true
    }

    /// Forgets the counts of a device that is no longer paired.
    pub(crate) fn forget_device(&mut self, device_id: &str) {
        self.taken.retain(|(device, _), _| device != device_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;

    fn request(id: &str, bytes: &[u8]) -> MessageRequest {
        MessageRequest { message_id: id.into(), expires_at_unix_ms: T0 + 60_000, ciphertext: bytes.to_vec() }
    }

    fn take(messages: &mut PhoneMessages, seq: u64, request: MessageRequest) -> Result<Taking, ErrorCode> {
        messages.take(T0, seq, "wks_1", "dev_a", request, || true).map_err(|refusal| refusal.code)
    }

    fn waiting(messages: &PhoneMessages) -> Vec<u64> {
        messages.waiting_for("wks_1").into_iter().map(|(seq, _)| seq).collect()
    }

    #[test]
    fn a_message_waits_until_it_is_acknowledged_and_is_stored_once() {
        let mut messages = PhoneMessages::default();
        assert!(matches!(take(&mut messages, 1, request("msg_1", b"stop")), Ok(Taking::New(_))));
        assert_eq!(take(&mut messages, 2, request("msg_1", b"stop")), Ok(Taking::Again));
        assert_eq!(waiting(&messages), [1]);
        assert!(messages.waiting_for("wks_2").is_empty());
        // Only the right workstation, device and message count.
        assert!(!messages.acknowledge("wks_2", "dev_a", "msg_1"));
        assert!(!messages.acknowledge("wks_1", "dev_b", "msg_1"));
        assert!(!messages.acknowledge("wks_1", "dev_a", "msg_2"));
        assert_eq!(waiting(&messages), [1]);
        assert!(messages.acknowledge("wks_1", "dev_a", "msg_1"));
        assert!(!messages.acknowledge("wks_1", "dev_a", "msg_1"));
        assert!(waiting(&messages).is_empty());
        // The phone did not hear the answer and asks again: the message is
        // done and does not go out a second time.
        assert_eq!(take(&mut messages, 3, request("msg_1", b"stop")), Ok(Taking::Again));
        assert!(waiting(&messages).is_empty());
    }

    #[test]
    fn a_message_id_stands_for_one_message() {
        let mut messages = PhoneMessages::default();
        take(&mut messages, 1, request("msg_1", b"stop")).unwrap();
        assert_eq!(take(&mut messages, 2, request("msg_1", b"other")), Err(ErrorCode::BadRequest));
        let later = MessageRequest { expires_at_unix_ms: T0 + 70_000, ..request("msg_1", b"stop") };
        assert_eq!(take(&mut messages, 2, later), Err(ErrorCode::BadRequest));
        assert_eq!(take(&mut messages, 2, request("a/b", b"stop")), Err(ErrorCode::BadRequest));
        // Another device may use the same identifier.
        let other = messages.take(T0, 2, "wks_1", "dev_b", request("msg_1", b"other"), || true);
        assert!(matches!(other, Ok(Taking::New(_))), "{other:?}");
    }

    #[test]
    fn a_message_ends_with_its_time() {
        let mut messages = PhoneMessages::default();
        let at = |expires_at_unix_ms| MessageRequest { expires_at_unix_ms, ..request("msg_1", b"stop") };
        assert_eq!(take(&mut messages, 1, at(T0)), Err(ErrorCode::Expired));
        assert_eq!(take(&mut messages, 1, at(T0 + MAX_MESSAGE_LIFETIME_MS + 1)), Err(ErrorCode::BadRequest));
        take(&mut messages, 1, at(T0 + 10)).unwrap();
        messages.prune(T0 + 10);
        assert_eq!(waiting(&messages), [1]);
        messages.prune(T0 + 11);
        assert!(waiting(&messages).is_empty());
        // The phone asks again for a day: the message was taken.
        let mut again = |now| messages.take(now, 2, "wks_1", "dev_a", at(T0 + 10), || true).map_err(|e| e.code);
        assert_eq!(again(T0 + 11), Ok(Taking::Again));
        messages.prune(T0 + 11 + DAY_MS);
        let forgotten = messages.take(T0 + 11 + DAY_MS, 2, "wks_1", "dev_a", at(T0 + 10), || true);
        assert_eq!(forgotten.map_err(|e| e.code), Err(ErrorCode::Expired));
    }

    #[test]
    fn a_device_has_few_messages_waiting() {
        let mut messages = PhoneMessages::default();
        for seq in 0..MAX_UNACKNOWLEDGED_MESSAGES as u64 {
            take(&mut messages, seq, request(&format!("msg_{seq}"), b"stop")).unwrap();
        }
        assert_eq!(take(&mut messages, 90, request("msg_90", b"stop")), Err(ErrorCode::RateLimited));
        // One that is known is still answered.
        assert_eq!(take(&mut messages, 90, request("msg_0", b"stop")), Ok(Taking::Again));
        messages.acknowledge("wks_1", "dev_a", "msg_0");
        assert!(take(&mut messages, 90, request("msg_90", b"stop")).is_ok());
        messages.forget_device("dev_a");
        assert!(waiting(&messages).is_empty());
    }

    #[test]
    fn a_day_has_room_for_so_many_messages_of_a_device_in_each_direction() {
        let mut counts = DailyCounts::default();
        assert!(counts.take(T0, "dev_a", Direction::ToPhone, 2));
        assert!(counts.take(T0, "dev_a", Direction::ToPhone, 2));
        assert!(!counts.take(T0, "dev_a", Direction::ToPhone, 2));
        assert!(counts.take(T0, "dev_a", Direction::ToWorkstation, 2));
        assert!(counts.take(T0, "dev_b", Direction::ToPhone, 2));
        assert!(counts.take(T0 + DAY_MS, "dev_a", Direction::ToPhone, 2));
        // What the day has no room for is not stored.
        let mut messages = PhoneMessages::default();
        let refused = messages.take(T0, 1, "wks_1", "dev_a", request("msg_1", b"stop"), || false);
        assert_eq!(refused.unwrap_err().code, ErrorCode::RateLimited);
        assert!(waiting(&messages).is_empty());
    }
}
