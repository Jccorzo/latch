//! Everything the relay remembers, and the rules for changing it.
//!
//! This module does no network I/O and reads no clock: every method takes the
//! current time, so the rules can be tested directly. It never looks inside a
//! ciphertext. To the relay an envelope is bytes with a destination.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use latch_proto::card::{CardEntry, AWAY_AFTER_MS, CARD_KEEP_MS};
use latch_proto::encoding::b64_encode;
use latch_proto::ids::{device_id_matches_key, is_valid_id, new_id, BLOB_PREFIX, SLOT_PREFIX};
use latch_proto::notice::{NoticeSender, SessionBrokenNotice};
use latch_proto::phone::{
    push_registration_order, DeviceEventsResponse, EntryType, MessageRequest, PairCompleteRequest, PushRegistration,
    PushRegistrationOrder, QueuedEvent, WebPushKey,
};
use latch_proto::relay::{
    validate_card_update, Delivery, DeliveryKind, DeviceCardState, ErrorCode, Quota, RelayDevice, RelayFrame,
    WorkstationFrame, FEATURE_COMMANDS, FEATURE_DECISION_ACK, FEATURE_LIVE_ACTIVITY, FEATURE_MESSAGES, FEATURE_RESULTS,
    MAX_MESSAGE_LIFETIME_MS, MAX_UNACKNOWLEDGED_DECISIONS, RESULT_LIFETIME_MS,
};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::log::Log;
use crate::memory::{remember_until, Memory};
use crate::messages::{DailyCounts, Direction, PhoneMessages, Taking};
use crate::Limits;

/// Largest pairing handshake message. The handshake is one Noise message
/// carrying a small device description.
const MAX_HANDSHAKE_BYTES: usize = 4096;
/// Length of the value a workstation reveals during pairing.
const PAIRING_REVEAL_BYTES: usize = 32;
/// Most entries that are not events (messages, and the word that an event
/// is over) kept for one device. When one more arrives, the oldest is
/// dropped.
const MAX_OTHER_ENTRIES_PER_DEVICE: usize = 512;
/// Most events returned by one `events` request.
pub(crate) const EVENTS_PAGE: usize = 50;
/// Length of the quota period reported in `hello_ack`.
const QUOTA_PERIOD_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Why a request or frame was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub code: ErrorCode,
    pub message: String,
}

impl Refusal {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Refusal { code, message: message.into() }
    }
}

/// Settings the state needs, copied from [`crate::Config`].
#[derive(Clone)]
pub(crate) struct Settings {
    pub pushes_limit: Option<u32>,
    pub features: Vec<String>,
    pub slot_ttl_ms: u64,
    pub blob_ttl_ms: u64,
    pub web_push_key: Option<WebPushKey>,
    pub limits: Limits,
    /// False to behave like a relay from before `decision.ack`,
    /// `message.send`, results, messages of phones and the card: it names
    /// none of these features in `hello_ack`, numbers no decision and
    /// refuses the frames and the messages.
    pub new_frames: bool,
}

struct Connection {
    id: u64,
    tx: mpsc::Sender<RelayFrame>,
    /// When the last frame came on it.
    heard_at_unix_ms: u64,
    /// The devices the last `live_activity.wanted` on it named.
    told_wanted: Vec<String>,
}

/// Whether a workstation has a connection.
enum Line {
    Up(Connection),
    /// Its last connection ended. `since` is when the last frame came on it.
    Down {
        since: u64,
    },
}

impl Line {
    fn connection(&self) -> Option<&Connection> {
        match self {
            Line::Up(connection) => Some(connection),
            Line::Down { .. } => None,
        }
    }

    /// Ends the connection, if there is one. Dropping its sender ends its
    /// task.
    fn end(&mut self) {
        if let Line::Up(connection) = self {
            *self = Line::Down { since: connection.heard_at_unix_ms };
        }
    }

    /// Since when the workstation is away, as the phones are told: the last
    /// moment something came from it. A connection that is silent for
    /// longer than its pings allow counts as ended.
    fn away_since(&self, now: u64) -> Option<u64> {
        match self {
            Line::Down { since } => Some(*since),
            Line::Up(connection) => {
                Some(connection.heard_at_unix_ms).filter(|heard| now >= heard.saturating_add(AWAY_AFTER_MS))
            }
        }
    }
}

/// A frame waiting for a workstation that is not connected.
struct Held {
    frame: RelayFrame,
    expires_at_unix_ms: u64,
}

struct Workstation {
    identity_key: Vec<u8>,
    line: Line,
    held: VecDeque<Held>,
    pushes_used: u32,
    /// The newest state for the card of each device that wants it: what the
    /// last `live_activity.update` said.
    cards: BTreeMap<String, DeviceCardState>,
}

struct Slot {
    workstation_id: String,
    expires_at_unix_ms: u64,
    /// Set once a phone has answered. A slot is answered at most once.
    completed: Option<RelayDevice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Link {
    /// The phone answered this slot and the workstation has not accepted yet.
    Pending {
        slot_id: String,
    },
    Paired,
}

struct Queued {
    event: QueuedEvent,
}

struct Device {
    auth_key: Vec<u8>,
    /// The one workstation this device answered or is paired with. A device
    /// identifier comes from a key that is made for one pairing, so a device
    /// never belongs to two workstations.
    workstation_id: String,
    link: Link,
    queue: VecDeque<Queued>,
    next_seq: u64,
    /// Entries that are not events, oldest first: messages (`message.send`)
    /// and the word that an event is over, with its result if there is
    /// one. Each has a place in the device's counter. One leaves when the
    /// device asks with an `after` at or past it, or when its time is over.
    others: VecDeque<QueuedEvent>,
    push: Option<PushRegistration>,
    /// The `Latch-Timestamp` of the signed request that set `push`. 0 for
    /// the registration of the pairing request, and when there is none. A
    /// request replaces the registration only with a greater timestamp.
    push_set_at_unix_ms: u64,
    /// The value the workstation revealed for this device's pairing
    /// (`pair.reveal`). Handed out with every answer to the events request.
    pairing_reveal: Option<Vec<u8>>,
    /// The newest "session broken" notice the workstation sent for this
    /// device. Handed out with every answer to the events request.
    broken_from_workstation: Option<SessionBrokenNotice>,
    /// The newest notice the device sent, kept while the workstation is not
    /// connected.
    broken_for_workstation: Option<SessionBrokenNotice>,
}

struct EventRecord {
    workstation_id: String,
    device_ids: Vec<String>,
    expires_at_unix_ms: u64,
    /// Decisions the workstation has not acknowledged. They go with the
    /// record, so resolving or expiring the event drops them.
    decisions: Vec<StoredDecision>,
}

/// A decision the relay took from a phone and keeps until the workstation
/// says it is done with it (`decision.ack`).
struct StoredDecision {
    device_id: String,
    ciphertext: Vec<u8>,
    /// The relay's number for the decision: its place in the order in
    /// which decisions and messages of phones were taken, over the whole
    /// relay. `decision.ack` names it.
    seq: u64,
}

struct Blob {
    workstation_id: String,
    size: u64,
    ciphertext_sha256: [u8; 32],
    expires_at_unix_ms: u64,
    data: Option<Vec<u8>>,
}

pub(crate) struct State {
    settings: Settings,
    log: Arc<Log>,
    period_ends_unix_ms: u64,
    next_connection_id: u64,
    /// The next place in the order of arrival, which decisions and messages
    /// of phones share.
    next_arrival: u64,
    workstations: HashMap<String, Workstation>,
    slots: HashMap<String, Slot>,
    devices: HashMap<String, Device>,
    events: HashMap<String, EventRecord>,
    blobs: HashMap<String, Blob>,
    /// The `message_id` of the `message.send` frames the relay took, by
    /// workstation.
    taken_messages: Memory,
    /// The events that are over by an `event.resolved`, by workstation.
    ended_events: Memory,
    /// The decisions that were taken, by device: the event and the hash of
    /// the envelope. The phone's request sent again is answered as the first
    /// time, also when the workstation is done with the decision or the
    /// event is over.
    taken_decisions: Memory,
    phone_messages: PhoneMessages,
    messages_today: DailyCounts,
}

/// The `decision` frame for a stored decision. `numbered` is false for a
/// relay that plays one from before `decision.ack`.
fn decision_frame(event_id: &str, stored: &StoredDecision, numbered: bool) -> RelayFrame {
    RelayFrame::Decision {
        event_id: event_id.to_owned(),
        device_id: stored.device_id.clone(),
        seq: numbered.then_some(stored.seq),
        ciphertext: stored.ciphertext.clone(),
    }
}

fn error(code: ErrorCode, message: &str, reference: &str) -> RelayFrame {
    RelayFrame::Error { code, message: message.to_owned(), reference: Some(reference.to_owned()) }
}

impl Device {
    fn is_paired_with(&self, workstation_id: &str) -> bool {
        self.link == Link::Paired && self.workstation_id == workstation_id
    }
}

impl State {
    pub(crate) fn new(settings: Settings, log: Arc<Log>, now: u64) -> Self {
        State {
            settings,
            log,
            period_ends_unix_ms: now + QUOTA_PERIOD_MS,
            next_connection_id: 1,
            next_arrival: 1,
            workstations: HashMap::new(),
            slots: HashMap::new(),
            devices: HashMap::new(),
            events: HashMap::new(),
            blobs: HashMap::new(),
            taken_messages: Memory::default(),
            ended_events: Memory::default(),
            taken_decisions: Memory::default(),
            phone_messages: PhoneMessages::default(),
            messages_today: DailyCounts::default(),
        }
    }

    /// The names for `hello_ack.features`: what this relay can do, then the
    /// entitlement names it was started with.
    fn features(&self) -> Vec<String> {
        let own: &[&str] = if self.settings.new_frames {
            &[FEATURE_DECISION_ACK, FEATURE_RESULTS, FEATURE_MESSAGES, FEATURE_COMMANDS, FEATURE_LIVE_ACTIVITY]
        } else {
            &[]
        };
        own.iter().map(|name| (*name).to_owned()).chain(self.settings.features.iter().cloned()).collect()
    }

    fn quota(&self, workstation_id: &str) -> Quota {
        Quota {
            pushes_used: self.workstations.get(workstation_id).map(|w| w.pushes_used).unwrap_or(0),
            pushes_limit: self.settings.pushes_limit,
            period_ends_unix_ms: self.period_ends_unix_ms,
        }
    }

    /// Devices paired with a workstation, in identifier order.
    fn paired_devices(&self, workstation_id: &str) -> Vec<RelayDevice> {
        let mut devices: Vec<RelayDevice> = self
            .devices
            .iter()
            .filter(|(_, d)| d.is_paired_with(workstation_id))
            .map(|(id, d)| RelayDevice { device_id: id.clone(), auth_key: d.auth_key.clone() })
            .collect();
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        devices
    }

    /// The devices that want the card of a workstation, in identifier order.
    fn wanted_cards(&self, workstation_id: &str) -> Vec<String> {
        let wants = |d: &Device| {
            d.is_paired_with(workstation_id) && d.push.as_ref().is_some_and(PushRegistration::wants_live_activity)
        };
        let mut ids: Vec<String> = self.devices.iter().filter(|(_, d)| wants(d)).map(|(id, _)| id.clone()).collect();
        ids.sort();
        ids
    }

    /// Called after everything that can change who wants the card. Drops
    /// the states of devices that do not, and tells the workstation when it
    /// was told something else.
    fn wanted_may_have_changed(&mut self, workstation_id: &str) {
        let wanted = self.wanted_cards(workstation_id);
        let tells = self.settings.new_frames;
        let Some(workstation) = self.workstations.get_mut(workstation_id) else { return };
        workstation.cards.retain(|device_id, _| wanted.contains(device_id));
        let Line::Up(connection) = &mut workstation.line else { return };
        if !tells || connection.told_wanted == wanted {
            return;
        }
        let frame = RelayFrame::LiveActivityWanted { device_ids: wanted.clone() };
        match connection.tx.try_send(frame) {
            Ok(()) => connection.told_wanted = wanted,
            // The socket is gone or not reading. The next login tells it.
            Err(_) => workstation.line.end(),
        }
    }

    // ----- expiry -----

    /// Drops everything whose time has passed. Called at the start of every
    /// operation, so nothing expired is ever served.
    fn prune(&mut self, now: u64) {
        let expired: Vec<String> =
            self.events.iter().filter(|(_, e)| now > e.expires_at_unix_ms).map(|(id, _)| id.clone()).collect();
        for event_id in expired {
            self.remove_event(&event_id);
        }
        for device in self.devices.values_mut() {
            device.others.retain(|e| now <= e.expires_at_unix_ms);
        }
        self.taken_messages.prune(now);
        self.ended_events.prune(now);
        self.taken_decisions.prune(now);
        self.phone_messages.prune(now);
        let expired: Vec<String> =
            self.slots.iter().filter(|(_, s)| now > s.expires_at_unix_ms).map(|(id, _)| id.clone()).collect();
        for slot_id in expired {
            self.remove_slot(&slot_id);
        }
        self.blobs.retain(|_, b| now <= b.expires_at_unix_ms);
        for workstation in self.workstations.values_mut() {
            workstation.held.retain(|h| now <= h.expires_at_unix_ms);
            if workstation.line.away_since(now).is_some_and(|since| now >= since.saturating_add(CARD_KEEP_MS)) {
                workstation.cards.clear();
            }
        }
    }

    fn remove_event(&mut self, event_id: &str) -> Option<EventRecord> {
        let record = self.events.remove(event_id)?;
        for device_id in &record.device_ids {
            if let Some(device) = self.devices.get_mut(device_id) {
                device.queue.retain(|q| q.event.event_id != event_id);
            }
        }
        Some(record)
    }

    /// Removes a slot. A device that was only waiting on this slot is
    /// forgotten with it.
    fn remove_slot(&mut self, slot_id: &str) {
        let Some(slot) = self.slots.remove(slot_id) else { return };
        if let Some(device) = slot.completed {
            let waiting_on_this_slot = self
                .devices
                .get(&device.device_id)
                .is_some_and(|d| d.link == Link::Pending { slot_id: slot_id.to_owned() });
            if waiting_on_this_slot {
                self.forget_device(&device.device_id);
            }
        }
    }

    /// Forgets a device, with its queue and push registration.
    fn forget_device(&mut self, device_id: &str) {
        let Some(device) = self.devices.remove(device_id) else { return };
        for record in self.events.values_mut() {
            record.device_ids.retain(|id| id != device_id);
            // A decision of a device that is gone is not delivered again.
            record.decisions.retain(|d| d.device_id != device_id);
        }
        self.phone_messages.forget_device(device_id);
        self.messages_today.forget_device(device_id);
        self.wanted_may_have_changed(&device.workstation_id);
        self.log.line(format!("device {device_id}: forgotten, push registration dropped"));
    }

    // ----- workstation connection -----

    /// Registers an authenticated connection. The caller has already verified
    /// the hello signature against `identity_key`.
    ///
    /// Returns the connection number and the frames to send first:
    /// `hello_ack`, then every decision and every message of a phone that it
    /// has not acknowledged, in the order they arrived, then anything held
    /// while the workstation was away, and at last who wants the card.
    pub(crate) fn hello(
        &mut self,
        now: u64,
        workstation_id: &str,
        identity_key: &[u8],
        tx: mpsc::Sender<RelayFrame>,
    ) -> Result<(u64, Vec<RelayFrame>), Refusal> {
        self.prune(now);
        if !is_valid_id(workstation_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "workstation_id is not a valid identifier"));
        }
        match self.workstations.get(workstation_id) {
            Some(known) if known.identity_key != identity_key => {
                return Err(Refusal::new(
                    ErrorCode::Unauthorized,
                    "this workstation_id is registered with a different identity key",
                ));
            }
            Some(_) => {}
            None => {
                if self.workstations.len() >= self.settings.limits.max_workstations {
                    return Err(Refusal::new(ErrorCode::RateLimited, "too many workstations are registered"));
                }
                self.workstations.insert(
                    workstation_id.to_owned(),
                    Workstation {
                        identity_key: identity_key.to_vec(),
                        line: Line::Down { since: now },
                        held: VecDeque::new(),
                        pushes_used: 0,
                        cards: BTreeMap::new(),
                    },
                );
                self.log.line(format!("workstation {workstation_id}: registered on first use"));
            }
        }
        let connection_id = self.next_connection_id;
        self.next_connection_id += 1;
        // Everything that was not acknowledged goes out again, whether or
        // not an earlier connection was handed it: a frame written to a
        // socket that broke may never have arrived.
        let numbered = self.settings.new_frames;
        let mut unacknowledged: Vec<(u64, RelayFrame)> = self
            .events
            .iter()
            .filter(|(_, record)| record.workstation_id == workstation_id)
            .flat_map(|(event_id, record)| {
                record.decisions.iter().map(move |stored| (stored.seq, decision_frame(event_id, stored, numbered)))
            })
            .collect();
        unacknowledged.extend(self.phone_messages.waiting_for(workstation_id));
        unacknowledged.sort_by_key(|(seq, _)| *seq);
        let backlog = unacknowledged.len();
        let ack = RelayFrame::HelloAck {
            account_id: format!("dev_{workstation_id}"),
            tier: "dev".to_owned(),
            quota: self.quota(workstation_id),
            features: self.features(),
            server_time_unix_ms: now,
            devices: self.paired_devices(workstation_id),
            backlog: if numbered { u32::try_from(backlog).unwrap_or(u32::MAX) } else { 0 },
        };
        let wanted = self.wanted_cards(workstation_id);
        let workstation = self.workstations.get_mut(workstation_id).expect("inserted above");
        if workstation.line.connection().is_some() {
            self.log.line(format!("workstation {workstation_id}: a new connection replaces the old one"));
        }
        // Dropping the old sender ends the old connection's task.
        workstation.line =
            Line::Up(Connection { id: connection_id, tx, heard_at_unix_ms: now, told_wanted: wanted.clone() });
        // The stored decisions and messages come right after `hello_ack`, in
        // the order the relay took them: `backlog` counts them.
        let mut frames = vec![ack];
        frames.extend(unacknowledged.into_iter().map(|(_, frame)| frame));
        frames.extend(workstation.held.drain(..).map(|h| h.frame));
        // Notices that devices sent while the workstation was away.
        let mut waiting: Vec<(&String, &mut Device)> =
            self.devices.iter_mut().filter(|(_, d)| d.workstation_id == workstation_id).collect();
        waiting.sort_by(|a, b| a.0.cmp(b.0));
        for (device_id, device) in waiting {
            if let Some(notice) = device.broken_for_workstation.take() {
                frames.push(RelayFrame::SessionBroken { device_id: device_id.clone(), notice });
            }
        }
        if numbered {
            frames.push(RelayFrame::LiveActivityWanted { device_ids: wanted });
        }
        self.log.line(format!(
            "workstation {workstation_id}: connected, {} held frame(s) and {backlog} unacknowledged decision(s) and \
             message(s) delivered",
            frames.len() - 1 - backlog
        ));
        Ok((connection_id, frames))
    }

    /// Forgets a connection, unless a newer one already replaced it.
    pub(crate) fn disconnect(&mut self, workstation_id: &str, connection_id: u64) {
        if let Some(workstation) = self.workstations.get_mut(workstation_id) {
            if workstation.line.connection().is_some_and(|c| c.id == connection_id) {
                workstation.line.end();
                self.log.line(format!("workstation {workstation_id}: disconnected"));
            }
        }
    }

    /// Sends a frame to a workstation's socket, or holds it until the
    /// workstation reconnects. The hold queue is bounded.
    fn forward(&mut self, workstation_id: &str, frame: RelayFrame, expires_at_unix_ms: u64) -> Result<(), Refusal> {
        let max_held = self.settings.limits.max_held_frames;
        let Some(workstation) = self.workstations.get_mut(workstation_id) else {
            return Err(Refusal::new(ErrorCode::NotFound, "unknown workstation"));
        };
        let mut frame = frame;
        if let Some(connection) = workstation.line.connection() {
            match connection.tx.try_send(frame) {
                Ok(()) => return Ok(()),
                // The socket is gone or not reading. Treat it as disconnected.
                Err(mpsc::error::TrySendError::Full(f)) | Err(mpsc::error::TrySendError::Closed(f)) => {
                    workstation.line.end();
                    frame = f;
                }
            }
        }
        if workstation.held.len() >= max_held {
            return Err(Refusal::new(
                ErrorCode::RateLimited,
                "the workstation is offline and too much is already waiting for it",
            ));
        }
        workstation.held.push_back(Held { frame, expires_at_unix_ms });
        Ok(())
    }

    /// Handles one frame from an authenticated workstation and returns the
    /// frames to answer with. `upload_base` is the URL prefix for blob
    /// uploads, such as `http://127.0.0.1:8787`.
    pub(crate) fn handle_frame(
        &mut self,
        now: u64,
        workstation_id: &str,
        frame: WorkstationFrame,
        upload_base: &str,
    ) -> Vec<RelayFrame> {
        if let Some(Line::Up(connection)) = self.workstations.get_mut(workstation_id).map(|w| &mut w.line) {
            connection.heard_at_unix_ms = now;
        }
        self.prune(now);
        // A relay from before these frames answers `bad_request` to a frame
        // it does not know, and to a member it does not know how to carry.
        let new = match &frame {
            WorkstationFrame::DecisionAck { .. } => Some("decision.ack"),
            WorkstationFrame::MessageSend { .. } => Some("message.send"),
            WorkstationFrame::MessageAck { .. } => Some("message.ack"),
            WorkstationFrame::LiveActivityUpdate { .. } => Some("live_activity.update"),
            WorkstationFrame::EventResolved { deliveries, .. } if !deliveries.is_empty() => {
                Some("event.resolved with deliveries")
            }
            _ => None,
        };
        if let Some(name) = new.filter(|_| !self.settings.new_frames) {
            self.log
                .line(format!("workstation {workstation_id}: refused {name}, which this relay was told not to know"));
            return vec![RelayFrame::Error {
                code: ErrorCode::BadRequest,
                message: format!("this relay does not know {name}"),
                reference: None,
            }];
        }
        match frame {
            WorkstationFrame::Hello { .. } => {
                vec![RelayFrame::Error {
                    code: ErrorCode::BadRequest,
                    message: "this connection is already authenticated".to_owned(),
                    reference: None,
                }]
            }
            WorkstationFrame::Ping { t } => vec![RelayFrame::Pong { t }],
            WorkstationFrame::PairInit { request_id } => self.pair_init(now, workstation_id, request_id),
            WorkstationFrame::PairAccept { slot_id, device } => self.pair_accept(workstation_id, &slot_id, &device),
            WorkstationFrame::PairReveal { slot_id, value } => self.pair_reveal(workstation_id, &slot_id, value),
            WorkstationFrame::PairReject { slot_id } => {
                if self.slots.get(&slot_id).is_some_and(|s| s.workstation_id == workstation_id) {
                    self.remove_slot(&slot_id);
                    self.log.line(format!("slot {slot_id}: rejected by workstation {workstation_id}"));
                }
                Vec::new()
            }
            WorkstationFrame::EventSend { event_id, kind, urgency, expires_at_unix_ms, deliveries } => {
                match self.event_send(now, workstation_id, &event_id, kind, expires_at_unix_ms, deliveries) {
                    Ok(pushed) => {
                        for (device_id, bytes, service) in pushed {
                            self.log.line(format!(
                                "would push to {device_id} via {service}: event {event_id} kind={kind:?} \
                                 urgency={urgency:?} ciphertext={bytes} bytes"
                            ));
                        }
                        vec![RelayFrame::EventAccepted { event_id, quota: self.quota(workstation_id) }]
                    }
                    Err(refusal) => vec![error(refusal.code, &refusal.message, &event_id)],
                }
            }
            WorkstationFrame::EventResolved { event_id, deliveries } => {
                match self.event_resolved(now, workstation_id, &event_id, deliveries) {
                    Ok(()) => Vec::new(),
                    Err(refusal) => vec![error(refusal.code, &refusal.message, &event_id)],
                }
            }
            WorkstationFrame::MessageSend { message_id, device_id, expires_at_unix_ms, alert, ciphertext } => {
                let message = QueuedEvent {
                    seq: 0,
                    entry: EntryType::Message,
                    event_id: String::new(),
                    message_id: Some(message_id.clone()),
                    kind: if alert { DeliveryKind::Alert } else { DeliveryKind::Background },
                    expires_at_unix_ms,
                    ciphertext,
                };
                match self.message_send(now, workstation_id, &device_id, message) {
                    Ok(()) => vec![RelayFrame::MessageAccepted { message_id }],
                    Err(refusal) => vec![error(refusal.code, &refusal.message, &message_id)],
                }
            }
            WorkstationFrame::LiveActivityUpdate { needed, states } => {
                self.live_activity_update(workstation_id, needed, states)
            }
            WorkstationFrame::DecisionAck { seq } => {
                self.decision_ack(workstation_id, seq);
                Vec::new()
            }
            WorkstationFrame::MessageAck { device_id, message_id } => {
                if self.phone_messages.acknowledge(workstation_id, &device_id, &message_id) {
                    self.log.line(format!("message {message_id} from device {device_id}: acknowledged"));
                }
                Vec::new()
            }
            WorkstationFrame::BlobRequest { request_id, size, ciphertext_sha256 } => {
                self.blob_request(now, workstation_id, request_id, size, ciphertext_sha256, upload_base)
            }
            WorkstationFrame::DeviceRevoke { device_id } => {
                if self.devices.get(&device_id).is_some_and(|d| d.workstation_id == workstation_id) {
                    self.forget_device(&device_id);
                    self.log.line(format!("device {device_id}: revoked by workstation {workstation_id}"));
                }
                // Answered even when the device was not known: the state the
                // workstation asked for holds either way.
                vec![RelayFrame::DeviceRevoked { device_id }]
            }
            WorkstationFrame::SessionBrokenSend { device_id, notice } => {
                self.session_broken_from_workstation(workstation_id, &device_id, notice)
            }
            // A frame of a type this relay does not know changes nothing.
            // The sender is told, and the connection stays.
            WorkstationFrame::Unknown(frame) => {
                let name: String = frame.type_name().chars().take(64).collect();
                self.log.line(format!("workstation {workstation_id}: ignored a frame of unknown type {name:?}"));
                vec![RelayFrame::Error {
                    code: ErrorCode::BadRequest,
                    message: "this relay does not know this frame type".to_owned(),
                    reference: None,
                }]
            }
        }
    }

    // ----- pairing -----

    fn pair_init(&mut self, now: u64, workstation_id: &str, request_id: String) -> Vec<RelayFrame> {
        let open = self.slots.values().filter(|s| s.workstation_id == workstation_id).count();
        if open >= self.settings.limits.max_open_slots {
            return vec![error(ErrorCode::RateLimited, "too many pairing slots are open", &request_id)];
        }
        let slot_id = new_id(SLOT_PREFIX);
        let expires_at_unix_ms = now + self.settings.slot_ttl_ms;
        self.slots.insert(
            slot_id.clone(),
            Slot { workstation_id: workstation_id.to_owned(), expires_at_unix_ms, completed: None },
        );
        self.log.line(format!("slot {slot_id}: opened for workstation {workstation_id}"));
        vec![RelayFrame::PairSlot { request_id, slot_id, expires_at_unix_ms }]
    }

    /// A phone answers a slot. Unsigned: the slot identifier is the
    /// capability.
    pub(crate) fn pair_complete(
        &mut self,
        now: u64,
        slot_id: &str,
        request: PairCompleteRequest,
    ) -> Result<(), Refusal> {
        self.prune(now);
        let Some(slot) = self.slots.get(slot_id) else {
            return Err(Refusal::new(ErrorCode::NotFound, "unknown or expired pairing slot"));
        };
        if slot.completed.is_some() {
            return Err(Refusal::new(ErrorCode::Expired, "this pairing slot was already used"));
        }
        let workstation_id = slot.workstation_id.clone();
        let device = request.device;
        if !is_valid_id(&device.device_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "device_id is not a valid identifier"));
        }
        if device.auth_key.len() != 32 {
            return Err(Refusal::new(ErrorCode::BadRequest, "auth_key must be 32 bytes"));
        }
        // A device identifier is the one its key gives. A chosen one, or the
        // identifier of another key, is refused before anything is stored.
        if !device_id_matches_key(&device.device_id, &device.auth_key) {
            return Err(Refusal::new(ErrorCode::BadRequest, "device_id is not the identifier of auth_key"));
        }
        if request.handshake.is_empty() || request.handshake.len() > MAX_HANDSHAKE_BYTES {
            return Err(Refusal::new(ErrorCode::BadRequest, "handshake is empty or too long"));
        }
        // The slot stays open: the web app reads the key again and answers
        // once more.
        if request.push.as_ref().is_some_and(|push| !self.fits_web_push_key(push)) {
            return Err(Refusal::new(ErrorCode::BadRequest, "the push subscription was made for another key"));
        }
        // An identifier belongs to one pairing: a phone makes a new key,
        // and so a new identifier, each time it pairs. The entry of a device
        // that is known is never touched from here, so its key, its queue
        // and its push registration cannot be replaced by a second answer.
        if self.devices.contains_key(&device.device_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "this device_id is already registered"));
        }
        if self.devices.len() >= self.settings.limits.max_devices {
            return Err(Refusal::new(ErrorCode::RateLimited, "too many devices are registered"));
        }
        // The workstation now has as long again to accept or reject.
        let accept_by = now + self.settings.slot_ttl_ms;
        self.forward(
            &workstation_id,
            RelayFrame::PairCompleted {
                slot_id: slot_id.to_owned(),
                device: device.clone(),
                handshake: request.handshake,
            },
            accept_by,
        )?;
        if let Some(push) = &request.push {
            self.log.line(describe_push(&device.device_id, push));
        }
        self.devices.insert(
            device.device_id.clone(),
            Device {
                auth_key: device.auth_key.clone(),
                workstation_id: workstation_id.clone(),
                link: Link::Pending { slot_id: slot_id.to_owned() },
                queue: VecDeque::new(),
                next_seq: 1,
                others: VecDeque::new(),
                push: request.push,
                push_set_at_unix_ms: 0,
                pairing_reveal: None,
                broken_from_workstation: None,
                broken_for_workstation: None,
            },
        );
        self.log.line(format!(
            "slot {slot_id}: answered by device {}, waiting for workstation {workstation_id}",
            device.device_id
        ));
        let slot = self.slots.get_mut(slot_id).expect("looked up above");
        slot.completed = Some(device);
        slot.expires_at_unix_ms = accept_by;
        Ok(())
    }

    /// Keeps the value the workstation revealed, for the phone that
    /// answered the slot. The relay does not know the commitment and checks
    /// nothing about the value but its length: the phone does that.
    fn pair_reveal(&mut self, workstation_id: &str, slot_id: &str, value: Vec<u8>) -> Vec<RelayFrame> {
        let Some(slot) = self.slots.get(slot_id).filter(|s| s.workstation_id == workstation_id) else {
            return vec![error(ErrorCode::NotFound, "unknown or expired pairing slot", slot_id)];
        };
        let Some(answered) = &slot.completed else {
            return vec![error(ErrorCode::BadRequest, "no phone has answered this slot", slot_id)];
        };
        if value.len() != PAIRING_REVEAL_BYTES {
            return vec![error(ErrorCode::BadRequest, "the revealed value must be 32 bytes", slot_id)];
        }
        let Some(device) = self.devices.get_mut(&answered.device_id).filter(|d| d.workstation_id == workstation_id)
        else {
            return vec![error(ErrorCode::NotFound, "unknown or expired pairing slot", slot_id)];
        };
        match &device.pairing_reveal {
            // Sent again, for example after a reconnect: nothing changes.
            Some(known) if *known == value => {}
            // A value is revealed once. A second, different one is refused
            // and the first one stays.
            Some(_) => return vec![error(ErrorCode::BadRequest, "another value was already revealed", slot_id)],
            None => {
                device.pairing_reveal = Some(value);
                self.log.line(format!("slot {slot_id}: workstation {workstation_id} revealed its pairing value"));
            }
        }
        Vec::new()
    }

    fn pair_accept(&mut self, workstation_id: &str, slot_id: &str, device: &RelayDevice) -> Vec<RelayFrame> {
        let Some(slot) = self.slots.get(slot_id).filter(|s| s.workstation_id == workstation_id) else {
            return vec![error(ErrorCode::NotFound, "unknown or expired pairing slot", slot_id)];
        };
        match &slot.completed {
            None => return vec![error(ErrorCode::BadRequest, "no phone has answered this slot", slot_id)],
            Some(answered) if answered != device => {
                return vec![error(
                    ErrorCode::BadRequest,
                    "the device is not the one that answered this slot",
                    slot_id,
                )];
            }
            Some(_) => {}
        }
        if !device_id_matches_key(&device.device_id, &device.auth_key) {
            return vec![error(ErrorCode::BadRequest, "device_id is not the identifier of auth_key", slot_id)];
        }
        self.slots.remove(slot_id);
        if let Some(entry) = self.devices.get_mut(&device.device_id).filter(|d| d.workstation_id == workstation_id) {
            entry.link = Link::Paired;
        }
        self.log.line(format!("device {}: paired with workstation {workstation_id}", device.device_id));
        self.wanted_may_have_changed(workstation_id);
        Vec::new()
    }

    // ----- the card -----

    /// The newest state of a device's workstation, as the device gets it.
    fn card_entry(&self, now: u64, device_id: &str) -> Option<CardEntry> {
        let workstation = self.workstations.get(&self.devices.get(device_id)?.workstation_id)?;
        let state = workstation.cards.get(device_id)?.full.clone();
        Some(CardEntry { state, away_since_unix_ms: workstation.line.away_since(now) })
    }

    /// Takes the newest states for the card. The frame is the whole truth:
    /// what it does not name is dropped. A state for a device that does not
    /// want the card, or not any more, is left out without a word: the
    /// workstation may not have read yet that this changed.
    fn live_activity_update(
        &mut self,
        workstation_id: &str,
        needed: bool,
        states: Vec<DeviceCardState>,
    ) -> Vec<RelayFrame> {
        if let Err(problem) = validate_card_update(needed, &states) {
            return vec![RelayFrame::Error {
                code: ErrorCode::BadRequest,
                message: problem.to_string(),
                reference: None,
            }];
        }
        let wanted = self.wanted_cards(workstation_id);
        let Some(workstation) = self.workstations.get_mut(workstation_id) else { return Vec::new() };
        workstation.cards = states
            .into_iter()
            .filter(|state| wanted.contains(&state.device_id))
            .map(|state| (state.device_id.clone(), state))
            .collect();
        self.log.line(format!(
            "workstation {workstation_id}: card needed={needed}, would update it on {} of {} device(s) that want it",
            workstation.cards.len(),
            wanted.len()
        ));
        Vec::new()
    }

    // ----- events -----

    /// Queues an event. Returns, for each delivery, the device, the
    /// ciphertext length and the push service that would be used.
    fn event_send(
        &mut self,
        now: u64,
        workstation_id: &str,
        event_id: &str,
        kind: DeliveryKind,
        expires_at_unix_ms: u64,
        deliveries: Vec<Delivery>,
    ) -> Result<Vec<(String, usize, String)>, Refusal> {
        let limits = &self.settings.limits;
        if !is_valid_id(event_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "event_id is not a valid identifier"));
        }
        if let Some(known) = self.events.get(event_id) {
            if known.workstation_id != workstation_id {
                return Err(Refusal::new(ErrorCode::BadRequest, "event_id is already in use"));
            }
            // A repeat of an event the relay already took: accepted again,
            // queued and counted once.
            return Ok(Vec::new());
        }
        if self.ended_events.holds(workstation_id, event_id) {
            // The event is over. The workstation did not see that its frame
            // was taken: it is told so now, and no phone is alerted again.
            return Ok(Vec::new());
        }
        if now > expires_at_unix_ms {
            return Err(Refusal::new(ErrorCode::Expired, "the event has already expired"));
        }
        if deliveries.is_empty() || deliveries.len() > limits.max_deliveries_per_event {
            return Err(Refusal::new(ErrorCode::BadRequest, "an event needs between 1 and 16 deliveries"));
        }
        for (index, delivery) in deliveries.iter().enumerate() {
            if deliveries[..index].iter().any(|d| d.device_id == delivery.device_id) {
                return Err(Refusal::new(ErrorCode::BadRequest, "a device is named twice"));
            }
            if delivery.ciphertext.is_empty() {
                return Err(Refusal::new(ErrorCode::BadRequest, "a ciphertext is empty"));
            }
            if delivery.ciphertext.len() > limits.max_ciphertext_bytes {
                return Err(Refusal::new(ErrorCode::TooLarge, "a ciphertext is too large"));
            }
            let device = self
                .devices
                .get(&delivery.device_id)
                .filter(|d| d.is_paired_with(workstation_id))
                .ok_or_else(|| Refusal::new(ErrorCode::NotFound, "a device is not paired with this workstation"))?;
            if device.queue.len() >= limits.max_queue_per_device {
                return Err(Refusal::new(ErrorCode::RateLimited, "a device's queue is full"));
            }
        }
        let pushes = deliveries.len() as u32;
        let used = self.workstations.get(workstation_id).map(|w| w.pushes_used).unwrap_or(0);
        if self.settings.pushes_limit.is_some_and(|limit| used.saturating_add(pushes) > limit) {
            return Err(Refusal::new(ErrorCode::QuotaExceeded, "the push quota for this period is used up"));
        }

        let mut pushed = Vec::with_capacity(deliveries.len());
        let mut device_ids = Vec::with_capacity(deliveries.len());
        for delivery in deliveries {
            let device = self.devices.get_mut(&delivery.device_id).expect("checked above");
            let seq = device.next_seq;
            device.next_seq += 1;
            let service = match device.push.as_ref().map(PushRegistration::service) {
                Some(latch_proto::phone::PushService::Apns) => "apns",
                Some(latch_proto::phone::PushService::Fcm) => "fcm",
                Some(latch_proto::phone::PushService::WebPush) if kind == DeliveryKind::Alert => "web_push",
                Some(latch_proto::phone::PushService::WebPush) => "no push service (a browser is sent alerts only)",
                Some(latch_proto::phone::PushService::None) | None => "no push service (the device polls)",
            };
            pushed.push((delivery.device_id.clone(), delivery.ciphertext.len(), service.to_owned()));
            device.queue.push_back(Queued {
                event: QueuedEvent {
                    seq,
                    entry: EntryType::Event,
                    message_id: None,
                    event_id: event_id.to_owned(),
                    kind,
                    expires_at_unix_ms,
                    ciphertext: delivery.ciphertext,
                },
            });
            device_ids.push(delivery.device_id);
        }
        self.events.insert(
            event_id.to_owned(),
            EventRecord {
                workstation_id: workstation_id.to_owned(),
                device_ids,
                expires_at_unix_ms,
                decisions: Vec::new(),
            },
        );
        if let Some(workstation) = self.workstations.get_mut(workstation_id) {
            workstation.pushes_used = used.saturating_add(pushes);
        }
        Ok(pushed)
    }

    /// Checks one envelope a workstation sends for a device.
    fn check_ciphertext(&self, ciphertext: &[u8]) -> Result<(), Refusal> {
        if ciphertext.is_empty() {
            return Err(Refusal::new(ErrorCode::BadRequest, "a ciphertext is empty"));
        }
        if ciphertext.len() > self.settings.limits.max_ciphertext_bytes {
            return Err(Refusal::new(ErrorCode::TooLarge, "a ciphertext is too large"));
        }
        Ok(())
    }

    /// Stores an entry that is not an event for a device, at the next
    /// place in the device's counter. It counts against no quota.
    fn store_other(&mut self, device_id: &str, mut entry: QueuedEvent) {
        let Some(device) = self.devices.get_mut(device_id) else { return };
        if device.others.len() >= MAX_OTHER_ENTRIES_PER_DEVICE {
            device.others.pop_front();
        }
        entry.seq = device.next_seq;
        device.next_seq += 1;
        device.others.push_back(entry);
    }

    /// Clears an event on every device it went to and leaves, for each of
    /// them, the word that the event is over; a device named in
    /// `deliveries` gets its result with it.
    ///
    /// An event of another workstation is ignored. For an event the relay
    /// does not hold (it expired, or was never sent) there is nothing to
    /// clear, and the deliveries are stored all the same, however long ago
    /// the event expired: a device that has the event is still told how it
    /// ended. A delivery for a device that is not paired with this
    /// workstation is left out; the rest is done. The same frame again
    /// stores no delivery a second time.
    fn event_resolved(
        &mut self,
        now: u64,
        workstation_id: &str,
        event_id: &str,
        deliveries: Vec<Delivery>,
    ) -> Result<(), Refusal> {
        if !is_valid_id(event_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "event_id is not a valid identifier"));
        }
        if deliveries.len() > self.settings.limits.max_deliveries_per_event {
            return Err(Refusal::new(ErrorCode::BadRequest, "too many deliveries"));
        }
        for (index, delivery) in deliveries.iter().enumerate() {
            if deliveries[..index].iter().any(|d| d.device_id == delivery.device_id) {
                return Err(Refusal::new(ErrorCode::BadRequest, "a device is named twice"));
            }
            self.check_ciphertext(&delivery.ciphertext)?;
        }
        if self.events.get(event_id).is_some_and(|e| e.workstation_id != workstation_id) {
            return Ok(());
        }
        // The frame again: an event the relay holds is still cleared (it
        // may have been taken after the first copy), and the deliveries,
        // which were stored then, are not stored a second time.
        let mut deliveries = if self.ended_events.holds(workstation_id, event_id) { Vec::new() } else { deliveries };
        // Removing the record drops the event's stored decisions with it:
        // `event.resolved` acknowledges them all.
        let record = self.remove_event(event_id);
        let forget_at = remember_until(now, record.as_ref().map(|record| record.expires_at_unix_ms));
        let mut told: Vec<String> = record.map(|record| record.device_ids).unwrap_or_default();
        for delivery in &deliveries {
            if !told.contains(&delivery.device_id) {
                told.push(delivery.device_id.clone());
            }
        }
        for device_id in told {
            if !self.devices.get(&device_id).is_some_and(|d| d.is_paired_with(workstation_id)) {
                continue;
            }
            let result = deliveries.iter().position(|d| d.device_id == device_id).map(|at| deliveries.swap_remove(at));
            let bytes = result.as_ref().map_or(0, |d| d.ciphertext.len());
            self.store_other(
                &device_id,
                QueuedEvent {
                    seq: 0,
                    entry: EntryType::Resolved,
                    event_id: event_id.to_owned(),
                    message_id: None,
                    kind: DeliveryKind::Background,
                    expires_at_unix_ms: now + RESULT_LIFETIME_MS,
                    ciphertext: result.map(|d| d.ciphertext).unwrap_or_default(),
                },
            );
            let push = self.devices.get(&device_id).and_then(|device| device.push.as_ref());
            let silent = match push {
                Some(PushRegistration::WebPush { .. }) => "no silent push for a browser:",
                _ => "would send a background push to",
            };
            self.log.line(format!("{silent} {device_id}: event {event_id} resolved, a result of {bytes} bytes"));
        }
        self.ended_events.remember(workstation_id, event_id.to_owned(), forget_at);
        Ok(())
    }

    /// Takes a message that is not an event for one device of this
    /// workstation. A `message_id` the relay already took is accepted again
    /// and stored once.
    fn message_send(
        &mut self,
        now: u64,
        workstation_id: &str,
        device_id: &str,
        message: QueuedEvent,
    ) -> Result<(), Refusal> {
        let message_id = message.message_id.clone().unwrap_or_default();
        if !is_valid_id(&message_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "message_id is not a valid identifier"));
        }
        self.check_ciphertext(&message.ciphertext)?;
        if message.expires_at_unix_ms > now.saturating_add(MAX_MESSAGE_LIFETIME_MS) {
            return Err(Refusal::new(ErrorCode::BadRequest, "expires_at_unix_ms is more than a day ahead"));
        }
        if self.taken_messages.holds(workstation_id, &message_id) {
            return Ok(());
        }
        if message.expires_at_unix_ms <= now {
            return Err(Refusal::new(ErrorCode::Expired, "the message has expired"));
        }
        if !self.devices.get(device_id).is_some_and(|d| d.is_paired_with(workstation_id)) {
            return Err(Refusal::new(ErrorCode::NotFound, "the device is not paired with this workstation"));
        }
        let limit = self.settings.limits.max_messages_per_day;
        if !self.messages_today.take(now, device_id, Direction::ToPhone, limit) {
            return Err(Refusal::new(ErrorCode::RateLimited, "this device has been sent its messages for today"));
        }
        let (bytes, alert, expires) =
            (message.ciphertext.len(), message.kind == DeliveryKind::Alert, message.expires_at_unix_ms);
        self.store_other(device_id, message);
        self.log.line(format!(
            "message {message_id} for device {device_id}: stored, {bytes} bytes, counted against no quota; {}",
            if alert { "would send an alert push" } else { "no push" }
        ));
        // Remembered for as long as the message could have lived, so that
        // the frame sent again is never stored a second time.
        self.taken_messages.remember(workstation_id, message_id, expires);
        Ok(())
    }

    // ----- "session broken" notices -----

    /// Checks what a relay can check about a notice: that it names this
    /// pairing and this sender, and that the sender's key signed it. The
    /// receiver of the notice makes these checks again, and one more that
    /// only it can make (the session identifier).
    fn check_notice(
        notice: &SessionBrokenNotice,
        workstation_id: &str,
        device_id: &str,
        sender: NoticeSender,
        key: &[u8],
    ) -> Result<(), Refusal> {
        let bad = |message: &str| Refusal::new(ErrorCode::BadRequest, message);
        if notice.workstation_id != workstation_id || notice.device_id != device_id {
            return Err(bad("the notice names another workstation or device"));
        }
        if notice.sender != sender {
            return Err(bad("the notice names another sender"));
        }
        crate::auth::verify(key, &notice.signing_input(), &notice.signature)
            .map_err(|_| bad("the notice is not signed by its sender"))
    }

    fn session_broken_from_workstation(
        &mut self,
        workstation_id: &str,
        device_id: &str,
        notice: SessionBrokenNotice,
    ) -> Vec<RelayFrame> {
        if !self.devices.get(device_id).is_some_and(|d| d.is_paired_with(workstation_id)) {
            return vec![error(ErrorCode::NotFound, "no such device is paired with this workstation", device_id)];
        }
        let identity_key = self.workstations.get(workstation_id).map(|w| w.identity_key.clone()).unwrap_or_default();
        if let Err(refusal) =
            Self::check_notice(&notice, workstation_id, device_id, NoticeSender::Workstation, &identity_key)
        {
            return vec![error(refusal.code, &refusal.message, device_id)];
        }
        if let Some(device) = self.devices.get_mut(device_id) {
            device.broken_from_workstation = Some(notice);
        }
        self.log.line(format!("device {device_id}: workstation {workstation_id} says its session is broken"));
        Vec::new()
    }

    /// Passes a device's notice to its workstation: at once when the
    /// workstation is connected, otherwise at its next login. Only the
    /// newest notice of a device is kept.
    pub(crate) fn session_broken_from_device(
        &mut self,
        now: u64,
        device_id: &str,
        notice: SessionBrokenNotice,
    ) -> Result<(), Refusal> {
        self.prune(now);
        let device = self.device_mut(device_id)?;
        if device.link != Link::Paired {
            return Err(Refusal::new(ErrorCode::NotFound, "the device is not paired"));
        }
        let workstation_id = device.workstation_id.clone();
        Self::check_notice(&notice, &workstation_id, device_id, NoticeSender::Phone, &device.auth_key)?;
        let frame = RelayFrame::SessionBroken { device_id: device_id.to_owned(), notice: notice.clone() };
        let sent = self
            .workstations
            .get(&workstation_id)
            .and_then(|w| w.line.connection())
            .is_some_and(|connection| connection.tx.try_send(frame).is_ok());
        if !sent {
            self.device_mut(device_id)?.broken_for_workstation = Some(notice);
        }
        self.log.line(format!(
            "device {device_id}: says its session is broken; {}",
            if sent { "passed on" } else { "kept for the workstation" }
        ));
        Ok(())
    }

    // ----- phone requests -----

    /// The key that must have signed a request from this device.
    pub(crate) fn device_auth_key(&mut self, now: u64, device_id: &str) -> Option<Vec<u8>> {
        self.prune(now);
        self.devices.get(device_id).map(|d| d.auth_key.clone())
    }

    fn device_mut(&mut self, device_id: &str) -> Result<&mut Device, Refusal> {
        self.devices.get_mut(device_id).ok_or_else(|| Refusal::new(ErrorCode::Unauthorized, "unknown device"))
    }

    /// The relay's Web Push key, for `GET /v1/push/web-key`.
    pub(crate) fn web_push_key(&self) -> Result<WebPushKey, Refusal> {
        let none = || Refusal::new(ErrorCode::NotFound, "this relay sends no pushes to browsers");
        self.settings.web_push_key.clone().ok_or_else(none)
    }

    fn fits_web_push_key(&self, push: &PushRegistration) -> bool {
        push.fits_web_push_key(self.settings.web_push_key.as_ref().map(|key| key.key_id.as_str()))
    }

    /// Takes a push registration from a signed request. `timestamp` is the
    /// request's `Latch-Timestamp`, after its signature was verified.
    ///
    /// The registration replaces the one held only when the request is
    /// newer, so a request that arrives late cannot put an old registration
    /// back. The rule is `latch_proto::phone::push_registration_order`. One
    /// that is refused changes nothing: neither the registration nor the
    /// timestamp the next request is compared with.
    pub(crate) fn set_push(
        &mut self,
        now: u64,
        device_id: &str,
        timestamp: u64,
        push: PushRegistration,
    ) -> Result<(), Refusal> {
        self.prune(now);
        let fits_key = self.fits_web_push_key(&push);
        let device = self.device_mut(device_id)?;
        if !fits_key {
            return Err(Refusal::new(ErrorCode::NotFound, "the push subscription was made for another key"));
        }
        let workstation_id = device.workstation_id.clone();
        match push_registration_order(device.push_set_at_unix_ms, device.push.as_ref(), timestamp, &push) {
            PushRegistrationOrder::Newer => {
                let line = describe_push(device_id, &push);
                device.push = Some(push);
                device.push_set_at_unix_ms = timestamp;
                self.log.line(line);
                self.wanted_may_have_changed(&workstation_id);
                Ok(())
            }
            PushRegistrationOrder::Same => Ok(()),
            PushRegistrationOrder::Stale => {
                self.log.line(format!("device {device_id}: an older push registration was not taken"));
                Err(Refusal::new(ErrorCode::Expired, "the relay holds a push registration from a later request"))
            }
        }
    }

    pub(crate) fn device_events(
        &mut self,
        now: u64,
        device_id: &str,
        after: u64,
    ) -> Result<DeviceEventsResponse, Refusal> {
        self.prune(now);
        let live_activity = self.card_entry(now, device_id);
        let device = self.device_mut(device_id)?;
        // `after` is the highest place the phone has handled. An entry that
        // is not an event, at or before it, has been fetched: it is not
        // kept any longer.
        device.others.retain(|e| e.seq > after);
        // One page holds the entries with the lowest places, of every type
        // together, so the highest place in an answer is always safe to use
        // as the next `after`.
        let mut events: Vec<QueuedEvent> = device
            .queue
            .iter()
            .map(|q| &q.event)
            .chain(device.others.iter())
            .filter(|e| e.seq > after)
            .cloned()
            .collect();
        events.sort_unstable_by_key(|e| e.seq);
        let more = events.len() > EVENTS_PAGE;
        events.truncate(EVENTS_PAGE);
        Ok(DeviceEventsResponse {
            events,
            more,
            paired: device.link == Link::Paired,
            pairing_reveal: device.pairing_reveal.clone(),
            session_broken: device.broken_from_workstation.clone(),
            live_activity,
        })
    }

    /// One event that waits for the device, for a phone whose push came
    /// without the envelope. Reading it changes nothing.
    ///
    /// One answer for an event that is unknown, resolved, expired or another
    /// device's, so a device learns nothing about other devices' events.
    pub(crate) fn device_event(&mut self, now: u64, device_id: &str, event_id: &str) -> Result<QueuedEvent, Refusal> {
        self.prune(now);
        let device = self.device_mut(device_id)?;
        if !is_valid_id(event_id) {
            return Err(Refusal::new(ErrorCode::BadRequest, "event_id is not a valid identifier"));
        }
        let held = device.queue.iter().find(|q| q.event.event_id == event_id);
        held.map(|q| q.event.clone()).ok_or_else(|| Refusal::new(ErrorCode::NotFound, "no such event for this device"))
    }

    /// Takes a sealed decision for the workstation that sent the event.
    ///
    /// The decision is stored first and then handed to the workstation's
    /// socket, if there is one. It stays stored, and is delivered again
    /// after every login, until the workstation acknowledges it
    /// (`decision.ack`), the event is resolved or expires, or the device is
    /// revoked. So an answer of "taken" to the phone never rests on a frame
    /// that may have been written to a dead socket.
    ///
    /// The same bytes again are the same request again and change nothing,
    /// also when the decision was acknowledged or the event is over. A phone
    /// that saw no answer must not be told "not found" about a decision that
    /// was passed on.
    ///
    /// The relay keeps up to [`MAX_UNACKNOWLEDGED_DECISIONS`] different
    /// decisions of one device for one event; one more is refused until the
    /// workstation has acknowledged one.
    pub(crate) fn decision(
        &mut self,
        now: u64,
        device_id: &str,
        event_id: &str,
        ciphertext: Vec<u8>,
    ) -> Result<(), Refusal> {
        self.prune(now);
        self.device_mut(device_id)?;
        if ciphertext.is_empty() {
            return Err(Refusal::new(ErrorCode::BadRequest, "ciphertext is empty"));
        }
        if ciphertext.len() > self.settings.limits.max_ciphertext_bytes {
            return Err(Refusal::new(ErrorCode::TooLarge, "ciphertext is too large"));
        }
        let hash: [u8; 32] = Sha256::digest(&ciphertext).into();
        let taken = format!("{event_id} {}", b64_encode(&hash));
        if self.taken_decisions.holds(device_id, &taken) {
            return Ok(());
        }
        // One answer for "no such event" and "not delivered to you", so a
        // device learns nothing about other devices' events.
        let record = self
            .events
            .get(event_id)
            .filter(|e| e.device_ids.iter().any(|id| id == device_id))
            .ok_or_else(|| Refusal::new(ErrorCode::NotFound, "no such event for this device"))?;
        let workstation_id = record.workstation_id.clone();
        let forget_at = remember_until(now, Some(record.expires_at_unix_ms));
        let mut of_device = record.decisions.iter().filter(|d| d.device_id == device_id);
        if of_device.nth(MAX_UNACKNOWLEDGED_DECISIONS - 1).is_some() {
            return Err(Refusal::new(
                ErrorCode::RateLimited,
                "the workstation has not yet acknowledged the earlier decisions of this device for this event",
            ));
        }
        let stored_for_workstation: usize =
            self.events.values().filter(|e| e.workstation_id == workstation_id).map(|e| e.decisions.len()).sum();
        if stored_for_workstation >= self.settings.limits.max_held_frames {
            return Err(Refusal::new(
                ErrorCode::RateLimited,
                "too many decisions are waiting for the workstation to acknowledge them",
            ));
        }
        let stored = StoredDecision { device_id: device_id.to_owned(), ciphertext, seq: self.next_arrival };
        self.next_arrival += 1;
        let seq = stored.seq;
        let frame = decision_frame(event_id, &stored, self.settings.new_frames);
        // Stored before anything is sent, and before the phone is answered.
        self.events.get_mut(event_id).expect("looked up above").decisions.push(stored);
        self.taken_decisions.remember(device_id, taken, forget_at);
        let delivered = self.pass_on(&workstation_id, frame);
        self.log.line(format!(
            "decision {seq} for event {event_id} from device {device_id}: stored; {}",
            if delivered { "passed on" } else { "the workstation is not connected" }
        ));
        Ok(())
    }

    /// Hands a stored decision or message to the workstation's socket, if
    /// there is one. What is not handed over goes out at the next login.
    fn pass_on(&mut self, workstation_id: &str, frame: RelayFrame) -> bool {
        let Some(workstation) = self.workstations.get_mut(workstation_id) else { return false };
        let sent = workstation.line.connection().is_some_and(|connection| connection.tx.try_send(frame).is_ok());
        if !sent {
            // The socket is gone or not reading. Treat it as disconnected.
            workstation.line.end();
        }
        sent
    }

    /// Takes a phone's message for its workstation: a command, which answers
    /// no event.
    ///
    /// As a decision, it is stored first, then handed to the workstation's
    /// socket, and delivered again after every login until the workstation
    /// acknowledges it (`message.ack`), its time is over, or the device is
    /// revoked. It counts against no push quota: it causes no push.
    pub(crate) fn phone_message(&mut self, now: u64, device_id: &str, request: MessageRequest) -> Result<(), Refusal> {
        self.prune(now);
        if !self.settings.new_frames {
            return Err(Refusal::new(ErrorCode::NotFound, "no such route"));
        }
        let device = self.device_mut(device_id)?;
        if device.link != Link::Paired {
            return Err(Refusal::new(ErrorCode::NotFound, "the device is not paired"));
        }
        let workstation_id = device.workstation_id.clone();
        self.check_ciphertext(&request.ciphertext)?;
        let (message_id, seq) = (request.message_id.clone(), self.next_arrival);
        let (counts, limit) = (&mut self.messages_today, self.settings.limits.max_messages_per_day);
        let may_pass = || counts.take(now, device_id, Direction::ToWorkstation, limit);
        let Taking::New(frame) = self.phone_messages.take(now, seq, &workstation_id, device_id, request, may_pass)?
        else {
            return Ok(());
        };
        self.next_arrival += 1;
        let delivered = self.pass_on(&workstation_id, frame);
        self.log.line(format!(
            "message {message_id} from device {device_id}: stored; {}",
            if delivered { "passed on" } else { "the workstation is not connected" }
        ));
        Ok(())
    }

    /// The workstation is done with a decision: it is not delivered again.
    /// An acknowledgement for a decision the relay does not hold changes
    /// nothing, so a workstation may send one twice.
    fn decision_ack(&mut self, workstation_id: &str, seq: u64) {
        for (event_id, record) in self.events.iter_mut().filter(|(_, e)| e.workstation_id == workstation_id) {
            if let Some(at) = record.decisions.iter().position(|d| d.seq == seq) {
                let stored = record.decisions.remove(at);
                self.log.line(format!(
                    "decision {seq} for event {event_id} from device {}: acknowledged",
                    stored.device_id
                ));
                return;
            }
        }
    }

    // ----- blobs -----

    fn blob_request(
        &mut self,
        now: u64,
        workstation_id: &str,
        request_id: String,
        size: u64,
        ciphertext_sha256: [u8; 32],
        upload_base: &str,
    ) -> Vec<RelayFrame> {
        let limits = &self.settings.limits;
        if size == 0 {
            return vec![error(ErrorCode::BadRequest, "a blob cannot be empty", &request_id)];
        }
        if size > limits.max_blob_bytes {
            return vec![error(ErrorCode::TooLarge, "the blob is too large", &request_id)];
        }
        if self.blobs.values().filter(|b| b.workstation_id == workstation_id).count() >= limits.max_blobs {
            return vec![error(ErrorCode::RateLimited, "too many blobs are stored", &request_id)];
        }
        let blob_id = new_id(BLOB_PREFIX);
        let expires_at_unix_ms = now + self.settings.blob_ttl_ms;
        self.blobs.insert(
            blob_id.clone(),
            Blob { workstation_id: workstation_id.to_owned(), size, ciphertext_sha256, expires_at_unix_ms, data: None },
        );
        self.log.line(format!("blob {blob_id}: ticket for {size} bytes given to workstation {workstation_id}"));
        let upload_url = format!("{upload_base}/v1/blobs/{blob_id}");
        vec![RelayFrame::BlobTicket { request_id, blob_id, upload_url, expires_at_unix_ms }]
    }

    /// The size a blob upload must have, so the body can be capped before it
    /// is read.
    pub(crate) fn blob_upload_size(&mut self, now: u64, blob_id: &str) -> Result<u64, Refusal> {
        self.prune(now);
        self.blobs
            .get(blob_id)
            .map(|b| b.size)
            .ok_or_else(|| Refusal::new(ErrorCode::NotFound, "unknown or expired blob"))
    }

    /// Stores an upload if it has the size and hash the ticket was given for.
    pub(crate) fn blob_put(&mut self, now: u64, blob_id: &str, data: Vec<u8>) -> Result<(), Refusal> {
        self.prune(now);
        let blob =
            self.blobs.get_mut(blob_id).ok_or_else(|| Refusal::new(ErrorCode::NotFound, "unknown or expired blob"))?;
        if data.len() as u64 != blob.size {
            return Err(Refusal::new(ErrorCode::BadRequest, "the upload is not the size the ticket was given for"));
        }
        let digest: [u8; 32] = Sha256::digest(&data).into();
        if digest != blob.ciphertext_sha256 {
            return Err(Refusal::new(
                ErrorCode::BadRequest,
                "the upload does not have the hash the ticket was given for",
            ));
        }
        blob.data = Some(data);
        self.log.line(format!("blob {blob_id}: stored"));
        Ok(())
    }

    /// Returns a stored blob to a device paired with the workstation that
    /// uploaded it.
    pub(crate) fn blob_get(&mut self, now: u64, device_id: &str, blob_id: &str) -> Result<Vec<u8>, Refusal> {
        self.prune(now);
        let device =
            self.devices.get(device_id).ok_or_else(|| Refusal::new(ErrorCode::Unauthorized, "unknown device"))?;
        self.blobs
            .get(blob_id)
            .filter(|b| device.is_paired_with(&b.workstation_id))
            .and_then(|b| b.data.clone())
            .ok_or_else(|| Refusal::new(ErrorCode::NotFound, "no such blob for this device"))
    }
}

/// A log line for a push registration. Tokens are not written out.
fn describe_push(device_id: &str, push: &PushRegistration) -> String {
    let present = |token: &Option<String>| if token.is_some() { "present" } else { "absent" };
    let app = |app_id: &Option<String>| app_id.clone().unwrap_or_else(|| "absent".into());
    let wanted = |card: bool| if card { "wanted" } else { "no" };
    let fields = match push {
        PushRegistration::Apns { token, app_id, live_activity, environment } => format!(
            "service=apns token={} app_id={} card={} start_token={} updates={} environment={environment:?}",
            present(token),
            app(app_id),
            wanted(live_activity.is_some()),
            live_activity.as_ref().map_or("absent", |tokens| present(&tokens.start_token)),
            live_activity.as_ref().map_or(0, |tokens| tokens.updates.len())
        ),
        PushRegistration::Fcm { token, app_id, live_activity } => {
            format!("service=fcm token={} app_id={} card={}", present(token), app(app_id), wanted(*live_activity))
        }
        // The endpoint holds the subscription's capability: only its host
        // is written.
        PushRegistration::WebPush { endpoint, key_id, .. } => {
            let host = endpoint.trim_start_matches("https://").split(['/', '?']).next().unwrap_or("");
            format!("service=web_push endpoint host={host} keys=present key_id={key_id}")
        }
        PushRegistration::None => "service=none".to_owned(),
    };
    format!("device {device_id}: push registration {fields}")
}

#[cfg(test)]
mod tests {
    use latch_proto::relay::Urgency;

    use std::sync::LazyLock;

    use latch_proto::ids::device_id_for_key;
    use latch_proto::phone::{LiveActivityTokens, LiveActivityUpdate};

    use super::*;

    const T0: u64 = 1_800_000_000_000;

    fn settings() -> Settings {
        Settings {
            pushes_limit: None,
            features: Vec::new(),
            slot_ttl_ms: 300_000,
            blob_ttl_ms: 3_600_000,
            new_frames: true,
            web_push_key: Some(crate::development_web_push_key()),
            limits: Limits::default(),
        }
    }

    fn new_state(settings: Settings) -> State {
        State::new(settings, Arc::new(Log::new(false)), T0)
    }

    /// Connects a workstation and returns its socket's receiving end.
    fn connect(state: &mut State, id: &str, key: u8) -> mpsc::Receiver<RelayFrame> {
        let (tx, rx) = mpsc::channel(16);
        state.hello(T0, id, &[key; 32], tx).expect("hello accepted");
        rx
    }

    /// The identifiers of the devices whose keys are 32 bytes of 7, 8 and 9.
    static DEV_A: LazyLock<String> = LazyLock::new(|| device_id_for_key(&[7; 32]));
    static DEV_B: LazyLock<String> = LazyLock::new(|| device_id_for_key(&[8; 32]));
    static DEV_C: LazyLock<String> = LazyLock::new(|| device_id_for_key(&[9; 32]));

    fn device(id: &str, key: u8) -> RelayDevice {
        RelayDevice { device_id: id.to_owned(), auth_key: vec![key; 32] }
    }

    fn complete(id: &str, key: u8) -> PairCompleteRequest {
        PairCompleteRequest { device: device(id, key), handshake: vec![1, 2, 3], push: None }
    }

    fn open_slot(state: &mut State, now: u64, workstation: &str) -> String {
        let replies = state.handle_frame(now, workstation, WorkstationFrame::PairInit { request_id: "r".into() }, "");
        match replies.as_slice() {
            [RelayFrame::PairSlot { slot_id, .. }] => slot_id.clone(),
            other => panic!("expected pair.slot, got {other:?}"),
        }
    }

    /// Pairs a device with a workstation and drains the `pair.completed`.
    fn pair(state: &mut State, rx: &mut mpsc::Receiver<RelayFrame>, workstation: &str, id: &str, key: u8) {
        let slot = open_slot(state, T0, workstation);
        state.pair_complete(T0, &slot, complete(id, key)).expect("slot answered");
        assert!(matches!(rx.try_recv(), Ok(RelayFrame::PairCompleted { .. })));
        let replies = state.handle_frame(
            T0,
            workstation,
            WorkstationFrame::PairAccept { slot_id: slot, device: device(id, key) },
            "",
        );
        assert!(replies.is_empty(), "accept is silent: {replies:?}");
    }

    fn send(state: &mut State, now: u64, workstation: &str, event: &str, devices: &[&str], expires: u64) -> RelayFrame {
        let frame = WorkstationFrame::EventSend {
            event_id: event.to_owned(),
            kind: DeliveryKind::Alert,
            urgency: Urgency::Normal,
            expires_at_unix_ms: expires,
            deliveries: devices
                .iter()
                .map(|d| Delivery { device_id: (*d).to_owned(), ciphertext: event.as_bytes().to_vec() })
                .collect(),
        };
        let mut replies = state.handle_frame(now, workstation, frame, "");
        assert_eq!(replies.len(), 1);
        replies.remove(0)
    }

    fn error_code(frame: &RelayFrame) -> ErrorCode {
        match frame {
            RelayFrame::Error { code, .. } => code.clone(),
            other => panic!("expected an error frame, got {other:?}"),
        }
    }

    #[test]
    fn identifiers_are_restricted() {
        assert!(is_valid_id("wks_01ABC"));
        assert!(is_valid_id("a.b-c_d"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("a/b"));
        assert!(!is_valid_id("a b"));
        assert!(!is_valid_id(&"x".repeat(65)));
    }

    #[test]
    fn first_hello_registers_the_key_and_later_ones_must_match() {
        let mut state = new_state(settings());
        let (tx, _rx) = mpsc::channel(4);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx.clone()).unwrap();
        let [RelayFrame::HelloAck { tier, devices, .. }, RelayFrame::LiveActivityWanted { device_ids }] = &frames[..]
        else {
            panic!("{frames:?}")
        };
        assert!(tier == "dev" && devices.is_empty() && device_ids.is_empty());
        let refused = state.hello(T0, "wks_1", &[2; 32], tx.clone()).unwrap_err();
        assert_eq!(refused.code, ErrorCode::Unauthorized);
        assert!(state.hello(T0, "wks_1", &[1; 32], tx.clone()).is_ok());
        assert_eq!(state.hello(T0, "bad id", &[1; 32], tx).unwrap_err().code, ErrorCode::BadRequest);
    }

    #[test]
    fn a_newer_connection_replaces_the_older_one() {
        let mut state = new_state(settings());
        let (tx1, mut rx1) = mpsc::channel(4);
        let (first, _) = state.hello(T0, "wks_1", &[1; 32], tx1).unwrap();
        let (tx2, _rx2) = mpsc::channel(4);
        let (second, _) = state.hello(T0, "wks_1", &[1; 32], tx2).unwrap();
        assert_ne!(first, second);
        // The old sender was dropped, which is what ends the old socket task.
        assert!(matches!(rx1.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
        // The old task's late disconnect must not unregister the new one.
        state.disconnect("wks_1", first);
        assert!(state.workstations["wks_1"].line.connection().is_some());
        state.disconnect("wks_1", second);
        assert!(state.workstations["wks_1"].line.connection().is_none());
    }

    #[test]
    fn a_slot_is_answered_once_and_expires() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");

        assert_eq!(
            state.pair_complete(T0, "slot_other", complete(DEV_A.as_str(), 7)).unwrap_err().code,
            ErrorCode::NotFound
        );
        let mut short_key = complete(DEV_A.as_str(), 7);
        short_key.device.auth_key.pop();
        assert_eq!(state.pair_complete(T0, &slot, short_key).unwrap_err().code, ErrorCode::BadRequest);
        // A refused answer does not use the slot up.
        state.pair_complete(T0, &slot, complete(DEV_A.as_str(), 7)).unwrap();
        match rx.try_recv() {
            Ok(RelayFrame::PairCompleted { slot_id, device: d, handshake }) => {
                assert_eq!(slot_id, slot);
                assert_eq!(d, device(DEV_A.as_str(), 7));
                assert_eq!(handshake, vec![1, 2, 3]);
            }
            other => panic!("expected pair.completed, got {other:?}"),
        }
        assert_eq!(state.pair_complete(T0, &slot, complete(DEV_B.as_str(), 8)).unwrap_err().code, ErrorCode::Expired);

        let late = open_slot(&mut state, T0, "wks_1");
        assert_eq!(
            state.pair_complete(T0 + 300_001, &late, complete(DEV_C.as_str(), 9)).unwrap_err().code,
            ErrorCode::NotFound,
            "a slot is gone after five minutes"
        );
    }

    #[test]
    fn a_device_is_pending_until_the_workstation_accepts() {
        let mut state = new_state(settings());
        let _rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap_err().code, ErrorCode::Unauthorized);
        state.pair_complete(T0, &slot, complete(DEV_A.as_str(), 7)).unwrap();
        let pending = state.device_events(T0, DEV_A.as_str(), 0).unwrap();
        assert!(!pending.paired && pending.events.is_empty());

        // A pending device cannot be sent events.
        let refused = send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 1000);
        assert_eq!(error_code(&refused), ErrorCode::NotFound);

        // Accepting a different key than the one that answered is refused.
        let wrong = WorkstationFrame::PairAccept { slot_id: slot.clone(), device: device(DEV_A.as_str(), 8) };
        let replies = state.handle_frame(T0, "wks_1", wrong, "");
        assert_eq!(error_code(&replies[0]), ErrorCode::BadRequest);
        assert!(!state.device_events(T0, DEV_A.as_str(), 0).unwrap().paired);

        // Another workstation cannot accept this slot.
        let _other = connect(&mut state, "wks_2", 2);
        let foreign = WorkstationFrame::PairAccept { slot_id: slot.clone(), device: device(DEV_A.as_str(), 7) };
        let replies = state.handle_frame(T0, "wks_2", foreign, "");
        assert_eq!(error_code(&replies[0]), ErrorCode::NotFound);

        let accept = WorkstationFrame::PairAccept { slot_id: slot, device: device(DEV_A.as_str(), 7) };
        assert!(state.handle_frame(T0, "wks_1", accept, "").is_empty());
        assert!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().paired);
        assert_eq!(state.paired_devices("wks_1"), vec![device(DEV_A.as_str(), 7)]);
    }

    #[test]
    fn a_revealed_value_reaches_the_device_that_answered_and_nobody_else() {
        let mut state = new_state(settings());
        let _rx = connect(&mut state, "wks_1", 1);
        let _other = connect(&mut state, "wks_2", 2);
        let slot = open_slot(&mut state, T0, "wks_1");
        let reveal = |slot: &str, value: Vec<u8>| WorkstationFrame::PairReveal { slot_id: slot.to_owned(), value };
        let value = vec![9u8; 32];

        // Nothing to reveal to before a phone has answered, and nothing for
        // a slot that does not exist.
        let early = state.handle_frame(T0, "wks_1", reveal(&slot, value.clone()), "");
        assert_eq!(error_code(&early[0]), ErrorCode::BadRequest);
        let unknown = state.handle_frame(T0, "wks_1", reveal("slot_none", value.clone()), "");
        assert_eq!(error_code(&unknown[0]), ErrorCode::NotFound);

        state.pair_complete(T0, &slot, complete(DEV_A.as_str(), 7)).unwrap();
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().pairing_reveal, None);

        // Another workstation cannot reveal into this slot, and a value of
        // another length is not a value.
        let foreign = state.handle_frame(T0, "wks_2", reveal(&slot, vec![1; 32]), "");
        assert_eq!(error_code(&foreign[0]), ErrorCode::NotFound);
        for bad in [vec![], vec![9; 31], vec![9; 33]] {
            let refused = state.handle_frame(T0, "wks_1", reveal(&slot, bad), "");
            assert_eq!(error_code(&refused[0]), ErrorCode::BadRequest);
        }
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().pairing_reveal, None);

        // The value, once. The device sees it while it waits, in every
        // answer. Sending it again changes nothing; another value is
        // refused and the first one stays.
        assert!(state.handle_frame(T0, "wks_1", reveal(&slot, value.clone()), "").is_empty());
        let pending = state.device_events(T0, DEV_A.as_str(), 0).unwrap();
        assert!(!pending.paired);
        assert_eq!(pending.pairing_reveal, Some(value.clone()));
        assert!(state.handle_frame(T0, "wks_1", reveal(&slot, value.clone()), "").is_empty());
        let second = state.handle_frame(T0, "wks_1", reveal(&slot, vec![8; 32]), "");
        assert_eq!(error_code(&second[0]), ErrorCode::BadRequest);
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 5).unwrap().pairing_reveal, Some(value));

        // After the pairing is accepted the slot is gone.
        let accept = WorkstationFrame::PairAccept { slot_id: slot.clone(), device: device(DEV_A.as_str(), 7) };
        assert!(state.handle_frame(T0, "wks_1", accept, "").is_empty());
        let late = state.handle_frame(T0, "wks_1", reveal(&slot, vec![8; 32]), "");
        assert_eq!(error_code(&late[0]), ErrorCode::NotFound);
    }

    #[test]
    fn a_rejected_or_unanswered_device_is_forgotten() {
        let mut state = new_state(settings());
        let _rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");
        state.pair_complete(T0, &slot, complete(DEV_A.as_str(), 7)).unwrap();
        state.handle_frame(T0, "wks_1", WorkstationFrame::PairReject { slot_id: slot }, "");
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap_err().code, ErrorCode::Unauthorized);

        let slot = open_slot(&mut state, T0, "wks_1");
        state.pair_complete(T0, &slot, complete(DEV_B.as_str(), 8)).unwrap();
        assert!(state.device_events(T0 + 300_000, DEV_B.as_str(), 0).is_ok());
        assert_eq!(
            state.device_events(T0 + 300_001, DEV_B.as_str(), 0).unwrap_err().code,
            ErrorCode::Unauthorized,
            "a pending device is dropped when the workstation never answers"
        );
    }

    #[test]
    fn a_device_id_must_be_the_one_its_key_gives() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");
        let upper = DEV_A.to_uppercase().replace("DEV_", "dev_");
        // A chosen name, the identifier of another key, another spelling,
        // a generated identifier.
        for claimed in ["dev_my-phone", DEV_B.as_str(), upper.as_str(), &new_id("dev_")] {
            let refused = state.pair_complete(T0, &slot, complete(claimed, 7)).unwrap_err();
            assert_eq!(refused.code, ErrorCode::BadRequest, "{claimed}");
            // Nothing was stored or passed on, and the slot is still open.
            assert_eq!(state.device_auth_key(T0, claimed), None, "{claimed}");
            assert!(rx.try_recv().is_err(), "{claimed}");
        }
        assert_eq!(state.devices.len(), 0);
        state.pair_complete(T0, &slot, complete(DEV_A.as_str(), 7)).unwrap();
        assert!(matches!(rx.try_recv(), Ok(RelayFrame::PairCompleted { .. })));
    }

    #[test]
    fn a_known_device_id_cannot_be_registered_again() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        // With another key: the identifier is not that key's.
        let slot = open_slot(&mut state, T0, "wks_1");
        assert_eq!(
            state.pair_complete(T0, &slot, complete(DEV_A.as_str(), 9)).unwrap_err().code,
            ErrorCode::BadRequest
        );
        // With its own key, at the same workstation and at another one: a
        // key is for one pairing.
        let mut with_push = complete(DEV_A.as_str(), 7);
        with_push.push =
            Some(PushRegistration::Fcm { token: Some("other".into()), app_id: None, live_activity: false });
        assert_eq!(state.pair_complete(T0, &slot, with_push.clone()).unwrap_err().code, ErrorCode::BadRequest);
        let other = open_slot(&mut state, T0, "wks_2");
        assert_eq!(state.pair_complete(T0, &other, with_push).unwrap_err().code, ErrorCode::BadRequest);
        assert!(rx.try_recv().is_err() && rx2.try_recv().is_err());
        // The device is as it was: its key, its workstation, its queue and
        // its (absent) push registration.
        assert_eq!(state.device_auth_key(T0, DEV_A.as_str()), Some(vec![7; 32]));
        let device = &state.devices[DEV_A.as_str()];
        assert!(device.is_paired_with("wks_1") && device.push.is_none());
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().events.len(), 1);
        // A device that is only waiting for its workstation is protected in
        // the same way.
        state.pair_complete(T0, &slot, complete(DEV_B.as_str(), 8)).unwrap();
        assert_eq!(
            state.pair_complete(T0, &other, complete(DEV_B.as_str(), 8)).unwrap_err().code,
            ErrorCode::BadRequest
        );
        assert_eq!(state.devices[DEV_B.as_str()].workstation_id, "wks_1");
    }

    #[test]
    fn pair_accept_must_name_a_device_by_the_identifier_of_its_key() {
        // Reached only if the relay's own stored answer were wrong; the
        // check is made all the same.
        let mut state = new_state(settings());
        let _rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");
        state.slots.get_mut(&slot).unwrap().completed = Some(device("dev_chosen", 7));
        let accept = WorkstationFrame::PairAccept { slot_id: slot, device: device("dev_chosen", 7) };
        assert_eq!(error_code(&state.handle_frame(T0, "wks_1", accept, "")[0]), ErrorCode::BadRequest);
        assert!(state.paired_devices("wks_1").is_empty());
    }

    #[test]
    fn events_are_queued_in_order_with_the_relays_own_counter() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);

        for (event, devices) in [
            ("evt_1", &[DEV_A.as_str(), DEV_B.as_str()][..]),
            ("evt_2", &[DEV_A.as_str()]),
            ("evt_3", &[DEV_A.as_str(), DEV_B.as_str()]),
        ] {
            let reply = send(&mut state, T0, "wks_1", event, devices, T0 + 60_000);
            assert!(matches!(reply, RelayFrame::EventAccepted { event_id, .. } if event_id == event));
        }
        let a = state.device_events(T0, DEV_A.as_str(), 0).unwrap();
        assert_eq!(
            a.events.iter().map(|e| (e.seq, e.event_id.as_str())).collect::<Vec<_>>(),
            [(1, "evt_1"), (2, "evt_2"), (3, "evt_3")]
        );
        assert_eq!(a.events[1].ciphertext, b"evt_2");
        // Each device has its own counter.
        let b = state.device_events(T0, DEV_B.as_str(), 0).unwrap();
        assert_eq!(
            b.events.iter().map(|e| (e.seq, e.event_id.as_str())).collect::<Vec<_>>(),
            [(1, "evt_1"), (2, "evt_3")]
        );
        // `after` pages.
        let later = state.device_events(T0, DEV_A.as_str(), 1).unwrap();
        assert_eq!(later.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [2, 3]);
        assert!(state.device_events(T0, DEV_A.as_str(), 3).unwrap().events.is_empty());
    }

    #[test]
    fn a_repeated_event_is_accepted_once() {
        let mut state = new_state(Settings { pushes_limit: Some(10), ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        let again = send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        assert!(matches!(again, RelayFrame::EventAccepted { quota, .. } if quota.pushes_used == 1));
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().events.len(), 1);
        // Another workstation cannot reuse the identifier.
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", DEV_B.as_str(), 8);
        let foreign = send(&mut state, T0, "wks_2", "evt_1", &[DEV_B.as_str()], T0 + 60_000);
        assert_eq!(error_code(&foreign), ErrorCode::BadRequest);
    }

    #[test]
    fn resolved_events_leave_the_queue_and_are_listed() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        send(&mut state, T0, "wks_1", "evt_2", &[DEV_A.as_str()], T0 + 60_000);
        state.handle_frame(
            T0,
            "wks_1",
            WorkstationFrame::EventResolved { event_id: "evt_1".into(), deliveries: Vec::new() },
            "",
        );

        // The event is gone and an entry says so, at its own place in the
        // device's counter.
        let listed = |state: &mut State, after: u64| -> Vec<(u64, EntryType, String)> {
            let answer = state.device_events(T0, DEV_A.as_str(), after).unwrap();
            answer.events.into_iter().map(|e| (e.seq, e.entry, e.event_id)).collect()
        };
        let all = listed(&mut state, 0);
        assert_eq!(all, [(2, EntryType::Event, "evt_2".to_owned()), (3, EntryType::Resolved, "evt_1".to_owned())]);
        // A phone that had seen both events still learns of the resolution.
        assert_eq!(listed(&mut state, 2), [(3, EntryType::Resolved, "evt_1".to_owned())]);
        // Once the phone has moved past the entry, the relay drops it.
        assert!(listed(&mut state, 3).is_empty());
        assert_eq!(listed(&mut state, 0), [(2, EntryType::Event, "evt_2".to_owned())]);
        // A decision for a resolved event is refused.
        assert_eq!(state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap_err().code, ErrorCode::NotFound);
        // Resolving twice, or resolving another workstation's event, does nothing.
        let _rx2 = connect(&mut state, "wks_2", 2);
        state.handle_frame(
            T0,
            "wks_2",
            WorkstationFrame::EventResolved { event_id: "evt_2".into(), deliveries: Vec::new() },
            "",
        );
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().events.len(), 1);
    }

    #[test]
    fn expired_events_are_dropped() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_short", &[DEV_A.as_str()], T0 + 1000);
        send(&mut state, T0, "wks_1", "evt_long", &[DEV_A.as_str()], T0 + 60_000);
        assert_eq!(state.device_events(T0 + 1000, DEV_A.as_str(), 0).unwrap().events.len(), 2);
        let after = state.device_events(T0 + 1001, DEV_A.as_str(), 0).unwrap();
        assert_eq!(after.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(), ["evt_long"]);
        assert_eq!(
            state.decision(T0 + 1001, DEV_A.as_str(), "evt_short", vec![1]).unwrap_err().code,
            ErrorCode::NotFound
        );
        let stale = send(&mut state, T0 + 5000, "wks_1", "evt_stale", &[DEV_A.as_str()], T0 + 4000);
        assert_eq!(error_code(&stale), ErrorCode::Expired);
    }

    /// The `decision` frames among `frames`, as (event, device, ciphertext).
    fn decisions_in(frames: &[RelayFrame]) -> Vec<(String, String, Vec<u8>)> {
        frames
            .iter()
            .filter_map(|f| match f {
                RelayFrame::Decision { event_id, device_id, ciphertext, .. } => {
                    Some((event_id.clone(), device_id.clone(), ciphertext.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// The relay's numbers of the `decision` frames among `frames`.
    fn numbers_in(frames: &[RelayFrame]) -> Vec<u64> {
        frames.iter().filter_map(|f| if let RelayFrame::Decision { seq, .. } = f { *seq } else { None }).collect()
    }

    fn ack(state: &mut State, workstation: &str, seq: u64) {
        let frame = WorkstationFrame::DecisionAck { seq };
        assert!(state.handle_frame(T0, workstation, frame, "").is_empty(), "an acknowledgement has no answer");
    }

    #[test]
    fn decisions_reach_the_socket_or_wait_for_it() {
        let mut state =
            new_state(Settings { limits: Limits { max_held_frames: 3, ..Limits::default() }, ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        for event in ["evt_1", "evt_2", "evt_3", "evt_4"] {
            send(&mut state, T0, "wks_1", event, &[DEV_A.as_str()], T0 + 60_000);
        }

        state.decision(T0, DEV_A.as_str(), "evt_1", vec![9, 9]).unwrap();
        match rx.try_recv() {
            Ok(RelayFrame::Decision { event_id, device_id, seq, ciphertext }) => {
                assert_eq!((event_id.as_str(), device_id.as_str(), ciphertext), ("evt_1", DEV_A.as_str(), vec![9, 9]));
                assert_eq!(seq, Some(1), "the relay numbers the decisions it stores");
            }
            other => panic!("expected a decision frame, got {other:?}"),
        }
        // Unknown event, and an event that went to another device.
        assert_eq!(state.decision(T0, DEV_A.as_str(), "evt_none", vec![1]).unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(state.decision(T0, DEV_B.as_str(), "evt_1", vec![1]).unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(state.decision(T0, "dev_zzz", "evt_1", vec![1]).unwrap_err().code, ErrorCode::Unauthorized);
        assert!(rx.try_recv().is_err(), "nothing was passed on for the refused decisions");

        // Workstation away: stored, up to the bound (the unacknowledged one
        // for evt_1 counts), then refused.
        drop(rx);
        state.decision(T0, DEV_A.as_str(), "evt_2", vec![2]).unwrap();
        state.decision(T0, DEV_A.as_str(), "evt_3", vec![3]).unwrap();
        assert_eq!(state.decision(T0, DEV_A.as_str(), "evt_4", vec![4]).unwrap_err().code, ErrorCode::RateLimited);

        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        assert!(matches!(frames[0], RelayFrame::HelloAck { backlog: 3, .. }), "hello_ack comes first and counts them");
        let events: Vec<String> = decisions_in(&frames).into_iter().map(|(event, _, _)| event).collect();
        assert_eq!(events, ["evt_1", "evt_2", "evt_3"], "every unacknowledged decision, oldest first");
    }

    #[test]
    fn a_decision_is_delivered_again_at_every_login_until_it_is_acknowledged() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str(), DEV_B.as_str()], T0 + 60_000);
        send(&mut state, T0, "wks_2nd", "evt_other", &[DEV_A.as_str()], T0 + 60_000);

        // Handed to a socket that is open. Whether it arrived, the relay
        // cannot know: the decision stays stored.
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        state.decision(T0, DEV_B.as_str(), "evt_1", vec![2]).unwrap();
        assert_eq!(decisions_in(&[rx.try_recv().unwrap(), rx.try_recv().unwrap()]).len(), 2);
        let expected =
            vec![("evt_1".to_owned(), DEV_A.to_string(), vec![1]), ("evt_1".to_owned(), DEV_B.to_string(), vec![2])];
        for login in 0..2 {
            let (tx, _rx) = mpsc::channel(16);
            let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
            assert_eq!(decisions_in(&frames), expected, "login {login}");
        }

        // An acknowledgement names one decision by the relay's number. One
        // from another workstation, or for a number the relay does not
        // hold, changes nothing.
        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        let numbers = numbers_in(&frames);
        assert_eq!(numbers.len(), 2);
        assert!(numbers[0] < numbers[1], "numbered in the order of arrival");
        ack(&mut state, "wks_other", numbers[0]);
        ack(&mut state, "wks_1", 999);
        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        assert_eq!(decisions_in(&frames), expected);
        assert_eq!(numbers_in(&frames), numbers, "a decision keeps its number");
        ack(&mut state, "wks_1", numbers[0]);
        ack(&mut state, "wks_1", numbers[0]);
        let (tx, mut rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        assert_eq!(decisions_in(&frames), expected[1..]);
        assert!(matches!(frames[0], RelayFrame::HelloAck { backlog: 1, .. }));

        // The phone did not hear the answer and asks again: the decision was
        // taken, and it does not wait a second time.
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        assert!(rx.try_recv().is_err());

        // Resolving the event ends the delivery of what is left.
        let resolved = WorkstationFrame::EventResolved { event_id: "evt_1".into(), deliveries: Vec::new() };
        state.handle_frame(T0, "wks_1", resolved, "");
        // Also now, "not found" would be untrue: both were taken. It is the
        // answer to what the relay never saw, and to another device.
        for later in [T0, T0 + 10 * 60_000] {
            state.decision(later, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
            state.decision(later, DEV_B.as_str(), "evt_1", vec![2]).unwrap();
            assert_eq!(state.decision(later, DEV_A.as_str(), "evt_1", vec![2]).unwrap_err().code, ErrorCode::NotFound);
        }
        let (tx, _rx2) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        assert!(decisions_in(&frames).is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_decision_of_a_long_event_is_remembered_past_its_expiry() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        let expires = T0 + 3 * RESULT_LIFETIME_MS;
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], expires);
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        // The event is gone by now, and the decision was taken.
        let last = expires + latch_proto::relay::RESULT_GRACE_MS;
        state.decision(last, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        assert_eq!(state.decision(last + 1, DEV_A.as_str(), "evt_1", vec![1]).unwrap_err().code, ErrorCode::NotFound);
    }

    #[test]
    fn a_few_different_decisions_of_a_device_for_an_event_are_kept() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);

        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        let first = numbers_in(&[rx.try_recv().unwrap()])[0];
        // The same request again: taken, and not passed on a second time.
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        assert!(rx.try_recv().is_err());
        // A second, different decision is normal: the first may have been
        // refused, which leaves the event open. Each is stored and passed on.
        for other in 2..=MAX_UNACKNOWLEDGED_DECISIONS as u8 {
            state.decision(T0, DEV_A.as_str(), "evt_1", vec![other]).unwrap();
            assert_eq!(decisions_in(&[rx.try_recv().unwrap()]), [("evt_1".to_owned(), DEV_A.to_string(), vec![other])]);
        }
        // One more than the bound waits for an acknowledgement.
        assert_eq!(state.decision(T0, DEV_A.as_str(), "evt_1", vec![99]).unwrap_err().code, ErrorCode::RateLimited);
        assert!(rx.try_recv().is_err());
        // Still the same request for a decision that is stored.
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![3]).unwrap();
        assert!(rx.try_recv().is_err());
        ack(&mut state, "wks_1", first);
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![99]).unwrap();
        assert_eq!(decisions_in(&[rx.try_recv().unwrap()]), [("evt_1".to_owned(), DEV_A.to_string(), vec![99])]);
    }

    fn resolve_with(state: &mut State, now: u64, workstation: &str, event: &str, devices: &[&str]) -> Vec<RelayFrame> {
        let deliveries = devices
            .iter()
            .map(|d| Delivery { device_id: (*d).to_owned(), ciphertext: format!("result of {event}").into_bytes() })
            .collect();
        state.handle_frame(
            now,
            workstation,
            WorkstationFrame::EventResolved { event_id: event.to_owned(), deliveries },
            "",
        )
    }

    /// Sends a message that lives for an hour.
    fn message(state: &mut State, now: u64, workstation: &str, id: &str, device: &str, bytes: &[u8]) -> RelayFrame {
        message_until(state, now, workstation, id, device, bytes, now + 3_600_000)
    }

    fn message_until(
        state: &mut State,
        now: u64,
        workstation: &str,
        id: &str,
        device: &str,
        bytes: &[u8],
        expires_at_unix_ms: u64,
    ) -> RelayFrame {
        let frame = WorkstationFrame::MessageSend {
            message_id: id.to_owned(),
            device_id: device.to_owned(),
            expires_at_unix_ms,
            alert: false,
            ciphertext: bytes.to_vec(),
        };
        let mut replies = state.handle_frame(now, workstation, frame, "");
        assert_eq!(replies.len(), 1);
        replies.remove(0)
    }

    /// The entries that are not events: (place, type, name, ciphertext).
    fn others(state: &mut State, now: u64, device: &str, after: u64) -> Vec<(u64, EntryType, String, Vec<u8>)> {
        let answer = state.device_events(now, device, after).unwrap();
        answer
            .events
            .into_iter()
            .filter(|e| e.entry != EntryType::Event)
            .map(|e| (e.seq, e.entry, e.message_id.unwrap_or(e.event_id), e.ciphertext))
            .collect()
    }

    #[test]
    fn the_deliveries_of_a_resolved_event_are_kept_for_their_devices() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", DEV_C.as_str(), 9);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str(), DEV_B.as_str()], T0 + 60_000);
        let used = state.workstations["wks_1"].pushes_used;

        // A result for one of the event's two devices, and one for a device
        // of another workstation, which is left out.
        assert!(resolve_with(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str(), DEV_C.as_str()]).is_empty());
        let result = b"result of evt_1".to_vec();
        assert_eq!(
            others(&mut state, T0, DEV_A.as_str(), 0),
            [(2, EntryType::Resolved, "evt_1".to_owned(), result.clone())]
        );
        // The other device of the event learns that it is over, without a result.
        assert_eq!(others(&mut state, T0, DEV_B.as_str(), 0), [(2, EntryType::Resolved, "evt_1".to_owned(), vec![])]);
        assert!(others(&mut state, T0, DEV_C.as_str(), 0).is_empty());
        assert_eq!(state.workstations["wks_1"].pushes_used, used, "a result counts against no quota");

        // The same frame again stores nothing more.
        assert!(resolve_with(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()]).is_empty());
        assert_eq!(others(&mut state, T0, DEV_A.as_str(), 0).len(), 1);

        // An event the relay does not hold any more, long after its expiry:
        // the result still reaches the device.
        send(&mut state, T0, "wks_1", "evt_2", &[DEV_A.as_str()], T0 + 1_000);
        let late = T0 + 1_000 + 3_600_000;
        assert!(resolve_with(&mut state, late, "wks_1", "evt_2", &[DEV_A.as_str()]).is_empty());
        let kept = others(&mut state, late, DEV_A.as_str(), 2);
        assert_eq!(kept, [(4, EntryType::Resolved, "evt_2".to_owned(), b"result of evt_2".to_vec())]);
        // Kept for a day, or until the device has moved past it.
        assert_eq!(others(&mut state, late + RESULT_LIFETIME_MS, DEV_A.as_str(), 2).len(), 1);
        assert!(others(&mut state, late + RESULT_LIFETIME_MS + 1, DEV_A.as_str(), 2).is_empty());

        // What a relay refuses: a device named twice, an empty result.
        let twice = resolve_with(&mut state, T0, "wks_1", "evt_3", &[DEV_A.as_str(), DEV_A.as_str()]);
        assert_eq!(error_code(&twice[0]), ErrorCode::BadRequest);
        let empty = WorkstationFrame::EventResolved {
            event_id: "evt_3".into(),
            deliveries: vec![Delivery { device_id: DEV_A.to_string(), ciphertext: Vec::new() }],
        };
        assert_eq!(error_code(&state.handle_frame(T0, "wks_1", empty, "")[0]), ErrorCode::BadRequest);
    }

    #[test]
    fn a_message_is_kept_until_it_is_fetched_or_its_time_is_over() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", DEV_C.as_str(), 9);
        let used = state.workstations["wks_1"].pushes_used;

        let accepted = message(&mut state, T0, "wks_1", "msg_1", DEV_A.as_str(), b"one");
        assert_eq!(accepted, RelayFrame::MessageAccepted { message_id: "msg_1".into() });
        // The same frame again is accepted again and stored once.
        let again = message(&mut state, T0, "wks_1", "msg_1", DEV_A.as_str(), b"one");
        assert_eq!(again, RelayFrame::MessageAccepted { message_id: "msg_1".into() });
        assert_eq!(
            others(&mut state, T0, DEV_A.as_str(), 0),
            [(1, EntryType::Message, "msg_1".to_owned(), b"one".to_vec())]
        );
        assert_eq!(state.workstations["wks_1"].pushes_used, used, "a message counts against no quota");

        // Only for a device of this workstation; errors name the message.
        let foreign = message(&mut state, T0, "wks_1", "msg_2", DEV_C.as_str(), b"x");
        assert!(
            matches!(&foreign, RelayFrame::Error { code: ErrorCode::NotFound, reference: Some(r), .. } if r == "msg_2"),
            "{foreign:?}"
        );
        assert!(others(&mut state, T0, DEV_C.as_str(), 0).is_empty());
        assert_eq!(error_code(&message(&mut state, T0, "wks_1", "msg 3", DEV_A.as_str(), b"x")), ErrorCode::BadRequest);
        assert_eq!(error_code(&message(&mut state, T0, "wks_1", "msg_3", DEV_A.as_str(), b"")), ErrorCode::BadRequest);
        // A message that is over already, and one that asks for too long.
        let over = message_until(&mut state, T0, "wks_1", "msg_3", DEV_A.as_str(), b"x", T0);
        assert_eq!(error_code(&over), ErrorCode::Expired);
        let long =
            message_until(&mut state, T0, "wks_1", "msg_3", DEV_A.as_str(), b"x", T0 + MAX_MESSAGE_LIFETIME_MS + 1);
        assert_eq!(error_code(&long), ErrorCode::BadRequest);

        // Asking with an `after` before the message leaves it in place;
        // asking at or past it deletes it.
        message(&mut state, T0, "wks_1", "msg_4", DEV_A.as_str(), b"two");
        assert_eq!(others(&mut state, T0, DEV_A.as_str(), 0).len(), 2);
        assert_eq!(others(&mut state, T0, DEV_A.as_str(), 1).len(), 1);
        assert_eq!(
            others(&mut state, T0, DEV_A.as_str(), 0),
            [(2, EntryType::Message, "msg_4".to_owned(), b"two".to_vec())]
        );
        // The time the frame gave ends it.
        let short = message_until(&mut state, T0, "wks_1", "msg_5", DEV_A.as_str(), b"three", T0 + 5_000);
        assert_eq!(short, RelayFrame::MessageAccepted { message_id: "msg_5".into() });
        assert_eq!(others(&mut state, T0 + 5_000, DEV_A.as_str(), 2).len(), 1);
        assert!(others(&mut state, T0 + 5_001, DEV_A.as_str(), 2).is_empty());
        // The frame of a message that was fetched, sent again, does not
        // bring the message back.
        message(&mut state, T0, "wks_1", "msg_4", DEV_A.as_str(), b"two");
        assert!(others(&mut state, T0, DEV_A.as_str(), 2).iter().all(|(_, _, id, _)| id != "msg_4"));
    }

    #[test]
    fn a_message_that_asks_for_it_is_announced_as_an_alert() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        let frame = WorkstationFrame::MessageSend {
            message_id: "msg_1".into(),
            device_id: DEV_A.to_string(),
            expires_at_unix_ms: T0 + 60_000,
            alert: true,
            ciphertext: vec![1],
        };
        state.handle_frame(T0, "wks_1", frame, "");
        message(&mut state, T0, "wks_1", "msg_2", DEV_A.as_str(), b"quiet");
        let kinds: Vec<DeliveryKind> =
            state.device_events(T0, DEV_A.as_str(), 0).unwrap().events.into_iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [DeliveryKind::Alert, DeliveryKind::Background]);
        let lines = state.log.snapshot();
        assert!(
            lines.iter().any(|l| l.contains("message msg_1") && l.contains("would send an alert push")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("message msg_2") && l.contains("no push")), "{lines:?}");
    }

    #[test]
    fn a_page_holds_the_lowest_places_of_every_type_together() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        // Events and messages in turn: 60 of each.
        for i in 0..60 {
            send(&mut state, T0, "wks_1", &format!("evt_{i}"), &[DEV_A.as_str()], T0 + 60_000);
            message(&mut state, T0, "wks_1", &format!("msg_{i}"), DEV_A.as_str(), b"m");
        }
        let mut after = 0;
        let mut seen = Vec::new();
        loop {
            let page = state.device_events(T0, DEV_A.as_str(), after).unwrap().events;
            if page.is_empty() {
                break;
            }
            assert!(page.len() <= EVENTS_PAGE);
            assert!(page.windows(2).all(|w| w[0].seq < w[1].seq));
            after = page.last().unwrap().seq;
            seen.extend(page.into_iter().map(|e| e.seq));
        }
        assert_eq!(seen, (1..=120).collect::<Vec<u64>>(), "nothing is skipped and nothing comes twice");
    }

    /// Posts a message of a phone whose bytes are its identifier.
    fn post(state: &mut State, now: u64, device: &str, id: &str, expires_at_unix_ms: u64) -> Result<(), ErrorCode> {
        let request =
            MessageRequest { message_id: id.to_owned(), expires_at_unix_ms, ciphertext: id.as_bytes().to_vec() };
        state.phone_message(now, device, request).map_err(|refusal| refusal.code)
    }

    /// What a login hands a workstation right after `hello_ack`, by name:
    /// as many frames as `backlog` says, and nothing of the kind after them.
    fn backlog(state: &mut State, now: u64, workstation: &str, key: u8) -> Vec<String> {
        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(now, workstation, &[key; 32], tx).unwrap();
        let RelayFrame::HelloAck { backlog, .. } = frames[0] else { panic!("{:?}", frames[0]) };
        let name = |frame: &RelayFrame| match frame {
            RelayFrame::Decision { event_id, .. } => Some(event_id.clone()),
            RelayFrame::Message { message_id, .. } => Some(message_id.clone()),
            _ => None,
        };
        let (first, rest) = frames[1..].split_at(backlog as usize);
        assert!(rest.iter().all(|frame| name(frame).is_none()), "{rest:?}");
        first.iter().map(|frame| name(frame).expect("a decision or a message")).collect()
    }

    #[test]
    fn decisions_and_messages_of_phones_come_again_in_the_order_they_arrived() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        send(&mut state, T0, "wks_1", "evt_2", &[DEV_A.as_str()], T0 + 60_000);
        let end = T0 + 60_000;
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        post(&mut state, T0, DEV_B.as_str(), "msg_1", end).unwrap();
        state.decision(T0, DEV_A.as_str(), "evt_2", vec![2]).unwrap();
        // Handed to the open socket at once, and kept.
        assert_eq!(decisions_in(&[rx.try_recv().unwrap()]).len(), 1);
        assert!(matches!(rx.try_recv(), Ok(RelayFrame::Message { message_id, .. }) if message_id == "msg_1"));
        for login in 0..2 {
            assert_eq!(backlog(&mut state, T0, "wks_1", 1), ["evt_1", "msg_1", "evt_2"], "login {login}");
        }
        assert!(backlog(&mut state, T0, "wks_2", 2).is_empty(), "nothing goes to another workstation");

        // An acknowledgement names the device and the message.
        let acknowledge = |state: &mut State, workstation: &str, device: &str| {
            let frame = WorkstationFrame::MessageAck { device_id: device.into(), message_id: "msg_1".into() };
            assert!(state.handle_frame(T0, workstation, frame, "").is_empty(), "it has no answer");
        };
        acknowledge(&mut state, "wks_2", DEV_B.as_str());
        acknowledge(&mut state, "wks_1", DEV_A.as_str());
        assert_eq!(backlog(&mut state, T0, "wks_1", 1).len(), 3);
        acknowledge(&mut state, "wks_1", DEV_B.as_str());
        acknowledge(&mut state, "wks_1", DEV_B.as_str());
        assert_eq!(backlog(&mut state, T0, "wks_1", 1), ["evt_1", "evt_2"]);
        // The phone's request again: taken, and not delivered a second time.
        post(&mut state, T0, DEV_B.as_str(), "msg_1", end).unwrap();
        assert_eq!(backlog(&mut state, T0, "wks_1", 1), ["evt_1", "evt_2"]);
    }

    #[test]
    fn a_message_of_a_phone_ends_with_its_time_and_with_its_device() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        post(&mut state, T0, DEV_A.as_str(), "msg_1", T0 + 1_000).unwrap();
        post(&mut state, T0, DEV_B.as_str(), "msg_2", T0 + 2_000).unwrap();
        assert_eq!(backlog(&mut state, T0 + 1_000, "wks_1", 1), ["msg_1", "msg_2"]);
        assert_eq!(backlog(&mut state, T0 + 1_001, "wks_1", 1), ["msg_2"]);
        state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: DEV_B.to_string() }, "");
        assert!(backlog(&mut state, T0 + 1_001, "wks_1", 1).is_empty());
        assert_eq!(post(&mut state, T0, DEV_B.as_str(), "msg_3", T0 + 1_000), Err(ErrorCode::Unauthorized));
        assert_eq!(post(&mut state, T0 + 5, DEV_A.as_str(), "msg_4", T0 + 5), Err(ErrorCode::Expired));
    }

    #[test]
    fn a_relay_that_knows_no_messages_of_phones_says_so() {
        let mut state = new_state(Settings { new_frames: false, ..settings() });
        assert!(!state.features().iter().any(|name| name == FEATURE_COMMANDS));
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        assert_eq!(post(&mut state, T0, DEV_A.as_str(), "msg_1", T0 + 1_000), Err(ErrorCode::NotFound));
        let frame = WorkstationFrame::MessageAck { device_id: DEV_A.to_string(), message_id: "msg_1".into() };
        assert_eq!(error_code(&state.handle_frame(T0, "wks_1", frame, "")[0]), ErrorCode::BadRequest);
    }

    #[test]
    fn messages_have_a_daily_limit_and_a_stop_needs_no_push() {
        let limits = Limits { max_messages_per_day: 2, ..Limits::default() };
        let mut state = new_state(Settings { limits, pushes_limit: Some(0), ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        let end = T0 + 60_000;
        // The push quota is used up from the start.
        let refused = send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], end);
        assert_eq!(error_code(&refused), ErrorCode::QuotaExceeded);
        post(&mut state, T0, DEV_A.as_str(), "msg_1", end).unwrap();
        post(&mut state, T0, DEV_A.as_str(), "msg_2", end).unwrap();
        assert_eq!(post(&mut state, T0, DEV_A.as_str(), "msg_3", end), Err(ErrorCode::RateLimited));
        // What was taken before is still answered, and counts once.
        post(&mut state, T0, DEV_A.as_str(), "msg_2", end).unwrap();
        // The other direction has a count of its own.
        for id in ["msg_a", "msg_b", "msg_b"] {
            let answer = message(&mut state, T0, "wks_1", id, DEV_A.as_str(), b"x");
            assert!(matches!(answer, RelayFrame::MessageAccepted { .. }), "{id}: {answer:?}");
        }
        let answer = message(&mut state, T0, "wks_1", "msg_c", DEV_A.as_str(), b"x");
        assert_eq!(error_code(&answer), ErrorCode::RateLimited);
        assert_eq!(state.quota("wks_1").pushes_used, 0);
    }

    #[test]
    fn a_stored_decision_of_a_revoked_device_is_not_delivered_again() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str(), DEV_B.as_str()], T0 + 60_000);
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        state.decision(T0, DEV_B.as_str(), "evt_1", vec![2]).unwrap();
        state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: DEV_A.to_string() }, "");
        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        assert_eq!(decisions_in(&frames), [("evt_1".to_owned(), DEV_B.to_string(), vec![2])]);
    }

    #[test]
    fn a_held_decision_is_dropped_when_its_event_expires() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 1000);
        drop(rx);
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap();
        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0 + 2000, "wks_1", &[1; 32], tx).unwrap();
        assert_eq!(frames.len(), 2, "only hello_ack and who wants the card: {frames:?}");
    }

    #[test]
    fn revoking_forgets_the_device_and_its_events() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        let replies =
            state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: DEV_A.as_str().into() }, "");
        assert_eq!(replies, vec![RelayFrame::DeviceRevoked { device_id: DEV_A.as_str().into() }]);
        assert_eq!(state.device_auth_key(T0, DEV_A.as_str()), None);
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap_err().code, ErrorCode::Unauthorized);
        assert_eq!(state.decision(T0, DEV_A.as_str(), "evt_1", vec![1]).unwrap_err().code, ErrorCode::Unauthorized);
        assert!(state.paired_devices("wks_1").is_empty());
        let refused = send(&mut state, T0, "wks_1", "evt_2", &[DEV_A.as_str()], T0 + 60_000);
        assert_eq!(error_code(&refused), ErrorCode::NotFound);
        // Revoking again gives the same answer.
        let replies =
            state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: DEV_A.as_str().into() }, "");
        assert_eq!(replies, vec![RelayFrame::DeviceRevoked { device_id: DEV_A.as_str().into() }]);
    }

    fn notice(key: u8, sender: NoticeSender, workstation: &str, device: &str) -> SessionBrokenNotice {
        let mut notice = SessionBrokenNotice {
            workstation_id: workstation.into(),
            device_id: device.into(),
            sender,
            session_id: [0x5e; 16],
            sent_at_unix_ms: T0,
            signature: Vec::new(),
        };
        let signer = latch_crypto::keys::SigningIdentity::from_bytes(&[key; 32]);
        notice.signature = signer.sign(&notice.signing_input()).to_vec();
        notice
    }

    /// A workstation whose identity key is the public half of `[key; 32]`.
    fn connect_signing(state: &mut State, id: &str, key: u8) -> mpsc::Receiver<RelayFrame> {
        let (tx, rx) = mpsc::channel(16);
        let public = latch_crypto::keys::SigningIdentity::from_bytes(&[key; 32]).public();
        state.hello(T0, id, &public, tx).unwrap();
        rx
    }

    /// The identifier and relay entry of the device whose request key is the
    /// public half of `[key; 32]`.
    fn signing_device(key: u8) -> RelayDevice {
        let public = latch_crypto::keys::SigningIdentity::from_bytes(&[key; 32]).public();
        RelayDevice { device_id: latch_proto::ids::device_id_for_key(&public), auth_key: public.to_vec() }
    }

    fn pair_signing(state: &mut State, rx: &mut mpsc::Receiver<RelayFrame>, workstation: &str, key: u8) -> String {
        let device = signing_device(key);
        let slot = open_slot(state, T0, workstation);
        let request = PairCompleteRequest { device: device.clone(), handshake: vec![1], push: None };
        state.pair_complete(T0, &slot, request).unwrap();
        rx.try_recv().unwrap();
        state.handle_frame(T0, workstation, WorkstationFrame::PairAccept { slot_id: slot, device: device.clone() }, "");
        device.device_id
    }

    #[test]
    fn a_workstations_notice_is_kept_for_the_device_and_handed_out_with_its_events() {
        let mut state = new_state(settings());
        let mut rx = connect_signing(&mut state, "wks_1", 1);
        let device = pair_signing(&mut state, &mut rx, "wks_1", 7);
        assert_eq!(state.device_events(T0, &device, 0).unwrap().session_broken, None);

        let good = notice(1, NoticeSender::Workstation, "wks_1", &device);
        let send = |state: &mut State, notice: &SessionBrokenNotice| {
            let frame = WorkstationFrame::SessionBrokenSend { device_id: device.clone(), notice: notice.clone() };
            state.handle_frame(T0, "wks_1", frame, "")
        };
        // Refused, and nothing kept: another key, another sender, other names.
        let mut renamed = good.clone();
        renamed.device_id = "dev_other".into();
        for bad in [
            notice(2, NoticeSender::Workstation, "wks_1", &device),
            notice(1, NoticeSender::Phone, "wks_1", &device),
            notice(1, NoticeSender::Workstation, "wks_2", &device),
            renamed,
        ] {
            let replies = send(&mut state, &bad);
            assert_eq!(error_code(&replies[0]), ErrorCode::BadRequest, "{bad:?}");
            assert_eq!(state.device_events(T0, &device, 0).unwrap().session_broken, None);
        }
        // A device that is not this workstation's.
        let frame = WorkstationFrame::SessionBrokenSend { device_id: "dev_unknown".into(), notice: good.clone() };
        assert_eq!(error_code(&state.handle_frame(T0, "wks_1", frame, "")[0]), ErrorCode::NotFound);

        assert!(send(&mut state, &good).is_empty());
        // It stays: every fetch repeats it.
        for _ in 0..2 {
            assert_eq!(state.device_events(T0, &device, 0).unwrap().session_broken, Some(good.clone()));
        }
        // A newer one replaces it.
        let mut newer = good.clone();
        newer.sent_at_unix_ms += 1;
        newer.signature =
            latch_crypto::keys::SigningIdentity::from_bytes(&[1; 32]).sign(&newer.signing_input()).to_vec();
        assert!(send(&mut state, &newer).is_empty());
        assert_eq!(state.device_events(T0, &device, 0).unwrap().session_broken, Some(newer));
    }

    #[test]
    fn a_devices_notice_reaches_the_workstation_now_or_at_its_next_login() {
        let mut state = new_state(settings());
        let mut rx = connect_signing(&mut state, "wks_1", 1);
        let device = pair_signing(&mut state, &mut rx, "wks_1", 7);
        let good = notice(7, NoticeSender::Phone, "wks_1", &device);

        // Refused: another key, the workstation as sender, another workstation.
        for bad in [
            notice(8, NoticeSender::Phone, "wks_1", &device),
            notice(7, NoticeSender::Workstation, "wks_1", &device),
            notice(7, NoticeSender::Phone, "wks_2", &device),
        ] {
            let refusal = state.session_broken_from_device(T0, &device, bad).unwrap_err();
            assert_eq!(refusal.code, ErrorCode::BadRequest);
        }
        assert!(rx.try_recv().is_err());

        state.session_broken_from_device(T0, &device, good.clone()).unwrap();
        assert_eq!(
            rx.try_recv().unwrap(),
            RelayFrame::SessionBroken { device_id: device.clone(), notice: good.clone() }
        );

        // While the workstation is away the newest notice waits for it.
        drop(rx);
        let mut newer = good.clone();
        newer.sent_at_unix_ms += 5;
        newer.signature =
            latch_crypto::keys::SigningIdentity::from_bytes(&[7; 32]).sign(&newer.signing_input()).to_vec();
        state.session_broken_from_device(T0, &device, good.clone()).unwrap();
        state.session_broken_from_device(T0, &device, newer.clone()).unwrap();
        let (tx, _rx) = mpsc::channel(16);
        let public = latch_crypto::keys::SigningIdentity::from_bytes(&[1; 32]).public();
        let (_, frames) = state.hello(T0, "wks_1", &public, tx).unwrap();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[1], RelayFrame::SessionBroken { device_id: device.clone(), notice: newer });
        // Delivered once.
        let (tx, _rx2) = mpsc::channel(16);
        assert_eq!(state.hello(T0, "wks_1", &public, tx).unwrap().1.len(), 2);
    }

    #[test]
    fn a_device_that_is_not_paired_yet_sends_no_notice() {
        let mut state = new_state(settings());
        let mut rx = connect_signing(&mut state, "wks_1", 1);
        let device = signing_device(7);
        let slot = open_slot(&mut state, T0, "wks_1");
        state
            .pair_complete(T0, &slot, PairCompleteRequest { device: device.clone(), handshake: vec![1], push: None })
            .unwrap();
        rx.try_recv().unwrap();
        let notice = notice(7, NoticeSender::Phone, "wks_1", &device.device_id);
        let refusal = state.session_broken_from_device(T0, &device.device_id, notice).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::NotFound);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_frame_of_an_unknown_type_is_answered_and_changes_nothing() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        let frame: WorkstationFrame =
            serde_json::from_str(r#"{"type":"presence.update","away":true,"device_id":"dev_a"}"#).unwrap();
        let replies = state.handle_frame(T0, "wks_1", frame, "");
        assert_eq!(replies.len(), 1);
        assert_eq!(error_code(&replies[0]), ErrorCode::BadRequest);
        // The connection and the pairing are as before.
        assert_eq!(state.paired_devices("wks_1").len(), 1);
        let accepted = send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        assert!(matches!(accepted, RelayFrame::EventAccepted { .. }), "{accepted:?}");
    }

    #[test]
    fn a_device_belongs_to_one_workstation() {
        let mut state = new_state(settings());
        let mut rx1 = connect(&mut state, "wks_1", 1);
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx1, "wks_1", DEV_A.as_str(), 7);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        // Another workstation cannot send to the device, accept it, or
        // revoke it.
        let foreign = send(&mut state, T0, "wks_2", "evt_2", &[DEV_A.as_str()], T0 + 60_000);
        assert_eq!(error_code(&foreign), ErrorCode::NotFound);
        let slot = open_slot(&mut state, T0, "wks_2");
        let accept = WorkstationFrame::PairAccept { slot_id: slot, device: device(DEV_A.as_str(), 7) };
        assert_eq!(error_code(&state.handle_frame(T0, "wks_2", accept, "")[0]), ErrorCode::BadRequest);
        assert!(state.paired_devices("wks_2").is_empty());
        state.handle_frame(T0, "wks_2", WorkstationFrame::DeviceRevoke { device_id: DEV_A.as_str().into() }, "");
        let queue = state.device_events(T0, DEV_A.as_str(), 0).unwrap();
        assert!(queue.paired);
        assert_eq!(queue.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(), ["evt_1"]);
        // The decision goes to the device's own workstation.
        state.decision(T0, DEV_A.as_str(), "evt_1", vec![5]).unwrap();
        assert!(matches!(rx1.try_recv(), Ok(RelayFrame::Decision { .. })));
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn the_quota_counts_deliveries_and_refuses_whole_sends() {
        let mut state = new_state(Settings { pushes_limit: Some(3), ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        let first = send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str(), DEV_B.as_str()], T0 + 60_000);
        assert!(matches!(first, RelayFrame::EventAccepted { quota, .. }
            if quota.pushes_used == 2 && quota.pushes_limit == Some(3)));
        // Two more deliveries would pass the limit: nothing is queued.
        let over = send(&mut state, T0, "wks_1", "evt_2", &[DEV_A.as_str(), DEV_B.as_str()], T0 + 60_000);
        assert_eq!(error_code(&over), ErrorCode::QuotaExceeded);
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().events.len(), 1);
        let last = send(&mut state, T0, "wks_1", "evt_3", &[DEV_A.as_str()], T0 + 60_000);
        assert!(matches!(last, RelayFrame::EventAccepted { quota, .. } if quota.pushes_used == 3));
        let full = send(&mut state, T0, "wks_1", "evt_4", &[DEV_A.as_str()], T0 + 60_000);
        assert_eq!(error_code(&full), ErrorCode::QuotaExceeded);
        // The count is per workstation.
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", DEV_C.as_str(), 9);
        let other = send(&mut state, T0, "wks_2", "evt_5", &[DEV_C.as_str()], T0 + 60_000);
        assert!(matches!(other, RelayFrame::EventAccepted { quota, .. } if quota.pushes_used == 1));
    }

    #[test]
    fn event_sends_are_validated() {
        let mut state =
            new_state(Settings { limits: Limits { max_ciphertext_bytes: 8, ..Limits::default() }, ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        assert_eq!(error_code(&send(&mut state, T0, "wks_1", "evt_1", &[], T0 + 1000)), ErrorCode::BadRequest);
        assert_eq!(
            error_code(&send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str(), DEV_A.as_str()], T0 + 1000)),
            ErrorCode::BadRequest
        );
        assert_eq!(
            error_code(&send(&mut state, T0, "wks_1", "evt/1", &[DEV_A.as_str()], T0 + 1000)),
            ErrorCode::BadRequest
        );
        assert_eq!(
            error_code(&send(&mut state, T0, "wks_1", "evt_too_long_for_cap", &[DEV_A.as_str()], T0 + 1000)),
            ErrorCode::TooLarge
        );
        assert!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().events.is_empty());
    }

    #[test]
    fn blobs_are_stored_only_with_the_announced_size_and_hash() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", DEV_B.as_str(), 8);

        let data = b"ciphertext bytes".to_vec();
        let hash: [u8; 32] = Sha256::digest(&data).into();
        let request =
            |size: u64| WorkstationFrame::BlobRequest { request_id: "r1".into(), size, ciphertext_sha256: hash };
        let replies = state.handle_frame(T0, "wks_1", request(data.len() as u64), "http://relay.test");
        let [RelayFrame::BlobTicket { blob_id, upload_url, expires_at_unix_ms, .. }] = replies.as_slice() else {
            panic!("expected blob.ticket, got {replies:?}");
        };
        assert_eq!(upload_url, &format!("http://relay.test/v1/blobs/{blob_id}"));
        assert_eq!(*expires_at_unix_ms, T0 + 3_600_000);
        assert_eq!(state.blob_upload_size(T0, blob_id).unwrap(), data.len() as u64);

        // Not uploaded yet.
        assert_eq!(state.blob_get(T0, DEV_A.as_str(), blob_id).unwrap_err().code, ErrorCode::NotFound);
        let mut wrong = data.clone();
        wrong[0] ^= 1;
        assert_eq!(state.blob_put(T0, blob_id, wrong).unwrap_err().code, ErrorCode::BadRequest);
        assert_eq!(state.blob_put(T0, blob_id, data[1..].to_vec()).unwrap_err().code, ErrorCode::BadRequest);
        assert_eq!(state.blob_get(T0, DEV_A.as_str(), blob_id).unwrap_err().code, ErrorCode::NotFound);
        state.blob_put(T0, blob_id, data.clone()).unwrap();
        assert_eq!(state.blob_get(T0, DEV_A.as_str(), blob_id).unwrap(), data);
        // A device of another workstation cannot fetch it.
        assert_eq!(state.blob_get(T0, DEV_B.as_str(), blob_id).unwrap_err().code, ErrorCode::NotFound);
        // It is gone after its lifetime.
        assert_eq!(state.blob_get(T0 + 3_600_001, DEV_A.as_str(), blob_id).unwrap_err().code, ErrorCode::NotFound);

        let too_big = state.handle_frame(T0, "wks_1", request(u64::MAX), "");
        assert_eq!(error_code(&too_big[0]), ErrorCode::TooLarge);
        let empty = state.handle_frame(T0, "wks_1", request(0), "");
        assert_eq!(error_code(&empty[0]), ErrorCode::BadRequest);
    }

    #[test]
    fn a_late_request_cannot_put_an_old_push_registration_back() {
        let fcm = |token: &str| PushRegistration::Fcm { token: Some(token.into()), app_id: None, live_activity: false };
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        // The pairing request registers "none". It carries no timestamp.
        let slot = open_slot(&mut state, T0, "wks_1");
        let mut request = complete(DEV_A.as_str(), 7);
        request.push = Some(PushRegistration::None);
        state.pair_complete(T0, &slot, request).unwrap();
        assert!(matches!(rx.try_recv(), Ok(RelayFrame::PairCompleted { .. })));
        let held = |state: &State| {
            let device = &state.devices[DEV_A.as_str()];
            (device.push.clone(), device.push_set_at_unix_ms)
        };
        assert_eq!(held(&state), (Some(PushRegistration::None), 0));

        // Any signed request is newer than the pairing request.
        state.set_push(T0, DEV_A.as_str(), T0 + 10, fcm("first")).unwrap();
        assert_eq!(held(&state), (Some(fcm("first")), T0 + 10));
        state.set_push(T0, DEV_A.as_str(), T0 + 20, fcm("second")).unwrap();
        assert_eq!(held(&state), (Some(fcm("second")), T0 + 20));

        // The first request arrives again, late: refused, nothing changes.
        let stale = state.set_push(T0, DEV_A.as_str(), T0 + 10, fcm("first")).unwrap_err();
        assert_eq!(stale.code, ErrorCode::Expired);
        // One millisecond older, and another registration under the same
        // timestamp, are refused as well.
        assert_eq!(state.set_push(T0, DEV_A.as_str(), T0 + 19, fcm("x")).unwrap_err().code, ErrorCode::Expired);
        assert_eq!(state.set_push(T0, DEV_A.as_str(), T0 + 20, fcm("x")).unwrap_err().code, ErrorCode::Expired);
        assert_eq!(held(&state), (Some(fcm("second")), T0 + 20));
        // The newest request sent again is not an error, and changes nothing.
        state.set_push(T0, DEV_A.as_str(), T0 + 20, fcm("second")).unwrap();
        assert_eq!(held(&state), (Some(fcm("second")), T0 + 20));

        // Turning push off is a registration: an older request does not
        // turn it on again.
        state.set_push(T0, DEV_A.as_str(), T0 + 30, PushRegistration::None).unwrap();
        assert_eq!(state.set_push(T0, DEV_A.as_str(), T0 + 20, fcm("second")).unwrap_err().code, ErrorCode::Expired);
        assert_eq!(held(&state), (Some(PushRegistration::None), T0 + 30));

        // A browser's registration replaces it like any other.
        let web = PushRegistration::WebPush {
            endpoint: "https://push.example.net/wpush/v2/abc".into(),
            p256dh: [&[4u8][..], &[7u8; 64]].concat(),
            auth: vec![9; 16],
            key_id: crate::development_web_push_key().key_id,
        };
        state.set_push(T0, DEV_A.as_str(), T0 + 40, web.clone()).unwrap();
        assert_eq!(held(&state), (Some(web), T0 + 40));
        // An unknown device is refused as everywhere.
        assert_eq!(state.set_push(T0, DEV_B.as_str(), T0 + 50, fcm("x")).unwrap_err().code, ErrorCode::Unauthorized);
    }

    #[test]
    fn a_push_registration_is_logged_without_its_secrets() {
        let web = PushRegistration::WebPush {
            endpoint: "https://push.example.net/wpush/v2/capability-part?x=1".into(),
            p256dh: [&[4u8][..], &[7u8; 64]].concat(),
            auth: vec![9; 16],
            key_id: crate::development_web_push_key().key_id,
        };
        let line = describe_push("dev_1", &web);
        assert!(line.contains("service=web_push") && line.contains("push.example.net"), "{line}");
        assert!(!line.contains("capability-part") && !line.contains("x=1"), "{line}");
        let apns = PushRegistration::Apns {
            token: Some("secret-token".into()),
            app_id: Some("com.example.app".into()),
            live_activity: Some(LiveActivityTokens {
                start_token: Some("secret-start".into()),
                updates: vec![LiveActivityUpdate { activity_id: "act_1".into(), token: "secret-update".into() }],
            }),
            environment: None,
        };
        let line = describe_push("dev_1", &apns);
        assert!(line.contains("token=present") && line.contains("com.example.app"), "{line}");
        assert!(line.contains("start_token=present") && line.contains("updates=1"), "{line}");
        assert!(!line.contains("secret-"), "{line}");
    }

    fn card_state(device_id: &str, byte: u8) -> DeviceCardState {
        DeviceCardState {
            device_id: device_id.to_owned(),
            full: vec![byte; latch_proto::card::SEALED_CARD_FULL_LEN],
            short: vec![byte; latch_proto::card::SEALED_CARD_SHORT_LEN],
        }
    }

    fn card_update(states: Vec<DeviceCardState>) -> WorkstationFrame {
        WorkstationFrame::LiveActivityUpdate { needed: true, states }
    }

    fn fcm(live_activity: bool) -> PushRegistration {
        PushRegistration::Fcm { token: None, app_id: None, live_activity }
    }

    /// The state a device gets: its first byte, and since when the
    /// workstation is away.
    fn card_of(state: &mut State, now: u64, device_id: &str) -> Option<(u8, Option<u64>)> {
        let entry = state.device_events(now, device_id, 0).unwrap().live_activity?;
        assert_eq!(entry.state.len(), latch_proto::card::SEALED_CARD_FULL_LEN);
        Some((entry.state[0], entry.away_since_unix_ms))
    }

    #[test]
    fn a_workstation_hears_who_wants_the_card_after_a_login_and_at_every_change() {
        let mut state = new_state(settings());
        let (a, b) = (DEV_A.as_str(), DEV_B.as_str());
        let wanted = |ids: &[&str]| RelayFrame::LiveActivityWanted {
            device_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
        };
        let mut rx = connect(&mut state, "wks_1", 1);
        // A phone that says so while it pairs counts once it is accepted.
        let slot = open_slot(&mut state, T0, "wks_1");
        state.pair_complete(T0, &slot, PairCompleteRequest { push: Some(fcm(true)), ..complete(a, 7) }).unwrap();
        assert!(matches!(rx.try_recv(), Ok(RelayFrame::PairCompleted { .. })));
        assert!(rx.try_recv().is_err());
        let accept = WorkstationFrame::PairAccept { slot_id: slot, device: device(a, 7) };
        assert!(state.handle_frame(T0, "wks_1", accept, "").is_empty());
        assert_eq!(rx.try_recv(), Ok(wanted(&[a])));
        // One that does not want it is no change, nor is a new token.
        pair(&mut state, &mut rx, "wks_1", b, 8);
        state.set_push(T0, b, T0 + 1, fcm(false)).unwrap();
        let token = PushRegistration::Fcm { token: Some("t".into()), app_id: None, live_activity: true };
        state.set_push(T0, a, T0 + 1, token).unwrap();
        assert!(rx.try_recv().is_err());
        state.set_push(T0, b, T0 + 2, fcm(true)).unwrap();
        let mut both = [a, b];
        both.sort();
        assert_eq!(rx.try_recv(), Ok(wanted(&both)));
        // A change while the workstation is away is in the first word of the
        // next login, which is the last of its frames.
        drop(rx);
        state.set_push(T0, a, T0 + 3, PushRegistration::None).unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        assert_eq!(frames.last(), Some(&wanted(&[b])));
        state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: b.into() }, "");
        assert_eq!(rx.try_recv(), Ok(wanted(&[])));
        // An older relay says nothing.
        let mut old = new_state(Settings { new_frames: false, ..settings() });
        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = old.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        assert!(matches!(frames.as_slice(), [RelayFrame::HelloAck { features, .. }] if features.is_empty()));
        let replies = old.handle_frame(T0, "wks_1", card_update(vec![]), "");
        assert_eq!(error_code(&replies[0]), ErrorCode::BadRequest);
    }

    #[test]
    fn the_newest_states_replace_all_that_were_there() {
        let mut state = new_state(settings());
        let (a, b, c) = (DEV_A.as_str(), DEV_B.as_str(), DEV_C.as_str());
        let mut rx = connect(&mut state, "wks_1", 1);
        let mut other = connect(&mut state, "wks_2", 2);
        for (id, key) in [(a, 7), (b, 8)] {
            pair(&mut state, &mut rx, "wks_1", id, key);
            state.set_push(T0, id, T0 + 1, fcm(true)).unwrap();
            assert!(matches!(rx.try_recv(), Ok(RelayFrame::LiveActivityWanted { .. })));
        }
        pair(&mut state, &mut other, "wks_2", c, 9);
        state.set_push(T0, c, T0 + 1, fcm(true)).unwrap();
        assert_eq!(card_of(&mut state, T0, a), None);

        // Another workstation's device gets nothing from this one.
        let all = vec![card_state(a, 1), card_state(b, 1), card_state(c, 1)];
        assert!(state.handle_frame(T0, "wks_1", card_update(all), "").is_empty(), "no answer when all is well");
        assert_eq!([a, b, c].map(|id| card_of(&mut state, T0, id)), [Some((1, None)), Some((1, None)), None]);
        assert!(state.handle_frame(T0, "wks_1", card_update(vec![card_state(a, 2)]), "").is_empty());
        assert_eq!([a, b].map(|id| card_of(&mut state, T0, id)), [Some((2, None)), None]);

        // A frame that is refused changes nothing.
        let twice = card_update(vec![card_state(a, 3), card_state(a, 3)]);
        let mut cut = card_state(a, 3);
        cut.short.pop();
        let not_needed = WorkstationFrame::LiveActivityUpdate { needed: false, states: vec![card_state(a, 3)] };
        for bad in [twice, card_update(vec![cut]), not_needed] {
            assert_eq!(error_code(&state.handle_frame(T0, "wks_1", bad, "")[0]), ErrorCode::BadRequest);
        }
        assert_eq!(card_of(&mut state, T0, a), Some((2, None)));

        // Not wanted any more, and wanted again: the old state is gone.
        state.set_push(T0, a, T0 + 2, fcm(false)).unwrap();
        assert_eq!(card_of(&mut state, T0, a), None);
        state.handle_frame(T0, "wks_1", card_update(vec![card_state(a, 4)]), "");
        state.set_push(T0, a, T0 + 3, fcm(true)).unwrap();
        assert_eq!(card_of(&mut state, T0, a), None);
        // The workstation says that no card is needed.
        state.handle_frame(T0, "wks_1", card_update(vec![card_state(a, 5)]), "");
        let not_needed = WorkstationFrame::LiveActivityUpdate { needed: false, states: Vec::new() };
        state.handle_frame(T0, "wks_1", not_needed, "");
        assert_eq!(card_of(&mut state, T0, a), None);
    }

    #[test]
    fn the_states_of_a_workstation_that_is_away_say_so_and_last_an_hour() {
        let (tx, _rx) = mpsc::channel(16);
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        let a = DEV_A.as_str();
        pair(&mut state, &mut rx, "wks_1", a, 7);
        state.set_push(T0, a, T0 + 1, fcm(true)).unwrap();
        let said = T0 + 1000;
        state.handle_frame(said, "wks_1", card_update(vec![card_state(a, 1)]), "");
        // Silent for longer than its pings allow, on a connection that
        // nobody closed.
        assert_eq!(card_of(&mut state, said + AWAY_AFTER_MS - 1, a), Some((1, None)));
        assert_eq!(card_of(&mut state, said + AWAY_AFTER_MS, a), Some((1, Some(said))));
        // Any frame shows that it is there.
        let heard = said + AWAY_AFTER_MS + 1000;
        state.handle_frame(heard, "wks_1", WorkstationFrame::Ping { t: 1 }, "");
        assert_eq!(card_of(&mut state, heard, a), Some((1, None)));
        // Its connection ends.
        let Some(id) = state.workstations["wks_1"].line.connection().map(|c| c.id) else { panic!("connected") };
        state.disconnect("wks_1", id);
        assert_eq!(card_of(&mut state, heard, a), Some((1, Some(heard))));
        assert_eq!(card_of(&mut state, heard + CARD_KEEP_MS - 1, a), Some((1, Some(heard))));
        // It is back: the state holds until it says another.
        let back = heard + CARD_KEEP_MS - 1;
        let (id, _) = state.hello(back, "wks_1", &[1; 32], tx).unwrap();
        assert_eq!(card_of(&mut state, back, a), Some((1, None)));
        state.disconnect("wks_1", id);
        assert_eq!(card_of(&mut state, back + CARD_KEEP_MS, a), None);
    }

    #[test]
    fn the_card_costs_nothing_and_is_no_event() {
        let mut state = new_state(Settings { pushes_limit: Some(1), ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        let a = DEV_A.as_str();
        pair(&mut state, &mut rx, "wks_1", a, 7);
        state.set_push(T0, a, T0 + 1, fcm(true)).unwrap();
        for byte in 1..50 {
            assert!(state.handle_frame(T0, "wks_1", card_update(vec![card_state(a, byte)]), "").is_empty());
        }
        assert!(state.device_events(T0, a, 0).unwrap().events.is_empty());
        let reply = send(&mut state, T0, "wks_1", "evt_1", &[a], T0 + 60_000);
        assert!(matches!(reply, RelayFrame::EventAccepted { quota, .. } if quota.pushes_used == 1));
        assert_eq!(state.device_events(T0, a, 0).unwrap().events[0].seq, 1);
    }

    fn web_push(key_id: &str) -> PushRegistration {
        PushRegistration::WebPush {
            endpoint: "https://push.example.net/wpush/v2/abc".into(),
            p256dh: [&[4u8][..], &[7u8; 64]].concat(),
            auth: vec![9; 16],
            key_id: key_id.into(),
        }
    }

    #[test]
    fn a_subscription_for_another_key_is_refused_and_changes_nothing() {
        let current = crate::development_web_push_key().key_id;
        let fcm = PushRegistration::Fcm { token: Some("t".into()), app_id: None, live_activity: false };
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);

        // In the pairing request it makes the whole request invalid, and
        // the slot can still be answered.
        let slot = open_slot(&mut state, T0, "wks_1");
        let mut request = complete(DEV_A.as_str(), 7);
        request.push = Some(web_push("wpk_old"));
        assert_eq!(state.pair_complete(T0, &slot, request.clone()).unwrap_err().code, ErrorCode::BadRequest);
        assert!(rx.try_recv().is_err(), "the workstation is told nothing");
        request.push = Some(web_push(&current));
        state.pair_complete(T0, &slot, request).unwrap();

        // In a signed request: 404, and neither the registration nor its
        // timestamp moves. An older request is still judged by the one the
        // relay holds.
        state.set_push(T0, DEV_A.as_str(), T0 + 10, fcm.clone()).unwrap();
        let refused = state.set_push(T0, DEV_A.as_str(), T0 + 30, web_push("wpk_old")).unwrap_err();
        assert_eq!(refused.code, ErrorCode::NotFound);
        let device = &state.devices[DEV_A.as_str()];
        assert_eq!((device.push.as_ref(), device.push_set_at_unix_ms), (Some(&fcm), T0 + 10));
        state.set_push(T0, DEV_A.as_str(), T0 + 20, web_push(&current)).unwrap();

        // A relay without a key takes no browser at all.
        let mut state = new_state(Settings { web_push_key: None, ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        assert_eq!(state.web_push_key().unwrap_err().code, ErrorCode::NotFound);
        let refused = state.set_push(T0, DEV_A.as_str(), T0 + 10, web_push(&current)).unwrap_err();
        assert_eq!(refused.code, ErrorCode::NotFound);
        state.set_push(T0, DEV_A.as_str(), T0 + 10, fcm).unwrap();
    }

    #[test]
    fn an_answer_with_a_full_page_says_whether_there_is_more() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        assert!(!state.device_events(T0, DEV_A.as_str(), 0).unwrap().more);
        for n in 0..EVENTS_PAGE + 1 {
            send(&mut state, T0, "wks_1", &format!("evt_{n}"), &[DEV_A.as_str()], T0 + 60_000);
        }
        let first = state.device_events(T0, DEV_A.as_str(), 0).unwrap();
        assert_eq!((first.events.len(), first.more), (EVENTS_PAGE, true));
        assert!(first.events.windows(2).all(|pair| pair[0].seq < pair[1].seq), "in the order of seq");
        let last = first.events.last().unwrap().seq;
        let second = state.device_events(T0, DEV_A.as_str(), last).unwrap();
        assert_eq!((second.events.len(), second.more), (1, false));
        // Exactly a full page is all there is.
        assert!(!state.device_events(T0, DEV_A.as_str(), 1).unwrap().more);
    }

    #[test]
    fn one_event_is_served_to_its_device_while_it_waits() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", DEV_A.as_str(), 7);
        pair(&mut state, &mut rx, "wks_1", DEV_B.as_str(), 8);
        send(&mut state, T0, "wks_1", "evt_1", &[DEV_A.as_str()], T0 + 60_000);
        send(&mut state, T0, "wks_1", "evt_2", &[DEV_A.as_str()], T0 + 30_000);

        let listed = state.device_events(T0, DEV_A.as_str(), 0).unwrap().events;
        assert_eq!(state.device_event(T0, DEV_A.as_str(), "evt_1").unwrap(), listed[0]);
        // Again: reading takes nothing away.
        assert_eq!(state.device_event(T0, DEV_A.as_str(), "evt_1").unwrap(), listed[0]);
        assert_eq!(state.device_events(T0, DEV_A.as_str(), 0).unwrap().events, listed);

        // The same words for everything that is not there for this device.
        let nothing = state.device_event(T0, DEV_A.as_str(), "evt_9").unwrap_err();
        assert_eq!(nothing.code, ErrorCode::NotFound);
        assert_eq!(state.device_event(T0, DEV_B.as_str(), "evt_1").unwrap_err(), nothing);
        assert_eq!(state.device_event(T0 + 30_001, DEV_A.as_str(), "evt_2").unwrap_err(), nothing);
        let over = WorkstationFrame::EventResolved { event_id: "evt_1".into(), deliveries: Vec::new() };
        state.handle_frame(T0, "wks_1", over, "");
        assert_eq!(state.device_event(T0, DEV_A.as_str(), "evt_1").unwrap_err(), nothing);

        assert_eq!(state.device_event(T0, DEV_A.as_str(), "a b").unwrap_err().code, ErrorCode::BadRequest);
        assert_eq!(state.device_event(T0, DEV_C.as_str(), "evt_1").unwrap_err().code, ErrorCode::Unauthorized);
    }

    #[test]
    fn open_slots_are_bounded() {
        let mut state = new_state(Settings { limits: Limits { max_open_slots: 2, ..Limits::default() }, ..settings() });
        let _rx = connect(&mut state, "wks_1", 1);
        open_slot(&mut state, T0, "wks_1");
        open_slot(&mut state, T0, "wks_1");
        let replies = state.handle_frame(T0, "wks_1", WorkstationFrame::PairInit { request_id: "r".into() }, "");
        assert_eq!(error_code(&replies[0]), ErrorCode::RateLimited);
        // Expired slots free their places.
        open_slot(&mut state, T0 + 300_001, "wks_1");
    }
}
