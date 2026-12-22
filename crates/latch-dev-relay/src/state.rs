//! Everything the relay remembers, and the rules for changing it.
//!
//! This module does no network I/O and reads no clock: every method takes the
//! current time, so the rules can be tested directly. It never looks inside a
//! ciphertext. To the relay an envelope is bytes with a destination.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use latch_proto::ids::{is_valid_id, new_id, BLOB_PREFIX, SLOT_PREFIX};
use latch_proto::phone::{DeviceEventsResponse, PairCompleteRequest, PushRegistration, QueuedEvent};
use latch_proto::relay::{Delivery, ErrorCode, Quota, RelayDevice, RelayFrame, WorkstationFrame};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::log::Log;
use crate::Limits;

/// Largest pairing handshake message. The handshake is one Noise message
/// carrying a small device description.
const MAX_HANDSHAKE_BYTES: usize = 4096;
/// Largest identifier of any kind.
/// How many resolved event identifiers are remembered per device.
const MAX_RESOLVED_PER_DEVICE: usize = 256;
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
    pub limits: Limits,
}

struct Connection {
    id: u64,
    tx: mpsc::Sender<RelayFrame>,
}

/// A frame waiting for a workstation that is not connected.
struct Held {
    frame: RelayFrame,
    expires_at_unix_ms: u64,
}

struct Workstation {
    identity_key: Vec<u8>,
    connection: Option<Connection>,
    held: VecDeque<Held>,
    pushes_used: u32,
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
    workstation_id: String,
    event: QueuedEvent,
}

struct Resolved {
    seq: u64,
    event_id: String,
    expires_at_unix_ms: u64,
}

struct Device {
    auth_key: Vec<u8>,
    /// Workstations this device answered or is paired with.
    links: BTreeMap<String, Link>,
    queue: VecDeque<Queued>,
    next_seq: u64,
    resolved: VecDeque<Resolved>,
    push: Option<PushRegistration>,
}

struct EventRecord {
    workstation_id: String,
    device_ids: Vec<String>,
    expires_at_unix_ms: u64,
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
    workstations: HashMap<String, Workstation>,
    slots: HashMap<String, Slot>,
    devices: HashMap<String, Device>,
    events: HashMap<String, EventRecord>,
    blobs: HashMap<String, Blob>,
}

fn error(code: ErrorCode, message: &str, reference: &str) -> RelayFrame {
    RelayFrame::Error { code, message: message.to_owned(), reference: Some(reference.to_owned()) }
}

impl State {
    pub(crate) fn new(settings: Settings, log: Arc<Log>, now: u64) -> Self {
        State {
            settings,
            log,
            period_ends_unix_ms: now + QUOTA_PERIOD_MS,
            next_connection_id: 1,
            workstations: HashMap::new(),
            slots: HashMap::new(),
            devices: HashMap::new(),
            events: HashMap::new(),
            blobs: HashMap::new(),
        }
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
            .filter(|(_, d)| d.links.get(workstation_id) == Some(&Link::Paired))
            .map(|(id, d)| RelayDevice { device_id: id.clone(), auth_key: d.auth_key.clone() })
            .collect();
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        devices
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
            device.resolved.retain(|r| now <= r.expires_at_unix_ms);
        }
        let expired: Vec<String> =
            self.slots.iter().filter(|(_, s)| now > s.expires_at_unix_ms).map(|(id, _)| id.clone()).collect();
        for slot_id in expired {
            self.remove_slot(&slot_id);
        }
        self.blobs.retain(|_, b| now <= b.expires_at_unix_ms);
        for workstation in self.workstations.values_mut() {
            workstation.held.retain(|h| now <= h.expires_at_unix_ms);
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
                .and_then(|d| d.links.get(&slot.workstation_id))
                .is_some_and(|link| *link == Link::Pending { slot_id: slot_id.to_owned() });
            if waiting_on_this_slot {
                self.unlink(&device.device_id, &slot.workstation_id);
            }
        }
    }

    /// Ends the relation between a device and a workstation. A device with no
    /// relation left is forgotten, with its queue and push registration.
    fn unlink(&mut self, device_id: &str, workstation_id: &str) {
        let Some(device) = self.devices.get_mut(device_id) else { return };
        device.links.remove(workstation_id);
        device.queue.retain(|q| q.workstation_id != workstation_id);
        let forgotten = device.links.is_empty();
        for record in self.events.values_mut() {
            if record.workstation_id == workstation_id {
                record.device_ids.retain(|id| id != device_id);
            }
        }
        if forgotten {
            self.devices.remove(device_id);
            self.log.line(format!("device {device_id}: forgotten, push registration dropped"));
        }
    }

    // ----- workstation connection -----

    /// Registers an authenticated connection. The caller has already verified
    /// the hello signature against `identity_key`.
    ///
    /// Returns the connection number and the frames to send first:
    /// `hello_ack`, then anything held while the workstation was away.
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
                        connection: None,
                        held: VecDeque::new(),
                        pushes_used: 0,
                    },
                );
                self.log.line(format!("workstation {workstation_id}: registered on first use"));
            }
        }
        let connection_id = self.next_connection_id;
        self.next_connection_id += 1;
        let ack = RelayFrame::HelloAck {
            account_id: format!("dev_{workstation_id}"),
            tier: "dev".to_owned(),
            quota: self.quota(workstation_id),
            features: self.settings.features.clone(),
            server_time_unix_ms: now,
            devices: self.paired_devices(workstation_id),
        };
        let workstation = self.workstations.get_mut(workstation_id).expect("inserted above");
        if workstation.connection.is_some() {
            self.log.line(format!("workstation {workstation_id}: a new connection replaces the old one"));
        }
        // Dropping the old sender ends the old connection's task.
        workstation.connection = Some(Connection { id: connection_id, tx });
        let mut frames = vec![ack];
        frames.extend(workstation.held.drain(..).map(|h| h.frame));
        self.log.line(format!("workstation {workstation_id}: connected, {} held frame(s) delivered", frames.len() - 1));
        Ok((connection_id, frames))
    }

    /// Forgets a connection, unless a newer one already replaced it.
    pub(crate) fn disconnect(&mut self, workstation_id: &str, connection_id: u64) {
        if let Some(workstation) = self.workstations.get_mut(workstation_id) {
            if workstation.connection.as_ref().is_some_and(|c| c.id == connection_id) {
                workstation.connection = None;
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
        if let Some(connection) = &workstation.connection {
            match connection.tx.try_send(frame) {
                Ok(()) => return Ok(()),
                // The socket is gone or not reading. Treat it as disconnected.
                Err(mpsc::error::TrySendError::Full(f)) | Err(mpsc::error::TrySendError::Closed(f)) => {
                    workstation.connection = None;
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
        self.prune(now);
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
            WorkstationFrame::PairReject { slot_id } => {
                if self.slots.get(&slot_id).is_some_and(|s| s.workstation_id == workstation_id) {
                    self.remove_slot(&slot_id);
                    self.log.line(format!("slot {slot_id}: rejected by workstation {workstation_id}"));
                }
                Vec::new()
            }
            WorkstationFrame::EventSend { event_id, kind, urgency, expires_at_unix_ms, deliveries, live_activity } => {
                match self.event_send(now, workstation_id, &event_id, kind, expires_at_unix_ms, deliveries) {
                    Ok(pushed) => {
                        for (device_id, bytes, service) in pushed {
                            self.log.line(format!(
                                "would push to {device_id} via {service}: event {event_id} kind={kind:?} \
                                 urgency={urgency:?} ciphertext={bytes} bytes"
                            ));
                        }
                        if let Some(state) = live_activity {
                            self.log.line(format!(
                                "would update Live Activity: status={:?} pending={} running={}",
                                state.status, state.pending_count, state.running_count
                            ));
                        }
                        vec![RelayFrame::EventAccepted { event_id, quota: self.quota(workstation_id) }]
                    }
                    Err(refusal) => vec![error(refusal.code, &refusal.message, &event_id)],
                }
            }
            WorkstationFrame::EventResolved { event_id } => {
                self.event_resolved(workstation_id, &event_id);
                Vec::new()
            }
            WorkstationFrame::BlobRequest { request_id, size, ciphertext_sha256 } => {
                self.blob_request(now, workstation_id, request_id, size, ciphertext_sha256, upload_base)
            }
            WorkstationFrame::DeviceRevoke { device_id } => {
                if self.devices.get(&device_id).is_some_and(|d| d.links.contains_key(workstation_id)) {
                    self.unlink(&device_id, workstation_id);
                    self.log.line(format!("device {device_id}: revoked by workstation {workstation_id}"));
                }
                // Answered even when the device was not known: the state the
                // workstation asked for holds either way.
                vec![RelayFrame::DeviceRevoked { device_id }]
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
        if request.handshake.is_empty() || request.handshake.len() > MAX_HANDSHAKE_BYTES {
            return Err(Refusal::new(ErrorCode::BadRequest, "handshake is empty or too long"));
        }
        match self.devices.get(&device.device_id) {
            Some(known) if known.auth_key != device.auth_key => {
                return Err(Refusal::new(ErrorCode::Unauthorized, "this device_id is registered with a different key"));
            }
            Some(_) => {}
            None if self.devices.len() >= self.settings.limits.max_devices => {
                return Err(Refusal::new(ErrorCode::RateLimited, "too many devices are registered"));
            }
            None => {}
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
        let entry = self.devices.entry(device.device_id.clone()).or_insert_with(|| Device {
            auth_key: device.auth_key.clone(),
            links: BTreeMap::new(),
            queue: VecDeque::new(),
            next_seq: 1,
            resolved: VecDeque::new(),
            push: None,
        });
        if entry.links.get(&workstation_id) != Some(&Link::Paired) {
            entry.links.insert(workstation_id.clone(), Link::Pending { slot_id: slot_id.to_owned() });
        }
        if let Some(push) = request.push {
            self.log.line(describe_push(&device.device_id, &push));
            entry.push = Some(push);
        }
        self.log.line(format!(
            "slot {slot_id}: answered by device {}, waiting for workstation {workstation_id}",
            device.device_id
        ));
        let slot = self.slots.get_mut(slot_id).expect("looked up above");
        slot.completed = Some(device);
        slot.expires_at_unix_ms = accept_by;
        Ok(())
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
        self.slots.remove(slot_id);
        if let Some(entry) = self.devices.get_mut(&device.device_id) {
            entry.links.insert(workstation_id.to_owned(), Link::Paired);
        }
        self.log.line(format!("device {}: paired with workstation {workstation_id}", device.device_id));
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
        kind: latch_proto::relay::DeliveryKind,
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
                .filter(|d| d.links.get(workstation_id) == Some(&Link::Paired))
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
            let service = match device.push.as_ref().map(|p| p.service) {
                Some(latch_proto::phone::PushService::Apns) => "apns",
                Some(latch_proto::phone::PushService::Fcm) => "fcm",
                Some(latch_proto::phone::PushService::None) | None => "no push service (the device polls)",
            };
            pushed.push((delivery.device_id.clone(), delivery.ciphertext.len(), service.to_owned()));
            device.queue.push_back(Queued {
                workstation_id: workstation_id.to_owned(),
                event: QueuedEvent {
                    seq,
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
            EventRecord { workstation_id: workstation_id.to_owned(), device_ids, expires_at_unix_ms },
        );
        if let Some(workstation) = self.workstations.get_mut(workstation_id) {
            workstation.pushes_used = used.saturating_add(pushes);
        }
        Ok(pushed)
    }

    /// Clears an event on every device it went to. Unknown, expired and
    /// foreign events are ignored.
    fn event_resolved(&mut self, workstation_id: &str, event_id: &str) {
        if self.events.get(event_id).is_none_or(|e| e.workstation_id != workstation_id) {
            return;
        }
        let record = self.remove_event(event_id).expect("looked up above");
        for device_id in &record.device_ids {
            let Some(device) = self.devices.get_mut(device_id) else { continue };
            // A resolution takes a place in the device's counter, so that
            // `after` can tell old resolutions from new ones.
            let seq = device.next_seq;
            device.next_seq += 1;
            if device.resolved.len() >= MAX_RESOLVED_PER_DEVICE {
                device.resolved.pop_front();
            }
            device.resolved.push_back(Resolved {
                seq,
                event_id: event_id.to_owned(),
                expires_at_unix_ms: record.expires_at_unix_ms,
            });
            self.log.line(format!("would send a background push to {device_id}: event {event_id} resolved"));
        }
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

    pub(crate) fn set_push(&mut self, now: u64, device_id: &str, push: PushRegistration) -> Result<(), Refusal> {
        self.prune(now);
        let line = describe_push(device_id, &push);
        self.device_mut(device_id)?.push = Some(push);
        self.log.line(line);
        Ok(())
    }

    pub(crate) fn device_events(
        &mut self,
        now: u64,
        device_id: &str,
        after: u64,
    ) -> Result<DeviceEventsResponse, Refusal> {
        self.prune(now);
        let device = self.device_mut(device_id)?;
        Ok(DeviceEventsResponse {
            events: device
                .queue
                .iter()
                .filter(|q| q.event.seq > after)
                .take(EVENTS_PAGE)
                .map(|q| q.event.clone())
                .collect(),
            resolved: device.resolved.iter().filter(|r| r.seq > after).map(|r| r.event_id.clone()).collect(),
            paired: device.links.values().any(|link| *link == Link::Paired),
        })
    }

    /// Passes a sealed decision to the workstation that sent the event.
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
        // One answer for "no such event" and "not delivered to you", so a
        // device learns nothing about other devices' events.
        let record = self
            .events
            .get(event_id)
            .filter(|e| e.device_ids.iter().any(|id| id == device_id))
            .ok_or_else(|| Refusal::new(ErrorCode::NotFound, "no such event for this device"))?;
        let workstation_id = record.workstation_id.clone();
        let expires_at = record.expires_at_unix_ms;
        self.forward(
            &workstation_id,
            RelayFrame::Decision { event_id: event_id.to_owned(), device_id: device_id.to_owned(), ciphertext },
            expires_at,
        )?;
        self.log.line(format!("decision for event {event_id} from device {device_id}: passed on"));
        Ok(())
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
            .filter(|b| device.links.get(&b.workstation_id) == Some(&Link::Paired))
            .and_then(|b| b.data.clone())
            .ok_or_else(|| Refusal::new(ErrorCode::NotFound, "no such blob for this device"))
    }
}

/// A log line for a push registration. Tokens are not written out.
fn describe_push(device_id: &str, push: &PushRegistration) -> String {
    format!(
        "device {device_id}: push registration service={:?} token={} live_activity_token={} environment={:?}",
        push.service,
        if push.token.is_some() { "present" } else { "absent" },
        if push.live_activity_token.is_some() { "present" } else { "absent" },
        push.environment
    )
}

#[cfg(test)]
mod tests {
    use latch_proto::relay::{DeliveryKind, Urgency};

    use super::*;

    const T0: u64 = 1_800_000_000_000;

    fn settings() -> Settings {
        Settings {
            pushes_limit: None,
            features: Vec::new(),
            slot_ttl_ms: 300_000,
            blob_ttl_ms: 3_600_000,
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
            live_activity: None,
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
        assert!(
            matches!(&frames[..], [RelayFrame::HelloAck { tier, devices, .. }] if tier == "dev" && devices.is_empty())
        );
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
        assert!(state.workstations["wks_1"].connection.is_some());
        state.disconnect("wks_1", second);
        assert!(state.workstations["wks_1"].connection.is_none());
    }

    #[test]
    fn a_slot_is_answered_once_and_expires() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");

        assert_eq!(state.pair_complete(T0, "slot_other", complete("dev_a", 7)).unwrap_err().code, ErrorCode::NotFound);
        let mut short_key = complete("dev_a", 7);
        short_key.device.auth_key.pop();
        assert_eq!(state.pair_complete(T0, &slot, short_key).unwrap_err().code, ErrorCode::BadRequest);
        // A refused answer does not use the slot up.
        state.pair_complete(T0, &slot, complete("dev_a", 7)).unwrap();
        match rx.try_recv() {
            Ok(RelayFrame::PairCompleted { slot_id, device: d, handshake }) => {
                assert_eq!(slot_id, slot);
                assert_eq!(d, device("dev_a", 7));
                assert_eq!(handshake, vec![1, 2, 3]);
            }
            other => panic!("expected pair.completed, got {other:?}"),
        }
        assert_eq!(state.pair_complete(T0, &slot, complete("dev_b", 8)).unwrap_err().code, ErrorCode::Expired);

        let late = open_slot(&mut state, T0, "wks_1");
        assert_eq!(
            state.pair_complete(T0 + 300_001, &late, complete("dev_c", 9)).unwrap_err().code,
            ErrorCode::NotFound,
            "a slot is gone after five minutes"
        );
    }

    #[test]
    fn a_device_is_pending_until_the_workstation_accepts() {
        let mut state = new_state(settings());
        let _rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");
        assert_eq!(state.device_events(T0, "dev_a", 0).unwrap_err().code, ErrorCode::Unauthorized);
        state.pair_complete(T0, &slot, complete("dev_a", 7)).unwrap();
        let pending = state.device_events(T0, "dev_a", 0).unwrap();
        assert!(!pending.paired && pending.events.is_empty());

        // A pending device cannot be sent events.
        let refused = send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 1000);
        assert_eq!(error_code(&refused), ErrorCode::NotFound);

        // Accepting a different key than the one that answered is refused.
        let wrong = WorkstationFrame::PairAccept { slot_id: slot.clone(), device: device("dev_a", 8) };
        let replies = state.handle_frame(T0, "wks_1", wrong, "");
        assert_eq!(error_code(&replies[0]), ErrorCode::BadRequest);
        assert!(!state.device_events(T0, "dev_a", 0).unwrap().paired);

        // Another workstation cannot accept this slot.
        let _other = connect(&mut state, "wks_2", 2);
        let foreign = WorkstationFrame::PairAccept { slot_id: slot.clone(), device: device("dev_a", 7) };
        let replies = state.handle_frame(T0, "wks_2", foreign, "");
        assert_eq!(error_code(&replies[0]), ErrorCode::NotFound);

        let accept = WorkstationFrame::PairAccept { slot_id: slot, device: device("dev_a", 7) };
        assert!(state.handle_frame(T0, "wks_1", accept, "").is_empty());
        assert!(state.device_events(T0, "dev_a", 0).unwrap().paired);
        assert_eq!(state.paired_devices("wks_1"), vec![device("dev_a", 7)]);
    }

    #[test]
    fn a_rejected_or_unanswered_device_is_forgotten() {
        let mut state = new_state(settings());
        let _rx = connect(&mut state, "wks_1", 1);
        let slot = open_slot(&mut state, T0, "wks_1");
        state.pair_complete(T0, &slot, complete("dev_a", 7)).unwrap();
        state.handle_frame(T0, "wks_1", WorkstationFrame::PairReject { slot_id: slot }, "");
        assert_eq!(state.device_events(T0, "dev_a", 0).unwrap_err().code, ErrorCode::Unauthorized);

        let slot = open_slot(&mut state, T0, "wks_1");
        state.pair_complete(T0, &slot, complete("dev_b", 8)).unwrap();
        assert!(state.device_events(T0 + 300_000, "dev_b", 0).is_ok());
        assert_eq!(
            state.device_events(T0 + 300_001, "dev_b", 0).unwrap_err().code,
            ErrorCode::Unauthorized,
            "a pending device is dropped when the workstation never answers"
        );
    }

    #[test]
    fn a_known_device_id_cannot_be_claimed_with_another_key() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        let slot = open_slot(&mut state, T0, "wks_1");
        assert_eq!(state.pair_complete(T0, &slot, complete("dev_a", 9)).unwrap_err().code, ErrorCode::Unauthorized);
        assert_eq!(state.device_auth_key(T0, "dev_a"), Some(vec![7; 32]));
    }

    #[test]
    fn events_are_queued_in_order_with_the_relays_own_counter() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        pair(&mut state, &mut rx, "wks_1", "dev_b", 8);

        for (event, devices) in
            [("evt_1", &["dev_a", "dev_b"][..]), ("evt_2", &["dev_a"]), ("evt_3", &["dev_a", "dev_b"])]
        {
            let reply = send(&mut state, T0, "wks_1", event, devices, T0 + 60_000);
            assert!(matches!(reply, RelayFrame::EventAccepted { event_id, .. } if event_id == event));
        }
        let a = state.device_events(T0, "dev_a", 0).unwrap();
        assert_eq!(
            a.events.iter().map(|e| (e.seq, e.event_id.as_str())).collect::<Vec<_>>(),
            [(1, "evt_1"), (2, "evt_2"), (3, "evt_3")]
        );
        assert_eq!(a.events[1].ciphertext, b"evt_2");
        // Each device has its own counter.
        let b = state.device_events(T0, "dev_b", 0).unwrap();
        assert_eq!(
            b.events.iter().map(|e| (e.seq, e.event_id.as_str())).collect::<Vec<_>>(),
            [(1, "evt_1"), (2, "evt_3")]
        );
        // `after` pages.
        let later = state.device_events(T0, "dev_a", 1).unwrap();
        assert_eq!(later.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [2, 3]);
        assert!(state.device_events(T0, "dev_a", 3).unwrap().events.is_empty());
    }

    #[test]
    fn a_repeated_event_is_accepted_once() {
        let mut state = new_state(Settings { pushes_limit: Some(10), ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 60_000);
        let again = send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 60_000);
        assert!(matches!(again, RelayFrame::EventAccepted { quota, .. } if quota.pushes_used == 1));
        assert_eq!(state.device_events(T0, "dev_a", 0).unwrap().events.len(), 1);
        // Another workstation cannot reuse the identifier.
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", "dev_b", 8);
        let foreign = send(&mut state, T0, "wks_2", "evt_1", &["dev_b"], T0 + 60_000);
        assert_eq!(error_code(&foreign), ErrorCode::BadRequest);
    }

    #[test]
    fn resolved_events_leave_the_queue_and_are_listed() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 60_000);
        send(&mut state, T0, "wks_1", "evt_2", &["dev_a"], T0 + 60_000);
        state.handle_frame(T0, "wks_1", WorkstationFrame::EventResolved { event_id: "evt_1".into() }, "");

        let all = state.device_events(T0, "dev_a", 0).unwrap();
        assert_eq!(all.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(), ["evt_2"]);
        assert_eq!(all.resolved, ["evt_1"]);
        // A phone that had seen both events still learns of the resolution.
        let seen_both = state.device_events(T0, "dev_a", 2).unwrap();
        assert!(seen_both.events.is_empty());
        assert_eq!(seen_both.resolved, ["evt_1"]);
        // The next event moves the phone past it.
        send(&mut state, T0, "wks_1", "evt_3", &["dev_a"], T0 + 60_000);
        let next = state.device_events(T0, "dev_a", 2).unwrap();
        let last = next.events.last().unwrap().seq;
        assert!(state.device_events(T0, "dev_a", last).unwrap().resolved.is_empty());
        // A decision for a resolved event is refused.
        assert_eq!(state.decision(T0, "dev_a", "evt_1", vec![1]).unwrap_err().code, ErrorCode::NotFound);
        // Resolving twice, or resolving another workstation's event, does nothing.
        let _rx2 = connect(&mut state, "wks_2", 2);
        state.handle_frame(T0, "wks_2", WorkstationFrame::EventResolved { event_id: "evt_2".into() }, "");
        assert_eq!(state.device_events(T0, "dev_a", 0).unwrap().events.len(), 2);
    }

    #[test]
    fn expired_events_are_dropped() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        send(&mut state, T0, "wks_1", "evt_short", &["dev_a"], T0 + 1000);
        send(&mut state, T0, "wks_1", "evt_long", &["dev_a"], T0 + 60_000);
        assert_eq!(state.device_events(T0 + 1000, "dev_a", 0).unwrap().events.len(), 2);
        let after = state.device_events(T0 + 1001, "dev_a", 0).unwrap();
        assert_eq!(after.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(), ["evt_long"]);
        assert_eq!(state.decision(T0 + 1001, "dev_a", "evt_short", vec![1]).unwrap_err().code, ErrorCode::NotFound);
        let stale = send(&mut state, T0 + 5000, "wks_1", "evt_stale", &["dev_a"], T0 + 4000);
        assert_eq!(error_code(&stale), ErrorCode::Expired);
    }

    #[test]
    fn decisions_reach_the_socket_or_wait_for_it() {
        let mut state =
            new_state(Settings { limits: Limits { max_held_frames: 2, ..Limits::default() }, ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        pair(&mut state, &mut rx, "wks_1", "dev_b", 8);
        for event in ["evt_1", "evt_2", "evt_3", "evt_4"] {
            send(&mut state, T0, "wks_1", event, &["dev_a"], T0 + 60_000);
        }

        state.decision(T0, "dev_a", "evt_1", vec![9, 9]).unwrap();
        match rx.try_recv() {
            Ok(RelayFrame::Decision { event_id, device_id, ciphertext }) => {
                assert_eq!((event_id.as_str(), device_id.as_str(), ciphertext), ("evt_1", "dev_a", vec![9, 9]));
            }
            other => panic!("expected a decision frame, got {other:?}"),
        }
        // Unknown event, and an event that went to another device.
        assert_eq!(state.decision(T0, "dev_a", "evt_none", vec![1]).unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(state.decision(T0, "dev_b", "evt_1", vec![1]).unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(state.decision(T0, "dev_zzz", "evt_1", vec![1]).unwrap_err().code, ErrorCode::Unauthorized);
        assert!(rx.try_recv().is_err(), "nothing was passed on for the refused decisions");

        // Workstation away: held, up to the bound, then refused.
        drop(rx);
        state.decision(T0, "dev_a", "evt_2", vec![2]).unwrap();
        state.decision(T0, "dev_a", "evt_3", vec![3]).unwrap();
        assert_eq!(state.decision(T0, "dev_a", "evt_4", vec![4]).unwrap_err().code, ErrorCode::RateLimited);

        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0, "wks_1", &[1; 32], tx).unwrap();
        let held: Vec<&str> = frames
            .iter()
            .filter_map(|f| match f {
                RelayFrame::Decision { event_id, .. } => Some(event_id.as_str()),
                _ => None,
            })
            .collect();
        assert!(matches!(frames[0], RelayFrame::HelloAck { .. }), "hello_ack comes first");
        assert_eq!(held, ["evt_2", "evt_3"]);
    }

    #[test]
    fn a_held_decision_is_dropped_when_its_event_expires() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 1000);
        drop(rx);
        state.decision(T0, "dev_a", "evt_1", vec![1]).unwrap();
        let (tx, _rx) = mpsc::channel(16);
        let (_, frames) = state.hello(T0 + 2000, "wks_1", &[1; 32], tx).unwrap();
        assert_eq!(frames.len(), 1, "only hello_ack: {frames:?}");
    }

    #[test]
    fn revoking_forgets_the_device_and_its_events() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 60_000);
        let replies = state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: "dev_a".into() }, "");
        assert_eq!(replies, vec![RelayFrame::DeviceRevoked { device_id: "dev_a".into() }]);
        assert_eq!(state.device_auth_key(T0, "dev_a"), None);
        assert_eq!(state.device_events(T0, "dev_a", 0).unwrap_err().code, ErrorCode::Unauthorized);
        assert_eq!(state.decision(T0, "dev_a", "evt_1", vec![1]).unwrap_err().code, ErrorCode::Unauthorized);
        assert!(state.paired_devices("wks_1").is_empty());
        let refused = send(&mut state, T0, "wks_1", "evt_2", &["dev_a"], T0 + 60_000);
        assert_eq!(error_code(&refused), ErrorCode::NotFound);
        // Revoking again gives the same answer.
        let replies = state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: "dev_a".into() }, "");
        assert_eq!(replies, vec![RelayFrame::DeviceRevoked { device_id: "dev_a".into() }]);
    }

    #[test]
    fn a_frame_of_an_unknown_type_is_answered_and_changes_nothing() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        let frame: WorkstationFrame =
            serde_json::from_str(r#"{"type":"presence.update","away":true,"device_id":"dev_a"}"#).unwrap();
        let replies = state.handle_frame(T0, "wks_1", frame, "");
        assert_eq!(replies.len(), 1);
        assert_eq!(error_code(&replies[0]), ErrorCode::BadRequest);
        // The connection and the pairing are as before.
        assert_eq!(state.paired_devices("wks_1").len(), 1);
        let accepted = send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 60_000);
        assert!(matches!(accepted, RelayFrame::EventAccepted { .. }), "{accepted:?}");
    }

    #[test]
    fn one_device_can_pair_with_two_workstations() {
        let mut state = new_state(settings());
        let mut rx1 = connect(&mut state, "wks_1", 1);
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx1, "wks_1", "dev_a", 7);
        pair(&mut state, &mut rx2, "wks_2", "dev_a", 7);
        send(&mut state, T0, "wks_1", "evt_1", &["dev_a"], T0 + 60_000);
        send(&mut state, T0, "wks_2", "evt_2", &["dev_a"], T0 + 60_000);
        let events = state.device_events(T0, "dev_a", 0).unwrap().events;
        assert_eq!(
            events.iter().map(|e| (e.seq, e.event_id.as_str())).collect::<Vec<_>>(),
            [(1, "evt_1"), (2, "evt_2")]
        );
        // Each decision goes to the workstation that sent the event.
        state.decision(T0, "dev_a", "evt_2", vec![5]).unwrap();
        assert!(matches!(rx2.try_recv(), Ok(RelayFrame::Decision { .. })));
        assert!(rx1.try_recv().is_err());
        // Revoking on one workstation leaves the other pairing alone.
        state.handle_frame(T0, "wks_1", WorkstationFrame::DeviceRevoke { device_id: "dev_a".into() }, "");
        let left = state.device_events(T0, "dev_a", 0).unwrap();
        assert!(left.paired);
        assert_eq!(left.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(), ["evt_2"]);
        assert_eq!(state.decision(T0, "dev_a", "evt_1", vec![5]).unwrap_err().code, ErrorCode::NotFound);
    }

    #[test]
    fn the_quota_counts_deliveries_and_refuses_whole_sends() {
        let mut state = new_state(Settings { pushes_limit: Some(3), ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        pair(&mut state, &mut rx, "wks_1", "dev_b", 8);
        let first = send(&mut state, T0, "wks_1", "evt_1", &["dev_a", "dev_b"], T0 + 60_000);
        assert!(matches!(first, RelayFrame::EventAccepted { quota, .. }
            if quota.pushes_used == 2 && quota.pushes_limit == Some(3)));
        // Two more deliveries would pass the limit: nothing is queued.
        let over = send(&mut state, T0, "wks_1", "evt_2", &["dev_a", "dev_b"], T0 + 60_000);
        assert_eq!(error_code(&over), ErrorCode::QuotaExceeded);
        assert_eq!(state.device_events(T0, "dev_a", 0).unwrap().events.len(), 1);
        let last = send(&mut state, T0, "wks_1", "evt_3", &["dev_a"], T0 + 60_000);
        assert!(matches!(last, RelayFrame::EventAccepted { quota, .. } if quota.pushes_used == 3));
        let full = send(&mut state, T0, "wks_1", "evt_4", &["dev_a"], T0 + 60_000);
        assert_eq!(error_code(&full), ErrorCode::QuotaExceeded);
        // The count is per workstation.
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", "dev_c", 9);
        let other = send(&mut state, T0, "wks_2", "evt_5", &["dev_c"], T0 + 60_000);
        assert!(matches!(other, RelayFrame::EventAccepted { quota, .. } if quota.pushes_used == 1));
    }

    #[test]
    fn event_sends_are_validated() {
        let mut state =
            new_state(Settings { limits: Limits { max_ciphertext_bytes: 8, ..Limits::default() }, ..settings() });
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        assert_eq!(error_code(&send(&mut state, T0, "wks_1", "evt_1", &[], T0 + 1000)), ErrorCode::BadRequest);
        assert_eq!(
            error_code(&send(&mut state, T0, "wks_1", "evt_1", &["dev_a", "dev_a"], T0 + 1000)),
            ErrorCode::BadRequest
        );
        assert_eq!(error_code(&send(&mut state, T0, "wks_1", "evt/1", &["dev_a"], T0 + 1000)), ErrorCode::BadRequest);
        assert_eq!(
            error_code(&send(&mut state, T0, "wks_1", "evt_too_long_for_cap", &["dev_a"], T0 + 1000)),
            ErrorCode::TooLarge
        );
        assert!(state.device_events(T0, "dev_a", 0).unwrap().events.is_empty());
    }

    #[test]
    fn blobs_are_stored_only_with_the_announced_size_and_hash() {
        let mut state = new_state(settings());
        let mut rx = connect(&mut state, "wks_1", 1);
        pair(&mut state, &mut rx, "wks_1", "dev_a", 7);
        let mut rx2 = connect(&mut state, "wks_2", 2);
        pair(&mut state, &mut rx2, "wks_2", "dev_b", 8);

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
        assert_eq!(state.blob_get(T0, "dev_a", blob_id).unwrap_err().code, ErrorCode::NotFound);
        let mut wrong = data.clone();
        wrong[0] ^= 1;
        assert_eq!(state.blob_put(T0, blob_id, wrong).unwrap_err().code, ErrorCode::BadRequest);
        assert_eq!(state.blob_put(T0, blob_id, data[1..].to_vec()).unwrap_err().code, ErrorCode::BadRequest);
        assert_eq!(state.blob_get(T0, "dev_a", blob_id).unwrap_err().code, ErrorCode::NotFound);
        state.blob_put(T0, blob_id, data.clone()).unwrap();
        assert_eq!(state.blob_get(T0, "dev_a", blob_id).unwrap(), data);
        // A device of another workstation cannot fetch it.
        assert_eq!(state.blob_get(T0, "dev_b", blob_id).unwrap_err().code, ErrorCode::NotFound);
        // It is gone after its lifetime.
        assert_eq!(state.blob_get(T0 + 3_600_001, "dev_a", blob_id).unwrap_err().code, ErrorCode::NotFound);

        let too_big = state.handle_frame(T0, "wks_1", request(u64::MAX), "");
        assert_eq!(error_code(&too_big[0]), ErrorCode::TooLarge);
        let empty = state.handle_frame(T0, "wks_1", request(0), "");
        assert_eq!(error_code(&empty[0]), ErrorCode::BadRequest);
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
