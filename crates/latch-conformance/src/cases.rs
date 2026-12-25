//! The cases. Each one sets up its own workstation and phone with new
//! identifiers, so cases do not depend on each other or on earlier runs.
//!
//! Where the protocol types say what a refusal looks like, a case checks for
//! exactly that: `error` frames carry a specific code, and requests that fail
//! authentication get 401 or 403. Elsewhere a case accepts any 4xx status,
//! and says so.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use latch_crypto::keys::SigningIdentity;
use latch_crypto::notice::{check_session_broken, sign_session_broken};
use latch_crypto::session::Role;
use latch_proto::card::{CardQuestion, CardRequest, CardState, CardWork, CARD_DEVICES_MAX};
use latch_proto::decision::{DecisionKind, UserPresence};
use latch_proto::event::RiskLevel;
use latch_proto::ids::{new_id, unix_ms, DEVICE_PREFIX, EVENT_PREFIX, MESSAGE_PREFIX, SLOT_PREFIX, WORKSTATION_PREFIX};
use latch_proto::notice::SessionBrokenNotice;
use latch_proto::phone::{
    http_status, DecisionOutcome, DeviceEventsResponse, EndedBy, EntryType, LiveActivityTokens, LiveActivityUpdate,
    MessageRequest, PushEnvironment, PushRegistration, QueuedEvent, RefusalReason, SessionBrokenRequest, WebPushKey,
    WorkstationMessage, LIVE_ACTIVITY_UPDATES_MAX, MAX_CLOCK_SKEW_MS, PUSH_APP_ID_MAX_BYTES, PUSH_TOKEN_MAX_BYTES,
};
use latch_proto::relay::{
    Delivery, DeliveryKind, DeviceCardState, ErrorCode, RelayFrame, Urgency, WorkstationFrame, FEATURE_COMMANDS,
    FEATURE_DECISION_ACK, FEATURE_LIVE_ACTIVITY, FEATURE_MESSAGES, FEATURE_RESULTS, FRAMES_BEFORE_CLOSE,
    MAX_MESSAGE_LIFETIME_MS, MAX_UNACKNOWLEDGED_DECISIONS, MIN_FRAMES_AT_ONCE,
};
use latch_proto::PROTOCOL_VERSION;
use sha2::{Digest, Sha256};

use crate::actors::{hello_frame, open_socket, Phone, SendOutcome, Tamper, Workstation};
use crate::net::{HttpResponse, Net, Received, Socket, Url};

/// Longest one case may take.
pub(crate) const CASE_TIMEOUT: Duration = Duration::from_secs(90);

/// Size used for "far too large" bodies and frames. No message in the
/// protocol comes near it: an envelope carries at most 64 KiB.
const OVERSIZE_BYTES: usize = 4 * 1024 * 1024;

/// Most pushes the quota case is willing to send to reach a limit.
const MAX_QUOTA_SENDS: u32 = 32;

/// Events the paging case sends, unless the relay takes fewer.
const PAGING_SENDS: usize = 60;

/// What every case is given.
#[derive(Clone)]
pub(crate) struct Context {
    pub net: Net,
    pub relay: Url,
}

/// Why a case stopped early.
pub(crate) enum Stop {
    Fail(String),
    Skip(String),
}

impl From<String> for Stop {
    fn from(reason: String) -> Self {
        Stop::Fail(reason)
    }
}

impl From<&str> for Stop {
    fn from(reason: &str) -> Self {
        Stop::Fail(reason.to_owned())
    }
}

type CaseResult = Result<String, Stop>;
type CaseFuture = Pin<Box<dyn Future<Output = CaseResult> + Send>>;

pub(crate) struct Case {
    pub name: &'static str,
    pub summary: &'static str,
    pub run: fn(Context) -> CaseFuture,
}

macro_rules! case {
    ($name:literal, $summary:literal, $function:ident) => {
        Case { name: $name, summary: $summary, run: |context| Box::pin($function(context)) }
    };
}

macro_rules! ensure {
    ($condition:expr, $($message:tt)*) => {
        if !$condition {
            return Err(Stop::Fail(format!($($message)*)));
        }
    };
}

pub(crate) const CASES: &[Case] = &[
    case!("ws.challenge_and_hello", "The relay sends challenge first and answers a signed hello", challenge_and_hello),
    case!("ws.hello_bad_signature", "A hello whose signature does not verify is refused", hello_bad_signature),
    case!("ws.hello_binds_relay_host", "A hello signed for another relay host is refused", hello_binds_relay_host),
    case!(
        "ws.hello_identity_key_mismatch",
        "A known workstation_id with a different identity key is refused",
        hello_identity_key_mismatch
    ),
    case!(
        "ws.hello_unsupported_version",
        "An unsupported protocol_version gets an error frame",
        hello_unsupported_version
    ),
    case!("ws.hello_required_first", "Frames before hello are refused", hello_required_first),
    case!(
        "ws.address_names_the_workstation",
        "The WebSocket is opened at /v1/ws?workstation_id=<id>, and a workstation logs in there",
        address_names_the_workstation
    ),
    case!(
        "ws.address_without_workstation",
        "An address that does not name exactly one workstation is refused with 400 and no WebSocket",
        address_without_workstation
    ),
    case!(
        "ws.address_mismatch",
        "A hello for another workstation than the address is refused: bad_request, close code 4001",
        address_mismatch
    ),
    case!(
        "ws.unknown_frame_type",
        "A frame of an unknown type is answered with bad_request and the connection stays",
        unknown_frame_type
    ),
    case!("pair.slot_lifecycle", "A slot lasts five minutes and is answered once", slot_lifecycle),
    case!("pair.pending_then_paired", "A device is pending until pair.accept", pending_then_paired),
    case!("pair.reject", "A rejected device is not paired", pair_reject),
    case!("pair.reveal", "The value a workstation reveals reaches the pending device unchanged, once", pair_reveal),
    case!(
        "pair.accept_names_the_device",
        "pair.accept for a different key does not pair the device that answered",
        accept_names_the_device
    ),
    case!(
        "pair.device_id_from_key",
        "A device that claims an identifier its key does not give is refused",
        device_id_from_key
    ),
    case!(
        "pair.device_id_single_use",
        "A device identifier is registered once and belongs to one workstation",
        device_id_single_use
    ),
    case!("events.delivery_and_order", "Events reach the device unchanged and in order", delivery_and_order),
    case!("events.after_paging", "after={seq} returns only later events", after_paging),
    case!("events.more", "An answer says when the relay holds more, and following it gives everything", events_more),
    case!(
        "events.one_by_id",
        "One waiting event is fetched by its identifier, by its device only, and stays in the queue",
        one_by_id
    ),
    case!("events.resolve", "event.resolved clears the event and an entry says so", resolve),
    case!(
        "events.repeat_after_resolved",
        "An event.send that comes again after event.resolved is accepted, and neither listed nor counted again",
        repeat_after_resolved
    ),
    case!("events.expiry", "Expired events are dropped", expiry),
    case!(
        "events.only_for_paired_devices",
        "Events go only to paired devices, and a device sees only its own",
        only_for_paired_devices
    ),
    case!(
        "decision.round_trip",
        "A signed decision reaches the workstation and passes its checks",
        decision_round_trip
    ),
    case!(
        "decision.held_while_offline",
        "A decision made while the workstation is away arrives on reconnect",
        decision_held_while_offline
    ),
    case!(
        "decision.redelivered_until_acknowledged",
        "A decision the workstation has not acknowledged is delivered again after every login",
        decision_redelivered_until_acknowledged
    ),
    case!(
        "decision.acknowledged_not_redelivered",
        "After decision.ack, or event.resolved, a decision is not delivered again, also when the phone repeats it",
        decision_acknowledged_not_redelivered
    ),
    case!(
        "decision.second_for_the_same_event",
        "A few different decisions of one device for one event are each stored and numbered",
        decision_second_for_the_same_event
    ),
    case!(
        "results.with_resolved",
        "A result sent with event.resolved reaches its device as an entry of type resolved",
        results_with_resolved
    ),
    case!("results.after_expiry", "A result for an event that has just expired is still taken", results_after_expiry),
    case!(
        "message.round_trip",
        "message.send is accepted, stored once, listed with the events and gone once fetched",
        message_round_trip
    ),
    case!(
        "phone_message.round_trip",
        "A phone's message reaches the workstation unchanged, and is not delivered again after message.ack",
        phone_message_round_trip
    ),
    case!(
        "phone_message.one_order_with_decisions",
        "Stored messages and decisions come again after every login, in the order they arrived",
        phone_message_order
    ),
    case!(
        "phone_message.refusals",
        "A phone's message with other bytes under a known identifier, or with a wrong life, is refused",
        phone_message_refusals
    ),
    case!("message.refusals", "A message for a foreign device, or with a wrong life, is refused", message_refusals),
    case!("decision.unknown_event", "A decision for an unknown event is refused", decision_unknown_event),
    case!("phone.unsigned_refused", "Requests without the Latch-* headers are refused", phone_unsigned),
    case!("phone.bad_signature_refused", "Requests with a wrong signature are refused", phone_bad_signature),
    case!("phone.stale_timestamp_refused", "A timestamp more than five minutes off is refused", phone_stale_timestamp),
    case!(
        "phone.time_after_401",
        "Every answer has a Date, and with that time a phone whose clock is wrong is let in",
        phone_time_after_401
    ),
    case!("phone.push_token", "A device can register its push token", push_token),
    case!(
        "phone.push_registration_order",
        "A request that arrives late does not put an old push registration back",
        push_registration_order
    ),
    case!(
        "phone.push_registration_forms",
        "A push registration holds the fields of one service, and a browser's are checked",
        push_registration_forms
    ),
    case!(
        "phone.web_push_key",
        "The relay's Web Push key needs no signature, and a subscription made for another key is refused",
        web_push_key
    ),
    case!("blob.round_trip", "A blob is uploaded, downloaded and decrypted", blob_round_trip),
    case!("blob.refusals", "Uploads must match the ticket; downloads must be signed", blob_refusals),
    case!("device.revoke", "A revoked device is refused and the workstation is told", device_revoke),
    case!(
        "notice.from_workstation",
        "A workstation's session-broken notice is checked, kept and handed out with the device's events",
        notice_from_workstation
    ),
    case!(
        "notice.from_phone",
        "A phone's session-broken notice is checked and passed to the workstation, now or at its next login",
        notice_from_phone
    ),
    case!(
        "card.wanted",
        "A workstation hears which devices want the card: as the last frame of a login, and at every change",
        card_wanted
    ),
    case!(
        "card.states",
        "A sealed state is in the events answer of its device, unchanged, until the next one or none is needed",
        card_states
    ),
    case!(
        "card.refusals",
        "An update of the card that breaks a rule is refused, and the state before it stays",
        card_refusals
    ),
    case!(
        "card.away",
        "While a workstation is away, its last state is handed out with the time it was last heard",
        card_away
    ),
    case!("quota.limit", "event.send is refused with quota_exceeded at the limit", quota_limit),
    case!(
        "limits.oversize_http_body",
        "Far too large request bodies are refused without side effects",
        oversize_http_body
    ),
    case!("limits.oversize_ws_frame", "A far too large frame is refused", oversize_ws_frame),
    case!("limits.frames_at_once", "As many frames as a workstation may send at once are all taken", frames_at_once),
    case!(
        "limits.frames_over_the_limit",
        "Too many frames at once are answered one by one, and the connection stays open",
        frames_over_the_limit
    ),
];

// ----- helpers -----

/// A workstation and a phone, paired.
async fn paired(context: &Context) -> Result<(Workstation, Phone), String> {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let mut phone = Phone::new(&context.net, &context.relay);
    workstation.pair(&mut phone).await?;
    Ok((workstation, phone))
}

/// True for the two statuses that mean "you are not who you say you are".
fn auth_refused(response: &HttpResponse) -> bool {
    response.status == 401 || response.status == 403
}

/// Reads the relay's answer to a bad hello: it must be an `error` frame with
/// the wanted code, and the connection must not be usable afterwards.
async fn expect_hello_refused(socket: &mut Socket, wanted: ErrorCode, what: &str) -> Result<(), String> {
    match socket.recv().await? {
        Received::Frame(RelayFrame::Error { code, .. }) if code == wanted => {}
        Received::Frame(RelayFrame::Error { code, message, .. }) => {
            return Err(format!("{what}: expected error code {wanted:?}, got {code:?} ({message})"));
        }
        Received::Frame(RelayFrame::HelloAck { .. }) => return Err(format!("{what}: the relay accepted the hello")),
        Received::Frame(other) => return Err(format!("{what}: expected an error frame, got {other:?}")),
        Received::Closed => {
            return Err(format!("{what}: the relay closed the socket without an error frame"));
        }
    }
    expect_not_logged_in(socket, what).await
}

/// Shows that a connection is not authenticated: `pair.init` gets no slot.
async fn expect_not_logged_in(socket: &mut Socket, what: &str) -> Result<(), String> {
    if socket.send(&WorkstationFrame::PairInit { request_id: "after-refusal".to_owned() }).await.is_err() {
        return Ok(());
    }
    loop {
        match socket.recv().await {
            Ok(Received::Frame(RelayFrame::PairSlot { .. })) => {
                return Err(format!("{what}: the connection still works after the refusal"));
            }
            Ok(Received::Frame(RelayFrame::Error { .. })) | Ok(Received::Closed) => return Ok(()),
            Ok(Received::Frame(_)) => {}
            // No answer at all is also not a slot.
            Err(_) => return Ok(()),
        }
    }
}

/// Bytes that are not an envelope. The relay cannot tell.
fn opaque(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn errors(frames: &[RelayFrame]) -> Vec<String> {
    frames
        .iter()
        .filter_map(|f| match f {
            RelayFrame::Error { code, message, .. } => Some(format!("{code:?}: {message}")),
            _ => None,
        })
        .collect()
}

/// Whether the relay treats this phone as paired. A refused request counts
/// as "no".
async fn is_paired(phone: &Phone) -> Result<bool, String> {
    let response = phone.signed("GET", &phone.events_path(0), Vec::new()).await?;
    if auth_refused(&response) {
        return Ok(false);
    }
    if !response.ok() {
        return Err(format!("unexpected answer to the events request: {}", response.describe()));
    }
    let events: latch_proto::phone::DeviceEventsResponse =
        serde_json::from_slice(&response.body).map_err(|e| format!("unreadable events response: {e}"))?;
    Ok(events.paired)
}

// ----- the card -----

/// Registers a phone that wants the card, or does not any more.
async fn want_card(phone: &Phone, wants: bool) -> Result<(), String> {
    let push = PushRegistration::Fcm { token: None, app_id: None, live_activity: wants };
    let body = serde_json::to_vec(&push).expect("registrations serialise");
    let path = format!("/v1/devices/{}/push-token", phone.device_id);
    let response = phone.signed("PUT", &path, body).await?;
    if response.ok() {
        Ok(())
    } else {
        Err(format!("a registration with live_activity={wants} was refused: {}", response.describe()))
    }
}

/// The lists of the `live_activity.wanted` frames among `frames`.
fn wanted_lists(frames: &[RelayFrame]) -> Vec<&Vec<String>> {
    frames
        .iter()
        .filter_map(|frame| match frame {
            RelayFrame::LiveActivityWanted { device_ids } => Some(device_ids),
            _ => None,
        })
        .collect()
}

/// Waits for the next `live_activity.wanted` and checks whom it names.
async fn expect_wanted(workstation: &mut Workstation, devices: &[&Phone], when: &str) -> Result<(), String> {
    let mut named = workstation
        .wait_for("live_activity.wanted", |frame| match frame {
            RelayFrame::LiveActivityWanted { device_ids } => Some(device_ids.clone()),
            _ => None,
        })
        .await
        .map_err(|e| format!("{when}: {e}"))?;
    let mut expected: Vec<String> = devices.iter().map(|phone| phone.device_id.clone()).collect();
    named.sort();
    expected.sort();
    if named == expected {
        Ok(())
    } else {
        Err(format!("{when}: live_activity.wanted names {named:?}, not {expected:?}"))
    }
}

/// A state for one phone, sealed by its workstation.
fn card_state(workstation: &Workstation, phone: &Phone, pending: bool) -> Result<DeviceCardState, String> {
    let now = workstation.relay_now();
    let work = if pending {
        let event = workstation.approval_event(Duration::from_secs(60), RiskLevel::Low);
        CardWork::WaitingForYou {
            pending_count: 1,
            first_expires_at_unix_ms: event.integrity.expires_at_unix_ms,
            running_count: 1,
            work_began_at_unix_ms: now,
            question: CardQuestion::Asked(Box::new(CardRequest::of(&event))),
        }
    } else {
        CardWork::Running { running_count: 1, work_began_at_unix_ms: now }
    };
    let device = workstation.devices.get(&phone.device_id).ok_or("no session with the phone")?;
    let key = device.session.card_key().ok_or("the pairing gave no card key")?;
    let sealed = key.seal(&CardState { said_at_unix_ms: now, work }).map_err(|e| e.to_string())?;
    Ok(DeviceCardState { device_id: phone.device_id.clone(), full: sealed.full, short: sealed.short })
}

/// Sends an update of the card and returns what the relay sent before it
/// had handled it.
async fn update_card(
    workstation: &mut Workstation,
    needed: bool,
    states: Vec<DeviceCardState>,
) -> Result<Vec<RelayFrame>, String> {
    workstation.send(&WorkstationFrame::LiveActivityUpdate { needed, states }).await?;
    workstation.frames_until_pong().await
}

/// Checks the card in a device's events answer: this sealed state, or none.
/// Returns since when the workstation is said to be away.
async fn expect_card(phone: &Phone, expected: Option<&[u8]>, when: &str) -> Result<Option<u64>, String> {
    let entry = phone.events(0).await?.live_activity;
    let got = entry.as_ref().map(|entry| entry.state.as_slice());
    if got != expected {
        let what = |state: Option<&[u8]>| state.map_or("none".to_owned(), |state| format!("one of {}", state.len()));
        return Err(format!(
            "{when}: the events answer has another state for the card: {} bytes, not {}",
            what(got),
            what(expected)
        ));
    }
    Ok(entry.and_then(|entry| entry.away_since_unix_ms))
}

async fn card_wanted(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_LIVE_ACTIVITY)?;
    let mut second = Phone::new(&context.net, &context.relay);
    workstation.pair(&mut second).await?;
    let (_other, stranger) = paired(&context).await?;

    // A device that does not ask for the card is not named, and one of
    // another workstation never is.
    want_card(&stranger, true).await?;
    want_card(&phone, false).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        wanted_lists(&seen).iter().all(|list| list.is_empty()),
        "a device that does not want the card is named: {seen:?}"
    );
    want_card(&phone, true).await?;
    expect_wanted(&mut workstation, &[&phone], "after one device asked for the card").await?;
    want_card(&second, true).await?;
    expect_wanted(&mut workstation, &[&phone, &second], "after a second device asked").await?;

    // Every login ends with the list. A decision that waits makes sure that
    // something else has to come before it.
    let event = workstation.approval_event(Duration::from_secs(300), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await?;
    workstation.disconnect().await;
    let (_, envelope) = phone.seal_decision(&event, DecisionKind::Deny, UserPresence::Biometric)?;
    let response = phone.post_decision(&event.event_id, envelope).await?;
    ensure!(response.ok(), "a decision was refused: {}", response.describe());
    want_card(&second, false).await?;
    workstation.reconnect().await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        wanted_lists(&seen) == [&vec![phone.device_id.clone()]],
        "the login does not say once that one device wants the card: {seen:?}"
    );
    let at = |wanted: fn(&RelayFrame) -> bool| seen.iter().position(wanted);
    let decision = at(|frame| matches!(frame, RelayFrame::Decision { .. }));
    ensure!(decision.is_some(), "the decision made while the workstation was away did not arrive: {seen:?}");
    ensure!(
        decision < at(|frame| matches!(frame, RelayFrame::LiveActivityWanted { .. })),
        "live_activity.wanted came before the stored frames: {seen:?}"
    );

    want_card(&phone, false).await?;
    expect_wanted(&mut workstation, &[], "after the last device took its wish back").await?;
    want_card(&phone, true).await?;
    expect_wanted(&mut workstation, &[&phone], "after it asked again").await?;
    workstation.send(&WorkstationFrame::DeviceRevoke { device_id: phone.device_id.clone() }).await?;
    expect_wanted(&mut workstation, &[], "after the device was revoked").await?;
    Ok("the whole list after every login and at every change".to_owned())
}

async fn card_states(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    needs(&workstation, FEATURE_LIVE_ACTIVITY)?;
    let mut second = Phone::new(&context.net, &context.relay);
    workstation.pair(&mut second).await?;
    want_card(&phone, true).await?;
    expect_wanted(&mut workstation, &[&phone], "after one device asked for the card").await?;
    expect_card(&phone, None, "before the first update").await?;

    let event = workstation.approval_event(Duration::from_secs(300), RiskLevel::Low);
    let before = workstation.deliver(&phone.device_id, &event).await?;
    // A state for a device that does not want one is left out: the word that
    // it does not may be on its way to the workstation.
    let (first, unasked) = (card_state(&workstation, &phone, true)?, card_state(&workstation, &second, true)?);
    let seen = update_card(&mut workstation, true, vec![first.clone(), unasked]).await?;
    ensure!(errors(&seen).is_empty(), "an update of the card was refused: {seen:?}");
    let away = expect_card(&phone, Some(&first.full), "after an update").await?;
    ensure!(away.is_none(), "a connected workstation is said to be away since {away:?}");
    expect_card(&second, None, "for a device that did not ask").await?;
    let key = phone.session.as_ref().and_then(|session| session.card_key()).ok_or("the phone has no card key")?;
    let state = phone.events(0).await?.live_activity.map(|entry| entry.state).unwrap_or_default();
    key.open(&state).map_err(|e| format!("the state in the events answer does not open: {e}"))?;

    // The key moves on once a day. The step stands in clear, and it is
    // nothing to a relay.
    let ours = workstation.devices.get_mut(&phone.device_id).ok_or("no session with the phone")?;
    ensure!(ours.session.step_card_key(), "the card key of a new pairing did not move");

    // A newer one takes its place. It is no event: nothing is queued, and
    // nothing is counted.
    let next = card_state(&workstation, &phone, false)?;
    update_card(&mut workstation, true, vec![next.clone()]).await?;
    expect_card(&phone, Some(&next.full), "after a second update").await?;
    let waiting = phone.events(0).await?.events;
    ensure!(waiting.len() == 1, "an update of the card is listed among the events: {} entries", waiting.len());
    let event = workstation.approval_event(Duration::from_secs(300), RiskLevel::Low);
    let after = workstation.deliver(&phone.device_id, &event).await?;
    ensure!(
        after.period_ends_unix_ms != before.period_ends_unix_ms || after.pushes_used <= before.pushes_used + 1,
        "updates of the card count against the push quota: {} pushes used, then {}",
        before.pushes_used,
        after.pushes_used
    );

    // The frame is the whole truth: a device it does not name has no state.
    update_card(&mut workstation, true, Vec::new()).await?;
    expect_card(&phone, None, "after an update that does not name the device").await?;
    update_card(&mut workstation, true, vec![next.clone()]).await?;
    let seen = update_card(&mut workstation, false, Vec::new()).await?;
    ensure!(errors(&seen).is_empty(), "the word that no card is needed was refused: {seen:?}");
    expect_card(&phone, None, "after the word that no card is needed").await?;

    // Nor has one that took its wish back, also when it asks again.
    update_card(&mut workstation, true, vec![next.clone()]).await?;
    want_card(&phone, false).await?;
    expect_card(&phone, None, "after the device took its wish back").await?;
    want_card(&phone, true).await?;
    expect_card(&phone, None, "after it asked again").await?;
    Ok("handed out unchanged, replaced, taken away; no event and no push of the quota".to_owned())
}

async fn card_refusals(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    needs(&workstation, FEATURE_LIVE_ACTIVITY)?;
    want_card(&phone, true).await?;
    let good = card_state(&workstation, &phone, true)?;
    update_card(&mut workstation, true, vec![good.clone()]).await?;

    let next = card_state(&workstation, &phone, false)?;
    let changed = |change: &dyn Fn(&mut DeviceCardState)| {
        let mut state = next.clone();
        change(&mut state);
        vec![state]
    };
    let many = (0..=CARD_DEVICES_MAX).map(|_| DeviceCardState { device_id: new_id(DEVICE_PREFIX), ..next.clone() });
    let bad = [
        ("a full form that is one byte short", true, changed(&|state| state.full.truncate(state.full.len() - 1))),
        ("a short form that is one byte long", true, changed(&|state| state.short.push(0))),
        ("the two forms exchanged", true, changed(&|state| std::mem::swap(&mut state.full, &mut state.short))),
        ("one device twice", true, vec![next.clone(), next.clone()]),
        ("17 devices", true, many.collect()),
        ("a state where no card is needed", false, vec![next.clone()]),
    ];
    for (what, needed, states) in bad {
        let seen = update_card(&mut workstation, needed, states).await?;
        ensure!(
            seen.iter().any(|f| matches!(f, RelayFrame::Error { code: ErrorCode::BadRequest, reference: None, .. })),
            "an update with {what} was not refused with bad_request and no reference: {seen:?}"
        );
        expect_card(&phone, Some(&good.full), &format!("after an update with {what}")).await?;
    }
    workstation.send_text(r#"{"type":"live_activity.update"}"#.to_owned()).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(!errors(&seen).is_empty(), "an update without `needed` was taken");
    expect_card(&phone, Some(&good.full), "after an update without `needed`").await?;

    // An event is no way to update the card.
    let mut frame = serde_json::to_value(WorkstationFrame::EventSend {
        event_id: new_id(EVENT_PREFIX),
        kind: DeliveryKind::Background,
        urgency: Urgency::Normal,
        expires_at_unix_ms: workstation.relay_now() + 60_000,
        deliveries: vec![Delivery { device_id: phone.device_id.clone(), ciphertext: opaque(700) }],
    })
    .expect("frames serialise");
    frame["kind"] = "live_activity".into();
    workstation.send_text(frame.to_string()).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(!errors(&seen).is_empty(), "an event.send of the kind live_activity was taken: {seen:?}");
    ensure!(phone.events(0).await?.events.is_empty(), "an event of the kind live_activity was queued");
    Ok("wrong lengths, repeated and too many devices refused; the state before them stays".to_owned())
}

async fn card_away(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    needs(&workstation, FEATURE_LIVE_ACTIVITY)?;
    want_card(&phone, true).await?;
    let state = card_state(&workstation, &phone, true)?;
    let seen = update_card(&mut workstation, true, vec![state.clone()]).await?;
    ensure!(errors(&seen).is_empty(), "an update of the card was refused: {seen:?}");
    let heard = workstation.relay_now();
    workstation.disconnect().await;
    // The relay may take a moment to see the end of the connection.
    let mut away = None;
    for _ in 0..40 {
        away = expect_card(&phone, Some(&state.full), "after the connection ended").await?;
        if away.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let away = away.ok_or("ten seconds after its connection ended, the workstation is not said to be away")?;
    ensure!(
        away.abs_diff(heard) < 15_000,
        "the workstation is said to be away since {away}, and was last heard at about {heard}"
    );
    let again = expect_card(&phone, Some(&state.full), "asked once more").await?;
    ensure!(again == Some(away), "the time since when the workstation is away moved from {away} to {again:?}");

    // Back again: the same state, and not away any more.
    workstation.reconnect().await?;
    workstation.frames_until_pong().await?;
    let away = expect_card(&phone, Some(&state.full), "after a new login").await?;
    ensure!(away.is_none(), "a workstation that logged in again is still said to be away");
    Ok("the last state with the time the workstation was last heard, until it is back".to_owned())
}

// ----- workstation login -----

async fn challenge_and_hello(context: Context) -> CaseResult {
    let identity = SigningIdentity::generate();
    let id = new_id(WORKSTATION_PREFIX);
    let (mut socket, challenge) = open_socket(&context.net, &context.relay, &id).await?;
    ensure!(challenge.nonce.len() >= 16, "the challenge nonce is only {} bytes", challenge.nonce.len());
    ensure!(
        challenge.protocol_versions.contains(&PROTOCOL_VERSION),
        "the relay does not list protocol version {PROTOCOL_VERSION}: {:?}",
        challenge.protocol_versions
    );
    let (other, second) = open_socket(&context.net, &context.relay, &id).await?;
    other.close().await;
    ensure!(second.nonce != challenge.nonce, "two connections were given the same nonce");

    socket.send(&hello_frame(&challenge.nonce, &context.relay.authority(), &id, &identity)).await?;
    let (quota, server_time, devices) = match socket.recv().await? {
        Received::Frame(RelayFrame::HelloAck { quota, server_time_unix_ms, devices, .. }) => {
            (quota, server_time_unix_ms, devices)
        }
        other => return Err(format!("expected hello_ack, got {other:?}").into()),
    };
    ensure!(
        server_time.abs_diff(unix_ms()) <= MAX_CLOCK_SKEW_MS,
        "the relay's clock ({server_time}) is more than five minutes from this machine's"
    );
    ensure!(devices.is_empty(), "a new workstation already has devices: {devices:?}");
    ensure!(
        quota.pushes_limit.is_none_or(|limit| quota.pushes_used <= limit),
        "the quota says more is used than allowed: {quota:?}"
    );

    socket.send(&WorkstationFrame::Ping { t: 4242 }).await?;
    loop {
        match socket.recv().await? {
            Received::Frame(RelayFrame::Pong { t }) => {
                ensure!(t == 4242, "pong echoed {t}, not 4242");
                break;
            }
            Received::Frame(RelayFrame::QuotaUpdate { .. } | RelayFrame::LiveActivityWanted { .. }) => {}
            other => return Err(format!("expected pong, got {other:?}").into()),
        }
    }
    // A second hello on a logged-in connection must not be accepted again.
    socket.send(&hello_frame(&challenge.nonce, &context.relay.authority(), &id, &identity)).await?;
    match socket.recv().await? {
        Received::Frame(RelayFrame::HelloAck { .. }) => return Err("a second hello was accepted".into()),
        Received::Frame(RelayFrame::Error { .. }) | Received::Closed => {}
        Received::Frame(other) => return Err(format!("unexpected answer to a second hello: {other:?}").into()),
    }
    socket.close().await;
    Ok(format!("challenge of {} bytes, hello_ack, pong", challenge.nonce.len()))
}

/// Frame types are an open enumeration: a newer workstation may send one
/// this relay does not know. The relay must not act on it and must not
/// drop the connection.
async fn unknown_frame_type(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let text = r#"{"type":"conformance.unknown_frame","note":"a frame type no version has","n":[1,2,3]}"#;
    workstation.send_text(text.to_owned()).await?;
    loop {
        match workstation.recv().await? {
            Received::Frame(RelayFrame::Error { code, reference, .. }) => {
                ensure!(
                    code == ErrorCode::BadRequest,
                    "an unknown frame type was answered with {code:?}, not bad_request"
                );
                ensure!(reference.is_none(), "the error for an unknown frame type names {reference:?}");
                break;
            }
            Received::Frame(RelayFrame::QuotaUpdate { .. } | RelayFrame::LiveActivityWanted { .. }) => {}
            Received::Closed => return Err("the relay closed the connection after a frame of an unknown type".into()),
            other => return Err(format!("expected an error frame, got {other:?}").into()),
        }
    }
    // The connection still works.
    workstation.send(&WorkstationFrame::Ping { t: 99 }).await?;
    loop {
        match workstation.recv().await? {
            Received::Frame(RelayFrame::Pong { t: 99 }) => break,
            Received::Frame(RelayFrame::QuotaUpdate { .. } | RelayFrame::LiveActivityWanted { .. }) => {}
            other => return Err(format!("expected pong after an unknown frame type, got {other:?}").into()),
        }
    }
    workstation.disconnect().await;
    Ok("error bad_request, then pong".to_owned())
}

async fn hello_bad_signature(context: Context) -> CaseResult {
    let host = context.relay.authority();
    for variant in ["signed over another nonce", "signed by another key", "signature of zeros"] {
        let identity = SigningIdentity::generate();
        let id = new_id(WORKSTATION_PREFIX);
        let (mut socket, challenge) = open_socket(&context.net, &context.relay, &id).await?;
        let mut frame = hello_frame(&challenge.nonce, &host, &id, &identity);
        let WorkstationFrame::Hello { signature, .. } = &mut frame else { unreachable!("hello_frame builds a hello") };
        *signature = match variant {
            "signed over another nonce" => {
                let mut other = challenge.nonce.clone();
                other[0] ^= 1;
                let WorkstationFrame::Hello { signature, .. } = hello_frame(&other, &host, &id, &identity) else {
                    unreachable!("hello_frame builds a hello")
                };
                signature
            }
            "signed by another key" => {
                let WorkstationFrame::Hello { signature, .. } =
                    hello_frame(&challenge.nonce, &host, &id, &SigningIdentity::generate())
                else {
                    unreachable!("hello_frame builds a hello")
                };
                signature
            }
            _ => vec![0; 64],
        };
        socket.send(&frame).await?;
        expect_hello_refused(&mut socket, ErrorCode::Unauthorized, variant).await?;
        socket.close().await;
    }
    Ok("three bad signatures refused with unauthorized".to_owned())
}

async fn hello_binds_relay_host(context: Context) -> CaseResult {
    let identity = SigningIdentity::generate();
    let id = new_id(WORKSTATION_PREFIX);
    let (mut socket, challenge) = open_socket(&context.net, &context.relay, &id).await?;
    socket.send(&hello_frame(&challenge.nonce, "another-relay.invalid", &id, &identity)).await?;
    expect_hello_refused(&mut socket, ErrorCode::Unauthorized, "hello signed for another host").await?;
    socket.close().await;
    Ok(format!("only a signature naming {} is accepted", context.relay.authority()))
}

async fn hello_identity_key_mismatch(context: Context) -> CaseResult {
    let id = new_id(WORKSTATION_PREFIX);
    let first_key = SigningIdentity::generate();
    let secret = first_key.to_bytes();
    let mut workstation = Workstation::connect_as(&context.net, &context.relay, id.clone(), first_key).await?;
    workstation.disconnect().await;

    // Same identifier, a different key, correctly signed with that key.
    let (mut socket, challenge) = open_socket(&context.net, &context.relay, &id).await?;
    let intruder = SigningIdentity::generate();
    socket.send(&hello_frame(&challenge.nonce, &context.relay.authority(), &id, &intruder)).await?;
    expect_hello_refused(&mut socket, ErrorCode::Unauthorized, "hello with a new key for a known workstation").await?;
    socket.close().await;

    // The first key still works.
    let again = Workstation::connect_as(&context.net, &context.relay, id, SigningIdentity::from_bytes(&secret)).await;
    let mut again = again.map_err(|e| format!("the original key was refused after the attempt: {e}"))?;
    again.disconnect().await;
    Ok("the first key seen for a workstation_id stays the only one accepted".to_owned())
}

async fn hello_unsupported_version(context: Context) -> CaseResult {
    let identity = SigningIdentity::generate();
    let id = new_id(WORKSTATION_PREFIX);
    let (mut socket, challenge) = open_socket(&context.net, &context.relay, &id).await?;
    let version = (0..=u32::MAX).rev().find(|v| !challenge.protocol_versions.contains(v)).expect("some version");
    let mut frame = hello_frame(&challenge.nonce, &context.relay.authority(), &id, &identity);
    let WorkstationFrame::Hello { protocol_version, .. } = &mut frame else {
        unreachable!("hello_frame builds a hello")
    };
    *protocol_version = version;
    socket.send(&frame).await?;
    expect_hello_refused(&mut socket, ErrorCode::UnsupportedVersion, "hello with an unknown version").await?;
    socket.close().await;
    Ok(format!("version {version} refused with unsupported_version"))
}

async fn address_names_the_workstation(context: Context) -> CaseResult {
    let identity = SigningIdentity::generate();
    let id = new_id(WORKSTATION_PREFIX);
    let host = context.relay.authority();
    // The address as a workstation writes it, and the same with a parameter
    // the relay does not know, which it ignores.
    let plain = latch_proto::relay::websocket_path(&id).map_err(|e| e.to_string())?;
    for path in [plain.clone(), format!("{plain}&x-unknown=1"), format!("/v1/ws?x-unknown=1&workstation_id={id}")] {
        let mut socket = match context.net.websocket_at(&context.relay, &path).await? {
            Ok(socket) => socket,
            Err(status) => return Err(format!("{path}: the relay answered {status} and opened no WebSocket").into()),
        };
        let challenge = crate::actors::read_challenge(&mut socket).await?;
        socket.send(&hello_frame(&challenge.nonce, &host, &id, &identity)).await?;
        match socket.recv().await? {
            Received::Frame(RelayFrame::HelloAck { .. }) => {}
            other => return Err(format!("{path}: expected hello_ack, got {other:?}").into()),
        }
        socket.close().await;
    }
    Ok("a workstation logs in at the address that names it; unknown parameters are ignored".to_owned())
}

async fn address_without_workstation(context: Context) -> CaseResult {
    let id = new_id(WORKSTATION_PREFIX);
    let long = "a".repeat(65);
    let bad = [
        "/v1/ws".to_owned(),
        "/v1/ws?".to_owned(),
        "/v1/ws?x=1".to_owned(),
        "/v1/ws?workstation_id".to_owned(),
        "/v1/ws?workstation_id=".to_owned(),
        format!("/v1/ws?Workstation_Id={id}"),
        format!("/v1/ws?workstation_id={id}&workstation_id={id}"),
        format!("/v1/ws?workstation_id={id}&workstation_id=wks_other"),
        format!("/v1/ws?workstation_id={}", id.replace('_', "%5F")),
        format!("/v1/ws?workstation_id={id}/x"),
        format!("/v1/ws?workstation_id={id}+x"),
        "/v1/ws?workstation_id=.".to_owned(),
        "/v1/ws?workstation_id=..".to_owned(),
        format!("/v1/ws?workstation_id={long}"),
    ];
    for path in &bad {
        match context.net.websocket_at(&context.relay, path).await {
            Ok(Err(400)) => {}
            Ok(Err(status)) => return Err(format!("{path}: refused with status {status}; the status is 400").into()),
            Ok(Ok(socket)) => {
                socket.close().await;
                return Err(
                    format!("{path}: the relay opened a WebSocket for an address that names no workstation").into()
                );
            }
            Err(e) => return Err(format!("{path}: {e}").into()),
        }
    }
    Ok(format!("{} addresses refused with 400 before any WebSocket", bad.len()))
}

async fn address_mismatch(context: Context) -> CaseResult {
    let host = context.relay.authority();
    // Two workstations that are logged in, each at its own address.
    let mut named = Workstation::connect(&context.net, &context.relay).await?;
    let mut signer = Workstation::connect(&context.net, &context.relay).await?;

    // A third socket at the first one's address. Opening it, and leaving it
    // without a hello, does nothing to the connection that is logged in.
    let (mut socket, challenge) = open_socket(&context.net, &context.relay, &named.id).await?;
    named.frames_until_pong().await.map_err(|e| {
        format!("a socket that has sent no hello disturbed the connection of the workstation it names: {e}")
    })?;

    // Its hello names the second workstation and is signed with that
    // workstation's own key: a login that would be accepted at the right
    // address. Here it is refused, with the error and the close code the
    // protocol gives.
    socket.send(&hello_frame(&challenge.nonce, &host, &signer.id, &signer.identity)).await?;
    match socket.recv().await? {
        Received::Frame(RelayFrame::Error { code: ErrorCode::BadRequest, .. }) => {}
        Received::Frame(RelayFrame::HelloAck { .. }) => {
            return Err("the relay accepted a hello that names another workstation than the address".to_owned().into());
        }
        other => return Err(format!("expected an error frame with bad_request, got {other:?}").into()),
    }
    loop {
        match socket.recv().await {
            Ok(Received::Closed) => break,
            Ok(Received::Frame(_)) => {}
            Err(e) => return Err(format!("the relay did not close the WebSocket after the mismatch: {e}").into()),
        }
    }
    ensure!(
        socket.close_code() == Some(latch_proto::relay::CLOSE_WORKSTATION_MISMATCH),
        "the relay closed with code {:?}; the close code for a mismatch is {}",
        socket.close_code(),
        latch_proto::relay::CLOSE_WORKSTATION_MISMATCH
    );

    // Neither workstation lost its connection to the refused socket.
    for (workstation, which) in [(&mut named, "the address named"), (&mut signer, "the hello named")] {
        workstation
            .frames_until_pong()
            .await
            .map_err(|e| format!("the refused login disturbed the connection of the workstation {which}: {e}"))?;
    }

    // The same with a key nobody knows: the answer is the same, so it tells
    // nothing about which workstations exist.
    let (mut socket, challenge) = open_socket(&context.net, &context.relay, &named.id).await?;
    let stranger = SigningIdentity::generate();
    socket.send(&hello_frame(&challenge.nonce, &host, &new_id(WORKSTATION_PREFIX), &stranger)).await?;
    match socket.recv().await? {
        Received::Frame(RelayFrame::Error { code: ErrorCode::BadRequest, .. }) => {}
        other => return Err(format!("a hello for an unknown workstation: expected bad_request, got {other:?}").into()),
    }
    socket.close().await;
    named.disconnect().await;
    signer.disconnect().await;
    Ok("bad_request, then close code 4001; the live connections stay".to_owned())
}

async fn hello_required_first(context: Context) -> CaseResult {
    let (mut socket, _) = open_socket(&context.net, &context.relay, &new_id(WORKSTATION_PREFIX)).await?;
    expect_not_logged_in(&mut socket, "pair.init before hello").await?;
    socket.close().await;
    Ok("pair.init before hello gets no slot".to_owned())
}

// ----- pairing -----

async fn slot_lifecycle(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let (slot_id, expires) = workstation.open_slot().await?;
    let now = workstation.relay_now();
    ensure!(expires > now, "the slot is already expired when it is handed out");
    ensure!(
        expires <= now + 5 * 60 * 1000 + 10_000,
        "the slot lasts {} s; a slot lasts five minutes",
        (expires - now) / 1000
    );
    let (other_slot, _) = workstation.open_slot().await?;
    ensure!(other_slot != slot_id, "two pair.init requests were given the same slot");

    let offer = workstation.offer(&slot_id);
    let link = offer.link().to_app_url();
    let mut phone = Phone::new(&context.net, &context.relay);
    let (_, request, pending_code) = phone.prepare_answer(&link)?;

    let wrong_slot = new_id(SLOT_PREFIX);
    let response = phone.complete(&wrong_slot, &request).await?;
    ensure!(response.refused(), "an answer to a slot that does not exist was not refused: {}", response.describe());

    let response = phone.complete(&slot_id, &request).await?;
    ensure!(response.ok(), "the answer to the slot was refused: {}", response.describe());
    let (device, handshake) = workstation.wait_completed(&slot_id).await?;
    ensure!(device == phone.relay_device(), "pair.completed carries a different device than the phone sent");
    ensure!(handshake == request.handshake, "pair.completed carries a different handshake than the phone sent");
    let accepted = offer.accept(&handshake).map_err(|e| format!("the handshake did not verify: {e}"))?;
    let phone_code = pending_code.reveal(&accepted.reveal).map_err(|e| format!("the phone refused the value: {e}"))?;
    ensure!(accepted.code == phone_code, "the two sides computed different confirmation codes");

    // Single use: neither a second phone nor the first one can answer again.
    let mut second = Phone::new(&context.net, &context.relay);
    let (_, second_request, _) = second.prepare_answer(&link)?;
    let response = second.complete(&slot_id, &second_request).await?;
    ensure!(response.refused(), "a second phone could answer a used slot: {}", response.describe());
    let response = phone.complete(&slot_id, &request).await?;
    ensure!(response.refused(), "a used slot could be answered again: {}", response.describe());
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::PairCompleted { .. })),
        "the workstation was sent pair.completed more than once for one slot"
    );
    Ok(format!("slot open for {} s, answered once, handshake intact", (expires - now) / 1000))
}

async fn pending_then_paired(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let mut phone = Phone::new(&context.net, &context.relay);
    let (slot_id, _) = workstation.open_slot().await?;
    let offer = workstation.offer(&slot_id);
    phone.answer(&offer.link().to_app_url()).await?;
    let (device, _) = workstation.wait_completed(&slot_id).await?;

    let pending = phone.events(0).await?;
    ensure!(!pending.paired, "the device is reported as paired before pair.accept");
    ensure!(pending.events.is_empty(), "a pending device already has events");

    let event_id = new_id(EVENT_PREFIX);
    let delivery = Delivery { device_id: phone.device_id.clone(), ciphertext: opaque(64) };
    let expires = workstation.relay_now() + 60_000;
    let outcome = workstation.send_deliveries(&event_id, DeliveryKind::Alert, expires, vec![delivery]).await?;
    ensure!(
        matches!(outcome, SendOutcome::Refused { .. }),
        "an event for a device that is not yet accepted was taken: {outcome:?}"
    );

    workstation.send(&WorkstationFrame::PairAccept { slot_id, device: device.clone() }).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "pair.accept was refused: {:?}", errors(&seen));
    let paired = phone.events(0).await?;
    ensure!(paired.paired, "the device is still not paired after pair.accept");
    ensure!(paired.events.is_empty(), "the refused event was queued anyway");

    workstation.reconnect().await?;
    ensure!(
        workstation.hello.devices.contains(&device),
        "hello_ack does not list the paired device: {:?}",
        workstation.hello.devices
    );
    Ok("paired:false before pair.accept, paired:true after, listed in hello_ack".to_owned())
}

async fn pair_reveal(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let mut other = Workstation::connect(&context.net, &context.relay).await?;
    let mut phone = Phone::new(&context.net, &context.relay);
    let (slot_id, _) = workstation.open_slot().await?;
    let offer = workstation.offer(&slot_id);
    let reveal = |value: &[u8]| WorkstationFrame::PairReveal { slot_id: slot_id.clone(), value: value.to_vec() };

    // Before a phone has answered there is nobody to reveal to.
    workstation.send(&reveal(&[7; 32])).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(!errors(&seen).is_empty(), "pair.reveal for a slot no phone has answered was not refused");

    let pending_code = phone.answer(&offer.link().to_app_url()).await?;
    let (_, handshake) = workstation.wait_completed(&slot_id).await?;
    let accepted = offer.accept(&handshake).map_err(|e| format!("the handshake did not verify: {e}"))?;
    let before = phone.events(0).await?;
    ensure!(before.pairing_reveal.is_none(), "the events answer carries a pairing_reveal that nobody sent");
    ensure!(!before.paired, "the device is reported as paired before pair.accept");

    // Not from another workstation, and not a value of another length.
    other.send(&reveal(&[7; 32])).await?;
    let seen = other.frames_until_pong().await?;
    ensure!(!errors(&seen).is_empty(), "another workstation's pair.reveal for this slot was not refused");
    for bad in [&[][..], &[7; 31], &[7; 33]] {
        workstation.send(&reveal(bad)).await?;
        let seen = workstation.frames_until_pong().await?;
        ensure!(!errors(&seen).is_empty(), "a pair.reveal value of {} bytes was not refused", bad.len());
    }
    ensure!(phone.events(0).await?.pairing_reveal.is_none(), "a refused pair.reveal reached the device all the same");

    // The value itself: passed on byte for byte, in every answer, while
    // the pairing waits.
    workstation.send(&reveal(&accepted.reveal)).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "pair.reveal was refused: {:?}", errors(&seen));
    for after in [0, 5] {
        let answer = phone.events(after).await?;
        ensure!(!answer.paired, "pair.reveal paired the device");
        ensure!(
            answer.pairing_reveal.as_deref() == Some(&accepted.reveal[..]),
            "the device was handed {:?}, not the value the workstation revealed",
            answer.pairing_reveal.as_deref().map(latch_proto::encoding::b64_encode)
        );
    }

    // Sent again, nothing changes. Another value is refused and the first
    // one stays: a value is revealed once.
    workstation.send(&reveal(&accepted.reveal)).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "the same pair.reveal sent again was refused: {:?}", errors(&seen));
    workstation.send(&reveal(&[7; 32])).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(!errors(&seen).is_empty(), "a second, different pair.reveal was not refused");
    let kept = phone.events(0).await?.pairing_reveal;
    ensure!(kept.as_deref() == Some(&accepted.reveal[..]), "a second pair.reveal replaced the first value");

    // What the phone does with it: the value matches the link, and both
    // sides have the same code.
    let code = pending_code
        .reveal(&kept.unwrap_or_default())
        .map_err(|e| format!("the value does not match the commitment in the link: {e}"))?;
    ensure!(code == accepted.code, "the two sides computed different confirmation codes");
    Ok("absent before pair.reveal, then handed to the pending device unchanged; a second value is refused".to_owned())
}

async fn pair_reject(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let mut phone = Phone::new(&context.net, &context.relay);
    let (slot_id, _) = workstation.open_slot().await?;
    phone.answer(&workstation.offer(&slot_id).link().to_app_url()).await?;
    let (device, _) = workstation.wait_completed(&slot_id).await?;

    workstation.send(&WorkstationFrame::PairReject { slot_id: slot_id.clone() }).await?;
    workstation.frames_until_pong().await?;
    ensure!(!is_paired(&phone).await?, "the device is paired after pair.reject");

    // The slot is gone: accepting it now must not pair the device.
    workstation.send(&WorkstationFrame::PairAccept { slot_id, device }).await?;
    workstation.frames_until_pong().await?;
    ensure!(!is_paired(&phone).await?, "pair.accept after pair.reject paired the device");
    workstation.reconnect().await?;
    ensure!(workstation.hello.devices.is_empty(), "hello_ack lists a rejected device");
    Ok("a rejected device is not paired, and the slot cannot be accepted afterwards".to_owned())
}

async fn accept_names_the_device(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let mut phone = Phone::new(&context.net, &context.relay);
    let (slot_id, _) = workstation.open_slot().await?;
    phone.answer(&workstation.offer(&slot_id).link().to_app_url()).await?;
    let (mut device, _) = workstation.wait_completed(&slot_id).await?;

    // The workstation accepts a key other than the one the phone holds, as
    // it would if the handshake had named a different key than the relay
    // was given.
    device.auth_key = SigningIdentity::generate().public().to_vec();
    workstation.send(&WorkstationFrame::PairAccept { slot_id, device }).await?;
    workstation.frames_until_pong().await?;
    ensure!(!is_paired(&phone).await?, "the phone is paired although the workstation accepted a different key");
    Ok("the device that answered is not paired by an accept that names another key".to_owned())
}

async fn device_id_from_key(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let (slot_id, _) = workstation.open_slot().await?;
    let link = workstation.offer(&slot_id).link().to_app_url();
    let mut phone = Phone::new(&context.net, &context.relay);
    let (_, honest, _) = phone.prepare_answer(&link)?;
    let other = Phone::new(&context.net, &context.relay);
    let own = phone.device_id.clone();

    // The same key under an identifier it does not give: one that was
    // generated, the identifier of another key, and the right one in another
    // spelling.
    let claims = [
        ("a generated identifier", new_id(DEVICE_PREFIX)),
        ("the identifier of another key", other.device_id.clone()),
        ("the right identifier in capital letters", own.to_uppercase().replace("DEV_", DEVICE_PREFIX)),
        ("the right identifier cut short", own[..own.len() - 8].to_owned()),
    ];
    for (what, claimed) in &claims {
        let mut request = honest.clone();
        request.device.device_id = claimed.clone();
        let response = phone.complete(&slot_id, &request).await?;
        ensure!(
            response.status == 400,
            "a device was registered under {what}, which its key does not give: {}",
            response.describe()
        );
        // Nothing is registered under the claimed name.
        let mut liar = Phone::new(&context.net, &context.relay);
        liar.auth = SigningIdentity::from_bytes(&phone.auth.to_bytes());
        liar.device_id = claimed.clone();
        let response = liar.signed("GET", &liar.events_path(0), Vec::new()).await?;
        ensure!(auth_refused(&response), "{what} can make signed requests after the refusal: {}", response.describe());
    }
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::PairCompleted { .. })),
        "a refused answer was passed to the workstation"
    );

    // The refusals did not use the slot up: the honest answer is taken.
    let response = phone.complete(&slot_id, &honest).await?;
    ensure!(response.ok(), "the honest answer was refused after the false ones: {}", response.describe());
    let (device, _) = workstation.wait_completed(&slot_id).await?;
    ensure!(device == phone.relay_device(), "pair.completed carries a different device than the phone sent");
    ensure!(
        latch_proto::ids::device_id_matches_key(&device.device_id, &device.auth_key),
        "pair.completed names a device whose identifier is not its key's"
    );
    Ok(format!("{} false identifiers refused with 400; the honest answer was taken", claims.len()))
}

async fn device_id_single_use(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await?;

    // The same phone, with the same keys, answers a slot of another
    // workstation, and then a second slot of its own.
    let mut other = Workstation::connect(&context.net, &context.relay).await?;
    let (other_slot, _) = other.open_slot().await?;
    let (_, request, _) = phone.prepare_answer(&other.offer(&other_slot).link().to_app_url())?;
    let response = phone.complete(&other_slot, &request).await?;
    ensure!(
        response.status == 400,
        "a device identifier that is paired was registered again, with another workstation: {}",
        response.describe()
    );
    let (own_slot, _) = workstation.open_slot().await?;
    let (_, request, _) = phone.prepare_answer(&workstation.offer(&own_slot).link().to_app_url())?;
    let response = phone.complete(&own_slot, &request).await?;
    ensure!(
        response.status == 400,
        "a device identifier that is paired was registered again, with its own workstation: {}",
        response.describe()
    );
    for (name, seen) in [("other", other.frames_until_pong().await?), ("own", workstation.frames_until_pong().await?)] {
        ensure!(
            !seen.iter().any(|f| matches!(f, RelayFrame::PairCompleted { .. })),
            "the {name} workstation was sent pair.completed for a device identifier that is taken"
        );
    }

    // The other workstation cannot reach the device, and the device's queue
    // still holds what its own workstation sent, and only that.
    let foreign = Delivery { device_id: phone.device_id.clone(), ciphertext: opaque(64) };
    let foreign_event = new_id(EVENT_PREFIX);
    let expires = other.relay_now() + 60_000;
    let outcome = other.send_deliveries(&foreign_event, DeliveryKind::Alert, expires, vec![foreign]).await?;
    ensure!(
        matches!(outcome, SendOutcome::Refused { .. }),
        "a second workstation could send to a device that is not its own: {outcome:?}"
    );
    other.send(&WorkstationFrame::DeviceRevoke { device_id: phone.device_id.clone() }).await?;
    other.frames_until_pong().await?;
    let queue = phone.events(0).await?;
    ensure!(queue.paired, "a second workstation could revoke a device that is not its own");
    ensure!(
        queue.events.len() == 1 && queue.events[0].event_id == event.event_id,
        "the device's queue does not hold exactly the one event of its own workstation"
    );
    Ok("a paired identifier cannot be registered again; a second workstation cannot use or revoke it".to_owned())
}

// ----- events -----

async fn delivery_and_order(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    let first = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let third = workstation.approval_event(Duration::from_secs(180), RiskLevel::Medium);

    let mut sent: Vec<(String, DeliveryKind, u64, Vec<u8>)> = Vec::new();
    let mut used = Vec::new();
    // An alert, a background message, another alert.
    let envelope = workstation.seal(&phone.device_id, &WorkstationMessage::Event { event: Box::new(first.clone()) })?;
    sent.push((first.event_id.clone(), DeliveryKind::Alert, first.integrity.expires_at_unix_ms, envelope));
    let hello = WorkstationMessage::Paired {
        workstation_id: workstation.id.clone(),
        workstation_label: workstation.label.clone(),
    };
    let envelope = workstation.seal(&phone.device_id, &hello)?;
    sent.push((new_id(EVENT_PREFIX), DeliveryKind::Background, workstation.relay_now() + 90_000, envelope));
    let envelope = workstation.seal(&phone.device_id, &WorkstationMessage::Event { event: Box::new(third.clone()) })?;
    sent.push((third.event_id.clone(), DeliveryKind::Alert, third.integrity.expires_at_unix_ms, envelope));

    for (event_id, kind, expires, ciphertext) in &sent {
        let delivery = Delivery { device_id: phone.device_id.clone(), ciphertext: ciphertext.clone() };
        match workstation.send_deliveries(event_id, *kind, *expires, vec![delivery]).await? {
            SendOutcome::Accepted(quota) => used.push(quota.pushes_used),
            SendOutcome::Refused { code, message } => {
                return Err(format!("event.send was refused: {code:?} {message}").into());
            }
        }
    }
    ensure!(used.windows(2).all(|w| w[0] <= w[1]), "pushes_used went down: {used:?}");

    let queue = phone.events(0).await?;
    ensure!(queue.paired, "the device is not reported as paired");
    ensure!(
        queue.events.len() == sent.len(),
        "sent {} events, the device was given {}",
        sent.len(),
        queue.events.len()
    );
    ensure!(queue.events[0].seq == 1, "the first event has seq {}, not 1", queue.events[0].seq);
    ensure!(
        queue.events.windows(2).all(|w| w[0].seq < w[1].seq),
        "seq does not increase: {:?}",
        queue.events.iter().map(|e| e.seq).collect::<Vec<_>>()
    );
    for (queued, (event_id, kind, expires, ciphertext)) in queue.events.iter().zip(&sent) {
        ensure!(&queued.event_id == event_id, "events are out of order: {} where {event_id} was sent", queued.event_id);
        ensure!(queued.kind == *kind, "{event_id}: kind changed to {:?}", queued.kind);
        ensure!(queued.expires_at_unix_ms == *expires, "{event_id}: expires_at_unix_ms changed");
        ensure!(&queued.ciphertext == ciphertext, "{event_id}: the ciphertext was changed in transit");
    }
    // The phone opens them with its own session, in order.
    let opened: Vec<WorkstationMessage> =
        queue.events.iter().map(|e| phone.open(&e.ciphertext)).collect::<Result<_, _>>()?;
    ensure!(
        opened[0] == WorkstationMessage::Event { event: Box::new(first) },
        "the first envelope did not open to the event that was sent"
    );
    ensure!(opened[1] == hello, "the second envelope did not open to the message that was sent");
    ensure!(
        opened[2] == WorkstationMessage::Event { event: Box::new(third) },
        "the third envelope did not open to the event that was sent"
    );
    Ok("3 events delivered in order with seq 1.., ciphertext unchanged, all opened by the phone".to_owned())
}

async fn after_paging(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
        workstation.deliver(&phone.device_id, &event).await?;
        ids.push(event.event_id);
    }
    let all = phone.events(0).await?.events;
    ensure!(all.len() == 3, "expected 3 events, got {}", all.len());

    let later = phone.events(all[0].seq).await?.events;
    ensure!(
        later.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>() == [ids[1].as_str(), ids[2].as_str()],
        "after={} did not return exactly the two later events",
        all[0].seq
    );
    ensure!(later.iter().all(|e| e.seq > all[0].seq), "after={} returned an event that is not later", all[0].seq);
    let last = phone.events(all[1].seq).await?.events;
    ensure!(last.len() == 1 && last[0].event_id == ids[2], "after={} did not return only the last event", all[1].seq);
    ensure!(phone.events(all[2].seq).await?.events.is_empty(), "after the last seq there are still events");
    ensure!(phone.events(all[2].seq + 1000).await?.events.is_empty(), "a seq from the future returned events");
    // Asking again gives the same answer: reading does not consume.
    ensure!(phone.events(0).await?.events == all, "a second read of the queue differs from the first");
    Ok("after=N returns exactly the events with seq > N, and reading does not consume them".to_owned())
}

/// The entries of an events answer that say an event is over.
fn resolved_in(answer: &DeviceEventsResponse) -> Vec<&QueuedEvent> {
    answer.events.iter().filter(|e| e.entry == EntryType::Resolved).collect()
}

async fn events_more(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let mut sent = Vec::new();
    while sent.len() < PAGING_SENDS {
        let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
        match workstation.send_event(&phone.device_id, &event).await? {
            SendOutcome::Accepted(_) => sent.push(event.event_id),
            // A relay may limit a new workstation. The case works with what
            // it took.
            SendOutcome::Refused { code: ErrorCode::QuotaExceeded | ErrorCode::RateLimited, .. } => break,
            SendOutcome::Refused { code, message } => {
                return Err(format!("event {} was refused: {code:?} {message}", sent.len() + 1).into());
            }
        }
    }
    ensure!(!sent.is_empty(), "the relay took no event at all");

    let (mut after, mut answers) = (0, 0);
    let mut received = Vec::new();
    loop {
        let answer = phone.events(after).await?;
        answers += 1;
        for entry in &answer.events {
            ensure!(entry.seq > after, "seq {} follows seq {after}: entries are not in rising order", entry.seq);
            after = entry.seq;
            received.push(entry.event_id.clone());
        }
        if !answer.more {
            break;
        }
        ensure!(!answer.events.is_empty(), "an answer with no events says that there are more");
    }
    ensure!(received == sent, "{} events were sent, and following `more` gave {}", sent.len(), received.len());
    let nothing = phone.events(after).await?;
    ensure!(nothing.events.is_empty() && !nothing.more, "after the last event there are more");
    Ok(format!("{} events in {answers} answer(s), in the order of seq", sent.len()))
}

async fn one_by_id(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    let (_other_workstation, other) = paired(&context).await?;
    let first = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let second = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &first).await?;
    workstation.deliver(&phone.device_id, &second).await?;
    let path = |event_id: &str| format!("/v1/events/{event_id}");

    // Out of order, as pushes may arrive.
    let response = phone.signed("GET", &path(&second.event_id), Vec::new()).await?;
    ensure!(response.status == 200, "a waiting event was not served by its identifier: {}", response.describe());
    let entry: QueuedEvent = serde_json::from_slice(&response.body)
        .map_err(|e| format!("the answer is not one queued event: {e}: {}", response.describe()))?;
    let listed = phone.events(0).await?.events;
    ensure!(listed.len() == 2, "fetching one event changed the queue: {} events are left", listed.len());
    ensure!(entry == listed[1], "the event fetched by its identifier is not the one in the queue");
    let WorkstationMessage::Event { event } = phone.open(&entry.ciphertext)? else {
        return Err("the envelope does not hold an event".into());
    };
    ensure!(event.event_id == second.event_id, "the envelope holds another event");
    let again = phone.signed("GET", &path(&second.event_id), Vec::new()).await?;
    ensure!(again.status == 200 && again.body == response.body, "the same request again got another answer");

    // Nobody else gets it.
    let response = phone.signed_with("GET", &path(&first.event_id), Vec::new(), Tamper::NoHeaders).await?;
    ensure!(auth_refused(&response), "an event was served without a signature: {}", response.describe());
    let response = phone.signed_with("GET", &path(&first.event_id), Vec::new(), Tamper::WrongKey).await?;
    ensure!(auth_refused(&response), "an event was served for a wrong signature: {}", response.describe());
    let refusals = [
        ("another device's event", other.signed("GET", &path(&first.event_id), Vec::new()).await?),
        ("an unknown event", phone.signed("GET", &path(&new_id(EVENT_PREFIX)), Vec::new()).await?),
        ("a resolved event", {
            workstation
                .send(&WorkstationFrame::EventResolved { event_id: first.event_id.clone(), deliveries: Vec::new() })
                .await?;
            workstation.frames_until_pong().await?;
            phone.signed("GET", &path(&first.event_id), Vec::new()).await?
        }),
    ];
    for (what, response) in &refusals {
        ensure!(response.status == 404, "{what} was not answered with 404: {}", response.describe());
        ensure!(response.body == refusals[0].1.body, "{what} is told apart from another device's event");
    }
    let response = phone.signed("GET", "/v1/events/a%20b", Vec::new()).await?;
    ensure!(response.status == 400, "a malformed identifier was not refused with 400: {}", response.describe());
    Ok("served to its own device while it waits; 404 in the same words for everything else".to_owned())
}

async fn resolve(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let decided = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let waiting = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &decided).await?;
    workstation.deliver(&phone.device_id, &waiting).await?;
    let before = phone.events(0).await?;
    ensure!(resolved_in(&before).is_empty(), "an event is listed as resolved before anything was resolved");
    let seen_up_to = before.events.iter().map(|e| e.seq).max().ok_or("no events were queued")?;

    workstation
        .send(&WorkstationFrame::EventResolved { event_id: decided.event_id.clone(), deliveries: Vec::new() })
        .await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "event.resolved was refused: {:?}", errors(&seen));

    let fresh = phone.events(0).await?;
    let is_event = |e: &&QueuedEvent| e.entry == EntryType::Event;
    ensure!(
        fresh.events.iter().filter(is_event).all(|e| e.event_id != decided.event_id),
        "a resolved event is still in the queue"
    );
    ensure!(
        fresh.events.iter().filter(is_event).any(|e| e.event_id == waiting.event_id),
        "resolving one event removed another"
    );
    ensure!(
        resolved_in(&fresh).iter().any(|e| e.event_id == decided.event_id),
        "no entry of type resolved names the event (after=0)"
    );
    // A phone that had already fetched both events must still be told, by
    // an entry with a later seq.
    let caught_up = phone.events(seen_up_to).await?;
    let entry = resolved_in(&caught_up)
        .into_iter()
        .find(|e| e.event_id == decided.event_id)
        .ok_or_else(|| format!("a phone that had seen the event (after={seen_up_to}) is not told it was resolved"))?;
    ensure!(entry.seq > seen_up_to, "the resolved entry has seq {}, not above {seen_up_to}", entry.seq);
    ensure!(entry.ciphertext.is_empty(), "a resolved entry without a result carries a ciphertext");
    ensure!(
        resolved_in(&caught_up).iter().all(|e| e.event_id != waiting.event_id),
        "an unresolved event is listed as resolved"
    );
    Ok("the resolved event left the queue and an entry of type resolved, with its own seq, names it".to_owned())
}

async fn expiry(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let short = workstation.approval_event(Duration::from_millis(2000), RiskLevel::Low);
    let long = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &short).await?;
    workstation.deliver(&phone.device_id, &long).await?;
    ensure!(phone.events(0).await?.events.len() == 2, "the two events were not both queued");

    // Wait until the relay's clock is well past the short event's expiry.
    let wait = (short.integrity.expires_at_unix_ms + 700).saturating_sub(workstation.relay_now());
    tokio::time::sleep(Duration::from_millis(wait)).await;
    let later = phone.events(0).await?.events;
    ensure!(later.iter().all(|e| e.event_id != short.event_id), "an event is still served after it expired");
    ensure!(later.iter().any(|e| e.event_id == long.event_id), "an event that has not expired was dropped");

    // An event that is already expired when it is sent must not be served.
    let mut stale = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    stale.integrity.expires_at_unix_ms = workstation.relay_now().saturating_sub(60_000);
    let outcome = workstation.send_event(&phone.device_id, &stale).await?;
    ensure!(
        phone.events(0).await?.events.iter().all(|e| e.event_id != stale.event_id),
        "an event sent after its expiry was queued ({outcome:?})"
    );
    Ok("an event is dropped once expires_at_unix_ms passes".to_owned())
}

async fn only_for_paired_devices(context: Context) -> CaseResult {
    let (mut workstation, phone_a) = paired(&context).await?;
    let mut phone_b = Phone::new(&context.net, &context.relay);
    workstation.pair(&mut phone_b).await?;

    // A device the relay has never heard of.
    let unknown = Delivery { device_id: new_id(DEVICE_PREFIX), ciphertext: opaque(64) };
    let expires = workstation.relay_now() + 60_000;
    let outcome =
        workstation.send_deliveries(&new_id(EVENT_PREFIX), DeliveryKind::Alert, expires, vec![unknown]).await?;
    ensure!(matches!(outcome, SendOutcome::Refused { .. }), "an event for an unknown device was taken: {outcome:?}");

    // A device paired with another workstation.
    let (_other_workstation, stranger) = paired(&context).await?;
    let foreign = Delivery { device_id: stranger.device_id.clone(), ciphertext: opaque(64) };
    let foreign_event = new_id(EVENT_PREFIX);
    let outcome = workstation.send_deliveries(&foreign_event, DeliveryKind::Alert, expires, vec![foreign]).await?;
    ensure!(
        matches!(outcome, SendOutcome::Refused { .. }),
        "a workstation could send to a device it is not paired with: {outcome:?}"
    );
    ensure!(
        stranger.events(0).await?.events.iter().all(|e| e.event_id != foreign_event),
        "the other workstation's device was given the event"
    );

    // An event for A only.
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone_a.device_id, &event).await?;
    ensure!(phone_a.events(0).await?.events.len() == 1, "the event did not reach its device");
    ensure!(phone_b.events(0).await?.events.is_empty(), "a device was given an event addressed to another");

    // B cannot answer it.
    let response = phone_b.post_decision(&event.event_id, opaque(128)).await?;
    ensure!(response.refused(), "a device could post a decision for an event it was not sent: {}", response.describe());
    // B cannot read A's queue, signing as itself.
    let response = phone_b.signed("GET", &phone_a.events_path(0), Vec::new()).await?;
    ensure!(response.refused(), "a device could read another device's queue: {}", response.describe());
    // And naming A while signing with B's key fails authentication.
    let mut impostor = Phone::new(&context.net, &context.relay);
    impostor.device_id = phone_a.device_id.clone();
    let response = impostor.signed("GET", &phone_a.events_path(0), Vec::new()).await?;
    ensure!(
        auth_refused(&response),
        "a request naming a device but signed with another key was not refused with 401 or 403: {}",
        response.describe()
    );
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::Decision { .. })),
        "the refused decision was passed to the workstation"
    );
    Ok("unknown and foreign devices refused; a device reads and answers only its own events".to_owned())
}

// ----- decisions -----

async fn decision_round_trip(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;

    // First message of the session, as the daemon sends it.
    let hello = WorkstationMessage::Paired {
        workstation_id: workstation.id.clone(),
        workstation_label: workstation.label.clone(),
    };
    let envelope = workstation.seal(&phone.device_id, &hello)?;
    let delivery = Delivery { device_id: phone.device_id.clone(), ciphertext: envelope };
    let expires = workstation.relay_now() + 120_000;
    let outcome =
        workstation.send_deliveries(&new_id(EVENT_PREFIX), DeliveryKind::Background, expires, vec![delivery]).await?;
    ensure!(matches!(outcome, SendOutcome::Accepted(_)), "the first message was refused: {outcome:?}");

    // A high-risk approval request.
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::High);
    workstation.deliver(&phone.device_id, &event).await?;

    let queue = phone.events(0).await?.events;
    ensure!(queue.len() == 2, "expected 2 queued messages, got {}", queue.len());
    ensure!(phone.open(&queue[0].ciphertext)? == hello, "the first message did not open correctly");
    let WorkstationMessage::Event { event: received } = phone.open(&queue[1].ciphertext)? else {
        return Err("the second message is not an event".into());
    };
    ensure!(*received == event, "the phone opened a different event than the workstation sent");

    let (signed, ciphertext) = phone.seal_decision(&received, DecisionKind::Approve, UserPresence::Biometric)?;
    let response = phone.post_decision(&event.event_id, ciphertext.clone()).await?;
    ensure!(response.ok(), "the decision was refused: {}", response.describe());

    let (device_id, forwarded) = workstation.wait_decision(&event.event_id).await?;
    ensure!(device_id == phone.device_id, "the decision frame names device {device_id}, not the one that sent it");
    ensure!(forwarded == ciphertext, "the decision ciphertext was changed in transit");
    let opened = workstation.open_decision(&device_id, &forwarded)?;
    ensure!(opened == signed, "the workstation opened a different decision than the phone signed");
    let decision_key = workstation.devices[&device_id].decision_key.clone();
    latch_crypto::decision::check(&event, &opened, &device_id, &decision_key, workstation.relay_now())
        .map_err(|e| format!("latch_crypto::decision::check refused the decision: {e}"))?;

    workstation
        .send(&WorkstationFrame::EventResolved { event_id: event.event_id.clone(), deliveries: Vec::new() })
        .await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::Decision { .. })),
        "the decision was delivered to the workstation twice"
    );
    Ok("pairing, event, signed APPROVE and latch_crypto::decision::check all passed end to end".to_owned())
}

async fn decision_held_while_offline(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Medium);
    workstation.deliver(&phone.device_id, &event).await?;
    let queue = phone.events(0).await?.events;
    let WorkstationMessage::Event { event: received } =
        phone.open(&queue.first().ok_or("the event was not queued")?.ciphertext)?
    else {
        return Err("the queued message is not an event".into());
    };

    workstation.disconnect().await;
    let (signed, ciphertext) = phone.seal_decision(&received, DecisionKind::Deny, UserPresence::DeviceUnlocked)?;
    let response = phone.post_decision(&event.event_id, ciphertext).await?;
    ensure!(response.ok(), "a decision made while the workstation is away was refused: {}", response.describe());

    workstation.reconnect().await?;
    let (device_id, forwarded) = workstation.wait_decision(&event.event_id).await?;
    let opened = workstation.open_decision(&device_id, &forwarded)?;
    ensure!(opened == signed, "the held decision is not the one the phone signed");
    let decision_key = workstation.devices[&device_id].decision_key.clone();
    latch_crypto::decision::check(&event, &opened, &device_id, &decision_key, workstation.relay_now())
        .map_err(|e| format!("latch_crypto::decision::check refused the held decision: {e}"))?;
    Ok("a DENY posted while the workstation was disconnected arrived after it reconnected".to_owned())
}

/// A paired workstation and phone, an event the phone has read, and a
/// decision for it that the relay took. Returns the event's identifier and
/// the decision's ciphertext.
async fn posted_decision(workstation: &mut Workstation, phone: &mut Phone) -> Result<(String, Vec<u8>), String> {
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Medium);
    workstation.deliver(&phone.device_id, &event).await?;
    let queue = phone.events(0).await?.events;
    let queued = queue.iter().find(|e| e.event_id == event.event_id).ok_or("the event was not queued")?;
    let WorkstationMessage::Event { event: received } = phone.open(&queued.ciphertext)? else {
        return Err("the queued message is not an event".into());
    };
    let (_, ciphertext) = phone.seal_decision(&received, DecisionKind::Approve, UserPresence::DeviceUnlocked)?;
    let response = phone.post_decision(&event.event_id, ciphertext.clone()).await?;
    if !response.ok() {
        return Err(format!("the decision was refused: {}", response.describe()));
    }
    Ok((event.event_id, ciphertext))
}

/// The `decision` frames for `event` among `frames`.
fn decisions_for(frames: &[RelayFrame], event: &str) -> usize {
    frames.iter().filter(|f| matches!(f, RelayFrame::Decision { event_id, .. } if event_id == event)).count()
}

/// The relay's numbers of the `decision` frames for `event` among `frames`.
fn numbers_for(frames: &[RelayFrame], event: &str) -> Vec<u64> {
    frames
        .iter()
        .filter_map(|f| match f {
            RelayFrame::Decision { event_id, seq, .. } if event_id == event => *seq,
            _ => None,
        })
        .collect()
}

/// Skips a case when the relay does not name the feature it is about.
fn needs(workstation: &Workstation, feature: &str) -> Result<(), Stop> {
    if workstation.relay_can(feature) {
        Ok(())
    } else {
        Err(Stop::Skip(format!("the relay's hello_ack does not name the feature {feature:?}")))
    }
}

async fn decision_redelivered_until_acknowledged(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_DECISION_ACK)?;
    let (event_id, ciphertext) = posted_decision(&mut workstation, &mut phone).await?;

    // The workstation reads the frame and then loses its connection before
    // it has saved anything: it never acknowledges.
    let first = workstation
        .wait_for("decision", |frame| match frame {
            RelayFrame::Decision { event_id: id, seq, ciphertext, .. } if *id == event_id => {
                Some((*seq, ciphertext.clone()))
            }
            _ => None,
        })
        .await?;
    ensure!(first.1 == ciphertext, "the decision ciphertext was changed in transit");
    let number = first.0.ok_or("the decision frame has no seq")?;
    for login in 1..=2 {
        workstation.reconnect().await?;
        ensure!(
            workstation.hello.backlog == 1,
            "hello_ack.backlog is {} with one stored decision (login {login})",
            workstation.hello.backlog
        );
        let seen = workstation.frames_until_pong().await?;
        ensure!(
            decisions_for(&seen, &event_id) == 1,
            "after login {login} an unacknowledged decision was delivered {} time(s), not once",
            decisions_for(&seen, &event_id)
        );
        ensure!(
            numbers_for(&seen, &event_id) == [number],
            "the decision delivered again after login {login} has seq {:?}, not {number}",
            numbers_for(&seen, &event_id)
        );
        let same = seen.iter().any(|f| {
            matches!(f, RelayFrame::Decision { device_id, ciphertext: again, .. }
                if *device_id == phone.device_id && *again == ciphertext)
        });
        ensure!(same, "the decision delivered again after login {login} is not the one the phone sent");
    }

    // The phone repeats its request, as it does when it saw no answer. The
    // relay holds the decision already and does not pass it on twice.
    let response = phone.post_decision(&event_id, ciphertext.clone()).await?;
    ensure!(response.ok(), "the same decision posted again was refused: {}", response.describe());
    let seen = workstation.frames_until_pong().await?;
    ensure!(decisions_for(&seen, &event_id) == 0, "a decision posted twice was passed on twice on one connection");
    Ok("an unacknowledged decision came again after each of two logins, unchanged, under the same seq".to_owned())
}

async fn decision_acknowledged_not_redelivered(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_DECISION_ACK)?;
    let (acknowledged, first) = posted_decision(&mut workstation, &mut phone).await?;
    let (resolved, second) = posted_decision(&mut workstation, &mut phone).await?;
    let (open, _) = posted_decision(&mut workstation, &mut phone).await?;
    // The frames read so far were dropped while waiting for other answers.
    // A login brings all three decisions again, with their numbers.
    workstation.reconnect().await?;
    ensure!(
        workstation.hello.backlog == 3,
        "hello_ack.backlog is {} with three stored decisions",
        workstation.hello.backlog
    );
    let mut seen = workstation.frames_until_pong().await?;
    let number = *numbers_for(&seen, &acknowledged).first().ok_or("the decision frame has no seq")?;
    let highest = [&acknowledged, &resolved, &open].iter().flat_map(|id| numbers_for(&seen, id)).max().unwrap_or(0);

    workstation.ack_decision(number).await?;
    // An acknowledgement may be sent twice, and one for a number the relay
    // does not hold gets no answer.
    workstation.ack_decision(number).await?;
    workstation.ack_decision(highest + 1_000_000).await?;
    workstation.send(&WorkstationFrame::EventResolved { event_id: resolved.clone(), deliveries: Vec::new() }).await?;
    seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "decision.ack or event.resolved was answered with an error: {:?}", errors(&seen));

    // A phone that saw no answer to its request sends it again. It must not
    // be told "not found" about a decision that was passed on.
    for (event_id, ciphertext) in [(&acknowledged, first), (&resolved, second)] {
        let response = phone.post_decision(event_id, ciphertext).await?;
        ensure!(
            response.ok(),
            "a decision that was taken, posted again after its delivery ended, was refused: {}",
            response.describe()
        );
    }

    workstation.reconnect().await?;
    ensure!(
        workstation.hello.backlog == 1,
        "hello_ack.backlog is {} with one stored decision",
        workstation.hello.backlog
    );
    let seen = workstation.frames_until_pong().await?;
    ensure!(decisions_for(&seen, &acknowledged) == 0, "an acknowledged decision was delivered again");
    ensure!(decisions_for(&seen, &resolved) == 0, "the decision of a resolved event was delivered again");
    ensure!(
        decisions_for(&seen, &open) == 1,
        "the acknowledgement of one decision stopped the delivery of another ({} delivered)",
        decisions_for(&seen, &open)
    );
    Ok("decision.ack and event.resolved each end the delivery of one decision and of no other".to_owned())
}

async fn decision_second_for_the_same_event(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_DECISION_ACK)?;
    let (event_id, first) = posted_decision(&mut workstation, &mut phone).await?;
    // A workstation that refuses a decision leaves the event open, and the
    // phone answers again: other bytes, same device, same event, before
    // the first was acknowledged.
    let mut posted = vec![first];
    for index in 1..MAX_UNACKNOWLEDGED_DECISIONS {
        let other = opaque(80 + index);
        let response = phone.post_decision(&event_id, other.clone()).await?;
        ensure!(response.ok(), "decision {} for the same event was refused: {}", index + 1, response.describe());
        posted.push(other);
    }
    let seen = workstation.frames_until_pong().await?;
    let numbers = numbers_for(&seen, &event_id);
    ensure!(
        numbers.len() == posted.len(),
        "{} different decisions were posted and {} were passed on",
        posted.len(),
        numbers.len()
    );
    ensure!(
        numbers.windows(2).all(|w| w[0] < w[1]),
        "the decisions' numbers do not rise in order of arrival: {numbers:?}"
    );
    let one_more = phone.post_decision(&event_id, opaque(200)).await?;
    ensure!(
        one_more.status == 429,
        "decision {} without an acknowledgement was answered {}, not 429",
        posted.len() + 1,
        one_more.describe()
    );
    // Acknowledging one makes room for one.
    workstation.ack_decision(numbers[0]).await?;
    workstation.frames_until_pong().await?;
    let after_ack = phone.post_decision(&event_id, opaque(200)).await?;
    ensure!(after_ack.ok(), "after an acknowledgement a further decision was refused: {}", after_ack.describe());
    workstation.reconnect().await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        decisions_for(&seen, &event_id) == posted.len(),
        "after a login {} decisions came again, not {}",
        decisions_for(&seen, &event_id),
        posted.len()
    );
    Ok(format!("{} different decisions for one event were each stored, numbered and passed on", posted.len()))
}

/// A `decision_result` message for an event that is over.
fn result_message(event_id: &str) -> WorkstationMessage {
    WorkstationMessage::DecisionResult {
        event_id: event_id.to_owned(),
        outcome: DecisionOutcome::Accepted,
        reason: None,
        event_over: true,
        decided_by: Some(EndedBy::ThisDevice),
        about: None,
    }
}

async fn results_with_resolved(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_RESULTS)?;
    let mut silent = Phone::new(&context.net, &context.relay);
    workstation.pair(&mut silent).await?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let deliveries = vec![
        Delivery {
            device_id: phone.device_id.clone(),
            ciphertext: workstation
                .seal(&phone.device_id, &WorkstationMessage::Event { event: Box::new(event.clone()) })?,
        },
        Delivery {
            device_id: silent.device_id.clone(),
            ciphertext: workstation
                .seal(&silent.device_id, &WorkstationMessage::Event { event: Box::new(event.clone()) })?,
        },
    ];
    let expires = workstation.relay_now() + 120_000;
    let SendOutcome::Accepted(before) =
        workstation.send_deliveries(&event.event_id, DeliveryKind::Alert, expires, deliveries).await?
    else {
        return Err("event.send for two devices was refused".into());
    };
    for entry in phone.events(0).await?.events {
        if entry.entry == EntryType::Event {
            phone.open(&entry.ciphertext)?;
        }
    }

    // The result goes to one of the two devices.
    let message = result_message(&event.event_id);
    let sealed = workstation.seal(&phone.device_id, &message)?;
    let frame = WorkstationFrame::EventResolved {
        event_id: event.event_id.clone(),
        deliveries: vec![Delivery { device_id: phone.device_id.clone(), ciphertext: sealed.clone() }],
    };
    workstation.send(&frame).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "event.resolved with a delivery was refused: {:?}", errors(&seen));
    // The same frame again must not store the result a second time.
    workstation.send(&frame).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "event.resolved sent again was refused: {:?}", errors(&seen));

    let answer = phone.events(0).await?;
    let entries = resolved_in(&answer);
    let with_result: Vec<&&QueuedEvent> = entries.iter().filter(|e| !e.ciphertext.is_empty()).collect();
    ensure!(with_result.len() == 1, "{} resolved entries carry a result, not one", with_result.len());
    let entry = with_result[0];
    ensure!(entry.event_id == event.event_id, "the resolved entry names {:?}", entry.event_id);
    ensure!(entry.ciphertext == sealed, "the result was changed in transit");
    let seq = entry.seq;
    ensure!(phone.open(&entry.ciphertext.clone())? == message, "the result does not open to what was sealed");
    let other = silent.events(0).await?;
    let told = resolved_in(&other);
    ensure!(
        told.iter().any(|e| e.event_id == event.event_id && e.ciphertext.is_empty()),
        "the device without a result is not told that the event is over, or was given a ciphertext"
    );
    // A result counts against no quota.
    let again = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let after = workstation.deliver(&phone.device_id, &again).await?;
    ensure!(
        after.pushes_used == before.pushes_used + 1,
        "pushes_used went from {} to {} over one event.resolved with a result and one event for one device",
        before.pushes_used,
        after.pushes_used
    );
    // Once the phone has moved past the entry, the relay does not keep it.
    phone.events(seq).await?;
    let later = phone.events(0).await?;
    ensure!(
        resolved_in(&later).iter().all(|e| e.seq != seq),
        "a resolved entry is still handed out after a request with after={seq}"
    );
    Ok("a result sent with event.resolved reached its device once, unchanged, as an entry of type resolved".to_owned())
}

/// The workstation did not see the `event.accepted`, and the event has ended
/// meanwhile. Its frame goes out again after a login, before the
/// `event.resolved`.
async fn repeat_after_resolved(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let message = WorkstationMessage::Event { event: Box::new(event.clone()) };
    let deliveries = vec![Delivery {
        device_id: phone.device_id.clone(),
        ciphertext: workstation.seal(&phone.device_id, &message)?,
    }];
    let expires = workstation.relay_now() + 120_000;
    let first = workstation.send_deliveries(&event.event_id, DeliveryKind::Alert, expires, deliveries.clone()).await?;
    let SendOutcome::Accepted(before) = first else { return Err("event.send was refused".into()) };
    let resolved = WorkstationFrame::EventResolved { event_id: event.event_id.clone(), deliveries: Vec::new() };
    workstation.send(&resolved).await?;
    workstation.frames_until_pong().await?;
    let listed = phone.events(0).await?;
    let highest = listed.events.iter().map(|e| e.seq).max().ok_or("nothing says that the event is over")?;

    let again = workstation.send_deliveries(&event.event_id, DeliveryKind::Alert, expires, deliveries).await?;
    let SendOutcome::Accepted(after) = again else {
        return Err("an event.send that was accepted once is refused after event.resolved".into());
    };
    ensure!(
        after.pushes_used == before.pushes_used,
        "the same event was counted twice: pushes_used went from {} to {}",
        before.pushes_used,
        after.pushes_used
    );
    let listed = phone.events(highest).await?;
    ensure!(
        listed.events.iter().all(|e| e.entry != EntryType::Event),
        "the event that is over is listed as waiting again"
    );
    Ok("the repeat was accepted, and changed nothing".to_owned())
}

async fn results_after_expiry(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_RESULTS)?;
    let event = workstation.approval_event(Duration::from_millis(1500), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await?;
    for entry in phone.events(0).await?.events {
        phone.open(&entry.ciphertext)?;
    }
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let message = WorkstationMessage::DecisionResult {
        event_id: event.event_id.clone(),
        outcome: DecisionOutcome::Resolved,
        reason: None,
        event_over: true,
        decided_by: Some(EndedBy::Timeout),
        about: None,
    };
    let sealed = workstation.seal(&phone.device_id, &message)?;
    workstation
        .send(&WorkstationFrame::EventResolved {
            event_id: event.event_id.clone(),
            deliveries: vec![Delivery { device_id: phone.device_id.clone(), ciphertext: sealed }],
        })
        .await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(errors(&seen).is_empty(), "event.resolved for an expired event was refused: {:?}", errors(&seen));
    let answer = phone.events(0).await?;
    let entry = resolved_in(&answer)
        .into_iter()
        .find(|e| e.event_id == event.event_id && !e.ciphertext.is_empty())
        .ok_or("the result of an event that had just expired did not reach the device")?;
    ensure!(phone.open(&entry.ciphertext.clone())? == message, "the result does not open to what was sealed");
    Ok("a result sent one second after its event expired still reached the device".to_owned())
}

/// Sends `message.send` and returns the relay's frames up to the next pong.
async fn send_message(
    workstation: &mut Workstation,
    message_id: &str,
    device_id: &str,
    ciphertext: Vec<u8>,
    life_ms: u64,
    alert: bool,
) -> Result<Vec<RelayFrame>, String> {
    let frame = WorkstationFrame::MessageSend {
        message_id: message_id.to_owned(),
        device_id: device_id.to_owned(),
        expires_at_unix_ms: workstation.relay_now() + life_ms,
        alert,
        ciphertext,
    };
    workstation.send(&frame).await?;
    workstation.frames_until_pong().await
}

fn accepted(frames: &[RelayFrame], id: &str) -> bool {
    frames.iter().any(|f| matches!(f, RelayFrame::MessageAccepted { message_id } if message_id == id))
}

async fn message_round_trip(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_MESSAGES)?;
    let first = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let before = workstation.deliver(&phone.device_id, &first).await?;

    let refused = WorkstationMessage::DecisionResult {
        event_id: first.event_id.clone(),
        outcome: DecisionOutcome::Refused,
        reason: Some(RefusalReason::PresenceRequired),
        event_over: false,
        decided_by: None,
        about: None,
    };
    let sealed = workstation.seal(&phone.device_id, &refused)?;
    let id = new_id(MESSAGE_PREFIX);
    let seen = send_message(&mut workstation, &id, &phone.device_id, sealed.clone(), 60_000, true).await?;
    ensure!(accepted(&seen, &id), "message.send was not answered with message.accepted: {seen:?}");
    // The frame again, as after a lost connection: accepted, stored once.
    let seen = send_message(&mut workstation, &id, &phone.device_id, sealed.clone(), 60_000, true).await?;
    ensure!(accepted(&seen, &id), "message.send sent again was not answered with message.accepted: {seen:?}");
    let quiet_id = new_id(MESSAGE_PREFIX);
    let seen = send_message(&mut workstation, &quiet_id, &phone.device_id, opaque(40), 60_000, false).await?;
    ensure!(accepted(&seen, &quiet_id), "a second message was not accepted: {seen:?}");

    let answer = phone.events(0).await?;
    let messages: Vec<&QueuedEvent> = answer.events.iter().filter(|e| e.entry == EntryType::Message).collect();
    ensure!(messages.len() == 2, "two messages were sent (one of them twice) and {} are listed", messages.len());
    let entry = messages
        .iter()
        .find(|e| e.message_id.as_deref() == Some(id.as_str()))
        .ok_or("no entry names the message_id")?;
    ensure!(entry.ciphertext == sealed, "the message was changed in transit");
    ensure!(
        entry.kind == DeliveryKind::Alert,
        "a message that asked for an alert is listed with kind {:?}",
        entry.kind
    );
    let quiet = messages
        .iter()
        .find(|e| e.message_id.as_deref() == Some(quiet_id.as_str()))
        .ok_or("the second message is not listed")?;
    ensure!(
        quiet.kind == DeliveryKind::Background,
        "a message that asked for no alert is listed with kind {:?}",
        quiet.kind
    );
    let event_seq =
        answer.events.iter().find(|e| e.entry == EntryType::Event).map(|e| e.seq).ok_or("the event is not listed")?;
    ensure!(
        event_seq < entry.seq && entry.seq < quiet.seq,
        "events and messages do not share one counter in order of arrival: {event_seq}, {}, {}",
        entry.seq,
        quiet.seq
    );
    let (seq, last) = (entry.seq, quiet.seq);
    for entry in answer.events.iter().filter(|e| e.entry != EntryType::Message || e.seq == seq) {
        let opened = phone.open(&entry.ciphertext)?;
        ensure!(entry.entry != EntryType::Message || opened == refused, "the message does not open to what was sealed");
    }

    // A message counts against no quota.
    let second = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let after = workstation.deliver(&phone.device_id, &second).await?;
    ensure!(
        after.pushes_used == before.pushes_used + 1,
        "pushes_used went from {} to {} over three message.send frames and one event",
        before.pushes_used,
        after.pushes_used
    );
    // Fetched means gone: after a request at or past its seq a message is
    // not handed out again. The event stays.
    phone.events(last).await?;
    let later = phone.events(0).await?;
    ensure!(
        later.events.iter().all(|e| e.entry != EntryType::Message),
        "a message is still handed out after a request with after={last}"
    );
    ensure!(later.events.iter().any(|e| e.event_id == first.event_id), "fetching a message removed an event");
    Ok("message.send was accepted, stored once, listed with the events under one counter, and gone once fetched"
        .to_owned())
}

async fn message_refusals(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    needs(&workstation, FEATURE_MESSAGES)?;
    let (_other, stranger) = paired(&context).await?;
    let refused = |frames: &[RelayFrame], id: &str| -> Option<ErrorCode> {
        frames.iter().find_map(|f| match f {
            RelayFrame::Error { code, reference: Some(r), .. } if r == id => Some(code.clone()),
            _ => None,
        })
    };

    // A device of another workstation.
    let id = new_id(MESSAGE_PREFIX);
    let seen = send_message(&mut workstation, &id, &stranger.device_id, opaque(40), 60_000, false).await?;
    ensure!(!accepted(&seen, &id), "a message for another workstation's device was accepted");
    ensure!(refused(&seen, &id).is_some(), "the refusal does not name the message_id in reference: {seen:?}");
    ensure!(
        stranger.events(0).await?.events.iter().all(|e| e.entry != EntryType::Message),
        "a message reached a device of another workstation"
    );
    // A life longer than a relay keeps messages.
    let id = new_id(MESSAGE_PREFIX);
    let seen =
        send_message(&mut workstation, &id, &phone.device_id, opaque(40), MAX_MESSAGE_LIFETIME_MS + 600_000, false)
            .await?;
    ensure!(
        refused(&seen, &id) == Some(ErrorCode::BadRequest),
        "a message asking for more than a day was not refused with bad_request: {seen:?}"
    );
    // A message whose time is over when it arrives.
    let id = new_id(MESSAGE_PREFIX);
    let frame = WorkstationFrame::MessageSend {
        message_id: id.clone(),
        device_id: phone.device_id.clone(),
        expires_at_unix_ms: workstation.relay_now().saturating_sub(600_000),
        alert: false,
        ciphertext: opaque(40),
    };
    workstation.send(&frame).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        refused(&seen, &id) == Some(ErrorCode::Expired),
        "an expired message was not refused with expired: {seen:?}"
    );
    // A short life ends the message without a fetch.
    let id = new_id(MESSAGE_PREFIX);
    let seen = send_message(&mut workstation, &id, &phone.device_id, opaque(40), 1_200, false).await?;
    ensure!(accepted(&seen, &id), "a short-lived message was not accepted: {seen:?}");
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    ensure!(
        phone.events(0).await?.events.iter().all(|e| e.entry != EntryType::Message),
        "a message is handed out after its expires_at_unix_ms"
    );
    Ok("messages for foreign devices, with too long a life or already expired were refused; an expired one is not handed out".to_owned())
}

/// The identifiers of the `message` frames from `device` among `frames`.
fn messages_from<'a>(frames: &'a [RelayFrame], device: &str) -> Vec<&'a str> {
    frames
        .iter()
        .filter_map(|f| match f {
            RelayFrame::Message { device_id, message_id, .. } if device_id == device => Some(message_id.as_str()),
            _ => None,
        })
        .collect()
}

async fn phone_message_round_trip(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_COMMANDS)?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let before = workstation.deliver(&phone.device_id, &event).await?;

    let (signed, request) = phone.seal_stop(&workstation.id)?;
    let response = phone.post_message(&request).await?;
    ensure!(response.ok(), "a phone's message was refused: {}", response.describe());
    let wanted = request.message_id.clone();
    let (device_id, forwarded) = workstation
        .wait_for("message", |frame| match frame {
            RelayFrame::Message { device_id, message_id, ciphertext } if *message_id == wanted => {
                Some((device_id.clone(), ciphertext.clone()))
            }
            _ => None,
        })
        .await?;
    ensure!(device_id == phone.device_id, "the message frame names device {device_id}, not the one that sent it");
    ensure!(forwarded == request.ciphertext, "the message was changed in transit");
    let opened = workstation.open_command(&device_id, &forwarded)?;
    ensure!(opened == signed, "the workstation opened another command than the phone signed");
    let key = workstation.devices[&device_id].decision_key.clone();
    latch_crypto::command::check(&opened, &workstation.id, &device_id, &key, workstation.relay_now())
        .map_err(|e| format!("latch_crypto::command::check refused the command: {}", e.as_wire()))?;

    // The phone repeats its request: taken, and not passed on twice.
    let response = phone.post_message(&request).await?;
    ensure!(response.ok(), "the same message posted again was refused: {}", response.describe());
    let seen = workstation.frames_until_pong().await?;
    ensure!(messages_from(&seen, &phone.device_id).is_empty(), "a message posted twice was passed on twice");

    // An acknowledgement has no answer, whatever it names.
    workstation.ack_message(&phone.device_id, &new_id(MESSAGE_PREFIX)).await?;
    workstation.ack_message(&new_id(DEVICE_PREFIX), &request.message_id).await?;
    workstation.ack_message(&phone.device_id, &request.message_id).await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(seen.is_empty(), "message.ack was answered: {seen:?}");
    workstation.reconnect().await?;
    ensure!(workstation.hello.backlog == 0, "hello_ack.backlog is {} with nothing stored", workstation.hello.backlog);
    let seen = workstation.frames_until_pong().await?;
    ensure!(messages_from(&seen, &phone.device_id).is_empty(), "an acknowledged message was delivered again");
    // And the phone's request once more, now that the relay is done with it.
    let response = phone.post_message(&request).await?;
    ensure!(response.ok(), "an acknowledged message posted again was refused: {}", response.describe());
    let seen = workstation.frames_until_pong().await?;
    ensure!(messages_from(&seen, &phone.device_id).is_empty(), "an acknowledged message was delivered again");

    let next = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let after = workstation.deliver(&phone.device_id, &next).await?;
    ensure!(
        after.pushes_used == before.pushes_used + 1,
        "pushes_used went from {} to {} over a phone's message and one event",
        before.pushes_used,
        after.pushes_used
    );
    Ok("a signed STOP arrived unchanged, once, passed latch_crypto::command::check, and counted against no quota"
        .to_owned())
}

async fn phone_message_order(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    needs(&workstation, FEATURE_COMMANDS)?;
    let mut envelopes = Vec::new();
    for _ in 0..2 {
        let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Medium);
        workstation.deliver(&phone.device_id, &event).await?;
        let (_, ciphertext) = phone.seal_decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked)?;
        envelopes.push((event.event_id, ciphertext));
    }
    let (_, stop) = phone.seal_stop(&workstation.id)?;

    // While the workstation is away: an approval, a stop, an approval.
    workstation.disconnect().await;
    for (index, (event_id, ciphertext)) in envelopes.iter().enumerate() {
        let response = phone.post_decision(event_id, ciphertext.clone()).await?;
        ensure!(response.ok(), "a decision was refused: {}", response.describe());
        if index == 0 {
            let response = phone.post_message(&stop).await?;
            ensure!(response.ok(), "a message was refused while the workstation is away: {}", response.describe());
        }
    }
    let names = |frames: &[RelayFrame], count: usize| -> Vec<String> {
        let name = |f: &RelayFrame| match f {
            RelayFrame::Decision { event_id, .. } => event_id.clone(),
            RelayFrame::Message { message_id, .. } => message_id.clone(),
            other => format!("{other:?}"),
        };
        frames.iter().take(count).map(name).collect()
    };
    let wanted = [envelopes[0].0.clone(), stop.message_id.clone(), envelopes[1].0.clone()];
    for login in 1..=2 {
        workstation.reconnect().await?;
        ensure!(
            workstation.hello.backlog == 3,
            "hello_ack.backlog is {} with two decisions and a message stored (login {login})",
            workstation.hello.backlog
        );
        let seen = workstation.frames_until_pong().await?;
        ensure!(
            names(&seen, 3) == wanted,
            "after login {login} the first three frames are {:?}, not {wanted:?} in the order of arrival",
            names(&seen, 3)
        );
    }
    workstation.ack_message(&phone.device_id, &stop.message_id).await?;
    workstation.reconnect().await?;
    ensure!(workstation.hello.backlog == 2, "hello_ack.backlog is {} after message.ack", workstation.hello.backlog);
    let seen = workstation.frames_until_pong().await?;
    let left = [envelopes[0].0.clone(), envelopes[1].0.clone()];
    ensure!(names(&seen, 2) == left, "after message.ack the first two frames are {:?}", names(&seen, 2));
    Ok("an approval, a stop and an approval came in that order after each login, and hello_ack counted them".to_owned())
}

async fn phone_message_refusals(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    needs(&workstation, FEATURE_COMMANDS)?;
    let (_, stranger) = paired(&context).await?;
    let now = workstation.relay_now();
    let message = |life_ms: i64, fill: u8| MessageRequest {
        message_id: new_id(MESSAGE_PREFIX),
        expires_at_unix_ms: now.saturating_add_signed(life_ms),
        ciphertext: vec![fill; 40],
    };
    let expect = |response: &HttpResponse, code: ErrorCode, what: &str| -> Result<(), Stop> {
        let status = http_status(&code);
        ensure!(response.status == status, "{what}: expected {status}, got {}", response.describe());
        Ok(())
    };

    let taken = message(60_000, 1);
    let response = phone.post_message(&taken).await?;
    ensure!(response.ok(), "a message was refused: {}", response.describe());
    let other = MessageRequest { ciphertext: vec![2; 40], ..taken.clone() };
    expect(&phone.post_message(&other).await?, ErrorCode::BadRequest, "other bytes under a known message_id")?;
    expect(&phone.post_message(&message(-600_000, 3)).await?, ErrorCode::Expired, "a message whose time is over")?;
    let too_long = message(MAX_MESSAGE_LIFETIME_MS as i64 + 600_000, 4);
    expect(&phone.post_message(&too_long).await?, ErrorCode::BadRequest, "a message that asks for more than a day")?;
    // For another device's address, signed by this one.
    let body = serde_json::to_vec(&message(60_000, 5)).expect("requests serialise");
    let path = format!("/v1/devices/{}/messages", stranger.device_id);
    let response = phone.signed("POST", &path, body.clone()).await?;
    ensure!(response.refused(), "a message was taken in another device's name: {}", response.describe());
    let own = format!("/v1/devices/{}/messages", phone.device_id);
    let response = phone.signed_with("POST", &own, body, Tamper::WrongBody).await?;
    ensure!(auth_refused(&response), "a message with a signature over another body: {}", response.describe());
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        messages_from(&seen, &phone.device_id) == [taken.message_id.as_str()],
        "the workstation was handed {:?}, not only the message that was taken",
        messages_from(&seen, &phone.device_id)
    );
    Ok("other bytes under a known identifier, a wrong life and a foreign device were refused".to_owned())
}

async fn decision_unknown_event(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    // A real, correctly signed decision, for an event the relay never saw.
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let (_, ciphertext) = phone.seal_decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked)?;
    let response = phone.post_decision(&event.event_id, ciphertext).await?;
    ensure!(response.refused(), "a decision for an unknown event was not refused: {}", response.describe());
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::Decision { .. })),
        "a decision for an unknown event was passed to the workstation"
    );
    Ok(format!("refused with status {}", response.status))
}

// ----- signed phone requests -----

fn push_body() -> Vec<u8> {
    serde_json::to_vec(&PushRegistration::None).expect("registrations serialise")
}

async fn phone_unsigned(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await?;

    let requests: [(&str, String, Vec<u8>); 4] = [
        ("GET", phone.events_path(0), Vec::new()),
        ("PUT", format!("/v1/devices/{}/push-token", phone.device_id), push_body()),
        ("POST", format!("/v1/events/{}/decision", event.event_id), br#"{"ciphertext":"AAAA"}"#.to_vec()),
        ("GET", "/v1/blobs/blob_00000000000000000000000000".to_owned(), Vec::new()),
    ];
    for (method, path, body) in requests {
        let response = phone.signed_with(method, &path, body, Tamper::NoHeaders).await?;
        ensure!(
            auth_refused(&response),
            "{method} {path} without Latch-* headers was not refused with 401 or 403: {}",
            response.describe()
        );
    }
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::Decision { .. })),
        "an unsigned decision was passed to the workstation"
    );
    Ok("4 unsigned requests refused".to_owned())
}

async fn phone_bad_signature(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await?;
    let push_path = format!("/v1/devices/{}/push-token", phone.device_id);

    for (what, tamper) in
        [("another key", Tamper::WrongKey), ("another path", Tamper::WrongPath), ("another body", Tamper::WrongBody)]
    {
        let response = phone.signed_with("PUT", &push_path, push_body(), tamper).await?;
        ensure!(
            auth_refused(&response),
            "a push-token request signed over {what} was not refused with 401 or 403: {}",
            response.describe()
        );
    }
    let response = phone.signed_with("GET", &phone.events_path(0), Vec::new(), Tamper::WrongKey).await?;
    ensure!(auth_refused(&response), "an events request signed with another key was not refused");
    // The query is signed too: a signature for after=0 does not cover after=1.
    let response = phone.signed_with("GET", &phone.events_path(1), Vec::new(), Tamper::WrongPath).await?;
    ensure!(auth_refused(&response), "an events request signed over another path was not refused");

    // A decision whose body was swapped after signing.
    let (_, ciphertext) = phone.seal_decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked)?;
    let response = phone.post_decision_with(&event.event_id, ciphertext, Tamper::WrongBody).await?;
    ensure!(
        auth_refused(&response),
        "a decision whose signature does not cover its body was not refused: {}",
        response.describe()
    );
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::Decision { .. })),
        "a badly signed decision was passed to the workstation"
    );

    // A device the relay has never seen, signing correctly with its own key.
    let stranger = Phone::new(&context.net, &context.relay);
    let response = stranger.signed("GET", &stranger.events_path(0), Vec::new()).await?;
    ensure!(auth_refused(&response), "an unknown device was not refused with 401 or 403: {}", response.describe());

    // The same requests, signed properly, work.
    let response = phone.signed("PUT", &push_path, push_body()).await?;
    ensure!(response.ok(), "a correctly signed push-token request was refused: {}", response.describe());
    phone.events(0).await?;
    Ok("wrong key, wrong path, wrong body and unknown device all refused".to_owned())
}

async fn phone_stale_timestamp(context: Context) -> CaseResult {
    let (_workstation, phone) = paired(&context).await?;
    let path = phone.events_path(0);
    let past_limit = MAX_CLOCK_SKEW_MS as i64 + 60_000;
    for offset in [-past_limit, past_limit] {
        let response = phone.signed_with("GET", &path, Vec::new(), Tamper::ClockOffsetMs(offset)).await?;
        ensure!(
            auth_refused(&response),
            "a correctly signed request with a timestamp {} s off was not refused with 401 or 403: {}",
            offset / 1000,
            response.describe()
        );
    }
    // Well inside the limit is fine: phones' clocks are not exact.
    let response = phone.signed_with("GET", &path, Vec::new(), Tamper::ClockOffsetMs(-120_000)).await?;
    ensure!(response.ok(), "a timestamp two minutes old was refused: {}", response.describe());
    Ok("six minutes off refused in both directions, two minutes off accepted".to_owned())
}

/// The way of a phone after a 401: it takes the relay's time and signs once
/// more. A phone that the relay does not know gets a second 401.
async fn phone_time_after_401(context: Context) -> CaseResult {
    let (_workstation, phone) = paired(&context).await?;
    let path = phone.events_path(0);
    let an_hour = 3_600_000;
    for offset in [-an_hour, an_hour] {
        let first = phone.signed_with("GET", &path, Vec::new(), Tamper::ClockOffsetMs(offset)).await?;
        ensure!(first.status == 401, "a clock an hour off was not answered with 401: {}", first.describe());
        let time = first.date_unix_ms().map_err(|e| format!("a 401: {e}"))?;
        let second = phone.signed_at("GET", &path, Vec::new(), time).await?;
        ensure!(second.ok(), "a request signed with the time in Date was refused: {}", second.describe());
        second.date_unix_ms().map_err(|e| format!("a 200: {e}"))?;
    }

    // Never paired. A device that was revoked gets the same answer.
    let stranger = Phone::new(&context.net, &context.relay);
    let path = stranger.events_path(0);
    let first = stranger.signed("GET", &path, Vec::new()).await?;
    ensure!(first.status == 401, "an unknown device was not answered with 401: {}", first.describe());
    let time = first.date_unix_ms().map_err(|e| format!("a 401 for an unknown device: {e}"))?;
    let second = stranger.signed_at("GET", &path, Vec::new(), time).await?;
    ensure!(second.status == 401, "an unknown device was not answered with 401: {}", second.describe());

    let missing = phone.signed("GET", "/v1/events/evt_conformance_none", Vec::new()).await?;
    ensure!(missing.status == 404, "an unknown event was not answered with 404: {}", missing.describe());
    missing.date_unix_ms().map_err(|e| format!("a 404: {e}"))?;
    Ok("let in with the relay's time; an unknown device refused twice".to_owned())
}

async fn push_token(context: Context) -> CaseResult {
    let (_workstation, phone) = paired(&context).await?;
    // Not a real token: built here so that nothing token-shaped is stored in
    // the repository.
    let token: String = std::iter::repeat_n("c0ffee", 10).collect::<Vec<_>>().concat();
    let update = |n: usize| LiveActivityUpdate { activity_id: format!("activity-{n}"), token: format!("{token}{n}") };
    let registration = PushRegistration::Apns {
        token: Some(token.clone()),
        app_id: Some("com.example.app".to_owned()),
        live_activity: Some(LiveActivityTokens {
            start_token: Some(token.clone()),
            updates: (0..LIVE_ACTIVITY_UPDATES_MAX).map(update).collect(),
        }),
        environment: Some(PushEnvironment::Sandbox),
    };
    let body = serde_json::to_vec(&registration).expect("registrations serialise");
    let path = format!("/v1/devices/{}/push-token", phone.device_id);
    let response = phone.signed("PUT", &path, body.clone()).await?;
    ensure!(response.ok(), "the push token was refused: {}", response.describe());
    // Rotating it works the same way.
    let response = phone.signed("PUT", &path, body.clone()).await?;
    ensure!(response.ok(), "registering a token a second time was refused: {}", response.describe());

    // A device cannot set another device's token.
    let (_other_workstation, other) = paired(&context).await?;
    let response = phone.signed("PUT", &format!("/v1/devices/{}/push-token", other.device_id), body).await?;
    ensure!(response.refused(), "a device could set another device's push token: {}", response.describe());
    Ok("token registered and rotated; another device's token cannot be set".to_owned())
}

/// The body of a registration with Firebase Cloud Messaging. The token is
/// built here so that nothing token-shaped is stored in the repository.
fn fcm_body(name: &str) -> Vec<u8> {
    let token = format!("{name}-{}", std::iter::repeat_n("c0ffee", 6).collect::<Vec<_>>().concat());
    let registration =
        PushRegistration::Fcm { token: Some(token), app_id: Some("com.example.app".to_owned()), live_activity: false };
    serde_json::to_vec(&registration).expect("registrations serialise")
}

/// The relay's Web Push key, asked for without a signature. `None` when the
/// relay says that it has none.
async fn relay_web_push_key(context: &Context) -> Result<Option<WebPushKey>, String> {
    let url = context.relay.with_path("/v1/push/web-key");
    let response = context.net.request("GET", &url, &[], Vec::new()).await?;
    match response.status {
        200 => serde_json::from_slice(&response.body)
            .map(Some)
            .map_err(|e| format!("the relay's Web Push key is not readable: {e}: {}", response.describe())),
        404 => Ok(None),
        _ => Err(format!("the relay's Web Push key was refused: {}", response.describe())),
    }
}

/// A browser's registration as JSON. The key is 65 bytes that start with
/// `04` and the secret is 16 bytes; neither belongs to a real subscription.
fn web_push_json(key_id: &str) -> serde_json::Value {
    serde_json::json!({
        "service": "web_push",
        "endpoint": "https://push.example.net/wpush/v2/conformance-subscription",
        "p256dh": latch_proto::encoding::b64_encode(&[&[4u8][..], &[0x5a; 64]].concat()),
        "auth": latch_proto::encoding::b64_encode(&[0xa5; 16]),
        "key_id": key_id,
    })
}

async fn web_push_key(context: Context) -> CaseResult {
    let key = relay_web_push_key(&context).await?;
    ensure!(relay_web_push_key(&context).await? == key, "the relay names two keys, one after the other");
    let (mut workstation, phone) = paired(&context).await?;
    let path = format!("/v1/devices/{}/push-token", phone.device_id);
    let t = unix_ms();
    let json = |value: &serde_json::Value| serde_json::to_vec(value).expect("JSON serialises");
    let put = |body: Vec<u8>, timestamp: u64| phone.signed_at("PUT", &path, body, timestamp);
    // No relay has this key: the name is new.
    let other = web_push_json(&new_id("wpk_"));

    let response = put(fcm_body("first"), t).await?;
    ensure!(response.ok(), "a push registration was refused: {}", response.describe());
    let response = put(json(&other), t + 100).await?;
    ensure!(
        response.status == 404,
        "a subscription made for another key was not refused with 404: {}",
        response.describe()
    );
    // That changed nothing: a registration sent before it, and arriving
    // after it, is still the newest.
    let response = put(fcm_body("second"), t + 50).await?;
    ensure!(response.ok(), "a refused subscription moved the time of the registration: {}", response.describe());

    // The same in a pairing request makes the request invalid. The slot
    // stays open for a subscription made with the right key.
    let mut phone = Phone::new(&context.net, &context.relay);
    let (slot_id, _) = workstation.open_slot().await?;
    let offer = workstation.offer(&slot_id);
    let (_, mut request, _) = phone.prepare_answer(&offer.link().to_app_url())?;
    let registration = |value: serde_json::Value| -> Result<PushRegistration, String> {
        serde_json::from_value(value).map_err(|e| e.to_string())
    };
    request.push = Some(registration(other)?);
    let response = phone.complete(&slot_id, &request).await?;
    ensure!(
        response.status == 400,
        "a pairing request with a subscription for another key was not refused with 400: {}",
        response.describe()
    );
    let current = key.as_ref().map(|key| web_push_json(&key.key_id));
    request.push = Some(current.clone().map_or(Ok(PushRegistration::None), registration)?);
    let response = phone.complete(&slot_id, &request).await?;
    ensure!(response.ok(), "after a refused subscription the slot cannot be answered: {}", response.describe());

    match key {
        Some(_) => Ok("the key is served, and a subscription for another one refused with 404".to_owned()),
        None => Ok("this relay has no key, and refuses every browser's subscription with 404".to_owned()),
    }
}

async fn push_registration_order(context: Context) -> CaseResult {
    let (_workstation, phone) = paired(&context).await?;
    let path = format!("/v1/devices/{}/push-token", phone.device_id);
    let put = |body: Vec<u8>, timestamp: u64| phone.signed_at("PUT", &path, body, timestamp);
    let t = unix_ms();

    // The second registration arrives first.
    let response = put(fcm_body("second"), t).await?;
    ensure!(response.ok(), "a push registration was refused: {}", response.describe());
    // The first one arrives late. It is correctly signed and inside the
    // five-minute window, and it must not replace the newer one.
    let response = put(fcm_body("first"), t - 2_000).await?;
    ensure!(
        response.status == 410,
        "a push registration older than the one the relay holds was not refused with 410: {}",
        response.describe()
    );
    let response = put(fcm_body("first"), t - 1).await?;
    ensure!(response.status == 410, "a registration one millisecond older was not refused with 410");
    // The newest request sent again is not an error.
    let response = put(fcm_body("second"), t).await?;
    ensure!(response.ok(), "the same registration request sent again was refused: {}", response.describe());
    // Another registration under the same timestamp is not taken.
    let response = put(fcm_body("other"), t).await?;
    ensure!(
        response.status == 410,
        "a different registration with the timestamp of the one the relay holds was not refused with 410: {}",
        response.describe()
    );
    // A later request replaces it.
    let response = put(fcm_body("third"), t + 1).await?;
    ensure!(response.ok(), "a newer push registration was refused: {}", response.describe());
    let response = put(fcm_body("second"), t).await?;
    ensure!(response.status == 410, "the replaced registration could be put back");

    // Turning push off is a registration too: an older request does not
    // turn it on again.
    let response = put(push_body(), t + 2).await?;
    ensure!(response.ok(), "a registration with service none was refused: {}", response.describe());
    let response = put(fcm_body("third"), t + 1).await?;
    ensure!(response.status == 410, "an older request turned push on again after it was turned off");
    let response = put(push_body(), t + 2).await?;
    ensure!(response.ok(), "turning push off twice with the same request was refused");
    Ok("older and conflicting registrations refused with 410; the same request again accepted".to_owned())
}

async fn push_registration_forms(context: Context) -> CaseResult {
    let (_workstation, phone) = paired(&context).await?;
    let path = format!("/v1/devices/{}/push-token", phone.device_id);
    let t = unix_ms();
    let put = |value: &serde_json::Value, timestamp: u64| {
        phone.signed_at("PUT", &path, serde_json::to_vec(value).expect("JSON serialises"), timestamp)
    };

    // What a valid browser registration is, for this relay. One without a
    // key takes none, and a valid registration of another service stands in.
    let key = relay_web_push_key(&context).await?;
    let browser = web_push_json(key.as_ref().map_or("wpk_any", |key| &key.key_id));
    let valid = if key.is_some() { browser.clone() } else { serde_json::json!({"service": "fcm", "token": "t"}) };
    let response = put(&valid, t).await?;
    ensure!(response.ok(), "a valid push registration was refused: {}", response.describe());

    let web = |change: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let mut value = browser.clone();
        change(value.as_object_mut().expect("an object"));
        value
    };
    let b64 = |bytes: &[u8]| serde_json::Value::from(latch_proto::encoding::b64_encode(bytes));
    let endpoint = |text: &str| {
        let text = text.to_owned();
        web(&move |v| {
            v.insert("endpoint".into(), text.clone().into());
        })
    };
    let refused: Vec<(&str, serde_json::Value)> = vec![
        ("no service", serde_json::json!({"token": "t"})),
        (
            "the token for Live Activities of the first version",
            serde_json::json!({"service": "apns", "token": "t", "live_activity_token": "l"}),
        ),
        ("an empty token", serde_json::json!({"service": "fcm", "token": ""})),
        ("a token with a line break", serde_json::json!({"service": "apns", "token": "t\nx"})),
        (
            "a token one byte too long",
            serde_json::json!({"service": "fcm", "token": "t".repeat(PUSH_TOKEN_MAX_BYTES + 1)}),
        ),
        ("an app_id with a slash", serde_json::json!({"service": "apns", "token": "t", "app_id": "com.example/app"})),
        (
            "an app_id one character too long",
            serde_json::json!({"service": "fcm", "app_id": "a".repeat(PUSH_APP_ID_MAX_BYTES + 1)}),
        ),
        (
            "one Live Activity too many",
            serde_json::json!({"service": "apns", "live_activity": {"updates": (0..=LIVE_ACTIVITY_UPDATES_MAX)
                .map(|n| serde_json::json!({"activity_id": format!("activity-{n}"), "token": "t"}))
                .collect::<Vec<_>>()}}),
        ),
        (
            "one Live Activity twice",
            serde_json::json!({"service": "apns", "live_activity": {"updates": [
                {"activity_id": "a", "token": "t"}, {"activity_id": "a", "token": "u"}
            ]}}),
        ),
        (
            "fcm with a token for the card",
            serde_json::json!({"service": "fcm", "token": "t", "live_activity": {"start_token": "s"}}),
        ),
        ("none with the card", serde_json::json!({"service": "none", "live_activity": {}})),
        (
            "web_push with the card",
            web(&|v| {
                v.insert("live_activity".into(), serde_json::json!({}));
            }),
        ),
        ("an unknown service", serde_json::json!({"service": "carrier_pigeon", "token": "t"})),
        (
            "apns with an endpoint",
            serde_json::json!({"service": "apns", "token": "t", "endpoint": "https://push.example.net/x"}),
        ),
        ("fcm with an environment", serde_json::json!({"service": "fcm", "token": "t", "environment": "production"})),
        (
            "fcm with a browser's keys",
            web(&|v| {
                v.insert("service".into(), "fcm".into());
                v.remove("endpoint");
            }),
        ),
        ("none with a token", serde_json::json!({"service": "none", "token": "t"})),
        (
            "web_push with a token",
            web(&|v| {
                v.insert("token".into(), "t".into());
            }),
        ),
        (
            "web_push with an app_id",
            web(&|v| {
                v.insert("app_id".into(), "com.example.app".into());
            }),
        ),
        (
            "web_push without key_id",
            web(&|v| {
                v.remove("key_id");
            }),
        ),
        (
            "web_push without endpoint",
            web(&|v| {
                v.remove("endpoint");
            }),
        ),
        (
            "web_push without p256dh",
            web(&|v| {
                v.remove("p256dh");
            }),
        ),
        (
            "web_push without auth",
            web(&|v| {
                v.remove("auth");
            }),
        ),
        ("an http endpoint", endpoint("http://push.example.net/x")),
        ("an endpoint with a port", endpoint("https://push.example.net:8443/x")),
        ("an endpoint with a user name", endpoint("https://user@push.example.net/x")),
        ("an endpoint on this machine", endpoint("https://localhost/x")),
        ("an endpoint that is an IPv4 address", endpoint("https://169.254.169.254/x")),
        ("an endpoint that is an IPv6 address", endpoint("https://[::1]/x")),
        ("an endpoint with a fragment", endpoint("https://push.example.net/x#y")),
        (
            "a 64-byte p256dh",
            web(&|v| {
                v.insert("p256dh".into(), b64(&[&[4u8][..], &[7u8; 63]].concat()));
            }),
        ),
        (
            "a compressed p256dh",
            web(&|v| {
                v.insert("p256dh".into(), b64(&[&[2u8][..], &[7u8; 32]].concat()));
            }),
        ),
        (
            "a p256dh that does not start with 04",
            web(&|v| {
                v.insert("p256dh".into(), b64(&[7u8; 65]));
            }),
        ),
        (
            "a 15-byte auth",
            web(&|v| {
                v.insert("auth".into(), b64(&[9u8; 15]));
            }),
        ),
        (
            "a 17-byte auth",
            web(&|v| {
                v.insert("auth".into(), b64(&[9u8; 17]));
            }),
        ),
        (
            "auth with base64 padding",
            web(&|v| {
                v.insert("auth".into(), "CQkJCQkJCQkJCQkJCQkJCQ==".into());
            }),
        ),
    ];
    // Each refused body carries a later timestamp than anything else in this
    // case, so that "refused" cannot be "older".
    for (index, (what, value)) in refused.iter().enumerate() {
        let response = put(value, t + 10_000 + index as u64).await?;
        ensure!(
            response.status == 400,
            "a push registration with {what} was not refused with 400: {}",
            response.describe()
        );
    }
    // A refused body is not a registration: it did not move the time the
    // relay compares with.
    let response = put(&valid, t + 1).await?;
    ensure!(
        response.ok(),
        "after refused registrations with later timestamps, a valid one was refused: {}",
        response.describe()
    );

    // The same check applies to the registration in the pairing request,
    // and a refused answer does not use the slot up.
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let (slot_id, _) = workstation.open_slot().await?;
    let link = workstation.offer(&slot_id).link().to_app_url();
    let mut pairing = Phone::new(&context.net, &context.relay);
    let (_, request, _) = pairing.prepare_answer(&link)?;
    let mut body = serde_json::to_value(&request).expect("requests serialise");
    body["push"] = endpoint("http://push.example.net/x");
    let url = context.relay.with_path(&format!("/v1/pair/{slot_id}/complete"));
    let response = context
        .net
        .request(
            "POST",
            &url,
            &[("content-type", "application/json".to_owned())],
            serde_json::to_vec(&body).expect("JSON serialises"),
        )
        .await?;
    ensure!(
        response.refused(),
        "a pairing request with an invalid push registration was not refused: {}",
        response.describe()
    );
    body["push"] = valid;
    let response = context
        .net
        .request(
            "POST",
            &url,
            &[("content-type", "application/json".to_owned())],
            serde_json::to_vec(&body).expect("JSON serialises"),
        )
        .await?;
    ensure!(response.ok(), "a pairing request with a valid push registration was refused: {}", response.describe());
    Ok(format!("a browser's registration accepted; {} malformed or mixed registrations refused", refused.len()))
}

// ----- blobs -----

struct Ticket {
    blob_id: String,
    upload_url: Url,
}

async fn request_blob(
    workstation: &mut Workstation,
    size: u64,
    hash: [u8; 32],
) -> Result<Result<Ticket, ErrorCode>, String> {
    let request = new_id("req_");
    workstation
        .send(&WorkstationFrame::BlobRequest { request_id: request.clone(), size, ciphertext_sha256: hash })
        .await?;
    let now = workstation.relay_now();
    workstation
        .wait_for("blob.ticket", |frame| match frame {
            RelayFrame::BlobTicket { request_id, blob_id, upload_url, expires_at_unix_ms }
                if *request_id == request =>
            {
                Some(if *expires_at_unix_ms <= now {
                    Err("the blob ticket is already expired".to_owned())
                } else {
                    Url::parse(upload_url)
                        .map(|upload_url| Ok(Ticket { blob_id: blob_id.clone(), upload_url }))
                        .map_err(|e| format!("upload_url is not usable: {e}"))
                })
            }
            RelayFrame::Error { code, reference, .. } if reference.as_deref() == Some(request.as_str()) => {
                Some(Ok(Err(code.clone())))
            }
            _ => None,
        })
        .await?
}

async fn blob_round_trip(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let plaintext: Vec<u8> = (0..20_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let sealed = latch_crypto::blob::seal(&plaintext);
    let ticket = request_blob(&mut workstation, sealed.ciphertext.len() as u64, sealed.ciphertext_sha256)
        .await?
        .map_err(|code| format!("blob.request was refused: {code:?}"))?;

    let path = format!("/v1/blobs/{}", ticket.blob_id);
    let early = phone.signed("GET", &path, Vec::new()).await?;
    ensure!(!early.ok(), "a blob could be downloaded before it was uploaded");

    let response = context.net.request("PUT", &ticket.upload_url, &[], sealed.ciphertext.clone()).await?;
    ensure!(response.ok(), "the upload was refused: {}", response.describe());

    let response = phone.signed("GET", &path, Vec::new()).await?;
    ensure!(response.ok(), "the download was refused: {}", response.describe());
    let hash: [u8; 32] = Sha256::digest(&response.body).into();
    ensure!(hash == sealed.ciphertext_sha256, "the downloaded bytes do not have the hash that was announced");
    let opened = latch_crypto::blob::open(sealed.key(), &response.body)
        .map_err(|e| format!("the downloaded blob does not decrypt: {e}"))?;
    ensure!(opened == plaintext, "the decrypted blob differs from what was sealed");
    Ok(format!("{} bytes uploaded, downloaded, hash checked and decrypted", sealed.ciphertext.len()))
}

async fn blob_refusals(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let sealed = latch_crypto::blob::seal(&opaque(4096));
    let size = sealed.ciphertext.len() as u64;
    let ticket = request_blob(&mut workstation, size, sealed.ciphertext_sha256)
        .await?
        .map_err(|code| format!("blob.request was refused: {code:?}"))?;
    let path = format!("/v1/blobs/{}", ticket.blob_id);

    // Same size, different bytes.
    let mut wrong = sealed.ciphertext.clone();
    wrong[100] ^= 1;
    let response = context.net.request("PUT", &ticket.upload_url, &[], wrong).await?;
    ensure!(response.refused(), "an upload with the wrong hash was not refused: {}", response.describe());
    // Wrong size.
    let short = sealed.ciphertext[..sealed.ciphertext.len() - 1].to_vec();
    let response = context.net.request("PUT", &ticket.upload_url, &[], short).await?;
    ensure!(response.refused(), "an upload with the wrong size was not refused: {}", response.describe());
    let mut long = sealed.ciphertext.clone();
    long.push(0);
    let response = context.net.request("PUT", &ticket.upload_url, &[], long).await?;
    ensure!(response.refused(), "an upload longer than announced was not refused: {}", response.describe());
    let response = phone.signed("GET", &path, Vec::new()).await?;
    ensure!(!response.ok(), "a refused upload can be downloaded");

    // The right bytes are still accepted after the refusals.
    let response = context.net.request("PUT", &ticket.upload_url, &[], sealed.ciphertext.clone()).await?;
    ensure!(response.ok(), "the correct upload was refused after wrong ones: {}", response.describe());

    let response = phone.signed_with("GET", &path, Vec::new(), Tamper::NoHeaders).await?;
    ensure!(auth_refused(&response), "an unsigned download was not refused with 401 or 403: {}", response.describe());
    let (_other_workstation, stranger) = paired(&context).await?;
    let response = stranger.signed("GET", &path, Vec::new()).await?;
    ensure!(response.refused(), "a device of another workstation could download the blob: {}", response.describe());
    let response = phone.signed("GET", &path, Vec::new()).await?;
    ensure!(response.ok() && response.body == sealed.ciphertext, "the paired device could not download the blob");

    // A blob no relay should agree to store.
    let huge = request_blob(&mut workstation, 1 << 40, sealed.ciphertext_sha256).await?;
    ensure!(huge.is_err(), "the relay gave a ticket for a blob of one tebibyte");
    Ok("wrong hash, wrong size, unsigned and foreign downloads refused; a 1 TiB request refused".to_owned())
}

// ----- revocation, quota, limits -----

async fn device_revoke(context: Context) -> CaseResult {
    let (mut workstation, mut phone) = paired(&context).await?;
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await?;
    ensure!(phone.events(0).await?.events.len() == 1, "the event was not queued");

    workstation.send(&WorkstationFrame::DeviceRevoke { device_id: phone.device_id.clone() }).await?;
    let wanted = phone.device_id.clone();
    workstation
        .wait_for("device.revoked", |frame| match frame {
            RelayFrame::DeviceRevoked { device_id } if *device_id == wanted => Some(()),
            _ => None,
        })
        .await?;

    let response = phone.signed("GET", &phone.events_path(0), Vec::new()).await?;
    ensure!(response.refused(), "a revoked device can still read its queue: {}", response.describe());
    let (_, ciphertext) = phone.seal_decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked)?;
    let response = phone.post_decision(&event.event_id, ciphertext).await?;
    ensure!(response.refused(), "a revoked device can still post a decision: {}", response.describe());

    let next = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    let outcome = workstation.send_event(&phone.device_id, &next).await?;
    ensure!(matches!(outcome, SendOutcome::Refused { .. }), "an event for a revoked device was taken: {outcome:?}");
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::Decision { .. })),
        "a revoked device's decision was passed to the workstation"
    );
    workstation.reconnect().await?;
    ensure!(
        workstation.hello.devices.iter().all(|d| d.device_id != phone.device_id),
        "hello_ack still lists the revoked device"
    );
    Ok("device.revoked sent; the device's requests and events for it are refused".to_owned())
}

/// A notice about the pairing of `workstation` and `phone`, signed by
/// `signer`.
fn notice_for(workstation: &Workstation, phone: &Phone, signer: &SigningIdentity, sender: Role) -> SessionBrokenNotice {
    let session_id = phone.session.as_ref().map(|s| s.session_id()).unwrap_or([0; 16]);
    sign_session_broken(signer, sender, &workstation.id, &phone.device_id, session_id, workstation.relay_now())
}

async fn notice_from_workstation(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let (mut other_workstation, other_phone) = paired(&context).await?;
    ensure!(phone.events(0).await?.session_broken.is_none(), "a new device already has a notice");

    let good = notice_for(&workstation, &phone, &workstation.identity, Role::Workstation);
    // Each of these must be refused and must not reach the device.
    let mut renamed = good.clone();
    renamed.device_id = other_phone.device_id.clone();
    let mut changed = good.clone();
    changed.sent_at_unix_ms += 1;
    let bad = [
        ("signed by another key", notice_for(&workstation, &phone, &phone.auth, Role::Workstation)),
        ("said to come from the phone", notice_for(&workstation, &phone, &workstation.identity, Role::Phone)),
        ("naming another device than the frame", renamed),
        ("changed after signing", changed),
    ];
    for (what, notice) in bad {
        workstation.send(&WorkstationFrame::SessionBrokenSend { device_id: phone.device_id.clone(), notice }).await?;
        let seen = workstation.frames_until_pong().await?;
        ensure!(
            seen.iter().any(|f| matches!(f, RelayFrame::Error { code: ErrorCode::BadRequest, .. })),
            "a notice {what} was not refused with bad_request: {seen:?}"
        );
        ensure!(phone.events(0).await?.session_broken.is_none(), "a notice {what} reached the device");
    }
    // A workstation cannot leave a notice for a device that is not its own.
    let foreign = notice_for(&workstation, &other_phone, &workstation.identity, Role::Workstation);
    workstation
        .send(&WorkstationFrame::SessionBrokenSend { device_id: other_phone.device_id.clone(), notice: foreign })
        .await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        seen.iter().any(|f| matches!(f, RelayFrame::Error { code: ErrorCode::NotFound, .. })),
        "a notice for another workstation's device was not refused with not_found: {seen:?}"
    );
    ensure!(other_phone.events(0).await?.session_broken.is_none(), "it reached the other workstation's device");

    workstation
        .send(&WorkstationFrame::SessionBrokenSend { device_id: phone.device_id.clone(), notice: good.clone() })
        .await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(!seen.iter().any(|f| matches!(f, RelayFrame::Error { .. })), "a good notice was refused: {seen:?}");
    for round in 0..2 {
        let events = phone.events(0).await?;
        ensure!(
            events.session_broken.as_ref() == Some(&good),
            "fetch {round}: the device did not get the notice unchanged: {:?}",
            events.session_broken
        );
    }
    // The notice is checked by the phone, with the workstation's identity key.
    let session = phone.session.as_ref().ok_or("the phone has no session")?;
    check_session_broken(&good, session, &workstation.identity.public())
        .map_err(|e| format!("the notice the relay handed out does not verify: {e}"))?;
    // A newer notice replaces it, and the other pairing saw nothing.
    let mut newer = good.clone();
    newer.sent_at_unix_ms += 1000;
    newer.signature = workstation.identity.sign(&newer.signing_input()).to_vec();
    workstation
        .send(&WorkstationFrame::SessionBrokenSend { device_id: phone.device_id.clone(), notice: newer.clone() })
        .await?;
    workstation.frames_until_pong().await?;
    ensure!(phone.events(0).await?.session_broken == Some(newer), "a newer notice did not replace the older one");
    ensure!(other_phone.events(0).await?.session_broken.is_none(), "another device got the notice");
    other_workstation.frames_until_pong().await?;
    Ok("checked, kept, repeated at every fetch, replaced by a newer one".to_owned())
}

async fn notice_from_phone(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let (other_workstation, other_phone) = paired(&context).await?;
    let path = format!("/v1/devices/{}/session-broken", phone.device_id);
    let body =
        |notice: &SessionBrokenNotice| serde_json::to_vec(&SessionBrokenRequest { notice: notice.clone() }).unwrap();
    let good = notice_for(&workstation, &phone, &phone.auth, Role::Phone);

    // Not signed as a request: refused.
    let unsigned = phone.signed_with("POST", &path, body(&good), Tamper::NoHeaders).await?;
    ensure!(
        matches!(unsigned.status, 401 | 403),
        "an unsigned notice request was not refused with 401 or 403: {}",
        unsigned.describe()
    );

    let mut renamed = good.clone();
    renamed.workstation_id = other_workstation.id.clone();
    let mut changed = good.clone();
    changed.sent_at_unix_ms += 1;
    let bad = [
        ("signed by another key", notice_for(&workstation, &phone, &workstation.identity, Role::Phone)),
        ("said to come from the workstation", notice_for(&workstation, &phone, &phone.auth, Role::Workstation)),
        ("naming another workstation", renamed),
        ("changed after signing", changed),
    ];
    for (what, notice) in bad {
        let response = phone.signed("POST", &path, body(&notice)).await?;
        ensure!(response.status == 400, "a notice {what} was not refused with 400: {}", response.describe());
    }
    // Another device cannot post for this one.
    let response = other_phone.signed("POST", &path, body(&good)).await?;
    ensure!(response.refused(), "another device posted a notice for this one: {}", response.describe());
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::SessionBroken { .. })),
        "a refused notice reached the workstation: {seen:?}"
    );

    let response = phone.signed("POST", &path, body(&good)).await?;
    ensure!(response.status == 204, "a good notice was not taken with 204: {}", response.describe());
    let wanted = phone.device_id.clone();
    let passed = workstation
        .wait_for("session.broken", |frame| match frame {
            RelayFrame::SessionBroken { device_id, notice } if *device_id == wanted => Some(notice.clone()),
            _ => None,
        })
        .await?;
    ensure!(passed == good, "the workstation got another notice than the phone sent");
    let session = &workstation.devices.get(&phone.device_id).ok_or("no session")?.session;
    check_session_broken(&passed, session, &phone.auth.public())
        .map_err(|e| format!("the notice the relay passed on does not verify: {e}"))?;

    // While the workstation is away, the newest notice waits for it.
    workstation.disconnect().await;
    let mut newer = good.clone();
    newer.sent_at_unix_ms += 1000;
    newer.signature = phone.auth.sign(&newer.signing_input()).to_vec();
    for notice in [&good, &newer] {
        let response = phone.signed("POST", &path, body(notice)).await?;
        ensure!(response.status == 204, "a notice for an absent workstation was refused: {}", response.describe());
    }
    workstation.reconnect().await?;
    let seen = workstation.frames_until_pong().await?;
    let notices: Vec<&SessionBrokenNotice> = seen
        .iter()
        .filter_map(|f| match f {
            RelayFrame::SessionBroken { device_id, notice } if *device_id == wanted => Some(notice),
            _ => None,
        })
        .collect();
    ensure!(notices == vec![&newer], "after login the workstation got {notices:?}, not the newest notice once");
    workstation.reconnect().await?;
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::SessionBroken { .. })),
        "a delivered notice was delivered again"
    );
    Ok("checked, passed on at once, and kept for an absent workstation".to_owned())
}

async fn quota_limit(context: Context) -> CaseResult {
    let (mut workstation, phone) = paired(&context).await?;
    let Some(limit) = workstation.hello.quota.pushes_limit else {
        return Err(Stop::Skip("the relay advertises no push limit".to_owned()));
    };
    let mut used = workstation.hello.quota.pushes_used;
    ensure!(used <= limit, "hello_ack says {used} of {limit} pushes are used");
    if limit - used > MAX_QUOTA_SENDS {
        return Err(Stop::Skip(format!(
            "the limit is {} pushes away; the suite sends at most {MAX_QUOTA_SENDS}",
            limit - used
        )));
    }
    let mut sent = 0;
    while used < limit {
        let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
        match workstation.send_event(&phone.device_id, &event).await? {
            SendOutcome::Accepted(quota) => {
                ensure!(quota.pushes_limit == Some(limit), "the limit changed during the case: {quota:?}");
                ensure!(quota.pushes_used > used, "an accepted alert did not raise pushes_used ({quota:?})");
                ensure!(quota.pushes_used <= limit, "pushes_used passed the limit: {quota:?}");
                used = quota.pushes_used;
                sent += 1;
            }
            SendOutcome::Refused { code, message } => {
                return Err(format!("refused at {used} of {limit} pushes: {code:?} {message}").into());
            }
        }
    }
    let over = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    match workstation.send_event(&phone.device_id, &over).await? {
        SendOutcome::Refused { code: ErrorCode::QuotaExceeded, .. } => {}
        other => return Err(format!("at the limit, event.send must get quota_exceeded; got {other:?}").into()),
    }
    ensure!(
        phone.events(0).await?.events.iter().all(|e| e.event_id != over.event_id),
        "the event refused for quota was queued anyway"
    );
    Ok(format!("limit {limit}: {sent} event(s) accepted, the next refused with quota_exceeded"))
}

async fn oversize_http_body(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let mut phone = Phone::new(&context.net, &context.relay);
    let (slot_id, _) = workstation.open_slot().await?;
    let offer = workstation.offer(&slot_id);
    let (_, request, _) = phone.prepare_answer(&offer.link().to_app_url())?;

    // A pairing answer with a 4 MiB handshake.
    let mut huge = request.clone();
    huge.handshake = opaque(OVERSIZE_BYTES);
    let mut how = Vec::new();
    match phone.complete(&slot_id, &huge).await {
        Ok(response) => {
            ensure!(response.refused(), "a 4 MiB pairing answer was not refused: {}", response.describe());
            how.push(format!("status {}", response.status));
        }
        // Cutting the connection is also a refusal.
        Err(_) => how.push("connection closed".to_owned()),
    }
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::PairCompleted { .. })),
        "the oversized pairing answer was passed to the workstation"
    );
    // The refusal did not use the slot up.
    let response = phone.complete(&slot_id, &request).await?;
    ensure!(response.ok(), "after an oversized attempt the slot no longer works: {}", response.describe());
    let (device, handshake) = workstation.wait_completed(&slot_id).await?;
    let accepted = offer.accept(&handshake).map_err(|e| format!("the handshake did not verify: {e}"))?;
    workstation.send(&WorkstationFrame::PairAccept { slot_id, device: device.clone() }).await?;
    workstation.frames_until_pong().await?;
    workstation.devices.insert(
        device.device_id,
        crate::actors::PairedDevice { session: accepted.session, decision_key: accepted.device.decision_key.clone() },
    );

    // A correctly signed decision with a 4 MiB ciphertext.
    let event = workstation.approval_event(Duration::from_secs(120), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await?;
    match phone.post_decision(&event.event_id, opaque(OVERSIZE_BYTES)).await {
        Ok(response) => {
            ensure!(response.refused(), "a 4 MiB decision was not refused: {}", response.describe());
            how.push(format!("status {}", response.status));
        }
        Err(_) => how.push("connection closed".to_owned()),
    }
    let seen = workstation.frames_until_pong().await?;
    ensure!(
        !seen.iter().any(|f| matches!(f, RelayFrame::Decision { .. })),
        "the oversized decision was passed to the workstation"
    );
    // The relay still serves this device.
    phone.events(0).await?;
    Ok(format!("4 MiB pairing answer and decision refused ({})", how.join(", ")))
}

async fn frames_at_once(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let count = u64::from(MIN_FRAMES_AT_ONCE);
    for t in 0..count {
        workstation.send(&WorkstationFrame::Ping { t }).await?;
    }
    let mut answered = 0;
    while answered < count {
        match workstation.recv().await? {
            Received::Frame(RelayFrame::Pong { .. }) => answered += 1,
            Received::Frame(RelayFrame::QuotaUpdate { .. } | RelayFrame::LiveActivityWanted { .. }) => {}
            Received::Frame(RelayFrame::Error { code, .. }) => {
                return Err(format!("frame {} of {count} was refused with {code:?}", answered + 1).into())
            }
            Received::Closed => {
                return Err(format!("the relay closed the connection after {answered} of {count} frames").into())
            }
            other => return Err(format!("expected a pong, got {other:?}").into()),
        }
    }
    Ok(format!("{count} frames were answered"))
}

/// What a relay sees of a correct workstation after the way between them
/// stood still for a few seconds.
async fn frames_over_the_limit(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    let count = u64::from(FRAMES_BEFORE_CLOSE) / 2;
    for t in 0..count {
        workstation.send(&WorkstationFrame::Ping { t }).await?;
    }
    let (mut taken, mut refused) = (0, 0);
    while taken + refused < count {
        match workstation.recv().await? {
            Received::Frame(RelayFrame::Pong { .. }) => taken += 1,
            Received::Frame(RelayFrame::Error { code: ErrorCode::RateLimited, .. }) => refused += 1,
            Received::Frame(RelayFrame::QuotaUpdate { .. } | RelayFrame::LiveActivityWanted { .. }) => {}
            Received::Closed => {
                return Err(
                    format!("the relay closed the connection after {} of {count} frames", taken + refused).into()
                )
            }
            other => return Err(format!("expected a pong or rate_limited, got {other:?}").into()),
        }
    }
    ensure!(taken >= u64::from(MIN_FRAMES_AT_ONCE), "only {taken} of {count} frames at once were taken");
    // The connection still works.
    tokio::time::sleep(Duration::from_millis(500)).await;
    workstation.frames_until_pong().await?;
    Ok(format!("{taken} frames taken, {refused} refused, and the connection stayed open"))
}

async fn oversize_ws_frame(context: Context) -> CaseResult {
    let mut workstation = Workstation::connect(&context.net, &context.relay).await?;
    // A ping with 4 MiB of padding. Unknown fields are ignored by a lenient
    // parser, so only a size cap stops this from being answered.
    let padding = "a".repeat(OVERSIZE_BYTES);
    let text = format!(r#"{{"type":"ping","t":77,"padding":"{padding}"}}"#);
    let how = if workstation.send_text(text).await.is_err() {
        "connection closed while sending"
    } else {
        loop {
            match workstation.recv().await {
                Ok(Received::Frame(RelayFrame::Pong { t: 77 })) => {
                    return Err("a 4 MiB frame was accepted and answered".into());
                }
                Ok(Received::Frame(RelayFrame::Error { .. })) => break "error frame",
                Ok(Received::Closed) => break "connection closed",
                Ok(Received::Frame(_)) => {}
                Err(e) => return Err(format!("no answer to a 4 MiB frame: {e}").into()),
            }
        }
    };
    // The relay is still there for the same workstation.
    workstation.reconnect().await?;
    workstation.frames_until_pong().await?;
    Ok(format!("4 MiB frame refused ({how})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_names_are_unique_and_grouped() {
        let mut names: Vec<&str> = CASES.iter().map(|c| c.name).collect();
        assert!(names
            .iter()
            .all(|n| n.split_once('.').is_some_and(|(group, rest)| !group.is_empty() && !rest.is_empty())));
        assert!(CASES.iter().all(|c| !c.summary.is_empty()));
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "two cases share a name");
    }
}
