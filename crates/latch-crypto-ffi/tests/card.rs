//! The card on the lock screen, through the binding: its key, its states,
//! and an answer given on it.

mod common;

use common::*;
use latch_crypto_ffi::*;
use latch_proto::card::{CardQuestion as Q, CardRequest as Asked, CardState as State, CardWork as Work};
use latch_proto::event::{Event, EventType as ProtoEventType, RiskLevel as ProtoRiskLevel};
use latch_proto::ids::unix_ms;

/// The state while `event` waits.
fn asks(event: &Event) -> State {
    let work = Work::WaitingForYou {
        pending_count: 2,
        first_expires_at_unix_ms: event.integrity.expires_at_unix_ms,
        running_count: 3,
        work_began_at_unix_ms: 5,
        question: Q::Asked(Box::new(Asked::of(event))),
    };
    State { said_at_unix_ms: unix_ms(), work }
}

/// Both forms of a state, as the workstation seals them.
fn seal(workstation: &Workstation, state: &State) -> (Vec<u8>, Vec<u8>) {
    let sealed = workstation.session.card_key().unwrap().seal(state).unwrap();
    (sealed.full, sealed.short)
}

fn question(state: &CardState) -> &CardQuestion {
    let CardWork::WaitingForYou { question, .. } = &state.work else { panic!("{state:?}") };
    question
}

#[test]
fn a_state_is_read_with_the_card_key_alone() {
    let (workstation, phone) = pair();
    let key = card_key(phone.state.clone()).unwrap().expect("a new pairing has a card key");
    // The key stays the same when the session moves on.
    let (mut moved, mut phone) = (workstation, phone);
    let envelope = moved.seal_paired();
    phone.open(&envelope).unwrap();
    assert_eq!(card_key(phone.state.clone()).unwrap().unwrap(), key);

    let event = moved.event(ProtoRiskLevel::High);
    let state = asks(&event);
    let (full, short) = seal(&moved, &state);
    let opened = open_card_state(key.clone(), full).unwrap();
    assert_eq!(opened.said_at_unix_ms, state.said_at_unix_ms);
    let CardWork::WaitingForYou {
        pending_count, first_expires_at_unix_ms, running_count, work_began_at_unix_ms, ..
    } = opened.work
    else {
        panic!("{opened:?}")
    };
    let expires_at_unix_ms = event.integrity.expires_at_unix_ms;
    let counts = (pending_count, first_expires_at_unix_ms, running_count, work_began_at_unix_ms);
    assert_eq!(counts, (2, expires_at_unix_ms, 3, 5));
    assert_eq!(
        question(&opened),
        &CardQuestion::Asked {
            request: CardRequest {
                event_id: event.event_id.clone(),
                event_type: EventType::ApprovalRequest,
                expires_at_unix_ms,
                harness: "claude-code".into(),
                tool: Some("bash".into()),
                risk_level: RiskLevel::High,
                text: CardText::Whole {
                    command: Some("rm -rf build".into()),
                    args_json: Some(r#"{"timeout":60}"#.into()),
                    cwd: Some("/src/app".into()),
                    risk_reasons: vec![],
                },
            }
        }
    );
    assert_eq!(question(&open_card_state(key.clone(), short.clone()).unwrap()), &CardQuestion::NotHere);

    // What the key opens is the states of this pairing, and nothing else.
    let (other, other_phone) = pair();
    let (_, foreign) = seal(&other, &state);
    assert_eq!(open_card_state(key.clone(), foreign), Err(LatchError::AuthenticationFailed));
    let envelope = moved.seal_event(&event);
    assert!(matches!(open_card_state(key.clone(), envelope), Err(LatchError::MalformedEnvelope(_))));
    assert_eq!(open_card_state(phone.state.clone(), short), Err(LatchError::InvalidState));
    assert_eq!(card_key(key), Err(LatchError::InvalidState), "a card key is no session");
    assert_ne!(card_key(other_phone.state), card_key(phone.state));
}

#[test]
fn every_status_is_read() {
    let (workstation, phone) = pair();
    let key = card_key(phone.state).unwrap().unwrap();
    let (running_count, work_began_at_unix_ms, since_unix_ms) = (4, 7, 9);
    let pairs = [
        (
            Work::Blocked { running_count, work_began_at_unix_ms },
            CardWork::Blocked { running_count, work_began_at_unix_ms },
        ),
        (
            Work::Running { running_count, work_began_at_unix_ms },
            CardWork::Running { running_count, work_began_at_unix_ms },
        ),
        (
            Work::Unknown { since_unix_ms, work_began_at_unix_ms: None },
            CardWork::Unknown { since_unix_ms, work_began_at_unix_ms: None },
        ),
        (Work::Done { since_unix_ms }, CardWork::Done { since_unix_ms }),
    ];
    for (work, read) in pairs {
        let (full, short) = seal(&workstation, &State { said_at_unix_ms: 11, work });
        for sealed in [full, short] {
            let state = open_card_state(key.clone(), sealed).unwrap();
            assert_eq!(state, CardState { said_at_unix_ms: 11, work: read.clone() });
        }
    }
}

#[test]
fn an_answer_from_the_card_is_the_answer_the_workstation_takes() {
    let (mut workstation, phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Medium);
    let (full, _) = seal(&workstation, &asks(&event));
    for (kind, presence) in
        [(DecisionKind::Approve, UserPresence::DeviceUnlocked), (DecisionKind::Deny, UserPresence::Biometric)]
    {
        let prepared =
            prepare_card_decision(phone.state.clone(), full.clone(), event.event_id.clone(), kind, presence).unwrap();
        let signature = phone.keystore.sign_der(&prepared.signing_input);
        let sealed =
            finish_decision(phone.state.clone(), prepared.prepared, signature, SignatureEncoding::Der).unwrap();
        assert_eq!(sealed.event_id, event.event_id);
        assert_eq!(sealed.request.path, format!("/v1/events/{}/decision", event.event_id));
        // Each is the first one of a phone with this state.
        let before = workstation.session.to_bytes();
        let signed = workstation.open_decision(&sealed.request.body);
        workstation.session = latch_crypto::session::Session::from_bytes(&before).unwrap();
        // The check the workstation runs, over the event it holds.
        workstation.check(&event, &signed).unwrap();
        assert_eq!(signed.decision.action_sha256, event.integrity.action_sha256);
        assert_eq!(signed.decision.pre_image_tree_sha256, event.integrity.pre_image_tree_sha256);
    }
}

#[test]
fn the_card_takes_only_the_answers_it_can_show() {
    let (workstation, phone) = pair();
    let biometric = UserPresence::Biometric;
    let prepare = |state: &State, event_id: &str, kind, presence| {
        let (full, _) = seal(&workstation, state);
        prepare_card_decision(phone.state.clone(), full, event_id.to_owned(), kind, presence).map(|_| ())
    };
    let event = workstation.event(ProtoRiskLevel::High);
    let id = event.event_id.as_str();
    assert_eq!(prepare(&asks(&event), id, DecisionKind::Approve, biometric), Ok(()));

    // The rule for the user's presence is the one every decision has.
    let unlocked = UserPresence::DeviceUnlocked;
    assert_eq!(prepare(&asks(&event), id, DecisionKind::Approve, unlocked), Err(LatchError::PresenceRequired));
    assert_eq!(prepare(&asks(&event), id, DecisionKind::Deny, unlocked), Ok(()));
    let locked = UserPresence::NotVerified;
    assert_eq!(prepare(&asks(&event), id, DecisionKind::Deny, locked), Err(LatchError::PresenceRequired));

    // Every other answer needs the event.
    for kind in [
        DecisionKind::ApprovePattern,
        DecisionKind::Steer,
        DecisionKind::EditArgs,
        DecisionKind::RequestChanges,
        DecisionKind::Revert,
        DecisionKind::Pause,
        DecisionKind::Kill,
        DecisionKind::Continue,
    ] {
        assert_eq!(prepare(&asks(&event), id, kind, biometric), Err(LatchError::DecisionNotAccepted), "{kind:?}");
    }

    // No yes where the card does not hold all of it.
    let mut long = event.clone();
    let action = long.action.as_mut().unwrap();
    action.command = Some("x".repeat(2_000));
    long.integrity.action_sha256 = Some(action.digest());
    let mut scrubbed = event.clone();
    scrubbed.action.as_mut().unwrap().redacted = true;
    let mut diff = event.clone();
    diff.event_type = ProtoEventType::DiffReview;
    for (name, event, denies) in [("long", long, true), ("scrubbed", scrubbed, true), ("a diff", diff, false)] {
        let state = asks(&event);
        assert_eq!(
            prepare(&state, id, DecisionKind::Approve, biometric),
            Err(LatchError::DecisionNotAccepted),
            "{name}"
        );
        assert_eq!(prepare(&state, id, DecisionKind::Deny, biometric).is_ok(), denies, "{name}");
    }

    // The answer names the event the button was drawn for.
    let next = workstation.event(ProtoRiskLevel::Low);
    let mismatch = Err(LatchError::InvalidArgument("the card asks about another event"));
    assert_eq!(prepare(&asks(&next), id, DecisionKind::Approve, biometric), mismatch);
    let (_, short) = seal(&workstation, &asks(&event));
    let nothing = Err(LatchError::InvalidArgument("the card asks nothing"));
    let from_short = prepare_card_decision(phone.state.clone(), short, id.into(), DecisionKind::Deny, biometric);
    assert_eq!(from_short.map(|_| ()), nothing);

    // Too late, and for another pairing.
    let mut over = event.clone();
    over.integrity.expires_at_unix_ms = unix_ms() - 1;
    assert_eq!(prepare(&asks(&over), id, DecisionKind::Approve, biometric), Err(LatchError::EventExpired));
    let (other, _) = pair();
    let (foreign, _) = seal(&other, &asks(&event));
    let refused = prepare_card_decision(phone.state.clone(), foreign, id.into(), DecisionKind::Deny, biometric);
    assert_eq!(refused.map(|_| ()), Err(LatchError::AuthenticationFailed));
}

#[test]
fn a_pairing_from_before_has_no_card() {
    let (workstation, phone) = pair();
    // The stored session of a phone that was paired before there was a card
    // key: the same state without that member.
    let header = 4 + 8 + 65 + 32;
    let mut session: serde_json::Value = serde_json::from_slice(&phone.state[header..]).unwrap();
    assert!(session.as_object_mut().unwrap().remove("card_key").is_some());
    let old = [&phone.state[..header], &serde_json::to_vec(&session).unwrap()].concat();
    assert!(session_info(old.clone()).is_ok());
    assert_eq!(card_key(old.clone()), Ok(None));
    let event = workstation.event(ProtoRiskLevel::Low);
    let (full, _) = seal(&workstation, &asks(&event));
    let refused = prepare_card_decision(old, full, event.event_id, DecisionKind::Deny, UserPresence::Biometric);
    assert_eq!(refused.map(|_| ()), Err(LatchError::InvalidArgument("this pairing has no card")));
}

#[test]
fn a_push_about_the_card_is_told_from_the_others() {
    let read = |text: &str| parse_card_push(text.as_bytes().to_vec());
    let state = read(r#"{"v":"1","k":"card","d":"dev_1","l":"AQID","a":"77"}"#).unwrap();
    let entry = CardEntry { state: vec![1, 2, 3], away_since_unix_ms: Some(77) };
    assert_eq!(state, CardPush { device_id: "dev_1".into(), entry: Some(entry) });
    assert_eq!(
        read(r#"{"v":"1","k":"card","d":"dev_1"}"#).unwrap(),
        CardPush { device_id: "dev_1".into(), entry: None }
    );
    let event = r#"{"v":"1","k":"alert","e":"evt_1","d":"dev_1","s":"3","x":"1800000000000"}"#;
    assert!(matches!(read(event), Err(LatchError::InvalidArgument(_))));
    // An app that does not know the card shows nothing for such a push.
    let card = br#"{"v":"1","k":"card","d":"dev_1","l":"AQID"}"#.to_vec();
    assert!(parse_push_body(card).map_or(true, |body| body.kind == PushKind::Unknown));
}
