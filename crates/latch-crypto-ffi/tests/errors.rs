//! Every error the binding can return, and agreement with the
//! workstation's own check on which decisions are refused.

mod common;

use std::time::Duration;

use common::*;
use latch_crypto::decision::{DecisionError, SoftwareDecisionKey};
use latch_crypto_ffi::*;
use latch_proto::decision::{
    Decision, DecisionKind as ProtoDecisionKind, GrantScope as ProtoGrantScope, PatternGrant as ProtoPatternGrant,
    UserPresence as ProtoUserPresence,
};
use latch_proto::event::{Capabilities, Event, EventType as ProtoEventType, RiskLevel as ProtoRiskLevel};
use latch_proto::ids::unix_ms;

fn is_invalid_argument<T>(result: Result<T, LatchError>) -> bool {
    matches!(result, Err(LatchError::InvalidArgument(_)))
}

fn steer(text: &str) -> DecisionOptions {
    DecisionOptions { steer_text: Some(text.into()), ..options(UserPresence::DeviceUnlocked) }
}

#[test]
fn invalid_pairing_link() {
    let good = offer(RELAY).link().to_app_url();
    assert!(parse_pairing_link(good.clone()).is_ok());
    let mut bad = vec![
        String::new(),
        "https://example.com".to_owned(),
        "latch://pair?v=0".to_owned(),
        good.replace("v=0", "v=1"),
        // A relay URL that requests could not be built on.
        good.replace("https%3A%2F%2Frelay.example", "https%3A%2F%2Fuser%40relay.example"),
        good.replace("https%3A%2F%2Frelay.example", "https%3A%2F%2Frelay.example%2F%3Fa%3D1"),
    ];
    // A slot that would point the pairing request somewhere else.
    let slot = offer(RELAY).link().slot_id.clone();
    let mut other = offer(RELAY).link().clone();
    other.slot_id = format!("{slot}/../x");
    bad.push(other.to_app_url());
    for link in bad {
        assert_eq!(parse_pairing_link(link.clone()).err(), Some(LatchError::InvalidPairingLink), "{link}");
        let keys = create_device_keys().unwrap();
        assert_eq!(
            respond_to_pairing(link.clone(), keys, Keystore::new().public_sec1(), device_info(), None).err(),
            Some(LatchError::InvalidPairingLink),
            "{link}"
        );
    }
}

#[test]
fn invalid_key() {
    let link = offer(RELAY).link().to_app_url();
    let keystore = Keystore::new();
    let respond = |auth: Vec<u8>, agreement: Vec<u8>, decision: Vec<u8>| {
        let keys = DeviceKeys { auth_key: auth, agreement_key: agreement };
        respond_to_pairing(link.clone(), keys, decision, device_info(), None).map(|_| ())
    };
    let sec1 = keystore.public_sec1();
    assert_eq!(respond(vec![1; 32], vec![2; 32], sec1.clone()), Ok(()));
    assert_eq!(respond(vec![1; 31], vec![2; 32], sec1.clone()), Err(LatchError::InvalidKey));
    assert_eq!(respond(vec![1; 32], vec![2; 33], sec1.clone()), Err(LatchError::InvalidKey));
    assert_eq!(respond(vec![], vec![], sec1.clone()), Err(LatchError::InvalidKey));

    // Decision public keys that are not a P-256 point in an accepted form.
    let mut off_curve = sec1.clone();
    off_curve[64] ^= 1;
    let compressed = {
        let mut c = sec1[..33].to_vec();
        c[0] = 0x02 | (sec1[64] & 1);
        c
    };
    let mut wrong_prefix = keystore.public_x509();
    wrong_prefix[22] ^= 1; // names another curve
    let mut x509_off_curve = keystore.public_x509();
    x509_off_curve[90] ^= 1;
    for (name, key) in [
        ("empty", vec![]),
        ("the private half's length", vec![7; 32]),
        ("raw X and Y without the leading byte", sec1[1..].to_vec()),
        ("compressed", compressed),
        ("not on the curve", off_curve),
        ("all zero", vec![0; 65]),
        ("X.509 for another curve", wrong_prefix),
        ("X.509 with a point off the curve", x509_off_curve),
        ("X.509 with a byte missing", keystore.public_x509()[..90].to_vec()),
    ] {
        assert_eq!(respond(vec![1; 32], vec![2; 32], key), Err(LatchError::InvalidKey), "{name}");
    }

    // The auth key when signing a request.
    let request = events_request("dev_1".into(), 0).unwrap();
    assert_eq!(sign_request(vec![1; 16], "dev_1".into(), RELAY.into(), request).err(), Some(LatchError::InvalidKey));
}

#[test]
fn invalid_argument() {
    let (mut workstation, mut phone) = pair();
    assert!(is_invalid_argument(event_summary("{}".into())));
    assert!(is_invalid_argument(event_summary("not json".into())));
    assert!(is_invalid_argument(decode_base64url("not base64url!".into())));
    assert!(is_invalid_argument(decode_base64url("AAAA=".into())));
    assert!(is_invalid_argument(parse_events_response(b"{}".to_vec())));
    assert!(is_invalid_argument(events_request("dev/1".into(), 0)));
    assert!(is_invalid_argument(events_request(String::new(), 0)));
    let push =
        PushRegistration { service: PushService::NoPush, token: None, live_activity_token: None, environment: None };
    assert!(is_invalid_argument(push_token_request("dev?x".into(), push)));

    let request = events_request("dev_1".into(), 0).unwrap();
    let sign = |device: &str, relay: &str, request: &RelayRequest| {
        sign_request(vec![1; 32], device.into(), relay.into(), request.clone())
    };
    assert!(sign("dev_1", RELAY, &request).is_ok());
    assert!(is_invalid_argument(sign("dev 1", RELAY, &request)));
    assert!(is_invalid_argument(sign("dev_1", "relay.example", &request)));
    assert!(is_invalid_argument(sign("dev_1", "https://relay.example/#x", &request)));
    let mut odd = request.clone();
    odd.path = "v1/no-leading-slash".into();
    assert!(is_invalid_argument(sign("dev_1", RELAY, &odd)));
    let mut odd = request.clone();
    odd.method = String::new();
    assert!(is_invalid_argument(sign("dev_1", RELAY, &odd)));

    // Decisions.
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    assert!(is_invalid_argument(phone.prepare("{", DecisionKind::Approve, options(UserPresence::Biometric))));
    let edit = DecisionOptions { edited_args_json: Some("{not json".into()), ..options(UserPresence::Biometric) };
    assert!(is_invalid_argument(phone.prepare(&json, DecisionKind::EditArgs, edit)));
    let mut odd_id = event.clone();
    odd_id.event_id = "evt/1".into();
    assert!(is_invalid_argument(phone.prepare(
        &event_json(&odd_id),
        DecisionKind::Approve,
        options(UserPresence::Biometric)
    )));

    // A prepared decision that is not what `prepare_decision` returned.
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).unwrap();
    let signature = phone.keystore.sign_der(&prepared.signing_input);
    let finish =
        |prepared: Vec<u8>| finish_decision(phone.state.clone(), prepared, signature.clone(), SignatureEncoding::Der);
    assert!(is_invalid_argument(finish(vec![])));
    assert!(is_invalid_argument(finish(b"{}".to_vec())));
    let text = String::from_utf8(prepared.prepared.clone()).unwrap();
    assert!(is_invalid_argument(finish(text.replacen("\"v\":1", "\"v\":2", 1).into_bytes())));
    // The event inside was swapped for one with another action: the hashes
    // the decision carries no longer match it.
    let hash = hex::encode(event.integrity.action_sha256.unwrap());
    let mut swapped: serde_json::Value = serde_json::from_slice(&prepared.prepared).unwrap();
    assert_eq!(swapped["event"]["integrity"]["action_sha256"], hash.as_str());
    swapped["event"]["integrity"]["action_sha256"] = serde_json::Value::String("00".repeat(32));
    assert!(is_invalid_argument(finish(serde_json::to_vec(&swapped).unwrap())));
    assert!(finish(prepared.prepared).is_ok());
}

#[test]
fn pairing_failed() {
    // The device description has to fit in one handshake message.
    let link = offer(RELAY).link().to_app_url();
    let device = DeviceInfo { label: "x".repeat(5000), platform: Platform::Android, app_version: None };
    let keys = create_device_keys().unwrap();
    assert_eq!(
        respond_to_pairing(link.clone(), keys, Keystore::new().public_sec1(), device, None).err(),
        Some(LatchError::PairingFailed)
    );
    // The guide promises room for about 3 KB of label and app version.
    let device =
        DeviceInfo { label: "x".repeat(2_900), platform: Platform::Android, app_version: Some("y".repeat(100)) };
    let keys = create_device_keys().unwrap();
    assert!(respond_to_pairing(link, keys, Keystore::new().public_sec1(), device, None).is_ok());
}

#[test]
fn envelope_errors() {
    let (mut workstation, mut phone) = pair();
    let (mut other_workstation, other_phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let envelope = workstation.seal_event(&event);
    let open = |envelope: Vec<u8>| open_envelope(phone.state.clone(), envelope).err();

    // MalformedEnvelope.
    assert!(matches!(open(vec![]), Some(LatchError::MalformedEnvelope(_))));
    assert!(matches!(open(vec![0; 54]), Some(LatchError::MalformedEnvelope(_))));
    let mut other_version = envelope.clone();
    other_version[0] = 2;
    assert!(matches!(open(other_version), Some(LatchError::MalformedEnvelope(_))));

    // AuthenticationFailed: changed in transit, or sealed for another phone.
    let mut changed = envelope.clone();
    changed[60] ^= 1;
    assert_eq!(open(changed), Some(LatchError::AuthenticationFailed));
    let for_other_phone = other_workstation.seal_event(&event);
    assert_eq!(open(for_other_phone.clone()), Some(LatchError::AuthenticationFailed));
    assert!(open_envelope(other_phone.state.clone(), for_other_phone).is_ok());

    // TooLarge: more ciphertext than any envelope holds.
    let mut huge = envelope.clone();
    huge.resize(70_000, 0);
    assert_eq!(open(huge), Some(LatchError::TooLarge));

    // WrongSession: an envelope that travels the other way, here the
    // phone's own decision.
    let (_, json) = phone.open_event(&envelope);
    let prepared = phone.prepare(&json, DecisionKind::Deny, options(UserPresence::NotVerified)).unwrap();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    assert_eq!(open_envelope(phone.state.clone(), sealed.envelope).err(), Some(LatchError::WrongSession));

    // Replay: the envelope opened above.
    assert_eq!(open_envelope(phone.state.clone(), envelope).err(), Some(LatchError::Replay));

    // TooFarAhead: 257 envelopes never arrived.
    let mut last = Vec::new();
    for _ in 0..258 {
        last = workstation.seal_paired();
    }
    assert_eq!(open_envelope(phone.state.clone(), last).err(), Some(LatchError::TooFarAhead));
    // 256 missing is the most the session takes.
    let (mut workstation, phone) = pair();
    let mut last = Vec::new();
    for _ in 0..257 {
        last = workstation.seal_paired();
    }
    assert!(open_envelope(phone.state.clone(), last).is_ok());
}

#[test]
fn wrong_session() {
    let (mut workstation, mut phone) = pair();
    let (_, other_phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));

    // An event from one workstation, a state from the session with another.
    assert_eq!(
        other_phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).err(),
        Some(LatchError::WrongSession)
    );
    // Prepared in one session, finished with the state of another.
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).unwrap();
    let signature = phone.keystore.sign_der(&prepared.signing_input);
    assert_eq!(
        finish_decision(
            other_phone.state.clone(),
            prepared.prepared.clone(),
            signature.clone(),
            SignatureEncoding::Der
        )
        .err(),
        Some(LatchError::WrongSession)
    );

    // In its own session it finishes.
    assert!(finish_decision(phone.state.clone(), prepared.prepared, signature, SignatureEncoding::Der).is_ok());
}

#[test]
fn too_large() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    // Text that does not fit in one envelope. It is found when sealing.
    let prepared = phone.prepare(&json, DecisionKind::Steer, steer(&"x".repeat(70_000))).unwrap();
    let before = phone.state.clone();
    assert_eq!(phone.sign_and_finish(&prepared).err(), Some(LatchError::TooLarge));
    assert_eq!(phone.state, before);
    // The state is still good for a decision that fits.
    let prepared = phone.prepare(&json, DecisionKind::Steer, steer("Use a transaction.")).unwrap();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
    assert_eq!(decision.decision.steer_text.as_deref(), Some("Use a transaction."));
}

#[test]
fn event_expired() {
    let (mut workstation, mut phone) = pair();

    // Already over when the user decides.
    let mut old = workstation.event(ProtoRiskLevel::Low);
    old.integrity.expires_at_unix_ms = unix_ms() - 1;
    let (_, json) = phone.open_event(&workstation.seal_event(&old));
    assert_eq!(
        phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).err(),
        Some(LatchError::EventExpired)
    );

    // Runs out while the user is asked to confirm.
    let mut brief = workstation.event(ProtoRiskLevel::Low);
    brief.integrity.expires_at_unix_ms = unix_ms() + 1_500;
    let (_, json) = phone.open_event(&workstation.seal_event(&brief));
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).unwrap();
    std::thread::sleep(Duration::from_millis(1_700));
    let before = phone.state.clone();
    assert_eq!(phone.sign_and_finish(&prepared).err(), Some(LatchError::EventExpired));
    assert_eq!(phone.state, before);
}

#[test]
fn refused_decisions() {
    let (mut workstation, mut phone) = pair();
    let mut event = workstation.event(ProtoRiskLevel::High);
    event.capabilities.can_edit_args = false;
    let (summary, json) = phone.open_event(&workstation.seal_event(&event));
    let prepare = |kind, options| phone.prepare(&json, kind, options).err();

    // DecisionNotAccepted: not for this event type, or not for this adapter.
    assert!(!summary.accepted_decisions.contains(&DecisionKind::Revert));
    assert_eq!(prepare(DecisionKind::Revert, options(UserPresence::Biometric)), Some(LatchError::DecisionNotAccepted));
    assert!(!summary.accepted_decisions.contains(&DecisionKind::EditArgs));
    let edit = DecisionOptions { edited_args_json: Some("{}".into()), ..options(UserPresence::Biometric) };
    assert_eq!(prepare(DecisionKind::EditArgs, edit), Some(LatchError::DecisionNotAccepted));

    // BiometricRequired: exactly the decisions the summary lists.
    assert_eq!(summary.biometric_decisions, vec![DecisionKind::Approve, DecisionKind::ApprovePattern]);
    assert_eq!(
        prepare(DecisionKind::Approve, options(UserPresence::DeviceUnlocked)),
        Some(LatchError::BiometricRequired)
    );
    assert_eq!(prepare(DecisionKind::Approve, options(UserPresence::NotVerified)), Some(LatchError::BiometricRequired));
    assert_eq!(prepare(DecisionKind::Approve, options(UserPresence::Biometric)), None);
    assert_eq!(prepare(DecisionKind::Deny, options(UserPresence::NotVerified)), None);

    // DecisionIncomplete.
    assert_eq!(
        prepare(DecisionKind::Steer, options(UserPresence::DeviceUnlocked)),
        Some(LatchError::DecisionIncomplete)
    );
    assert_eq!(prepare(DecisionKind::Steer, steer("  \n")), Some(LatchError::DecisionIncomplete));
    assert_eq!(prepare(DecisionKind::Steer, steer("Stop.")), None);
    assert_eq!(
        prepare(DecisionKind::ApprovePattern, options(UserPresence::Biometric)),
        Some(LatchError::DecisionIncomplete)
    );

    // An event that only informs takes no decision at all.
    let mut done = workstation.event(ProtoRiskLevel::Low);
    done.event_type = ProtoEventType::RunComplete;
    let (summary, json) = phone.open_event(&workstation.seal_event(&done));
    assert_eq!(summary.accepted_decisions, vec![]);
    assert_eq!(
        phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).err(),
        Some(LatchError::DecisionNotAccepted)
    );
}

#[test]
fn every_error_has_a_message_without_arguments_in_it() {
    // The messages are fixed text. A message built from an argument could
    // carry a key or a state into a log.
    let (workstation, phone) = pair();
    let _ = workstation;
    let secret = hex::encode(&phone.keys_auth);
    let errors = [
        parse_pairing_link(format!("latch://pair?v=0&p={secret}")).err().unwrap(),
        session_info(phone.keys_auth.clone()).err().unwrap(),
        decode_base64url(format!("{secret}!")).err().unwrap(),
        event_summary(format!("{{\"k\":\"{secret}\"}}")).err().unwrap(),
        open_envelope(phone.state.clone(), phone.keys_auth.clone()).err().unwrap(),
        finish_decision(phone.state.clone(), phone.keys_auth.clone(), vec![], SignatureEncoding::Raw).err().unwrap(),
    ];
    for error in errors {
        let message = error.to_string();
        assert!(!message.is_empty());
        assert!(!message.contains(&secret), "{message}");
        assert!(!message.contains(&secret[..8]), "{message}");
    }
}

/// What the binding answers for a decision, next to what the workstation's
/// own check answers for the same decision signed by a software key.
#[test]
fn prepare_refuses_exactly_what_the_workstation_would_refuse() {
    let (workstation, phone) = pair();
    let software_key = SoftwareDecisionKey::generate();
    let now = unix_ms();

    let kinds = [
        (DecisionKind::Approve, ProtoDecisionKind::Approve),
        (DecisionKind::ApprovePattern, ProtoDecisionKind::ApprovePattern),
        (DecisionKind::Deny, ProtoDecisionKind::Deny),
        (DecisionKind::Steer, ProtoDecisionKind::Steer),
        (DecisionKind::EditArgs, ProtoDecisionKind::EditArgs),
        (DecisionKind::RequestChanges, ProtoDecisionKind::RequestChanges),
        (DecisionKind::Revert, ProtoDecisionKind::Revert),
        (DecisionKind::Pause, ProtoDecisionKind::Pause),
        (DecisionKind::Kill, ProtoDecisionKind::Kill),
        (DecisionKind::Continue, ProtoDecisionKind::Continue),
    ];
    let presences = [
        (UserPresence::NotVerified, ProtoUserPresence::None),
        (UserPresence::DeviceUnlocked, ProtoUserPresence::DeviceUnlocked),
        (UserPresence::Biometric, ProtoUserPresence::Biometric),
    ];
    let event_types = [
        ProtoEventType::ApprovalRequest,
        ProtoEventType::DiffReview,
        ProtoEventType::LoopDetected,
        ProtoEventType::RunComplete,
        ProtoEventType::EventResolved,
    ];
    // The two levels on each side of the line where biometrics start. The
    // table is kept this small because each row costs a signature.
    let risks = [ProtoRiskLevel::Medium, ProtoRiskLevel::High];
    let capabilities = [
        Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true },
        Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: false },
    ];
    // Whether the fields a kind may need are given.
    let filled = [false, true];

    let (mut compared, mut accepted, mut refused) = (0, 0, std::collections::HashSet::new());
    for event_type in event_types {
        for risk in risks {
            for caps in capabilities {
                // An expired event is refused whatever else holds, so that
                // case is tried with one set of capabilities only.
                for is_expired in [false, true] {
                    if is_expired && !caps.can_steer {
                        continue;
                    }
                    let mut event: Event = workstation.event(risk);
                    event.event_type = event_type;
                    event.capabilities = caps;
                    if is_expired {
                        event.integrity.expires_at_unix_ms = now - 1_000;
                    }
                    let json = event_json(&event);
                    for (kind, proto_kind) in kinds {
                        for (presence, proto_presence) in presences {
                            for is_filled in filled {
                                let ours = phone
                                    .prepare(
                                        &json,
                                        kind,
                                        DecisionOptions {
                                            user_presence: presence,
                                            steer_text: is_filled.then(|| "Do it another way.".to_owned()),
                                            pattern_grant: is_filled.then(|| PatternGrant {
                                                pattern: "npm test*".into(),
                                                ttl_seconds: 900,
                                                scope: GrantScope::Session,
                                            }),
                                            edited_args_json: is_filled.then(|| "{\"timeout\":5}".to_owned()),
                                        },
                                    )
                                    .map(|_| ());
                                let theirs = latch_crypto::decision::check(
                                    &event,
                                    &software_key.sign(Decision {
                                        event_id: event.event_id.clone(),
                                        workstation_id: event.workstation.id.clone(),
                                        device_id: phone.device_id.clone(),
                                        decision: proto_kind,
                                        steer_text: is_filled.then(|| "Do it another way.".to_owned()),
                                        pattern_grant: is_filled.then(|| ProtoPatternGrant {
                                            pattern: "npm test*".into(),
                                            ttl_seconds: 900,
                                            scope: ProtoGrantScope::Session,
                                        }),
                                        edited_args: is_filled.then(|| serde_json::json!({"timeout": 5})),
                                        action_sha256: event.integrity.action_sha256,
                                        pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
                                        decided_at_unix_ms: now,
                                        nonce: vec![1; 16],
                                        user_presence: proto_presence,
                                    }),
                                    &phone.device_id,
                                    &software_key.public_sec1(),
                                    now,
                                )
                                .map_err(|error| match error {
                                    DecisionError::Expired => LatchError::EventExpired,
                                    DecisionError::NotAccepted => LatchError::DecisionNotAccepted,
                                    DecisionError::PresenceRequired => LatchError::BiometricRequired,
                                    DecisionError::Incomplete => LatchError::DecisionIncomplete,
                                    other => panic!("the workstation's check answered {other:?}"),
                                });
                                assert_eq!(
                                    ours, theirs,
                                    "{event_type:?} {risk:?} {caps:?} expired={is_expired} {kind:?} {presence:?} filled={is_filled}"
                                );
                                compared += 1;
                                match ours {
                                    Ok(()) => accepted += 1,
                                    Err(error) => {
                                        refused.insert(error.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // The table really covered both answers and all four refusals.
    assert_eq!(compared, 5 * 2 * 3 * 10 * 3 * 2);
    assert!(accepted > 100, "{accepted}");
    assert_eq!(refused.len(), 4, "{refused:?}");
}
