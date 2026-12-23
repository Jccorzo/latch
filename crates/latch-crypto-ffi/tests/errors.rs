//! Every error the binding can return, and agreement with the
//! workstation's own check on which decisions are refused.

mod common;

use std::time::Duration;

use common::*;
use latch_crypto::decision::{DecisionError, SoftwareDecisionKey};
use latch_crypto_ffi::*;
use latch_proto::decision::{
    Decision, DecisionKind as ProtoDecisionKind, GrantScope as ProtoGrantScope, PatternGrant as ProtoPatternGrant,
    UserPresence as ProtoUserPresence, MAX_GRANT_TTL_SECONDS,
};
use latch_proto::event::{Capabilities, Event, EventType as ProtoEventType, RiskLevel as ProtoRiskLevel};
use latch_proto::ids::unix_ms;
use latch_proto::phone::DecisionRequest;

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
        "latch://pair?v=1".to_owned(),
        // The version before this one, and one that does not exist yet.
        good.replace("v=1", "v=0"),
        good.replace("v=1", "v=2"),
        // No commitment, and one that is too short.
        good.split("&c=").next().unwrap().to_owned(),
        good.replace("&c=", "&c=AAAA&x="),
        // A relay URL that requests could not be built on.
        good.replace("https%3A%2F%2Frelay.example", "https%3A%2F%2Fuser%40relay.example"),
        good.replace("https%3A%2F%2Frelay.example", "https%3A%2F%2Frelay.example%2F%3Fa%3D1"),
        // Plain http to another machine.
        good.replace("https%3A%2F%2Frelay.example", "http%3A%2F%2Frelay.example"),
        good.replace("https%3A%2F%2Frelay.example", "http%3A%2F%2F192.168.1.20%3A8787"),
        // The text is read as it is.
        format!(" {good}"),
        format!("{good}\n"),
    ];
    assert!(bad.iter().all(|link| *link != good), "a replacement did not apply");
    // Plain http is for a relay on the phone itself.
    let local = offer("http://127.0.0.1:8787").link().to_app_url();
    assert_eq!(parse_pairing_link(local.clone()).unwrap().relay_url, "http://127.0.0.1:8787");
    let keys = create_device_keys().unwrap();
    let response = respond_to_pairing(local, keys, Keystore::new().public_sec1(), device_info(), None).unwrap();
    assert!(response.request.url.starts_with("http://127.0.0.1:8787/v1/pair/"));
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
    assert!(is_invalid_argument(event_request("dev_1".into(), "evt/1".into())));
    assert!(is_invalid_argument(event_request("dev/1".into(), "evt_1".into())));
    assert!(is_invalid_argument(parse_event_response(b"{}".to_vec())));
    assert!(is_invalid_argument(parse_push_body(b"{}".to_vec())));
    assert!(is_invalid_argument(parse_web_push_key(b"{}".to_vec())));
    assert!(is_invalid_argument(push_token_request("dev?x".into(), PushRegistration::NoPush)));
    // A browser's registration that the relay would refuse.
    let push = PushRegistration::WebPush {
        endpoint: "https://push.example.net/x".into(),
        p256dh: vec![4; 64],
        auth: vec![0; 16],
        key_id: "wpk_1".into(),
    };
    assert!(is_invalid_argument(push_token_request("dev_1".into(), push)));

    // The identifier of the auth key that is 32 bytes of 1.
    let own = latch_proto::ids::device_id_for_key(&latch_crypto::keys::SigningIdentity::from_bytes(&[1; 32]).public());
    let own = own.as_str();
    let request = events_request(own.into(), 0).unwrap();
    let sign = |device: &str, relay: &str, request: &RelayRequest| {
        sign_request(vec![1; 32], device.into(), relay.into(), request.clone())
    };
    assert!(sign(own, RELAY, &request).is_ok());
    assert!(is_invalid_argument(sign("dev 1", RELAY, &request)));
    // A device identifier that is not the one this auth key gives: a chosen
    // name, the identifier of another key, another spelling of the right one.
    let of_another_key =
        latch_proto::ids::device_id_for_key(&latch_crypto::keys::SigningIdentity::from_bytes(&[2; 32]).public());
    for claimed in ["dev_1", of_another_key.as_str(), &own.to_uppercase(), &own[..own.len() - 1]] {
        assert!(is_invalid_argument(sign(claimed, RELAY, &request)), "{claimed}");
    }
    assert!(is_invalid_argument(sign(own, "relay.example", &request)));
    assert!(is_invalid_argument(sign(own, "https://relay.example/#x", &request)));
    // Plain http is for a relay on the phone itself.
    assert!(is_invalid_argument(sign(own, "http://relay.example", &request)));
    assert!(sign(own, "http://localhost:8787", &request).is_ok());
    let mut odd = request.clone();
    odd.path = "v1/no-leading-slash".into();
    assert!(is_invalid_argument(sign(own, RELAY, &odd)));
    let mut odd = request.clone();
    odd.method = String::new();
    assert!(is_invalid_argument(sign(own, RELAY, &odd)));

    // The earlier device named when pairing again.
    let again = |replaces: &str| {
        let device = DeviceInfo { replaces_device_id: Some(replaces.into()), ..device_info() };
        let link = offer(RELAY).link().to_app_url();
        respond_to_pairing(link, create_device_keys().unwrap(), Keystore::new().public_sec1(), device, None)
    };
    assert!(again(&of_another_key).is_ok());
    for bad in ["", "dev/1", "dev 1", ".."] {
        assert!(is_invalid_argument(again(bad)), "{bad:?}");
    }

    // Decisions.
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    assert!(is_invalid_argument(phone.prepare("{", DecisionKind::Approve, options(UserPresence::Biometric))));
    // Edited arguments that are not JSON text: not JSON, the same key
    // twice (also when one is written with an escape), nested too deeply.
    let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
    for bad in ["{not json", "", r#"{"a":1,"a":2}"#, r#"{"a":1,"\u0061":2}"#, "[1e400]", "{} {}", deep.as_str()] {
        let edit = DecisionOptions { edited_args_json: Some(bad.into()), ..options(UserPresence::Biometric) };
        assert!(is_invalid_argument(phone.prepare(&json, DecisionKind::EditArgs, edit)), "{bad}");
    }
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
    let device = DeviceInfo {
        label: "x".repeat(5000),
        platform: Platform::Android,
        app_version: None,
        replaces_device_id: None,
    };
    let keys = create_device_keys().unwrap();
    assert_eq!(
        respond_to_pairing(link.clone(), keys, Keystore::new().public_sec1(), device, None).err(),
        Some(LatchError::PairingFailed)
    );
    // The guide promises room for about 3 KB of label and app version.
    let device = DeviceInfo {
        label: "x".repeat(2_900),
        platform: Platform::Android,
        app_version: Some("y".repeat(100)),
        replaces_device_id: None,
    };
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
    assert!(matches!(open(vec![0; 70]), Some(LatchError::MalformedEnvelope(_))));
    // The envelope version before this one (a 15-byte header with no
    // session identifier) and a later one are both refused.
    for version in [1, 3] {
        let mut other_version = envelope.clone();
        other_version[0] = version;
        assert!(matches!(open(other_version), Some(LatchError::MalformedEnvelope(_))), "version {version}");
    }

    // AuthenticationFailed: changed in transit.
    let mut changed = envelope.clone();
    changed[60] ^= 1;
    assert_eq!(open(changed), Some(LatchError::AuthenticationFailed));

    // UnknownSession: sealed in another session, here another phone's. The
    // header says so, and no key is tried.
    let for_other_phone = other_workstation.seal_event(&event);
    assert_eq!(open(for_other_phone.clone()), Some(LatchError::UnknownSession));
    // Writing this session's identifier over it does not help: the
    // identifier is authenticated with the rest.
    let mut relabelled = for_other_phone.clone();
    relabelled[3..19].copy_from_slice(&envelope[3..19]);
    assert_eq!(open(relabelled), Some(LatchError::AuthenticationFailed));
    assert!(open_envelope(other_phone.state.clone(), for_other_phone).is_ok());

    // TooLarge: more ciphertext than any envelope holds.
    let mut huge = envelope.clone();
    huge.resize(70_000, 0);
    assert_eq!(open(huge), Some(LatchError::TooLarge));

    // WrongSession: an envelope that travels the other way, here the
    // phone's own decision.
    let (_, json) = phone.open_event(&envelope);
    let prepared = phone.prepare(&json, DecisionKind::Deny, options(UserPresence::DeviceUnlocked)).unwrap();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    assert_eq!(open_envelope(phone.state.clone(), sealed.envelope).err(), Some(LatchError::WrongSession));

    // Replay: the envelope opened above.
    assert_eq!(open_envelope(phone.state.clone(), envelope).err(), Some(LatchError::Replay));

    // TooOld: 257 envelopes were skipped, and keys are kept for the last
    // 256 of them only. The session carries on.
    let (mut workstation, phone) = pair();
    let sealed: Vec<Vec<u8>> = (0..259).map(|_| workstation.seal_paired()).collect();
    let after_jump = open_envelope(phone.state.clone(), sealed[257].clone()).unwrap().new_state;
    assert_eq!(open_envelope(after_jump.clone(), sealed[0].clone()).err(), Some(LatchError::TooOld));
    assert!(open_envelope(after_jump.clone(), sealed[1].clone()).is_ok());
    assert!(open_envelope(after_jump, sealed[258].clone()).is_ok());
}

/// Every message from the workstation is signed by its identity key. An
/// envelope that opens with the session's keys and holds anything else is
/// refused before a byte of it is read, and the state does not move.
#[test]
fn forged_message() {
    use latch_proto::phone::{workstation_message_signing_input, WorkstationMessage};

    let (mut workstation, mut phone) = pair();
    let info = session_info(phone.state.clone()).unwrap();
    let event = workstation.event(ProtoRiskLevel::Low);
    let text = serde_json::to_vec(&WorkstationMessage::Event { event: Box::new(event.clone()) }).unwrap();
    let session_id = workstation.session.session_id();
    let input = |seq: u64, text: &[u8]| {
        workstation_message_signing_input(&info.workstation_id, &info.device_id, &session_id, 0, seq, text)
    };
    let attacker = latch_crypto::keys::SigningIdentity::generate();
    let signed_for_next = [&workstation.identity.sign(&input(1, &text))[..], &text].concat();
    let forgeries: Vec<(&str, Vec<u8>)> = vec![
        ("no signature", text.clone()),
        ("nothing at all", Vec::new()),
        ("shorter than a signature", vec![b'{'; 63]),
        ("zero signature", [&[0u8; 64][..], &text].concat()),
        ("another key", [&attacker.sign(&input(0, &text))[..], &text].concat()),
        ("signed for the next position", signed_for_next),
        ("signed over the message alone", [&workstation.identity.sign(&text)[..], &text].concat()),
        ("a changed message", [&workstation.identity.sign(&input(0, &text))[..], &text[..], b" "].concat()),
    ];
    for (name, payload) in forgeries {
        let envelope = workstation.seal_without_identity(&payload);
        assert_eq!(
            open_envelope(phone.state.clone(), envelope.clone()).err(),
            Some(LatchError::ForgedMessage),
            "{name}"
        );
        // A forged message is no reason to tell the workstation anything.
        let notice =
            session_broken_request(phone.state.clone(), phone.keys_auth.clone(), envelope, None, 1_000_000).unwrap();
        assert!(notice.is_none(), "{name}");
    }
    // The state did not move, so the workstation's own message for that
    // place opens, and it is the one shown.
    let (summary, _) = phone.open_event(&workstation.seal_event(&event));
    assert_eq!(summary.event_id, event.event_id);
    assert_eq!(session_info(phone.state.clone()).unwrap().generation, 1);
}

/// A gap longer than 65536 envelopes is the one a session cannot step over.
/// The header is not encrypted, so an envelope that claims to be that far
/// ahead is made here by changing the sequence number of a real one.
#[test]
fn too_far_ahead() {
    let (mut workstation, phone) = pair();
    let envelope = workstation.seal_paired();
    let claims = |seq: u64| {
        let mut changed = envelope.clone();
        changed[23..31].copy_from_slice(&seq.to_be_bytes());
        open_envelope(phone.state.clone(), changed).err()
    };
    assert_eq!(claims(65_537), Some(LatchError::TooFarAhead));
    // 65536 ahead is within reach: the session walks there and finds that
    // the envelope is not what it claims.
    assert_eq!(claims(65_536), Some(LatchError::AuthenticationFailed));
    assert!(open_envelope(phone.state.clone(), envelope.clone()).is_ok());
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
fn a_clock_that_is_far_behind_is_reported_before_the_user_signs() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    let issued = event.integrity.issued_at_unix_ms;
    let at = |now| {
        let options = options(UserPresence::DeviceUnlocked);
        prepare_decision_at(phone.state.clone(), json.clone(), DecisionKind::Approve, options, now).map(|_| ())
    };
    let allowance = latch_proto::phone::MAX_CLOCK_SKEW_MS;
    assert_eq!(at(issued - allowance), Ok(()));
    assert_eq!(at(issued - allowance - 1), Err(LatchError::ClockBehind));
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

    // PresenceRequired: biometric for exactly the decisions the summary lists.
    assert_eq!(summary.biometric_decisions, vec![DecisionKind::Approve, DecisionKind::ApprovePattern]);
    assert_eq!(
        prepare(DecisionKind::Approve, options(UserPresence::DeviceUnlocked)),
        Some(LatchError::PresenceRequired)
    );
    assert_eq!(prepare(DecisionKind::Approve, options(UserPresence::NotVerified)), Some(LatchError::PresenceRequired));
    assert_eq!(prepare(DecisionKind::Approve, options(UserPresence::Biometric)), None);
    // A decision that needs no biometric check still needs an unlocked
    // device.
    assert_eq!(prepare(DecisionKind::Deny, options(UserPresence::NotVerified)), Some(LatchError::PresenceRequired));
    assert_eq!(prepare(DecisionKind::Deny, options(UserPresence::DeviceUnlocked)), None);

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

    // DecisionUnexpectedField: a field on a kind that does not take it, even
    // an empty text. A denial with a message is a `Steer`.
    assert_eq!(prepare(DecisionKind::Deny, steer("Not like this.")), Some(LatchError::DecisionUnexpectedField));
    assert_eq!(prepare(DecisionKind::Deny, steer("")), Some(LatchError::DecisionUnexpectedField));
    let with_grant = DecisionOptions {
        pattern_grant: Some(grant("npm test*", 900)),
        ..options_for(DecisionKind::Steer, UserPresence::DeviceUnlocked)
    };
    assert_eq!(prepare(DecisionKind::Steer, with_grant), Some(LatchError::DecisionUnexpectedField));
    let with_arguments = DecisionOptions { edited_args_json: Some("{}".into()), ..options(UserPresence::Biometric) };
    assert_eq!(prepare(DecisionKind::Approve, with_arguments), Some(LatchError::DecisionUnexpectedField));
    // Edited arguments that are `null` count as left out.
    let with_null = DecisionOptions { edited_args_json: Some(" null ".into()), ..options(UserPresence::Biometric) };
    assert_eq!(prepare(DecisionKind::Approve, with_null), None);

    // DecisionUnexpectedField and InvalidComments: this event has no diff,
    // so it has no path a comment could name.
    assert!(summary.comment_paths.is_empty() && summary.comment_decisions.is_empty());
    let comment = |path: &str, line: u32, text: &str| LineComment {
        path: path.into(),
        side: DiffSide::New,
        line,
        text: text.into(),
    };
    let commented = |kind: DecisionKind, comments: Vec<LineComment>| {
        prepare(kind, DecisionOptions { comments, ..options_for(kind, UserPresence::Biometric) })
    };
    assert_eq!(commented(DecisionKind::Steer, vec![comment("src/a.rs", 1, "text")]), Some(LatchError::InvalidComments));
    assert_eq!(
        commented(DecisionKind::Approve, vec![comment("src/a.rs", 1, "text")]),
        Some(LatchError::DecisionUnexpectedField)
    );
    assert_eq!(commented(DecisionKind::Steer, vec![]), None);

    // InvalidGrant: anything but the grant the event suggested, unchanged.
    // An app cannot widen the pattern, lengthen or shorten the lifetime,
    // change the scope, or make up a grant.
    assert_eq!(summary.suggested_grants, [grant("npm test*", 900)]);
    let approve_grant = |grant: PatternGrant| {
        prepare(
            DecisionKind::ApprovePattern,
            DecisionOptions { pattern_grant: Some(grant), ..options(UserPresence::Biometric) },
        )
    };
    let approve_pattern = |pattern: &str, ttl_seconds: u32| approve_grant(grant(pattern, ttl_seconds));
    assert_eq!(max_grant_ttl_seconds(), MAX_GRANT_TTL_SECONDS);
    assert_eq!(approve_grant(summary.suggested_grants[0].clone()), None);
    for (pattern, ttl_seconds) in [
        ("npm test*", 1),
        ("npm test*", 899),
        ("npm test*", 901),
        ("npm test*", max_grant_ttl_seconds()),
        ("npm test*", max_grant_ttl_seconds() + 1),
        ("npm test*", u32::MAX),
        ("npm test*", 0),
        ("npm test", 900),
        ("npm *", 900),
        ("*", 900),
        ("npm test* ", 900),
        ("", 900),
        (" \t", 900),
    ] {
        assert_eq!(approve_pattern(pattern, ttl_seconds), Some(LatchError::InvalidGrant), "{pattern:?} {ttl_seconds}");
    }
    for scope in [GrantScope::Repository, GrantScope::Worktree] {
        let other = PatternGrant { scope, ..grant("npm test*", 900) };
        assert_eq!(approve_grant(other), Some(LatchError::InvalidGrant), "{scope:?}");
    }
    // An event that suggests nothing does not take the kind at all.
    let mut bare = workstation.event(ProtoRiskLevel::Low);
    bare.suggested_grants.clear();
    let (bare_summary, bare_json) = phone.open_event(&workstation.seal_event(&bare));
    assert!(bare_summary.suggested_grants.is_empty());
    assert!(!bare_summary.accepted_decisions.contains(&DecisionKind::ApprovePattern));
    let with_grant =
        DecisionOptions { pattern_grant: Some(grant("npm test*", 900)), ..options(UserPresence::Biometric) };
    assert_eq!(
        phone.prepare(&bare_json, DecisionKind::ApprovePattern, with_grant).err(),
        Some(LatchError::DecisionNotAccepted)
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

/// `finish_decision` does not rely on `prepare_decision` having checked: it
/// runs the workstation's whole check on what it is given.
#[test]
fn finish_checks_fields_and_grants_itself() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));

    // A prepared decision changed after `prepare_decision`, and signed as
    // changed by the real key: only the field rules can refuse it.
    let finish_changed = |phone: &Phone, kind: DecisionKind, change: &dyn Fn(&mut serde_json::Value)| {
        let prepared = phone.prepare(&json, kind, options_for(kind, UserPresence::DeviceUnlocked)).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&prepared.prepared).unwrap();
        change(&mut value["decision"]);
        let decision: Decision = serde_json::from_value(value["decision"].clone()).unwrap();
        let signature = phone.keystore.sign_der(&decision.signing_input());
        finish_decision(phone.state.clone(), serde_json::to_vec(&value).unwrap(), signature, SignatureEncoding::Der)
    };
    let unchanged = finish_changed(&phone, DecisionKind::Approve, &|_| {});
    assert!(unchanged.is_ok());
    assert_eq!(
        finish_changed(&phone, DecisionKind::Approve, &|d| d["steer_text"] = "".into()).err(),
        Some(LatchError::DecisionUnexpectedField)
    );
    assert_eq!(
        finish_changed(&phone, DecisionKind::Deny, &|d| d["edited_args"] = "{}".into()).err(),
        Some(LatchError::DecisionUnexpectedField)
    );
    // A prepared decision whose edited arguments are not JSON text, or are
    // a JSON value where the text belongs, is not a prepared decision.
    for bad in [serde_json::json!({}), "{\"a\":1,\"a\":2}".into(), "{".into()] {
        let prepared = phone.prepare(&json, DecisionKind::Deny, options(UserPresence::DeviceUnlocked)).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&prepared.prepared).unwrap();
        value["decision"]["edited_args"] = bad.clone();
        let changed = finish_decision(
            phone.state.clone(),
            serde_json::to_vec(&value).unwrap(),
            vec![0; 70],
            SignatureEncoding::Der,
        );
        assert!(matches!(changed, Err(LatchError::InvalidArgument(_))), "{bad}");
    }
    assert_eq!(
        finish_changed(&phone, DecisionKind::ApprovePattern, &|d| d["pattern_grant"]["ttl_seconds"] = 28_801.into())
            .err(),
        Some(LatchError::InvalidGrant)
    );
    assert_eq!(
        finish_changed(&phone, DecisionKind::ApprovePattern, &|d| d["pattern_grant"]["pattern"] = " ".into()).err(),
        Some(LatchError::InvalidGrant)
    );
    assert_eq!(
        finish_changed(&phone, DecisionKind::Steer, &|d| d["steer_text"] = serde_json::Value::Null).err(),
        Some(LatchError::DecisionIncomplete)
    );

    // Each kind with its own field is sealed, and what the workstation reads
    // from the wire passes its check.
    for kind in [DecisionKind::ApprovePattern, DecisionKind::Steer, DecisionKind::EditArgs, DecisionKind::Deny] {
        let prepared = phone.prepare(&json, kind, options_for(kind, UserPresence::DeviceUnlocked)).unwrap();
        let sealed = phone.sign_and_finish(&prepared).unwrap();
        let request: DecisionRequest = serde_json::from_slice(&sealed.request.body).unwrap();
        assert_eq!(request.ciphertext, sealed.envelope);
        let decision = workstation.open_decision(&sealed.request.body);
        assert_eq!(workstation.check(&event, &decision), Ok(()), "{kind:?}");
    }
    // Edited arguments given as `null` leave no trace on the wire.
    let with_null = DecisionOptions { edited_args_json: Some("null".into()), ..options(UserPresence::DeviceUnlocked) };
    let prepared = phone.prepare(&json, DecisionKind::Approve, with_null).unwrap();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(decision.decision.edited_args, None);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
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

/// The optional fields of one decision, as given to both sides.
#[derive(Clone, Copy, Debug)]
struct Fields {
    steer_text: Option<&'static str>,
    grant: Option<(&'static str, u32)>,
    edited_args: Option<&'static str>,
}

const NO_FIELDS: Fields = Fields { steer_text: None, grant: None, edited_args: None };

/// The field `kind` takes, filled in validly, and no other.
fn own_field(kind: ProtoDecisionKind) -> Fields {
    Fields {
        steer_text: kind.takes_steer_text().then_some("Do it another way."),
        grant: kind.takes_pattern_grant().then_some(("npm test*", 900)),
        edited_args: kind.takes_edited_args().then_some("{\"timeout\":5}"),
    }
}

/// The binding's name for a kind of the protocol.
fn binding_kind(kind: ProtoDecisionKind) -> DecisionKind {
    match kind {
        ProtoDecisionKind::Approve => DecisionKind::Approve,
        ProtoDecisionKind::ApprovePattern => DecisionKind::ApprovePattern,
        ProtoDecisionKind::Deny => DecisionKind::Deny,
        ProtoDecisionKind::Steer => DecisionKind::Steer,
        ProtoDecisionKind::EditArgs => DecisionKind::EditArgs,
        ProtoDecisionKind::RequestChanges => DecisionKind::RequestChanges,
        ProtoDecisionKind::Revert => DecisionKind::Revert,
        ProtoDecisionKind::Pause => DecisionKind::Pause,
        ProtoDecisionKind::Kill => DecisionKind::Kill,
        ProtoDecisionKind::Continue => DecisionKind::Continue,
    }
}

/// Every shape of the three fields that some rule tells apart.
fn field_shapes() -> Vec<Fields> {
    let text = Some("Do it another way.");
    let good_grant = Some(("npm test*", 900));
    let arguments = Some("{\"timeout\":5}");
    vec![
        NO_FIELDS,
        Fields { steer_text: text, ..NO_FIELDS },
        Fields { steer_text: Some("  \n"), ..NO_FIELDS },
        Fields { steer_text: Some(""), ..NO_FIELDS },
        Fields { grant: good_grant, ..NO_FIELDS },
        Fields { grant: Some(("npm test*", 1)), ..NO_FIELDS },
        Fields { grant: Some(("npm test*", MAX_GRANT_TTL_SECONDS)), ..NO_FIELDS },
        Fields { grant: Some(("npm test*", MAX_GRANT_TTL_SECONDS + 1)), ..NO_FIELDS },
        Fields { grant: Some(("npm test*", 0)), ..NO_FIELDS },
        Fields { grant: Some((" ", 900)), ..NO_FIELDS },
        Fields { edited_args: arguments, ..NO_FIELDS },
        Fields { edited_args: Some("{}"), ..NO_FIELDS },
        Fields { edited_args: Some("false"), ..NO_FIELDS },
        Fields { steer_text: text, grant: good_grant, ..NO_FIELDS },
        Fields { steer_text: Some(""), edited_args: arguments, ..NO_FIELDS },
        Fields { grant: Some(("", 0)), edited_args: arguments, ..NO_FIELDS },
        Fields { steer_text: text, grant: good_grant, edited_args: arguments },
    ]
}

/// What the binding answers for a decision, next to what the workstation's
/// own check answers for the same decision signed by a software key.
#[test]
fn prepare_refuses_exactly_what_the_workstation_would_refuse() {
    let (workstation, phone) = pair();
    let software_key = SoftwareDecisionKey::generate();
    let now = unix_ms();

    let presences = [
        (UserPresence::NotVerified, ProtoUserPresence::None),
        (UserPresence::DeviceUnlocked, ProtoUserPresence::DeviceUnlocked),
        (UserPresence::Biometric, ProtoUserPresence::Biometric),
    ];
    // The two levels on each side of the line where biometrics start.
    let risks = [ProtoRiskLevel::Medium, ProtoRiskLevel::High];
    let all = Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };

    // Counted in cells, so that the totals can be read between the two loops.
    let (compared, accepted) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
    let refused = std::cell::RefCell::new(std::collections::HashSet::new());
    let compare = |event: &Event, proto_kind: ProtoDecisionKind, presence: usize, fields: Fields| {
        let (presence, proto_presence) = presences[presence];
        let json = event_json(event);
        let ours = phone
            .prepare(
                &json,
                binding_kind(proto_kind),
                DecisionOptions {
                    user_presence: presence,
                    steer_text: fields.steer_text.map(str::to_owned),
                    pattern_grant: fields.grant.map(|(pattern, ttl_seconds)| grant(pattern, ttl_seconds)),
                    edited_args_json: fields.edited_args.map(str::to_owned),
                    comments: Vec::new(),
                },
            )
            .map(|_| ());
        let theirs = latch_crypto::decision::check(
            event,
            &software_key.sign(Decision {
                event_id: event.event_id.clone(),
                workstation_id: event.workstation.id.clone(),
                device_id: phone.device_id.clone(),
                decision: proto_kind,
                steer_text: fields.steer_text.map(str::to_owned),
                pattern_grant: fields.grant.map(|(pattern, ttl_seconds)| ProtoPatternGrant {
                    pattern: pattern.into(),
                    ttl_seconds,
                    scope: ProtoGrantScope::Session,
                }),
                edited_args: fields.edited_args.map(|text| latch_proto::json_text::JsonText::new(text).unwrap()),
                comments: Vec::new(),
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
            DecisionError::DecidedBeforeIssued => LatchError::ClockBehind,
            DecisionError::NotAccepted => LatchError::DecisionNotAccepted,
            DecisionError::PresenceRequired => LatchError::PresenceRequired,
            DecisionError::Incomplete => LatchError::DecisionIncomplete,
            DecisionError::UnexpectedField => LatchError::DecisionUnexpectedField,
            DecisionError::InvalidGrant => LatchError::InvalidGrant,
            other => panic!("the workstation's check answered {other:?}"),
        });
        assert_eq!(
            ours,
            theirs,
            "{:?} {:?} {:?} expires {} {proto_kind:?} {presence:?} {fields:?}",
            event.event_type,
            event.risk_level(),
            event.capabilities,
            event.integrity.expires_at_unix_ms
        );
        compared.set(compared.get() + 1);
        match ours {
            Ok(()) => accepted.set(accepted.get() + 1),
            Err(error) => {
                refused.borrow_mut().insert(error.to_string());
            }
        }
    };

    // Who may decide what: every event type and kind, with no fields and with
    // the kind's own field. Each row costs a signature, so the parts that do
    // not interact are not multiplied with each other.
    let capabilities = [
        all,
        Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: false },
        // An approval request like this one can only be acknowledged.
        Capabilities { can_block: false, ..all },
    ];
    for event_type in ProtoEventType::ALL {
        for risk in &risks {
            // An expired event is refused whatever else holds, so that case
            // is tried with one set of capabilities only.
            for (caps, is_expired) in
                [(all, true), (capabilities[0], false), (capabilities[1], false), (capabilities[2], false)]
            {
                let mut event: Event = workstation.event(risk.clone());
                event.event_type = event_type.clone();
                event.capabilities = caps;
                if is_expired {
                    event.integrity.expires_at_unix_ms = now - 1_000;
                }
                for kind in ProtoDecisionKind::ALL {
                    for presence in [0, 2] {
                        compare(&event, kind, presence, NO_FIELDS);
                        compare(&event, kind, presence, own_field(kind));
                    }
                }
            }
        }
    }
    let who = compared.get();
    assert_eq!(who, ProtoEventType::ALL.len() * 2 * 4 * 10 * 2 * 2);

    // Which fields a kind takes: every kind with every shape of the fields,
    // on events that accept the kind. At high risk without biometrics the
    // presence rule answers first for the kinds that let the action run.
    for event_type in [ProtoEventType::ApprovalRequest, ProtoEventType::DiffReview, ProtoEventType::LoopDetected] {
        for (risk, presence) in [(ProtoRiskLevel::Medium, 1), (ProtoRiskLevel::High, 0)] {
            let mut event: Event = workstation.event(risk);
            event.event_type = event_type.clone();
            for kind in ProtoDecisionKind::ALL {
                for fields in field_shapes() {
                    compare(&event, kind, presence, fields);
                }
            }
        }
    }
    assert_eq!(compared.get() - who, 3 * 2 * 10 * 17);

    // The table really covered both answers and all six refusals.
    assert!(accepted.get() > 100, "{}", accepted.get());
    assert_eq!(refused.borrow().len(), 6, "{refused:?}");
}
