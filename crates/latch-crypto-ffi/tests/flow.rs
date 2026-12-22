//! The phone's whole flow through the binding, against a workstation played
//! with `latch-crypto` directly.

mod common;

use common::*;
use latch_crypto::keys::{verify_signature, AgreementKeypair, SigningIdentity};
use latch_crypto::session::EnvelopeHeader;
use latch_crypto_ffi::*;
use latch_proto::decision::{DecisionKind as ProtoDecisionKind, UserPresence as ProtoUserPresence};
use latch_proto::encoding::{b64_decode, b64_encode};
use latch_proto::event::{BlobRef, DiffSummary, Event, RiskLevel as ProtoRiskLevel};
use latch_proto::ids::unix_ms;
use latch_proto::pairing::DevicePlatform;
use latch_proto::phone::{
    request_signing_input, DecisionRequest, DeviceEventsResponse, PairCompleteRequest, PhoneMessage,
    PushService as ProtoPushService, QueuedEvent, WorkstationMessage,
};
use latch_proto::relay::DeliveryKind as ProtoDeliveryKind;
use p256::ecdsa::Signature;

fn header<'a>(request: &'a HttpRequest, name: &str) -> &'a str {
    let mut found = request.headers.iter().filter(|h| h.name == name);
    let value = &found.next().unwrap_or_else(|| panic!("no {name} header")).value;
    assert!(found.next().is_none(), "{name} is set twice");
    value
}

/// Checks a signed request the way a relay does.
fn assert_signed(request: &HttpRequest, path_and_query: &str, auth_public: &[u8], device_id: &str) {
    assert_eq!(header(request, "latch-device"), device_id);
    let timestamp: u64 = header(request, "latch-timestamp").parse().unwrap();
    assert!(unix_ms().abs_diff(timestamp) < 60_000, "the timestamp is not the current time in milliseconds");
    let signature = b64_decode(header(request, "latch-signature")).unwrap();
    let input = request_signing_input(&request.method, path_and_query, timestamp, device_id, &request.body);
    verify_signature(auth_public, &input, &signature).expect("the relay would refuse this signature");
}

#[test]
fn pair_receive_and_approve() {
    assert_eq!(versions().protocol_version, latch_proto::PROTOCOL_VERSION);
    assert_eq!(versions().schema_version, latch_proto::SCHEMA_VERSION);
    assert_eq!(versions().binding_version, env!("CARGO_PKG_VERSION"));

    // The workstation shows a link.
    let offer = offer("https://relay.example/base/");
    let link_text = offer.link().to_app_url();

    // The phone reads it.
    let info = parse_pairing_link(link_text.clone()).unwrap();
    assert_eq!(info.relay_url, "https://relay.example/base/");
    assert_eq!(info.slot_id, offer.link().slot_id);
    assert_eq!(info.workstation_id, offer.link().workstation_id);
    assert_eq!(info.workstation_label, "Test laptop");
    assert_eq!(info.workstation_identity_key, offer.link().identity_key);
    assert_eq!(info.referrer, None);
    // The web form of the link reads the same.
    assert_eq!(parse_pairing_link(offer.link().to_web_url("https://latch.example")).unwrap(), info);

    // The phone makes its keys and answers.
    let keystore = Keystore::new();
    let keys = create_device_keys().unwrap();
    assert_eq!((keys.auth_key.len(), keys.agreement_key.len()), (32, 32));
    let auth_public = SigningIdentity::from_bytes(&keys.auth_key.clone().try_into().unwrap()).public();
    let agreement_public = AgreementKeypair::from_private(keys.agreement_key.clone().try_into().unwrap()).public;
    let auth_key = keys.auth_key.clone();
    let push = PushRegistration {
        service: PushService::Apns,
        token: Some("push-token".into()),
        live_activity_token: None,
        environment: Some(PushEnvironment::Sandbox),
    };
    let response = respond_to_pairing(link_text, keys, keystore.public_sec1(), device_info(), Some(push)).unwrap();
    assert_eq!(response.workstation_id, offer.link().workstation_id);
    assert_eq!(response.workstation_label, "Test laptop");
    assert_eq!(response.relay_url, "https://relay.example/base/");
    assert!(response.device_id.starts_with("dev_"));
    assert_eq!(response.code.len(), 6);
    assert!(response.code.chars().all(|c| c.is_ascii_digit()));

    // The request for the relay: not signed, the body the protocol defines.
    let request = &response.request;
    assert_eq!(request.method, "POST");
    assert_eq!(request.url, format!("https://relay.example/base/v1/pair/{}/complete", offer.link().slot_id));
    assert_eq!(header(request, "content-type"), "application/json");
    assert_eq!(request.headers.len(), 1, "a pairing request carries no signature");
    let complete: PairCompleteRequest = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(complete.handshake, response.handshake);
    assert_eq!(complete.device.device_id, response.device_id);
    assert_eq!(complete.device.auth_key, auth_public);
    let sent_push = complete.push.unwrap();
    assert_eq!(sent_push.service, ProtoPushService::Apns);
    assert_eq!(sent_push.token.as_deref(), Some("push-token"));

    // The workstation accepts, and learns exactly the phone's public keys.
    let accepted = offer.accept(&complete.handshake).unwrap();
    assert_eq!(accepted.code, response.code);
    assert_eq!(accepted.device.device_id, response.device_id);
    assert_eq!(accepted.device.label, "Test phone");
    assert_eq!(accepted.device.platform, DevicePlatform::Ios);
    assert_eq!(accepted.device.app_version.as_deref(), Some("1.2.3"));
    assert_eq!(accepted.device.decision_key, keystore.public_sec1());
    assert_eq!(accepted.device.auth_key, auth_public);
    assert_eq!(accepted.device_agreement_key, agreement_public);
    let mut workstation = Workstation {
        session: accepted.session,
        device: accepted.device,
        device_agreement_key: accepted.device_agreement_key,
        workstation_id: offer.link().workstation_id.clone(),
    };
    let mut phone = Phone {
        keystore,
        keys_auth: auth_key,
        keys_agreement: Vec::new(),
        device_id: response.device_id.clone(),
        relay_url: response.relay_url.clone(),
        state: response.state,
    };

    // The first state says whose it is.
    let first = session_info(phone.state.clone()).unwrap();
    assert_eq!(first.device_id, phone.device_id);
    assert_eq!(first.workstation_id, workstation.workstation_id);
    assert_eq!(first.decision_public_key, phone.keystore.public_sec1());
    assert_eq!(first.generation, 0);

    // The phone asks the relay what it holds. The signature covers the path
    // below the relay's base URL too.
    let poll = events_request(phone.device_id.clone(), 0).unwrap();
    assert_eq!(poll.path, format!("/v1/devices/{}/events?after=0", phone.device_id));
    let signed = sign_request(phone.keys_auth.clone(), phone.device_id.clone(), phone.relay_url.clone(), poll).unwrap();
    assert_eq!(signed.method, "GET");
    assert_eq!(signed.url, format!("https://relay.example/base/v1/devices/{}/events?after=0", phone.device_id));
    assert_eq!(signed.headers.len(), 3, "a request without a body has only the three signature headers");
    assert_signed(
        &signed,
        &format!("/base/v1/devices/{}/events?after=0", phone.device_id),
        &auth_public,
        &phone.device_id,
    );

    // The workstation confirms the pairing.
    let envelope = workstation.seal_paired();
    assert_eq!(
        phone.open(&envelope).unwrap(),
        IncomingMessage::Paired {
            workstation_id: workstation.workstation_id.clone(),
            workstation_label: "Test laptop".into()
        }
    );
    assert_eq!(session_info(phone.state.clone()).unwrap().generation, 1);

    // An event arrives.
    let event = workstation.event(ProtoRiskLevel::Medium);
    let envelope = workstation.seal_event(&event);
    let (summary, json) = phone.open_event(&envelope);
    assert_eq!(summary.event_id, event.event_id);
    assert_eq!(summary.event_type, EventType::ApprovalRequest);
    assert_eq!(summary.workstation_id, workstation.workstation_id);
    assert_eq!(summary.workstation_label, "Test laptop");
    assert_eq!(summary.risk_level, RiskLevel::Medium);
    assert_eq!(
        summary.accepted_decisions,
        vec![
            DecisionKind::Approve,
            DecisionKind::ApprovePattern,
            DecisionKind::Deny,
            DecisionKind::Steer,
            DecisionKind::EditArgs
        ]
    );
    assert_eq!(summary.biometric_decisions, vec![]);
    assert_eq!(summary.issued_at_unix_ms, event.integrity.issued_at_unix_ms);
    assert_eq!(summary.expires_at_unix_ms, event.integrity.expires_at_unix_ms);
    assert_eq!(summary.resolves_event_id, None);
    assert_eq!(summary.blob, None);
    assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), event, "the JSON is the whole event");
    assert_eq!(event_summary(json.clone()).unwrap(), summary);

    // The user approves. The keystore signs; this library never sees the key.
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::DeviceUnlocked)).unwrap();
    let before = phone.state.clone();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    assert_ne!(sealed.new_state, before);
    assert_eq!(session_info(sealed.new_state.clone()).unwrap().generation, 3);
    assert_eq!(sealed.event_id, event.event_id);
    assert_eq!(sealed.request.method, "POST");
    assert_eq!(sealed.request.path, format!("/v1/events/{}/decision", event.event_id));

    // The decision request, signed for the relay.
    let signed_request =
        sign_request(phone.keys_auth.clone(), phone.device_id.clone(), phone.relay_url.clone(), sealed.request.clone())
            .unwrap();
    assert_eq!(header(&signed_request, "content-type"), "application/json");
    assert_eq!(signed_request.body, sealed.request.body);
    assert_signed(
        &signed_request,
        &format!("/base/v1/events/{}/decision", event.event_id),
        &auth_public,
        &phone.device_id,
    );

    // The workstation opens it and runs its own check.
    let request: DecisionRequest = serde_json::from_slice(&sealed.request.body).unwrap();
    assert_eq!(request.ciphertext, sealed.envelope);
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
    assert_eq!(decision.decision.signing_input(), prepared.signing_input, "the app signed what the workstation checks");
    assert_eq!(decision.decision.decision, ProtoDecisionKind::Approve);
    assert_eq!(decision.decision.user_presence, ProtoUserPresence::DeviceUnlocked);
    assert_eq!(decision.decision.device_id, phone.device_id);
    assert_eq!(decision.decision.action_sha256, event.integrity.action_sha256);
    assert_eq!(decision.decision.pre_image_tree_sha256, event.integrity.pre_image_tree_sha256);
    assert!(decision.decision.nonce.len() >= 16);
    assert!(unix_ms().abs_diff(decision.decision.decided_at_unix_ms) < 60_000);
}

#[test]
fn a_wrong_signature_is_refused_before_anything_is_sealed() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Medium);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::DeviceUnlocked)).unwrap();
    let stored = phone.state.clone();
    let finish = |signature: Vec<u8>| {
        finish_decision(stored.clone(), prepared.prepared.clone(), signature, SignatureEncoding::Der)
    };

    // Signed by a key that is not the one given at pairing.
    let other = Keystore::new();
    assert_eq!(finish(other.sign_der(&prepared.signing_input)).err(), Some(LatchError::InvalidSignature));
    // Signed by the right key over other bytes.
    let mut other_bytes = prepared.signing_input.clone();
    *other_bytes.last_mut().unwrap() ^= 1;
    assert_eq!(finish(phone.keystore.sign_der(&other_bytes)).err(), Some(LatchError::InvalidSignature));
    // Signed over a hash of the input, a likely mistake with a keystore API
    // that takes a digest.
    let digest = <sha2::Sha256 as sha2::Digest>::digest(&prepared.signing_input);
    assert_eq!(finish(phone.keystore.sign_der(&digest)).err(), Some(LatchError::InvalidSignature));
    // The right signature in the other encoding.
    let raw = phone.keystore.sign_raw(&prepared.signing_input);
    assert_eq!(finish(raw).err(), Some(LatchError::InvalidSignature));
    // Not a signature.
    assert_eq!(finish(vec![]).err(), Some(LatchError::InvalidSignature));
    assert_eq!(finish(vec![0x30; 70]).err(), Some(LatchError::InvalidSignature));

    // Nothing was used up: the stored state still seals the next message of
    // the session, which is its first.
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    assert_eq!(EnvelopeHeader::parse(&sealed.envelope).unwrap().seq, 0);
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
}

#[test]
fn raw_signatures_and_x509_public_keys_are_accepted() {
    // The key in the form Android's `getEncoded()` returns.
    let (mut workstation, mut phone) = pair_with(Keystore::new(), |keystore| keystore.public_x509());
    assert_eq!(phone.keystore.public_x509().len(), 91);
    // The workstation got the 65-byte point all the same.
    assert_eq!(workstation.device.decision_key, phone.keystore.public_sec1());
    assert_eq!(session_info(phone.state.clone()).unwrap().decision_public_key, phone.keystore.public_sec1());

    let event = workstation.event(ProtoRiskLevel::Critical);
    let (summary, json) = phone.open_event(&workstation.seal_event(&event));
    assert_eq!(summary.risk_level, RiskLevel::Critical);
    assert_eq!(
        summary.biometric_decisions,
        vec![DecisionKind::Approve, DecisionKind::ApprovePattern, DecisionKind::EditArgs]
    );
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).unwrap();

    // The workstation's session has opened nothing from the phone yet, so a
    // copy of it opens the phone's first envelope, however often it is made.
    let untouched = workstation.session.clone();
    let finish_and_check = |signature: Vec<u8>, encoding: SignatureEncoding| {
        let sealed = finish_decision(phone.state.clone(), prepared.prepared.clone(), signature, encoding).unwrap();
        let request: DecisionRequest = serde_json::from_slice(&sealed.request.body).unwrap();
        let plaintext = untouched.clone().open(&request.ciphertext).unwrap();
        let PhoneMessage::Decision { decision } = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(workstation.check(&event, &decision), Ok(()));
        decision.signature.sig
    };

    // The signature as `r || s`. What travels is DER whatever came in.
    let raw = phone.keystore.sign_raw(&prepared.signing_input);
    assert_eq!(raw.len(), 64);
    let signature = Signature::from_slice(&raw).unwrap();
    assert_eq!(finish_and_check(raw, SignatureEncoding::Raw), signature.to_der().as_bytes());

    // A hardware key does not keep `s` in the lower half of its range. Both
    // halves must pass here and on the workstation, in both encodings.
    let flipped = Signature::from_scalars(signature.r(), -signature.s()).unwrap();
    assert_ne!(flipped, signature);
    for one in [signature, flipped] {
        let der = one.to_der().as_bytes().to_vec();
        assert_eq!(finish_and_check(one.to_bytes().to_vec(), SignatureEncoding::Raw), der);
        assert_eq!(finish_and_check(der.clone(), SignatureEncoding::Der), der);
    }
}

#[test]
fn the_state_round_trips_and_only_moves_forward() {
    let (mut workstation, mut phone) = pair();

    // A state read back from storage is the same state: the app stores
    // bytes, nothing else.
    let stored: Vec<u8> = phone.state.to_vec();
    assert_eq!(session_info(stored.clone()).unwrap(), session_info(phone.state.clone()).unwrap());

    // Three envelopes arrive out of order: the third, then the first.
    let envelopes: Vec<Vec<u8>> =
        (0..3).map(|_| workstation.seal_event(&workstation.event(ProtoRiskLevel::Low))).collect();
    let third = open_envelope(stored.clone(), envelopes[2].clone()).unwrap();
    assert!(matches!(third.message, IncomingMessage::Event { .. }));
    let first = open_envelope(third.new_state.clone(), envelopes[0].clone()).unwrap();
    assert!(matches!(first.message, IncomingMessage::Event { .. }));
    assert_eq!(session_info(first.new_state.clone()).unwrap().generation, 2);

    // Opened once, an envelope does not open again from the newer state.
    assert_eq!(open_envelope(first.new_state.clone(), envelopes[0].clone()).err(), Some(LatchError::Replay));
    assert_eq!(open_envelope(first.new_state.clone(), envelopes[2].clone()).err(), Some(LatchError::Replay));
    // The second is still waiting, and opens.
    let second = open_envelope(first.new_state.clone(), envelopes[1].clone()).unwrap();
    assert!(matches!(second.message, IncomingMessage::Event { .. }));

    // An error does not move the session: the state that failed to open a
    // changed envelope opens the real one.
    let next = workstation.seal_paired();
    let mut changed = next.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(open_envelope(second.new_state.clone(), changed).err(), Some(LatchError::AuthenticationFailed));
    assert!(matches!(open_envelope(second.new_state.clone(), next).unwrap().message, IncomingMessage::Paired { .. }));

    // The state that is stored decides what the phone sends next. A state
    // that was not stored after sealing seals the same sequence number
    // again, which is why the rule is: store, then send.
    phone.state = second.new_state;
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    let prepared = phone.prepare(&json, DecisionKind::Deny, options(UserPresence::NotVerified)).unwrap();
    let signature = phone.keystore.sign_der(&prepared.signing_input);
    let finish = |state: &[u8]| {
        finish_decision(state.to_vec(), prepared.prepared.clone(), signature.clone(), SignatureEncoding::Der).unwrap()
    };
    let once = finish(&phone.state);
    let again_from_stale_state = finish(&phone.state);
    let after_storing = finish(&once.new_state);
    assert_eq!(EnvelopeHeader::parse(&once.envelope).unwrap().seq, 0);
    assert_eq!(EnvelopeHeader::parse(&again_from_stale_state.envelope).unwrap().seq, 0);
    assert_eq!(EnvelopeHeader::parse(&after_storing.envelope).unwrap().seq, 1);
    // The workstation takes the first and refuses the one from the stale state.
    let decision = workstation.open_decision(&once.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
    let stale: DecisionRequest = serde_json::from_slice(&again_from_stale_state.request.body).unwrap();
    assert_eq!(workstation.session.open(&stale.ciphertext).err(), Some(latch_crypto::CryptoError::Replay(0)));
    let decision = workstation.open_decision(&after_storing.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
}

#[test]
fn damaged_states_are_refused() {
    let (workstation, phone) = pair();
    let good = phone.state.clone();
    assert!(session_info(good.clone()).is_ok());

    let mut cases: Vec<(&str, Vec<u8>)> = vec![("empty", vec![]), ("text", b"not a state".to_vec())];
    let mut other_version = good.clone();
    other_version[3] = b'2';
    cases.push(("another version", other_version));
    cases.push(("header only", good[..77].to_vec()));
    cases.push(("cut short", good[..good.len() - 10].to_vec()));
    let mut bad_key = good.clone();
    bad_key[12] = 0x05;
    cases.push(("decision key is not a point", bad_key));
    // The session inside is JSON; a session of a version this library does
    // not read is refused, not guessed at.
    let text = String::from_utf8(good[77..].to_vec()).unwrap();
    assert!(text.contains("\"state_version\":1"));
    let mut newer = good[..77].to_vec();
    newer.extend_from_slice(text.replace("\"state_version\":1", "\"state_version\":2").as_bytes());
    cases.push(("session of another version", newer));
    // A workstation's session in a phone's state.
    let mut workstation_side = good[..77].to_vec();
    workstation_side.extend_from_slice(&workstation.session.to_bytes());
    cases.push(("a workstation's session", workstation_side));

    for (name, state) in cases {
        assert_eq!(session_info(state.clone()).err(), Some(LatchError::InvalidState), "{name}");
        assert_eq!(open_envelope(state.clone(), vec![0; 64]).err(), Some(LatchError::InvalidState), "{name}");
        assert_eq!(
            prepare_decision(state.clone(), "{}".into(), DecisionKind::Approve, options(UserPresence::Biometric)).err(),
            Some(LatchError::InvalidState),
            "{name}"
        );
        assert_eq!(
            finish_decision(state, vec![], vec![], SignatureEncoding::Der).err(),
            Some(LatchError::InvalidState),
            "{name}"
        );
    }
}

#[test]
fn messages_this_version_cannot_use_still_move_the_session() {
    let (mut workstation, mut phone) = pair();

    // Authentic, but not a message this version knows.
    let envelope = workstation.session.seal(br#"{"type":"from_a_later_version","x":1}"#).unwrap();
    let opened = open_envelope(phone.state.clone(), envelope.clone()).unwrap();
    assert!(matches!(opened.message, IncomingMessage::Unsupported { .. }));
    assert_eq!(session_info(opened.new_state.clone()).unwrap().generation, 1);
    // The new state is the current one: the envelope is used up.
    assert_eq!(open_envelope(opened.new_state.clone(), envelope).err(), Some(LatchError::Replay));
    phone.state = opened.new_state;

    // An event that names another workstation.
    let mut event = workstation.event(ProtoRiskLevel::Low);
    event.workstation.id = "wks_other".into();
    assert!(matches!(phone.open(&workstation.seal_event(&event)).unwrap(), IncomingMessage::Unsupported { .. }));
    // A pairing confirmation that names another workstation.
    let envelope = workstation
        .seal(&WorkstationMessage::Paired { workstation_id: "wks_other".into(), workstation_label: "Other".into() });
    assert!(matches!(phone.open(&envelope).unwrap(), IncomingMessage::Unsupported { .. }));
    // Identifiers that could not go in a request path.
    let mut event = workstation.event(ProtoRiskLevel::Low);
    event.event_id = "evt/../x".into();
    assert!(matches!(phone.open(&workstation.seal_event(&event)).unwrap(), IncomingMessage::Unsupported { .. }));
    let mut event = workstation.event(ProtoRiskLevel::Low);
    event.diff_summary = Some(DiffSummary {
        external_blob: Some(BlobRef { blob_id: "../x".into(), key: vec![1; 32], ciphertext_sha256: [0; 32], size: 1 }),
        ..Default::default()
    });
    assert!(matches!(phone.open(&workstation.seal_event(&event)).unwrap(), IncomingMessage::Unsupported { .. }));

    // The session is still in step.
    let event = workstation.event(ProtoRiskLevel::Low);
    let (summary, _) = phone.open_event(&workstation.seal_event(&event));
    assert_eq!(summary.event_id, event.event_id);
    assert_eq!(session_info(phone.state.clone()).unwrap().generation, 6);
}

#[test]
fn the_events_response_is_read_and_ordered() {
    let (mut workstation, mut phone) = pair();
    let paired = workstation.seal_paired();
    let event = workstation.event(ProtoRiskLevel::Low);
    let event_envelope = workstation.seal_event(&event);
    // The relay may answer in any order.
    let response = DeviceEventsResponse {
        events: vec![
            QueuedEvent {
                seq: 2,
                event_id: event.event_id.clone(),
                kind: ProtoDeliveryKind::Alert,
                expires_at_unix_ms: event.integrity.expires_at_unix_ms,
                ciphertext: event_envelope.clone(),
            },
            QueuedEvent {
                seq: 1,
                event_id: "evt_paired".into(),
                kind: ProtoDeliveryKind::Background,
                expires_at_unix_ms: 5,
                ciphertext: paired.clone(),
            },
        ],
        resolved: vec!["evt_old".into()],
        paired: true,
    };
    let parsed = parse_events_response(serde_json::to_vec(&response).unwrap()).unwrap();
    assert!(parsed.paired);
    assert_eq!(parsed.resolved, vec!["evt_old".to_owned()]);
    assert_eq!(parsed.envelopes.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(parsed.envelopes[0].kind, DeliveryKind::Background);
    assert_eq!(parsed.envelopes[0].envelope, paired);
    assert_eq!(parsed.envelopes[1].kind, DeliveryKind::Alert);
    assert_eq!(parsed.envelopes[1].event_id, event.event_id);
    assert_eq!(parsed.envelopes[1].expires_at_unix_ms, event.integrity.expires_at_unix_ms);

    // In that order they open.
    assert!(matches!(phone.open(&parsed.envelopes[0].envelope).unwrap(), IncomingMessage::Paired { .. }));
    let (summary, _) = phone.open_event(&parsed.envelopes[1].envelope);
    assert_eq!(summary.event_id, event.event_id);

    // An envelope from a push payload arrives as text.
    assert_eq!(decode_base64url(b64_encode(&event_envelope)).unwrap(), event_envelope);

    // The push token request carries the registration the protocol defines.
    let push = PushRegistration {
        service: PushService::Fcm,
        token: Some("fcm-token".into()),
        live_activity_token: None,
        environment: None,
    };
    let request = push_token_request(phone.device_id.clone(), push).unwrap();
    assert_eq!(request.method, "PUT");
    assert_eq!(request.path, format!("/v1/devices/{}/push-token", phone.device_id));
    let registration: latch_proto::phone::PushRegistration = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(registration.service, ProtoPushService::Fcm);
    assert_eq!(registration.token.as_deref(), Some("fcm-token"));
    assert_eq!(registration.environment, None);
    let none =
        PushRegistration { service: PushService::NoPush, token: None, live_activity_token: None, environment: None };
    let request = push_token_request(phone.device_id.clone(), none).unwrap();
    assert_eq!(request.body, br#"{"service":"none"}"#);
}

#[test]
fn a_blob_is_checked_and_opened() {
    let (mut workstation, mut phone) = pair();
    let diff = b"diff --git a/src/lib.rs b/src/lib.rs\n+fn added() {}\n".repeat(200);
    let sealed = latch_crypto::blob::seal(&diff);
    let mut event = workstation.event(ProtoRiskLevel::Low);
    event.diff_summary = Some(DiffSummary {
        files_changed: 1,
        insertions: 200,
        deletions: 0,
        inline_hunks: None,
        external_blob: Some(BlobRef {
            blob_id: "blob_01TEST".into(),
            key: sealed.key.to_vec(),
            ciphertext_sha256: sealed.ciphertext_sha256,
            size: sealed.ciphertext.len() as u64,
        }),
    });
    let (summary, json) = phone.open_event(&workstation.seal_event(&event));
    let blob = summary.blob.expect("the summary names the blob");
    assert_eq!(blob.blob_id, "blob_01TEST");
    assert_eq!(blob.size, sealed.ciphertext.len() as u64);
    assert_eq!(blob.request, RelayRequest { method: "GET".into(), path: "/v1/blobs/blob_01TEST".into(), body: vec![] });

    assert_eq!(open_blob(json.clone(), sealed.ciphertext.clone()).unwrap(), diff);

    // Other bytes than the event names.
    let mut changed = sealed.ciphertext.clone();
    changed[30] ^= 1;
    assert_eq!(open_blob(json.clone(), changed).err(), Some(LatchError::BlobMismatch));
    assert_eq!(open_blob(json, vec![]).err(), Some(LatchError::BlobMismatch));
    // An event without a blob.
    let plain = event_json(&workstation.event(ProtoRiskLevel::Low));
    assert!(matches!(open_blob(plain, sealed.ciphertext.clone()).err(), Some(LatchError::InvalidArgument(_))));
    // The hash matches but the key in the event is not the blob's key.
    let mut wrong_key = event.clone();
    wrong_key.diff_summary.as_mut().unwrap().external_blob.as_mut().unwrap().key = vec![9; 32];
    assert_eq!(
        open_blob(event_json(&wrong_key), sealed.ciphertext.clone()).err(),
        Some(LatchError::AuthenticationFailed)
    );
    let mut short_key = event.clone();
    short_key.diff_summary.as_mut().unwrap().external_blob.as_mut().unwrap().key = vec![9; 16];
    assert_eq!(open_blob(event_json(&short_key), sealed.ciphertext).err(), Some(LatchError::InvalidKey));
}
