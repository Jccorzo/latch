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
    http_status, parse_timestamp, request_signing_input as proto_request_signing_input, DecisionRequest,
    DeviceEventsResponse, EntryType as ProtoEntryType, ErrorBody, PairCompleteRequest, PhoneMessage,
    PushRegistration as ProtoPushRegistration, QueuedEvent, WorkstationMessage,
};
use latch_proto::relay::{DeliveryKind as ProtoDeliveryKind, ErrorCode};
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
    let timestamp =
        parse_timestamp(header(request, "latch-timestamp")).expect("the relay would refuse this timestamp text");
    assert!(unix_ms().abs_diff(timestamp) < 60_000, "the timestamp is not the current time in milliseconds");
    let signature = b64_decode(header(request, "latch-signature")).unwrap();
    let input = proto_request_signing_input(&request.method, path_and_query, timestamp, device_id, &request.body);
    verify_signature(auth_public, &input, &signature).expect("the relay would refuse this signature");
}

#[test]
fn pair_receive_and_approve() {
    assert_eq!(versions().protocol_version, latch_proto::PROTOCOL_VERSION);
    assert_eq!(versions().schema_version, latch_proto::SCHEMA_VERSION);
    assert_eq!(versions().binding_version, env!("CARGO_PKG_VERSION"));

    // The workstation shows a link.
    let identity = SigningIdentity::generate();
    let offer = offer_from("https://relay.example/base/", &identity);
    let link = offer.link().clone();
    let link_text = link.to_app_url();

    // The phone reads it.
    let info = parse_pairing_link(link_text.clone()).unwrap();
    assert_eq!(info.relay_url, "https://relay.example/base/");
    assert_eq!(info.slot_id, link.slot_id);
    assert_eq!(info.workstation_id, link.workstation_id);
    assert_eq!(info.workstation_label, "Test laptop");
    assert_eq!(info.workstation_identity_key, link.identity_key);
    assert_eq!(info.referrer, None);
    // The web form of the link reads the same.
    assert_eq!(parse_pairing_link(link.to_web_url("https://latch.example")).unwrap(), info);

    // The phone makes its keys and answers.
    let keystore = Keystore::new();
    let keys = create_device_keys().unwrap();
    assert_eq!((keys.auth_key.len(), keys.agreement_key.len()), (32, 32));
    let auth_public = SigningIdentity::from_bytes(&keys.auth_key.clone().try_into().unwrap()).public();
    let agreement_public = AgreementKeypair::from_private(keys.agreement_key.clone().try_into().unwrap()).public;
    let auth_key = keys.auth_key.clone();
    let push = PushRegistration::Apns {
        token: Some("push-token".into()),
        app_id: Some("com.example.app".into()),
        live_activity: Some(LiveActivityTokens {
            start_token: Some("start-token".into()),
            updates: vec![LiveActivityUpdate { activity_id: "act_1".into(), token: "update-token".into() }],
        }),
        environment: Some(PushEnvironment::Sandbox),
    };
    let response = respond_to_pairing(link_text, keys, keystore.public_sec1(), device_info(), Some(push)).unwrap();
    assert_eq!(response.workstation_id, link.workstation_id);
    assert_eq!(response.workstation_label, "Test laptop");
    assert_eq!(response.relay_url, "https://relay.example/base/");
    // The device identifier is the one the auth key gives, and the phone's
    // description and the relay request both carry it.
    assert_eq!(response.device_id, latch_proto::ids::device_id_for_key(&auth_public));
    // There is no code yet, and nothing in the answer that looks like one.
    assert_eq!(response.pending_code.len(), 64);

    // The request for the relay: not signed, the body the protocol defines.
    let request = &response.request;
    assert_eq!(request.method, "POST");
    assert_eq!(request.url, format!("https://relay.example/base/v1/pair/{}/complete", link.slot_id));
    assert_eq!(header(request, "content-type"), "application/json");
    assert_eq!(request.headers.len(), 1, "a pairing request carries no signature");
    let complete: PairCompleteRequest = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(complete.handshake, response.handshake);
    assert_eq!(complete.device.device_id, response.device_id);
    assert_eq!(complete.device.auth_key, auth_public);
    assert_eq!(
        complete.push,
        Some(ProtoPushRegistration::Apns {
            token: Some("push-token".into()),
            app_id: Some("com.example.app".into()),
            live_activity: latch_proto::phone::LiveActivityTokens {
                start_token: Some("start-token".into()),
                updates: vec![latch_proto::phone::LiveActivityUpdate {
                    activity_id: "act_1".into(),
                    token: "update-token".into(),
                }],
            },
            environment: Some(latch_proto::phone::PushEnvironment::Sandbox),
        })
    );

    // The workstation accepts, and learns exactly the phone's public keys.
    // Accepting checks the identifier and both keys, and uses the offer up.
    let accepted = offer.accept(&complete.handshake).unwrap();
    // The workstation's value arrives in the relay's answer to the events
    // request. Anything but that value gives an error and no code.
    let answer = |reveal: Option<Vec<u8>>| {
        let body = serde_json::to_vec(&latch_proto::phone::DeviceEventsResponse {
            events: Vec::new(),
            more: false,
            paired: false,
            pairing_reveal: reveal,
            session_broken: None,
        })
        .unwrap();
        parse_events_response(body).unwrap().pairing_reveal
    };
    assert_eq!(answer(None), None);
    let mut altered = accepted.reveal.to_vec();
    altered[0] ^= 1;
    for wrong in [altered, link.commitment.to_vec(), vec![0; 32], accepted.reveal[..31].to_vec(), Vec::new()] {
        let handed_over = answer(Some(wrong)).unwrap();
        assert_eq!(pairing_code(response.pending_code.clone(), handed_over), Err(LatchError::PairingRevealMismatch));
    }
    for not_pending in [Vec::new(), vec![0; 63], vec![0; 65]] {
        assert_eq!(
            pairing_code(not_pending, accepted.reveal.to_vec()),
            Err(LatchError::InvalidArgument("pending_code"))
        );
    }
    let code = pairing_code(response.pending_code.clone(), answer(Some(accepted.reveal.to_vec())).unwrap()).unwrap();
    assert_eq!(code, accepted.code);
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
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
        workstation_id: link.workstation_id.clone(),
        identity,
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
    assert!(!summary.acknowledge_only);
    assert_eq!(summary.issued_at_unix_ms, event.integrity.issued_at_unix_ms);
    assert_eq!(summary.expires_at_unix_ms, event.integrity.expires_at_unix_ms);
    assert_eq!(summary.blob, None);
    assert!(!summary.redacted);
    assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), event, "the JSON is the whole event");
    assert_eq!(event_summary(json.clone()).unwrap(), summary);

    // The summary says when the event shows a scrubbed form, whether the
    // event or only its action carries the flag, and knows the notice that
    // the agent needs its user.
    let mut scrubbed = event.clone();
    scrubbed.action.as_mut().unwrap().redacted = true;
    assert!(event_summary(serde_json::to_string(&scrubbed).unwrap()).unwrap().redacted);
    let mut scrubbed = event.clone();
    scrubbed.redacted = true;
    assert!(event_summary(serde_json::to_string(&scrubbed).unwrap()).unwrap().redacted);
    let mut notice = event.clone();
    notice.event_type = latch_proto::event::EventType::Attention;
    notice.action = None;
    notice.attention = Some(latch_proto::event::Attention { message: "Waiting for you.".into() });
    let notice = event_summary(serde_json::to_string(&notice).unwrap()).unwrap();
    assert_eq!(notice.event_type, EventType::Attention);
    assert_eq!(notice.accepted_decisions, vec![]);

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
    // No grant comes from a critical action, whatever the event lists.
    assert!(summary.suggested_grants.is_empty());
    assert_eq!(summary.biometric_decisions, vec![DecisionKind::Approve, DecisionKind::EditArgs]);
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::Biometric)).unwrap();

    // The workstation's session has opened nothing from the phone yet, so a
    // copy of it opens the phone's first envelope, however often it is made.
    let untouched = workstation.session.clone();
    let finish_and_check = |signature: Vec<u8>, encoding: SignatureEncoding| {
        let sealed = finish_decision(phone.state.clone(), prepared.prepared.clone(), signature, encoding).unwrap();
        let request: DecisionRequest = serde_json::from_slice(&sealed.request.body).unwrap();
        let plaintext = untouched.clone().open(&request.ciphertext).unwrap();
        let PhoneMessage::Decision { decision } = serde_json::from_slice(&plaintext).unwrap() else {
            panic!("not a decision")
        };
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
    let prepared = phone.prepare(&json, DecisionKind::Deny, options(UserPresence::DeviceUnlocked)).unwrap();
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

/// The guide, "An answer given without a connection": the app stores the
/// prepared decision with its signature, and seals it when it has a
/// connection again, with the state of that moment.
#[test]
fn a_stored_answer_is_sealed_later_with_the_state_of_that_moment() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    let kept = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::DeviceUnlocked)).unwrap();
    let signature = phone.keystore.sign_der(&kept.signing_input);
    let when_answered = phone.state.clone();
    let finish = |state: &[u8], now: u64| {
        let (prepared, signature) = (kept.prepared.clone(), signature.clone());
        finish_decision_at(state.to_vec(), prepared, signature, SignatureEncoding::Der, now)
    };

    // Meanwhile the session moves in both directions.
    let other = workstation.event(ProtoRiskLevel::Low);
    let (_, other_json) = phone.open_event(&workstation.seal_event(&other));
    let denial = phone.prepare(&other_json, DecisionKind::Deny, options(UserPresence::DeviceUnlocked)).unwrap();
    let denial_signature = phone.keystore.sign_der(&denial.signing_input);
    let denied =
        finish_decision(phone.state.clone(), denial.prepared, denial_signature, SignatureEncoding::Der).unwrap();
    phone.state = denied.new_state;
    workstation.open_decision(&denied.request.body);

    // The state from when the user answered would use the denial's number.
    let stale = finish(&when_answered, unix_ms()).unwrap();
    let stale: DecisionRequest = serde_json::from_slice(&stale.request.body).unwrap();
    assert_eq!(workstation.session.open(&stale.ciphertext).err(), Some(latch_crypto::CryptoError::Replay(0)));
    // The state of now does not, and the workstation takes the answer.
    let sealed = finish(&phone.state, unix_ms()).unwrap();
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));

    // Everything is judged again at that moment.
    let too_late = event.integrity.expires_at_unix_ms + 1;
    assert_eq!(finish(&phone.state, too_late).err(), Some(LatchError::EventExpired));
    let (_, paired_again) = pair();
    assert_eq!(finish(&paired_again.state, unix_ms()).err(), Some(LatchError::WrongSession));
}

#[test]
fn damaged_states_are_refused() {
    let (workstation, phone) = pair();
    let good = phone.state.clone();
    assert!(session_info(good.clone()).is_ok());

    let mut cases: Vec<(&str, Vec<u8>)> = vec![("empty", vec![]), ("text", b"not a state".to_vec())];
    assert_eq!(&good[..4], b"LPS2");
    // The layout before this one had no identity key and is not read.
    let mut other_version = good.clone();
    other_version[3] = b'1';
    cases.push(("the layout before", other_version));
    let mut later_version = good.clone();
    later_version[3] = b'3';
    cases.push(("another layout", later_version));
    cases.push(("header only", good[..109].to_vec()));
    cases.push(("cut short", good[..good.len() - 10].to_vec()));
    let mut bad_key = good.clone();
    bad_key[12] = 0x05;
    cases.push(("decision key is not a point", bad_key));
    // The session inside is JSON; a session of a version this library does
    // not read is refused, not guessed at.
    let text = String::from_utf8(good[109..].to_vec()).unwrap();
    assert!(text.contains("\"state_version\":3"));
    for other in [2, 4] {
        let mut state = good[..109].to_vec();
        let changed = text.replace("\"state_version\":3", &format!("\"state_version\":{other}"));
        state.extend_from_slice(changed.as_bytes());
        cases.push(("session of another version", state));
    }
    // A workstation's session in a phone's state.
    let mut workstation_side = good[..109].to_vec();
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

/// The wire name of a case of this library: `BadSignature` is
/// `bad_signature`.
fn snake<T: std::fmt::Debug>(case: T) -> String {
    format!("{case:?}").chars().fold(String::new(), |mut out, c| {
        if c.is_ascii_uppercase() && !out.is_empty() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
        out
    })
}

#[test]
fn the_result_of_a_decision_is_surfaced() {
    use latch_proto::phone::{
        DecisionOutcome as ProtoOutcome, EndedBy as ProtoEndedBy, RefusalReason as ProtoRefusalReason,
    };
    let (mut workstation, mut phone) = pair();
    let result = |outcome, reason, event_over, decided_by| WorkstationMessage::DecisionResult {
        event_id: "evt_1".into(),
        outcome,
        reason,
        event_over,
        decided_by,
        about: None,
    };
    // Every outcome, reason and end of the protocol has a case here, with
    // the same name.
    for outcome in ProtoOutcome::ALL {
        let sent = result(outcome.clone(), None, true, None);
        let IncomingMessage::DecisionResult { outcome: ours, .. } = phone.open(&workstation.seal(&sent)).unwrap()
        else {
            panic!("{outcome:?} was not read as a result");
        };
        assert_eq!(snake(ours), serde_json::to_value(&outcome).unwrap());
    }
    for reason in ProtoRefusalReason::ALL {
        let sent = result(ProtoOutcome::Refused, Some(reason.clone()), false, None);
        let IncomingMessage::DecisionResult { reason: Some(ours), event_over: false, .. } =
            phone.open(&workstation.seal(&sent)).unwrap()
        else {
            panic!("{reason:?} was not read as a refusal");
        };
        assert_eq!(snake(ours), reason.as_wire());
    }
    for ended_by in ProtoEndedBy::ALL {
        let sent = result(ProtoOutcome::Resolved, None, true, Some(ended_by.clone()));
        let IncomingMessage::DecisionResult { decided_by: Some(ours), event_over: true, .. } =
            phone.open(&workstation.seal(&sent)).unwrap()
        else {
            panic!("{ended_by:?} was not read as an end");
        };
        assert_eq!(snake(ours), serde_json::to_value(&ended_by).unwrap());
    }

    // Values of a later version. The phone still learns whether the event
    // is over, which is what it acts on.
    let later = workstation.seal_text(
        br#"{"type":"decision_result","event_id":"evt_1","outcome":"later","reason":"later","event_over":true,"decided_by":"later","more":1}"#,
    );
    assert_eq!(
        phone.open(&later).unwrap(),
        IncomingMessage::DecisionResult {
            event_id: "evt_1".into(),
            outcome: DecisionOutcome::Unknown,
            reason: Some(RefusalReason::Unknown),
            event_over: true,
            decided_by: Some(EndedBy::Unknown),
            about: None,
        }
    );

    // An identifier that could not be an event's is not passed on.
    let odd = WorkstationMessage::DecisionResult {
        event_id: "../x".into(),
        outcome: ProtoOutcome::Refused,
        reason: Some(ProtoRefusalReason::Expired),
        event_over: false,
        decided_by: None,
        about: None,
    };
    assert!(matches!(phone.open(&workstation.seal(&odd)).unwrap(), IncomingMessage::Unsupported { .. }));
}

/// The user answers an event twice before the workstation has read the first
/// answer. Each result says which answer it is about, so the app shows what
/// was carried out and not what was tapped last.
#[test]
fn a_result_names_the_answer_it_is_about() {
    use latch_proto::decision::DecisionRef as ProtoDecisionRef;
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    let mut answer = |kind| {
        let prepared = phone.prepare(&json, kind, options(UserPresence::DeviceUnlocked)).unwrap();
        let sealed = phone.sign_and_finish(&prepared).unwrap();
        (sealed.decision_nonce, workstation.open_decision(&sealed.request.body).decision)
    };
    let (approval, approved) = answer(DecisionKind::Approve);
    let (denial, denied) = answer(DecisionKind::Deny);
    assert_ne!(approval, denial);
    for (decision, kind, nonce, outcome) in [
        (&approved, DecisionKind::Approve, &approval, latch_proto::phone::DecisionOutcome::Accepted),
        (&denied, DecisionKind::Deny, &denial, latch_proto::phone::DecisionOutcome::TooLate),
    ] {
        let result = WorkstationMessage::DecisionResult {
            event_id: event.event_id.clone(),
            outcome,
            reason: None,
            event_over: true,
            decided_by: None,
            about: Some(ProtoDecisionRef::from(decision)),
        };
        let IncomingMessage::DecisionResult { about, .. } = phone.open(&workstation.seal(&result)).unwrap() else {
            panic!("the message is a result")
        };
        assert_eq!(about, Some(DecisionRef { decision: kind, decision_nonce: nonce.clone() }));
    }
}

/// The stop of the session an event came from.
fn stop_of(phone: &Phone, summary: &EventSummary) -> PreparedCommand {
    let session = summary.agent_session.clone().expect("the event names its session");
    prepare_stop(phone.state.clone(), session, UserPresence::DeviceUnlocked).unwrap()
}

#[test]
fn an_agent_is_stopped_long_after_its_event() {
    let (mut workstation, mut phone) = pair();
    let mut event = workstation.event(ProtoRiskLevel::Low);
    // The event is over. A stop does not need one that waits.
    event.integrity.expires_at_unix_ms = 1;
    let (summary, _) = phone.open_event(&workstation.seal_event(&event));
    let prepared = stop_of(&phone, &summary);
    // Preparing moves nothing.
    assert_eq!(session_info(phone.state.clone()).unwrap().generation, 1);

    let signature = phone.keystore.sign_raw(&prepared.signing_input);
    let sealed =
        finish_command(phone.state.clone(), prepared.prepared.clone(), signature, SignatureEncoding::Raw).unwrap();
    assert_eq!(session_info(sealed.new_state.clone()).unwrap().generation, 2);
    phone.state = sealed.new_state;
    assert_eq!(sealed.request.method, "POST");
    assert_eq!(sealed.request.path, format!("/v1/devices/{}/messages", phone.device_id));

    // The relay sees an identifier and a time. The workstation opens it,
    // and its own check takes it.
    let (request, signed) = workstation.open_command(&sealed.request.body);
    assert!(request.message_id.starts_with("msg_"));
    assert_eq!(request.expires_at_unix_ms, sealed.expires_at_unix_ms);
    assert_eq!(request.ciphertext, sealed.envelope);
    assert!(!String::from_utf8_lossy(&sealed.request.body).contains(&sealed.command_id));
    assert_eq!(signed.command.command_id, sealed.command_id);
    assert_eq!((signed.command.harness.as_str(), signed.command.session_id.as_str()), ("claude-code", "session-1"));
    let lifetime = signed.command.expires_at_unix_ms - signed.command.issued_at_unix_ms;
    assert_eq!(lifetime, latch_proto::command::MAX_COMMAND_LIFETIME_MS);
    let (id, key) = (&workstation.device.device_id, &workstation.device.decision_key);
    let checked = latch_crypto::command::check(&signed, &workstation.workstation_id, id, key, unix_ms());
    assert_eq!(checked, Ok(()));

    // Two stops are two commands.
    let again = stop_of(&phone, &summary);
    assert_ne!(again.signing_input, prepared.signing_input);
}

#[test]
fn a_stop_that_does_not_count_is_not_sealed() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (summary, event_json) = phone.open_event(&workstation.seal_event(&event));
    let session = summary.agent_session.clone().unwrap();
    let state = phone.state.clone();
    let prepare = |session: AgentSession, presence| prepare_stop(state.clone(), session, presence).err();
    assert_eq!(prepare(session.clone(), UserPresence::NotVerified), Some(LatchError::PresenceRequired));
    let unnamed = AgentSession { session_id: String::new(), ..session.clone() };
    assert!(matches!(prepare(unnamed, UserPresence::Biometric), Some(LatchError::InvalidArgument(_))));

    let prepared = stop_of(&phone, &summary);
    let signed = phone.keystore.sign_der(&prepared.signing_input);
    let finish = |state: Vec<u8>, prepared: Vec<u8>, signature: Vec<u8>, encoding| {
        finish_command(state, prepared, signature, encoding).err()
    };
    let der = SignatureEncoding::Der;
    // The signature is checked against the key of the pairing, and over the
    // command's own bytes: a signature on a decision is none on a stop.
    let other = Keystore::new().sign_der(&prepared.signing_input);
    assert_eq!(finish(state.clone(), prepared.prepared.clone(), other, der), Some(LatchError::InvalidSignature));
    let options = options(UserPresence::DeviceUnlocked);
    let decision = phone.prepare(&event_json, DecisionKind::Deny, options).unwrap();
    let of_decision = phone.keystore.sign_der(&decision.signing_input);
    assert_eq!(finish(state.clone(), prepared.prepared.clone(), of_decision, der), Some(LatchError::InvalidSignature));
    assert_eq!(
        finish(state.clone(), prepared.prepared.clone(), signed.clone(), SignatureEncoding::Raw),
        Some(LatchError::InvalidSignature)
    );
    // What was prepared as a decision does not finish as a command.
    assert!(matches!(
        finish(state.clone(), decision.prepared, signed.clone(), der),
        Some(LatchError::InvalidArgument(_))
    ));
    // The state of another pairing.
    let (_, stranger) = pair();
    assert_eq!(finish(stranger.state, prepared.prepared.clone(), signed.clone(), der), Some(LatchError::WrongSession));
    // Ten minutes and the allowance for clocks later, it does not count.
    let much_later = unix_ms() + 16 * 60 * 1000;
    let late = finish_command_at(state.clone(), prepared.prepared.clone(), signed.clone(), der, much_later);
    assert_eq!(late.err(), Some(LatchError::CommandExpired));
    assert_eq!(finish(state, prepared.prepared, signed, der), None);

    // An event that names no session offers nothing to stop.
    let mut unnamed = workstation.event(ProtoRiskLevel::Low);
    unnamed.agent = None;
    assert_eq!(phone.open_event(&workstation.seal_event(&unnamed)).0.agent_session, None);
}

#[test]
fn the_result_of_a_stop_is_surfaced() {
    use latch_proto::command::{CommandOutcome as ProtoOutcome, CommandRefusal as ProtoRefusal};
    let (mut workstation, mut phone) = pair();
    let result = |outcome, reason, until_unix_ms| WorkstationMessage::CommandResult {
        command_id: "cmd_1".into(),
        outcome,
        reason,
        until_unix_ms,
    };
    for outcome in ProtoOutcome::ALL {
        let sent = result(outcome.clone(), None, Some(5));
        let IncomingMessage::CommandResult { command_id, outcome: ours, until_unix_ms: Some(5), .. } =
            phone.open(&workstation.seal(&sent)).unwrap()
        else {
            panic!("{outcome:?} was not read as a result");
        };
        assert_eq!(command_id, "cmd_1");
        assert_eq!(snake(ours), serde_json::to_value(&outcome).unwrap());
    }
    for reason in ProtoRefusal::ALL {
        let sent = result(ProtoOutcome::Refused, Some(reason.clone()), None);
        let IncomingMessage::CommandResult { reason: Some(ours), .. } = phone.open(&workstation.seal(&sent)).unwrap()
        else {
            panic!("{reason:?} was not read as a refusal");
        };
        assert_eq!(snake(ours), reason.as_wire());
    }
    let later = workstation
        .seal_text(br#"{"type":"command_result","command_id":"cmd_1","outcome":"later","reason":"later","more":1}"#);
    let expected = IncomingMessage::CommandResult {
        command_id: "cmd_1".into(),
        outcome: CommandOutcome::Unknown,
        reason: Some(CommandRefusal::Unknown),
        until_unix_ms: None,
    };
    assert_eq!(phone.open(&later).unwrap(), expected);
}

#[test]
fn messages_this_version_cannot_use_still_move_the_session() {
    let (mut workstation, mut phone) = pair();

    // Authentic, but not a message this version knows.
    let envelope = workstation.seal_text(br#"{"type":"from_a_later_version","x":1}"#);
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
fn a_compressed_envelope_is_opened_by_the_same_call() {
    let (mut workstation, mut phone) = pair();
    let mut event = workstation.event(ProtoRiskLevel::Low);
    event.action.as_mut().unwrap().command = Some("cargo test --workspace ".repeat(200));
    let message = serde_json::to_vec(&WorkstationMessage::Event { event: Box::new(event.clone()) }).unwrap();

    // The same message twice: once as it is, once compressed. The phone
    // makes no difference between them.
    let plain = workstation.seal_text(&message);
    let compressed = workstation.seal_text_compressed(&message);
    assert!(compressed.len() < plain.len() / 4, "{} against {}", compressed.len(), plain.len());
    let (first, first_json) = phone.open_event(&plain);
    let (second, second_json) = phone.open_event(&compressed);
    assert_eq!(first, second);
    assert_eq!(first_json, second_json);
    assert_eq!(session_info(phone.state.clone()).unwrap().generation, 2);
    // A compressed envelope is used up like any other.
    assert_eq!(phone.open(&compressed).err(), Some(LatchError::Replay));

    // A forged message does not become acceptable by being compressed.
    let mut forger = workstation.session.clone();
    let forged = forger.seal_signed_deflated(&message, &|_| [0u8; 64]).unwrap();
    assert_eq!(phone.open(&forged).err(), Some(LatchError::ForgedMessage));
    assert!(phone.open(&workstation.seal_text_compressed(&message)).is_ok());
}

/// What a push says is read before anything in it is opened, and the event
/// a push leaves out is fetched by its identifier.
#[test]
fn a_push_is_read_and_its_event_fetched() {
    use latch_proto::push::{PushBody as Body, PushKind as Kind, PushSubject};
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let envelope = workstation.seal_event(&event);
    let id = event.event_id.as_str();
    let device = phone.device_id.clone();
    let body = |kind: Kind, about: PushSubject<'_>, envelope: Option<&[u8]>| {
        parse_push_body(Body::new(kind, about, &device, 7, 1_800_000_000_000, envelope).to_json().into_bytes()).unwrap()
    };

    let alert = body(Kind::Alert, PushSubject::Event(id), Some(&envelope));
    assert_eq!(
        alert,
        PushBody {
            kind: PushKind::Alert,
            event_id: Some(id.to_owned()),
            message_id: None,
            device_id: device.clone(),
            seq: 7,
            expires_at_unix_ms: 1_800_000_000_000,
            envelope: Some(envelope.clone()),
        }
    );
    let (summary, _) = phone.open_event(&alert.envelope.unwrap());
    assert_eq!(summary.event_id, event.event_id);
    // The relay's list brings the same envelope again. The session knows it.
    assert_eq!(phone.open(&envelope).err(), Some(LatchError::Replay));

    let clear = body(Kind::Clear, PushSubject::Event(id), None);
    assert_eq!((clear.kind, clear.event_id.as_deref(), clear.envelope), (PushKind::Clear, Some(id), None));
    let message = body(Kind::Background, PushSubject::Message("msg_1"), None);
    assert_eq!(
        (message.kind, message.event_id, message.message_id.as_deref()),
        (PushKind::Background, None, Some("msg_1"))
    );
    let later = body(Kind::Unknown("digest".into()), PushSubject::Event(id), None);
    assert_eq!(later.kind, PushKind::Unknown);

    // Without an envelope, the event is fetched.
    let request = event_request(device.clone(), id.to_owned()).unwrap();
    assert_eq!((request.method.as_str(), request.body.len()), ("GET", 0));
    assert_eq!(request.path, format!("/v1/events/{id}"));
    let queued = QueuedEvent {
        seq: 7,
        entry: ProtoEntryType::Event,
        event_id: id.to_owned(),
        message_id: None,
        kind: ProtoDeliveryKind::Alert,
        expires_at_unix_ms: 1_800_000_000_000,
        ciphertext: envelope.clone(),
    };
    let fetched = parse_event_response(serde_json::to_vec(&queued).unwrap()).unwrap();
    assert_eq!((fetched.seq, fetched.event_id.as_deref(), fetched.kind), (7, Some(id), DeliveryKind::Alert));
    assert_eq!((fetched.entry_type, fetched.envelope), (EntryType::Event, Some(envelope)));
}

/// The key a browser subscribes with comes from the relay, before pairing
/// and unsigned.
#[test]
fn the_relays_web_push_key_is_asked_for_without_signing() {
    let request = web_push_key_request("https://relay.example/base/".into()).unwrap();
    assert_eq!((request.method.as_str(), request.url.as_str()), ("GET", "https://relay.example/base/v1/push/web-key"));
    assert!(request.headers.is_empty() && request.body.is_empty());
    assert!(web_push_key_request("relay.example".into()).is_err());

    let point = [&[4u8][..], &[0x5a; 64]].concat();
    let answer = |key_id: &str, key: &[u8]| {
        serde_json::to_vec(&serde_json::json!({ "key_id": key_id, "public_key": b64_encode(key) })).unwrap()
    };
    let key = parse_web_push_key(answer("wpk_1", &point)).unwrap();
    assert_eq!(key, WebPushKey { key_id: "wpk_1".into(), public_key: point.clone() });
    for (name, body) in [
        ("a short key", answer("wpk_1", &point[..64])),
        ("a compressed key", answer("wpk_1", &[2; 33])),
        ("a name with a slash", answer("wpk/1", &point)),
    ] {
        assert!(matches!(parse_web_push_key(body), Err(LatchError::InvalidArgument(_))), "{name}");
    }
}

#[test]
fn the_events_response_is_read_and_ordered() {
    let (mut workstation, mut phone) = pair();
    let paired = workstation.seal_paired();
    let event = workstation.event(ProtoRiskLevel::Low);
    let event_envelope = workstation.seal_event(&event);
    let result = workstation.seal(&WorkstationMessage::DecisionResult {
        event_id: event.event_id.clone(),
        outcome: latch_proto::phone::DecisionOutcome::Accepted,
        reason: None,
        event_over: true,
        decided_by: Some(latch_proto::phone::EndedBy::ThisDevice),
        about: None,
    });
    let entry = |seq, entry, kind, ciphertext: &[u8]| QueuedEvent {
        seq,
        entry,
        event_id: String::new(),
        message_id: None,
        kind,
        expires_at_unix_ms: 5,
        ciphertext: ciphertext.to_vec(),
    };
    // The relay may answer in any order.
    let response = DeviceEventsResponse {
        events: vec![
            QueuedEvent {
                event_id: event.event_id.clone(),
                expires_at_unix_ms: event.integrity.expires_at_unix_ms,
                ..entry(2, ProtoEntryType::Event, ProtoDeliveryKind::Alert, &event_envelope)
            },
            QueuedEvent {
                message_id: Some("msg_1".into()),
                ..entry(1, ProtoEntryType::Message, ProtoDeliveryKind::Background, &paired)
            },
            QueuedEvent {
                event_id: event.event_id.clone(),
                ..entry(4, ProtoEntryType::Resolved, ProtoDeliveryKind::Background, &result)
            },
            QueuedEvent {
                event_id: "evt_old".into(),
                ..entry(3, ProtoEntryType::Resolved, ProtoDeliveryKind::Background, &[])
            },
            entry(5, ProtoEntryType::Unknown("later".into()), ProtoDeliveryKind::Background, b"later"),
        ],
        more: true,
        pairing_reveal: None,
        paired: true,
        session_broken: None,
    };
    let parsed = parse_events_response(serde_json::to_vec(&response).unwrap()).unwrap();
    assert!(parsed.paired);
    assert!(parsed.more);
    let entries = &parsed.entries;
    assert_eq!(entries.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5]);
    assert_eq!(
        entries.iter().map(|e| e.entry_type).collect::<Vec<_>>(),
        vec![EntryType::Message, EntryType::Event, EntryType::Resolved, EntryType::Resolved, EntryType::Unknown]
    );
    assert_eq!(entries[0].kind, DeliveryKind::Background);
    assert_eq!((entries[0].event_id.as_deref(), entries[0].message_id.as_deref()), (None, Some("msg_1")));
    assert_eq!(entries[0].envelope.as_ref(), Some(&paired));
    assert_eq!(entries[1].kind, DeliveryKind::Alert);
    assert_eq!((entries[1].event_id.as_ref(), entries[1].message_id.as_ref()), (Some(&event.event_id), None));
    assert_eq!(entries[1].expires_at_unix_ms, event.integrity.expires_at_unix_ms);
    // Over, and the workstation did not say how: there is nothing to open.
    assert_eq!((entries[2].event_id.as_deref(), entries[2].envelope.as_ref()), (Some("evt_old"), None));

    // In that order they open.
    let mut open = |at: usize| phone.open(entries[at].envelope.as_ref().unwrap()).unwrap();
    assert!(matches!(open(0), IncomingMessage::Paired { .. }));
    let IncomingMessage::Event { summary, .. } = open(1) else { panic!("the second entry is the event") };
    assert_eq!(summary.event_id, event.event_id);
    assert!(matches!(
        open(3),
        IncomingMessage::DecisionResult { outcome: DecisionOutcome::Accepted, event_over: true, .. }
    ));

    // An envelope from a push payload arrives as text.
    assert_eq!(decode_base64url(b64_encode(&event_envelope)).unwrap(), event_envelope);

    // The push token request carries the registration the protocol defines.
    let push = PushRegistration::Fcm { token: Some("fcm-token".into()), app_id: None };
    let request = push_token_request(phone.device_id.clone(), push).unwrap();
    assert_eq!(request.method, "PUT");
    assert_eq!(request.path, format!("/v1/devices/{}/push-token", phone.device_id));
    assert_eq!(request.body, br#"{"service":"fcm","token":"fcm-token"}"#);
    let registration: ProtoPushRegistration = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(registration, ProtoPushRegistration::Fcm { token: Some("fcm-token".into()), app_id: None });
    let request = push_token_request(phone.device_id.clone(), PushRegistration::NoPush).unwrap();
    assert_eq!(request.body, br#"{"service":"none"}"#);

    // A browser's subscription: the two keys go in as bytes and travel as
    // base64url without padding.
    let (p256dh, auth) = ([&[4u8][..], &[0x5a; 64]].concat(), vec![0xa5u8; 16]);
    let web = |endpoint: &str, p256dh: &[u8], auth: &[u8]| PushRegistration::WebPush {
        endpoint: endpoint.into(),
        p256dh: p256dh.to_vec(),
        auth: auth.to_vec(),
        key_id: "wpk_1".into(),
    };
    let endpoint = "https://push.example.net/wpush/v2/abc";
    let request = push_token_request(phone.device_id.clone(), web(endpoint, &p256dh, &auth)).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "service": "web_push",
            "endpoint": endpoint,
            "p256dh": b64_encode(&p256dh),
            "auth": b64_encode(&auth),
            "key_id": "wpk_1",
        })
    );
    // What the relay would refuse is refused here, by the same check.
    let activities = |count: usize| {
        let update = |n: usize| LiveActivityUpdate { activity_id: format!("act_{n}"), token: "t".into() };
        let live_activity = LiveActivityTokens { start_token: None, updates: (0..count).map(update).collect() };
        PushRegistration::Apns { token: None, app_id: None, live_activity: Some(live_activity), environment: None }
    };
    assert!(push_token_request(phone.device_id.clone(), activities(8)).is_ok());
    let refused = [
        ("nine activities", activities(9)),
        ("an empty token", PushRegistration::Fcm { token: Some(String::new()), app_id: None }),
        ("an odd app_id", PushRegistration::Fcm { token: None, app_id: Some("a b".into()) }),
        ("http", web("http://push.example.net/x", &p256dh, &auth)),
        ("an address", web("https://10.0.0.1/x", &p256dh, &auth)),
        ("a port", web("https://push.example.net:8443/x", &p256dh, &auth)),
        ("this machine", web("https://localhost/x", &p256dh, &auth)),
        ("a short key", web(endpoint, &p256dh[..64], &auth)),
        ("a compressed key", web(endpoint, &[&[2u8][..], &[0x5a; 32]].concat(), &auth)),
        ("a short secret", web(endpoint, &p256dh, &auth[..15])),
        ("a long secret", web(endpoint, &p256dh, &[0xa5; 17])),
    ];
    for (name, registration) in refused {
        assert!(
            matches!(push_token_request(phone.device_id.clone(), registration), Err(LatchError::InvalidArgument(_))),
            "{name}"
        );
    }
}

/// A browser makes its request key so that page code cannot read it. Every
/// call that needs that key's signature has a form that takes the signature
/// from outside, and that form gives what the form with the private key
/// gives.
#[test]
fn a_request_key_that_signs_outside_the_library_is_enough() {
    let identity = SigningIdentity::generate();
    let offer = offer_from("https://relay.example/base/", &identity);
    let link = offer.link().clone();

    // The "browser": holds the request key. The library is given its public
    // half only.
    let browser_key = SigningIdentity::generate();
    let auth_public = browser_key.public().to_vec();
    let agreement = AgreementKeypair::generate();
    let keystore = Keystore::new();
    let device = DeviceInfo { platform: Platform::Web, ..device_info() };
    let (p256dh, auth) = ([&[4u8][..], &[0x11; 64]].concat(), vec![0x22u8; 16]);
    let push = PushRegistration::WebPush {
        endpoint: "https://push.example.net/wpush/v2/abc".into(),
        p256dh: p256dh.clone(),
        auth: auth.clone(),
        key_id: "wpk_1".into(),
    };
    let respond = |auth_public: Vec<u8>, push: Option<PushRegistration>| {
        respond_to_pairing_with_public_auth_key(
            link.to_app_url(),
            agreement.private().to_vec(),
            auth_public,
            keystore.public_sec1(),
            device.clone(),
            push,
        )
    };
    let response = respond(auth_public.clone(), Some(push.clone())).unwrap();
    assert_eq!(response.device_id, latch_proto::ids::device_id_for_key(&browser_key.public()));
    let complete: PairCompleteRequest = serde_json::from_slice(&response.request.body).unwrap();
    assert_eq!(complete.device.auth_key, browser_key.public());
    assert_eq!(
        complete.push,
        Some(ProtoPushRegistration::WebPush {
            endpoint: "https://push.example.net/wpush/v2/abc".into(),
            p256dh,
            auth,
            key_id: "wpk_1".into(),
        })
    );
    let accepted = offer.accept(&complete.handshake).unwrap();
    assert_eq!(accepted.device.platform, DevicePlatform::Web);
    assert_eq!(accepted.device.auth_key, browser_key.public());
    assert_eq!(accepted.device_agreement_key, agreement.public);
    assert_eq!(pairing_code(response.pending_code.clone(), accepted.reveal.to_vec()).unwrap(), accepted.code);

    // Keys and registrations that are refused before anything is built.
    assert_eq!(respond(vec![1; 31], None).err(), Some(LatchError::InvalidKey));
    // The identity point: a key for which any signature verifies.
    let mut weak = vec![0u8; 32];
    weak[0] = 1;
    assert_eq!(respond(weak.clone(), None).err(), Some(LatchError::InvalidKey));
    let bad_push = PushRegistration::WebPush {
        endpoint: "http://push.example.net/x".into(),
        p256dh: vec![4; 65],
        auth: vec![0; 16],
        key_id: "wpk_1".into(),
    };
    assert!(matches!(respond(auth_public.clone(), Some(bad_push)), Err(LatchError::InvalidArgument(_))));

    // A signed request: bytes out, signature in.
    let device_id = response.device_id.clone();
    let relay_url = response.relay_url.clone();
    let request = push_token_request(device_id.clone(), push).unwrap();
    let timestamp = unix_ms();
    let path = format!("/base/v1/devices/{device_id}/push-token");
    let input = request_signing_input(device_id.clone(), relay_url.clone(), request.clone(), timestamp).unwrap();
    assert_eq!(input, proto_request_signing_input("PUT", &path, timestamp, &device_id, &request.body));
    let signature = browser_key.sign(&input).to_vec();
    let finish = |key: &[u8], timestamp: u64, signature: &[u8]| {
        finish_request(key.to_vec(), relay_url.clone(), request.clone(), timestamp, signature.to_vec())
    };
    let signed = finish(&auth_public, timestamp, &signature).unwrap();
    assert_signed(&signed, &path, &auth_public, &device_id);
    assert_eq!(header(&signed, "latch-timestamp"), timestamp.to_string());
    assert_eq!(signed.url, format!("https://relay.example{path}"));
    assert_eq!(signed.body, request.body);
    // The same request as the form that takes the private key builds,
    // apart from the time it reads from the clock.
    let with_key =
        sign_request(browser_key.to_bytes().to_vec(), device_id.clone(), relay_url.clone(), request.clone()).unwrap();
    assert_eq!((&with_key.method, &with_key.url, &with_key.body), (&signed.method, &signed.url, &signed.body));
    assert_eq!(
        with_key.headers.iter().map(|h| &h.name).collect::<Vec<_>>(),
        signed.headers.iter().map(|h| &h.name).collect::<Vec<_>>()
    );

    // A signature that is not this key's over exactly these bytes.
    let bad = Err(LatchError::InvalidSignature);
    assert_eq!(finish(&auth_public, timestamp + 1, &signature), bad, "another time");
    assert_eq!(finish(&auth_public, timestamp, &signature[..63]), bad, "63 bytes");
    assert_eq!(finish(&auth_public, timestamp, &[0u8; 64]), bad, "zeros");
    let mut flipped = signature.clone();
    flipped[10] ^= 1;
    assert_eq!(finish(&auth_public, timestamp, &flipped), bad, "one bit");
    let other = SigningIdentity::generate();
    assert_eq!(finish(&auth_public, timestamp, &other.sign(&input)), bad, "another key");
    assert_eq!(finish(&other.public(), timestamp, &signature), bad, "another public key");
    assert_eq!(finish(&weak, timestamp, &signature), Err(LatchError::InvalidKey));
    assert_eq!(finish(&auth_public[..31], timestamp, &signature), Err(LatchError::InvalidKey));
    let mut other_request = request.clone();
    other_request.body.push(b' ');
    assert_eq!(
        finish_request(auth_public.clone(), relay_url.clone(), other_request, timestamp, signature.clone()),
        bad,
        "another body"
    );
    assert!(matches!(
        request_signing_input("dev/1".into(), relay_url.clone(), request.clone(), timestamp),
        Err(LatchError::InvalidArgument(_))
    ));

    // The "session broken" notice: the same two steps, and the same bytes
    // as the form that takes the private key.
    let now = 1_800_000_000_000u64;
    let stranger = unopenable(&[9u8; 16], 0);
    let input = prepare_session_broken(response.state.clone(), stranger.clone(), None, now).unwrap().expect("a notice");
    let signature = browser_key.sign(&input).to_vec();
    let finish = |key: &[u8], envelope: &[u8], now: u64, signature: &[u8]| {
        finish_session_broken(response.state.clone(), key.to_vec(), envelope.to_vec(), now, signature.to_vec())
    };
    let notice_request = finish(&auth_public, &stranger, now, &signature).unwrap();
    let with_key =
        session_broken_request(response.state.clone(), browser_key.to_bytes().to_vec(), stranger.clone(), None, now)
            .unwrap()
            .unwrap();
    assert_eq!(notice_request, with_key);
    let body: latch_proto::phone::SessionBrokenRequest = serde_json::from_slice(&notice_request.body).unwrap();
    assert_eq!(body.notice.signing_input(), input);
    assert_eq!(verify_signature(&accepted.device.auth_key, &input, &body.notice.signature), Ok(()));

    // The limits are those of the other form.
    assert_eq!(prepare_session_broken(response.state.clone(), stranger.clone(), Some(now), now + 599_999), Ok(None));
    assert!(prepare_session_broken(response.state.clone(), stranger.clone(), Some(now), now + 600_000)
        .unwrap()
        .is_some());
    let mut damaged = stranger.clone();
    damaged[3..19].copy_from_slice(&accepted.session.session_id());
    assert_eq!(prepare_session_broken(response.state.clone(), damaged.clone(), None, now), Ok(None));
    assert!(matches!(finish(&auth_public, &damaged, now, &signature), Err(LatchError::InvalidArgument(_))));
    // A signature for another time, envelope or key does not make a notice.
    assert_eq!(finish(&auth_public, &stranger, now + 1, &signature), Err(LatchError::InvalidSignature));
    assert_eq!(finish(&auth_public, &unopenable(&[8u8; 16], 0), now, &signature), Err(LatchError::InvalidSignature));
    assert_eq!(finish(&auth_public, &stranger, now, &signature[..63]), Err(LatchError::InvalidSignature));
    assert!(matches!(finish(&other.public(), &stranger, now, &signature), Err(LatchError::InvalidArgument(_))));
    assert_eq!(finish(&weak, &stranger, now, &signature), Err(LatchError::InvalidKey));
    assert_eq!(
        finish_session_broken(vec![1, 2, 3], auth_public.clone(), stranger.clone(), now, signature.clone()),
        Err(LatchError::InvalidState)
    );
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
        paths: vec!["src/big.rs".into()],
        inline_hunks: None,
        external_blob: Some(BlobRef {
            blob_id: "blob_01TEST".into(),
            key: sealed.key().to_vec(),
            ciphertext_sha256: sealed.ciphertext_sha256,
            size: sealed.ciphertext.len() as u64,
        }),
        hidden_by_repository_rules: 0,
        nested_repositories: Vec::new(),
        patch_omitted: false,
        secrets_hidden: 0,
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
    assert_eq!(open_blob(event_json(&short_key), sealed.into_ciphertext()).err(), Some(LatchError::InvalidKey));
}

#[test]
fn an_event_that_cannot_be_held_back_is_only_acknowledged() {
    let (mut workstation, mut phone) = pair();
    let mut notice = workstation.event(ProtoRiskLevel::Medium);
    notice.capabilities.can_block = false;
    let (summary, json) = phone.open_event(&workstation.seal_event(&notice));
    assert!(summary.acknowledge_only);
    assert_eq!(summary.accepted_decisions, vec![DecisionKind::Approve]);
    assert_eq!(summary.biometric_decisions, vec![]);
    assert_eq!(event_summary(json.clone()).unwrap(), summary);

    // Nothing but the acknowledgement is prepared.
    for kind in [DecisionKind::Deny, DecisionKind::Steer, DecisionKind::EditArgs, DecisionKind::ApprovePattern] {
        assert_eq!(
            phone.prepare(&json, kind, options_for(kind, UserPresence::Biometric)).err(),
            Some(LatchError::DecisionNotAccepted),
            "{kind:?}"
        );
    }
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::DeviceUnlocked)).unwrap();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&notice, &decision), Ok(()));

    // Acknowledging lets nothing run, so it needs no biometric check
    // whatever the risk, on the phone as on the workstation.
    let mut risky = workstation.event(ProtoRiskLevel::Critical);
    risky.capabilities.can_block = false;
    let (summary, json) = phone.open_event(&workstation.seal_event(&risky));
    assert!(summary.acknowledge_only);
    assert_eq!(summary.biometric_decisions, vec![]);
    // Like every decision, it is not taken from a locked device.
    assert_eq!(
        phone.prepare(&json, DecisionKind::Approve, options(UserPresence::NotVerified)).err(),
        Some(LatchError::PresenceRequired)
    );
    let prepared = phone.prepare(&json, DecisionKind::Approve, options(UserPresence::DeviceUnlocked)).unwrap();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&risky, &decision), Ok(()));

    // Only an approval request can be a notice.
    let mut review = workstation.event(ProtoRiskLevel::Low);
    review.event_type = latch_proto::event::EventType::DiffReview;
    review.capabilities.can_block = false;
    let (summary, _) = phone.open_event(&workstation.seal_event(&review));
    assert!(!summary.acknowledge_only);
    assert_eq!(
        summary.accepted_decisions,
        vec![DecisionKind::Approve, DecisionKind::RequestChanges, DecisionKind::Revert]
    );
}

#[test]
fn a_refused_answer_is_read_into_a_code() {
    use RelayErrorCode::*;
    use SealedEnvelopeRule::{SendAgain, TakeBack};
    // A failure does not say whether the relay took the request.
    let open = |code| matches!(code, Internal | Unrecognized);

    // Every code of the protocol, as the relay writes it, with the rule of
    // `03-envelope.md` for an envelope sealed for the refused request: five
    // codes mean the envelope is dead, `rate_limited` means later, and the
    // specification names no rule for the other three.
    let table = [
        (ErrorCode::BadRequest, BadRequest, TakeBack),
        (ErrorCode::Unauthorized, Unauthorized, SendAgain),
        (ErrorCode::UnsupportedVersion, UnsupportedVersion, SendAgain),
        (ErrorCode::NotFound, NotFound, TakeBack),
        (ErrorCode::Expired, Expired, TakeBack),
        (ErrorCode::QuotaExceeded, QuotaExceeded, TakeBack),
        (ErrorCode::RateLimited, RateLimited, SendAgain),
        (ErrorCode::TooLarge, TooLarge, TakeBack),
        (ErrorCode::Internal, Internal, SendAgain),
    ];
    assert_eq!(table.clone().map(|row| row.0), ErrorCode::ALL, "the table has every code");
    for (proto, code, rule) in table {
        let body = serde_json::to_vec(&ErrorBody { code: proto.clone(), message: "for the log".into() }).unwrap();
        let refusal = parse_error_response(http_status(&proto), body.clone(), false).unwrap();
        assert_eq!(
            refusal,
            RelayRefusal {
                code,
                message: Some("for the log".into()),
                sealed_envelope: rule,
                may_have_arrived: open(code)
            },
            "{proto:?}"
        );
        // The body decides, whatever the status says.
        assert_eq!(parse_error_response(200, body.clone(), false).unwrap(), refusal, "{proto:?}");
        assert_eq!(parse_error_response(503, body, false).unwrap(), refusal, "{proto:?}");
    }

    // The specification's own example.
    let refusal = parse_error_response(404, protocol_file("examples/phone/error.json"), false).unwrap();
    assert_eq!(refusal.code, NotFound);
    assert_eq!(refusal.message.as_deref(), Some("no pending event with this id for this device"));

    // No body this library reads, as from a proxy: the status decides.
    for body in [&b""[..], b"<html>Bad gateway</html>", b"{}", br#"{"code":"teapot","message":"x"}"#, b"null"] {
        for (status, code, rule) in [
            (400, BadRequest, TakeBack),
            (401, Unauthorized, SendAgain),
            (403, Unauthorized, SendAgain),
            (404, NotFound, TakeBack),
            (410, Expired, TakeBack),
            (413, TooLarge, TakeBack),
            (429, RateLimited, SendAgain),
            (500, Internal, SendAgain),
            (502, Internal, SendAgain),
            // Not answers of the protocol: a redirect, a success the request
            // does not expect, a status with no code.
            (302, Unrecognized, SendAgain),
            (200, Unrecognized, SendAgain),
            (409, Unrecognized, SendAgain),
        ] {
            assert_eq!(
                parse_error_response(status, body.to_vec(), false).unwrap(),
                RelayRefusal { code, message: None, sealed_envelope: rule, may_have_arrived: open(code) },
                "{status} {:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    // A long text from the relay is cut, on a character boundary.
    let long = ErrorBody { code: ErrorCode::Internal, message: "\u{e9}".repeat(5_000) };
    let refusal = parse_error_response(500, serde_json::to_vec(&long).unwrap(), false).unwrap();
    assert_eq!(refusal.message, Some("\u{e9}".repeat(256)));
}

/// `03-envelope.md`, "When to commit": the number of an envelope is free
/// again only when every try to send it was refused.
#[test]
fn a_seal_is_not_taken_back_once_a_try_may_have_arrived() {
    use SealedEnvelopeRule::{GiveUp, SendAgain, TakeBack};
    let answer = |status, earlier| {
        let refusal = parse_error_response(status, Vec::new(), earlier).unwrap();
        (refusal.sealed_envelope, refusal.may_have_arrived)
    };
    for status in [400, 404, 410, 413] {
        assert_eq!(answer(status, false), (TakeBack, false), "{status}");
        assert_eq!(answer(status, true), (GiveUp, true), "{status}");
    }
    // "Later" and a wrong clock are refusals of this try, and say nothing
    // about an earlier one.
    for status in [401, 429] {
        assert_eq!(answer(status, false), (SendAgain, false), "{status}");
        assert_eq!(answer(status, true), (SendAgain, true), "{status}");
    }
    // After a failure the next try cannot be sure.
    for status in [500, 503, 302] {
        assert_eq!(answer(status, false), (SendAgain, true), "{status}");
    }
}

/// The rule of the guide for a decision the relay definitely refused: put the
/// state from before the seal back, but only if nothing happened since.
#[test]
fn a_seal_is_taken_back_only_when_nothing_was_opened_since() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    let prepared = phone.prepare(&json, DecisionKind::Deny, options(UserPresence::DeviceUnlocked)).unwrap();

    // Sealed, stored, sent, and refused for good by the relay.
    let before = phone.state.clone();
    let dead = phone.sign_and_finish(&prepared).unwrap();
    assert_eq!(EnvelopeHeader::parse(&dead.envelope).unwrap().seq, 0);
    // The stored state is still the one of that seal: go back.
    assert_eq!(phone.state, dead.new_state);
    phone.state = before.clone();
    // The number was not used up: the next decision has it, and the
    // workstation, which never saw the dead envelope, takes it.
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    assert_eq!(EnvelopeHeader::parse(&sealed.envelope).unwrap().seq, 0);
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));

    // Why the condition: going back after an envelope was opened would undo
    // that opening as well, and the same envelope would open a second time.
    let before = phone.state.clone();
    let dead = phone.sign_and_finish(&prepared).unwrap();
    let arrived = workstation.seal_paired();
    assert!(phone.open(&arrived).is_ok());
    assert_ne!(phone.state, dead.new_state, "the stored state moved on: the seal must not be taken back");
    assert_eq!(open_envelope(phone.state.clone(), arrived.clone()).err(), Some(LatchError::Replay));
    assert!(open_envelope(before, arrived).is_ok(), "the earlier state has forgotten that the envelope was opened");
    // Keeping the current state costs one sequence number and nothing else.
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    assert_eq!(EnvelopeHeader::parse(&sealed.envelope).unwrap().seq, 2);
    assert!(workstation.session.open(&sealed.envelope).is_ok());
}

/// The links and identifiers the specification lists, read through the
/// binding.
#[test]
fn the_specifications_vectors_are_read_the_same_way() {
    let vectors: serde_json::Value = serde_json::from_slice(&protocol_file("vectors/pairing.json")).unwrap();
    let accepted = vectors["link_acceptances"].as_array().unwrap();
    let refused = vectors["link_rejections"].as_array().unwrap();
    assert!(accepted.len() >= 10 && refused.len() >= 40, "{} and {}", accepted.len(), refused.len());
    for vector in accepted {
        let name = vector["name"].as_str().unwrap();
        let parsed = &vector["parsed"];
        let info = parse_pairing_link(vector["url"].as_str().unwrap().to_owned())
            .unwrap_or_else(|e| panic!("{name} was refused: {e}"));
        assert_eq!(info.relay_url, parsed["relay"].as_str().unwrap(), "{name}");
        assert_eq!(info.slot_id, parsed["slot_id"].as_str().unwrap(), "{name}");
        assert_eq!(info.workstation_id, parsed["workstation_id"].as_str().unwrap(), "{name}");
        assert_eq!(info.workstation_label, parsed["workstation_label"].as_str().unwrap(), "{name}");
        assert_eq!(hex::encode(&info.workstation_identity_key), parsed["identity_key_hex"].as_str().unwrap());
        assert_eq!(info.referrer.as_deref(), parsed["referrer"].as_str(), "{name}");
        // A link that reads is one the phone can answer, with a request on
        // the relay the link names.
        let keys = create_device_keys().unwrap();
        let response = respond_to_pairing(
            vector["url"].as_str().unwrap().to_owned(),
            keys,
            Keystore::new().public_sec1(),
            device_info(),
            None,
        )
        .unwrap_or_else(|e| panic!("{name} could not be answered: {e}"));
        let base = info.relay_url.trim_end_matches('/');
        assert_eq!(response.request.url, format!("{base}/v1/pair/{}/complete", info.slot_id), "{name}");
    }
    for vector in refused {
        let name = vector["name"].as_str().unwrap();
        let url = vector["url"].as_str().unwrap().to_owned();
        assert_eq!(parse_pairing_link(url.clone()).err(), Some(LatchError::InvalidPairingLink), "{name}");
        let keys = create_device_keys().unwrap();
        assert_eq!(
            respond_to_pairing(url, keys, Keystore::new().public_sec1(), device_info(), None).err(),
            Some(LatchError::InvalidPairingLink),
            "{name}"
        );
    }

    // Identifiers: what may be one segment of a request path.
    let vectors: serde_json::Value = serde_json::from_slice(&protocol_file("vectors/identifiers.json")).unwrap();
    let texts = |list: &str| -> Vec<String> {
        vectors[list].as_array().unwrap().iter().map(|v| v["text"].as_str().unwrap().to_owned()).collect()
    };
    let (accepted, refused) = (texts("accepted"), texts("refused"));
    assert!(accepted.len() >= 7 && refused.len() >= 17);
    let none = || PushRegistration::NoPush;
    for id in accepted {
        assert_eq!(events_request(id.clone(), 7).unwrap().path, format!("/v1/devices/{id}/events?after=7"));
        assert!(push_token_request(id.clone(), none()).is_ok(), "{id:?}");
    }
    for id in refused {
        assert!(matches!(events_request(id.clone(), 0), Err(LatchError::InvalidArgument(_))), "{id:?}");
        assert!(matches!(push_token_request(id.clone(), none()), Err(LatchError::InvalidArgument(_))), "{id:?}");
        let request = events_request("dev_1".into(), 0).unwrap();
        assert!(
            matches!(sign_request(vec![1; 32], id.clone(), RELAY.into(), request), Err(LatchError::InvalidArgument(_))),
            "{id:?}"
        );
    }

    // Device identifiers: the one a key gives, and nothing else, signs.
    let key = |case: &serde_json::Value| hex::decode(case["auth_key_hex"].as_str().unwrap()).unwrap();
    for case in vectors["device_ids"].as_array().unwrap() {
        let id = case["device_id"].as_str().unwrap();
        let public: [u8; 32] = key(case).try_into().unwrap();
        assert_eq!(latch_proto::ids::device_id_for_key(&public), id);
    }
    let own = latch_proto::ids::device_id_for_key(&SigningIdentity::from_bytes(&[1; 32]).public());
    let request = events_request(own.clone(), 0).unwrap();
    assert!(sign_request(vec![1; 32], own, RELAY.into(), request.clone()).is_ok());
    for case in vectors["device_id_mismatches"].as_array().unwrap() {
        let id = case["device_id"].as_str().unwrap().to_owned();
        assert!(
            matches!(
                sign_request(vec![1; 32], id.clone(), RELAY.into(), request.clone()),
                Err(LatchError::InvalidArgument(_))
            ),
            "{id:?}"
        );
    }
}

#[test]
fn the_longest_grant_is_the_protocols() {
    assert_eq!(max_grant_ttl_seconds(), latch_proto::decision::MAX_GRANT_TTL_SECONDS);
    assert_eq!(max_grant_ttl_seconds(), 8 * 60 * 60);
}

/// An envelope of this pairing's direction that names `session_id` and the
/// sequence number `seq`. Its ciphertext is noise: the checks that matter
/// here come before any key is used.
fn unopenable(session_id: &[u8], seq: u64) -> Vec<u8> {
    let mut envelope = vec![2u8, 1, 0];
    envelope.extend_from_slice(session_id);
    envelope.extend_from_slice(&0u32.to_be_bytes());
    envelope.extend_from_slice(&seq.to_be_bytes());
    envelope.extend_from_slice(&[7u8; 24 + 512 + 16]);
    envelope
}

#[test]
fn the_state_says_which_session_and_which_workstation_key() {
    let (workstation, phone) = pair();
    let info = session_info(phone.state.clone()).unwrap();
    assert_eq!(info.session_id, workstation.session.session_id().to_vec());
    assert_eq!(info.session_id.len(), 16);
    assert_eq!(info.workstation_identity_key, workstation.identity.public().to_vec());
}

#[test]
fn a_notice_counts_only_when_this_pairings_workstation_signed_it_for_this_session() {
    use latch_crypto::notice::sign_session_broken;
    use latch_crypto::session::Role;
    let (workstation, phone) = pair();
    let id = workstation.session.session_id();
    let device = phone.device_id.as_str();
    let wks = workstation.workstation_id.as_str();
    let json = |n: &latch_proto::notice::SessionBrokenNotice| serde_json::to_vec(n).unwrap();
    let good = sign_session_broken(&workstation.identity, Role::Workstation, wks, device, id, 1_800_000_000_000);

    // It arrives in the relay's answer, and is read from there.
    let response = DeviceEventsResponse {
        events: vec![],
        more: false,
        paired: true,
        pairing_reveal: None,
        session_broken: Some(good.clone()),
    };
    let parsed = parse_events_response(serde_json::to_vec(&response).unwrap()).unwrap();
    let carried = parsed.session_broken.expect("the notice is passed on");
    assert_eq!(
        check_session_broken(phone.state.clone(), carried),
        Ok(SessionBroken {
            workstation_id: wks.to_owned(),
            device_id: device.to_owned(),
            sent_at_unix_ms: 1_800_000_000_000
        })
    );

    // Everything else is ignored, with one answer whatever was wrong.
    let stranger = SigningIdentity::generate();
    let mut other_session = id;
    other_session[15] ^= 1;
    let phone_key = SigningIdentity::from_bytes(&phone.keys_auth.clone().try_into().unwrap());
    let mut altered_time = good.clone();
    altered_time.sent_at_unix_ms += 1;
    let mut cut_signature = good.clone();
    cut_signature.signature.pop();
    let ignored = [
        ("another signer", json(&sign_session_broken(&stranger, Role::Workstation, wks, device, id, 1))),
        (
            "another session",
            json(&sign_session_broken(&workstation.identity, Role::Workstation, wks, device, other_session, 1)),
        ),
        (
            "another workstation",
            json(&sign_session_broken(&workstation.identity, Role::Workstation, "wks_other", device, id, 1)),
        ),
        (
            "another device",
            json(&sign_session_broken(&workstation.identity, Role::Workstation, wks, "dev_other", id, 1)),
        ),
        (
            "said to be from the phone",
            json(&sign_session_broken(&workstation.identity, Role::Phone, wks, device, id, 1)),
        ),
        ("the phone's own notice", json(&sign_session_broken(&phone_key, Role::Phone, wks, device, id, 1))),
        ("a changed time", json(&altered_time)),
        ("a short signature", json(&cut_signature)),
        ("not a notice", b"{}".to_vec()),
        ("not JSON", b"session broken".to_vec()),
        ("empty", vec![]),
    ];
    for (name, notice) in ignored {
        assert_eq!(check_session_broken(phone.state.clone(), notice), Err(LatchError::NoticeIgnored), "{name}");
    }
    // A state that cannot be read is its own error: the app has a bug or a
    // damaged store, and that is not the same as a notice to ignore.
    assert_eq!(check_session_broken(vec![1, 2, 3], json(&good)), Err(LatchError::InvalidState));
}

#[test]
fn an_envelope_the_phone_cannot_use_gives_one_signed_request() {
    let (mut workstation, mut phone) = pair();
    let id = workstation.session.session_id();
    let now = 1_800_000_000_000u64;
    let ask = |phone: &Phone, envelope: &[u8], last: Option<u64>, now: u64| {
        session_broken_request(phone.state.clone(), phone.keys_auth.clone(), envelope.to_vec(), last, now)
    };

    // Envelopes that say nothing about the session: nothing to send.
    let good = workstation.seal_paired();
    assert_eq!(ask(&phone, &good, None, now), Ok(None), "an envelope that opens");
    let mut damaged = workstation.seal_paired();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(open_envelope(phone.state.clone(), damaged.clone()).err(), Some(LatchError::AuthenticationFailed));
    assert_eq!(ask(&phone, &damaged, None, now), Ok(None), "a damaged envelope");
    assert_eq!(ask(&phone, &[2, 1], None, now), Ok(None), "too short to read");
    let mut own_direction = unopenable(&id, 0);
    own_direction[2] = 1;
    assert_eq!(ask(&phone, &own_direction, None, now), Ok(None), "the phone's own direction");
    phone.open(&good).unwrap();
    assert_eq!(open_envelope(phone.state.clone(), good.clone()).err(), Some(LatchError::Replay));
    assert_eq!(ask(&phone, &good, None, now), Ok(None), "a replay");

    // The two that do.
    let other = [9u8; 16];
    let cases = [
        ("another session", unopenable(&other, 0), LatchError::UnknownSession, other),
        ("far ahead", unopenable(&id, 1_000_000), LatchError::TooFarAhead, id),
    ];
    for (name, envelope, error, named) in cases {
        assert_eq!(open_envelope(phone.state.clone(), envelope.clone()).err(), Some(error), "{name}");
        let request = ask(&phone, &envelope, None, now).unwrap().expect(name);
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, format!("/v1/devices/{}/session-broken", phone.device_id));
        let body: latch_proto::phone::SessionBrokenRequest = serde_json::from_slice(&request.body).unwrap();
        let notice = body.notice;
        assert_eq!(notice.session_id, named, "{name}: the notice names the session of the envelope");
        assert_eq!(notice.sender, latch_proto::notice::NoticeSender::Phone);
        assert_eq!(notice.sent_at_unix_ms, now);
        assert_eq!(
            (notice.workstation_id.as_str(), notice.device_id.as_str()),
            (workstation.workstation_id.as_str(), phone.device_id.as_str())
        );
        // The workstation verifies it with the request key from pairing.
        assert_eq!(verify_signature(&workstation.device.auth_key, &notice.signing_input(), &notice.signature), Ok(()));
        // The request is signed like any other.
        let signed =
            sign_request(phone.keys_auth.clone(), phone.device_id.clone(), phone.relay_url.clone(), request).unwrap();
        assert_signed(
            &signed,
            &format!("/v1/devices/{}/session-broken", phone.device_id),
            &workstation.device.auth_key,
            &phone.device_id,
        );

        // Not again within ten minutes; again after; and a clock that went
        // back does not silence the phone for ever.
        assert_eq!(ask(&phone, &envelope, Some(now), now + 599_999), Ok(None), "{name}");
        assert!(ask(&phone, &envelope, Some(now), now + 600_000).unwrap().is_some(), "{name}");
        assert!(ask(&phone, &envelope, Some(now + 5), now).unwrap().is_some(), "{name}");
    }

    // The state did not move, whatever was asked.
    let before = phone.state.clone();
    ask(&phone, &unopenable(&other, 0), None, now).unwrap();
    assert_eq!(phone.state, before);

    // Keys of another pairing are refused, and so is a damaged state.
    let stranger = create_device_keys().unwrap();
    assert!(matches!(
        session_broken_request(phone.state.clone(), stranger.auth_key, unopenable(&other, 0), None, now),
        Err(LatchError::InvalidArgument(_))
    ));
    assert_eq!(
        session_broken_request(vec![], phone.keys_auth.clone(), unopenable(&other, 0), None, now),
        Err(LatchError::InvalidState)
    );
    assert_eq!(
        session_broken_request(phone.state.clone(), vec![1; 31], unopenable(&other, 0), None, now),
        Err(LatchError::InvalidKey)
    );
}

#[test]
fn edited_arguments_are_carried_and_signed_as_the_text_the_app_gave() {
    let (mut workstation, mut phone) = pair();
    let event = workstation.event(ProtoRiskLevel::Low);
    let (_, json) = phone.open_event(&workstation.seal_event(&event));
    // The event the app is handed carries the arguments as a string that
    // holds JSON text.
    let shown: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(shown["action"]["args"], serde_json::json!(r#"{"timeout":60}"#));

    // Written the way an app's own JSON code might write it.
    let text =
        "{ \"timeout\": 1.2e2, \"big\": 18446744073709551616, \"one\": 1.0, \"z\": -0, \"b\": \"caf\u{e9} \\u00e9\" }";
    let edit = DecisionOptions { edited_args_json: Some(text.into()), ..options(UserPresence::DeviceUnlocked) };
    let prepared = phone.prepare(&json, DecisionKind::EditArgs, edit).unwrap();
    // The bytes to sign hold the text, byte for byte.
    let position = prepared.signing_input.windows(text.len()).position(|window| window == text.as_bytes());
    assert!(position.is_some(), "the signing input does not hold the text as given");
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(decision.decision.edited_args.as_ref().unwrap().as_str(), text);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
    // Written again by a JSON library, it is no longer what was signed.
    let mut rewritten = decision.clone();
    let value = decision.decision.edited_args.as_ref().unwrap().to_value();
    rewritten.decision.edited_args = Some(latch_proto::json_text::JsonText::from_value(&value).unwrap());
    assert_eq!(workstation.check(&event, &rewritten), Err(latch_crypto::decision::DecisionError::BadSignature));
}

#[test]
fn line_comments_are_offered_built_and_checked() {
    let (mut workstation, mut phone) = pair();
    let mut event = workstation.event(ProtoRiskLevel::Low);
    event.diff_summary = Some(DiffSummary {
        files_changed: 3,
        // The second cannot be shown on one line and is not offered.
        paths: vec!["src/a.rs".into(), "src/odd\nname.rs".into(), "docs/caf\u{e9}.md".into()],
        ..DiffSummary::default()
    });
    let (summary, json) = phone.open_event(&workstation.seal_event(&event));
    assert_eq!(summary.comment_paths, ["src/a.rs", "docs/caf\u{e9}.md"]);
    assert_eq!(summary.comment_decisions, [DecisionKind::Steer]);
    let limits = comment_limits();
    assert_eq!((limits.max_comments, limits.max_text_bytes, limits.max_total_text_bytes), (32, 2048, 8192));

    let comment = |path: &str, side: DiffSide, line: u32, text: &str| LineComment {
        path: path.into(),
        side,
        line,
        text: text.into(),
    };
    let steer = |comments: Vec<LineComment>| DecisionOptions {
        steer_text: Some("Two things.".into()),
        comments,
        ..options(UserPresence::DeviceUnlocked)
    };
    // What the workstation would refuse is refused before anything is
    // signed.
    let refused = [
        vec![comment("src/b.rs", DiffSide::New, 1, "text")],
        vec![comment("src/odd\nname.rs", DiffSide::New, 1, "text")],
        vec![comment("SRC/a.rs", DiffSide::New, 1, "text")],
        vec![comment("src/a.rs", DiffSide::New, 0, "text")],
        vec![comment("src/a.rs", DiffSide::New, 1, " ")],
        vec![comment("src/a.rs", DiffSide::New, 1, "a\u{1b}[2Jb")],
        vec![comment("src/a.rs", DiffSide::New, 1, &"x".repeat(limits.max_text_bytes as usize + 1))],
        (0..=limits.max_comments).map(|n| comment("src/a.rs", DiffSide::New, n + 1, "x")).collect(),
        vec![comment("src/a.rs", DiffSide::New, 1, "fine"), comment("src/b.rs", DiffSide::New, 1, "text")],
    ];
    for (index, comments) in refused.into_iter().enumerate() {
        let result = phone.prepare(&json, DecisionKind::Steer, steer(comments));
        assert_eq!(result.err(), Some(LatchError::InvalidComments), "{index}");
    }
    let on_approve = DecisionOptions {
        comments: vec![comment("src/a.rs", DiffSide::New, 1, "text")],
        ..options(UserPresence::DeviceUnlocked)
    };
    assert_eq!(
        phone.prepare(&json, DecisionKind::Approve, on_approve).err(),
        Some(LatchError::DecisionUnexpectedField)
    );
    // Comments do not stand in for the text.
    let no_text = DecisionOptions {
        comments: vec![comment("src/a.rs", DiffSide::New, 1, "text")],
        ..options(UserPresence::DeviceUnlocked)
    };
    assert_eq!(phone.prepare(&json, DecisionKind::Steer, no_text).err(), Some(LatchError::DecisionIncomplete));

    // Two comments, signed and sealed, are what the workstation reads.
    let comments = vec![
        comment("src/a.rs", DiffSide::New, 12, "Use the pool here."),
        comment("docs/caf\u{e9}.md", DiffSide::Old, 3, "Keep this line."),
    ];
    let prepared = phone.prepare(&json, DecisionKind::Steer, steer(comments)).unwrap();
    let sealed = phone.sign_and_finish(&prepared).unwrap();
    let decision = workstation.open_decision(&sealed.request.body);
    assert_eq!(workstation.check(&event, &decision), Ok(()));
    let read = &decision.decision.comments;
    assert_eq!(read.len(), 2);
    assert_eq!((read[0].path.as_str(), read[0].line, read[0].text.as_str()), ("src/a.rs", 12, "Use the pool here."));
    assert_eq!(read[1].side, latch_proto::decision::DiffSide::Old);
    assert_eq!(
        latch_proto::decision::agent_text("Two things.", read),
        "Two things.\n\nComments on lines of the diff (\"old\" is the file before the change, \"new\" is the file \
         after it):\n\nsrc/a.rs:12 (new)\n    Use the pool here.\n\ndocs/caf\u{e9}.md:3 (old)\n    Keep this line."
    );
    // A prepared decision whose comments were changed before `finish` is
    // not what was signed.
    let mut value: serde_json::Value = serde_json::from_slice(&prepared.prepared).unwrap();
    value["decision"]["comments"][0]["text"] = "Remove the pool.".into();
    let signature = phone.keystore.sign_der(&prepared.signing_input);
    let changed =
        finish_decision(phone.state.clone(), serde_json::to_vec(&value).unwrap(), signature, SignatureEncoding::Der);
    assert_eq!(changed.err(), Some(LatchError::InvalidSignature));
}
