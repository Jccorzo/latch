//! The requests this library builds, sent to the reference relay.
//!
//! The relay is `latch-dev-relay`, started in this process on a free port of
//! the loopback address. The workstation is the one of the conformance
//! suite: it talks to the relay over its WebSocket. The phone is this
//! library: every request it sends was built and signed by the exported
//! functions, and every answer is read by them.
//!
//! This is what checks the request builders against
//! `docs/protocol/05-phone-api.md`: the paths, the signing, the bodies, the
//! success answers and the error body.

mod common;

use std::time::Duration;

use common::*;
use latch_conformance::actors::{PairedDevice, Workstation};
use latch_conformance::net::{HttpResponse, Net, Url};
use latch_crypto::keys::SigningIdentity;
use latch_crypto_ffi::*;
use latch_dev_relay::{Config, Relay};
use latch_proto::event::{BlobRef, DiffSummary, RiskLevel as ProtoRiskLevel};
use latch_proto::ids::new_id;
use latch_proto::relay::{RelayFrame, WorkstationFrame};

/// Sends a request exactly as this library built it: its method, the path
/// and query of its URL, its headers and its body.
async fn send(net: &Net, request: &HttpRequest) -> HttpResponse {
    let url = Url::parse(&request.url).expect("the URL this library built is a URL");
    let headers: Vec<(&str, String)> = request.headers.iter().map(|h| (h.name.as_str(), h.value.clone())).collect();
    net.request(&request.method, &url, &headers, request.body.clone()).await.expect("the relay answers")
}

/// What the app keeps for one pairing.
struct Stored {
    auth_key: Vec<u8>,
    device_id: String,
    relay_url: String,
    state: Vec<u8>,
    keystore: Keystore,
}

impl Stored {
    fn sign(&self, request: &RelayRequest) -> HttpRequest {
        sign_request(self.auth_key.clone(), self.device_id.clone(), self.relay_url.clone(), request.clone()).unwrap()
    }

    async fn poll(&self, net: &Net, after_seq: u64) -> EventsResponse {
        let answer = send(net, &self.sign(&events_request(self.device_id.clone(), after_seq).unwrap())).await;
        assert_eq!(answer.status, 200, "{}", answer.describe());
        parse_events_response(answer.body).unwrap()
    }

    fn open(&mut self, envelope: &[u8]) -> IncomingMessage {
        let opened = open_envelope(self.state.clone(), envelope.to_vec()).unwrap();
        self.state = opened.new_state;
        opened.message
    }
}

fn refusal(answer: &HttpResponse) -> RelayRefusal {
    let refusal = parse_error_response(answer.status, answer.body.clone()).unwrap();
    assert!(refusal.message.is_some(), "the reference relay answers with the protocol's error body");
    refusal
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_phones_requests_work_against_the_reference_relay() {
    let relay = Relay::spawn(Config::default()).await.expect("the relay starts");
    let net = Net::new(Duration::from_secs(20), None).unwrap();
    let relay_url = Url::parse(&relay.base_url).unwrap();
    let mut workstation = Workstation::connect(&net, &relay_url).await.unwrap();

    // The workstation opens a slot and shows a link. The relay is on plain
    // http on this machine, the one case in which a link may say http.
    let (slot_id, _) = workstation.open_slot().await.unwrap();
    let offer = workstation.offer(&slot_id);
    let link = offer.link().to_app_url();
    assert_eq!(parse_pairing_link(link.clone()).unwrap().relay_url, relay.base_url);

    // The phone answers: `POST /v1/pair/{slot_id}/complete`, not signed.
    let keystore = Keystore::new();
    let keys = create_device_keys().unwrap();
    let auth_key = keys.auth_key.clone();
    let push = PushRegistration::Apns {
        token: Some("first-token".into()),
        app_id: None,
        live_activity: None,
        environment: Some(PushEnvironment::Sandbox),
    };
    let pairing = respond_to_pairing(link, keys, keystore.public_sec1(), device_info(), Some(push)).unwrap();
    let mut phone = Stored {
        auth_key,
        device_id: pairing.device_id.clone(),
        relay_url: pairing.relay_url.clone(),
        state: pairing.state.clone(),
        keystore,
    };
    let answer = send(&net, &pairing.request).await;
    assert_eq!((answer.status, answer.body.len()), (204, 0), "{}", answer.describe());
    // The slot is answered once. A second answer is 410 `expired`.
    let again = send(&net, &pairing.request).await;
    assert_eq!(again.status, 410, "{}", again.describe());
    assert_eq!(refusal(&again).code, RelayErrorCode::Expired);

    // Signed requests work from here on, before the workstation has
    // accepted: the relay took the auth key from the pairing request.
    let waiting = phone.poll(&net, 0).await;
    assert!(!waiting.paired);
    assert!(waiting.entries.is_empty());

    // The workstation checks the handshake and accepts.
    let (device, handshake) = workstation.wait_completed(&slot_id).await.unwrap();
    assert_eq!(device.device_id, phone.device_id);
    let accepted = offer.accept(&handshake).expect("the workstation accepts the phone's keys and identifier");
    // The workstation reveals its value through the relay. Until then the
    // phone has nothing to show.
    assert_eq!(waiting.pairing_reveal, None);
    let reveal = WorkstationFrame::PairReveal { slot_id: slot_id.clone(), value: accepted.reveal.to_vec() };
    workstation.send(&reveal).await.unwrap();
    let seen = workstation.frames_until_pong().await.unwrap();
    assert!(!seen.iter().any(|frame| matches!(frame, RelayFrame::Error { .. })), "{seen:?}");
    let revealed = phone.poll(&net, 0).await.pairing_reveal.expect("the relay hands the value to the pending device");
    assert_eq!(pairing_code(pairing.pending_code.clone(), revealed).unwrap(), accepted.code);
    assert_eq!(device.auth_key, accepted.device.auth_key);
    workstation.send(&WorkstationFrame::PairAccept { slot_id: slot_id.clone(), device: device.clone() }).await.unwrap();
    workstation.devices.insert(
        device.device_id.clone(),
        PairedDevice { session: accepted.session, decision_key: accepted.device.decision_key.clone() },
    );
    let seen = workstation.frames_until_pong().await.unwrap();
    assert!(!seen.iter().any(|frame| matches!(frame, RelayFrame::Error { .. })), "{seen:?}");
    assert!(phone.poll(&net, 0).await.paired);

    // `PUT /v1/devices/{device_id}/push-token`: 204, no body.
    let push = PushRegistration::Fcm {
        token: Some("second-token".into()),
        app_id: Some("com.example.app".into()),
        live_activity: false,
    };
    let answer = send(&net, &phone.sign(&push_token_request(phone.device_id.clone(), push).unwrap())).await;
    assert_eq!((answer.status, answer.body.len()), (204, 0), "{}", answer.describe());

    // A browser's registration, signed outside the library: the bytes to
    // sign go out, the signature comes in, and the relay accepts the
    // request. Sent late, an older registration is answered 410 and the
    // relay keeps the newer one.
    let browser_key = SigningIdentity::from_bytes(&phone.auth_key.clone().try_into().unwrap());
    // `GET /v1/push/web-key`: the key a browser subscribes with, not signed.
    let answer = send(&net, &web_push_key_request(phone.relay_url.clone()).unwrap()).await;
    assert_eq!(answer.status, 200, "{}", answer.describe());
    let relay_key = parse_web_push_key(answer.body.clone()).unwrap();
    assert_eq!((relay_key.public_key.len(), relay_key.public_key[0]), (65, 4));
    let made_for = |name: &str, key_id: &str| PushRegistration::WebPush {
        endpoint: format!("https://push.example.net/wpush/v2/{name}"),
        p256dh: [&[4u8][..], &[0x5a; 64]].concat(),
        auth: vec![0xa5; 16],
        key_id: key_id.into(),
    };
    let web_push = |name: &str| made_for(name, &relay_key.key_id);
    let signed_outside = |registration: PushRegistration, timestamp: u64| {
        let request = push_token_request(phone.device_id.clone(), registration).unwrap();
        let input = request_signing_input(phone.device_id.clone(), phone.relay_url.clone(), request.clone(), timestamp)
            .unwrap();
        let signature = browser_key.sign(&input).to_vec();
        finish_request(browser_key.public().to_vec(), phone.relay_url.clone(), request, timestamp, signature).unwrap()
    };
    let later = latch_proto::ids::unix_ms() + 1_000;
    // A subscription made for another key is of no use to the relay: 404.
    let answer = send(&net, &signed_outside(made_for("newest", "wpk_of_yesterday"), later + 500)).await;
    assert_eq!((answer.status, refusal(&answer).code), (404, RelayErrorCode::NotFound), "{}", answer.describe());
    let answer = send(&net, &signed_outside(web_push("newer"), later)).await;
    assert_eq!((answer.status, answer.body.len()), (204, 0), "{}", answer.describe());
    let answer = send(&net, &signed_outside(web_push("older"), later - 500)).await;
    assert_eq!(answer.status, 410, "{}", answer.describe());
    assert_eq!(refusal(&answer).code, RelayErrorCode::Expired);
    let answer = send(&net, &signed_outside(web_push("newer"), later)).await;
    assert_eq!(answer.status, 204, "the same request again: {}", answer.describe());

    // An event travels: `GET /v1/devices/{device_id}/events?after={seq}`.
    let event = workstation.approval_event(Duration::from_secs(120), ProtoRiskLevel::Medium);
    workstation.deliver(&phone.device_id, &event).await.unwrap();
    let queued = phone.poll(&net, 0).await;
    assert_eq!(queued.entries.len(), 1);
    assert_eq!(queued.entries[0].event_id.as_ref(), Some(&event.event_id));
    assert_eq!(queued.entries[0].kind, DeliveryKind::Alert);
    assert!(!queued.more);
    let seq = queued.entries[0].seq;
    // `GET /v1/events/{event_id}`: the same entry by itself.
    let request = event_request(phone.device_id.clone(), event.event_id.clone()).unwrap();
    let answer = send(&net, &phone.sign(&request)).await;
    assert_eq!(answer.status, 200, "{}", answer.describe());
    assert_eq!(parse_event_response(answer.body.clone()).unwrap(), queued.entries[0]);
    let request = event_request(phone.device_id.clone(), "evt_never_sent".into()).unwrap();
    let answer = send(&net, &phone.sign(&request)).await;
    assert_eq!((answer.status, refusal(&answer).code), (404, RelayErrorCode::NotFound), "{}", answer.describe());
    let IncomingMessage::Event { summary, event_json } = phone.open(queued.entries[0].envelope.as_ref().unwrap())
    else {
        panic!("the envelope holds an event");
    };
    assert_eq!(summary.event_id, event.event_id);
    assert!(summary.accepted_decisions.contains(&DecisionKind::Steer));
    // Asked again after that number, the relay has nothing new.
    assert!(phone.poll(&net, seq).await.entries.is_empty());

    // Requests the relay refuses, read from its error body.
    let request = events_request(phone.device_id.clone(), 0).unwrap();
    // Signed with a key that is not this device's. The binding refuses to
    // build such a request, so the request of another key is taken and the
    // device's name is written into it.
    let other_key = create_device_keys().unwrap().auth_key;
    let refused = sign_request(other_key.clone(), phone.device_id.clone(), phone.relay_url.clone(), request.clone());
    assert!(matches!(refused, Err(LatchError::InvalidArgument(_))));
    let other_public = SigningIdentity::from_bytes(&other_key.clone().try_into().unwrap()).public();
    let other_id = latch_proto::ids::device_id_for_key(&other_public);
    let mut forged = sign_request(other_key, other_id.clone(), phone.relay_url.clone(), request.clone()).unwrap();
    for header in &mut forged.headers {
        if header.name == "latch-device" {
            header.value = phone.device_id.clone();
        }
    }
    assert!(forged.headers.iter().any(|h| h.name == "latch-device"));
    let answer = send(&net, &forged).await;
    assert_eq!(answer.status, 401, "{}", answer.describe());
    assert_eq!(
        (refusal(&answer).code, refusal(&answer).sealed_envelope),
        (RelayErrorCode::Unauthorized, SealedEnvelopeRule::SendAgain)
    );
    // Signed correctly, and then sent with another query: the signature
    // covers the path and query.
    let mut moved = phone.sign(&request);
    moved.url = moved.url.replace("after=0", "after=1");
    let answer = send(&net, &moved).await;
    assert_eq!((answer.status, refusal(&answer).code), (401, RelayErrorCode::Unauthorized), "{}", answer.describe());
    // A decision for an event the relay does not hold: it is not sent again.
    let prepared = prepare_decision(
        phone.state.clone(),
        event_json.clone(),
        DecisionKind::Steer,
        options_for(DecisionKind::Steer, UserPresence::DeviceUnlocked),
    )
    .unwrap();
    let signature = phone.keystore.sign_der(&prepared.signing_input);
    let sealed =
        finish_decision(phone.state.clone(), prepared.prepared.clone(), signature.clone(), SignatureEncoding::Der)
            .unwrap();
    phone.state = sealed.new_state.clone();
    let mut elsewhere = sealed.request.clone();
    elsewhere.path = "/v1/events/evt_never_sent/decision".into();
    let answer = send(&net, &phone.sign(&elsewhere)).await;
    assert_eq!(answer.status, 404, "{}", answer.describe());
    let refused = refusal(&answer);
    assert_eq!((refused.code, refused.sealed_envelope), (RelayErrorCode::NotFound, SealedEnvelopeRule::GiveUp));

    // The decision itself: `POST /v1/events/{event_id}/decision`, 204.
    let sealed = finish_decision(phone.state.clone(), prepared.prepared, signature, SignatureEncoding::Der).unwrap();
    phone.state = sealed.new_state.clone();
    assert_eq!(sealed.request.path, format!("/v1/events/{}/decision", event.event_id));
    let answer = send(&net, &phone.sign(&sealed.request)).await;
    assert_eq!((answer.status, answer.body.len()), (204, 0), "{}", answer.describe());
    // The workstation gets it from the relay, opens it with the first number
    // of the phone's chain, and its check passes.
    let (from, ciphertext) = workstation.wait_decision(&event.event_id).await.unwrap();
    assert_eq!(from, phone.device_id);
    assert_eq!(ciphertext, sealed.envelope);
    let decision = workstation.open_decision(&phone.device_id, &ciphertext).unwrap();
    let decision_key = workstation.devices[&phone.device_id].decision_key.clone();
    assert_eq!(
        latch_crypto::decision::check(&event, &decision, &phone.device_id, &decision_key, workstation.relay_now()),
        Ok(())
    );
    assert_eq!(decision.decision.steer_text.as_deref(), Some("Do it another way."));

    // A diff too large for an event: `GET /v1/blobs/{blob_id}` answers with
    // the stored bytes themselves.
    let diff = b"+ a line of a large diff\n".repeat(2_000);
    let blob = latch_crypto::blob::seal(&diff);
    let request_id = new_id("req_");
    workstation
        .send(&WorkstationFrame::BlobRequest {
            request_id: request_id.clone(),
            size: blob.ciphertext.len() as u64,
            ciphertext_sha256: blob.ciphertext_sha256,
        })
        .await
        .unwrap();
    let (blob_id, upload_url) = workstation
        .wait_for("blob.ticket", |frame| match frame {
            RelayFrame::BlobTicket { request_id: id, blob_id, upload_url, .. } if *id == request_id => {
                Some((blob_id.clone(), upload_url.clone()))
            }
            _ => None,
        })
        .await
        .unwrap();
    let mut review = workstation.approval_event(Duration::from_secs(120), ProtoRiskLevel::Low);
    review.event_type = latch_proto::event::EventType::DiffReview;
    review.action = None;
    review.integrity.action_sha256 = None;
    review.diff_summary = Some(DiffSummary {
        files_changed: 3,
        insertions: 2_000,
        deletions: 0,
        paths: Vec::new(),
        inline_hunks: None,
        external_blob: Some(BlobRef {
            blob_id: blob_id.clone(),
            key: blob.key().to_vec(),
            ciphertext_sha256: blob.ciphertext_sha256,
            size: blob.ciphertext.len() as u64,
        }),
        hidden_by_repository_rules: 0,
        nested_repositories: Vec::new(),
        patch_omitted: false,
        secrets_hidden: 0,
    });
    workstation.deliver(&phone.device_id, &review).await.unwrap();
    let queued = phone.poll(&net, seq).await;
    assert_eq!(queued.entries.len(), 1);
    let IncomingMessage::Event { summary, event_json } = phone.open(queued.entries[0].envelope.as_ref().unwrap())
    else {
        panic!("the envelope holds an event");
    };
    let download = summary.blob.expect("the summary names the blob").request;
    assert_eq!(download.path, format!("/v1/blobs/{blob_id}"));
    // Not uploaded yet: 404 `not_found`.
    let answer = send(&net, &phone.sign(&download)).await;
    assert_eq!((answer.status, refusal(&answer).code), (404, RelayErrorCode::NotFound), "{}", answer.describe());
    let uploaded = net.request("PUT", &Url::parse(&upload_url).unwrap(), &[], blob.ciphertext.clone()).await.unwrap();
    assert!(uploaded.ok(), "{}", uploaded.describe());
    let answer = send(&net, &phone.sign(&download)).await;
    assert_eq!(answer.status, 200, "{}", answer.describe());
    assert_eq!(open_blob(event_json, answer.body).unwrap(), diff);
    // A download without the signature headers is refused.
    let unsigned = HttpRequest {
        method: "GET".into(),
        url: format!("{}/v1/blobs/{blob_id}", relay.base_url),
        headers: vec![],
        body: vec![],
    };
    let answer = send(&net, &unsigned).await;
    assert_eq!((answer.status, refusal(&answer).code), (401, RelayErrorCode::Unauthorized), "{}", answer.describe());

    // A phone whose clock is wrong: 401, then in with the relay's time.
    let request = events_request(phone.device_id.clone(), 0).unwrap();
    let at = |time: u64| {
        let (key, id, url) = (phone.auth_key.clone(), phone.device_id.clone(), phone.relay_url.clone());
        sign_request_at(key, id, url, request.clone(), time).unwrap()
    };
    let answer = send(&net, &at(latch_proto::ids::unix_ms() + 3_600_000)).await;
    let refused = refusal(&answer);
    assert_eq!((answer.status, refused.code), (401, RelayErrorCode::Unauthorized), "{}", answer.describe());
    assert!(refused.message.is_some(), "this 401 is the relay's own");
    let answer = send(&net, &at(answer.date_unix_ms().unwrap())).await;
    assert_eq!(answer.status, 200, "{}", answer.describe());

    // A phone the relay has never heard of gets the same 401 as a bad
    // signature: the relay does not say which it was.
    let stranger = SigningIdentity::generate();
    let unknown = latch_proto::ids::device_id_for_key(&stranger.public());
    let request = events_request(unknown.clone(), 0).unwrap();
    let signed = sign_request(stranger.to_bytes().to_vec(), unknown, relay.base_url.clone(), request);
    let answer = send(&net, &signed.unwrap()).await;
    assert_eq!((answer.status, refusal(&answer).code), (401, RelayErrorCode::Unauthorized), "{}", answer.describe());

    // Nothing unexpected is waiting on the workstation's socket.
    let seen = workstation.frames_until_pong().await.unwrap();
    assert!(!seen.iter().any(|frame| matches!(frame, RelayFrame::Error { .. })), "{seen:?}");
    relay.shutdown().await;
}
