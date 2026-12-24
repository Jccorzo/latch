//! Behaviour of the reference relay that goes beyond what every relay must
//! do: its log, rate limits, settings and shutdown. These tests live here,
//! and not in the relay's own crate, because they need this crate's
//! workstation and phone.

use std::time::Duration;

use latch_conformance::actors::{hello_frame, open_socket, Phone, SendOutcome, Tamper, Workstation};
use latch_conformance::net::{Net, Received, Url};
use latch_conformance::{run_with, Options, Outcome};
use latch_crypto::keys::SigningIdentity;
use latch_dev_relay::{Config, ErrorBody, Limits, Relay, RelayHandle};
use latch_proto::event::RiskLevel;
use latch_proto::ids::{new_id, EVENT_PREFIX, WORKSTATION_PREFIX};
use latch_proto::phone::{LiveActivityTokens, PushEnvironment, PushRegistration, WorkstationMessage};
use latch_proto::relay::{Delivery, DeliveryKind, ErrorCode, RelayFrame, WorkstationFrame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn net() -> Net {
    Net::new(Duration::from_secs(5), None).expect("network settings")
}

async fn start(config: Config) -> (RelayHandle, Net, Url) {
    let relay = Relay::spawn(config).await.expect("relay starts");
    let url = Url::parse(&relay.base_url).expect("base_url parses");
    (relay, net(), url)
}

/// Reads the last frame of a login: who wants the card. Nobody does yet.
async fn end_of_login(workstation: &mut Workstation) {
    match workstation.recv().await {
        Ok(Received::Frame(RelayFrame::LiveActivityWanted { device_ids })) if device_ids.is_empty() => {}
        other => panic!("expected live_activity.wanted, got {other:?}"),
    }
}

async fn paired(net: &Net, url: &Url) -> (Workstation, Phone) {
    let mut workstation = Workstation::connect(net, url).await.expect("workstation connects");
    let mut phone = Phone::new(net, url);
    workstation.pair(&mut phone).await.expect("pairing");
    (workstation, phone)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pushes_are_logged_and_never_with_secrets() {
    let (relay, net, url) = start(Config::default()).await;
    let (mut workstation, phone) = paired(&net, &url).await;

    // Not a real token: built here so nothing token-shaped is in the source.
    let token: String = ["dead", "beef", "dead", "beef"].concat().repeat(4);
    let registration = PushRegistration::Apns {
        token: Some(token.clone()),
        app_id: Some("com.example.app".into()),
        live_activity: Some(LiveActivityTokens { start_token: Some(format!("{token}0")), updates: Vec::new() }),
        environment: Some(PushEnvironment::Sandbox),
    };
    let path = format!("/v1/devices/{}/push-token", phone.device_id);
    let response = phone.signed("PUT", &path, serde_json::to_vec(&registration).unwrap()).await.unwrap();
    assert!(response.ok(), "{}", response.describe());

    let event = workstation.approval_event(Duration::from_secs(60), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await.expect("event accepted");
    workstation
        .send(&WorkstationFrame::EventResolved { event_id: event.event_id.clone(), deliveries: Vec::new() })
        .await
        .unwrap();
    workstation.frames_until_pong().await.unwrap();

    let log = relay.log_lines().join("\n");
    let push_line = log
        .lines()
        .find(|line| line.starts_with("would push to") && line.contains(&event.event_id))
        .unwrap_or_else(|| panic!("no push line in:\n{log}"));
    assert!(push_line.contains(&phone.device_id), "{push_line}");
    assert!(push_line.contains("via apns"), "{push_line}");
    assert!(push_line.contains("kind=Alert"), "{push_line}");
    assert!(log.contains(&format!("would send a background push to {}", phone.device_id)), "{log}");
    assert!(!log.contains(&token), "the push token was written to the log");

    // A browser's registration replaces it. Its endpoint is a capability
    // and its keys are secrets of the subscription: only the host is logged.
    let secret_path = ["sub", "scription", "-", "capability"].concat();
    let (p256dh, auth) = ([&[4u8][..], &[0x5a; 64]].concat(), vec![0xa5; 16]);
    let registration = PushRegistration::WebPush {
        endpoint: format!("https://push.example.net/wpush/v2/{secret_path}"),
        p256dh: p256dh.clone(),
        auth: auth.clone(),
        key_id: latch_dev_relay::development_web_push_key().key_id,
    };
    let response = phone.signed("PUT", &path, serde_json::to_vec(&registration).unwrap()).await.unwrap();
    assert!(response.ok(), "{}", response.describe());
    let event = workstation.approval_event(Duration::from_secs(60), RiskLevel::Low);
    workstation.deliver(&phone.device_id, &event).await.expect("event accepted");
    let log = relay.log_lines().join("\n");
    let push_line = log
        .lines()
        .find(|line| line.starts_with("would push to") && line.contains(&event.event_id))
        .unwrap_or_else(|| panic!("no push line in:\n{log}"));
    assert!(push_line.contains("via web_push"), "{push_line}");
    // A browser is sent alerts only: nothing silent when the event is over.
    let over = WorkstationFrame::EventResolved { event_id: event.event_id.clone(), deliveries: Vec::new() };
    workstation.send(&over).await.unwrap();
    workstation.frames_until_pong().await.unwrap();
    let after = relay.log_lines().join("\n");
    let silent = format!("would send a background push to {}: event {}", phone.device_id, event.event_id);
    assert!(!after.contains(&silent) && after.contains("no silent push for a browser"), "{after}");
    assert!(log.contains("endpoint host=push.example.net"), "{log}");
    for secret in [secret_path, latch_proto::encoding::b64_encode(&p256dh), latch_proto::encoding::b64_encode(&auth)] {
        assert!(!log.contains(&secret), "a part of the push subscription was written to the log");
    }
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_send_reaches_every_named_device_and_counts_each() {
    let (relay, net, url) = start(Config { pushes_limit: Some(10), ..Config::default() }).await;
    let (mut workstation, mut first) = paired(&net, &url).await;
    let mut second = Phone::new(&net, &url);
    workstation.pair(&mut second).await.expect("second pairing");

    let event = workstation.approval_event(Duration::from_secs(60), RiskLevel::Low);
    let message = WorkstationMessage::Event { event: Box::new(event.clone()) };
    let deliveries = vec![
        Delivery {
            device_id: first.device_id.clone(),
            ciphertext: workstation.seal(&first.device_id, &message).unwrap(),
        },
        Delivery {
            device_id: second.device_id.clone(),
            ciphertext: workstation.seal(&second.device_id, &message).unwrap(),
        },
    ];
    let outcome = workstation
        .send_deliveries(&event.event_id, DeliveryKind::Alert, event.integrity.expires_at_unix_ms, deliveries)
        .await
        .unwrap();
    let SendOutcome::Accepted(quota) = outcome else { panic!("refused: {outcome:?}") };
    assert_eq!(quota.pushes_used, 2, "each delivery is one push");

    // Each phone opens its own copy with its own session.
    for phone in [&mut first, &mut second] {
        let queue = phone.events(0).await.unwrap().events;
        assert_eq!(queue.len(), 1);
        assert_eq!(phone.open(&queue[0].ciphertext).unwrap(), message);
    }
    // Resolving clears it on both.
    workstation
        .send(&WorkstationFrame::EventResolved { event_id: event.event_id.clone(), deliveries: Vec::new() })
        .await
        .unwrap();
    workstation.frames_until_pong().await.unwrap();
    for phone in [&first, &second] {
        let after = phone.events(0).await.unwrap();
        let entries: Vec<_> = after.events.iter().map(|e| (e.entry.clone(), e.event_id.as_str())).collect();
        assert_eq!(entries, [(latch_proto::phone::EntryType::Resolved, event.event_id.as_str())]);
    }
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_on_one_socket_are_rate_limited() {
    // No refill, so the count below does not depend on how fast the test runs.
    let limits = Limits { rate_per_second: 0, rate_burst: 5, ..Limits::default() };
    let (relay, net, url) = start(Config { limits, ..Config::default() }).await;
    let mut workstation = Workstation::connect(&net, &url).await.unwrap();
    end_of_login(&mut workstation).await;

    for t in 0..12 {
        workstation.send(&WorkstationFrame::Ping { t }).await.unwrap();
    }
    let (mut pongs, mut limited) = (0, 0);
    for _ in 0..12 {
        match workstation.recv().await.unwrap() {
            Received::Frame(RelayFrame::Pong { .. }) => pongs += 1,
            Received::Frame(RelayFrame::Error { code: ErrorCode::RateLimited, .. }) => limited += 1,
            other => panic!("unexpected: {other:?}"),
        }
    }
    // The burst is five. The rest were dropped, each with an error frame,
    // and the connection stayed open to deliver those.
    assert_eq!((pongs, limited), (5, 7));

    // `event.resolved` has no answer, so only the name in the error tells
    // the workstation that this one was lost.
    let event_id = new_id(EVENT_PREFIX);
    let frame = WorkstationFrame::EventResolved { event_id: event_id.clone(), deliveries: Vec::new() };
    workstation.send(&frame).await.unwrap();
    match workstation.recv().await.unwrap() {
        Received::Frame(RelayFrame::Error { code: ErrorCode::RateLimited, reference, .. }) => {
            assert_eq!(reference, Some(event_id));
        }
        other => panic!("unexpected: {other:?}"),
    }
    relay.shutdown().await;
}

/// Sends one GET on an open connection and returns the status.
async fn raw_get(stream: &mut tokio::net::TcpStream, host: &str, path: &str) -> u16 {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("response head"));
    }
    let head = String::from_utf8(head).unwrap();
    let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.unwrap();
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_on_one_http_connection_are_rate_limited() {
    let limits = Limits { rate_per_second: 0, rate_burst: 3, ..Limits::default() };
    let (relay, _net, url) = start(Config { limits, ..Config::default() }).await;
    let host = url.authority();

    let mut connection = tokio::net::TcpStream::connect(relay.local_addr).await.unwrap();
    let mut statuses = Vec::new();
    for _ in 0..6 {
        statuses.push(raw_get(&mut connection, &host, "/v1/blobs/blob_x").await);
    }
    // Unsigned, so 401 while there are tokens, then 429.
    assert_eq!(statuses, [401, 401, 401, 429, 429, 429]);

    // The limit is per connection: a new one starts with a full bucket.
    let mut other = tokio::net::TcpStream::connect(relay.local_addr).await.unwrap();
    assert_eq!(raw_get(&mut other, &host, "/v1/blobs/blob_x").await, 401);
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_connection_replaces_the_first() {
    let (relay, net, url) = start(Config::default()).await;
    let id = new_id(WORKSTATION_PREFIX);
    let identity = SigningIdentity::generate();
    let secret = identity.to_bytes();
    let mut first = Workstation::connect_as(&net, &url, id.clone(), identity).await.unwrap();
    let mut second =
        Workstation::connect_as(&net, &url, id, SigningIdentity::from_bytes(&secret)).await.expect("second login");
    end_of_login(&mut first).await;
    assert!(matches!(first.recv().await, Ok(Received::Closed)), "the first socket was not closed");
    assert!(second.frames_until_pong().await.is_ok());
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_completed_waits_for_a_workstation_that_is_away() {
    let (relay, net, url) = start(Config::default()).await;
    let mut workstation = Workstation::connect(&net, &url).await.unwrap();
    let (slot_id, _) = workstation.open_slot().await.unwrap();
    let offer = workstation.offer(&slot_id);
    workstation.disconnect().await;

    let mut phone = Phone::new(&net, &url);
    let pending_code = phone.answer(&offer.link().to_app_url()).await.expect("answer accepted while away");
    // Nothing is revealed while the workstation has not read the handshake.
    assert_eq!(phone.events(0).await.unwrap().pairing_reveal, None);
    workstation.reconnect().await.unwrap();
    let (device, handshake) = workstation.wait_completed(&slot_id).await.expect("held pair.completed");
    assert_eq!(device, phone.relay_device());
    let accepted = offer.accept(&handshake).expect("handshake verifies");
    assert_eq!(pending_code.reveal(&accepted.reveal).unwrap(), accepted.code);
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slots_and_unanswered_devices_expire() {
    let config = Config { slot_ttl: Duration::from_millis(1000), ..Config::default() };
    let (relay, net, url) = start(config).await;
    let mut workstation = Workstation::connect(&net, &url).await.unwrap();

    // A slot nobody answers in time.
    let (slot_id, _) = workstation.open_slot().await.unwrap();
    let mut late = Phone::new(&net, &url);
    let (_, request, _) = late.prepare_answer(&workstation.offer(&slot_id).link().to_app_url()).unwrap();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let response = late.complete(&slot_id, &request).await.unwrap();
    assert_eq!(response.status, 404, "{}", response.describe());

    // A phone that answers, but the workstation never accepts.
    let (slot_id, _) = workstation.open_slot().await.unwrap();
    let mut phone = Phone::new(&net, &url);
    phone.answer(&workstation.offer(&slot_id).link().to_app_url()).await.unwrap();
    assert!(!phone.events(0).await.unwrap().paired);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let response = phone.signed("GET", &phone.events_path(0), Vec::new()).await.unwrap();
    assert_eq!(response.status, 401, "a device nobody accepted is forgotten: {}", response.describe());
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_connection_is_closed() {
    let config = Config { hello_timeout: Duration::from_millis(200), ..Config::default() };
    let (relay, net, url) = start(config).await;
    let (mut socket, _) = open_socket(&net, &url, &new_id(WORKSTATION_PREFIX)).await.unwrap();
    match socket.recv().await.unwrap() {
        Received::Frame(RelayFrame::Error { code: ErrorCode::Unauthorized, .. }) => {}
        other => panic!("expected an error frame, got {other:?}"),
    }
    assert!(matches!(socket.recv().await, Ok(Received::Closed)));
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_url_names_the_host_and_the_upload_prefix() {
    let config = Config { public_url: Some("https://Relay.Test:8443/".to_owned()), ..Config::default() };
    let (relay, net, url) = start(config).await;

    // Signing the address actually dialled is refused...
    let identity = SigningIdentity::generate();
    let id = new_id(WORKSTATION_PREFIX);
    let (mut socket, challenge) = open_socket(&net, &url, &id).await.unwrap();
    socket.send(&hello_frame(&challenge.nonce, &url.authority(), &id, &identity)).await.unwrap();
    assert!(matches!(
        socket.recv().await.unwrap(),
        Received::Frame(RelayFrame::Error { code: ErrorCode::Unauthorized, .. })
    ));

    // ...and signing the public host is accepted.
    let (mut socket, challenge) = open_socket(&net, &url, &id).await.unwrap();
    socket.send(&hello_frame(&challenge.nonce, "relay.test:8443", &id, &identity)).await.unwrap();
    assert!(matches!(socket.recv().await.unwrap(), Received::Frame(RelayFrame::HelloAck { .. })));
    assert!(matches!(socket.recv().await.unwrap(), Received::Frame(RelayFrame::LiveActivityWanted { .. })));

    socket
        .send(&WorkstationFrame::BlobRequest { request_id: "r1".to_owned(), size: 10, ciphertext_sha256: [0; 32] })
        .await
        .unwrap();
    match socket.recv().await.unwrap() {
        Received::Frame(RelayFrame::BlobTicket { blob_id, upload_url, .. }) => {
            assert_eq!(upload_url, format!("https://relay.test:8443/v1/blobs/{blob_id}"));
        }
        other => panic!("expected blob.ticket, got {other:?}"),
    }
    relay.shutdown().await;

    assert!(Relay::spawn(Config { public_url: Some("relay.test".to_owned()), ..Config::default() }).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_carry_a_code_in_json() {
    let (relay, net, url) = start(Config::default()).await;
    let (_workstation, phone) = paired(&net, &url).await;
    let body = |response: latch_conformance::net::HttpResponse| -> ErrorBody {
        serde_json::from_slice(&response.body).unwrap_or_else(|e| panic!("{e}: {}", response.describe()))
    };

    let unsigned = phone.signed_with("GET", &phone.events_path(0), Vec::new(), Tamper::NoHeaders).await.unwrap();
    assert_eq!(unsigned.status, 401);
    assert_eq!(body(unsigned).code, ErrorCode::Unauthorized);

    let unknown = phone.post_decision(&new_id(EVENT_PREFIX), vec![1, 2, 3]).await.unwrap();
    assert_eq!(unknown.status, 404);
    assert_eq!(body(unknown).code, ErrorCode::NotFound);

    let huge = phone.post_decision(&new_id(EVENT_PREFIX), vec![0; 300 * 1024]).await.unwrap();
    assert_eq!(huge.status, 413);
    assert_eq!(body(huge).code, ErrorCode::TooLarge);

    let not_json = phone
        .signed("PUT", &format!("/v1/devices/{}/push-token", phone.device_id), b"not json".to_vec())
        .await
        .unwrap();
    assert_eq!(not_json.status, 400);
    assert_eq!(body(not_json).code, ErrorCode::BadRequest);

    let bad_after =
        phone.signed("GET", &format!("/v1/devices/{}/events?after=soon", phone.device_id), Vec::new()).await.unwrap();
    assert_eq!(bad_after.status, 400);

    let nowhere = net.request("GET", &url.with_path("/v2/nothing"), &[], Vec::new()).await.unwrap();
    assert_eq!(nowhere.status, 404);
    assert_eq!(body(nowhere).code, ErrorCode::NotFound);
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_sockets_and_the_listener() {
    let (relay, net, url) = start(Config::default()).await;
    let mut workstation = Workstation::connect(&net, &url).await.unwrap();
    end_of_login(&mut workstation).await;
    tokio::time::timeout(Duration::from_secs(8), relay.shutdown()).await.expect("shutdown finishes");
    assert!(matches!(workstation.recv().await, Ok(Received::Closed)));
    assert!(open_socket(&net, &url, &new_id(WORKSTATION_PREFIX)).await.is_err(), "the relay still accepts connections");
}

#[test]
fn a_background_relay_needs_no_runtime_and_stops_on_drop() {
    let relay = Relay::spawn_background(Config::default()).expect("relay starts");
    assert!(relay.ws_url().starts_with("ws://127.0.0.1:"));
    let base_url = relay.base_url.clone();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let options = Options { only: vec!["ws.challenge_and_hello".to_owned()], ..Options::default() };
    let report = runtime.block_on(run_with(&base_url, &options));
    assert!(report.passed(), "{report}");
    assert!(relay.log_lines().iter().any(|line| line.contains("registered on first use")));

    drop(relay);
    let report = runtime.block_on(run_with(&base_url, &options));
    assert_eq!(report.cases[0].name, "setup", "the relay is still reachable after drop");
}

/// The suite must notice a relay that is wrong. Each setting below makes the
/// reference relay break one rule; the matching case must fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_suite_fails_a_relay_that_breaks_a_rule() {
    let broken: [(&str, Config, &str); 4] = [
        (
            "slots that last an hour",
            Config { slot_ttl: Duration::from_secs(3600), ..Config::default() },
            "pair.slot_lifecycle",
        ),
        (
            "no cap on frames",
            Config { limits: Limits { max_frame_bytes: 64 * 1024 * 1024, ..Limits::default() }, ..Config::default() },
            "limits.oversize_ws_frame",
        ),
        (
            "no cap on decisions",
            Config {
                limits: Limits {
                    max_decision_body_bytes: 64 * 1024 * 1024,
                    max_ciphertext_bytes: 64 * 1024 * 1024,
                    ..Limits::default()
                },
                ..Config::default()
            },
            "limits.oversize_http_body",
        ),
        (
            "a relay that expects another host name",
            Config { public_url: Some("http://another-relay.invalid".to_owned()), ..Config::default() },
            "ws.challenge_and_hello",
        ),
    ];
    for (what, config, case) in broken {
        let relay = Relay::spawn(config).await.expect("relay starts");
        let options = Options { only: vec![case.to_owned()], ..Options::default() };
        let report = run_with(&relay.base_url, &options).await;
        assert_eq!(report.cases.len(), 1, "{what}");
        assert_eq!(report.cases[0].outcome, Outcome::Fail, "{what}: {}", report.cases[0].detail);
        assert!(!report.passed(), "{what}");
        relay.shutdown().await;
    }
}
