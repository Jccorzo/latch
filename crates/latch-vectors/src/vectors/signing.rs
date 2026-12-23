//! Vectors for the two Ed25519 signatures: the workstation's relay login and
//! the phone's HTTPS requests.

use latch_crypto::keys::{verify_signature, SigningIdentity};
use latch_proto::encoding::b64_encode;
use latch_proto::phone::{parse_timestamp, request_signing_input, HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP};
use latch_proto::relay::{
    hello_signing_input, signing_host, websocket_path, workstation_id_from_query, RelayFrame, WorkstationFrame,
};
use latch_proto::PROTOCOL_VERSION;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fixtures;
use crate::parts::{crypto_error_name, join, unhex, unhex_n, Part, Parts};

/// Contents of `vectors/relay-hello.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHelloFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Logins that MUST verify.
    pub vectors: Vec<HelloVector>,
    /// Logins that MUST NOT verify.
    pub rejections: Vec<HelloRejection>,
    /// Relay URLs and the `relay_host` each one gives.
    pub signing_hosts: Vec<SigningHost>,
    /// URLs that have no `relay_host`: a workstation MUST NOT dial them.
    pub signing_host_rejections: Vec<RefusedText>,
    /// WebSocket addresses and the workstation each one names.
    pub websocket_addresses: Vec<WebSocketAddress>,
    /// WebSocket addresses a relay MUST refuse before it opens a WebSocket:
    /// they do not name exactly one workstation.
    pub websocket_address_rejections: Vec<RefusedText>,
    /// Logins a relay MUST refuse although the address is sound and the
    /// signature verifies: `hello` names another workstation than the
    /// address.
    pub websocket_hello_mismatches: Vec<HelloMismatch>,
}

/// A WebSocket address and the workstation it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSocketAddress {
    /// What the case shows.
    pub description: String,
    /// The path and query of the request that opens the WebSocket.
    pub path_and_query: String,
    /// The workstation the address names.
    pub workstation_id: String,
}

/// An address and a `hello` that name different workstations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloMismatch {
    /// What the case shows.
    pub description: String,
    /// The path and query of the request that opened the WebSocket.
    pub path_and_query: String,
    /// The `workstation_id` in the `hello` frame.
    pub hello_workstation_id: String,
    /// The code of the `error` frame the relay answers with.
    pub expected_error_code: String,
    /// The WebSocket close code the relay then closes with.
    pub expected_close_code: u16,
}

/// A relay URL and the host text that is signed for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningHost {
    /// What the case shows.
    pub description: String,
    /// The relay's base URL, or the WebSocket URL the workstation dials.
    pub url: String,
    /// The `relay_host` in the signing input.
    pub relay_host: String,
}

/// A text that must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedText {
    /// What is wrong.
    pub description: String,
    /// The text.
    pub text: String,
}

/// One relay login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The relay's first frame.
    pub challenge: RelayFrame,
    /// The nonce inside the challenge, as bytes.
    pub nonce_hex: String,
    /// The relay host the workstation believes it is talking to.
    pub relay_host: String,
    /// The workstation identifier.
    pub workstation_id: String,
    /// The path and query of the WebSocket address the workstation opens
    /// for this login. It names the same workstation as `hello`, and it is
    /// not part of the signing input.
    pub websocket_path_and_query: String,
    /// Ed25519 secret key (fake).
    pub identity_secret_hex: String,
    /// Ed25519 public key.
    pub identity_public_hex: String,
    /// The signed bytes, split into named parts.
    pub signing_input_parts: Vec<Part>,
    /// The signed bytes.
    pub signing_input_hex: String,
    /// The 64-byte signature.
    pub signature_hex: String,
    /// The frame the workstation sends.
    pub hello: WorkstationFrame,
}

/// One relay login that must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The nonce the relay issued.
    pub nonce_hex: String,
    /// The relay's own host name.
    pub relay_host: String,
    /// The `workstation_id` in the frame.
    pub workstation_id: String,
    /// The `identity_key` in the frame.
    pub identity_public_hex: String,
    /// The `signature` in the frame.
    pub signature_hex: String,
    /// Why verification fails.
    pub expected_error: String,
}

/// The login signing input, built from the rules in
/// `docs/protocol/02-relay.md` and not by calling `hello_signing_input`.
pub fn hello_parts(nonce: &[u8], relay_host: &str, workstation_id: &str) -> Parts {
    Parts::new()
        .raw("tag", b"latch/v0/relay-hello\0")
        .field("nonce", nonce)
        .field("relay_host", relay_host.as_bytes())
        .field("workstation_id", workstation_id.as_bytes())
}

/// Builds `vectors/relay-hello.json`.
pub fn generate_relay_hello() -> RelayHelloFile {
    let identity = fixtures::identity();
    let other = SigningIdentity::from_bytes(&fixtures::OTHER_SIGNING_SECRET);
    let nonce: [u8; 32] = fixtures::counting(0x40);
    let workstation_id = fixtures::workstation_id();
    let parts = hello_parts(&nonce, fixtures::RELAY_HOST, &workstation_id);
    let input = parts.bytes();
    let signature = identity.sign(&input);

    let vector = HelloVector {
        name: "login".into(),
        description: "A workstation answers a challenge.".into(),
        challenge: RelayFrame::Challenge { nonce: nonce.to_vec(), protocol_versions: vec![PROTOCOL_VERSION] },
        nonce_hex: hex::encode(nonce),
        relay_host: fixtures::RELAY_HOST.into(),
        workstation_id: workstation_id.clone(),
        websocket_path_and_query: websocket_path(&workstation_id).expect("the fixture is an identifier"),
        identity_secret_hex: hex::encode(fixtures::IDENTITY_SECRET),
        identity_public_hex: hex::encode(identity.public()),
        signing_input_parts: parts.into_vec(),
        signing_input_hex: hex::encode(&input),
        signature_hex: hex::encode(signature),
        hello: WorkstationFrame::Hello {
            protocol_version: PROTOCOL_VERSION,
            workstation_id: workstation_id.clone(),
            identity_key: identity.public().to_vec(),
            signature: signature.to_vec(),
            client: Some("latchd/0.0.1".into()),
        },
    };

    let reject = |name: &str, description: &str, change: &dyn Fn(&mut HelloRejection), expected_error: &str| {
        let mut rejection = HelloRejection {
            name: name.into(),
            description: description.into(),
            nonce_hex: hex::encode(nonce),
            relay_host: fixtures::RELAY_HOST.into(),
            workstation_id: workstation_id.clone(),
            identity_public_hex: hex::encode(identity.public()),
            signature_hex: hex::encode(signature),
            expected_error: expected_error.into(),
        };
        change(&mut rejection);
        rejection
    };
    let mut other_nonce = nonce;
    other_nonce[0] ^= 1;
    let mut flipped = signature;
    flipped[10] ^= 1;
    let rejections = vec![
        reject(
            "other_relay_host",
            "The signature was made for relay.example, and a relay with another host name checks it. This is what \
             stops one relay from replaying a login to another.",
            &|r| r.relay_host = "other.example".into(),
            "signature",
        ),
        reject(
            "other_nonce",
            "The signature answers a different challenge.",
            &|r| r.nonce_hex = hex::encode(other_nonce),
            "signature",
        ),
        reject(
            "other_workstation_id",
            "The frame names a different workstation.",
            &|r| r.workstation_id = fixtures::id(latch_proto::ids::WORKSTATION_PREFIX, 9),
            "signature",
        ),
        reject(
            "other_identity_key",
            "The frame carries a different identity key.",
            &|r| r.identity_public_hex = hex::encode(other.public()),
            "signature",
        ),
        reject(
            "altered_signature",
            "One bit of the signature is changed.",
            &|r| r.signature_hex = hex::encode(flipped),
            "signature",
        ),
        reject(
            "short_signature",
            "The signature is 63 bytes.",
            &|r| r.signature_hex = hex::encode(&signature[..63]),
            "signature",
        ),
        reject(
            "short_identity_key",
            "The identity key is 31 bytes.",
            &|r| r.identity_public_hex = hex::encode(&identity.public()[..31]),
            "key",
        ),
    ];

    let host = |description: &str, url: &str| SigningHost {
        description: description.into(),
        url: url.into(),
        relay_host: signing_host(url).expect("fixture URL has a host"),
    };
    let signing_hosts = vec![
        host("The relay of every example. No port, so the host alone.", fixtures::RELAY_URL),
        host(
            "The WebSocket URL the workstation dials for that relay. The path is ignored.",
            "wss://relay.example/v1/ws",
        ),
        host("Upper-case letters in the host are lowered.", "https://Relay.EXAMPLE"),
        host("Port 443 is the default for https, so it is left out.", "https://relay.example:443"),
        host("Port 443 is the default for wss as well.", "wss://relay.example:443/v1/ws"),
        host("A port that is not the default is kept.", "https://relay.example:8443"),
        host("Port 80 is not the default for https, so it is kept.", "https://relay.example:80"),
        host("Port 80 is the default for http, so it is left out.", "http://relay.example:80"),
        host("Port 443 is not the default for http, so it is kept.", "http://relay.example:443"),
        host("A development relay on this machine.", "http://127.0.0.1:8787"),
        host("The same relay as the workstation dials it.", "ws://127.0.0.1:8787/v1/ws"),
        host("A port written with a leading zero is signed without it.", "http://127.0.0.1:08787"),
        host("localhost is a host name like any other.", "http://LocalHost:8787"),
        host("An IPv6 address keeps its square brackets.", "ws://[::1]:8787/v1/ws"),
        host("An IPv6 address with the default port.", "http://[::1]:80"),
        host(
            "Letters in an IPv6 address are lowered. The address is not otherwise rewritten.",
            "https://[2001:DB8:0::1]",
        ),
        host("An international name is used in the xn-- form it is written in.", "https://xn--bcher-kva.example"),
        host("A path, a query and a fragment are ignored.", "https://relay.example/base?x=1#top"),
    ];
    let refuse = |description: &str, text: &str| {
        assert!(signing_host(text).is_err(), "{text} must have no signing host");
        RefusedText { description: description.into(), text: text.into() }
    };
    let signing_host_rejections = vec![
        refuse("No scheme.", "relay.example"),
        refuse("A scheme that is not https, wss, http or ws.", "ftp://relay.example"),
        refuse("The scheme is in upper case.", "HTTPS://relay.example"),
        refuse("No host.", "https://"),
        refuse("No host before the port.", "https://:8443"),
        refuse("A user name before the host.", "https://user@relay.example"),
        refuse("Port 0.", "https://relay.example:0"),
        refuse("A port over 65535.", "https://relay.example:65536"),
        refuse("A port that is not a number.", "https://relay.example:https"),
        refuse("A colon with no port after it.", "https://relay.example:"),
        refuse("A host that is not ASCII.", "https://b\u{fc}cher.example"),
        refuse("A host with an empty label.", "https://relay..example"),
        refuse("An IPv6 address without square brackets.", "https://::1"),
        refuse("An IPv6 address with a zone.", "https://[fe80::1%25eth0]"),
        refuse("An IPv4 address in a short spelling.", "http://127.1:8787"),
        refuse("A space in the URL.", "https://relay.example/a b"),
    ];

    let address = |description: &str, path_and_query: &str| {
        let query = path_and_query.split_once('?').map(|(_, query)| query);
        WebSocketAddress {
            description: description.into(),
            path_and_query: path_and_query.into(),
            workstation_id: workstation_id_from_query(query).expect("the fixture names a workstation").to_owned(),
        }
    };
    let own = websocket_path(&workstation_id).expect("the fixture is an identifier");
    let websocket_addresses = vec![
        address("The address of the login in this file.", &own),
        address("Every character an identifier may hold.", "/v1/ws?workstation_id=wks_A-b.9"),
        address("A parameter the relay does not know is ignored.", &format!("{own}&trace=1")),
        address("The order of the parameters does not matter.", "/v1/ws?trace=1&workstation_id=wks_1"),
        address(
            "A name is compared as written: these other names are other parameters.",
            "/v1/ws?Workstation_ID=wks_2&workstation_id=wks_1&workstation_id2=wks_3",
        ),
        address("An empty pair is ignored.", "/v1/ws?workstation_id=wks_1&"),
    ];
    let refuse_address = |description: &str, text: &str| {
        let query = text.split_once('?').map(|(_, query)| query);
        assert!(workstation_id_from_query(query).is_err(), "{text} must name no workstation");
        RefusedText { description: description.into(), text: text.into() }
    };
    let websocket_address_rejections = vec![
        refuse_address("No query.", "/v1/ws"),
        refuse_address("An empty query.", "/v1/ws?"),
        refuse_address("No workstation_id.", "/v1/ws?trace=1"),
        refuse_address("The name without a value.", "/v1/ws?workstation_id"),
        refuse_address("An empty value.", "/v1/ws?workstation_id="),
        refuse_address("The name in another letter case.", "/v1/ws?Workstation_Id=wks_1"),
        refuse_address("Given twice with the same value.", "/v1/ws?workstation_id=wks_1&workstation_id=wks_1"),
        refuse_address("Given twice with two values.", "/v1/ws?workstation_id=wks_1&workstation_id=wks_2"),
        refuse_address("A percent escape. Nothing is decoded.", "/v1/ws?workstation_id=wks%5F1"),
        refuse_address("A plus sign.", "/v1/ws?workstation_id=wks+1"),
        refuse_address("A slash.", "/v1/ws?workstation_id=wks/1"),
        refuse_address("A single dot.", "/v1/ws?workstation_id=."),
        refuse_address("Two dots.", "/v1/ws?workstation_id=.."),
        refuse_address("A second equals sign.", "/v1/ws?workstation_id=wks_1=x"),
        refuse_address("A semicolon is not a separator.", "/v1/ws?workstation_id=wks_1;x=1"),
        refuse_address("65 characters.", &format!("/v1/ws?workstation_id={}", "a".repeat(65))),
        refuse_address("An escaped name is another name.", "/v1/ws?workstation%5Fid=wks_1"),
    ];
    let mismatch = |description: &str, path_and_query: &str, hello_workstation_id: &str| HelloMismatch {
        description: description.into(),
        path_and_query: path_and_query.into(),
        hello_workstation_id: hello_workstation_id.into(),
        expected_error_code: "bad_request".into(),
        expected_close_code: latch_proto::relay::CLOSE_WORKSTATION_MISMATCH,
    };
    let websocket_hello_mismatches = vec![
        mismatch("The hello names another workstation.", "/v1/ws?workstation_id=wks_1", "wks_2"),
        mismatch("Letter case matters.", "/v1/ws?workstation_id=wks_a", "wks_A"),
        mismatch("One is the beginning of the other.", "/v1/ws?workstation_id=wks_1", "wks_10"),
        mismatch(
            "The hello names the workstation of this file's login.",
            "/v1/ws?workstation_id=wks_1",
            &workstation_id,
        ),
    ];

    RelayHelloFile {
        description: "The workstation's login to the relay (docs/protocol/02-relay.md).".into(),
        notes: vec![
            "The signature is Ed25519 (RFC 8032) over the concatenation of signing_input_parts.".into(),
            "Ed25519 signatures are deterministic, so signature_hex can be compared byte for byte.".into(),
            "signing_hosts gives the relay_host for a relay URL: the host in lower case, then a colon and the port \
             only when the URL names a port that is not the default of its scheme (443 for https and wss, 80 for \
             http and ws)."
                .into(),
            "The WebSocket is opened at /v1/ws?workstation_id=<id>. websocket_addresses gives the workstation an              address names, read from the query as it arrived, with nothing decoded. A relay refuses the addresses              in websocket_address_rejections with HTTP 400 and opens no WebSocket."
                .into(),
            "The address is not in the signing input. It is checked against the signed hello: when the two name              different workstations (websocket_hello_mismatches), the relay answers with an error frame and closes              the WebSocket with the close code given, whether or not the signature verifies."
                .into(),
            "All keys are fake test values.".into(),
        ],
        vectors: vec![vector],
        rejections,
        signing_hosts,
        signing_host_rejections,
        websocket_addresses,
        websocket_address_rejections,
        websocket_hello_mismatches,
    }
}

/// Checks `vectors/relay-hello.json` against the libraries.
pub fn verify_relay_hello(file: &RelayHelloFile) -> Result<(), String> {
    for v in &file.vectors {
        let nonce = unhex(&v.nonce_hex)?;
        let input = hello_signing_input(&nonce, &v.relay_host, &v.workstation_id);
        if hex::encode(&input) != v.signing_input_hex || join(&v.signing_input_parts)? != input {
            return Err(format!("{}: signing input differs", v.name));
        }
        let identity = SigningIdentity::from_bytes(&unhex_n(&v.identity_secret_hex)?);
        if hex::encode(identity.public()) != v.identity_public_hex {
            return Err(format!("{}: public key differs", v.name));
        }
        if hex::encode(identity.sign(&input)) != v.signature_hex {
            return Err(format!("{}: signature differs", v.name));
        }
        let (RelayFrame::Challenge { nonce: frame_nonce, .. }, WorkstationFrame::Hello { .. }) =
            (&v.challenge, &v.hello)
        else {
            return Err(format!("{}: frames have the wrong type", v.name));
        };
        if *frame_nonce != nonce {
            return Err(format!("{}: challenge frame holds another nonce", v.name));
        }
        // What a relay does with the frame it received.
        let WorkstationFrame::Hello { workstation_id, identity_key, signature, .. } = &v.hello else { unreachable!() };
        let relay_input = hello_signing_input(frame_nonce, &v.relay_host, workstation_id);
        verify_signature(identity_key, &relay_input, signature)
            .map_err(|e| format!("{}: hello frame does not verify: {e}", v.name))?;
    }
    for r in &file.rejections {
        let input = hello_signing_input(&unhex(&r.nonce_hex)?, &r.relay_host, &r.workstation_id);
        match verify_signature(&unhex(&r.identity_public_hex)?, &input, &unhex(&r.signature_hex)?) {
            Ok(()) => return Err(format!("{}: verified, but must fail", r.name)),
            Err(e) if crypto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!("{}: failed with {}, expected {}", r.name, crypto_error_name(&e), r.expected_error))
            }
        }
    }
    for v in &file.vectors {
        if !file.signing_hosts.iter().any(|h| h.relay_host == v.relay_host) {
            return Err(format!("{}: no URL in signing_hosts gives the host {}", v.name, v.relay_host));
        }
    }
    for h in &file.signing_hosts {
        match signing_host(&h.url) {
            Ok(host) if host == h.relay_host => {}
            Ok(host) => return Err(format!("{}: gives the host {host}, expected {}", h.url, h.relay_host)),
            Err(e) => return Err(format!("{}: refused: {e}", h.url)),
        }
    }
    for r in &file.signing_host_rejections {
        if let Ok(host) = signing_host(&r.text) {
            return Err(format!("{}: gives the host {host}, but must be refused", r.text));
        }
    }
    let query = |path_and_query: &str| -> Result<Option<String>, String> {
        match path_and_query.split_once('?') {
            Some((path, query)) if path == latch_proto::relay::WEBSOCKET_PATH => Ok(Some(query.to_owned())),
            None if path_and_query == latch_proto::relay::WEBSOCKET_PATH => Ok(None),
            _ => Err(format!("{path_and_query}: not the WebSocket path")),
        }
    };
    for v in &file.vectors {
        if websocket_path(&v.workstation_id).ok().as_deref() != Some(v.websocket_path_and_query.as_str()) {
            return Err(format!("{}: the WebSocket address is not the one for {}", v.name, v.workstation_id));
        }
        if !file.websocket_addresses.iter().any(|a| a.path_and_query == v.websocket_path_and_query) {
            return Err(format!("{}: its WebSocket address is not in websocket_addresses", v.name));
        }
    }
    for a in &file.websocket_addresses {
        match workstation_id_from_query(query(&a.path_and_query)?.as_deref()) {
            Ok(id) if id == a.workstation_id => {}
            Ok(id) => return Err(format!("{}: names {id}, expected {}", a.path_and_query, a.workstation_id)),
            Err(e) => return Err(format!("{}: refused: {e}", a.path_and_query)),
        }
    }
    for r in &file.websocket_address_rejections {
        if let Ok(id) = workstation_id_from_query(query(&r.text)?.as_deref()) {
            return Err(format!("{}: names {id}, but must be refused", r.text));
        }
    }
    for m in &file.websocket_hello_mismatches {
        let named = query(&m.path_and_query)?;
        let named = workstation_id_from_query(named.as_deref())
            .map_err(|e| format!("{}: the address of a mismatch must be sound: {e}", m.path_and_query))?;
        if named == m.hello_workstation_id {
            return Err(format!("{}: the hello names the same workstation, so nothing is refused", m.path_and_query));
        }
        if m.expected_error_code != "bad_request"
            || m.expected_close_code != latch_proto::relay::CLOSE_WORKSTATION_MISMATCH
        {
            return Err(format!("{}: a mismatch is bad_request and close code 4001", m.path_and_query));
        }
    }
    Ok(())
}

/// Contents of `vectors/phone-request.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneRequestFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Ed25519 secret key of the device (fake).
    pub auth_secret_hex: String,
    /// Ed25519 public key of the device: the `auth_key` the relay stores.
    pub auth_public_hex: String,
    /// Requests that MUST verify.
    pub vectors: Vec<RequestVector>,
    /// Requests that MUST NOT verify.
    pub rejections: Vec<RequestRejection>,
    /// Values of `Latch-Timestamp` that MUST be read, and the number each
    /// one means.
    pub timestamps: Vec<TimestampText>,
    /// Values of `Latch-Timestamp` that MUST be refused, whatever the
    /// signature.
    pub timestamp_rejections: Vec<RefusedText>,
}

/// A value of the `Latch-Timestamp` header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampText {
    /// What the case shows.
    pub description: String,
    /// The header value.
    pub text: String,
    /// The number it means. Given as text, because the largest value does
    /// not fit a JSON number in every language.
    pub unix_ms: String,
}

/// One signed request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// HTTP method as the caller wrote it.
    pub method: String,
    /// Path and query exactly as sent on the request line.
    pub path_and_query: String,
    /// Value of `Latch-Timestamp`.
    pub timestamp_unix_ms: u64,
    /// Value of `Latch-Device`.
    pub device_id: String,
    /// The request body as text. Empty for a request without a body.
    pub body: String,
    /// SHA-256 of the body bytes.
    pub body_sha256_hex: String,
    /// The signed bytes, split into named parts.
    pub signing_input_parts: Vec<Part>,
    /// The signed bytes.
    pub signing_input_hex: String,
    /// The 64-byte signature.
    pub signature_hex: String,
    /// The three headers as sent.
    pub headers: Vec<Header>,
}

/// One HTTP header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Header name, lowercase.
    pub name: String,
    /// Header value.
    pub value: String,
}

/// One request that must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// Method the relay received.
    pub method: String,
    /// Path and query the relay received.
    pub path_and_query: String,
    /// `Latch-Timestamp` the relay received.
    pub timestamp_unix_ms: u64,
    /// `Latch-Device` the relay received.
    pub device_id: String,
    /// Body the relay received.
    pub body: String,
    /// The key the relay holds for that device.
    pub auth_public_hex: String,
    /// `Latch-Signature` the relay received, as bytes.
    pub signature_hex: String,
    /// Why verification fails.
    pub expected_error: String,
}

/// The request signing input, built from the rules in
/// `docs/protocol/05-phone-api.md` and not by calling
/// `request_signing_input`.
pub fn request_parts(
    method: &str,
    path_and_query: &str,
    timestamp_unix_ms: u64,
    device_id: &str,
    body: &[u8],
) -> Parts {
    Parts::new()
        .raw("tag", b"latch/v0/device-request\0")
        .field("method (upper case)", method.to_ascii_uppercase().as_bytes())
        .field("path_and_query", path_and_query.as_bytes())
        .raw("timestamp_unix_ms", &timestamp_unix_ms.to_be_bytes())
        .field("device_id", device_id.as_bytes())
        .raw("sha256(body)", &Sha256::digest(body))
}

fn request_vector(
    name: &str,
    description: &str,
    method: &str,
    path_and_query: &str,
    timestamp_unix_ms: u64,
    body: &str,
) -> RequestVector {
    let auth = fixtures::phone_auth();
    let device_id = fixtures::device_id();
    let parts = request_parts(method, path_and_query, timestamp_unix_ms, &device_id, body.as_bytes());
    let input = parts.bytes();
    let signature = auth.sign(&input);
    RequestVector {
        name: name.into(),
        description: description.into(),
        method: method.into(),
        path_and_query: path_and_query.into(),
        timestamp_unix_ms,
        device_id: device_id.clone(),
        body: body.into(),
        body_sha256_hex: hex::encode(Sha256::digest(body.as_bytes())),
        signing_input_parts: parts.into_vec(),
        signing_input_hex: hex::encode(&input),
        signature_hex: hex::encode(signature),
        headers: vec![
            Header { name: HEADER_DEVICE.into(), value: device_id },
            Header { name: HEADER_TIMESTAMP.into(), value: timestamp_unix_ms.to_string() },
            Header { name: HEADER_SIGNATURE.into(), value: b64_encode(&signature) },
        ],
    }
}

/// Builds `vectors/phone-request.json`. `decision_body` is the body of the
/// example decision request, so that the same bytes appear in both places.
pub fn generate_phone_request(decision_body: &str, message_body: &str, push_body: &str) -> PhoneRequestFile {
    let auth = fixtures::phone_auth();
    let other = SigningIdentity::from_bytes(&fixtures::OTHER_SIGNING_SECRET);
    let device_id = fixtures::device_id();
    let events_path = format!("/v1/devices/{device_id}/events?after=3");
    let decision_path = format!("/v1/events/{}/decision", fixtures::event_id());
    let now = fixtures::DECIDED_AT;

    let get = request_vector("get_events", "A request with no body.", "GET", &events_path, now, "");
    let get_lower = request_vector(
        "get_events_lowercase_method",
        "The method is upper-cased before signing, so this has the same signing input and signature as get_events.",
        "get",
        &events_path,
        now,
        "",
    );
    let post = request_vector(
        "post_decision",
        "A request with a JSON body. The hash covers the body bytes exactly as sent.",
        "POST",
        &decision_path,
        now + 1_000,
        decision_body,
    );

    let put = request_vector(
        "put_push_token",
        "A push registration. The relay keeps this request's timestamp with the registration, and takes a later \
         registration only from a request with a greater one.",
        "PUT",
        &format!("/v1/devices/{device_id}/push-token"),
        now + 2_000,
        push_body,
    );

    let stop = request_vector(
        "post_message",
        "A stop command. The body names the message and its expiry in clear.",
        "POST",
        &format!("/v1/devices/{device_id}/messages"),
        now + 3_000,
        message_body,
    );

    let reject = |name: &str, description: &str, change: &dyn Fn(&mut RequestRejection), expected_error: &str| {
        let mut rejection = RequestRejection {
            name: name.into(),
            description: description.into(),
            method: post.method.clone(),
            path_and_query: post.path_and_query.clone(),
            timestamp_unix_ms: post.timestamp_unix_ms,
            device_id: post.device_id.clone(),
            body: post.body.clone(),
            auth_public_hex: hex::encode(auth.public()),
            signature_hex: post.signature_hex.clone(),
            expected_error: expected_error.into(),
        };
        change(&mut rejection);
        rejection
    };
    let rejections = vec![
        reject("other_method", "The method was changed from POST to PUT.", &|r| r.method = "PUT".into(), "signature"),
        reject(
            "other_path",
            "The path names another event.",
            &|r| r.path_and_query = format!("/v1/events/{}/decision", fixtures::id(latch_proto::ids::EVENT_PREFIX, 9)),
            "signature",
        ),
        reject(
            "added_query",
            "A query string was added. The query is part of the signed path.",
            &|r| r.path_and_query.push_str("?x=1"),
            "signature",
        ),
        reject(
            "other_timestamp",
            "The timestamp is one millisecond later.",
            &|r| r.timestamp_unix_ms += 1,
            "signature",
        ),
        reject(
            "other_device",
            "The request names another device.",
            &|r| r.device_id = fixtures::other_device_id(),
            "signature",
        ),
        reject("altered_body", "A space was added to the end of the body.", &|r| r.body.push(' '), "signature"),
        reject(
            "other_key",
            "The relay holds a different key for this device.",
            &|r| r.auth_public_hex = hex::encode(other.public()),
            "signature",
        ),
    ];

    let read = |description: &str, text: &str| TimestampText {
        description: description.into(),
        text: text.into(),
        unix_ms: parse_timestamp(text).expect("fixture timestamp is plain").to_string(),
    };
    let timestamps = vec![
        read("The time of the example requests.", &now.to_string()),
        read("Zero is the single digit 0.", "0"),
        read("One digit.", "7"),
        read("The largest value: 2^64 - 1.", "18446744073709551615"),
    ];
    let refuse = |description: &str, text: &str| {
        assert!(parse_timestamp(text).is_none(), "{text:?} must not be a timestamp");
        RefusedText { description: description.into(), text: text.into() }
    };
    let timestamp_rejections = vec![
        refuse("Empty.", ""),
        refuse("A plus sign.", &format!("+{now}")),
        refuse("A minus sign.", "-1"),
        refuse("A leading zero.", &format!("0{now}")),
        refuse("Two zeros.", "00"),
        refuse("A fraction.", &format!("{now}.0")),
        refuse("An exponent.", "1.8e12"),
        refuse("A space before the digits.", &format!(" {now}")),
        refuse("A space after the digits.", &format!("{now} ")),
        refuse("Digit separators.", "1_800_000_031_000"),
        refuse("Hexadecimal.", &format!("{now:#x}")),
        refuse("Seconds with a unit.", "1800000031s"),
        refuse("One more than the largest value: 2^64.", "18446744073709551616"),
        refuse("Twenty-one digits.", "118446744073709551615"),
        refuse("Digits that are not ASCII (Arabic-Indic one and eight).", "\u{661}\u{668}"),
        refuse("A date.", "2027-01-15T08:00:31Z"),
    ];

    PhoneRequestFile {
        description: "Signed HTTPS requests from a phone to the relay (docs/protocol/05-phone-api.md).".into(),
        notes: vec![
            "The signature is Ed25519 (RFC 8032) over the concatenation of signing_input_parts.".into(),
            "The timestamp header is plain decimal digits: no sign, no leading zero, no white space. The \
             signature header is base64url without padding."
                .into(),
            "timestamps and timestamp_rejections are about the text of the Latch-Timestamp header only. A relay \
             refuses a request whose header is in timestamp_rejections before it looks at the signature."
                .into(),
            "These vectors check the signature only. A relay also rejects a timestamp more than 300000 ms from its \
             own clock."
                .into(),
            "All keys are fake test values.".into(),
        ],
        auth_secret_hex: hex::encode(fixtures::PHONE_AUTH_SECRET),
        auth_public_hex: hex::encode(auth.public()),
        vectors: vec![get, get_lower, post, put, stop],
        rejections,
        timestamps,
        timestamp_rejections,
    }
}

/// Checks `vectors/phone-request.json` against the libraries.
pub fn verify_phone_request(file: &PhoneRequestFile) -> Result<(), String> {
    let auth = SigningIdentity::from_bytes(&unhex_n(&file.auth_secret_hex)?);
    if hex::encode(auth.public()) != file.auth_public_hex {
        return Err("public key differs".into());
    }
    for v in &file.vectors {
        let input =
            request_signing_input(&v.method, &v.path_and_query, v.timestamp_unix_ms, &v.device_id, v.body.as_bytes());
        if hex::encode(&input) != v.signing_input_hex || join(&v.signing_input_parts)? != input {
            return Err(format!("{}: signing input differs", v.name));
        }
        if hex::encode(Sha256::digest(v.body.as_bytes())) != v.body_sha256_hex {
            return Err(format!("{}: body hash differs", v.name));
        }
        if hex::encode(auth.sign(&input)) != v.signature_hex {
            return Err(format!("{}: signature differs", v.name));
        }
        // What a relay does with the headers it received.
        let header = |name: &str| {
            v.headers
                .iter()
                .find(|h| h.name == name)
                .map(|h| h.value.clone())
                .ok_or_else(|| format!("{}: header {name} is missing", v.name))
        };
        let timestamp =
            parse_timestamp(&header(HEADER_TIMESTAMP)?).ok_or_else(|| format!("{}: bad timestamp", v.name))?;
        if timestamp != v.timestamp_unix_ms {
            return Err(format!("{}: the header holds another time", v.name));
        }
        let signature = latch_proto::encoding::b64_decode(&header(HEADER_SIGNATURE)?).map_err(|e| e.to_string())?;
        let relay_input =
            request_signing_input(&v.method, &v.path_and_query, timestamp, &header(HEADER_DEVICE)?, v.body.as_bytes());
        verify_signature(&auth.public(), &relay_input, &signature)
            .map_err(|e| format!("{}: headers do not verify: {e}", v.name))?;
    }
    for r in &file.rejections {
        let input =
            request_signing_input(&r.method, &r.path_and_query, r.timestamp_unix_ms, &r.device_id, r.body.as_bytes());
        match verify_signature(&unhex(&r.auth_public_hex)?, &input, &unhex(&r.signature_hex)?) {
            Ok(()) => return Err(format!("{}: verified, but must fail", r.name)),
            Err(e) if crypto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!("{}: failed with {}, expected {}", r.name, crypto_error_name(&e), r.expected_error))
            }
        }
    }
    for t in &file.timestamps {
        match parse_timestamp(&t.text) {
            Some(value) if value.to_string() == t.unix_ms => {}
            Some(value) => return Err(format!("timestamp {:?}: read as {value}, expected {}", t.text, t.unix_ms)),
            None => return Err(format!("timestamp {:?}: refused", t.text)),
        }
    }
    for r in &file.timestamp_rejections {
        if let Some(value) = parse_timestamp(&r.text) {
            return Err(format!("timestamp {:?}: read as {value}, but must be refused", r.text));
        }
    }
    Ok(())
}
