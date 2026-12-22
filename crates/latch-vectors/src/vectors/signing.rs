//! Vectors for the two Ed25519 signatures: the workstation's relay login and
//! the phone's HTTPS requests.

use latch_crypto::keys::{verify_signature, SigningIdentity};
use latch_proto::encoding::b64_encode;
use latch_proto::phone::{request_signing_input, HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP};
use latch_proto::relay::{hello_signing_input, RelayFrame, WorkstationFrame};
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

    RelayHelloFile {
        description: "The workstation's login to the relay (docs/protocol/02-relay.md).".into(),
        notes: vec![
            "The signature is Ed25519 (RFC 8032) over the concatenation of signing_input_parts.".into(),
            "Ed25519 signatures are deterministic, so signature_hex can be compared byte for byte.".into(),
            "All keys are fake test values.".into(),
        ],
        vectors: vec![vector],
        rejections,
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
pub fn generate_phone_request(decision_body: &str) -> PhoneRequestFile {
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

    PhoneRequestFile {
        description: "Signed HTTPS requests from a phone to the relay (docs/protocol/05-phone-api.md).".into(),
        notes: vec![
            "The signature is Ed25519 (RFC 8032) over the concatenation of signing_input_parts.".into(),
            "The timestamp header is shown as decimal digits and the signature header as base64url without padding."
                .into(),
            "These vectors check the signature only. A relay also rejects a timestamp more than 300000 ms from its \
             own clock."
                .into(),
            "All keys are fake test values.".into(),
        ],
        auth_secret_hex: hex::encode(fixtures::PHONE_AUTH_SECRET),
        auth_public_hex: hex::encode(auth.public()),
        vectors: vec![get, get_lower, post],
        rejections,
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
        let timestamp: u64 = header(HEADER_TIMESTAMP)?.parse().map_err(|_| format!("{}: bad timestamp", v.name))?;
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
    Ok(())
}
