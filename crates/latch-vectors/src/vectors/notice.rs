//! Vectors for the "session broken" notice.

use latch_crypto::keys::SigningIdentity;
use latch_crypto::notice::{check_session_broken, notice_allowed, sign_session_broken};
use latch_crypto::session::Role;
use latch_proto::notice::{NoticeSender, SessionBrokenNotice, SESSION_BROKEN_MIN_INTERVAL_MS};
use serde::{Deserialize, Serialize};

use crate::fixtures;
use crate::parts::{crypto_error_name, join, unhex, Part, Parts};
use crate::vectors::envelope::session;

/// Contents of `vectors/notice.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Workstation identifier of the receiver's session.
    pub workstation_id: String,
    /// Device identifier of the receiver's session.
    pub device_id: String,
    /// Session identifier of the receiver's session.
    pub session_id_hex: String,
    /// The workstation's identity key: secret half (fake).
    pub identity_secret_hex: String,
    /// The workstation's identity key: public half.
    pub identity_public_hex: String,
    /// The phone's request key (`auth_key`): secret half (fake).
    pub auth_secret_hex: String,
    /// The phone's request key: public half.
    pub auth_public_hex: String,
    /// Notices that MUST be accepted.
    pub vectors: Vec<NoticeVector>,
    /// Notices that MUST be ignored.
    pub rejections: Vec<NoticeRejection>,
    /// The limit on sending.
    pub rate_limit: Vec<RateLimitCase>,
}

/// One notice and how it is signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// Who receives and checks the notice: `workstation` or `phone`.
    pub receiver: String,
    /// The signing input, split into fields.
    pub signing_input_parts: Vec<Part>,
    /// The signing input.
    pub signing_input_hex: String,
    /// The Ed25519 signature.
    pub signature_hex: String,
    /// The notice as it travels.
    pub notice: SessionBrokenNotice,
}

/// One notice that must be ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// Who receives and checks the notice: `workstation` or `phone`.
    pub receiver: String,
    /// The notice.
    pub notice: SessionBrokenNotice,
    /// The error the check returns.
    pub expected_error: String,
}

/// One question to the sending limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitCase {
    /// What the case shows.
    pub description: String,
    /// When the party last sent a notice about this device, or null.
    pub last_sent_unix_ms: Option<u64>,
    /// The party's clock now.
    pub now_unix_ms: u64,
    /// Whether it may send one now.
    pub allowed: bool,
}

fn role(name: &str) -> Result<Role, String> {
    match name {
        "workstation" => Ok(Role::Workstation),
        "phone" => Ok(Role::Phone),
        other => Err(format!("unknown role {other}")),
    }
}

fn parts(notice: &SessionBrokenNotice) -> Parts {
    Parts::new()
        .raw("label", b"latch/v1/session-broken\0")
        .field("workstation_id", notice.workstation_id.as_bytes())
        .field("device_id", notice.device_id.as_bytes())
        .raw("sender", &[notice.sender.signing_byte()])
        .raw("session_id", &notice.session_id)
        .raw("sent_at_unix_ms", &notice.sent_at_unix_ms.to_be_bytes())
}

/// Builds the file.
pub fn generate() -> NoticeFile {
    let workstation_id = fixtures::workstation_id();
    let device_id = fixtures::device_id();
    let identity = fixtures::identity();
    let auth = fixtures::phone_auth();
    let other = SigningIdentity::from_bytes(&fixtures::OTHER_SIGNING_SECRET);
    let sent_at = fixtures::ISSUED_AT;

    let sign = |key: &SigningIdentity, sender: Role, workstation: &str, device: &str, id: [u8; 16]| {
        sign_session_broken(key, sender, workstation, device, id, sent_at)
    };
    let vector = |name: &str, description: &str, receiver: &str, notice: SessionBrokenNotice| NoticeVector {
        name: name.into(),
        description: description.into(),
        receiver: receiver.into(),
        signing_input_parts: parts(&notice).into_vec(),
        signing_input_hex: hex::encode(notice.signing_input()),
        signature_hex: hex::encode(&notice.signature),
        notice,
    };
    let from_workstation = sign(&identity, Role::Workstation, &workstation_id, &device_id, fixtures::SESSION_ID);
    let from_phone = sign(&auth, Role::Phone, &workstation_id, &device_id, fixtures::SESSION_ID);
    let vectors = vec![
        vector(
            "from_workstation",
            "The workstation could not use an envelope of the session. Signed with its identity key; the phone \
             checks it.",
            "phone",
            from_workstation.clone(),
        ),
        vector(
            "from_phone",
            "The phone could not use an envelope of the session. Signed with its request key (auth_key); the \
             workstation checks it.",
            "workstation",
            from_phone.clone(),
        ),
    ];

    let reject =
        |name: &str, description: &str, receiver: &str, notice: SessionBrokenNotice, error: &str| NoticeRejection {
            name: name.into(),
            description: description.into(),
            receiver: receiver.into(),
            notice,
            expected_error: error.into(),
        };
    let changed = |change: &dyn Fn(&mut SessionBrokenNotice)| {
        let mut notice = from_workstation.clone();
        change(&mut notice);
        notice
    };
    let rejections = vec![
        reject(
            "signed_by_another_key",
            "Signed by a key that is not the workstation's identity key.",
            "phone",
            sign(&other, Role::Workstation, &workstation_id, &device_id, fixtures::SESSION_ID),
            "signature",
        ),
        reject(
            "signed_by_the_phones_key_as_workstation",
            "Signed by the phone's own request key, and said to come from the workstation.",
            "phone",
            sign(&auth, Role::Workstation, &workstation_id, &device_id, fixtures::SESSION_ID),
            "signature",
        ),
        reject(
            "time_changed",
            "The time was changed after signing.",
            "phone",
            changed(&|n| n.sent_at_unix_ms += 1),
            "signature",
        ),
        reject(
            "signature_bit",
            "One bit of the signature is flipped.",
            "phone",
            changed(&|n| n.signature[10] ^= 1),
            "signature",
        ),
        reject(
            "signature_short",
            "The signature is 63 bytes.",
            "phone",
            changed(&|n| n.signature.truncate(63)),
            "signature",
        ),
        reject(
            "sender_relabelled",
            "A genuine notice from the phone, with its sender changed to the workstation and shown to the phone. \
             The sender is signed.",
            "phone",
            {
                let mut notice = from_phone.clone();
                notice.sender = NoticeSender::Workstation;
                notice
            },
            "signature",
        ),
        reject(
            "own_notice_reflected",
            "The phone's own genuine notice, sent back to the phone. A notice counts only when it comes from the \
             other side.",
            "phone",
            from_phone.clone(),
            "notice",
        ),
        reject(
            "own_notice_reflected_to_workstation",
            "The workstation's own genuine notice, sent back to the workstation.",
            "workstation",
            from_workstation.clone(),
            "notice",
        ),
        reject(
            "another_session",
            "Correctly signed by the workstation, about a session identifier the phone does not hold now: an \
             earlier session, or one that never existed. It says nothing about the current session.",
            "phone",
            sign(&identity, Role::Workstation, &workstation_id, &device_id, fixtures::OTHER_SESSION_ID),
            "notice",
        ),
        reject(
            "another_device",
            "Correctly signed by the workstation, about another of its devices.",
            "phone",
            sign(&identity, Role::Workstation, &workstation_id, &fixtures::other_device_id(), fixtures::SESSION_ID),
            "notice",
        ),
        reject(
            "another_workstation",
            "Correctly signed, and names another workstation.",
            "phone",
            sign(
                &identity,
                Role::Workstation,
                &fixtures::id(latch_proto::ids::WORKSTATION_PREFIX, 9),
                &device_id,
                fixtures::SESSION_ID,
            ),
            "notice",
        ),
        reject(
            "from_phone_signed_by_another_key",
            "Shown to the workstation, and not signed by the device's request key.",
            "workstation",
            sign(&other, Role::Phone, &workstation_id, &device_id, fixtures::SESSION_ID),
            "signature",
        ),
    ];

    let limit = |description: &str, last: Option<u64>, now: u64| RateLimitCase {
        description: description.into(),
        last_sent_unix_ms: last,
        now_unix_ms: now,
        allowed: notice_allowed(last, now),
    };
    let rate_limit = vec![
        limit("No notice was sent about this device yet.", None, sent_at),
        limit("One was sent this very millisecond.", Some(sent_at), sent_at),
        limit(
            "One was sent a millisecond less than ten minutes ago.",
            Some(sent_at),
            sent_at + SESSION_BROKEN_MIN_INTERVAL_MS - 1,
        ),
        limit("One was sent exactly ten minutes ago.", Some(sent_at), sent_at + SESSION_BROKEN_MIN_INTERVAL_MS),
        limit(
            "The clock was set back since the last one: that does not hold a notice back.",
            Some(sent_at),
            sent_at - 1,
        ),
    ];

    NoticeFile {
        description: "The \"session broken\" notice: its signing input, its checks, and the limit on sending \
                      (docs/protocol/03-envelope.md)."
            .into(),
        notes: vec![
            "The receiver holds a session with the identifiers given at the top. envelope.json uses the same \
             session."
                .into(),
            "A notice from the workstation is checked with the identity public key; a notice from the phone with \
             the auth public key."
                .into(),
            "The checks run in this order: the pairing named, the sender, the session identifier, the signature. \
             The first three fail with `notice`, the last with `signature`."
                .into(),
            "A notice that fails any check is ignored: nothing is marked, shown or sent.".into(),
            "Ed25519 signatures are deterministic, so an implementation reproduces `signature_hex` exactly.".into(),
            "All keys are fake test values.".into(),
        ],
        workstation_id,
        device_id,
        session_id_hex: hex::encode(fixtures::SESSION_ID),
        identity_secret_hex: hex::encode(fixtures::IDENTITY_SECRET),
        identity_public_hex: hex::encode(identity.public()),
        auth_secret_hex: hex::encode(fixtures::PHONE_AUTH_SECRET),
        auth_public_hex: hex::encode(auth.public()),
        vectors,
        rejections,
        rate_limit,
    }
}

/// Checks every case in the file against `latch-crypto`.
pub fn verify(file: &NoticeFile) -> Result<(), String> {
    let receiver = |name: &str| -> Result<_, String> {
        let role = role(name)?;
        let key = match role {
            Role::Phone => unhex(&file.identity_public_hex)?,
            Role::Workstation => unhex(&file.auth_public_hex)?,
        };
        let id: [u8; 16] = crate::parts::unhex_n(&file.session_id_hex)?;
        Ok((session(role, &file.workstation_id, &file.device_id, &id, &[1; 32], &[2; 32]), key))
    };
    for v in &file.vectors {
        let (session, key) = receiver(&v.receiver)?;
        check_session_broken(&v.notice, &session, &key).map_err(|e| format!("{}: {e}", v.name))?;
        let input = join(&v.signing_input_parts)?;
        if input != v.notice.signing_input() || hex::encode(&input) != v.signing_input_hex {
            return Err(format!("{}: the signing input differs", v.name));
        }
        if input != parts(&v.notice).bytes() {
            return Err(format!("{}: the signing input is not the documented layout", v.name));
        }
        if hex::encode(&v.notice.signature) != v.signature_hex {
            return Err(format!("{}: signature_hex is not the notice's signature", v.name));
        }
        // The published secret key reproduces the signature.
        let secret = match v.notice.sender {
            NoticeSender::Workstation => &file.identity_secret_hex,
            NoticeSender::Phone => &file.auth_secret_hex,
        };
        let signer = SigningIdentity::from_bytes(&crate::parts::unhex_n(secret)?);
        if hex::encode(signer.sign(&input)) != v.signature_hex {
            return Err(format!("{}: the secret key gives another signature", v.name));
        }
    }
    for r in &file.rejections {
        let (session, key) = receiver(&r.receiver)?;
        match check_session_broken(&r.notice, &session, &key) {
            Ok(()) => return Err(format!("{}: accepted, but must be ignored", r.name)),
            Err(e) if crypto_error_name(&e) == r.expected_error => {}
            Err(e) => {
                return Err(format!(
                    "{}: refused with {}, expected {}",
                    r.name,
                    crypto_error_name(&e),
                    r.expected_error
                ))
            }
        }
    }
    for case in &file.rate_limit {
        if notice_allowed(case.last_sent_unix_ms, case.now_unix_ms) != case.allowed {
            return Err(format!("rate limit: {:?} is wrong", case.description));
        }
    }
    Ok(())
}
