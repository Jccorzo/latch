//! Vectors for commands: signing a stop, and the checks on one.

use latch_crypto::command::{check, check_unsigned, verify_signature};
use latch_crypto::decision::SoftwareDecisionKey;
use latch_proto::command::{Command, CommandKind, SignedCommand, MAX_COMMAND_LIFETIME_MS, MAX_COMMAND_NAME_BYTES};
use latch_proto::decision::UserPresence;
use latch_proto::phone::MAX_CLOCK_SKEW_MS;
use serde::{Deserialize, Serialize};

use crate::fixtures;
use crate::parts::{join, unhex, unhex_n, Part, Parts};

/// Contents of `vectors/command.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// P-256 secret decision key of the paired device (fake), 32 bytes. It
    /// signs every command, as it signs every decision.
    pub decision_secret_hex: String,
    /// Its public key: SEC1 uncompressed point, 65 bytes.
    pub decision_public_sec1_hex: String,
    /// Identifier of the workstation that checks.
    pub workstation_id: String,
    /// Identifier of the paired device.
    pub device_id: String,
    /// Commands that MUST be accepted.
    pub vectors: Vec<CommandVector>,
    /// Commands that MUST be refused.
    pub rejections: Vec<CommandRejection>,
    /// Texts that MUST NOT be read as a signed command at all.
    pub unreadable: Vec<UnreadableCommand>,
}

/// One command and how it is signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The workstation's clock at the check.
    pub now_unix_ms: u64,
    /// The signing input, split into fields.
    pub signing_input_parts: Vec<Part>,
    /// The signing input.
    pub signing_input_hex: String,
    /// The ES256 signature, ASN.1 DER.
    pub signature_der_hex: String,
    /// The command as it travels.
    pub signed: SignedCommand,
}

/// One command that must be refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The decision key the workstation stored for the device.
    pub decision_key_hex: String,
    /// The workstation's clock at the check.
    pub now_unix_ms: u64,
    /// The command.
    pub signed: SignedCommand,
    /// The reason the check gives: a `CommandRefusal`.
    pub expected_error: String,
}

/// One text that is not a signed command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadableCommand {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The JSON text.
    pub input: String,
}

fn parts(command: &Command) -> Parts {
    Parts::new()
        .raw("label", b"latch/v1/command\0")
        .field("command_id", command.command_id.as_bytes())
        .field("workstation_id", command.workstation_id.as_bytes())
        .field("device_id", command.device_id.as_bytes())
        .field("command", command.command.as_wire().as_bytes())
        .field("harness", command.harness.as_bytes())
        .field("session_id", command.session_id.as_bytes())
        .raw("issued_at_unix_ms", &command.issued_at_unix_ms.to_be_bytes())
        .raw("expires_at_unix_ms", &command.expires_at_unix_ms.to_be_bytes())
        .field("nonce", &command.nonce)
        .field("user_presence", command.user_presence.as_wire().as_bytes())
}

/// The example stop: the user stops the agent of the example event.
pub fn stop() -> Command {
    let agent = fixtures::agent();
    Command {
        command_id: fixtures::command_id(),
        workstation_id: fixtures::workstation_id(),
        device_id: fixtures::device_id(),
        command: CommandKind::Stop,
        harness: agent.harness,
        session_id: agent.session_id,
        issued_at_unix_ms: fixtures::DECIDED_AT,
        expires_at_unix_ms: fixtures::DECIDED_AT + MAX_COMMAND_LIFETIME_MS,
        nonce: vec![0x0c; 16],
        user_presence: UserPresence::DeviceUnlocked,
    }
}

/// Builds the file.
pub fn generate() -> CommandFile {
    let key = fixtures::decision_key();
    let now = fixtures::DECIDED_AT + 1_000;
    let vector = |name: &str, description: &str, now_unix_ms: u64, command: Command| {
        let signing_input = parts(&command);
        let signed = key.sign_command(command);
        CommandVector {
            name: name.into(),
            description: description.into(),
            now_unix_ms,
            signing_input_hex: hex::encode(signing_input.bytes()),
            signing_input_parts: signing_input.into_vec(),
            signature_der_hex: hex::encode(&signed.signature.sig),
            signed,
        }
    };
    let changed = |change: &dyn Fn(&mut Command)| {
        let mut command = stop();
        change(&mut command);
        command
    };
    let expires = stop().expires_at_unix_ms;
    let vectors = vec![
        vector("stop", "The user stops the agent of the example event, from an unlocked phone.", now, stop()),
        vector(
            "stop_with_biometric",
            "A biometric check is more than a stop needs.",
            now,
            changed(&|c| c.user_presence = UserPresence::Biometric),
        ),
        vector(
            "stop_names_other_than_ascii",
            "The names are signed as the bytes of their UTF-8, and compared as they are.",
            now,
            changed(&|c| {
                c.harness = "caf\u{e9}".into();
                c.session_id = "\u{30bb}\u{30c3}\u{30b7}\u{30e7}\u{30f3} 1".into();
            }),
        ),
        vector(
            "stop_from_a_clock_ahead",
            "Given five minutes in the future, by the workstation's clock: the allowance for clocks that differ.",
            fixtures::DECIDED_AT - MAX_CLOCK_SKEW_MS,
            stop(),
        ),
        vector(
            "stop_in_its_last_moment",
            "Five minutes after `expires_at_unix_ms`: the same allowance, at the other end.",
            expires + MAX_CLOCK_SKEW_MS,
            stop(),
        ),
    ];

    let mut rejections = Vec::new();
    let mut add = |name: &str, description: &str, now_unix_ms: u64, signed: SignedCommand, error: &str| {
        rejections.push(CommandRejection {
            name: name.into(),
            description: description.into(),
            decision_key_hex: hex::encode(key.public_sec1()),
            now_unix_ms,
            signed,
            expected_error: error.into(),
        });
    };
    let signed = |change: &dyn Fn(&mut Command)| key.sign_command(changed(change));
    // A genuine command that somebody changed after it was signed.
    let altered = |change: &dyn Fn(&mut Command)| {
        let mut signed = key.sign_command(stop());
        change(&mut signed.command);
        signed
    };
    let other_workstation = fixtures::id(latch_proto::ids::WORKSTATION_PREFIX, 9);
    add(
        "other_workstation",
        "Signed for another workstation.",
        now,
        signed(&|c| c.workstation_id = other_workstation.clone()),
        "wrong_target",
    );
    add(
        "other_device",
        "Names another device than the one whose session it came in.",
        now,
        signed(&|c| c.device_id = fixtures::other_device_id()),
        "wrong_target",
    );
    let of_another_key = fixtures::other_decision_key().sign_command(stop());
    add("another_key", "Signed by a key that is not the device's decision key.", now, of_another_key, "bad_signature");
    let mut flipped = key.sign_command(stop());
    let last = flipped.signature.sig.len() - 1;
    flipped.signature.sig[last] ^= 1;
    add("signature_bit", "One bit of the signature is flipped.", now, flipped, "bad_signature");
    let mut empty = key.sign_command(stop());
    empty.signature.sig.clear();
    add("signature_empty", "The signature is empty.", now, empty, "bad_signature");
    type Change<'a> = (&'a str, &'a str, &'a dyn Fn(&mut Command));
    let changes: [Change<'_>; 7] = [
        ("altered_command_id", "The identifier was changed after signing: the same stop, a second time.", &|c| {
            c.command_id = fixtures::id(latch_proto::ids::COMMAND_PREFIX, 9);
        }),
        ("altered_session", "The session was changed after signing: another agent would stop.", &|c| {
            c.session_id.push('x');
        }),
        ("altered_harness", "The harness was changed after signing.", &|c| c.harness.push('x')),
        (
            "moved_boundary",
            "A character moved from the harness to the session. Each field is signed with its length.",
            &|c| {
                let last = c.harness.pop().expect("the harness has a name");
                c.session_id.insert(0, last);
            },
        ),
        ("altered_expiry", "The life was made longer after signing.", &|c| c.expires_at_unix_ms += 1),
        ("altered_time", "The time it was given was changed after signing.", &|c| c.issued_at_unix_ms += 1),
        ("altered_presence", "The user presence was changed after signing.", &|c| {
            c.user_presence = UserPresence::Biometric;
        }),
    ];
    for (name, description, change) in changes {
        add(name, description, now, altered(change), "bad_signature");
    }
    let late = expires + MAX_CLOCK_SKEW_MS + 1;
    add("expired", "One millisecond after the allowance for clocks.", late, signed(&|_| ()), "expired");
    add(
        "expired_and_altered",
        "Both too old and changed. The signature is looked at first.",
        late,
        altered(&|c| c.session_id.push('x')),
        "bad_signature",
    );
    add(
        "given_in_the_future",
        "Given one millisecond further in the future than the allowance for clocks.",
        fixtures::DECIDED_AT - MAX_CLOCK_SKEW_MS - 1,
        signed(&|_| ()),
        "issued_in_future",
    );
    add(
        "lives_too_long",
        "One millisecond longer than ten minutes.",
        now,
        signed(&|c| c.expires_at_unix_ms += 1),
        "invalid_lifetime",
    );
    add(
        "ends_when_it_begins",
        "`expires_at_unix_ms` is `issued_at_unix_ms`.",
        now,
        signed(&|c| c.expires_at_unix_ms = c.issued_at_unix_ms),
        "invalid_lifetime",
    );
    add(
        "ends_before_it_begins",
        "`expires_at_unix_ms` is before `issued_at_unix_ms`.",
        now,
        signed(&|c| c.expires_at_unix_ms = c.issued_at_unix_ms - 1),
        "invalid_lifetime",
    );
    add(
        "from_a_locked_device",
        "Nobody unlocked the phone.",
        now,
        signed(&|c| c.user_presence = UserPresence::None),
        "presence_required",
    );
    add("nonce_too_short", "A nonce of 15 bytes.", now, signed(&|c| c.nonce.truncate(15)), "incomplete");
    add("no_session", "It names no session.", now, signed(&|c| c.session_id.clear()), "incomplete");
    add("no_harness", "It names no harness.", now, signed(&|c| c.harness.clear()), "incomplete");
    add(
        "session_name_too_long",
        "A session name one byte over the limit.",
        now,
        signed(&|c| c.session_id = "s".repeat(MAX_COMMAND_NAME_BYTES + 1)),
        "incomplete",
    );
    add(
        "identifier_not_valid",
        "An identifier with a character identifiers do not have.",
        now,
        signed(&|c| c.command_id = "cmd/1".into()),
        "incomplete",
    );

    let text = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut value = serde_json::to_value(key.sign_command(stop())).expect("a command serialises");
        change(&mut value);
        serde_json::to_string(&value).expect("a value serialises")
    };
    let unreadable = |name: &str, description: &str, input: String| UnreadableCommand {
        name: name.into(),
        description: description.into(),
        input,
    };
    let unreadable = vec![
        unreadable(
            "another_command",
            "A command this version does not know. It is refused as `unsupported`, not guessed at.",
            text(&|v| v["command"] = "START".into()),
        ),
        unreadable(
            "no_signature",
            "A command without a signature.",
            text(&|v| {
                v.as_object_mut().expect("an object").remove("signature");
            }),
        ),
        unreadable(
            "no_expiry",
            "A command that does not say when it stops counting.",
            text(&|v| {
                v.as_object_mut().expect("an object").remove("expires_at_unix_ms");
            }),
        ),
        unreadable(
            "nonce_with_padding",
            "The nonce as base64url with padding.",
            text(&|v| v["nonce"] = format!("{}==", v["nonce"].as_str().expect("a text")).into()),
        ),
    ];

    CommandFile {
        description: "Stopping an agent: the signing input, the signature and the checks. See \
                      docs/protocol/04-decisions.md, \"Stopping an agent at any time\"."
            .into(),
        notes: vec![
            "The keys are fake: each is one byte repeated.".into(),
            "The signatures are deterministic (RFC 6979), so that the file is the same each time. A phone's \
             keystore gives another valid signature each time."
                .into(),
            "`now_unix_ms` is the workstation's clock.".into(),
            "A workstation carries out a command with the same `command_id` once. That rule needs what the \
             workstation remembers, so it is not in this file."
                .into(),
        ],
        decision_secret_hex: hex::encode(fixtures::PHONE_DECISION_SECRET),
        decision_public_sec1_hex: hex::encode(key.public_sec1()),
        workstation_id: fixtures::workstation_id(),
        device_id: fixtures::device_id(),
        vectors,
        rejections,
        unreadable,
    }
}

/// Checks the file against `latch-proto` and `latch-crypto`.
pub fn verify(file: &CommandFile) -> Result<(), String> {
    let key = SoftwareDecisionKey::from_bytes(&unhex_n(&file.decision_secret_hex)?).map_err(|e| e.to_string())?;
    if hex::encode(key.public_sec1()) != file.decision_public_sec1_hex {
        return Err("the public key is not the secret key's".into());
    }
    let public = key.public_sec1();
    for v in &file.vectors {
        let input = unhex(&v.signing_input_hex)?;
        if v.signed.command.signing_input() != input || join(&v.signing_input_parts)? != input {
            return Err(format!("{}: the signing input differs", v.name));
        }
        if hex::encode(&v.signed.signature.sig) != v.signature_der_hex {
            return Err(format!("{}: the signature differs from the one in the command", v.name));
        }
        verify_signature(&v.signed, &public).map_err(|e| format!("{}: {e}", v.name))?;
        check(&v.signed, &file.workstation_id, &file.device_id, &public, v.now_unix_ms)
            .map_err(|e| format!("{}: refused with {}", v.name, e.as_wire()))?;
    }
    for r in &file.rejections {
        let stored = unhex(&r.decision_key_hex)?;
        let refused = check(&r.signed, &file.workstation_id, &file.device_id, &stored, r.now_unix_ms);
        match &refused {
            Ok(()) => return Err(format!("{}: accepted, but must be refused", r.name)),
            Err(e) if e.as_wire() == r.expected_error => {}
            Err(e) => return Err(format!("{}: refused with {}, expected {}", r.name, e.as_wire(), r.expected_error)),
        }
        // Every other rule holds without the signature as well.
        if r.expected_error != "bad_signature" {
            let unsigned = check_unsigned(&r.signed.command, &file.workstation_id, &file.device_id, r.now_unix_ms);
            if unsigned != refused {
                return Err(format!("{}: the unsigned check says something else", r.name));
            }
        }
    }
    for u in &file.unreadable {
        if serde_json::from_str::<SignedCommand>(&u.input).is_ok() {
            return Err(format!("{}: read, but must not be", u.name));
        }
    }
    Ok(())
}
