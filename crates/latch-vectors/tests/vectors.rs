//! Loads the committed vector files and checks every vector against
//! `latch-proto` and `latch-crypto`, including that each negative vector
//! fails for the stated reason.

use latch_crypto::session::Role;
use latch_crypto::CryptoError;
use latch_proto::card::{CARD_STEPS_AHEAD_MAX, SEALED_CARD_FULL_LEN, SEALED_CARD_SHORT_LEN};
use latch_vectors::vectors::{
    blob, card, command, decision, digest, envelope, identifiers, notice, pairing, signing, unknown,
};
use latch_vectors::{docs_dir, fixtures, manual, Vectors};

fn committed() -> Vectors {
    Vectors::load(&docs_dir()).expect("vector files are present and well formed")
}

#[test]
fn pairing_vectors_hold() {
    let file = committed().pairing;
    pairing::verify(&file).unwrap();
    assert!(file.vectors.len() >= 2 && file.handshake_rejections.len() >= 10 && file.link_rejections.len() >= 10);
    assert_eq!(file.vectors[0].expected.envelopes.len(), 4);
    assert_eq!(file.vectors[0].expected.code.len(), 6);
    assert!(file.vectors[0].expected.code.bytes().all(|b| b.is_ascii_digit()));
    // Both public keys of the device description have vectors that must be
    // refused, and so does the device identifier.
    let errors: std::collections::BTreeSet<&str> =
        file.handshake_rejections.iter().map(|r| r.expected_error.as_str()).collect();
    for required in ["handshake", "pairing_payload", "device_key: decision_key", "device_key: auth_key"] {
        assert!(errors.contains(required), "no handshake rejection with {required}");
    }
    // The link rules each have a refused link.
    let names: Vec<&str> = file.link_rejections.iter().map(|r| r.name.as_str()).collect();
    for required in [
        "relay_http_not_loopback",
        "relay_with_user_info",
        "relay_with_query",
        "relay_with_fragment",
        "relay_without_host",
        "empty_slot",
        "empty_workstation",
        "slot_with_slash",
        "web_form_without_host",
    ] {
        assert!(names.contains(&required), "no link rejection named {required}");
    }
}

#[test]
fn envelope_vectors_hold() {
    let file = committed().envelope;
    envelope::verify(&file).unwrap();
    // The file must cover both directions, late delivery, and the named
    // kinds of failure.
    assert!(file.seal.iter().any(|v| v.sender == "workstation") && file.seal.iter().any(|v| v.sender == "phone"));
    let names: Vec<&str> = file.rejections.iter().map(|r| r.name.as_str()).collect();
    for required in [
        "header_sequence_number",
        "ciphertext_altered",
        "receiver_has_another_device_id",
        "replay",
        "too_far_ahead",
        "forged_far_ahead",
        "too_old",
    ] {
        assert!(names.contains(&required), "no rejection named {required}");
    }
    // Jumps of exactly 256, 257, 10000, 65536 and 65537, each from a fresh
    // receiver.
    for (name, first_seq, opens) in [
        ("jump_of_256", 256, true),
        ("jump_of_257", 257, true),
        ("jump_of_10000", 10_000, true),
        ("jump_of_65536", 65_536, true),
        ("jump_of_65537", 65_537, false),
    ] {
        let sequence = file.sequences.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no sequence {name}"));
        let first = &sequence.steps[0];
        assert_eq!(first.seq, first_seq);
        assert_eq!(first.payload_hex.is_some(), opens, "{name}");
        assert!(first.skipped_after.iter().map(|r| r[1] - r[0] + 1).sum::<u64>() <= 256);
    }
    // After a gap of 10,000 the session works: the next message opens, and
    // the 256 numbers before the jump still have keys.
    let gap = file.sequences.iter().find(|s| s.name == "jump_of_10000").unwrap();
    assert_eq!(gap.steps[0].skipped_after, vec![[9_744, 9_999]]);
    assert!(gap.steps.iter().any(|s| s.seq == 10_001 && s.payload_hex.is_some()));
    assert!(gap.steps.iter().any(|s| s.seq == 9_744 && s.payload_hex.is_some()));
    assert!(gap.steps.iter().any(|s| s.seq == 9_743 && s.expected_error.as_deref() == Some("too_old: 9743")));
    // A late envelope inside the stored window opens; one outside does not.
    let long = file.sequences.iter().find(|s| s.name == "jump_of_65536").unwrap();
    assert!(long.steps.iter().any(|s| s.seq == 65_280 && s.payload_hex.is_some()));
    assert!(long.steps.iter().any(|s| s.seq == 65_279 && s.expected_error.as_deref() == Some("too_old: 65279")));
}

#[test]
fn decision_vectors_hold() {
    let file = committed().decision;
    decision::verify(&file).unwrap();
    let errors: std::collections::BTreeSet<&str> = file.rejections.iter().map(|r| r.expected_error.as_str()).collect();
    // Every way a decision can be refused has at least one vector.
    for required in [
        "wrong_target",
        "bad_signature",
        "action_changed",
        "files_changed",
        "expired",
        "not_accepted",
        "presence_required",
        "incomplete",
        "unexpected_field",
        "invalid_grant",
        "decided_before_issued",
    ] {
        assert!(errors.contains(required), "no rejection with {required}");
    }
    // The names are the wire names of the refusal a phone is sent.
    let reasons: std::collections::BTreeSet<&str> =
        latch_proto::phone::RefusalReason::CHECKS.iter().map(|r| r.as_wire()).collect();
    assert_eq!(errors, reasons);
    // The presence rule is shown from each side, and the notice exception.
    let names: Vec<&str> = file.rejections.iter().map(|r| r.name.as_str()).collect();
    for required in [
        "altered_user_presence",
        "high_risk_without_biometric",
        "decision_from_a_locked_device",
        "revert_without_biometric",
        "diff_approval_without_biometric",
    ] {
        assert!(names.contains(&required), "no rejection named {required}");
    }
    assert!(file.vectors.iter().any(|v| v.name == "acknowledge_high_risk_without_biometric"));
    // Edited arguments are signed as text: one accepted text that no JSON
    // library would write, the same arguments written again under the old
    // signature, and texts that are not read at all.
    let odd = file.vectors.iter().find(|v| v.name == "edit_args_text_as_written").expect("the vector exists");
    let odd_text = odd.signed.decision.edited_args.as_ref().unwrap().as_str();
    for part in ["1.2e2", "18446744073709551616", "1.0", "-0", "\\u00e9", "\u{e9}", "\n"] {
        assert!(odd_text.contains(part), "the text lacks {part:?}");
    }
    assert!(hex::encode(odd_text.as_bytes()).len() > 2 && odd.signing_input_hex.contains(&hex::encode(odd_text)));
    for required in [
        "edited_args_keys_reordered",
        "edited_args_number_rewritten",
        "edited_args_parsed_and_written_again",
        "edit_args_null",
        "approve_with_null_edited_args",
    ] {
        assert!(names.contains(&required), "no rejection named {required}");
    }
    let unreadable: Vec<&str> = file.unreadable.iter().map(|u| u.name.as_str()).collect();
    for required in ["edited_args_duplicate_key", "edited_args_not_json", "edited_args_as_a_json_object"] {
        assert!(unreadable.contains(&required), "no unreadable decision named {required}");
    }
}

/// A file in which a refused text became an accepted one, or the other way
/// round, does not pass.
#[test]
fn command_vectors_hold() {
    let file = committed().command;
    command::verify(&file).unwrap();
    // One rejection or more for each check, by its name on the wire.
    let errors: std::collections::BTreeSet<&str> = file.rejections.iter().map(|r| r.expected_error.as_str()).collect();
    let reasons: std::collections::BTreeSet<&str> =
        latch_proto::command::CommandRefusal::CHECKS.iter().map(|r| r.as_wire()).collect();
    assert_eq!(errors, reasons);
    // The example session is the one of the example event, so an app can
    // build this stop from that event.
    let event = committed().decision.events["approval_medium"].clone();
    let agent = event.agent.expect("the example event has an agent");
    let stop = &file.vectors.iter().find(|v| v.name == "stop").expect("the vector exists").signed.command;
    assert_eq!((stop.harness.as_str(), stop.session_id.as_str()), (agent.harness.as_str(), agent.session_id.as_str()));
    // A signature on a decision, by the same key, is none on a command.
    let mut mixed = file.vectors[0].signed.clone();
    mixed.signature = committed().decision.vectors[0].signed.signature.clone();
    let key = hex::decode(&file.decision_public_sec1_hex).unwrap();
    assert!(latch_crypto::command::verify_signature(&mixed, &key).is_err());

    // `verify` notices a file that is wrong.
    let mut wrong = committed().command;
    wrong.vectors[0].signed.command.session_id.push('x');
    assert!(command::verify(&wrong).unwrap_err().contains("signing input"));
    let mut wrong = committed().command;
    wrong.rejections[0].signed = wrong.vectors[0].signed.clone();
    assert!(command::verify(&wrong).unwrap_err().contains("must be refused"));
    let mut wrong = committed().command;
    wrong.unreadable[0].input = serde_json::to_string(&wrong.vectors[0].signed).unwrap();
    assert!(command::verify(&wrong).unwrap_err().contains("must not be"));
}

#[test]
fn json_text_vectors_cannot_be_swapped() {
    let file = committed().digest;
    assert!(file.json_text_accepted.len() >= 12 && file.json_text_refused.len() >= 25);
    for reason in ["not_json", "duplicate_key", "too_deep"] {
        assert!(file.json_text_refused.iter().any(|r| r.expected_error == reason), "no text refused as {reason}");
    }
    let mut swapped = file.clone();
    swapped.json_text_refused[0].text = swapped.json_text_accepted[0].text.clone();
    assert!(digest::verify(&swapped).unwrap_err().contains("accepted, but must be refused"));
    let mut swapped = file.clone();
    swapped.json_text_accepted[0].text = file.json_text_refused[0].text.clone();
    assert!(digest::verify(&swapped).unwrap_err().contains("refused"));
    let mut other_reason = file.clone();
    other_reason.json_text_refused[0].expected_error = "too_deep".into();
    assert!(digest::verify(&other_reason).is_err());
    let mut readable = file.clone();
    readable.unreadable_actions[0].action_json = file.actions[0].action_json.clone();
    assert!(digest::verify(&readable).unwrap_err().contains("read as an action"));
    // One value written in several ways: every way has its own digest.
    let group = file.different_digests.iter().find(|g| g.contains(&"full_other_key_order".to_owned())).unwrap();
    assert!(group.len() >= 6);
}

#[test]
fn digest_vectors_hold() {
    digest::verify(&committed().digest).unwrap();
}

/// The limit of an inline patch does not follow from what a push carries,
/// but from what an envelope does: whatever characters a patch holds, the
/// event it is in is a message that can be sealed.
#[test]
fn the_largest_inline_diff_fits_in_an_envelope() {
    use latch_proto::event::INLINE_PATCH_MAX_BYTES;
    let event = fixtures::approval_event_with_largest_inline_diff();
    let hunks = event.diff_summary.as_ref().unwrap().inline_hunks.as_ref().unwrap();
    assert_eq!(hunks.patch().unwrap().len(), INLINE_PATCH_MAX_BYTES);
    let message = latch_vectors::examples::event_message(event);
    assert!(message.len() > 6 * INLINE_PATCH_MAX_BYTES, "the patch takes the most room it can");
    let payload = latch_proto::phone::MESSAGE_SIGNATURE_LEN + message.len();
    assert!(payload <= latch_crypto::session::MAX_PAYLOAD, "{payload} bytes");
}

/// The example 05-phone-api.md and 07-events.md give: a diff of 40 changed
/// lines makes the event too long for a push, and compressed it fits.
#[test]
fn a_diff_of_40_lines_travels_in_a_push_only_compressed() {
    use latch_crypto::session::{deflated_envelope_len, signed_envelope_len};
    use latch_proto::push::PUSH_ENVELOPE_MAX_BYTES;
    let message = latch_vectors::examples::event_message(fixtures::approval_event_with_long_inline_diff());
    assert!(signed_envelope_len(message.len()) > PUSH_ENVELOPE_MAX_BYTES);
    assert!(deflated_envelope_len(&message) <= PUSH_ENVELOPE_MAX_BYTES);
}

/// What a phone is shown is not what the digest covers when the action was
/// scrubbed.
#[test]
fn a_redacted_action_does_not_hash_to_the_digest_in_its_event() {
    let event = fixtures::approval_event_redacted();
    let shown = event.action.as_ref().unwrap();
    assert!(shown.redacted && event.redacted);
    assert_eq!(event.integrity.action_sha256, Some(fixtures::action_with_secret().digest()));
    assert_ne!(event.integrity.action_sha256, Some(shown.digest()));
    assert!(!event.capabilities.can_edit_args);
}

#[test]
fn relay_hello_vectors_hold() {
    let file = committed().relay_hello;
    signing::verify_relay_hello(&file).unwrap();
    assert!(file.signing_hosts.len() >= 10 && file.signing_host_rejections.len() >= 10);
    assert!(file.websocket_addresses.len() >= 5 && file.websocket_address_rejections.len() >= 10);
    assert!(file.websocket_hello_mismatches.len() >= 3);
    // Some URL keeps its port and some URL drops it.
    assert!(file.signing_hosts.iter().any(|h| h.relay_host.ends_with(":8443")));
    assert!(file.signing_hosts.iter().any(|h| h.url.contains(":443") && !h.relay_host.contains(':')));
}

#[test]
fn unknown_value_vectors_hold() {
    let file = committed().unknown;
    unknown::verify(&file).unwrap();
    // One kept case for each open enumeration, and the decision kind that
    // must be refused.
    for name in [
        "event_type",
        "risk_level",
        "hunk_encoding",
        "device_platform",
        "error_code_in_a_frame",
        "relay_frame",
        "workstation_frame",
        "workstation_message",
        "phone_message",
    ] {
        let case = file.cases.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no case {name}"));
        assert_eq!(case.expect, unknown::Expect::Kept, "{name}");
        assert!(case.input.contains(&case.unknown_value), "{name}");
    }
    let refused = file.cases.iter().find(|c| c.name == "decision_kind").unwrap();
    assert_eq!(refused.expect, unknown::Expect::Refused);
    // A changed file is caught: a kept case that is refused, and a refused
    // case that is read.
    let mut broken = file.clone();
    broken.cases[0].input = "{}".into();
    assert!(unknown::verify(&broken).is_err());
    let mut broken = file.clone();
    broken.cases.iter_mut().find(|c| c.name == "decision_kind").unwrap().input = r#"{"type":"stop_request"}"#.into();
    assert!(unknown::verify(&broken).is_err());
    let mut broken = file;
    broken.risk_order.swap(3, 4);
    assert!(unknown::verify(&broken).is_err());
}

#[test]
fn identifier_vectors_hold() {
    let file = committed().identifiers;
    identifiers::verify(&file).unwrap();
    assert!(file.generated.len() >= 5 && file.accepted.len() >= 5 && file.refused.len() >= 10);
    // Every identifier in every other example passes the rule too.
    for id in [
        fixtures::workstation_id(),
        fixtures::device_id(),
        fixtures::other_device_id(),
        fixtures::slot_id(),
        fixtures::event_id(),
        fixtures::blob_id(),
    ] {
        assert!(latch_proto::ids::is_valid_id(&id), "{id}");
    }
}

#[test]
fn phone_request_vectors_hold() {
    let file = committed().phone_request;
    signing::verify_phone_request(&file).unwrap();
    // The lower-case method case must really be the same signature.
    assert_eq!(file.vectors[0].signature_hex, file.vectors[1].signature_hex);
    assert_ne!(file.vectors[0].method, file.vectors[1].method);
    assert!(file.timestamps.len() >= 3 && file.timestamp_rejections.len() >= 10);
    // What the lenient standard parser would take and the header rule does
    // not: these are the cases that tell the two apart.
    let lenient: Vec<&str> =
        file.timestamp_rejections.iter().map(|r| r.text.as_str()).filter(|text| text.parse::<u64>().is_ok()).collect();
    assert!(lenient.len() >= 3, "only {lenient:?} separate the rule from a plain integer parse");
}

#[test]
fn push_registration_vectors_hold() {
    use latch_vectors::vectors::push;
    let file = committed().push;
    push::verify(&file).unwrap();
    // Every service is read, and every answer of the order rule appears.
    for service in ["apns", "fcm", "web_push", "none"] {
        assert!(file.registrations.iter().any(|c| c.service == service), "{service}");
    }
    for outcome in ["newer", "same", "stale"] {
        assert!(file.order.iter().any(|c| c.expected == outcome), "{outcome}");
    }
    assert!(file.rejections.len() >= 20 && file.endpoint_rejections.len() >= 20);
    // The request vector that registers push carries the example
    // registration of this file.
    let request = committed().phone_request;
    let put = request.vectors.iter().find(|v| v.name == "put_push_token").expect("a push-token request vector");
    let web_push = file.registrations.iter().find(|c| c.name == "web_push").unwrap();
    assert_eq!(put.body, web_push.json);

    // `verify` notices a file that is wrong.
    let mut wrong = file.clone();
    wrong.rejections[0].json = wrong.registrations[0].json.clone();
    assert!(push::verify(&wrong).unwrap_err().contains("must be refused"));
    let mut wrong = file.clone();
    wrong.registrations[0].json = wrong.rejections[2].json.clone();
    assert!(push::verify(&wrong).unwrap_err().contains("refused"));
    let mut wrong = file.clone();
    wrong.registrations[0].service = "fcm".into();
    assert!(push::verify(&wrong).unwrap_err().contains("another service"));
    let mut wrong = file.clone();
    wrong.endpoint_rejections[0].text = wrong.endpoints[0].clone();
    assert!(push::verify(&wrong).unwrap_err().contains("must be refused"));
    let mut wrong = file.clone();
    wrong.endpoints[0] = wrong.endpoint_rejections[2].text.clone();
    assert!(push::verify(&wrong).is_err());
    let mut wrong = file.clone();
    let stale = wrong.order.iter_mut().find(|c| c.expected == "stale").unwrap();
    stale.expected = "newer".into();
    assert!(push::verify(&wrong).unwrap_err().contains("expected newer"));
    let mut wrong = file.clone();
    let same = wrong.order.iter_mut().find(|c| c.expected == "same").unwrap();
    same.timestamp_unix_ms -= 1;
    assert!(push::verify(&wrong).unwrap_err().contains("expected same"));
}

#[test]
fn blob_vectors_hold() {
    blob::verify(&committed().blob).unwrap();
}

#[test]
fn card_vectors_hold() {
    let v = committed();
    let file = &v.card;
    card::verify(file).unwrap();
    // The key is bound to the session of envelope.json.
    assert_eq!(file.session_id_hex, v.envelope.session_id_hex);
    // Each status in both forms, and nothing about a state in its length.
    assert_eq!(file.sealed.len(), 12);
    for state in &file.sealed {
        let len = if state.form == "full" { SEALED_CARD_FULL_LEN } else { SEALED_CARD_SHORT_LEN };
        assert_eq!(state.sealed_hex.len(), 2 * len, "{}", state.name);
    }
    // Both sides of the limit, and of the step the phone holds.
    let (held, reach) = (file.held_step, file.held_step + CARD_STEPS_AHEAD_MAX);
    assert_eq!(file.sealed.iter().map(|state| state.step).max(), Some(reach));
    assert_eq!(file.steps.iter().map(|keys| keys.step).max(), Some(reach + 1));
    let refused = |name: &str| file.rejections.iter().find(|r| r.name == name).unwrap().expected_error.as_str();
    assert_eq!(refused("past_the_limit"), "too_far_ahead");
    assert_eq!(refused("an_earlier_step"), format!("too_old: {}", held - 1));
    // A yes is offered to what shows all it is, and to nothing else.
    let offered: Vec<&str> = file.approvals.iter().filter(|c| c.can_approve).map(|c| c.name.as_str()).collect();
    assert_eq!(offered, ["as_it_is", "several_lines", "other_letters"]);
    assert_eq!(file.approvals.len(), 15);
    assert!(file.hidden_characters.contains(&["2028".to_owned(), "202E".to_owned()]));
    let news = |name: &str| file.news.iter().find(|case| case.name == name).expect(name).news.as_str();
    assert_eq!(news("the_first"), "newer");
    assert_eq!(news("as_far_ahead_as_clocks_differ"), "newer");
    assert_eq!(news("further_ahead"), "clocks_differ");
    assert_eq!(news("the_kept_one_is_as_far_ahead_as_clocks_differ"), "older");
    assert_eq!(news("the_kept_one_is_further_ahead"), "newer");
    // Every way a question can stand in a state is there, and only the one
    // that says all of it is `whole`.
    let says = |name: &str| {
        let case = file.questions.iter().find(|case| case.name == name).expect(name);
        let state: serde_json::Value = serde_json::from_str(&case.full_text).unwrap();
        state["question"]["text"].as_str().unwrap().to_owned()
    };
    assert_eq!(says("whole"), "whole");
    assert_eq!(says("with_a_diff"), "path");
    assert_eq!(says("with_a_secret_hidden"), "command");
    assert_eq!(says("command_fits_alone"), "command");
    assert_eq!(says("command_does_not_fit"), "not_here");
    assert_eq!(says("no_action"), "not_here");
}

#[test]
fn verification_notices_a_wrong_vector() {
    // The checks above would be worthless if `verify` accepted anything.
    // Change one value in each file and expect a complaint.
    let mut v = committed();
    v.pairing.vectors[0].expected.code = "000000".into();
    assert!(pairing::verify(&v.pairing).unwrap_err().contains("code differs"));

    let mut v = committed();
    v.pairing.handshake_rejections[0].handshake_hex = v.pairing.vectors[0].expected.handshake_hex.clone();
    assert!(pairing::verify(&v.pairing).unwrap_err().contains("must be refused"));

    let mut v = committed();
    v.envelope.seal[0].message_key_hex = "00".repeat(32);
    assert!(envelope::verify(&v.envelope).unwrap_err().contains("key derivation"));

    let mut v = committed();
    v.envelope.rejections[0].expected_error = "authentication".into();
    assert!(envelope::verify(&v.envelope).unwrap_err().contains("expected authentication"));

    // Signed messages: a signature that is not the key's, and a "refused"
    // payload that is in fact the workstation's own message.
    let mut v = committed();
    v.envelope.signed_messages.messages[0].signature_hex = "00".repeat(64);
    assert!(envelope::verify(&v.envelope).unwrap_err().contains("signature differs"));
    let mut v = committed();
    let honest = v.envelope.signed_messages.messages[0].clone();
    v.envelope.signed_messages.rejections[0].envelope_hex = honest.envelope_hex;
    v.envelope.signed_messages.rejections[0].payload_hex = honest.payload_hex;
    assert!(envelope::verify(&v.envelope).unwrap_err().contains("must be refused"));
    let mut v = committed();
    v.envelope.signed_messages.rejections[1].expected_error = "authentication".into();
    assert!(envelope::verify(&v.envelope).unwrap_err().contains("expected authentication"));

    let mut v = committed();
    v.envelope.sequences[0].steps[0].skipped_after.clear();
    assert!(envelope::verify(&v.envelope).unwrap_err().contains("receiver state"));

    let mut v = committed();
    v.decision.rejections[0].signed = v.decision.vectors[0].signed.clone();
    v.decision.rejections[0].event = v.decision.vectors[0].event.clone();
    assert!(decision::verify(&v.decision).unwrap_err().contains("must be refused"));

    let mut v = committed();
    v.decision.vectors[0].signed.decision.decided_at_unix_ms += 1;
    assert!(decision::verify(&v.decision).is_err());

    let mut v = committed();
    v.digest.actions[0].sha256_hex = "00".repeat(32);
    assert!(digest::verify(&v.digest).unwrap_err().contains("digest differs"));

    let mut v = committed();
    v.relay_hello.vectors[0].relay_host = "other.example".into();
    assert!(signing::verify_relay_hello(&v.relay_hello).is_err());

    let mut v = committed();
    v.phone_request.rejections[0].method = "POST".into();
    assert!(signing::verify_phone_request(&v.phone_request).unwrap_err().contains("must fail"));

    let mut v = committed();
    v.blob.rejections[0].ciphertext_hex = v.blob.vectors[0].ciphertext_hex.clone();
    assert!(blob::verify(&v.blob).unwrap_err().contains("must be refused"));

    let mut v = committed();
    v.pairing.link_rejections[0].url = v.pairing.vectors[0].expected.app_url.clone();
    assert!(pairing::verify(&v.pairing).unwrap_err().contains("must be refused"));

    let mut v = committed();
    v.relay_hello.signing_hosts[0].relay_host.push_str(":443");
    assert!(signing::verify_relay_hello(&v.relay_hello).unwrap_err().contains("gives the host"));

    let mut v = committed();
    v.relay_hello.signing_host_rejections[0].text = "https://relay.example".into();
    assert!(signing::verify_relay_hello(&v.relay_hello).unwrap_err().contains("must be refused"));

    // The WebSocket address: one that names another workstation, a refused
    // one that names one after all, and a "mismatch" that is none.
    let mut v = committed();
    v.relay_hello.websocket_addresses[0].workstation_id = "wks_other".into();
    assert!(signing::verify_relay_hello(&v.relay_hello).unwrap_err().contains("names"));
    let mut v = committed();
    v.relay_hello.vectors[0].websocket_path_and_query = "/v1/ws".into();
    assert!(signing::verify_relay_hello(&v.relay_hello).is_err());
    let mut v = committed();
    v.relay_hello.websocket_address_rejections[0].text = "/v1/ws?workstation_id=wks_1".into();
    assert!(signing::verify_relay_hello(&v.relay_hello).unwrap_err().contains("must be refused"));
    let mut v = committed();
    v.relay_hello.websocket_hello_mismatches[0].hello_workstation_id = "wks_1".into();
    assert!(signing::verify_relay_hello(&v.relay_hello).unwrap_err().contains("same workstation"));

    let mut v = committed();
    v.phone_request.timestamp_rejections[0].text = "17".into();
    assert!(signing::verify_phone_request(&v.phone_request).unwrap_err().contains("must be refused"));

    let mut v = committed();
    v.phone_request.timestamps[0].text.insert(0, '0');
    assert!(signing::verify_phone_request(&v.phone_request).unwrap_err().contains("refused"));

    let mut v = committed();
    v.identifiers.generated[0].unix_ms += 1;
    assert!(identifiers::verify(&v.identifiers).unwrap_err().contains("another identifier"));

    let mut v = committed();
    v.identifiers.refused[0].text = "dev_1".into();
    assert!(identifiers::verify(&v.identifiers).unwrap_err().contains("must be refused"));

    // A device identifier that is one character off its key's.
    let mut v = committed();
    let last = v.identifiers.device_ids[0].device_id.pop().unwrap();
    v.identifiers.device_ids[0].device_id.push(if last == '0' { '1' } else { '0' });
    assert!(identifiers::verify(&v.identifiers).unwrap_err().contains("another device identifier"));

    // A mismatch case that in fact matches.
    let mut v = committed();
    v.identifiers.device_id_mismatches[0].device_id = v.identifiers.device_ids[0].device_id.clone();
    assert!(identifiers::verify(&v.identifiers).unwrap_err().contains("does not belong"));

    // A notice that is said to be refused and is genuine.
    let mut v = committed();
    v.notice.rejections[0].notice = v.notice.vectors[0].notice.clone();
    assert!(notice::verify(&v.notice).unwrap_err().contains("must be ignored"));

    // A notice with another time than the one that was signed.
    let mut v = committed();
    v.notice.vectors[0].notice.sent_at_unix_ms += 1;
    assert!(notice::verify(&v.notice).is_err());

    // A refusal that is said to call for a notice and does not.
    let mut v = committed();
    let replay = v.envelope.rejections.iter_mut().find(|r| r.name == "replay").unwrap();
    replay.calls_for_notice = true;
    assert!(envelope::verify(&v.envelope).unwrap_err().contains("calls_for_notice"));

    // The card: another key, a "refused" state that opens, a reading and a
    // question that are something else, and a push that names another device.
    let mut v = committed();
    v.card.steps[1].chain_key_hex = "45".repeat(32);
    assert!(card::verify(&v.card).unwrap_err().contains("the chain key differs"));
    let mut v = committed();
    v.card.steps[1].seal_key_hex = v.card.steps[1].chain_key_hex.clone();
    assert!(card::verify(&v.card).unwrap_err().contains("the key that seals differs"));
    let mut v = committed();
    v.card.sealed[0].sealed_hex = v.card.sealed[2].sealed_hex.clone();
    assert!(card::verify(&v.card).unwrap_err().contains("the sealed state differs"));
    let mut v = committed();
    v.card.false_questions[0].reads_as = v.card.false_questions[0].text.clone();
    assert!(card::verify(&v.card).unwrap_err().contains("the question is offered"));
    let mut v = committed();
    v.card.approvals[4].can_approve = true;
    assert!(card::verify(&v.card).unwrap_err().contains("another answer is offered"));
    let mut v = committed();
    v.card.hidden_characters.remove(3);
    assert!(card::verify(&v.card).unwrap_err().contains("other characters are hidden"));
    let mut v = committed();
    v.card.news[0].news = "older".into();
    assert!(card::verify(&v.card).unwrap_err().contains("it is newer"));
    let mut v = committed();
    v.card.rejections[0].sealed_hex = v.card.sealed[0].sealed_hex.clone();
    assert!(card::verify(&v.card).unwrap_err().contains("opened"));
    let mut v = committed();
    v.card.reading[0].reads_as = v.card.reading[0].reads_as.replace("unknown", "done");
    assert!(card::verify(&v.card).unwrap_err().contains("read as something else"));
    let mut v = committed();
    v.card.questions[0].full_text = v.card.questions[1].full_text.clone();
    assert!(card::verify(&v.card).unwrap_err().contains("another text"));
    let mut v = committed();
    v.card.pushes[0].device_id = "dev_other".into();
    assert!(card::verify(&v.card).unwrap_err().contains("read as something else"));

    // Another card key than the handshake gives.
    let mut v = committed();
    v.pairing.vectors[0].expected.card_key_hex = "00".repeat(32);
    assert!(pairing::verify(&v.pairing).unwrap_err().contains("card key"));

    // Another session identifier than the handshake gives.
    let mut v = committed();
    v.pairing.vectors[0].expected.session_id_hex = "00".repeat(16);
    assert!(pairing::verify(&v.pairing).unwrap_err().contains("session identifier"));
}

#[test]
fn notice_vectors_hold() {
    let file = committed().notice;
    notice::verify(&file).unwrap();
    assert_eq!(file.vectors.len(), 2);
    assert!(file.rejections.len() >= 10);
    assert!(file.rate_limit.iter().any(|c| c.allowed) && file.rate_limit.iter().any(|c| !c.allowed));
    // The notices are about the session of envelope.json, and the refusals
    // there say which ones lead to a notice.
    let envelopes = committed().envelope;
    assert_eq!(file.session_id_hex, envelopes.session_id_hex);
    let calling: Vec<&str> =
        envelopes.rejections.iter().filter(|r| r.calls_for_notice).map(|r| r.expected_error.as_str()).collect();
    assert!(calling.contains(&"unknown_session") && calling.contains(&"too_far_ahead"));
    assert!(calling.iter().all(|e| ["unknown_session", "too_far_ahead"].contains(e)));
}

#[test]
fn committed_vectors_equal_generated_vectors() {
    // `tests/current.rs` compares file text. This compares parsed values, so
    // a failure names the file that changed.
    let committed = committed();
    let generated = Vectors::generate();
    assert_eq!(committed.pairing, generated.pairing, "pairing.json");
    assert_eq!(committed.envelope, generated.envelope, "envelope.json");
    assert_eq!(committed.decision, generated.decision, "decision.json");
    assert_eq!(committed.command, generated.command, "command.json");
    assert_eq!(committed.digest, generated.digest, "action-digest.json");
    assert_eq!(committed.relay_hello, generated.relay_hello, "relay-hello.json");
    assert_eq!(committed.phone_request, generated.phone_request, "phone-request.json");
    assert_eq!(committed.blob, generated.blob, "blob.json");
    assert_eq!(committed.identifiers, generated.identifiers, "identifiers.json");
    assert_eq!(committed.notice, generated.notice, "notice.json");
    assert_eq!(committed.push, generated.push, "push-registration.json");
    assert_eq!(committed.push_body, generated.push_body, "push-body.json");
    assert_eq!(committed.card, generated.card, "card.json");
}

/// A phone-side session at position 0 with the envelope file's chain keys.
fn phone() -> latch_crypto::session::Session {
    envelope::session(
        Role::Phone,
        &fixtures::workstation_id(),
        &fixtures::device_id(),
        &fixtures::SESSION_ID,
        &fixtures::CHAIN_WORKSTATION_TO_PHONE,
        &fixtures::CHAIN_PHONE_TO_WORKSTATION,
    )
}

#[test]
fn size_limits_are_as_documented() {
    // These cases are too large to publish as vectors, so they are built
    // here. The specification states: a payload of up to 65536 bytes is
    // accepted, and a body of more than 65536 + 512 + 16 bytes is refused
    // before any key is derived.
    let workstation_id = fixtures::workstation_id();
    let device_id = fixtures::device_id();
    let key = manual::message_key(&fixtures::CHAIN_WORKSTATION_TO_PHONE);
    let header = manual::header(0, &fixtures::SESSION_ID, 0, 0);
    let aad = manual::associated_data(&header, &workstation_id, &device_id);
    let nonce = [0u8; 24];

    let largest = vec![7u8; 65_536];
    let envelope = manual::seal_framed(&key, &header, &nonce, &aad, &manual::frame(&largest));
    assert_eq!(envelope.len(), 31 + 24 + 65_536 + 512 + 16);
    assert_eq!(phone().open_payload(&envelope).unwrap(), largest);

    // The receiver's limit is on the body, not the payload. A payload that
    // still frames to 65536 + 512 bytes opens, although no sender built on
    // the library would seal it.
    let widest = vec![7u8; 65_536 + 507];
    let same_size = manual::seal_framed(&key, &header, &nonce, &aad, &manual::frame(&widest));
    assert_eq!(same_size.len(), envelope.len());
    assert_eq!(phone().open_payload(&same_size).unwrap(), widest);

    // One more block of authentic, correctly framed plaintext is refused.
    let too_big = manual::seal_framed(&key, &header, &nonce, &aad, &manual::frame(&vec![7u8; 65_536 + 508]));
    assert_eq!(too_big.len(), envelope.len() + 512);
    let mut receiver = phone();
    let before = receiver.to_bytes();
    assert_eq!(receiver.open_payload(&too_big), Err(CryptoError::TooLarge));
    assert_eq!(receiver.to_bytes(), before);

    // The sender refuses a payload of 65537 bytes.
    let mut sender = envelope::session(
        Role::Workstation,
        &workstation_id,
        &device_id,
        &fixtures::SESSION_ID,
        &fixtures::CHAIN_WORKSTATION_TO_PHONE,
        &fixtures::CHAIN_PHONE_TO_WORKSTATION,
    );
    assert_eq!(sender.seal_with_nonce(&vec![0u8; 65_537], [0; 24]), Err(CryptoError::TooLarge));
    // What a workstation sends starts with a 64-byte signature, so its
    // longest message is 64 bytes shorter than the longest payload.
    let identity = fixtures::identity();
    let sign = |input: &[u8]| identity.sign(input);
    assert!(sender.prepare_seal_signed(&vec![b'a'; 65_536 - 64], &sign).is_ok());
    assert_eq!(sender.prepare_seal_signed(&vec![b'a'; 65_536 - 63], &sign).map(|_| ()), Err(CryptoError::TooLarge));
}

#[test]
fn a_random_nonce_gives_the_same_plaintext() {
    // The vectors fix the nonce. A real sender does not; the receiver must
    // not care.
    let file = committed().envelope;
    let mut sender = envelope::session(
        Role::Workstation,
        &file.workstation_id,
        &file.device_id,
        &fixtures::SESSION_ID,
        &fixtures::CHAIN_WORKSTATION_TO_PHONE,
        &fixtures::CHAIN_PHONE_TO_WORKSTATION,
    );
    let published = &file.signed_messages.messages[0];
    let identity = fixtures::identity();
    let sealed = sender.seal_signed(published.message.as_bytes(), &|input| identity.sign(input)).unwrap();
    assert_ne!(hex::encode(&sealed), published.envelope_hex);
    assert_eq!(sealed.len() * 2, published.envelope_hex.len());
    // The signature does not depend on the nonce: the payload is the same.
    assert_eq!(hex::encode(phone().open_payload(&sealed).unwrap()), published.payload_hex);
    assert_eq!(phone().open_signed(&sealed, &identity.public()).unwrap(), published.message.as_bytes());
}
