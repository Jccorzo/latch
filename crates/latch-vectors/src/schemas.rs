//! JSON Schemas for the wire types, generated from `latch-proto`.

use latch_proto::card::{CardContent, CardPush, CardState, CardText};
use latch_proto::command::{Command, SignedCommand};
use latch_proto::decision::{Decision, SignedDecision};
use latch_proto::event::Event;
use latch_proto::local::{ActionInput, Operation, Outcome, Request, Response};
use latch_proto::notice::SessionBrokenNotice;
use latch_proto::pairing::DeviceDescription;
use latch_proto::phone::{
    DecisionRequest, DeviceEventsResponse, ErrorBody, MessageRequest, PairCompleteRequest, PhoneMessage,
    PushRegistration, SessionBrokenRequest, WebPushKey, WorkstationMessage,
};
use latch_proto::push::PushBody;
use latch_proto::relay::{RelayFrame, WorkstationFrame};
use schemars::{schema_for, Schema};

use crate::json::sorted_pretty;

/// Every top-level wire type: the file name under `schemas/`, and its schema.
/// Types used only inside these appear under `$defs` of the files that use
/// them.
pub fn all() -> Vec<(&'static str, Schema)> {
    vec![
        ("event.json", schema_for!(Event)),
        ("decision.json", schema_for!(Decision)),
        ("signed-decision.json", schema_for!(SignedDecision)),
        ("command.json", schema_for!(Command)),
        ("signed-command.json", schema_for!(SignedCommand)),
        ("device-description.json", schema_for!(DeviceDescription)),
        ("workstation-frame.json", schema_for!(WorkstationFrame)),
        ("relay-frame.json", schema_for!(RelayFrame)),
        ("card-state.json", schema_for!(CardState)),
        ("card-content.json", schema_for!(CardContent)),
        ("card-push.json", schema_for!(CardPush)),
        ("pair-complete-request.json", schema_for!(PairCompleteRequest)),
        ("push-registration.json", schema_for!(PushRegistration)),
        ("web-push-key.json", schema_for!(WebPushKey)),
        ("push-body.json", schema_for!(PushBody)),
        ("device-events-response.json", schema_for!(DeviceEventsResponse)),
        ("decision-request.json", schema_for!(DecisionRequest)),
        ("message-request.json", schema_for!(MessageRequest)),
        ("session-broken-notice.json", schema_for!(SessionBrokenNotice)),
        ("session-broken-request.json", schema_for!(SessionBrokenRequest)),
        ("error-body.json", schema_for!(ErrorBody)),
        ("workstation-message.json", schema_for!(WorkstationMessage)),
        ("phone-message.json", schema_for!(PhoneMessage)),
        ("local-request.json", schema_for!(Request)),
        ("local-response.json", schema_for!(Response)),
        // Flattened into `CardRequest`, `Request` and `Response`: these would
        // otherwise not appear under their own names.
        ("card-text.json", schema_for!(CardText)),
        ("local-operation.json", schema_for!(Operation)),
        ("local-outcome.json", schema_for!(Outcome)),
        ("local-action-input.json", schema_for!(ActionInput)),
    ]
}

/// The schema files: path under `docs/protocol/`, and contents.
pub fn generate() -> Vec<(String, String)> {
    all()
        .into_iter()
        .map(|(name, schema)| {
            let value = serde_json::to_value(&schema).expect("schema serialises");
            (format!("schemas/{name}"), sorted_pretty(&value))
        })
        .collect()
}

/// Names of every type a schema file defines: its own title and the keys of
/// its `$defs`.
pub fn defined_names() -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for (_, schema) in all() {
        let value = serde_json::to_value(&schema).expect("schema serialises");
        if let Some(title) = value.get("title").and_then(|t| t.as_str()) {
            names.insert(title.to_owned());
        }
        if let Some(defs) = value.get("$defs").and_then(|d| d.as_object()) {
            names.extend(defs.keys().cloned());
        }
    }
    names
}
