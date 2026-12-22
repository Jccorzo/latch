//! What the hook prints for Codex to read.
//!
//! Codex reads one JSON object from standard output. The shapes below are
//! the ones in Codex's generated schema files
//! (`permission-request.command.output.schema.json` and
//! `pre-tool-use.command.output.schema.json`). Both schemas refuse unknown
//! fields, so nothing else is ever printed.
//!
//! Printing nothing and exiting with success means "no decision": Codex then
//! handles the action as if no hook were installed.

use latch_proto::local::{GateOutcome, Verdict};
use serde_json::{json, Value};

use crate::claude::deny_reason;

/// Shown to the model when the phone approved changed arguments that cannot
/// be handed to Codex. Running the unchanged action would run something the
/// user did not approve, so the action is denied instead.
pub const EDIT_NOT_APPLIED: &str = "Latch: the user approved a changed version of this action, but the change could \
                                    not be applied, so the action was not run. Ask the user what to run instead.";

/// Turns the daemon's answer into the line to print for a
/// `PermissionRequest` hook. `None` means print nothing, which leaves the
/// decision to Codex's own approval prompt.
///
/// Codex accepts `allow` and `deny` here. It refuses an answer that carries
/// `updatedInput`, so an approval with changed arguments is printed as a
/// denial with an explanation.
pub fn permission_request_output(outcome: &GateOutcome) -> Option<String> {
    let decision = match outcome.verdict {
        Verdict::Deny => {
            json!({"behavior": "deny", "message": deny_reason(outcome.decided_by, outcome.reason.as_deref())})
        }
        Verdict::Allow if outcome.edited_args.is_some() => json!({"behavior": "deny", "message": EDIT_NOT_APPLIED}),
        Verdict::Allow => json!({"behavior": "allow"}),
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    Some(line(json!({"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": decision}})))
}

/// Turns the daemon's answer into the line to print for a `PreToolUse` hook.
/// `None` means print nothing, and the tool call goes ahead.
///
/// In Codex a `PreToolUse` hook can stop a call (`deny`) or replace its
/// input (`allow` with `updatedInput`). A plain `allow` is not an answer
/// Codex accepts from this event, so nothing is printed for it.
pub fn pre_tool_use_output(outcome: &GateOutcome) -> Option<String> {
    let deny = |reason: String| json!({"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason});
    let specific = match outcome.verdict {
        Verdict::Deny => deny(deny_reason(outcome.decided_by, outcome.reason.as_deref())),
        Verdict::Allow => match &outcome.edited_args {
            None => return None,
            Some(edited) if edited.is_object() => {
                json!({"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": edited})
            }
            Some(_) => deny(EDIT_NOT_APPLIED.to_owned()),
        },
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    Some(line(json!({"hookSpecificOutput": specific})))
}

fn line(value: Value) -> String {
    serde_json::to_string(&value).expect("hook output always serialises")
}

#[cfg(test)]
mod tests {
    use latch_proto::local::DecidedBy;

    use super::*;

    fn outcome(verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>, edited: Option<Value>) -> GateOutcome {
        GateOutcome {
            verdict,
            decided_by,
            reason: reason.map(str::to_owned),
            edited_args: edited,
            event_id: None,
            stop_run: false,
        }
    }

    #[test]
    fn ask_prints_nothing_for_both_events() {
        for decided_by in [DecidedBy::Present, DecidedBy::Timeout, DecidedBy::Offline, DecidedBy::Quota] {
            let answer = outcome(Verdict::Ask, decided_by, Some("ignored"), Some(json!({"command": "ls"})));
            assert_eq!(permission_request_output(&answer), None);
            assert_eq!(pre_tool_use_output(&answer), None);
        }
    }

    #[test]
    fn permission_request_allow_and_deny_are_one_json_line() {
        let allow = permission_request_output(&outcome(Verdict::Allow, DecidedBy::Phone, None, None)).unwrap();
        assert!(!allow.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&allow).unwrap(),
            json!({"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": {"behavior": "allow"}}})
        );
        let deny =
            permission_request_output(&outcome(Verdict::Deny, DecidedBy::Phone, Some("say \"no\"\nthen stop"), None))
                .unwrap();
        assert!(!deny.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&deny).unwrap(),
            json!({"hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": {"behavior": "deny", "message": "User feedback via Latch: say \"no\"\nthen stop"}
            }})
        );
    }

    #[test]
    fn permission_request_never_carries_updated_input() {
        let answer = outcome(Verdict::Allow, DecidedBy::Phone, None, Some(json!({"command": "npm run lint"})));
        let parsed: Value = serde_json::from_str(&permission_request_output(&answer).unwrap()).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["decision"], json!({"behavior": "deny", "message": EDIT_NOT_APPLIED}));
    }

    #[test]
    fn pre_tool_use_prints_only_what_codex_accepts() {
        // A plain allow is not printed.
        assert_eq!(pre_tool_use_output(&outcome(Verdict::Allow, DecidedBy::Policy, None, None)), None);
        let deny = pre_tool_use_output(&outcome(Verdict::Deny, DecidedBy::Policy, Some("no force pushes"), None));
        assert_eq!(
            serde_json::from_str::<Value>(&deny.unwrap()).unwrap(),
            json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "Blocked by the user's Latch policy: no force pushes"
            }})
        );
        let edited = json!({"command": "git push"});
        let rewrite = pre_tool_use_output(&outcome(Verdict::Allow, DecidedBy::Phone, None, Some(edited.clone())));
        assert_eq!(
            serde_json::from_str::<Value>(&rewrite.unwrap()).unwrap(),
            json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": edited
            }})
        );
        for bad in [json!("git push"), json!(["a"]), json!(null), json!(3)] {
            let line = pre_tool_use_output(&outcome(Verdict::Allow, DecidedBy::Phone, None, Some(bad))).unwrap();
            let parsed: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
            assert_eq!(parsed["hookSpecificOutput"]["permissionDecisionReason"], EDIT_NOT_APPLIED);
            assert!(parsed["hookSpecificOutput"].get("updatedInput").is_none());
        }
    }
}
