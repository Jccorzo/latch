//! What the hook prints for Claude Code to read.
//!
//! For `PreToolUse`, Claude Code reads one JSON object from standard output:
//!
//! ```json
//! {"hookSpecificOutput": {"hookEventName": "PreToolUse",
//!   "permissionDecision": "allow" | "deny",
//!   "permissionDecisionReason": "...",
//!   "updatedInput": { ... }}}
//! ```
//!
//! For `PermissionRequest` the object has another shape:
//!
//! ```json
//! {"hookSpecificOutput": {"hookEventName": "PermissionRequest",
//!   "decision": {"behavior": "allow", "updatedInput": { ... }}}}
//! {"hookSpecificOutput": {"hookEventName": "PermissionRequest",
//!   "decision": {"behavior": "deny", "message": "..."}}}
//! ```
//!
//! To end the turn, the first object also has `"continue": false` and
//! `"stopReason"` next to `hookSpecificOutput`, and the second has
//! `"interrupt": true` in its deny decision. Inside a subagent this ends the
//! subagent only.
//!
//! Printing nothing and exiting with success means "no decision": Claude Code
//! then handles the call as if no hook were installed.
//!
//! Seen with Claude Code 2.1.355: a `PreToolUse` deny reaches the model as a
//! failed tool call with the text `PreToolUse:<tool> hook error: <reason>`.
//! With `updatedInput` the changed call runs and the model is not told that
//! it was changed.

use latch_proto::local::{DecidedBy, GateOutcome, Verdict};
use serde::Serialize;
use serde_json::Value;

/// Tools whose own approval prompt is skipped only when an `allow` also
/// carries `updatedInput`. For these the original input is sent back.
const ALLOW_NEEDS_INPUT: &[&str] = &["ExitPlanMode"];

/// Shown to the model when the phone approved changed arguments that cannot
/// be handed to Claude Code. Running the unchanged call would run something
/// the user did not approve, so the call is denied instead.
const EDIT_NOT_APPLIED: &str = "Latch: the user approved a changed version of this call, but the change could not \
                                be applied, so the call was not run. Ask the user what to run instead.";

#[derive(Serialize)]
struct PreToolUseOutput {
    /// `false` ends the turn. It does not stop the call by itself.
    #[serde(rename = "continue", skip_serializing_if = "Option::is_none")]
    go_on: Option<bool>,
    /// With `continue: false`: shown to the user.
    #[serde(rename = "stopReason", skip_serializing_if = "Option::is_none")]
    stop_reason: Option<String>,
    #[serde(rename = "hookSpecificOutput")]
    hook_specific_output: PreToolUseDecision,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreToolUseDecision {
    hook_event_name: &'static str,
    permission_decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission_decision_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_input: Option<Value>,
}

#[derive(Serialize)]
struct PermissionRequestOutput {
    #[serde(rename = "hookSpecificOutput")]
    hook_specific_output: PermissionRequestAnswer,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PermissionRequestAnswer {
    hook_event_name: &'static str,
    decision: PermissionDecision,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PermissionDecision {
    behavior: &'static str,
    /// With `deny`: shown to the model.
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    /// With `allow`: replaces the whole input object.
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_input: Option<Value>,
    /// With `deny`: true ends the turn.
    #[serde(skip_serializing_if = "Option::is_none")]
    interrupt: Option<bool>,
}

/// What an allowed call runs with.
enum Input {
    /// The input Claude Code sent, as it is.
    Unchanged,
    /// This object instead.
    Replaced(Value),
    /// The phone approved a change that cannot be handed over.
    Unusable,
}

fn allowed_input(tool_name: &str, tool_input: Option<&Value>, outcome: &GateOutcome) -> Input {
    match &outcome.edited_args {
        // `updatedInput` replaces the whole input object.
        Some(edited) if edited.is_object() => Input::Replaced(edited.clone()),
        Some(_) => Input::Unusable,
        None if ALLOW_NEEDS_INPUT.contains(&tool_name) => match tool_input.filter(|v| v.is_object()) {
            Some(input) => Input::Replaced(input.clone()),
            None => Input::Unchanged,
        },
        None => Input::Unchanged,
    }
}

/// Turns the daemon's answer into the line to print for a
/// `PermissionRequest` hook. `None` means print nothing: Claude Code then
/// asks the user itself, or refuses the call when there is nobody to ask.
///
/// `tool_name` and `tool_input` are the ones Claude Code sent.
pub fn permission_request_output(tool_name: &str, tool_input: Option<&Value>, outcome: &GateOutcome) -> Option<String> {
    let allow = |updated_input| PermissionDecision { behavior: "allow", message: None, updated_input, interrupt: None };
    let refuse = |message: String, interrupt: Option<bool>| PermissionDecision {
        behavior: "deny",
        message: Some(message),
        updated_input: None,
        interrupt,
    };
    let decision = match outcome.verdict {
        Verdict::Deny => {
            refuse(deny_reason(outcome.decided_by, outcome.reason.as_deref()), outcome.stop_run.then_some(true))
        }
        Verdict::Allow => match allowed_input(tool_name, tool_input, outcome) {
            Input::Unusable => refuse(EDIT_NOT_APPLIED.to_owned(), None),
            Input::Replaced(input) => allow(Some(input)),
            Input::Unchanged => allow(None),
        },
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    let output = PermissionRequestOutput {
        hook_specific_output: PermissionRequestAnswer { hook_event_name: "PermissionRequest", decision },
    };
    Some(serde_json::to_string(&output).expect("hook output always serialises"))
}

/// Turns the daemon's answer into the line to print for a `PreToolUse` hook.
/// `None` means print nothing, which leaves the decision to Claude Code.
///
/// `tool_name` and `tool_input` are the ones Claude Code sent.
pub fn pre_tool_use_output(tool_name: &str, tool_input: Option<&Value>, outcome: &GateOutcome) -> Option<String> {
    let decision = match outcome.verdict {
        Verdict::Deny => {
            let reason = deny_reason(outcome.decided_by, outcome.reason.as_deref());
            if outcome.stop_run {
                let output = PreToolUseOutput {
                    go_on: Some(false),
                    stop_reason: Some(reason.clone()),
                    hook_specific_output: deny(reason),
                };
                return Some(to_line(output));
            }
            deny(reason)
        }
        Verdict::Allow => {
            let updated_input = match allowed_input(tool_name, tool_input, outcome) {
                Input::Replaced(input) => Some(input),
                Input::Unusable => return Some(to_line(decided(deny(EDIT_NOT_APPLIED.to_owned())))),
                Input::Unchanged => None,
            };
            PreToolUseDecision {
                hook_event_name: "PreToolUse",
                permission_decision: "allow",
                // Claude Code writes an allow reason to its debug log only.
                permission_decision_reason: Some(format!(
                    "Latch: allowed (decided by: {})",
                    crate::daemon::decided_by_word(outcome.decided_by)
                )),
                updated_input,
            }
        }
        // `ask`, and any verdict this build does not know: no opinion.
        _ => return None,
    };
    Some(to_line(decided(decision)))
}

fn deny(reason: String) -> PreToolUseDecision {
    PreToolUseDecision {
        hook_event_name: "PreToolUse",
        permission_decision: "deny",
        permission_decision_reason: Some(reason),
        updated_input: None,
    }
}

/// An answer about this call only: the turn goes on.
fn decided(decision: PreToolUseDecision) -> PreToolUseOutput {
    PreToolUseOutput { go_on: None, stop_reason: None, hook_specific_output: decision }
}

fn to_line(output: PreToolUseOutput) -> String {
    serde_json::to_string(&output).expect("hook output always serialises")
}

/// The text Claude Code shows the model for a denied call. The model reads
/// it as the reason the tool did not run, so it says who decided: words from
/// the user are marked as the user's feedback, which is how steering text
/// reaches the model.
pub fn deny_reason(decided_by: DecidedBy, reason: Option<&str>) -> String {
    let reason = reason.map(str::trim).filter(|r| !r.is_empty());
    match (decided_by, reason) {
        (DecidedBy::Phone | DecidedBy::Local, Some(reason)) => format!("User feedback via Latch: {reason}"),
        (DecidedBy::Phone | DecidedBy::Local, None) => "The user denied this action via Latch.".to_owned(),
        (DecidedBy::Policy, Some(reason)) => format!("Blocked by the user's Latch policy: {reason}"),
        (DecidedBy::Policy, None) => "Blocked by the user's Latch policy.".to_owned(),
        (DecidedBy::Timeout, Some(reason)) => format!("Latch: the user did not answer in time. {reason}"),
        (DecidedBy::Timeout, None) => "Latch: the user did not answer in time, so this action was not approved. \
                                       Stop here and summarise what you were about to do."
            .to_owned(),
        (_, Some(reason)) => format!("Denied by Latch: {reason}"),
        (_, None) => "Denied by Latch.".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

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
    fn ask_prints_nothing() {
        for decided_by in [DecidedBy::Present, DecidedBy::Timeout, DecidedBy::Offline, DecidedBy::Quota] {
            let answer = outcome(Verdict::Ask, decided_by, Some("ignored"), Some(json!({"command": "ls"})));
            assert_eq!(pre_tool_use_output("Bash", None, &answer), None);
        }
    }

    #[test]
    fn allow_is_one_json_line() {
        let line = pre_tool_use_output("Bash", None, &outcome(Verdict::Allow, DecidedBy::Policy, None, None)).unwrap();
        assert_eq!(
            line,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"Latch: allowed (decided by: policy)"}}"#
        );
        assert!(!line.contains('\n'));
    }

    #[test]
    fn deny_reasons_say_who_decided() {
        use DecidedBy::*;
        let cases = [
            (Phone, Some("run it against staging"), "User feedback via Latch: run it against staging"),
            (Local, Some("  not now  "), "User feedback via Latch: not now"),
            (Phone, None, "The user denied this action via Latch."),
            (Phone, Some("   "), "The user denied this action via Latch."),
            (
                Policy,
                Some("rm -rf outside the repository"),
                "Blocked by the user's Latch policy: rm -rf outside the repository",
            ),
            (Policy, None, "Blocked by the user's Latch policy."),
            (Timeout, Some("Stop and summarise."), "Latch: the user did not answer in time. Stop and summarise."),
            (Offline, Some("no relay"), "Denied by Latch: no relay"),
            (Quota, None, "Denied by Latch."),
        ];
        for (decided_by, reason, expected) in cases {
            assert_eq!(deny_reason(decided_by, reason), expected);
        }
        assert!(deny_reason(Timeout, None).starts_with("Latch: the user did not answer in time"));
    }

    #[test]
    fn deny_escapes_the_reason_as_json() {
        let answer = outcome(Verdict::Deny, DecidedBy::Phone, Some("say \"no\"\nthen stop"), None);
        let line = pre_tool_use_output("Bash", None, &answer).unwrap();
        assert!(!line.contains('\n'));
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            parsed,
            json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "User feedback via Latch: say \"no\"\nthen stop"
            }})
        );
    }

    #[test]
    fn a_stopped_run_ends_the_turn_at_either_event() {
        let stop = GateOutcome { stop_run: true, ..outcome(Verdict::Deny, DecidedBy::Phone, Some("enough"), None) };
        assert_eq!(
            pre_tool_use_output("Bash", None, &stop).unwrap(),
            concat!(
                r#"{"continue":false,"stopReason":"User feedback via Latch: enough","#,
                r#""hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","#,
                r#""permissionDecisionReason":"User feedback via Latch: enough"}}"#
            )
        );
        assert_eq!(
            permission_request_output("Bash", None, &stop).unwrap(),
            concat!(
                r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","#,
                r#""message":"User feedback via Latch: enough","interrupt":true}}}"#
            )
        );
    }

    #[test]
    fn edited_arguments_replace_the_input() {
        let edited = json!({"command": "npm run lint", "timeout": 1000});
        let answer = outcome(Verdict::Allow, DecidedBy::Phone, None, Some(edited.clone()));
        let line = pre_tool_use_output("Bash", Some(&json!({"command": "npm test"})), &answer).unwrap();
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "allow");
        assert_eq!(parsed["hookSpecificOutput"]["updatedInput"], edited);
    }

    #[test]
    fn edited_arguments_that_are_not_an_object_deny_the_call() {
        for edited in [json!("npm run lint"), json!(["a"]), json!(null), json!(3)] {
            let answer = outcome(Verdict::Allow, DecidedBy::Phone, None, Some(edited));
            let line = pre_tool_use_output("Bash", Some(&json!({"command": "npm test"})), &answer).unwrap();
            let parsed: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
            assert_eq!(parsed["hookSpecificOutput"]["permissionDecisionReason"], EDIT_NOT_APPLIED);
            assert!(parsed["hookSpecificOutput"].get("updatedInput").is_none());
        }
    }

    #[test]
    fn permission_request_answers_use_the_decision_object() {
        let allow = outcome(Verdict::Allow, DecidedBy::Phone, None, None);
        assert_eq!(
            permission_request_output("Bash", None, &allow).unwrap(),
            r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}"#
        );
        let deny = outcome(Verdict::Deny, DecidedBy::Phone, Some("say \"no\"\nthen stop"), None);
        let line = permission_request_output("Bash", None, &deny).unwrap();
        assert!(!line.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": {"behavior": "deny", "message": "User feedback via Latch: say \"no\"\nthen stop"}
            }})
        );
        for decided_by in [DecidedBy::Present, DecidedBy::Timeout, DecidedBy::Offline, DecidedBy::Quota] {
            let ask = outcome(Verdict::Ask, decided_by, Some("ignored"), Some(json!({"command": "ls"})));
            assert_eq!(permission_request_output("Bash", None, &ask), None);
        }
    }

    #[test]
    fn permission_request_carries_edited_arguments_or_denies() {
        let input = json!({"command": "npm test"});
        let edited = json!({"command": "npm run lint", "timeout": 1000});
        let answer = outcome(Verdict::Allow, DecidedBy::Phone, None, Some(edited.clone()));
        let parsed: Value =
            serde_json::from_str(&permission_request_output("Bash", Some(&input), &answer).unwrap()).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["decision"], json!({"behavior": "allow", "updatedInput": edited}));

        let answer = outcome(Verdict::Allow, DecidedBy::Phone, None, Some(json!("npm run lint")));
        let parsed: Value =
            serde_json::from_str(&permission_request_output("Bash", Some(&input), &answer).unwrap()).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["decision"], json!({"behavior": "deny", "message": EDIT_NOT_APPLIED}));

        // A plan is approved by sending its input back.
        let plan = json!({"plan": "1. Extract the parser"});
        let allow = outcome(Verdict::Allow, DecidedBy::Phone, None, None);
        let parsed: Value =
            serde_json::from_str(&permission_request_output("ExitPlanMode", Some(&plan), &allow).unwrap()).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["decision"], json!({"behavior": "allow", "updatedInput": plan}));
    }

    #[test]
    fn exit_plan_mode_gets_its_input_back_on_allow() {
        let input = json!({"plan": "1. Extract the parser", "planFilePath": "/plans/p.md"});
        let allow = outcome(Verdict::Allow, DecidedBy::Phone, None, None);
        let parsed: Value =
            serde_json::from_str(&pre_tool_use_output("ExitPlanMode", Some(&input), &allow).unwrap()).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["updatedInput"], input);
        // Other tools get no `updatedInput` unless the phone edited the call.
        let parsed: Value = serde_json::from_str(&pre_tool_use_output("Bash", Some(&input), &allow).unwrap()).unwrap();
        assert!(parsed["hookSpecificOutput"].get("updatedInput").is_none());
        // A denial never carries one.
        let deny = outcome(Verdict::Deny, DecidedBy::Phone, Some("split step 2"), None);
        let parsed: Value =
            serde_json::from_str(&pre_tool_use_output("ExitPlanMode", Some(&input), &deny).unwrap()).unwrap();
        assert!(parsed["hookSpecificOutput"].get("updatedInput").is_none());
    }
}
