//! From a Codex approval request to a `gate`, and from the daemon's answer
//! back to the response Codex expects.
//!
//! Nothing here does I/O. The proxy calls [`ApprovalRequest::parse`] on a
//! request from the server, sends [`ApprovalRequest::gate`] to the daemon,
//! and writes [`ApprovalRequest::response`] when there is one.

use std::path::Path;

use latch_proto::event::{AgentInfo, Capabilities, DiffSummary};
use latch_proto::local::{ActionInput, GateOutcome, Verdict};
use serde_json::{json, Map, Value};

use super::protocol::{
    ApplyPatchApprovalParams, CommandApprovalParams, ExecCommandApprovalParams, FileChangeApprovalParams,
    APPLY_PATCH_APPROVAL_V1, COMMAND_APPROVAL, EXEC_COMMAND_APPROVAL_V1, FILE_CHANGE_APPROVAL,
};
use crate::claude::deny_reason;
use crate::codex::hook_output::EDIT_NOT_APPLIED;
use crate::codex::{HARNESS, RPC_ADAPTER};
use crate::daemon::GateRequest;
use crate::repo::repo_info;
use crate::shellwords;

/// The tool name given to shell commands. It is the name Codex's hooks use,
/// so one policy rule covers both ways in.
const SHELL_TOOL: &str = "Bash";

/// The tool name given to file edits, as in Codex's hooks.
const PATCH_TOOL: &str = "apply_patch";

/// What the adapter can carry out for a current approval request. The older
/// ones can also steer; see [`ApprovalRequest::capabilities`].
pub(super) const CAPABILITIES: Capabilities =
    Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: true };

/// What Latch knows about the Codex it is in front of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    /// Codex's version, when known.
    pub harness_version: Option<String>,
    /// The front end that drives Codex, when known.
    pub launched_by: Option<String>,
}

/// An approval request the adapter can answer.
#[derive(Debug, Clone, PartialEq)]
pub enum ApprovalRequest {
    /// `item/commandExecution/requestApproval` with kind `command`.
    Command(CommandApprovalParams),
    /// `item/fileChange/requestApproval`.
    FileChange(FileChangeApprovalParams),
    /// `execCommandApproval`, the older API.
    ExecCommandV1(ExecCommandApprovalParams),
    /// `applyPatchApproval`, the older API.
    ApplyPatchV1(ApplyPatchApprovalParams),
}

impl ApprovalRequest {
    /// True for the methods [`ApprovalRequest::parse`] looks at.
    pub fn is_approval_method(method: &str) -> bool {
        [COMMAND_APPROVAL, FILE_CHANGE_APPROVAL, EXEC_COMMAND_APPROVAL_V1, APPLY_PATCH_APPROVAL_V1].contains(&method)
    }

    /// Reads a server request. `None` means "not for Latch": another method,
    /// params that do not have the expected fields, or a command approval of
    /// a kind Latch leaves to the front end (`humanCommand` must be decided
    /// by a person at the front end; `writeStdin` is input to a running
    /// terminal, not a command).
    pub fn parse(method: &str, params: &Value) -> Option<ApprovalRequest> {
        fn read<T: serde::de::DeserializeOwned>(params: &Value) -> Option<T> {
            T::deserialize(params).ok()
        }
        match method {
            COMMAND_APPROVAL => {
                let params: CommandApprovalParams = read(params)?;
                matches!(params.kind.as_deref(), None | Some("command")).then_some(ApprovalRequest::Command(params))
            }
            FILE_CHANGE_APPROVAL => read(params).map(ApprovalRequest::FileChange),
            EXEC_COMMAND_APPROVAL_V1 => read(params).map(ApprovalRequest::ExecCommandV1),
            APPLY_PATCH_APPROVAL_V1 => read(params).map(ApprovalRequest::ApplyPatchV1),
            _ => None,
        }
    }

    /// The thread the request belongs to. Latch uses it as the session id.
    pub fn thread_id(&self) -> &str {
        match self {
            ApprovalRequest::Command(p) => &p.thread_id,
            ApprovalRequest::FileChange(p) => &p.thread_id,
            ApprovalRequest::ExecCommandV1(p) => &p.conversation_id,
            ApprovalRequest::ApplyPatchV1(p) => &p.conversation_id,
        }
    }

    /// The directory the action applies to, when the request says.
    pub fn cwd(&self) -> Option<&str> {
        match self {
            ApprovalRequest::Command(p) => p.cwd.as_deref(),
            ApprovalRequest::ExecCommandV1(p) => p.cwd.as_deref(),
            ApprovalRequest::FileChange(_) | ApprovalRequest::ApplyPatchV1(_) => None,
        }
    }

    /// What the adapter can carry out for this request.
    ///
    /// - Block: always.
    /// - Steer: only the older requests, whose denial carries text. The
    ///   current ones answer with a bare `decline`.
    /// - Edit arguments: never. No approval answer can change the action.
    /// - Cancel: always. `cancel` and the older `abort` interrupt the turn.
    pub fn capabilities(&self) -> Capabilities {
        let can_steer = matches!(self, ApprovalRequest::ExecCommandV1(_) | ApprovalRequest::ApplyPatchV1(_));
        Capabilities { can_steer, ..CAPABILITIES }
    }

    /// The `gate` request for this approval. `fallback_cwd` is used for the
    /// repository name when the request has no directory of its own.
    pub fn gate(&self, session: &Session, fallback_cwd: Option<&str>) -> GateRequest {
        let mut args = Map::new();
        let mut put = |key: &str, value: Option<Value>| {
            if let Some(value) = value.filter(|v| !v.is_null()) {
                args.insert(key.to_owned(), value);
            }
        };
        let text = |value: &Option<String>| value.clone().map(Value::String);
        let (tool, command, diff) = match self {
            ApprovalRequest::Command(p) => {
                put("command", text(&p.command));
                put("reason", text(&p.reason));
                (SHELL_TOOL, p.command.clone(), None)
            }
            ApprovalRequest::FileChange(p) => {
                put("reason", text(&p.reason));
                put("grantRoot", text(&p.grant_root));
                (PATCH_TOOL, None, None)
            }
            ApprovalRequest::ExecCommandV1(p) => {
                put("argv", Some(json!(p.command)));
                put("reason", text(&p.reason));
                let line = p.command.iter().map(|word| shellwords::quote(word)).collect::<Vec<_>>().join(" ");
                (SHELL_TOOL, (!line.is_empty()).then_some(line), None)
            }
            ApprovalRequest::ApplyPatchV1(p) => {
                put("fileChanges", Some(Value::Object(p.file_changes.clone())));
                put("reason", text(&p.reason));
                put("grantRoot", text(&p.grant_root));
                (PATCH_TOOL, None, Some(file_changes_summary(&p.file_changes)))
            }
        };
        let cwd = self.cwd().map(str::to_owned);
        let repo = cwd
            .as_deref()
            .or(fallback_cwd)
            .map(Path::new)
            .filter(|dir| dir.is_absolute())
            .map(repo_info)
            .unwrap_or_default();
        GateRequest {
            agent: AgentInfo {
                adapter: RPC_ADAPTER.into(),
                harness: HARNESS.into(),
                version: session.harness_version.clone(),
                session_id: self.thread_id().to_owned(),
                repo_name: repo.repo_name.clone(),
                worktree: repo.worktree_label(),
                launched_by: session.launched_by.clone(),
                // The request does not say which approval policy is in force.
                bypass_mode: false,
                agent_id: None,
                agent_type: None,
            },
            action: ActionInput { tool: tool.into(), command, args: Some(Value::Object(args)), cwd },
            capabilities: self.capabilities(),
            diff,
            run: None,
        }
    }

    /// The `result` to answer Codex with. `None` means Latch has no answer
    /// and the front end's own prompt decides.
    ///
    /// An approval with changed arguments cannot be carried out, so it is
    /// answered as a denial: running the unchanged action would run
    /// something the user did not approve.
    pub fn response(&self, outcome: &GateOutcome) -> Option<Value> {
        let allow = match outcome.verdict {
            Verdict::Allow => outcome.edited_args.is_none(),
            Verdict::Deny => false,
            // `ask`, and any verdict this build does not know: no answer.
            _ => return None,
        };
        let older = matches!(self, ApprovalRequest::ExecCommandV1(_) | ApprovalRequest::ApplyPatchV1(_));
        if outcome.stop_run && !allow {
            // Declines the action and interrupts the turn. Neither carries text.
            return Some(json!({"decision": if older { "abort" } else { "cancel" }}));
        }
        let decision = match (older, allow) {
            (false, true) => json!("accept"),
            // The turn goes on, and the model sees that the action was declined.
            (false, false) => json!("decline"),
            (true, true) => json!("approved"),
            (true, false) => {
                let rejection = if outcome.verdict == Verdict::Allow {
                    EDIT_NOT_APPLIED.to_owned()
                } else {
                    deny_reason(outcome.decided_by, outcome.reason.as_deref())
                };
                json!({"denied": {"rejection": rejection}})
            }
        };
        Some(json!({"decision": decision}))
    }
}

/// Counts files and changed lines in the `fileChanges` of an older patch
/// approval.
fn file_changes_summary(changes: &Map<String, Value>) -> DiffSummary {
    let mut summary = DiffSummary { files_changed: changes.len() as u32, ..DiffSummary::default() };
    let lines = |value: Option<&Value>| value.and_then(Value::as_str).map(|text| text.lines().count() as u32);
    for change in changes.values() {
        match change.get("type").and_then(Value::as_str) {
            Some("add") => summary.insertions += lines(change.get("content")).unwrap_or(0),
            Some("delete") => summary.deletions += lines(change.get("content")).unwrap_or(0),
            Some("update") => {
                let diff = change.get("unified_diff").and_then(Value::as_str).unwrap_or("");
                for line in diff.lines() {
                    if line.starts_with('+') && !line.starts_with("+++") {
                        summary.insertions += 1;
                    } else if line.starts_with('-') && !line.starts_with("---") {
                        summary.deletions += 1;
                    }
                }
            }
            _ => {}
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use latch_proto::local::DecidedBy;

    use super::*;

    fn outcome(verdict: Verdict, reason: Option<&str>, edited: Option<Value>) -> GateOutcome {
        GateOutcome {
            verdict,
            decided_by: DecidedBy::Phone,
            reason: reason.map(str::to_owned),
            edited_args: edited,
            event_id: None,
            stop_run: false,
        }
    }

    fn command() -> ApprovalRequest {
        let params = json!({"threadId": "thr_1", "turnId": "t", "itemId": "i", "startedAtMs": 1, "command": "ls"});
        ApprovalRequest::parse(COMMAND_APPROVAL, &params).unwrap()
    }

    fn exec_v1() -> ApprovalRequest {
        let params = json!({"conversationId": "c1", "callId": "x", "command": ["git", "commit", "-m", "two words"],
            "cwd": "/w", "reason": null, "parsedCmd": [], "approvalId": null});
        ApprovalRequest::parse(EXEC_COMMAND_APPROVAL_V1, &params).unwrap()
    }

    #[test]
    fn only_plain_command_approvals_are_taken() {
        let base = json!({"threadId": "thr_1", "turnId": "t", "itemId": "i", "startedAtMs": 1});
        for (kind, taken) in [
            (None, true),
            (Some("command"), true),
            (Some("humanCommand"), false),
            (Some("writeStdin"), false),
            (Some("addedLater"), false),
        ] {
            let mut params = base.clone();
            if let Some(kind) = kind {
                params["kind"] = json!(kind);
            }
            assert_eq!(ApprovalRequest::parse(COMMAND_APPROVAL, &params).is_some(), taken, "{kind:?}");
        }
        // Not an approval, or params that are not understood.
        assert_eq!(ApprovalRequest::parse("item/permissions/requestApproval", &base), None);
        assert_eq!(ApprovalRequest::parse(COMMAND_APPROVAL, &json!({"turnId": "t"})), None);
        assert_eq!(ApprovalRequest::parse(COMMAND_APPROVAL, &json!(null)), None);
        assert_eq!(ApprovalRequest::parse(FILE_CHANGE_APPROVAL, &json!({"threadId": 5})), None);
        assert!(ApprovalRequest::is_approval_method(APPLY_PATCH_APPROVAL_V1));
        assert!(!ApprovalRequest::is_approval_method("item/tool/requestUserInput"));
    }

    #[test]
    fn current_requests_answer_accept_or_decline() {
        let request = command();
        assert_eq!(request.response(&outcome(Verdict::Allow, None, None)), Some(json!({"decision": "accept"})));
        assert_eq!(request.response(&outcome(Verdict::Deny, Some("no"), None)), Some(json!({"decision": "decline"})));
        assert_eq!(request.response(&outcome(Verdict::Ask, None, None)), None);
        // Changed arguments cannot be applied, so the action is not run.
        let edited = outcome(Verdict::Allow, None, Some(json!({"command": "ls -a"})));
        assert_eq!(request.response(&edited), Some(json!({"decision": "decline"})));
        assert_eq!(
            request.capabilities(),
            Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: true }
        );
    }

    #[test]
    fn a_stopped_run_interrupts_the_turn() {
        let stop = GateOutcome { stop_run: true, ..outcome(Verdict::Deny, Some("enough"), None) };
        assert_eq!(command().response(&stop), Some(json!({"decision": "cancel"})));
        assert_eq!(exec_v1().response(&stop), Some(json!({"decision": "abort"})));
    }

    #[test]
    fn older_requests_carry_the_reason_to_the_model() {
        let request = exec_v1();
        assert_eq!(request.response(&outcome(Verdict::Allow, None, None)), Some(json!({"decision": "approved"})));
        assert_eq!(
            request.response(&outcome(Verdict::Deny, Some("amend instead"), None)),
            Some(json!({"decision": {"denied": {"rejection": "User feedback via Latch: amend instead"}}}))
        );
        let edited = outcome(Verdict::Allow, None, Some(json!(["git", "status"])));
        assert_eq!(request.response(&edited), Some(json!({"decision": {"denied": {"rejection": EDIT_NOT_APPLIED}}})));
        assert_eq!(request.response(&outcome(Verdict::Ask, None, None)), None);
        assert!(request.capabilities().can_steer);
    }

    #[test]
    fn the_gate_names_the_tool_as_the_hooks_do() {
        let session = Session { harness_version: Some("0.142.0".into()), launched_by: Some("example-ide".into()) };
        let gate = exec_v1().gate(&session, None);
        assert_eq!(gate.agent.adapter, "A2");
        assert_eq!(gate.agent.harness, "codex");
        assert_eq!(gate.agent.session_id, "c1");
        assert_eq!(gate.agent.version.as_deref(), Some("0.142.0"));
        assert_eq!(gate.agent.launched_by.as_deref(), Some("example-ide"));
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("git commit -m 'two words'"));
        assert_eq!(gate.action.args, Some(json!({"argv": ["git", "commit", "-m", "two words"]})));
        assert_eq!(gate.action.cwd.as_deref(), Some("/w"));

        let file_change = ApprovalRequest::parse(
            FILE_CHANGE_APPROVAL,
            &json!({"threadId": "thr_1", "turnId": "t", "itemId": "i", "startedAtMs": 1, "reason": "outside the workspace"}),
        )
        .unwrap();
        let gate = file_change.gate(&Session::default(), None);
        assert_eq!(gate.action.tool, "apply_patch");
        assert_eq!(gate.action.command, None);
        assert_eq!(gate.action.args, Some(json!({"reason": "outside the workspace"})));
        assert_eq!(gate.diff, None);
    }

    #[test]
    fn an_older_patch_approval_is_sized() {
        let params = json!({"conversationId": "c1", "callId": "x", "reason": null, "grantRoot": null, "fileChanges": {
            "/w/new.txt": {"type": "add", "content": "a\nb\n"},
            "/w/old.txt": {"type": "delete", "content": "gone\n"},
            "/w/src/lib.rs": {"type": "update", "move_path": null,
                "unified_diff": "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n keep\n-old\n+new\n+more\n"}
        }});
        let request = ApprovalRequest::parse(APPLY_PATCH_APPROVAL_V1, &params).unwrap();
        let gate = request.gate(&Session::default(), None);
        let diff = gate.diff.unwrap();
        assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (3, 4, 2));
        assert_eq!(gate.action.args.unwrap()["fileChanges"]["/w/new.txt"]["type"], "add");
    }
}
