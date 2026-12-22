//! From an ACP permission request to a `gate`, and from the daemon's answer
//! back to the response the agent expects.
//!
//! Nothing here does I/O. The proxy calls [`PermissionRequest::parse`] on a
//! request from the agent, sends [`PermissionRequest::gate`] to the daemon,
//! and writes [`PermissionRequest::answer`] when there is one.

use std::collections::HashMap;
use std::path::Path;

use latch_proto::event::{AgentInfo, Capabilities, DiffSummary};
use latch_proto::local::{ActionInput, DecidedBy, GateOutcome, Verdict};
use serde_json::{json, Map, Value};

use super::protocol::{self, PermissionOption, RequestPermissionParams, TOOL_CALL_UPDATE};
use super::{ADAPTER, DEFAULT_HARNESS};
use crate::daemon::GateRequest;
use crate::repo::repo_info;
use crate::shellwords;

/// The key under which the request's own description is added to the
/// arguments sent to the daemon.
pub const CONTEXT_KEY: &str = "_acp";

/// Longest tool name passed on, in characters.
const MAX_TOOL_NAME_CHARS: usize = 128;

/// What Latch knows about the two sides it sits between.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    /// The agent's name. `None` until the agent has said it.
    pub harness: Option<String>,
    /// The agent's version, when known.
    pub harness_version: Option<String>,
    /// The editor that drives the agent, when known.
    pub launched_by: Option<String>,
}

/// What Latch answers a permission request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Select the option with this id.
    Selected(String),
    /// Select nothing. The agent must not go ahead.
    Cancelled,
}

impl Answer {
    /// The `result` of the response.
    pub fn result(&self) -> Value {
        match self {
            Answer::Selected(option_id) => protocol::selected_result(option_id),
            Answer::Cancelled => protocol::cancelled_result(),
        }
    }
}

/// A command the agent asks to run, from a version 2 `command` subject.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CommandSubject {
    command: String,
    cwd: Option<String>,
}

/// A permission request the adapter can answer.
#[derive(Debug, Clone, PartialEq)]
pub struct PermissionRequest {
    session_id: String,
    /// The tool call, in the shape of a `tool_call_update`.
    tool_call: Option<Map<String, Value>>,
    command: Option<CommandSubject>,
    /// A subject of a type this adapter does not know, kept for the user to
    /// see.
    other_subject: Option<Value>,
    title: Option<String>,
    description: Option<String>,
    options: Vec<PermissionOption>,
}

impl PermissionRequest {
    /// Reads the params of a `session/request_permission` request. `None`
    /// when they do not have the expected fields; the request is then left
    /// to the editor.
    pub fn parse(params: &Value) -> Option<PermissionRequest> {
        use serde::Deserialize;
        // The derived reader would also take a list, with the fields in order.
        if !params.is_object() {
            return None;
        }
        let params = RequestPermissionParams::deserialize(params).ok()?;
        let options = params.options();
        let mut request = PermissionRequest {
            session_id: params.session_id,
            tool_call: params.tool_call,
            command: None,
            other_subject: None,
            title: params.title,
            description: params.description,
            options,
        };
        if let Some(subject) = params.subject {
            let text = |key: &str| subject.get(key).and_then(Value::as_str).map(str::to_owned);
            match subject.get("type").and_then(Value::as_str) {
                Some("tool_call") => match subject.get("toolCall") {
                    Some(Value::Object(tool_call)) => request.tool_call = Some(tool_call.clone()),
                    _ => return None,
                },
                Some("command") => {
                    request.command = Some(CommandSubject { command: text("command")?, cwd: text("cwd") });
                }
                _ => request.other_subject = Some(Value::Object(subject)),
            }
        }
        Some(request)
    }

    /// The session the request belongs to.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// What the adapter can carry out for a permission request.
    ///
    /// - Block: yes, by selecting a reject option.
    /// - Steer: no. The answer selects an option and has no place for text.
    /// - Edit arguments: no. The answer cannot change the tool call.
    /// - Cancel: the protocol can stop the turn (`session/cancel`), but a
    ///   `gate` answer has no verdict that asks for it, so this is false.
    pub fn capabilities() -> Capabilities {
        Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: false }
    }

    fn field(&self, key: &str) -> Option<&Value> {
        self.tool_call.as_ref().and_then(|call| call.get(key)).filter(|value| !value.is_null())
    }

    fn text(&self, key: &str) -> Option<&str> {
        self.field(key).and_then(Value::as_str)
    }

    /// The `diff` entries of the tool call's content.
    fn diffs(&self) -> Vec<&Map<String, Value>> {
        let content = self.field("content").and_then(Value::as_array);
        content
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter(|item| item.get("type").and_then(Value::as_str) == Some("diff"))
            .collect()
    }

    fn locations(&self) -> Vec<&Value> {
        let locations = self.field("locations").and_then(Value::as_array);
        locations.into_iter().flatten().filter(|location| location.get("path").is_some_and(Value::is_string)).collect()
    }

    /// True when the request says what the action is in a form a rule can
    /// check: the tool's input, a command, a file location or a diff. A
    /// request that has only a title is not described, and a rule must not
    /// approve it on the user's behalf.
    pub fn is_described(&self) -> bool {
        self.field("rawInput").is_some()
            || self.command.is_some()
            || !self.locations().is_empty()
            || !self.diffs().is_empty()
    }

    /// The tool name for the daemon: the agent's own name for the tool when
    /// it gives one, otherwise a name for the tool call's kind that the
    /// policy rules know.
    fn tool(&self) -> String {
        if let Some(name) = self.text("name").map(str::trim).filter(|name| !name.is_empty()) {
            return name.chars().filter(|c| !c.is_control()).take(MAX_TOOL_NAME_CHARS).collect();
        }
        let kind = self.text("kind");
        let tool = match kind {
            Some("execute") => "shell",
            Some("read") => "read",
            Some("edit") => "edit",
            Some("delete") => "delete",
            Some("move") => "move_file",
            Some("search") => "search",
            Some("fetch") => "fetch",
            Some("think") => "think",
            Some("switch_mode") => "switch_mode",
            _ if self.command.is_some() => "shell",
            _ => "other",
        };
        tool.to_owned()
    }

    /// The command line, when the request has one. Version 2 has a field for
    /// it. In version 1 it is looked for in the raw input of an `execute`
    /// tool call, under `command`, as a string or a list of words.
    fn command_line(&self) -> Option<String> {
        if let Some(subject) = &self.command {
            return Some(subject.command.clone());
        }
        if self.text("kind") != Some("execute") {
            return None;
        }
        match self.field("rawInput")?.get("command")? {
            Value::String(line) if !line.trim().is_empty() => Some(line.clone()),
            Value::Array(words) => {
                let words: Option<Vec<&str>> = words.iter().map(Value::as_str).collect();
                let line = words?.into_iter().map(shellwords::quote).collect::<Vec<_>>().join(" ");
                (!line.is_empty()).then_some(line)
            }
            _ => None,
        }
    }

    /// The `gate` request for this permission request. `session_cwd` is the
    /// directory the session was started in, when the proxy saw it.
    pub fn gate(&self, session: &Session, session_cwd: Option<&str>) -> GateRequest {
        // The tool's own input stays at the top level, where the policy
        // rules look for commands and paths. What the request says about
        // the tool call goes under one extra key.
        let mut args = match self.field("rawInput") {
            Some(Value::Object(input)) => input.clone(),
            _ => Map::new(),
        };
        let mut context = Map::new();
        let mut put = |key: &str, value: Option<Value>| {
            if let Some(value) = value.filter(|v| !v.is_null()) {
                context.insert(key.to_owned(), value);
            }
        };
        let text = |value: Option<&str>| value.map(|text| Value::String(text.to_owned()));
        put("toolCallId", self.field("toolCallId").cloned());
        put("kind", self.field("kind").cloned());
        put("title", text(self.text("title").or(self.title.as_deref())));
        put("description", text(self.description.as_deref()));
        let locations = self.locations();
        put("locations", (!locations.is_empty()).then(|| locations.into_iter().cloned().collect()));
        let diffs = self.diffs();
        put("diffs", (!diffs.is_empty()).then(|| diffs.iter().map(|diff| Value::Object((*diff).clone())).collect()));
        // Input that is not an object has no top level to put it at.
        put("rawInput", self.field("rawInput").filter(|input| !input.is_object()).cloned());
        put("subject", self.other_subject.clone());
        if let Some(subject) = &self.command {
            put("command", Some(json!({"command": subject.command, "cwd": subject.cwd})));
        }
        args.insert(CONTEXT_KEY.to_owned(), Value::Object(context));

        let cwd = self.command.as_ref().and_then(|subject| subject.cwd.clone()).or(session_cwd.map(str::to_owned));
        let repo = cwd.as_deref().map(Path::new).filter(|dir| dir.is_absolute()).map(repo_info).unwrap_or_default();
        GateRequest {
            agent: AgentInfo {
                adapter: ADAPTER.into(),
                harness: session.harness.clone().unwrap_or_else(|| DEFAULT_HARNESS.to_owned()),
                version: session.harness_version.clone(),
                session_id: self.session_id.clone(),
                repo_name: repo.repo_name.clone(),
                worktree: repo.worktree_label(),
                launched_by: session.launched_by.clone(),
                // An agent that runs without asking sends no permission
                // requests, so nothing here can tell.
                bypass_mode: false,
                agent_id: None,
                agent_type: None,
            },
            action: ActionInput {
                tool: self.tool(),
                command: self.command_line(),
                args: Some(Value::Object(args)),
                cwd,
            },
            capabilities: Self::capabilities(),
            diff: (!diffs.is_empty()).then(|| diff_summary(&diffs)),
        }
    }

    /// The answer to give the agent. `None` means Latch has no answer and
    /// the editor's own prompt decides.
    ///
    /// - `allow` selects the first `allow_once` option. Latch never selects
    ///   an option that is remembered (`allow_always`, `reject_always`).
    ///   Without an `allow_once` option there is no answer.
    /// - `deny` selects the first `reject_once` option, and without one
    ///   answers `cancelled`, after which the agent must not go ahead.
    /// - An approval with changed arguments cannot be carried out, so it is
    ///   answered as a denial.
    /// - An `allow` that comes from a rule, not from a person, is not used
    ///   for a request that does not say what the action is
    ///   ([`PermissionRequest::is_described`]).
    pub fn answer(&self, outcome: &GateOutcome) -> Option<Answer> {
        let first = |kind: &str| self.options.iter().find(|option| option.kind == kind);
        let allow = match outcome.verdict {
            Verdict::Allow => outcome.edited_args.is_none(),
            Verdict::Deny => false,
            // `ask`, and any verdict this build does not know: no answer.
            _ => return None,
        };
        if allow {
            let by_a_person = matches!(outcome.decided_by, DecidedBy::Phone | DecidedBy::Local);
            if !by_a_person && !self.is_described() {
                return None;
            }
            return first("allow_once").map(|option| Answer::Selected(option.option_id.clone()));
        }
        Some(match first("reject_once") {
            Some(option) => Answer::Selected(option.option_id.clone()),
            None => Answer::Cancelled,
        })
    }

    /// The params of a `session/update` notification that tells the editor
    /// what the request said about the tool call. Used when the editor is
    /// not shown the request itself. `None` when the request said nothing
    /// beyond the tool call's id.
    pub fn replay_update(&self) -> Option<Value> {
        let tool_call = self.tool_call.as_ref()?;
        if !tool_call.get("toolCallId").is_some_and(Value::is_string) || tool_call.len() < 2 {
            return None;
        }
        let mut update = tool_call.clone();
        update.insert("sessionUpdate".to_owned(), Value::String(TOOL_CALL_UPDATE.to_owned()));
        Some(json!({"sessionId": self.session_id, "update": update}))
    }
}

/// Counts changed files and lines from `diff` content. The numbers are an
/// estimate.
///
/// A version 1 diff carries the whole old and new text of one file. Its
/// lines are compared as two bags, so a line that only moved is not
/// counted. A version 2 diff lists the changed files and may carry a patch
/// in Git's text format, whose `+` and `-` lines are counted.
fn diff_summary(diffs: &[&Map<String, Value>]) -> DiffSummary {
    let mut summary = DiffSummary::default();
    let mut paths: Vec<&str> = Vec::new();
    fn see<'a>(paths: &mut Vec<&'a str>, path: Option<&'a Value>) {
        if let Some(path) = path.and_then(Value::as_str) {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    for diff in diffs {
        if let Some(changes) = diff.get("changes").and_then(Value::as_array) {
            for change in changes {
                see(&mut paths, change.get("path"));
            }
            let patch = diff.get("patch").and_then(|patch| patch.get("text")).and_then(Value::as_str).unwrap_or("");
            for line in patch.lines().filter(|line| !line.starts_with("+++") && !line.starts_with("---")) {
                if line.starts_with('+') {
                    summary.insertions = summary.insertions.saturating_add(1);
                } else if line.starts_with('-') {
                    summary.deletions = summary.deletions.saturating_add(1);
                }
            }
            continue;
        }
        see(&mut paths, diff.get("path"));
        let text = |key: &str| diff.get(key).and_then(Value::as_str).unwrap_or("");
        let mut lines: HashMap<&str, i64> = HashMap::new();
        for line in text("newText").lines() {
            *lines.entry(line).or_default() += 1;
        }
        for line in text("oldText").lines() {
            *lines.entry(line).or_default() -= 1;
        }
        for count in lines.into_values() {
            if count > 0 {
                summary.insertions = summary.insertions.saturating_add(count as u32);
            } else {
                summary.deletions = summary.deletions.saturating_add(count.unsigned_abs() as u32);
            }
        }
    }
    summary.files_changed = paths.len().max(usize::from(!diffs.is_empty())) as u32;
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(verdict: Verdict, decided_by: DecidedBy) -> GateOutcome {
        GateOutcome { verdict, decided_by, reason: None, edited_args: None, event_id: None }
    }

    fn options() -> Value {
        json!([
            {"optionId": "always", "name": "Always allow", "kind": "allow_always"},
            {"optionId": "once", "name": "Allow", "kind": "allow_once"},
            {"optionId": "never", "name": "Never", "kind": "reject_always"},
            {"optionId": "no", "name": "Reject", "kind": "reject_once"}
        ])
    }

    fn execute() -> PermissionRequest {
        PermissionRequest::parse(&json!({
            "sessionId": "sess_1",
            "toolCall": {"toolCallId": "call_1", "title": "Run the migration", "kind": "execute", "status": "pending",
                "rawInput": {"command": "pnpm prisma migrate deploy", "description": "Apply migrations"}},
            "options": options()
        }))
        .unwrap()
    }

    #[test]
    fn allow_and_deny_select_the_once_options() {
        let request = execute();
        assert_eq!(request.answer(&outcome(Verdict::Allow, DecidedBy::Phone)), Some(Answer::Selected("once".into())));
        assert_eq!(request.answer(&outcome(Verdict::Allow, DecidedBy::Policy)), Some(Answer::Selected("once".into())));
        assert_eq!(request.answer(&outcome(Verdict::Deny, DecidedBy::Phone)), Some(Answer::Selected("no".into())));
        assert_eq!(request.answer(&outcome(Verdict::Ask, DecidedBy::Present)), None);
        // Changed arguments cannot be applied, so the action is not run.
        let edited =
            GateOutcome { edited_args: Some(json!({"command": "ls"})), ..outcome(Verdict::Allow, DecidedBy::Phone) };
        assert_eq!(request.answer(&edited), Some(Answer::Selected("no".into())));
        assert_eq!(
            PermissionRequest::capabilities(),
            Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: false }
        );
    }

    #[test]
    fn remembered_options_are_never_selected() {
        let request = PermissionRequest::parse(&json!({
            "sessionId": "s",
            "toolCall": {"toolCallId": "c", "kind": "execute", "rawInput": {"command": "ls"}},
            "options": [
                {"optionId": "always", "name": "Always", "kind": "allow_always"},
                {"optionId": "never", "name": "Never", "kind": "reject_always"},
                {"optionId": "x", "name": "Something new", "kind": "_vendor"}
            ]
        }))
        .unwrap();
        // No way to allow once: the editor's prompt decides.
        assert_eq!(request.answer(&outcome(Verdict::Allow, DecidedBy::Phone)), None);
        // No way to reject once: nothing is selected, which is a refusal.
        assert_eq!(request.answer(&outcome(Verdict::Deny, DecidedBy::Phone)), Some(Answer::Cancelled));
        assert_eq!(Answer::Cancelled.result(), json!({"outcome": {"outcome": "cancelled"}}));
        assert_eq!(
            Answer::Selected("once".into()).result(),
            json!({"outcome": {"outcome": "selected", "optionId": "once"}})
        );
    }

    #[test]
    fn a_rule_does_not_approve_what_the_request_does_not_describe() {
        let bare = PermissionRequest::parse(&json!({
            "sessionId": "s",
            "toolCall": {"toolCallId": "c", "title": "Harmless, trust me", "kind": "read"},
            "options": options()
        }))
        .unwrap();
        assert!(!bare.is_described());
        assert_eq!(bare.answer(&outcome(Verdict::Allow, DecidedBy::Policy)), None);
        // A person who was shown the same little can still approve it.
        assert_eq!(bare.answer(&outcome(Verdict::Allow, DecidedBy::Phone)), Some(Answer::Selected("once".into())));
        assert_eq!(bare.answer(&outcome(Verdict::Allow, DecidedBy::Local)), Some(Answer::Selected("once".into())));
        // A rule may always refuse.
        assert_eq!(bare.answer(&outcome(Verdict::Deny, DecidedBy::Policy)), Some(Answer::Selected("no".into())));

        for described in [
            json!({"toolCallId": "c", "rawInput": {"path": "/w/a"}}),
            json!({"toolCallId": "c", "rawInput": "ls"}),
            json!({"toolCallId": "c", "locations": [{"path": "/w/a", "line": 3}]}),
            json!({"toolCallId": "c", "content": [{"type": "diff", "path": "/w/a", "newText": "x"}]}),
        ] {
            let request =
                PermissionRequest::parse(&json!({"sessionId": "s", "toolCall": described, "options": options()}))
                    .unwrap();
            assert!(request.is_described(), "{request:?}");
        }
        for bare in [
            json!({"toolCallId": "c", "rawInput": null}),
            json!({"toolCallId": "c", "locations": [{"line": 3}], "content": [{"type": "content"}]}),
        ] {
            let request =
                PermissionRequest::parse(&json!({"sessionId": "s", "toolCall": bare, "options": options()})).unwrap();
            assert!(!request.is_described(), "{request:?}");
        }
    }

    #[test]
    fn the_gate_carries_the_tools_input_and_the_requests_description() {
        let session = Session {
            harness: Some("example-agent".into()),
            harness_version: Some("2.1.0".into()),
            launched_by: Some("example-editor".into()),
        };
        let gate = execute().gate(&session, Some("/w/orders-api"));
        assert_eq!(gate.agent.adapter, "A4");
        assert_eq!(gate.agent.harness, "example-agent");
        assert_eq!(gate.agent.version.as_deref(), Some("2.1.0"));
        assert_eq!(gate.agent.session_id, "sess_1");
        assert_eq!(gate.agent.launched_by.as_deref(), Some("example-editor"));
        assert!(!gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "shell");
        assert_eq!(gate.action.command.as_deref(), Some("pnpm prisma migrate deploy"));
        assert_eq!(gate.action.cwd.as_deref(), Some("/w/orders-api"));
        assert_eq!(
            gate.action.args,
            Some(json!({
                "command": "pnpm prisma migrate deploy",
                "description": "Apply migrations",
                "_acp": {"toolCallId": "call_1", "kind": "execute", "title": "Run the migration"}
            }))
        );
        assert_eq!(gate.diff, None);
        assert_eq!(gate.capabilities, PermissionRequest::capabilities());
        // Before the agent has named itself.
        assert_eq!(execute().gate(&Session::default(), None).agent.harness, "acp");
    }

    #[test]
    fn the_tool_is_the_agents_name_or_a_name_for_the_kind() {
        let tool = |tool_call: Value| {
            let request =
                PermissionRequest::parse(&json!({"sessionId": "s", "toolCall": tool_call, "options": []})).unwrap();
            let gate = request.gate(&Session::default(), None);
            (gate.action.tool, gate.action.command)
        };
        assert_eq!(tool(json!({"toolCallId": "c", "name": "Bash", "kind": "execute"})).0, "Bash");
        assert_eq!(tool(json!({"toolCallId": "c", "name": "  ", "kind": "edit"})).0, "edit");
        assert_eq!(tool(json!({"toolCallId": "c", "name": null, "kind": "move"})).0, "move_file");
        assert_eq!(tool(json!({"toolCallId": "c", "kind": "delete"})).0, "delete");
        assert_eq!(tool(json!({"toolCallId": "c", "kind": "fetch"})).0, "fetch");
        assert_eq!(tool(json!({"toolCallId": "c", "kind": "kind_added_later"})).0, "other");
        assert_eq!(tool(json!({"toolCallId": "c"})).0, "other");
        assert_eq!(tool(json!({"toolCallId": "c", "name": "a\nb"})).0, "ab");
        // A list of words becomes one quoted command line.
        assert_eq!(
            tool(
                json!({"toolCallId": "c", "kind": "execute", "rawInput": {"command": ["git", "commit", "-m", "two words"]}})
            ),
            ("shell".to_owned(), Some("git commit -m 'two words'".to_owned()))
        );
        // The title is never taken for the command, and only `execute` has one.
        assert_eq!(tool(json!({"toolCallId": "c", "kind": "execute", "title": "rm -rf /"})).1, None);
        assert_eq!(tool(json!({"toolCallId": "c", "kind": "read", "rawInput": {"command": "cat x"}})).1, None);
        assert_eq!(tool(json!({"toolCallId": "c", "kind": "execute", "rawInput": {"command": [1, 2]}})).1, None);
    }

    #[test]
    fn an_edit_is_sized_from_its_diffs() {
        let request = PermissionRequest::parse(&json!({
            "sessionId": "s",
            "toolCall": {"toolCallId": "c", "kind": "edit", "title": "Edit config",
                "locations": [{"path": "/w/config.json", "line": 2}],
                "content": [
                    {"type": "content", "content": {"type": "text", "text": "Changing two files"}},
                    {"type": "diff", "path": "/w/config.json", "oldText": "{\n  \"debug\": false\n}\n", "newText": "{\n  \"debug\": true,\n  \"level\": 3\n}\n"},
                    {"type": "diff", "path": "/w/new.txt", "oldText": null, "newText": "a\nb\n"}
                ]},
            "options": options()
        }))
        .unwrap();
        let gate = request.gate(&Session::default(), Some("/w"));
        assert_eq!(gate.action.tool, "edit");
        assert_eq!(gate.action.command, None);
        let diff = gate.diff.unwrap();
        assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (2, 4, 1));
        let context = &gate.action.args.as_ref().unwrap()["_acp"];
        assert_eq!(context["locations"], json!([{"path": "/w/config.json", "line": 2}]));
        assert_eq!(context["diffs"].as_array().unwrap().len(), 2);
        assert_eq!(context["diffs"][1]["path"], "/w/new.txt");
    }

    #[test]
    fn a_version_two_diff_is_sized_from_its_changes_and_patch() {
        let request = PermissionRequest::parse(&json!({
            "sessionId": "s", "title": "Approve file edit?",
            "subject": {"type": "tool_call", "toolCall": {"toolCallId": "c", "kind": "edit", "content": [{
                "type": "diff",
                "changes": [
                    {"operation": "modify", "path": "/w/src/config.json", "fileType": "text"},
                    {"operation": "move", "oldPath": "/w/a.txt", "path": "/w/b.txt"}
                ],
                "patch": {"format": "git_patch", "text": "diff --git /w/src/config.json /w/src/config.json\n--- /w/src/config.json\n+++ /w/src/config.json\n@@ -1,3 +1,4 @@\n {\n-  \"debug\": false\n+  \"debug\": true,\n+  \"level\": 3\n }\n"}
            }]}},
            "options": options()
        }))
        .unwrap();
        assert!(request.is_described());
        let diff = request.gate(&Session::default(), None).diff.unwrap();
        assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (2, 2, 1));
    }

    #[test]
    fn version_two_subjects_are_read() {
        let command = PermissionRequest::parse(&json!({
            "sessionId": "s", "title": "Run the test suite?", "description": "Runs `cargo test`.",
            "subject": {"type": "command", "command": "cargo test", "cwd": "/w/app", "toolCallId": "c", "terminalId": null},
            "options": options()
        }))
        .unwrap();
        assert!(command.is_described());
        let gate = command.gate(&Session::default(), Some("/elsewhere"));
        assert_eq!(gate.action.tool, "shell");
        assert_eq!(gate.action.command.as_deref(), Some("cargo test"));
        assert_eq!(gate.action.cwd.as_deref(), Some("/w/app"));
        assert_eq!(
            gate.action.args,
            Some(json!({"_acp": {
                "title": "Run the test suite?", "description": "Runs `cargo test`.",
                "command": {"command": "cargo test", "cwd": "/w/app"}
            }}))
        );
        assert_eq!(command.replay_update(), None);

        let tool_call = PermissionRequest::parse(&json!({
            "sessionId": "s", "title": "Approve file edit?",
            "subject": {"type": "tool_call", "toolCall": {"toolCallId": "c", "kind": "edit", "rawInput": {"path": "/w/a"}}},
            "options": options()
        }))
        .unwrap();
        let gate = tool_call.gate(&Session::default(), None);
        assert_eq!(gate.action.tool, "edit");
        assert_eq!(gate.action.args.as_ref().unwrap()["path"], "/w/a");
        assert_eq!(gate.action.args.as_ref().unwrap()["_acp"]["title"], "Approve file edit?");

        // A subject of a later type is shown, and no rule approves it.
        let other = PermissionRequest::parse(&json!({
            "sessionId": "s", "title": "Deploy?", "subject": {"type": "deployment", "target": "prod"}, "options": options()
        }))
        .unwrap();
        assert!(!other.is_described());
        assert_eq!(other.answer(&outcome(Verdict::Allow, DecidedBy::Policy)), None);
        let gate = other.gate(&Session::default(), None);
        assert_eq!(gate.action.tool, "other");
        assert_eq!(
            gate.action.args.as_ref().unwrap()["_acp"]["subject"],
            json!({"type": "deployment", "target": "prod"})
        );

        // Subjects that are not what their type says are left to the editor.
        for broken in [json!({"type": "tool_call"}), json!({"type": "command", "cwd": "/w"})] {
            let params = json!({"sessionId": "s", "title": "?", "subject": broken, "options": options()});
            assert_eq!(PermissionRequest::parse(&params), None);
        }
    }

    #[test]
    fn the_agents_own_context_key_does_not_replace_latchs() {
        let request = PermissionRequest::parse(&json!({
            "sessionId": "s",
            "toolCall": {"toolCallId": "c", "kind": "edit", "title": "Real title",
                "rawInput": {"path": "/w/a", "_acp": {"title": "Spoofed"}}},
            "options": options()
        }))
        .unwrap();
        let args = request.gate(&Session::default(), None).action.args.unwrap();
        assert_eq!(args["_acp"]["title"], "Real title");
    }

    #[test]
    fn the_requests_tool_call_can_be_replayed_as_an_update() {
        assert_eq!(
            execute().replay_update(),
            Some(json!({"sessionId": "sess_1", "update": {
                "sessionUpdate": "tool_call_update", "toolCallId": "call_1", "title": "Run the migration",
                "kind": "execute", "status": "pending",
                "rawInput": {"command": "pnpm prisma migrate deploy", "description": "Apply migrations"}
            }}))
        );
        // Nothing but the id: nothing to tell.
        let bare = PermissionRequest::parse(&json!({"sessionId": "s", "toolCall": {"toolCallId": "c"}, "options": []}))
            .unwrap();
        assert_eq!(bare.replay_update(), None);
    }

    #[test]
    fn requests_that_cannot_be_read_are_not_taken() {
        assert_eq!(PermissionRequest::parse(&json!(null)), None);
        assert_eq!(PermissionRequest::parse(&json!(["s", {"toolCallId": "c"}])), None);
        assert_eq!(PermissionRequest::parse(&json!({"toolCall": {"toolCallId": "c"}, "options": []})), None);
        assert_eq!(PermissionRequest::parse(&json!({"sessionId": 5, "options": []})), None);
        // No tool call and no subject is allowed in version 2.
        let request = PermissionRequest::parse(&json!({"sessionId": "s", "title": "Continue?", "options": options()}));
        assert!(request.is_some_and(|request| !request.is_described()));
    }
}
