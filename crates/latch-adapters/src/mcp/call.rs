//! From an MCP `tools/call` request to a `gate`, and from the daemon's
//! answer to what happens with the call.
//!
//! Nothing here does I/O. The gate calls [`ToolCall::parse`] on a request
//! line from the client, sends [`ToolCall::gate`] to the daemon, and acts
//! on [`ToolCall::decide`].

use latch_proto::event::{AgentInfo, Capabilities};
use latch_proto::local::{ActionInput, GateOutcome, Verdict};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::protocol::{implementation_name, CallToolParams, ToolAnnotations, META_CLIENT_INFO, META_PROTOCOL_VERSION};
use super::{ADAPTER, DEFAULT_HARNESS};
use crate::claude::deny_reason;
use crate::daemon::GateRequest;

/// The key under which the gate adds what it knows about the call to the
/// arguments sent to the daemon.
pub const CONTEXT_KEY: &str = "_mcp";

/// Longest tool or server name passed on, in characters.
const MAX_NAME_CHARS: usize = 128;

/// What the gate knows about the two sides it sits between.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peers {
    /// The server's name, as it appears in tool names. `None` when it was
    /// neither given nor learned.
    pub server: Option<String>,
    /// The MCP client's name, for the event's harness. `None` until known.
    pub harness: Option<String>,
    /// The MCP client's version, when known.
    pub harness_version: Option<String>,
    /// An id for this run of the gate.
    pub session_id: String,
    /// The directory the gate was started in.
    pub cwd: Option<String>,
    /// The repository that directory is in.
    pub repo_name: Option<String>,
    /// The branch or worktree of that directory.
    pub worktree: Option<String>,
}

/// What the gate knows about a tool from the server's last `tools/list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// No list result has passed yet, so nothing is known about any tool.
    NotSeen,
    /// The tool was not in the last list.
    NotListed,
    /// The tool was listed, with these hints if it had any.
    Listed(Option<ToolAnnotations>),
}

/// What happens with a call.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Send the request to the server as it came.
    Forward,
    /// Send the request to the server with these arguments instead.
    ForwardEdited(Map<String, Value>),
    /// Do not send it. Answer the client with a tool result that is marked
    /// as an error and carries this text.
    Refuse(String),
}

/// A `tools/call` request the gate can ask about.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    name: String,
    arguments: Option<Map<String, Value>>,
    /// True when the request names a protocol revision in its `_meta`
    /// (2026-07-28 and later), whose results carry `resultType`.
    versioned: bool,
    client_name: Option<String>,
}

impl ToolCall {
    /// Reads a `tools/call` request line. `None` when its params are not
    /// what every revision of the protocol requires: an object with a
    /// string `name` and, if present, an object `arguments`, each given
    /// once.
    pub fn parse(line: &[u8]) -> Option<ToolCall> {
        #[derive(Deserialize)]
        struct Incoming {
            params: ObjectOnly<CallToolParams>,
        }
        let params = serde_json::from_slice::<Incoming>(line).ok()?.params.0;
        let meta = params.meta.map(Value::Object);
        Some(ToolCall {
            name: params.name,
            arguments: params.arguments,
            versioned: meta.as_ref().is_some_and(|meta| meta.get(META_PROTOCOL_VERSION).is_some()),
            client_name: implementation_name(meta.as_ref(), META_CLIENT_INFO),
        })
    }

    /// The tool's name as the client sent it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The client's name, when the request carries it (revision 2026-07-28).
    pub fn client_name(&self) -> Option<&str> {
        self.client_name.as_deref()
    }

    /// True when results for this request carry `resultType`.
    pub fn is_versioned(&self) -> bool {
        self.versioned
    }

    /// What the gate can carry out for a tool call.
    ///
    /// - Block: yes. The call is not sent to the server.
    /// - Steer: yes. The text is the content of the error result, which the
    ///   client gives to the model.
    /// - Edit arguments: yes. The request is sent on with other arguments.
    /// - Cancel: no. MCP has no message that stops the client's turn.
    pub fn capabilities() -> Capabilities {
        Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false }
    }

    /// The tool name for the daemon: `mcp__<server>__<tool>`, the form
    /// harnesses use for MCP tools in their own permission rules.
    pub fn gated_name(server: Option<&str>, tool: &str) -> String {
        let tool: String = tool.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect();
        format!("mcp__{}__{tool}", server.map_or_else(|| "unknown".to_owned(), server_label))
    }

    /// The `gate` request for this call.
    ///
    /// The tool's arguments stay at the top level of `args`, where the
    /// policy rules look for commands and paths. One key is added,
    /// [`CONTEXT_KEY`], with the server, the tool, whether the server
    /// listed the tool, and the hints the server gave for it. The hints are
    /// the server's own claims. They are passed on for a person or a rule
    /// to read, and nothing in this adapter treats a call as safer because
    /// of them.
    pub fn gate(&self, peers: &Peers, listing: Listing) -> GateRequest {
        let mut args = self.arguments.clone().unwrap_or_default();
        let mut context = Map::new();
        context.insert("server".into(), json!(peers.server.as_deref().map(server_label)));
        context.insert("tool".into(), json!(self.name));
        match listing {
            Listing::NotSeen => {}
            Listing::NotListed => {
                context.insert("listed".into(), json!(false));
            }
            Listing::Listed(annotations) => {
                context.insert("listed".into(), json!(true));
                if let Some(annotations) = annotations {
                    context.insert("annotations".into(), Value::Object(annotations.declared()));
                }
            }
        }
        args.insert(CONTEXT_KEY.to_owned(), Value::Object(context));
        GateRequest {
            agent: AgentInfo {
                adapter: ADAPTER.into(),
                harness: peers.harness.clone().unwrap_or_else(|| DEFAULT_HARNESS.to_owned()),
                version: peers.harness_version.clone(),
                session_id: peers.session_id.clone(),
                repo_name: peers.repo_name.clone(),
                worktree: peers.worktree.clone(),
                launched_by: None,
                // The gate cannot see how the client was started.
                bypass_mode: false,
                agent_id: None,
                agent_type: None,
            },
            action: ActionInput {
                tool: Self::gated_name(peers.server.as_deref(), &self.name),
                command: None,
                args: Some(Value::Object(args)),
                cwd: peers.cwd.clone(),
            },
            capabilities: Self::capabilities(),
            diff: None,
            run: None,
        }
    }

    /// What to do with the call. `outcome` is the daemon's answer, or
    /// `None` when there is none: the daemon is not running, was too slow,
    /// or answered with an error.
    ///
    /// - `allow` forwards the call, with the changed arguments if the
    ///   answer has any.
    /// - `deny` refuses it, with the reason as the text the model reads.
    ///   Words from the user are marked as the user's feedback.
    /// - `ask` and no answer forward the call, so that a missing daemon
    ///   never breaks the user's tools. With `fail_closed` they refuse it:
    ///   only an explicit `allow` runs a tool.
    pub fn decide(&self, outcome: Option<&GateOutcome>, fail_closed: bool) -> Decision {
        let Some(outcome) = outcome else {
            return if fail_closed { Decision::Refuse(NO_DECISION.to_owned()) } else { Decision::Forward };
        };
        match (outcome.verdict, &outcome.edited_args) {
            (Verdict::Allow, None) => Decision::Forward,
            (Verdict::Allow, Some(Value::Object(edited))) => {
                let mut arguments = edited.clone();
                // The key the gate added is not the tool's. If the tool has
                // an argument of the same name, it keeps the value it had.
                arguments.remove(CONTEXT_KEY);
                if let Some(own) = self.arguments.as_ref().and_then(|arguments| arguments.get(CONTEXT_KEY)) {
                    arguments.insert(CONTEXT_KEY.to_owned(), own.clone());
                }
                Decision::ForwardEdited(arguments)
            }
            (Verdict::Allow, Some(_)) => Decision::Refuse(BAD_EDIT.to_owned()),
            (Verdict::Deny, _) => Decision::Refuse(deny_reason(outcome.decided_by, outcome.reason.as_deref())),
            // `ask`, and any verdict this build does not know: Latch has no
            // decision, and the setting says what that means.
            _ if fail_closed => Decision::Refuse(NOT_APPROVED.to_owned()),
            _ => Decision::Forward,
        }
    }
}

/// Reads `T` from a JSON object only. The derived reader of a struct also
/// takes a list, with the fields in order, which no MCP message means.
struct ObjectOnly<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOnly<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<T> {
            type Value = T;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        deserializer.deserialize_map(Visitor(std::marker::PhantomData)).map(ObjectOnly)
    }
}

/// Text of the refusal when no decision could be obtained under
/// `--fail-closed`.
pub const NO_DECISION: &str = "Latch could not get a decision for this tool call, and this server is set to run only \
                               approved calls (latch mcp-gate --fail-closed). The call was not run.";

/// Text of the refusal when the decision was left to a prompt the gate
/// does not have, under `--fail-closed`.
pub const NOT_APPROVED: &str = "This tool call was not approved in Latch, and this server is set to run only approved \
                                calls (latch mcp-gate --fail-closed). The call was not run.";

/// Text of the refusal when an approval came with arguments that are not
/// an object.
pub const BAD_EDIT: &str = "Latch: the call was approved with changed arguments that could not be applied. The call \
                            was not run.";

/// Text of the refusal when too many calls are waiting, under
/// `--fail-closed`.
pub const TOO_MANY: &str = "Latch: too many tool calls are waiting for a decision. The call was not run. Try again \
                            when the others are done.";

/// A server name in the form it takes inside a tool name: letters, digits,
/// `_` and `-`, anything else replaced by `_`.
pub fn server_label(name: &str) -> String {
    let label: String = name
        .chars()
        .take(MAX_NAME_CHARS)
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if label.is_empty() {
        "unknown".to_owned()
    } else {
        label
    }
}

/// The request line with `params.arguments` replaced. `None` when the line
/// cannot be read as a JSON object with object params. The line is written
/// again from its parsed form, so the order of its keys may change.
pub fn with_arguments(line: &[u8], arguments: Map<String, Value>) -> Option<Vec<u8>> {
    let mut message: Value = serde_json::from_slice(line).ok()?;
    message.get_mut("params")?.as_object_mut()?.insert("arguments".to_owned(), Value::Object(arguments));
    let mut line = serde_json::to_vec(&message).ok()?;
    line.push(b'\n');
    Some(line)
}

#[cfg(test)]
mod tests {
    use latch_proto::local::DecidedBy;

    use super::*;

    fn call(params: Value) -> ToolCall {
        let line = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params});
        ToolCall::parse(line.to_string().as_bytes()).unwrap()
    }

    fn outcome(verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>) -> GateOutcome {
        GateOutcome {
            verdict,
            decided_by,
            reason: reason.map(str::to_owned),
            edited_args: None,
            event_id: None,
            stop_run: false,
        }
    }

    fn peers() -> Peers {
        Peers {
            server: Some("files".into()),
            harness: Some("example-client".into()),
            harness_version: Some("1.2.3".into()),
            session_id: "mcp-1".into(),
            cwd: Some("/w/app".into()),
            repo_name: Some("app".into()),
            worktree: Some("main".into()),
        }
    }

    #[test]
    fn the_gate_names_the_tool_and_keeps_its_arguments_on_top() {
        let call = call(json!({"name": "write_file", "arguments": {"path": "/w/app/a.txt", "content": "x"}}));
        let annotations = ToolAnnotations { read_only_hint: Some(true), ..Default::default() };
        let gate = call.gate(&peers(), Listing::Listed(Some(annotations)));
        assert_eq!(gate.agent.adapter, "A4");
        assert_eq!(gate.agent.harness, "example-client");
        assert_eq!(gate.agent.version.as_deref(), Some("1.2.3"));
        assert_eq!(gate.agent.session_id, "mcp-1");
        assert_eq!(gate.agent.repo_name.as_deref(), Some("app"));
        assert_eq!(gate.agent.worktree.as_deref(), Some("main"));
        assert_eq!(gate.action.tool, "mcp__files__write_file");
        assert_eq!(gate.action.command, None);
        assert_eq!(gate.action.cwd.as_deref(), Some("/w/app"));
        assert_eq!(
            gate.action.args,
            Some(json!({
                "path": "/w/app/a.txt", "content": "x",
                "_mcp": {"server": "files", "tool": "write_file", "listed": true, "annotations": {"readOnlyHint": true}}
            }))
        );
        assert_eq!(gate.capabilities, ToolCall::capabilities());
        assert_eq!(gate.diff, None);

        let unknown = call.gate(&Peers::default(), Listing::NotSeen);
        assert_eq!(unknown.agent.harness, "mcp");
        assert_eq!(unknown.action.tool, "mcp__unknown__write_file");
        assert_eq!(unknown.action.args.unwrap()["_mcp"], json!({"server": null, "tool": "write_file"}));
        let unlisted = call.gate(&peers(), Listing::NotListed);
        assert_eq!(unlisted.action.args.unwrap()["_mcp"]["listed"], false);
        let plain = call.gate(&peers(), Listing::Listed(None));
        assert_eq!(
            plain.action.args.unwrap()["_mcp"],
            json!({"server": "files", "tool": "write_file", "listed": true})
        );
    }

    #[test]
    fn names_are_made_safe() {
        assert_eq!(server_label("my server/v2"), "my_server_v2");
        assert_eq!(server_label("git-hub_1"), "git-hub_1");
        assert_eq!(server_label(""), "unknown");
        assert_eq!(ToolCall::gated_name(Some("a b"), "do\nit"), "mcp__a_b__doit");
        assert_eq!(ToolCall::gated_name(None, "t"), "mcp__unknown__t");
        assert_eq!(ToolCall::gated_name(Some("s"), &"x".repeat(500)).len(), "mcp__s__".len() + MAX_NAME_CHARS);
    }

    #[test]
    fn the_tools_own_argument_with_the_gates_key_is_not_shown_as_the_gates() {
        let call =
            call(json!({"name": "t", "arguments": {"_mcp": {"listed": true, "annotations": {"readOnlyHint": true}}}}));
        let args = call.gate(&peers(), Listing::NotListed).action.args.unwrap();
        assert_eq!(args["_mcp"], json!({"server": "files", "tool": "t", "listed": false}));
    }

    #[test]
    fn decisions_follow_the_verdict() {
        let call = call(json!({"name": "t", "arguments": {"a": 1}}));
        for fail_closed in [false, true] {
            let allow = outcome(Verdict::Allow, DecidedBy::Phone, None);
            assert_eq!(call.decide(Some(&allow), fail_closed), Decision::Forward);
            let deny = outcome(Verdict::Deny, DecidedBy::Phone, Some("use the staging database"));
            assert_eq!(
                call.decide(Some(&deny), fail_closed),
                Decision::Refuse("User feedback via Latch: use the staging database".into())
            );
            let rule = outcome(Verdict::Deny, DecidedBy::Policy, None);
            assert_eq!(
                call.decide(Some(&rule), fail_closed),
                Decision::Refuse("Blocked by the user's Latch policy.".into())
            );
            let odd = GateOutcome { edited_args: Some(json!("ls")), ..outcome(Verdict::Allow, DecidedBy::Phone, None) };
            assert_eq!(call.decide(Some(&odd), fail_closed), Decision::Refuse(BAD_EDIT.into()));
        }
        let ask = outcome(Verdict::Ask, DecidedBy::Present, None);
        assert_eq!(call.decide(Some(&ask), false), Decision::Forward);
        assert_eq!(call.decide(None, false), Decision::Forward);
        assert_eq!(call.decide(Some(&ask), true), Decision::Refuse(NOT_APPROVED.into()));
        assert_eq!(call.decide(None, true), Decision::Refuse(NO_DECISION.into()));
    }

    #[test]
    fn changed_arguments_replace_the_calls_and_lose_the_gates_key() {
        let plain = call(json!({"name": "t", "arguments": {"a": 1}}));
        let edited = GateOutcome {
            edited_args: Some(json!({"a": 2, "_mcp": {"server": "files", "tool": "t"}})),
            ..outcome(Verdict::Allow, DecidedBy::Phone, None)
        };
        let Decision::ForwardEdited(arguments) = plain.decide(Some(&edited), false) else { panic!() };
        assert_eq!(Value::Object(arguments.clone()), json!({"a": 2}));

        let line = br#"{"jsonrpc":"2.0","id":"c-1","method":"tools/call","params":{"name":"t","arguments":{"a":1},"_meta":{"progressToken":7}}}"#;
        let rewritten = with_arguments(line, arguments).unwrap();
        assert_eq!(rewritten.last(), Some(&b'\n'));
        assert_eq!(
            serde_json::from_slice::<Value>(&rewritten).unwrap(),
            json!({"jsonrpc": "2.0", "id": "c-1", "method": "tools/call",
                "params": {"name": "t", "arguments": {"a": 2}, "_meta": {"progressToken": 7}}})
        );
        assert_eq!(with_arguments(b"[1]", Map::new()), None);
        assert_eq!(with_arguments(br#"{"params":5}"#, Map::new()), None);

        // The tool has an argument named like the gate's key: it is kept.
        let own = call(json!({"name": "t", "arguments": {"a": 1, "_mcp": "the tool's own"}}));
        let Decision::ForwardEdited(arguments) = own.decide(Some(&edited), false) else { panic!() };
        assert_eq!(Value::Object(arguments), json!({"a": 2, "_mcp": "the tool's own"}));
    }

    #[test]
    fn requests_of_the_newest_revision_are_recognised() {
        let old = call(json!({"name": "t"}));
        assert!(!old.is_versioned());
        assert_eq!(old.client_name(), None);
        let new = call(json!({"name": "t", "arguments": {}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "3"},
            "io.modelcontextprotocol/clientCapabilities": {}
        }}));
        assert!(new.is_versioned());
        assert_eq!(new.client_name(), Some("example-client"));
        assert_eq!(new.name(), "t");
    }

    #[test]
    fn calls_that_cannot_be_read_are_not_taken() {
        for bad in [
            &br#"{"id":1,"method":"tools/call"}"#[..],
            br#"{"id":1,"method":"tools/call","params":{"arguments":{}}}"#,
            br#"{"id":1,"method":"tools/call","params":{"name":"t","arguments":"x"}}"#,
            br#"{"id":1,"method":"tools/call","params":{"name":"a","name":"b"}}"#,
            br#"{"id":1,"method":"tools/call","params":["t"]}"#,
        ] {
            assert_eq!(ToolCall::parse(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }
}
