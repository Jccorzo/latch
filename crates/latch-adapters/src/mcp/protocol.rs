//! The parts of the Model Context Protocol (MCP) this adapter reads and
//! writes.
//!
//! The names and shapes follow the protocol's schema and documentation
//! (`schema/*/schema.ts` and `docs/specification/` in
//! `modelcontextprotocol/modelcontextprotocol`, read at commit
//! `fb2bcf7ed6be7c262d60b4323690b08d08b8c1ad`), for the revisions
//! 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25 and 2026-07-28. Only the
//! fields the adapter uses are listed. Unknown fields are ignored.
//!
//! MCP is JSON-RPC 2.0. On standard input and output, each message is one
//! line of JSON.

use serde::Deserialize;
use serde_json::{json, Map, Value};

/// Client request: run a tool.
pub const TOOLS_CALL: &str = "tools/call";
/// Client request: list the server's tools, one page at a time.
pub const TOOLS_LIST: &str = "tools/list";
/// Client request: the handshake of revisions up to 2025-11-25. Revision
/// 2026-07-28 has none.
pub const INITIALIZE: &str = "initialize";
/// Client request: ask what the server supports (revision 2026-07-28).
pub const SERVER_DISCOVER: &str = "server/discover";
/// Notification either side may send: the request with this id is no
/// longer wanted.
pub const CANCELLED: &str = "notifications/cancelled";

/// Key in a request's `_meta`: the protocol revision the request is made
/// under (revision 2026-07-28 and later).
pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// Key in a request's `_meta`: the client's name and version.
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
/// Key in a result's `_meta`: the server's name and version.
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// JSON-RPC error code: the message is not a valid request.
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC error code: the params are not what the method takes.
pub const INVALID_PARAMS: i64 = -32602;

/// Params of [`TOOLS_CALL`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct CallToolParams {
    /// The tool's name, as the server listed it.
    pub name: String,
    /// The tool's input. An object when present.
    #[serde(default)]
    pub arguments: Option<Map<String, Value>>,
    /// Request metadata. Since revision 2026-07-28 it carries the protocol
    /// revision and the client's description.
    #[serde(default, rename = "_meta", deserialize_with = "crate::lenient::lenient")]
    pub meta: Option<Map<String, Value>>,
}

/// What a server says about one of its tools. Every field is a hint: the
/// specification tells clients not to trust them unless they trust the
/// server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    /// The tool does not change anything. Taken as false when absent.
    #[serde(default)]
    pub read_only_hint: Option<bool>,
    /// The tool may destroy data. Taken as true when absent.
    #[serde(default)]
    pub destructive_hint: Option<bool>,
    /// Calling it again with the same input changes nothing more. Taken as
    /// false when absent.
    #[serde(default)]
    pub idempotent_hint: Option<bool>,
    /// The tool reaches things outside the server, such as the web. Taken
    /// as true when absent.
    #[serde(default)]
    pub open_world_hint: Option<bool>,
}

impl ToolAnnotations {
    /// The hints as they are sent to the daemon: only the ones the server
    /// gave, under the names the protocol uses.
    pub fn declared(&self) -> Map<String, Value> {
        let mut hints = Map::new();
        let pairs = [
            ("readOnlyHint", self.read_only_hint),
            ("destructiveHint", self.destructive_hint),
            ("idempotentHint", self.idempotent_hint),
            ("openWorldHint", self.open_world_hint),
        ];
        for (name, value) in pairs {
            if let Some(value) = value {
                hints.insert(name.to_owned(), Value::Bool(value));
            }
        }
        hints
    }
}

/// One tool in the result of [`TOOLS_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ListedTool {
    /// The tool's name.
    pub name: String,
    /// The hints the server gave for it, if any.
    #[serde(default)]
    pub annotations: Option<ToolAnnotations>,
}

/// Result of [`TOOLS_LIST`], as far as the adapter reads it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ListToolsResult {
    /// The tools of this page. Entries that are not understood are skipped
    /// by [`ListToolsResult::tools`].
    #[serde(default, rename = "tools")]
    pub raw_tools: Vec<Value>,
}

impl ListToolsResult {
    /// The listed tools that have a name. A tool whose annotations cannot
    /// be read is kept, without annotations.
    pub fn tools(&self) -> Vec<ListedTool> {
        let read = |tool: &Value| {
            ListedTool::deserialize(tool).ok().or_else(|| {
                let name = tool.get("name")?.as_str()?.to_owned();
                Some(ListedTool { name, annotations: None })
            })
        };
        self.raw_tools.iter().filter_map(read).collect()
    }
}

/// Params of [`CANCELLED`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelledParams {
    /// The id of the request that is no longer wanted.
    #[serde(default)]
    pub request_id: Option<Value>,
}

/// The `name` of an implementation description found under `key`.
pub fn implementation_name(holder: Option<&Value>, key: &str) -> Option<String> {
    holder?.get(key)?.get("name")?.as_str().map(str::to_owned)
}

/// The `result` of a tool call that was not run, with the reason as text.
/// It is a tool result marked as an error, which a client shows to the
/// model, not a JSON-RPC error. `versioned` adds the `resultType` that
/// results carry since revision 2026-07-28.
pub fn refused_result(text: &str, versioned: bool) -> Value {
    let mut result = json!({"content": [{"type": "text", "text": text}], "isError": true});
    if versioned {
        result["resultType"] = Value::String("complete".to_owned());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_call_params_are_read_strictly_enough() {
        let params: CallToolParams = serde_json::from_value(json!({
            "name": "get_weather", "arguments": {"location": "Lisbon"},
            "_meta": {"progressToken": "p1"}, "task": {"ttl": 1000}
        }))
        .unwrap();
        assert_eq!(params.name, "get_weather");
        assert_eq!(params.arguments.unwrap()["location"], "Lisbon");
        assert!(serde_json::from_value::<CallToolParams>(json!({"name": "no_args"})).unwrap().arguments.is_none());
        // Not what the schema allows: such a call is not read as one.
        for bad in [json!({"arguments": {}}), json!({"name": 5}), json!({"name": "t", "arguments": [1]}), json!(null)] {
            assert!(serde_json::from_value::<CallToolParams>(bad.clone()).is_err(), "{bad}");
        }
        // A key given twice could be read differently by the server.
        assert!(serde_json::from_str::<CallToolParams>(r#"{"name":"a","name":"b"}"#).is_err());
        assert!(serde_json::from_str::<CallToolParams>(r#"{"name":"a","arguments":{},"arguments":{"x":1}}"#).is_err());
    }

    #[test]
    fn listed_tools_keep_their_name_whatever_else_they_say() {
        let result: ListToolsResult = serde_json::from_value(json!({
            "tools": [
                {"name": "read_file", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true, "title": "Read"}},
                {"name": "delete_file", "annotations": {"destructiveHint": true, "idempotentHint": true, "openWorldHint": false}},
                {"name": "plain"},
                {"name": "odd", "annotations": {"readOnlyHint": "yes"}},
                {"description": "no name"},
                "not an object"
            ],
            "nextCursor": "page-2"
        }))
        .unwrap();
        let tools = result.tools();
        assert_eq!(
            tools.iter().map(|tool| tool.name.as_str()).collect::<Vec<_>>(),
            ["read_file", "delete_file", "plain", "odd"]
        );
        assert_eq!(
            tools[0].annotations.unwrap().declared(),
            json!({"readOnlyHint": true}).as_object().unwrap().clone()
        );
        assert_eq!(
            Value::Object(tools[1].annotations.unwrap().declared()),
            json!({"destructiveHint": true, "idempotentHint": true, "openWorldHint": false})
        );
        assert_eq!(tools[2].annotations, None);
        assert_eq!(tools[3].annotations, None);
    }

    #[test]
    fn a_refusal_is_a_tool_result_marked_as_an_error() {
        assert_eq!(
            refused_result("Blocked.", false),
            json!({"content": [{"type": "text", "text": "Blocked."}], "isError": true})
        );
        assert_eq!(refused_result("Blocked.", true)["resultType"], "complete");
    }

    #[test]
    fn implementation_names_are_found_under_a_key() {
        let result =
            json!({"serverInfo": {"name": "files", "version": "1"}, "_meta": {META_SERVER_INFO: {"name": "files-2"}}});
        assert_eq!(implementation_name(Some(&result), "serverInfo").as_deref(), Some("files"));
        assert_eq!(implementation_name(result.get("_meta"), META_SERVER_INFO).as_deref(), Some("files-2"));
        assert_eq!(implementation_name(result.get("missing"), META_SERVER_INFO), None);
        assert_eq!(implementation_name(Some(&json!({"serverInfo": {"name": 5}})), "serverInfo"), None);
    }
}
