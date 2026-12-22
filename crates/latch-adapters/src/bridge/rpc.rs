//! JSON-RPC 2.0 as ACP and MCP use it, and as the Codex app-server uses it
//! without the version field: one message per line, no batches.
//!
//! A bridge looks at lines and almost never writes any. [`Head`] tells what
//! kind of message a line is without building its `params` in memory. The
//! `*_line` functions write the few messages a bridge sends itself.

use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::Value;

/// The `id` of a request and of its response.
///
/// Both protocols allow a string or a number. The id is kept as the JSON
/// text it parses to, so a string `"1"` and a number `1` stay different and
/// the id can be written back as it was.
///
/// A number that does not fit `u64`, `i64` or `f64` exactly is written back
/// as the nearest `f64`. No known implementation uses such ids.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Id(String);

impl Id {
    /// Reads an id from a JSON value. `None` for anything but a string or a
    /// number.
    pub(crate) fn from_value(value: &Value) -> Option<Id> {
        match value {
            Value::String(_) | Value::Number(_) => serde_json::to_string(value).ok().map(Id),
            _ => None,
        }
    }

    /// The id as JSON text: `7`, or `"abc"` with its quotes.
    pub(crate) fn json(&self) -> &str {
        &self.0
    }

    /// The id as a JSON value.
    pub(crate) fn to_value(&self) -> Value {
        serde_json::from_str(&self.0).unwrap_or(Value::Null)
    }
}

/// What kind of message a line is. Read from `id`, `method`, `result` and
/// `error` only; `params` and everything else is skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Head {
    /// Has `id` and `method`: the sender expects a response.
    Request { id: Id, method: String },
    /// Has `method` and no `id`.
    Notification { method: String },
    /// Has `id` and `result` or `error`: the answer to a request.
    Response { id: Id },
    /// A JSON object that is none of the above.
    Other,
}

#[derive(Deserialize)]
struct RawHead {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    /// True when the key is there, whatever its value: `"result": null` is
    /// a result.
    #[serde(default, deserialize_with = "present")]
    result: bool,
    #[serde(default, deserialize_with = "present")]
    error: bool,
}

fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

impl Head {
    /// Reads the kind of message from one line. `None` when the line is not
    /// a JSON object, has a key twice, or its `id` or `method` has the wrong
    /// type. A JSON array (a batch, which only MCP revision 2025-03-26
    /// allowed) is `None` too.
    pub(crate) fn parse(line: &[u8]) -> Option<Head> {
        let raw: RawHead = serde_json::from_slice(line).ok()?;
        let id = match &raw.id {
            // `"id": null` is how some senders mark a notification.
            None | Some(Value::Null) => None,
            Some(value) => Some(Id::from_value(value)?),
        };
        Some(match (id, raw.method) {
            (Some(id), Some(method)) => Head::Request { id, method },
            (None, Some(method)) => Head::Notification { method },
            (Some(id), None) if raw.result || raw.error => Head::Response { id },
            _ => Head::Other,
        })
    }
}

/// The `params` of a request or notification. Parsed only for the methods a
/// bridge handles.
pub(crate) fn params_of(line: &[u8]) -> Option<Value> {
    #[derive(Deserialize)]
    struct Incoming {
        #[serde(default)]
        params: Value,
    }
    serde_json::from_slice::<Incoming>(line).ok().map(|message| message.params)
}

/// The `result` of a response. `None` for an error response.
pub(crate) fn result_of(line: &[u8]) -> Option<Value> {
    #[derive(Deserialize)]
    struct Incoming {
        #[serde(default)]
        result: Option<Value>,
    }
    serde_json::from_slice::<Incoming>(line).ok().and_then(|message| message.result)
}

/// The `message` of an error response. `None` for a result response.
pub(crate) fn error_message_of(line: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Incoming {
        #[serde(default)]
        error: Option<Value>,
    }
    let error = serde_json::from_slice::<Incoming>(line).ok()?.error?;
    Some(error.get("message").and_then(Value::as_str).unwrap_or("").to_owned())
}

/// One line answering the request `id` with `result`, ending in a line break.
pub(crate) fn result_line(id: &Id, result: &Value) -> Vec<u8> {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result}}}\n", id.json()).into_bytes()
}

/// Like [`result_line`], without the `"jsonrpc"` field. The Codex
/// app-server protocol is JSON-RPC in everything but that field.
pub(crate) fn bare_result_line(id: &Id, result: &Value) -> Vec<u8> {
    format!("{{\"id\":{},\"result\":{result}}}\n", id.json()).into_bytes()
}

/// One line answering with an error, ending in a line break. Without an id
/// the answer carries `"id": null`, which JSON-RPC uses when the request
/// could not be read.
pub(crate) fn error_line(id: Option<&Id>, code: i64, message: &str) -> Vec<u8> {
    let error = serde_json::json!({"code": code, "message": message});
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{error}}}\n", id.map_or("null", Id::json)).into_bytes()
}

/// One notification line, ending in a line break.
pub(crate) fn notification_line(method: &str, params: &Value) -> Vec<u8> {
    let mut line = serde_json::to_vec(&serde_json::json!({"jsonrpc": "2.0", "method": method, "params": params}))
        .expect("a notification always serialises");
    line.push(b'\n');
    line
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn id(value: Value) -> Id {
        Id::from_value(&value).unwrap()
    }

    #[test]
    fn the_kind_of_a_message_is_read_from_its_keys() {
        let request =
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"deep":[1,{"x":null}]},"trace":{"a":"b"}}"#;
        assert_eq!(Head::parse(request), Some(Head::Request { id: id(json!(7)), method: "tools/call".into() }));
        assert_eq!(
            Head::parse(br#"{"jsonrpc":"2.0","method":"session/update","params":{}}"#),
            Some(Head::Notification { method: "session/update".into() })
        );
        assert_eq!(
            Head::parse(br#"{"id":"abc","result":{"outcome":{"outcome":"cancelled"}}}"#),
            Some(Head::Response { id: id(json!("abc")) })
        );
        assert_eq!(
            Head::parse(br#"{"id":3,"error":{"code":-32800,"message":"Request cancelled"}}"#),
            Some(Head::Response { id: id(json!(3)) })
        );
        // A null result is still a result.
        assert_eq!(Head::parse(br#"{"id":3,"result":null}"#), Some(Head::Response { id: id(json!(3)) }));
        assert_eq!(Head::parse(br#"{"id":3}"#), Some(Head::Other));
        assert_eq!(Head::parse(br#"{"id":null,"method":"x"}"#), Some(Head::Notification { method: "x".into() }));
        assert_eq!(Head::parse(b"{}"), Some(Head::Other));
        for bad in [
            &b"[1,2]"[..],
            b"",
            b"not json",
            br#"{"id":true,"method":"x"}"#,
            br#"{"id":{"a":1},"method":"x"}"#,
            br#"{"id":1,"method":2}"#,
            b"{\"id\":1",
            // A key given twice could be read differently by the other side.
            br#"{"id":1,"method":"tools/list","method":"tools/call"}"#,
        ] {
            assert_eq!(Head::parse(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn ids_keep_their_type_and_are_written_back_as_they_were() {
        assert_ne!(id(json!(1)), id(json!("1")));
        assert_eq!(id(json!(1)).json(), "1");
        assert_eq!(id(json!("a\"b")).json(), "\"a\\\"b\"");
        assert_eq!(id(json!(-4)).to_value(), json!(-4));
        assert_eq!(id(json!(1.5)).json(), "1.5");
        assert_eq!(Id::from_value(&json!(null)), None);
        assert_eq!(Id::from_value(&json!([1])), None);
        let Some(Head::Request { id: parsed, .. }) = Head::parse(br#"{"id":"req-1","method":"m"}"#) else { panic!() };
        assert_eq!(parsed, id(json!("req-1")));
    }

    #[test]
    fn written_lines_are_json_rpc() {
        let line = result_line(&id(json!("r-1")), &json!({"outcome": {"outcome": "cancelled"}}));
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(
            serde_json::from_slice::<Value>(&line).unwrap(),
            json!({"jsonrpc": "2.0", "id": "r-1", "result": {"outcome": {"outcome": "cancelled"}}})
        );
        assert_eq!(Head::parse(&line), Some(Head::Response { id: id(json!("r-1")) }));

        // The Codex dialect: the same line without the version field.
        let line = bare_result_line(&id(json!(12)), &json!({"decision": "accept"}));
        assert_eq!(
            serde_json::from_slice::<Value>(&line).unwrap(),
            json!({"id": 12, "result": {"decision": "accept"}})
        );
        assert_eq!(Head::parse(&line), Some(Head::Response { id: id(json!(12)) }));
        assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1);
        assert!(!String::from_utf8_lossy(&line).contains("jsonrpc"));

        let line = error_line(Some(&id(json!(9))), -32600, "no \"batches\"\n");
        assert_eq!(
            serde_json::from_slice::<Value>(&line).unwrap(),
            json!({"jsonrpc": "2.0", "id": 9, "error": {"code": -32600, "message": "no \"batches\"\n"}})
        );
        assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1, "one message per line");
        let line = error_line(None, -32700, "unreadable");
        assert_eq!(serde_json::from_slice::<Value>(&line).unwrap()["id"], Value::Null);

        let line = notification_line("$/cancel_request", &json!({"requestId": id(json!(5)).to_value()}));
        assert_eq!(
            serde_json::from_slice::<Value>(&line).unwrap(),
            json!({"jsonrpc": "2.0", "method": "$/cancel_request", "params": {"requestId": 5}})
        );
        assert_eq!(Head::parse(&line), Some(Head::Notification { method: "$/cancel_request".into() }));
    }

    #[test]
    fn params_results_and_errors_are_read_on_demand() {
        let request = br#"{"id":1,"method":"m","params":{"a":[1,2]}}"#;
        assert_eq!(params_of(request), Some(json!({"a": [1, 2]})));
        assert_eq!(params_of(br#"{"id":1,"method":"m"}"#), Some(Value::Null));
        assert_eq!(
            result_of(br#"{"id":1,"result":{"stopReason":"end_turn"}}"#),
            Some(json!({"stopReason": "end_turn"}))
        );
        assert_eq!(result_of(br#"{"id":1,"error":{"code":1,"message":"x"}}"#), None);
        assert_eq!(
            error_message_of(br#"{"id":1,"error":{"code":1,"message":"went wrong"}}"#).as_deref(),
            Some("went wrong")
        );
        assert_eq!(error_message_of(br#"{"id":1,"result":{}}"#), None);
    }
}
