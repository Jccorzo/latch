//! What Codex sends a hook on standard input.
//!
//! The field names come from the JSON Schema files Codex generates for its
//! hooks (`codex-rs/hooks/schema/generated/` in `openai/codex`). Only the
//! fields this adapter uses are listed, and every field except the event
//! name is optional here, so that a payload from an older or newer Codex
//! still parses. Unknown fields are ignored.

use serde::Deserialize;
use serde_json::Value;

/// The hook events this adapter knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Codex is about to ask for approval of an action.
    PermissionRequest,
    /// A tool call is about to run.
    PreToolUse,
    /// A tool call finished.
    PostToolUse,
    /// The main agent finished a turn.
    Stop,
    /// A sub-agent finished.
    SubagentStop,
}

impl Event {
    /// The event for a `hook_event_name` value, when this adapter knows it.
    pub fn from_name(name: &str) -> Option<Event> {
        match name {
            "PermissionRequest" => Some(Event::PermissionRequest),
            "PreToolUse" => Some(Event::PreToolUse),
            "PostToolUse" => Some(Event::PostToolUse),
            "Stop" => Some(Event::Stop),
            "SubagentStop" => Some(Event::SubagentStop),
            _ => None,
        }
    }
}

/// One hook call, as parsed from standard input.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// The event name, such as `PermissionRequest`.
    pub hook_event_name: String,
    /// The Codex thread id.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    /// The turn the event belongs to. A Codex addition to the hook format.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub turn_id: Option<String>,
    /// The directory the action applies to.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    /// `default`, or `bypassPermissions` when Codex never asks for approval.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub permission_mode: Option<String>,
    /// Set inside a sub-agent.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_id: Option<String>,
    /// Set inside a sub-agent, and on `SubagentStop`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_type: Option<String>,

    /// `Bash`, `apply_patch`, `write_stdin`, `request_permissions`, or the
    /// name of an MCP tool.
    #[serde(default)]
    pub tool_name: Option<String>,
    /// The tool's arguments. For `Bash` and `apply_patch` the text is in
    /// `command`.
    #[serde(default)]
    pub tool_input: Option<Value>,
    /// `PreToolUse` only: true when the call is shown for review and the
    /// hook's answer is not applied.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub review_only: Option<bool>,

    /// `Stop` and `SubagentStop`: the agent's last message.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub last_assistant_message: Option<String>,
}

impl HookInput {
    /// Parses the bytes Codex wrote to standard input.
    pub fn parse(bytes: &[u8]) -> Result<HookInput, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    /// The event, when this adapter knows it.
    pub fn event(&self) -> Option<Event> {
        Event::from_name(&self.hook_event_name)
    }

    /// True when Codex runs with approval prompts turned off
    /// (`approval_policy = "never"`). Codex then never raises
    /// `PermissionRequest`.
    pub fn bypass_mode(&self) -> bool {
        self.permission_mode.as_deref() == Some("bypassPermissions")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_and_missing_optional_fields_are_accepted() {
        let input = HookInput::parse(br#"{"hook_event_name":"Stop","added_later":{"x":1}}"#).unwrap();
        assert_eq!(input.event(), Some(Event::Stop));
        assert_eq!(input.session_id, None);
        assert!(!input.bypass_mode());
    }

    #[test]
    fn null_values_read_as_missing() {
        let input = HookInput::parse(
            br#"{"hook_event_name":"Stop","last_assistant_message":null,"transcript_path":null,"cwd":"/w"}"#,
        )
        .unwrap();
        assert_eq!(input.last_assistant_message, None);
        assert_eq!(input.cwd.as_deref(), Some("/w"));
    }

    #[test]
    fn the_event_name_is_required_and_unknown_names_are_kept() {
        assert!(HookInput::parse(br#"{"session_id":"s"}"#).is_err());
        assert!(HookInput::parse(b"not json").is_err());
        let input = HookInput::parse(br#"{"hook_event_name":"PreCompact"}"#).unwrap();
        assert_eq!(input.event(), None);
        assert_eq!(input.hook_event_name, "PreCompact");
    }

    #[test]
    fn only_the_never_policy_counts_as_bypass() {
        for (mode, expected) in [("default", false), ("bypassPermissions", true), ("dontAsk", false)] {
            let text = format!(r#"{{"hook_event_name":"PreToolUse","permission_mode":"{mode}"}}"#);
            assert_eq!(HookInput::parse(text.as_bytes()).unwrap().bypass_mode(), expected, "{mode}");
        }
    }
}
