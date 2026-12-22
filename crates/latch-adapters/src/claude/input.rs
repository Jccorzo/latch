//! What Claude Code sends a hook on standard input.
//!
//! Only the fields this adapter uses are listed. Claude Code sends more, and
//! adds fields over time; unknown fields are ignored. Every field except the
//! event name is optional here, so that a payload from an older or newer
//! Claude Code still parses.
//!
//! The names and types below were compared with inputs captured from Claude
//! Code 2.1.355 (`tests/fixtures/claude/captured_*.json`). That version also
//! sends `transcript_path`, `prompt_id`, `tool_use_id`, `model`, `effort`,
//! `context_window`, and on `PermissionRequest` a `permission_suggestions`
//! list. None of them is used here.

use serde::Deserialize;
use serde_json::Value;

/// The hook events this adapter knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    PreToolUse,
    /// Claude Code is about to ask the user for permission, or, in a run
    /// with nobody to ask, to refuse the call.
    PermissionRequest,
    PostToolUse,
    Notification,
    Stop,
    SubagentStop,
}

impl Event {
    /// Maps Claude Code's `hook_event_name`. `None` for events this adapter
    /// does not handle.
    pub fn from_name(name: &str) -> Option<Event> {
        match name {
            "PreToolUse" => Some(Event::PreToolUse),
            "PermissionRequest" => Some(Event::PermissionRequest),
            "PostToolUse" => Some(Event::PostToolUse),
            "Notification" => Some(Event::Notification),
            "Stop" => Some(Event::Stop),
            "SubagentStop" => Some(Event::SubagentStop),
            _ => None,
        }
    }
}

/// One hook call's input.
#[derive(Debug, Clone, Deserialize)]
pub struct HookInput {
    /// Which event fired, for example `PreToolUse`.
    pub hook_event_name: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    /// Working directory when the hook was called.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    /// `default`, `plan`, `acceptEdits`, `auto`, `dontAsk` or
    /// `bypassPermissions`. Not sent with every event: 2.1.355 leaves it out
    /// of `Notification`, `SessionStart`, `SessionEnd` and `SubagentStart`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub permission_mode: Option<String>,
    /// Set when the hook fires inside a subagent.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_id: Option<String>,
    /// The subagent's type, or the agent the session runs as.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_type: Option<String>,

    /// Tool events: the tool's name, for example `Bash`.
    #[serde(default)]
    pub tool_name: Option<String>,
    /// Tool events: the tool's arguments. The shape depends on the tool.
    #[serde(default)]
    pub tool_input: Option<Value>,

    /// `Notification`: the text shown to the user.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub message: Option<String>,
    /// `Notification`: an optional title.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub title: Option<String>,
    /// `Notification`: which kind, for example `permission_prompt`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub notification_type: Option<String>,

    /// `Stop` and `SubagentStop`: the text of the final reply.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub last_assistant_message: Option<String>,
}

impl HookInput {
    /// Parses the bytes read from standard input.
    pub fn parse(bytes: &[u8]) -> Result<HookInput, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    /// The event, when this adapter handles it.
    pub fn event(&self) -> Option<Event> {
        Event::from_name(&self.hook_event_name)
    }

    /// True when Claude Code runs without its own permission prompts, so a
    /// call Latch does not decide runs unasked.
    pub fn bypass_mode(&self) -> bool {
        self.permission_mode.as_deref() == Some("bypassPermissions")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_and_missing_optional_fields_are_accepted() {
        let input = HookInput::parse(br#"{"hook_event_name":"Stop","added_in_a_later_version":{"x":1}}"#).unwrap();
        assert_eq!(input.event(), Some(Event::Stop));
        assert_eq!(input.session_id, None);
        assert!(!input.bypass_mode());
    }

    #[test]
    fn the_event_name_is_required() {
        assert!(HookInput::parse(br#"{"session_id":"s"}"#).is_err());
        assert!(HookInput::parse(br#"[]"#).is_err());
        assert!(HookInput::parse(br#"{"hook_event_name":7}"#).is_err());
    }

    #[test]
    fn an_odd_value_costs_only_its_own_field_unless_it_names_the_call() {
        let input = HookInput::parse(
            br#"{"hook_event_name":"PreToolUse","session_id":7,"cwd":["/x"],"permission_mode":"bypassPermissions",
                "agent_id":null,"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!((input.session_id, input.cwd, input.agent_id), (None, None, None));
        assert_eq!(input.tool_name.as_deref(), Some("Bash"));
        assert!(input.permission_mode.as_deref() == Some("bypassPermissions"));
        // Which tool is called is not a detail: without it the input is not
        // understood.
        assert!(HookInput::parse(br#"{"hook_event_name":"PreToolUse","tool_name":["Bash"]}"#).is_err());
    }

    #[test]
    fn only_bypass_permissions_counts_as_bypass() {
        for (mode, expected) in [
            ("bypassPermissions", true),
            ("default", false),
            ("plan", false),
            ("acceptEdits", false),
            ("auto", false),
            ("dontAsk", false),
        ] {
            let text = format!(r#"{{"hook_event_name":"PreToolUse","permission_mode":"{mode}"}}"#);
            assert_eq!(HookInput::parse(text.as_bytes()).unwrap().bypass_mode(), expected, "{mode}");
        }
    }

    #[test]
    fn events_outside_the_handled_set_are_unknown() {
        assert_eq!(Event::from_name("SessionStart"), None);
        assert_eq!(Event::from_name("PermissionDenied"), None);
        assert_eq!(Event::from_name("pretooluse"), None);
        assert_eq!(Event::from_name("PermissionRequest"), Some(Event::PermissionRequest));
        assert_eq!(Event::from_name("SubagentStop"), Some(Event::SubagentStop));
    }
}
