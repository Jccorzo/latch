//! The Gemini CLI adapter: the hook against a stand-in daemon, the installer
//! on realistic settings files, and detection.

mod common;
mod kit;

use std::path::Path;

use common::Scratch;
use latch_adapters::gemini;
use latch_adapters::hookkit::detect::DetectEnv;
use latch_adapters::hookkit::install::ChangeKind;

const INSTALLER: kit::Installer = kit::Installer {
    install: gemini::install,
    uninstall: gemini::uninstall,
    installed_events: gemini::installed_events,
    events: gemini::HOOK_EVENTS,
    harness: gemini::HARNESS,
};

/// A settings file as a user might have it: other settings, their own hooks
/// on the same events, and the older keys Gemini CLI allows under `hooks`.
const USER_SETTINGS: &str = r#"{
  "general": { "vimMode": true, "preferredEditor": "code" },
  "mcpServers": {
    "github": { "command": "npx", "args": ["-y", "example-github-mcp"] }
  },
  "hooksConfig": { "enabled": true, "disabled": ["noisy-hook"] },
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "write_file|replace",
        "sequential": true,
        "hooks": [
          { "name": "secret-scan", "type": "command", "command": "$GEMINI_PROJECT_DIR/.gemini/hooks/scan.sh", "timeout": 5000 }
        ]
      }
    ],
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "echo started >> /tmp/sessions.log" } ] }
    ]
  },
  "ui": { "theme": "GitHub" }
}
"#;

#[test]
fn a_new_settings_file_gets_exactly_these_hooks() {
    let scratch = Scratch::new();
    let path = gemini::settings_path(&scratch.path.join(".gemini"));
    let change = gemini::install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.events, gemini::HOOK_EVENTS);
    assert!(!change.hooks_disabled);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{
  "hooks": {
    "BeforeTool": [
      {
        "hooks": [
          {
            "type": "command",
            "name": "latch",
            "command": "/opt/latch/bin/latch hook gemini",
            "timeout": 600000
          }
        ]
      }
    ],
    "AfterAgent": [
      {
        "hooks": [
          {
            "type": "command",
            "name": "latch",
            "command": "/opt/latch/bin/latch hook gemini",
            "timeout": 10000
          }
        ]
      }
    ],
    "Notification": [
      {
        "hooks": [
          {
            "type": "command",
            "name": "latch",
            "command": "/opt/latch/bin/latch hook gemini",
            "timeout": 10000
          }
        ]
      }
    ]
  }
}
"#
    );
    assert_eq!(gemini::installed_events(&path).unwrap(), gemini::HOOK_EVENTS);
    gemini::uninstall(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}\n");
}

#[test]
fn the_users_settings_survive_install_and_uninstall() {
    let scratch = Scratch::new();
    let path = gemini::settings_path(&scratch.path.join(".gemini"));
    let installed = kit::user_file_round_trip(&INSTALLER, &scratch, &path, &path, USER_SETTINGS);
    // Latch's entry comes after the user's own on the same event.
    let scan = installed.find("scan.sh").unwrap();
    let ours = installed.find("latch hook gemini").unwrap();
    assert!(scan < ours);
}

#[test]
fn bad_settings_files_are_left_untouched() {
    let scratch = Scratch::new();
    let path = gemini::settings_path(&scratch.path.join(".gemini"));
    kit::bad_files_are_left_untouched(&INSTALLER, &scratch, &path, &path);
}

#[test]
fn hooks_turned_off_in_the_settings_are_reported() {
    let scratch = Scratch::new();
    let path = scratch.write(".gemini/settings.json", r#"{"hooksConfig":{"enabled":false}}"#);
    assert!(gemini::install(&path, Path::new("/opt/latch")).unwrap().hooks_disabled);
}

#[test]
fn detection_finds_the_program_and_the_configuration_directory() {
    let scratch = Scratch::new();
    let nothing =
        DetectEnv { path: Some(scratch.path.join("bin").into()), home: Some(scratch.path.clone()), vars: vec![] };
    assert!(!gemini::detect_in(&nothing).installed());
    let binary = kit::executable(&scratch, "bin/gemini");
    scratch.write(".gemini/settings.json", "{}");
    let found = gemini::detect_in(&nothing);
    assert_eq!(found.binary.as_deref(), Some(binary.as_path()));
    assert_eq!(found.config_dir, Some(scratch.path.join(".gemini")));
    #[cfg(unix)]
    assert_eq!(
        latch_adapters::hookkit::detect::query_version(&binary, std::time::Duration::from_secs(10)).as_deref(),
        Some("1.2.3")
    );
}

#[cfg(unix)]
mod hook {
    use latch_proto::event::Capabilities;
    use latch_proto::local::{DecidedBy, Notice, Operation, Verdict};
    use serde_json::json;

    use crate::kit;

    kit::hook_glue!(latch_adapters::gemini);
    kit::fail_open_suite!("gemini", kit::bytes(&kit::fixture("gemini", "before_tool_shell.json")));

    fn fixture(name: &str) -> serde_json::Value {
        kit::fixture("gemini", name)
    }

    #[test]
    fn an_allowed_call_prints_nothing_and_the_whole_action_is_sent() {
        let (result, gate) = decide(&fixture("before_tool_shell.json"), kit::allow());
        // Gemini CLI goes on to its own checks; an `allow` adds nothing.
        result.assert_silent();
        assert_eq!(gate.agent.adapter, "A1");
        assert_eq!(gate.agent.harness, "gemini");
        assert_eq!(gate.agent.session_id, "8c1d0c62-5b7e-4d53-9a43-2f7d1c0e6b11");
        assert!(!gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("npm test -- --watch=false"));
        assert_eq!(gate.action.args, Some(fixture("before_tool_shell.json")["tool_input"].clone()));
        assert_eq!(gate.action.cwd.as_deref(), Some("/work/project"));
        assert_eq!(
            gate.capabilities,
            Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true }
        );
        let wait = gate.max_wait_ms.expect("the daemon is told how long it may take");
        assert!((7_000..10_000).contains(&wait), "{wait}");
    }

    #[test]
    fn a_denied_call_is_blocked_with_the_reason_for_the_model() {
        let answer = kit::outcome(Verdict::Deny, DecidedBy::Phone, Some("run only the parser tests"));
        let (result, _) = decide(&fixture("before_tool_shell.json"), answer);
        result.assert_prints(r#"{"decision":"deny","reason":"User feedback via Latch: run only the parser tests"}"#);
        let (result, _) = decide(&fixture("before_tool_shell.json"), kit::stop("enough"));
        result.assert_prints(concat!(
            r#"{"continue":false,"decision":"deny","reason":"User feedback via Latch: enough","#,
            r#""stopReason":"User feedback via Latch: enough"}"#
        ));
        let answer = kit::outcome(Verdict::Deny, DecidedBy::Policy, None);
        let (result, _) = decide(&fixture("before_tool_write.json"), answer);
        result.assert_prints(r#"{"decision":"deny","reason":"Blocked by the user's Latch policy."}"#);
    }

    #[test]
    fn ask_prints_nothing_so_gemini_cli_decides_on_its_own() {
        let (result, _) =
            decide(&fixture("before_tool_shell.json"), kit::outcome(Verdict::Ask, DecidedBy::Offline, None));
        result.assert_silent();
    }

    #[test]
    fn arguments_edited_on_the_phone_replace_the_tool_input() {
        let (result, _) =
            decide(&fixture("before_tool_shell.json"), kit::allow_with(json!({"command": "npm test parser"})));
        result.assert_prints(concat!(
            r#"{"decision":"allow","hookSpecificOutput":{"hookEventName":"BeforeTool","#,
            r#""tool_input":{"command":"npm test parser"}}}"#
        ));
        let (result, _) = decide(&fixture("before_tool_shell.json"), kit::allow_with(json!("npm test parser")));
        result.assert_prints(&format!(
            r#"{{"decision":"deny","reason":"{}"}}"#,
            latch_adapters::hookkit::EDIT_NOT_APPLIED
        ));
    }

    #[test]
    fn tools_are_sent_under_the_names_policy_uses() {
        let (_, gate) = decide(&fixture("before_tool_write.json"), kit::allow());
        assert_eq!(gate.action.tool, "Write");
        assert_eq!(gate.action.command, None);
        let (_, gate) = decide(&fixture("before_tool_mcp.json"), kit::allow());
        assert_eq!(gate.action.tool, "mcp__github__create_issue");
        for (native, canonical) in latch_adapters::gemini::TOOL_NAMES {
            if *native == "ask_user" {
                continue;
            }
            let mut input = fixture("before_tool_write.json");
            input["tool_name"] = json!(native);
            let (_, gate) = decide(&input, kit::allow());
            assert_eq!(gate.action.tool, *canonical);
        }
        // A tool the table does not know keeps its name.
        let mut input = fixture("before_tool_write.json");
        input["tool_name"] = json!("save_memory");
        let (_, gate) = decide(&input, kit::allow());
        assert_eq!(gate.action.tool, "save_memory");
    }

    #[test]
    fn a_question_to_the_user_and_a_call_without_a_tool_are_not_sent() {
        let (result, operations) = exchange(&fixture("before_tool_ask_user.json"), kit::allow());
        result.assert_silent();
        assert!(operations.is_empty());
        let (result, operations) = exchange(&json!({"hook_event_name": "BeforeTool"}), kit::allow());
        result.assert_silent();
        assert!(operations.is_empty());
    }

    #[test]
    fn a_finished_turn_and_a_notification_are_reported() {
        let (result, operations) = exchange(&fixture("after_agent.json"), kit::allow());
        result.assert_silent();
        match operations.as_slice() {
            [Operation::Notify { agent, notice: Notice::RunComplete { summary }, capabilities, .. }] => {
                assert_eq!(*capabilities, harness::CAPABILITIES);
                assert_eq!(agent.harness, "gemini");
                assert_eq!(summary.outcome, "completed");
                assert_eq!(
                    summary.message.as_deref(),
                    Some("The parser test passes now. I changed the tokenizer to keep trailing commas.")
                );
            }
            other => panic!("{other:?}"),
        }
        let (result, operations) = exchange(&fixture("notification.json"), kit::allow());
        result.assert_silent();
        match operations.as_slice() {
            [Operation::Notify { notice: Notice::Attention { message }, .. }] => {
                assert_eq!(message, "Gemini CLI needs your permission to run: npm test");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn other_events_do_nothing() {
        let (result, operations) = exchange(&fixture("before_model.json"), kit::allow());
        result.assert_silent();
        assert!(operations.is_empty());
    }
}
