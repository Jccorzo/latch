//! The Qwen Code adapter: the hook against a stand-in daemon, the installer
//! on realistic configuration files, and detection.

mod common;
mod kit;

use std::path::Path;

use common::Scratch;
use latch_adapters::hookkit::detect::DetectEnv;
use latch_adapters::hookkit::install::ChangeKind;
use latch_adapters::qwen;

const INSTALLER: kit::Installer = kit::Installer {
    install: qwen::install,
    uninstall: qwen::uninstall,
    installed_events: qwen::installed_events,
    events: qwen::HOOK_EVENTS,
    harness: qwen::HARNESS,
};

/// A settings file as a user might have it.
const USER_FILE: &str = r#"{
  "model": { "name": "qwen-coder" },
  "mcpServers": { "github": { "command": "npx", "args": ["-y", "example-github-mcp"] } },
  "hooks": {
    "disabled": ["noisy-hook"],
    "PreToolUse": [
      {
        "matcher": "^(write_file|edit)$",
        "hooks": [
          { "type": "command", "name": "secret-scan", "command": "$QWEN_PROJECT_DIR/.qwen/hooks/scan.sh", "timeout": 5 }
        ]
      }
    ],
    "Stop": [
      { "hooks": [ { "type": "command", "command": "notify-send done", "async": true } ] }
    ]
  },
  "permissions": { "allow": ["Bash(git status)"] }
}
"#;

#[test]
fn a_new_settings_file_gets_exactly_these_hooks() {
    let scratch = Scratch::new();
    let path = qwen::settings_path(&scratch.path.join(".qwen"));
    let change = qwen::install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.events, qwen::HOOK_EVENTS);
    let entry = |timeout: u32| {
        format!(
            r#"[
      {{
        "hooks": [
          {{
            "type": "command",
            "name": "latch",
            "command": "/opt/latch/bin/latch hook qwen",
            "timeout": {timeout}
          }}
        ]
      }}
    ]"#
        )
    };
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!(
            "{{\n  \"hooks\": {{\n    \"PermissionRequest\": {},\n    \"PreToolUse\": {},\n    \"Stop\": {},\n    \"SubagentStop\": {},\n    \"Notification\": {}\n  }}\n}}\n",
            entry(600),
            entry(600),
            entry(10),
            entry(10),
            entry(10)
        )
    );
    qwen::uninstall(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}\n");
}

#[test]
fn hooks_turned_off_in_the_settings_are_reported() {
    let scratch = Scratch::new();
    let path = scratch.write(".qwen/settings.json", r#"{"disableAllHooks":true}"#);
    assert!(qwen::install(&path, Path::new("/opt/latch")).unwrap().hooks_disabled);
}

#[test]
fn the_users_file_survives_install_and_uninstall() {
    let scratch = Scratch::new();
    let path = qwen::settings_path(&scratch.path.join(".qwen"));
    let installed = kit::user_file_round_trip(&INSTALLER, &scratch, &path, &path, USER_FILE);
    // Latch's entry comes after the user's own on the same event.
    assert!(installed.find("scan.sh").unwrap() < installed.find("latch hook qwen").unwrap());
}

#[test]
fn bad_files_are_left_untouched() {
    let scratch = Scratch::new();
    let path = qwen::settings_path(&scratch.path.join(".qwen"));
    kit::bad_files_are_left_untouched(&INSTALLER, &scratch, &path, &path);
}

#[test]
fn detection_finds_the_program_and_the_configuration_directory() {
    let scratch = Scratch::new();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into()), home: Some(scratch.path.clone()), vars: vec![] };
    assert!(!qwen::detect_in(&env).installed());
    let binary = kit::executable(&scratch, "bin/qwen");
    scratch.write(".qwen/marker", "");
    let found = qwen::detect_in(&env);
    assert_eq!(found.binary.as_deref(), Some(binary.as_path()));
    assert_eq!(found.config_dir, Some(scratch.path.join(".qwen")));
}

#[cfg(unix)]
mod hook {
    use latch_proto::event::Capabilities;
    use latch_proto::local::{DecidedBy, Notice, Operation, Verdict};
    use serde_json::json;

    use crate::kit;

    kit::hook_glue!(latch_adapters::qwen);
    kit::fail_open_suite!("qwen", kit::bytes(&kit::fixture("qwen", "permission_request_shell.json")));

    fn fixture(name: &str) -> serde_json::Value {
        kit::fixture("qwen", name)
    }

    fn deny(reason: &str) -> latch_proto::local::GateOutcome {
        kit::outcome(Verdict::Deny, DecidedBy::Phone, Some(reason))
    }

    fn ask() -> latch_proto::local::GateOutcome {
        kit::outcome(Verdict::Ask, DecidedBy::Offline, None)
    }

    #[allow(dead_code)]
    const FULL: Capabilities = Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };
    #[allow(dead_code)]
    const VETO: Capabilities =
        Capabilities { can_block: true, can_steer: true, can_edit_args: false, can_cancel: false };

    fn run_complete(operations: &[Operation]) -> (String, Option<String>) {
        match operations {
            [Operation::Notify { agent, notice: Notice::RunComplete { summary }, capabilities, .. }] => {
                assert_eq!(*capabilities, FULL);
                assert_eq!(agent.harness, "qwen");
                assert_eq!(agent.adapter, "A1");
                (summary.outcome.clone(), summary.message.clone())
            }
            other => panic!("{other:?}"),
        }
    }

    #[allow(dead_code)]
    fn attention(operations: &[Operation]) -> String {
        match operations {
            [Operation::Notify { notice: Notice::Attention { message }, .. }] => message.clone(),
            other => panic!("{other:?}"),
        }
    }

    fn silent_and_unsent(input: &serde_json::Value) {
        let (result, operations) = exchange(input, kit::allow());
        result.assert_silent();
        assert!(operations.is_empty(), "{operations:?}");
    }

    #[allow(dead_code)]
    fn table_is_applied(table: &[(&str, &str)], template: &str, skip: &[&str]) {
        for (native, canonical) in table {
            if skip.contains(native) {
                continue;
            }
            let mut input = fixture(template);
            input["tool_name"] = json!(native);
            let (_, gate) = decide(&input, kit::allow());
            assert_eq!(gate.action.tool, *canonical, "{native}");
        }
        let mut input = fixture(template);
        input["tool_name"] = json!("some_new_tool");
        let (_, gate) = decide(&input, kit::allow());
        assert_eq!(gate.action.tool, "some_new_tool");
    }

    #[test]
    fn the_permission_dialog_is_answered_from_the_phone() {
        let (result, gate) = decide(&fixture("permission_request_shell.json"), kit::allow());
        result.assert_prints(
            r#"{"hookSpecificOutput":{"decision":{"behavior":"allow"},"hookEventName":"PermissionRequest"}}"#,
        );
        assert_eq!((gate.agent.adapter.as_str(), gate.agent.harness.as_str()), ("A1", "qwen"));
        assert_eq!(gate.agent.session_id, "3f0e8a55-93c1-4a55-8d0c-6f6f3e0f1a02");
        assert!(!gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("git push origin main"));
        assert_eq!(gate.action.args, Some(fixture("permission_request_shell.json")["tool_input"].clone()));
        assert_eq!(gate.action.cwd.as_deref(), Some("/work/project"));
        assert_eq!(gate.capabilities, FULL);
        assert!(gate.max_wait_ms.is_some());

        let (result, gate) = decide(&fixture("permission_request_edit.json"), deny("keep three retries"));
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"decision":{"behavior":"deny","#,
            r#""message":"User feedback via Latch: keep three retries"},"hookEventName":"PermissionRequest"}}"#
        ));
        assert_eq!(gate.action.tool, "Edit");
        let (result, _) = decide(&fixture("permission_request_edit.json"), kit::stop("enough"));
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"decision":{"behavior":"deny","interrupt":true,"#,
            r#""message":"User feedback via Latch: enough"},"hookEventName":"PermissionRequest"}}"#
        ));

        let (result, _) = decide(&fixture("permission_request_shell.json"), ask());
        result.assert_silent();
    }

    #[test]
    fn arguments_edited_on_the_phone_are_returned() {
        let edit = json!({"command": "git push origin feature"});
        let (result, _) = decide(&fixture("permission_request_shell.json"), kit::allow_with(edit.clone()));
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"decision":{"behavior":"allow","#,
            r#""updatedInput":{"command":"git push origin feature"}},"hookEventName":"PermissionRequest"}}"#
        ));
        let (result, _) = decide(&fixture("pre_tool_use_shell_yolo.json"), kit::allow_with(edit));
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","#,
            r#""permissionDecisionReason":"Latch: allowed (decided by: phone)","#,
            r#""updatedInput":{"command":"git push origin feature"}}}"#
        ));
        let (result, _) = decide(&fixture("permission_request_shell.json"), kit::allow_with(json!(["x"])));
        result.assert_prints(&format!(
            r#"{{"hookSpecificOutput":{{"decision":{{"behavior":"deny","message":"{}"}},"hookEventName":"PermissionRequest"}}}}"#,
            latch_adapters::hookkit::EDIT_NOT_APPLIED
        ));
    }

    #[test]
    fn in_yolo_mode_the_tool_call_itself_is_gated() {
        let (result, gate) = decide(&fixture("pre_tool_use_shell_yolo.json"), kit::allow());
        // The call runs anyway in this mode; nothing needs to be printed.
        result.assert_silent();
        assert!(gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("rm -rf build"));
        assert_eq!(gate.capabilities, FULL);

        let (result, _) = decide(&fixture("pre_tool_use_shell_yolo.json"), deny("do not delete the build"));
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","#,
            r#""permissionDecisionReason":"User feedback via Latch: do not delete the build"}}"#
        ));
        // A deny next to `continue: false` would let the turn go on.
        let (result, _) = decide(&fixture("pre_tool_use_shell_yolo.json"), kit::stop("enough"));
        result.assert_prints(r#"{"continue":false,"stopReason":"User feedback via Latch: enough"}"#);
        let (result, gate) = decide(&fixture("pre_tool_use_mcp_yolo.json"), ask());
        result.assert_silent();
        assert_eq!(gate.action.tool, "mcp__github__create_issue");
    }

    #[test]
    fn outside_yolo_mode_the_tool_call_is_left_to_the_permission_dialog() {
        silent_and_unsent(&fixture("pre_tool_use_shell_default.json"));
        for mode in ["plan", "auto_edit", "auto"] {
            let mut input = fixture("pre_tool_use_shell_default.json");
            input["permission_mode"] = json!(mode);
            silent_and_unsent(&input);
        }
    }

    #[test]
    fn tools_are_sent_under_the_names_policy_uses() {
        table_is_applied(harness::TOOL_NAMES, "permission_request_shell.json", &["ask_user_question"]);
        let mut question = fixture("permission_request_shell.json");
        question["tool_name"] = json!("ask_user_question");
        silent_and_unsent(&question);
    }

    #[test]
    fn a_finished_turn_and_a_notification_are_reported() {
        let (result, operations) = exchange(&fixture("stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(
            run_complete(&operations),
            ("completed".to_owned(), Some("All tests pass. I pushed the branch.".to_owned()))
        );
        let (result, operations) = exchange(&fixture("notification_permission.json"), kit::allow());
        result.assert_silent();
        assert_eq!(attention(&operations), "Qwen Code needs your permission to use run_shell_command");
    }

    #[test]
    fn a_finished_subagent_is_reported_with_its_type_and_last_words() {
        let (result, operations) = exchange(&fixture("subagent_stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(
            run_complete(&operations),
            (
                "completed".to_owned(),
                Some("Subagent Explorer finished: The retry logic lives in src/queue/retry.ts.".to_owned())
            )
        );
        // The report belongs to the session the subagent ran in.
        let [Operation::Notify { agent, .. }] = operations.as_slice() else { panic!("{operations:?}") };
        assert_eq!(agent.session_id, "3f0e8a55-93c1-4a55-8d0c-6f6f3e0f1a02");
        assert_eq!((agent.agent_id.as_deref(), agent.agent_type.as_deref()), (Some("agent-41c2"), Some("Explorer")));

        let mut bare = fixture("subagent_stop.json");
        bare.as_object_mut().unwrap().remove("last_assistant_message");
        bare["agent_type"] = json!("  ");
        let (result, operations) = exchange(&bare, kit::allow());
        result.assert_silent();
        assert_eq!(run_complete(&operations), ("completed".to_owned(), Some("Subagent finished".to_owned())));
    }

    #[test]
    fn other_events_do_nothing() {
        silent_and_unsent(&fixture("notification_auth.json"));
        silent_and_unsent(&fixture("session_start.json"));
        silent_and_unsent(&json!({"hook_event_name": "PermissionRequest"}));
    }
}
