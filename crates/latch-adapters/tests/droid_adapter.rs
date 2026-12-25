//! The Factory Droid adapter: the hook against a stand-in daemon, the installer
//! on realistic configuration files, and detection.

mod common;
mod kit;

use std::path::Path;

use common::Scratch;
use latch_adapters::droid;
use latch_adapters::hookkit::detect::DetectEnv;
use latch_adapters::hookkit::install::ChangeKind;

const INSTALLER: kit::Installer = kit::Installer {
    install: droid::install,
    uninstall: droid::uninstall,
    installed_events: droid::installed_events,
    events: droid::HOOK_EVENTS,
    harness: droid::HARNESS,
};

/// A hooks file as a user might have it.
const USER_FILE: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Execute",
        "hooks": [ { "type": "command", "command": "~/.factory/hooks/validate.py", "timeout": 5 } ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Edit|Create",
        "hooks": [ { "type": "command", "command": "\"$FACTORY_PROJECT_DIR\"/scripts/format.sh" } ]
      }
    ],
    "Notification": [
      { "hooks": [ { "type": "command", "command": "notify-send Droid" } ] }
    ]
  }
}
"#;

#[test]
fn a_new_hooks_file_gets_exactly_these_hooks() {
    let scratch = Scratch::new();
    let path = droid::settings_path(&scratch.path.join(".factory"));
    assert_eq!(path, scratch.path.join(".factory").join("hooks.json"));
    let change = droid::install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.events, droid::HOOK_EVENTS);
    let entry = |timeout: u32| {
        format!(
            r#"[
      {{
        "hooks": [
          {{
            "type": "command",
            "command": "/opt/latch/bin/latch hook droid",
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
            "{{\n  \"hooks\": {{\n    \"PreToolUse\": {},\n    \"Notification\": {},\n    \"Stop\": {},\n    \"SubagentStop\": {}\n  }}\n}}\n",
            entry(600),
            entry(10),
            entry(10),
            entry(10)
        )
    );
}

#[test]
fn hooks_kept_in_an_older_place_are_not_shadowed_by_a_new_file() {
    let scratch = Scratch::new();
    let dir = scratch.path.join(".factory");
    // Hooks under the `hooks` key of settings.json: Droid reads them only
    // while there is no hooks.json.
    scratch.write(".factory/settings.json", r#"{"model":"x","hooks":{"Stop":[]}}"#);
    assert_eq!(droid::settings_path(&dir), dir.join("settings.json"));
    // The older nested file wins over settings.json.
    scratch.write(".factory/hooks/hooks.json", r#"{"hooks":{}}"#);
    assert_eq!(droid::settings_path(&dir), dir.join("hooks").join("hooks.json"));
    // The current file wins over both.
    scratch.write(".factory/hooks.json", r#"{"hooks":{}}"#);
    assert_eq!(droid::settings_path(&dir), dir.join("hooks.json"));
    // Settings without hooks, or settings that cannot be read as JSON, do
    // not count.
    let other = Scratch::new();
    other.write(".factory/settings.json", "{ // comments\n \"model\": \"x\" }");
    assert_eq!(droid::settings_path(&other.path.join(".factory")), other.path.join(".factory").join("hooks.json"));
}

#[test]
fn the_users_file_survives_install_and_uninstall() {
    let scratch = Scratch::new();
    let path = droid::settings_path(&scratch.path.join(".factory"));
    let installed = kit::user_file_round_trip(&INSTALLER, &scratch, &path, &path, USER_FILE);
    // Latch's entry comes after the user's own on the same event.
    assert!(installed.find("validate.py").unwrap() < installed.find("latch hook droid").unwrap());
}

#[test]
fn bad_files_are_left_untouched() {
    let scratch = Scratch::new();
    let path = droid::settings_path(&scratch.path.join(".factory"));
    kit::bad_files_are_left_untouched(&INSTALLER, &scratch, &path, &path);
}

#[test]
fn detection_finds_the_program_and_the_configuration_directory() {
    let scratch = Scratch::new();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into()), home: Some(scratch.path.clone()), vars: vec![] };
    assert!(!droid::detect_in(&env).installed());
    let binary = kit::executable(&scratch, "bin/droid");
    scratch.write(".factory/marker", "");
    let found = droid::detect_in(&env);
    assert_eq!(found.binary.as_deref(), Some(binary.as_path()));
    assert_eq!(found.config_dir, Some(scratch.path.join(".factory")));
}

#[cfg(unix)]
mod hook {
    use latch_proto::event::Capabilities;
    use latch_proto::local::{DecidedBy, Notice, Operation, Verdict};
    use serde_json::json;

    use crate::kit;

    kit::hook_glue!(latch_adapters::droid);
    kit::fail_open_suite!("droid", kit::bytes(&kit::fixture("droid", "pre_tool_use_execute.json")));

    fn fixture(name: &str) -> serde_json::Value {
        kit::fixture("droid", name)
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
                assert_eq!(agent.harness, "droid");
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
    fn an_allowed_call_skips_droids_own_prompt() {
        let (result, gate) = decide(&fixture("pre_tool_use_execute.json"), kit::allow());
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","#,
            r#""permissionDecisionReason":"Latch: allowed (decided by: phone)"}}"#
        ));
        assert_eq!((gate.agent.adapter.as_str(), gate.agent.harness.as_str()), ("A1", "droid"));
        assert_eq!(gate.agent.session_id, "abc123");
        assert!(!gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("npm run deploy"));
        assert_eq!(gate.action.args, Some(fixture("pre_tool_use_execute.json")["tool_input"].clone()));
        assert_eq!(gate.action.cwd.as_deref(), Some("/work/project"));
        assert_eq!(gate.capabilities, FULL);
        assert!(gate.max_wait_ms.is_some());
    }

    #[test]
    fn deny_ask_and_edited_arguments() {
        let (result, gate) = decide(&fixture("pre_tool_use_create.json"), deny("write it under docs/"));
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","#,
            r#""permissionDecisionReason":"User feedback via Latch: write it under docs/"}}"#
        ));
        assert_eq!(gate.action.tool, "Write");
        assert_eq!(gate.action.command, None);
        let (result, _) = decide(&fixture("pre_tool_use_create.json"), kit::stop("enough"));
        result.assert_prints(concat!(
            r#"{"continue":false,"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","#,
            r#""permissionDecisionReason":"User feedback via Latch: enough"},"#,
            r#""stopReason":"User feedback via Latch: enough"}"#
        ));

        let (result, _) = decide(&fixture("pre_tool_use_create.json"), ask());
        result.assert_silent();

        let edit = json!({"file_path": "/path/to/docs/file.txt", "content": "file content"});
        let (result, _) = decide(&fixture("pre_tool_use_create.json"), kit::allow_with(edit));
        result.assert_prints(concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","#,
            r#""permissionDecisionReason":"Latch: allowed (decided by: phone)","#,
            r#""updatedInput":{"content":"file content","file_path":"/path/to/docs/file.txt"}}}"#
        ));
        let (result, _) = decide(&fixture("pre_tool_use_create.json"), kit::allow_with(json!(3)));
        result.assert_prints(&format!(
            r#"{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"{}"}}}}"#,
            latch_adapters::hookkit::EDIT_NOT_APPLIED
        ));
    }

    #[test]
    fn the_most_permissive_mode_is_reported_as_bypass() {
        let (_, gate) = decide(&fixture("pre_tool_use_execute_auto_high.json"), kit::allow());
        assert!(gate.agent.bypass_mode);
    }

    #[test]
    fn tools_are_sent_under_the_names_policy_uses() {
        table_is_applied(harness::TOOL_NAMES, "pre_tool_use_create.json", &["AskUser"]);
        silent_and_unsent(&fixture("pre_tool_use_ask_user.json"));
        let (_, gate) = decide(&fixture("pre_tool_use_mcp.json"), kit::allow());
        assert_eq!(gate.action.tool, "mcp__memory__create_entities");
    }

    #[test]
    fn a_finished_turn_and_a_notification_are_reported() {
        let (result, operations) = exchange(&fixture("stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(run_complete(&operations), ("completed".to_owned(), None));
        let (result, operations) = exchange(&fixture("notification.json"), kit::allow());
        result.assert_silent();
        assert_eq!(attention(&operations), "Droid needs your permission to use Execute");
    }

    #[test]
    fn a_finished_sub_droid_is_reported() {
        // The input has the same fields as `Stop`: nothing names the
        // sub-droid or carries its last words.
        let (result, operations) = exchange(&fixture("subagent_stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(run_complete(&operations), ("completed".to_owned(), Some("Subagent finished".to_owned())));
    }

    #[test]
    fn other_events_do_nothing() {
        silent_and_unsent(&fixture("post_tool_use.json"));
        silent_and_unsent(&json!({"hook_event_name": "PreToolUse"}));
        silent_and_unsent(&json!({"hook_event_name": "Notification", "message": "  "}));
    }
}
