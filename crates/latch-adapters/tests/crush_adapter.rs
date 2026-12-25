//! The Crush adapter: the hook against a stand-in daemon, the installer
//! on realistic configuration files, and detection.

mod common;
mod kit;

use std::path::Path;

use common::Scratch;
use latch_adapters::crush;
use latch_adapters::hookkit::detect::DetectEnv;
use latch_adapters::hookkit::install::ChangeKind;

const INSTALLER: kit::Installer = kit::Installer {
    install: crush::install,
    uninstall: crush::uninstall,
    installed_events: crush::installed_events,
    events: crush::HOOK_EVENTS,
    harness: crush::HARNESS,
};

/// A global configuration file as a user might have it.
const USER_FILE: &str = r#"{
  "$schema": "https://charm.land/crush.json",
  "providers": { "example": { "type": "openai", "base_url": "https://llm.example.com/v1" } },
  "lsp": { "go": { "command": "gopls" } },
  "hooks": {
    "PreToolUse": [
      { "name": "no-rm-rf", "matcher": "^bash$", "command": "~/.config/crush/hooks/no-rm-rf.sh", "timeout": 10, "on_error": "deny" }
    ],
    "SessionStart": [ { "command": "date >> ~/.crush-sessions" } ]
  },
  "permissions": { "allowed_tools": ["view", "ls"] }
}
"#;

#[test]
fn a_new_configuration_file_gets_exactly_these_hooks() {
    let scratch = Scratch::new();
    let path = crush::settings_path(&scratch.path.join(".config").join("crush"));
    let change = crush::install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.events, crush::HOOK_EVENTS);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{
  "hooks": {
    "PreToolUse": [
      {
        "name": "latch",
        "command": "/opt/latch/bin/latch hook crush",
        "timeout": 600
      }
    ],
    "PermissionRequest": [
      {
        "name": "latch",
        "command": "/opt/latch/bin/latch hook crush",
        "timeout": 10
      }
    ],
    "TurnEnd": [
      {
        "name": "latch",
        "command": "/opt/latch/bin/latch hook crush",
        "timeout": 10
      }
    ]
  }
}
"#
    );
    crush::uninstall(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}\n");
}

#[test]
fn the_configuration_directory_follows_crushs_variables() {
    let scratch = Scratch::new();
    scratch.write("xdg/crush/crush.json", "{}");
    scratch.write("own/crush.json", "{}");
    let mut env = DetectEnv {
        path: None,
        home: Some(scratch.path.clone()),
        vars: vec![("XDG_CONFIG_HOME".into(), scratch.path.join("xdg").into())],
    };
    assert_eq!(crush::detect_in(&env).config_dir, Some(scratch.path.join("xdg").join("crush")));
    env.vars.push(("CRUSH_GLOBAL_CONFIG".into(), scratch.path.join("own").into()));
    assert_eq!(crush::detect_in(&env).config_dir, Some(scratch.path.join("own")));
}

#[test]
fn the_users_file_survives_install_and_uninstall() {
    let scratch = Scratch::new();
    let path = crush::settings_path(&scratch.path.join(".config/crush"));
    let installed = kit::user_file_round_trip(&INSTALLER, &scratch, &path, &path, USER_FILE);
    // Latch's entry comes after the user's own on the same event.
    assert!(installed.find("no-rm-rf.sh").unwrap() < installed.find("latch hook crush").unwrap());
}

#[test]
fn bad_files_are_left_untouched() {
    let scratch = Scratch::new();
    let path = crush::settings_path(&scratch.path.join(".config/crush"));
    kit::bad_files_are_left_untouched(&INSTALLER, &scratch, &path, &path);
}

#[test]
fn detection_finds_the_program_and_the_configuration_directory() {
    let scratch = Scratch::new();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into()), home: Some(scratch.path.clone()), vars: vec![] };
    assert!(!crush::detect_in(&env).installed());
    let binary = kit::executable(&scratch, "bin/crush");
    scratch.write(".config/crush/marker", "");
    let found = crush::detect_in(&env);
    assert_eq!(found.binary.as_deref(), Some(binary.as_path()));
    assert_eq!(found.config_dir, Some(scratch.path.join(".config/crush")));
}

#[cfg(unix)]
mod hook {
    use latch_proto::event::Capabilities;
    use latch_proto::local::{DecidedBy, Notice, Operation, Verdict};
    use serde_json::json;

    use crate::kit;

    kit::hook_glue!(latch_adapters::crush);
    kit::fail_open_suite!("crush", kit::bytes(&kit::fixture("crush", "pre_tool_use_bash.json")));

    fn fixture(name: &str) -> serde_json::Value {
        kit::fixture("crush", name)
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
                assert_eq!(agent.harness, "crush");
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
    fn an_allowed_call_skips_crushs_own_prompt() {
        let (result, gate) = decide(&fixture("pre_tool_use_bash.json"), kit::allow());
        result.assert_prints(r#"{"decision":"allow","version":1}"#);
        assert_eq!((gate.agent.adapter.as_str(), gate.agent.harness.as_str()), ("A1", "crush"));
        assert_eq!(gate.agent.session_id, "313909e");
        assert!(!gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("npm test"));
        assert_eq!(gate.action.args, Some(fixture("pre_tool_use_bash.json")["tool_input"].clone()));
        assert_eq!(gate.action.cwd.as_deref(), Some("/work/project"));
        assert_eq!(gate.capabilities, FULL);
        assert!(gate.max_wait_ms.is_some());
    }

    #[test]
    fn deny_ask_and_edited_arguments() {
        let (result, gate) = decide(&fixture("pre_tool_use_edit.json"), deny("keep three retries"));
        result
            .assert_prints(r#"{"decision":"deny","reason":"User feedback via Latch: keep three retries","version":1}"#);
        assert_eq!(gate.action.tool, "Edit");
        let (result, _) = decide(&fixture("pre_tool_use_edit.json"), kit::stop("enough"));
        result
            .assert_prints(r#"{"decision":"deny","halt":true,"reason":"User feedback via Latch: enough","version":1}"#);

        let (result, _) = decide(&fixture("pre_tool_use_bash.json"), ask());
        result.assert_silent();

        let (result, _) =
            decide(&fixture("pre_tool_use_bash.json"), kit::allow_with(json!({"command": "npm test parser"})));
        result.assert_prints(r#"{"decision":"allow","updated_input":{"command":"npm test parser"},"version":1}"#);
        let (result, _) = decide(&fixture("pre_tool_use_bash.json"), kit::allow_with(json!("npm test parser")));
        result.assert_prints(&format!(
            r#"{{"decision":"deny","reason":"{}","version":1}}"#,
            latch_adapters::hookkit::EDIT_NOT_APPLIED
        ));
    }

    #[test]
    fn the_event_name_is_read_from_either_key_in_any_case() {
        for key in ["event", "hook_event_name"] {
            let mut input = fixture("pre_tool_use_bash.json");
            let other = if key == "event" { "hook_event_name" } else { "event" };
            input.as_object_mut().unwrap().remove(other);
            input[key] = json!("pretooluse");
            let (result, _) = decide(&input, kit::allow());
            result.assert_prints(r#"{"decision":"allow","version":1}"#);
        }
    }

    #[test]
    fn tools_are_sent_under_the_names_policy_uses() {
        table_is_applied(harness::TOOL_NAMES, "pre_tool_use_bash.json", &["question"]);
        silent_and_unsent(&fixture("pre_tool_use_question.json"));
        let (_, gate) = decide(&fixture("pre_tool_use_mcp.json"), kit::allow());
        assert_eq!(gate.action.tool, "mcp__github__create_issue");
    }

    #[test]
    fn a_finished_turn_and_crushs_own_prompt_are_reported() {
        let (result, operations) = exchange(&fixture("turn_end.json"), kit::allow());
        result.assert_silent();
        assert_eq!(
            run_complete(&operations),
            ("completed".to_owned(), Some("Here's what I found: the parser drops trailing commas.".to_owned()))
        );
        let (result, operations) = exchange(&fixture("permission_request.json"), kit::allow());
        result.assert_silent();
        assert_eq!(attention(&operations), "Crush is waiting for permission to use Bash");
    }

    #[test]
    fn other_events_do_nothing() {
        silent_and_unsent(&fixture("session_start.json"));
        silent_and_unsent(&json!({"event": "PreToolUse"}));
    }
}
