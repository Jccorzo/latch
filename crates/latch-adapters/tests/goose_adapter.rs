//! The Goose adapter: the hook against a stand-in daemon, the installer
//! on realistic configuration files, and detection.

mod common;
mod kit;

use std::path::Path;

use common::Scratch;
use latch_adapters::goose;
use latch_adapters::hookkit::detect::DetectEnv;
use latch_adapters::hookkit::install::ChangeKind;

const INSTALLER: kit::Installer = kit::Installer {
    install: goose::install,
    uninstall: goose::uninstall,
    installed_events: goose::installed_events,
    events: goose::HOOK_EVENTS,
    harness: goose::HARNESS,
};

/// The plugin's hooks file after a user added entries of their own to it.
const USER_FILE: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^shell$",
        "hooks": [ { "type": "command", "command": "${PLUGIN_ROOT}/scripts/guard.sh", "timeout": 5, "on_failure": "block" } ]
      }
    ],
    "SessionStart": [
      { "hooks": [ { "command": "${PLUGIN_ROOT}/scripts/announce.sh start" } ] }
    ]
  }
}
"#;

#[test]
fn a_new_plugin_gets_exactly_these_files_and_is_removed_again() {
    let scratch = Scratch::new();
    let plugin = goose::plugin_dir(&scratch.path);
    assert_eq!(plugin, scratch.path.join(".agents").join("plugins").join("latch"));
    let change = goose::install(&plugin, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.path, goose::hooks_path(&plugin));
    assert_eq!(change.events, goose::HOOK_EVENTS);
    assert_eq!(
        std::fs::read_to_string(plugin.join("plugin.json")).unwrap(),
        r#"{
  "name": "latch",
  "version": "1.0.0",
  "description": "Asks Latch before a tool call runs, so it can be approved from a phone."
}
"#
    );
    assert_eq!(
        std::fs::read_to_string(goose::hooks_path(&plugin)).unwrap(),
        r#"{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/latch/bin/latch hook goose",
            "timeout": 600
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/latch/bin/latch hook goose",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
"#
    );
    assert_eq!(goose::installed_events(&plugin).unwrap(), goose::HOOK_EVENTS);
    assert_eq!(goose::install(&plugin, Path::new("/opt/latch/bin/latch")).unwrap().kind, ChangeKind::Unchanged);

    // A plugin.json that went missing is written again.
    std::fs::remove_file(plugin.join("plugin.json")).unwrap();
    assert_eq!(goose::install(&plugin, Path::new("/opt/latch/bin/latch")).unwrap().kind, ChangeKind::Updated);
    assert!(plugin.join("plugin.json").is_file());

    assert_eq!(goose::uninstall(&plugin).unwrap().kind, ChangeKind::Updated);
    assert!(!plugin.exists(), "the plugin directory is removed");
    assert!(scratch.path.join(".agents").join("plugins").is_dir(), "the user's plugins directory stays");
    assert_eq!(goose::uninstall(&plugin).unwrap().kind, ChangeKind::Unchanged);
}

#[test]
fn files_latch_did_not_write_stay_when_uninstalling() {
    let scratch = Scratch::new();
    let plugin = goose::plugin_dir(&scratch.path);
    // Someone else's plugin lives in a directory with Latch's name.
    scratch.write(".agents/plugins/latch/plugin.json", r#"{"name":"door-latch","version":"2.0.0"}"#);
    scratch.write(".agents/plugins/latch/scripts/mine.sh", "#!/bin/sh\n");
    goose::install(&plugin, Path::new("/opt/latch")).unwrap();
    assert!(std::fs::read_to_string(plugin.join("plugin.json")).unwrap().contains("door-latch"));
    goose::uninstall(&plugin).unwrap();
    assert!(!goose::hooks_path(&plugin).exists());
    assert!(plugin.join("plugin.json").is_file());
    assert!(plugin.join("scripts").join("mine.sh").is_file());
}

#[test]
fn entries_the_user_added_to_the_plugin_survive() {
    let scratch = Scratch::new();
    let plugin = goose::plugin_dir(&scratch.path);
    let file = goose::hooks_path(&plugin);
    let installed = kit::user_file_round_trip(&INSTALLER, &scratch, &plugin, &file, USER_FILE);
    assert!(installed.find("guard.sh").unwrap() < installed.find("latch hook goose").unwrap());
}

#[test]
fn bad_files_are_left_untouched_and_nothing_else_is_written() {
    let scratch = Scratch::new();
    let plugin = goose::plugin_dir(&scratch.path);
    kit::bad_files_are_left_untouched(&INSTALLER, &scratch, &plugin, &goose::hooks_path(&plugin));
    assert!(!plugin.join("plugin.json").exists());
}

#[test]
fn detection_finds_the_program_and_the_configuration_directory() {
    let scratch = Scratch::new();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into()), home: Some(scratch.path.clone()), vars: vec![] };
    // The shared plugins directory alone does not mean Goose is installed.
    scratch.write(".agents/plugins/other/plugin.json", "{}");
    assert!(!goose::detect_in(&env).installed());
    let binary = kit::executable(&scratch, "bin/goose");
    scratch.write(".config/goose/config.yaml", "");
    let found = goose::detect_in(&env);
    assert_eq!(found.binary.as_deref(), Some(binary.as_path()));
    assert_eq!(found.config_dir, Some(scratch.path.join(".config").join("goose")));
}

#[cfg(unix)]
mod hook {
    use latch_proto::event::Capabilities;
    use latch_proto::local::{DecidedBy, Notice, Operation, Verdict};
    use serde_json::json;

    use crate::kit;

    kit::hook_glue!(latch_adapters::goose);
    kit::fail_open_suite!("goose", kit::bytes(&kit::fixture("goose", "pre_tool_use_shell.json")));

    fn fixture(name: &str) -> serde_json::Value {
        kit::fixture("goose", name)
    }

    fn deny(reason: &str) -> latch_proto::local::GateOutcome {
        kit::outcome(Verdict::Deny, DecidedBy::Phone, Some(reason))
    }

    fn ask() -> latch_proto::local::GateOutcome {
        kit::outcome(Verdict::Ask, DecidedBy::Offline, None)
    }

    #[allow(dead_code)]
    const FULL: Capabilities =
        Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false };
    #[allow(dead_code)]
    const VETO: Capabilities =
        Capabilities { can_block: true, can_steer: true, can_edit_args: false, can_cancel: false };

    fn run_complete(operations: &[Operation]) -> (String, Option<String>) {
        match operations {
            [Operation::Notify { agent, notice: Notice::RunComplete { summary }, capabilities, .. }] => {
                assert_eq!(*capabilities, VETO);
                assert_eq!(agent.harness, "goose");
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
    fn an_allowed_call_prints_nothing_and_the_whole_action_is_sent() {
        let (result, gate) = decide(&fixture("pre_tool_use_shell.json"), kit::allow());
        // Goose goes on to its own approval settings; an `allow` adds nothing.
        result.assert_silent();
        assert_eq!((gate.agent.adapter.as_str(), gate.agent.harness.as_str()), ("A1", "goose"));
        assert_eq!(gate.agent.session_id, "20261222_3");
        assert!(!gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("cargo test"));
        assert_eq!(gate.action.args, Some(fixture("pre_tool_use_shell.json")["tool_input"].clone()));
        assert_eq!(gate.action.cwd.as_deref(), Some("/work/project"));
        assert_eq!(gate.capabilities, VETO);
        assert!(gate.max_wait_ms.is_some());
    }

    #[test]
    fn deny_ask_and_edited_arguments() {
        let (result, gate) = decide(&fixture("pre_tool_use_write.json"), deny("put notes under docs/"));
        result.assert_prints(r#"{"decision":"block","reason":"User feedback via Latch: put notes under docs/"}"#);
        assert_eq!(gate.action.tool, "Write");

        let (result, _) = decide(&fixture("pre_tool_use_shell.json"), ask());
        result.assert_silent();

        // Goose's hooks cannot change the arguments, so an edited approval
        // must not run the original.
        let (result, _) =
            decide(&fixture("pre_tool_use_shell.json"), kit::allow_with(json!({"command": "cargo test -p core"})));
        result.assert_prints(&format!(
            r#"{{"decision":"block","reason":"{}"}}"#,
            latch_adapters::hookkit::EDIT_NOT_APPLIED
        ));
    }

    #[test]
    fn tools_are_sent_under_the_names_policy_uses() {
        table_is_applied(harness::TOOL_NAMES, "pre_tool_use_shell.json", &[]);
        let (_, gate) = decide(&fixture("pre_tool_use_extension.json"), kit::allow());
        assert_eq!(gate.action.tool, "mcp__github__create_issue");
        let mut already = fixture("pre_tool_use_extension.json");
        already["tool_name"] = json!("mcp__github__create_issue");
        let (_, gate) = decide(&already, kit::allow());
        assert_eq!(gate.action.tool, "mcp__github__create_issue");
    }

    #[test]
    fn the_event_name_is_also_read_from_the_usual_key() {
        let mut input = fixture("pre_tool_use_shell.json");
        input.as_object_mut().unwrap().remove("event");
        input["hook_event_name"] = json!("PreToolUse");
        let (result, _) = decide(&input, deny("no"));
        result.assert_prints(r#"{"decision":"block","reason":"User feedback via Latch: no"}"#);
    }

    #[test]
    fn a_finished_turn_is_reported() {
        let (result, operations) = exchange(&fixture("stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(run_complete(&operations), ("completed".to_owned(), Some("The tests pass now.".to_owned())));
    }

    #[test]
    fn other_events_do_nothing() {
        silent_and_unsent(&fixture("session_start.json"));
        silent_and_unsent(&json!({"event": "PreToolUse"}));
    }
}
