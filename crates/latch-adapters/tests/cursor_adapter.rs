//! The Cursor adapter: the hook against a stand-in daemon, the installer
//! on realistic configuration files, and detection.

mod common;
mod kit;

use std::path::Path;

use common::Scratch;
use latch_adapters::cursor;
use latch_adapters::hookkit::detect::DetectEnv;
use latch_adapters::hookkit::install::ChangeKind;

const INSTALLER: kit::Installer = kit::Installer {
    install: cursor::install,
    uninstall: cursor::uninstall,
    installed_events: cursor::installed_events,
    events: cursor::HOOK_EVENTS,
    harness: cursor::HARNESS,
};

/// A hooks file as a user might have it.
const USER_FILE: &str = r#"{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [ { "command": "./hooks/audit.sh" } ],
    "afterFileEdit": [ { "command": "./hooks/format.sh" } ],
    "stop": [ { "command": "osascript -e 'display notification \"done\"'" } ]
  }
}
"#;

#[test]
fn a_new_hooks_file_gets_exactly_these_hooks() {
    let scratch = Scratch::new();
    let path = cursor::settings_path(&scratch.path.join(".cursor"));
    let change = cursor::install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.events, cursor::HOOK_EVENTS);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "/opt/latch/bin/latch hook cursor",
        "timeout": 600
      }
    ],
    "beforeMCPExecution": [
      {
        "command": "/opt/latch/bin/latch hook cursor",
        "timeout": 600
      }
    ],
    "stop": [
      {
        "command": "/opt/latch/bin/latch hook cursor",
        "timeout": 10
      }
    ]
  }
}
"#
    );
    cursor::uninstall(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\n  \"version\": 1\n}\n");
}

#[test]
fn a_file_without_a_version_gets_one() {
    let scratch = Scratch::new();
    let path = scratch.write(".cursor/hooks.json", r#"{"hooks":{"stop":[{"command":"./mine.sh"}]}}"#);
    cursor::install(&path, Path::new("/opt/latch")).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("{\n  \"version\": 1,\n  \"hooks\""), "{text}");
    assert!(text.contains("./mine.sh"));
}

#[test]
fn the_users_file_survives_install_and_uninstall() {
    let scratch = Scratch::new();
    let path = cursor::settings_path(&scratch.path.join(".cursor"));
    let installed = kit::user_file_round_trip(&INSTALLER, &scratch, &path, &path, USER_FILE);
    // Latch's entry comes after the user's own on the same event.
    assert!(installed.find("audit.sh").unwrap() < installed.find("latch hook cursor").unwrap());
}

#[test]
fn bad_files_are_left_untouched() {
    let scratch = Scratch::new();
    let path = cursor::settings_path(&scratch.path.join(".cursor"));
    kit::bad_files_are_left_untouched(&INSTALLER, &scratch, &path, &path);
}

#[test]
fn detection_finds_the_program_and_the_configuration_directory() {
    let scratch = Scratch::new();
    let env = DetectEnv { path: Some(scratch.path.join("bin").into()), home: Some(scratch.path.clone()), vars: vec![] };
    assert!(!cursor::detect_in(&env).installed());
    let binary = kit::executable(&scratch, "bin/cursor-agent");
    scratch.write(".cursor/marker", "");
    let found = cursor::detect_in(&env);
    assert_eq!(found.binary.as_deref(), Some(binary.as_path()));
    assert_eq!(found.config_dir, Some(scratch.path.join(".cursor")));
}

#[cfg(unix)]
mod hook {
    use latch_proto::event::Capabilities;
    use latch_proto::local::{DecidedBy, Notice, Operation, Verdict};
    use serde_json::json;

    use crate::kit;

    kit::hook_glue!(latch_adapters::cursor);
    kit::fail_open_suite!("cursor", kit::bytes(&kit::fixture("cursor", "before_shell_execution.json")));

    fn fixture(name: &str) -> serde_json::Value {
        kit::fixture("cursor", name)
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
                assert_eq!(agent.harness, "cursor");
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
    fn a_shell_command_is_gated_and_an_approval_is_printed() {
        let (result, gate) = decide(&fixture("before_shell_execution.json"), kit::allow());
        result.assert_prints(r#"{"permission":"allow"}"#);
        assert_eq!((gate.agent.adapter.as_str(), gate.agent.harness.as_str()), ("A1", "cursor"));
        assert_eq!(gate.agent.session_id, "abc-123");
        assert_eq!(gate.agent.version.as_deref(), Some("2.0.43"));
        assert!(!gate.agent.bypass_mode);
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("npm test -- --watch=false"));
        assert_eq!(gate.action.args, Some(json!({"command": "npm test -- --watch=false"})));
        assert_eq!(gate.action.cwd.as_deref(), Some("/work/project"));
        assert_eq!(gate.capabilities, VETO);
        assert!(gate.max_wait_ms.is_some());
    }

    #[test]
    fn the_users_address_in_the_input_is_never_passed_on() {
        let home = crate::common::Scratch::new();
        let daemon = crate::common::FakeDaemon::answering(&home.path, deny("no"));
        run(kit::bytes(&fixture("before_shell_execution.json")), &env_in(&home.path));
        let sent = serde_json::to_string(&daemon.requests()).unwrap();
        assert!(!sent.contains("user@example.com"), "{sent}");
        assert!(!kit::log_text(&home.path).contains("user@example.com"));
    }

    #[test]
    fn deny_ask_and_edited_arguments() {
        let (result, _) = decide(&fixture("before_shell_execution.json"), deny("run only the parser tests"));
        result.assert_prints(concat!(
            r#"{"agent_message":"User feedback via Latch: run only the parser tests","permission":"deny","#,
            r#""user_message":"User feedback via Latch: run only the parser tests"}"#
        ));
        let (result, _) = decide(&fixture("before_shell_execution.json"), ask());
        result.assert_silent();
        // Cursor's hooks cannot change the command, so an edited approval
        // must not run the original.
        let (result, _) = decide(&fixture("before_shell_execution.json"), kit::allow_with(json!({"command": "ls"})));
        result.assert_prints(&format!(
            r#"{{"agent_message":"{0}","permission":"deny","user_message":"{0}"}}"#,
            latch_adapters::hookkit::EDIT_NOT_APPLIED
        ));
    }

    #[test]
    fn an_empty_working_directory_falls_back_to_the_workspace_root() {
        let (_, gate) = decide(&fixture("before_shell_execution_empty_cwd.json"), kit::allow());
        assert_eq!(gate.action.cwd.as_deref(), Some("/work/project"));
        assert_eq!(gate.action.command.as_deref(), Some("git push"));
    }

    #[test]
    fn an_mcp_tool_is_gated_with_its_arguments_parsed() {
        let (result, gate) = decide(&fixture("before_mcp_execution.json"), kit::allow());
        result.assert_prints(r#"{"permission":"allow"}"#);
        assert_eq!(gate.action.tool, "mcp__unknown__create_issue");
        assert_eq!(gate.action.command, None);
        assert_eq!(gate.action.args, Some(json!({"title": "Flaky test in the parser"})));
    }

    #[test]
    fn a_finished_run_is_reported_with_its_status() {
        let (result, operations) = exchange(&fixture("stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(run_complete(&operations), ("completed".to_owned(), None));
        let (_, operations) = exchange(&fixture("stop_aborted.json"), kit::allow());
        assert_eq!(run_complete(&operations), ("cancelled".to_owned(), None));
        let mut failed = fixture("stop.json");
        failed["status"] = json!("error");
        let (_, operations) = exchange(&failed, kit::allow());
        assert_eq!(run_complete(&operations), ("failed".to_owned(), None));
    }

    #[test]
    fn other_events_do_nothing() {
        silent_and_unsent(&fixture("after_file_edit.json"));
        silent_and_unsent(&json!({"hook_event_name": "beforeShellExecution"}));
        silent_and_unsent(&json!({"hook_event_name": "beforeMCPExecution", "tool_input": "{}"}));
    }
}
