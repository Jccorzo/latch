//! The GitHub Copilot CLI adapter: the hook against a stand-in daemon, the installer
//! on realistic configuration files, and detection.

mod common;
mod kit;

use std::path::Path;

use common::Scratch;
use latch_adapters::copilot;
use latch_adapters::hookkit::detect::DetectEnv;
use latch_adapters::hookkit::install::ChangeKind;

/// `copilot::install` as it writes away from Windows, whatever the
/// platform. The tests below compare whole files; the `powershell` key has
/// a test of its own.
fn install(
    path: &Path,
    latch_binary: &Path,
) -> Result<latch_adapters::hookkit::install::Change, latch_adapters::settings_file::SettingsError> {
    copilot::install_for(path, latch_binary, false)
}

const INSTALLER: kit::Installer = kit::Installer {
    install,
    uninstall: copilot::uninstall,
    installed_events: copilot::installed_events,
    events: copilot::HOOK_EVENTS,
    harness: copilot::HARNESS,
};

/// Latch's hooks file after a user added entries of their own to it.
const USER_FILE: &str = r#"{
  "version": 1,
  "hooks": {
    "preToolUse": [
      { "type": "command", "bash": "./scripts/audit.sh", "powershell": "./scripts/audit.ps1", "cwd": ".", "timeoutSec": 15 }
    ],
    "sessionStart": [
      { "type": "command", "bash": "echo started >> ~/.copilot/sessions.log" }
    ]
  }
}
"#;

#[test]
fn latchs_own_file_gets_exactly_these_hooks_and_is_removed_again() {
    let scratch = Scratch::new();
    // The user's own hook files sit next to Latch's and are never opened.
    let mine = scratch.write(".copilot/hooks/mine.json", "{ not even JSON");
    let path = copilot::settings_path(&scratch.path.join(".copilot"));
    assert_eq!(path, scratch.path.join(".copilot").join("hooks").join("latch.json"));
    let change = install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    assert_eq!(change.events, copilot::HOOK_EVENTS);
    assert!(!change.hooks_disabled);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{
  "version": 1,
  "hooks": {
    "PreToolUse": [
      {
        "type": "command",
        "bash": "/opt/latch/bin/latch hook copilot || true",
        "timeoutSec": 600
      }
    ],
    "Stop": [
      {
        "type": "command",
        "bash": "/opt/latch/bin/latch hook copilot || true",
        "timeoutSec": 10
      }
    ],
    "SubagentStop": [
      {
        "type": "command",
        "bash": "/opt/latch/bin/latch hook copilot || true",
        "timeoutSec": 10
      }
    ],
    "notification": [
      {
        "type": "command",
        "bash": "/opt/latch/bin/latch hook copilot || true",
        "timeoutSec": 10
      }
    ]
  }
}
"#
    );
    assert_eq!(copilot::installed_events(&path).unwrap(), copilot::HOOK_EVENTS);
    assert_eq!(install(&path, Path::new("/opt/latch/bin/latch")).unwrap().kind, ChangeKind::Unchanged);

    let removed = copilot::uninstall(&path).unwrap();
    assert_eq!(removed.kind, ChangeKind::Updated);
    assert!(!path.exists(), "a file with only the version number left is removed");
    assert_eq!(std::fs::read_to_string(&mine).unwrap(), "{ not even JSON");
    assert_eq!(copilot::uninstall(&path).unwrap().kind, ChangeKind::Unchanged);
    assert!(copilot::installed_events(&path).unwrap().is_empty());
}

#[test]
fn on_windows_each_entry_also_has_a_powershell_command() {
    // Copilot CLI's hooks reference: `bash` is the "shell command for
    // Unix", `powershell` the "shell command for Windows".
    let latch = r"C:\Users\dev\AppData\Local\Latch\latch.exe";
    let scratch = Scratch::new();
    let path = copilot::settings_path(&scratch.path.join(".copilot"));
    let change = copilot::install_for(&path, Path::new(latch), true).unwrap();
    assert_eq!(change.kind, ChangeKind::Created);
    let value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        value["hooks"]["PreToolUse"],
        serde_json::json!([{
            "type": "command",
            "bash": copilot::hook_command(Path::new(latch)).unwrap(),
            "powershell": r"& 'C:\Users\dev\AppData\Local\Latch\latch.exe' hook copilot; exit 0",
            "timeoutSec": 600
        }])
    );
    assert_eq!(value["hooks"]["Stop"][0]["powershell"], copilot::powershell_command(Path::new(latch)).unwrap());
    assert_eq!(copilot::installed_events(&path).unwrap(), copilot::HOOK_EVENTS);
    assert_eq!(copilot::install_for(&path, Path::new(latch), true).unwrap().kind, ChangeKind::Unchanged);
    // The file is still Latch's alone, and uninstall removes it.
    copilot::uninstall(&path).unwrap();
    assert!(!path.exists());

    // `install` itself goes by the platform it was built for.
    copilot::install(&path, Path::new("/opt/latch/bin/latch")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(value["hooks"]["PreToolUse"][0].get("powershell").is_some(), cfg!(windows));
}

#[test]
fn the_installed_command_cannot_fail() {
    // Copilot CLI refuses the tool call when a preToolUse hook command exits
    // with an error. With the guard, a missing binary gives exit code 0.
    let command = copilot::hook_command(Path::new("/nowhere/at all/latch")).unwrap();
    assert_eq!(command, "'/nowhere/at all/latch' hook copilot || true");
    #[cfg(unix)]
    {
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(&command)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(0));
        assert!(status.stdout.is_empty());
    }
}

#[test]
fn entries_the_user_added_to_latchs_file_survive() {
    let scratch = Scratch::new();
    let path = copilot::settings_path(&scratch.path.join(".copilot"));
    let installed = kit::user_file_round_trip(&INSTALLER, &scratch, &path, &path, USER_FILE);
    assert!(installed.find("audit.sh").unwrap() < installed.find("latch hook copilot").unwrap());
    // The user's lower-case `preToolUse` list is a different key and is not
    // merged with Latch's `PreToolUse`.
    assert!(installed.contains("\"preToolUse\"") && installed.contains("\"PreToolUse\""));
}

#[test]
fn bad_files_are_left_untouched() {
    let scratch = Scratch::new();
    let path = copilot::settings_path(&scratch.path.join(".copilot"));
    kit::bad_files_are_left_untouched(&INSTALLER, &scratch, &path, &path);
}

#[test]
fn hooks_turned_off_in_the_file_are_reported() {
    let scratch = Scratch::new();
    let path = scratch.write(".copilot/hooks/latch.json", r#"{"version":1,"disableAllHooks":true}"#);
    assert!(install(&path, Path::new("/opt/latch")).unwrap().hooks_disabled);
    // Uninstalling keeps a file that still says something.
    copilot::uninstall(&path).unwrap();
    assert!(path.exists());
}

#[test]
fn detection_finds_the_program_and_the_configuration_directory() {
    let scratch = Scratch::new();
    let mut env =
        DetectEnv { path: Some(scratch.path.join("bin").into()), home: Some(scratch.path.clone()), vars: vec![] };
    assert!(!copilot::detect_in(&env).installed());
    let binary = kit::executable(&scratch, "bin/copilot");
    scratch.write(".copilot/config.json", "{}");
    scratch.write("elsewhere/config.json", "{}");
    let found = copilot::detect_in(&env);
    assert_eq!(found.binary.as_deref(), Some(binary.as_path()));
    assert_eq!(found.config_dir, Some(scratch.path.join(".copilot")));
    env.vars.push(("COPILOT_HOME".into(), scratch.path.join("elsewhere").into()));
    assert_eq!(copilot::detect_in(&env).config_dir, Some(scratch.path.join("elsewhere")));
}

#[cfg(unix)]
mod hook {
    use latch_proto::event::Capabilities;
    use latch_proto::local::{DecidedBy, Notice, Operation, Verdict};
    use serde_json::json;

    use crate::kit;

    kit::hook_glue!(latch_adapters::copilot);
    kit::fail_open_suite!("copilot", kit::bytes(&kit::fixture("copilot", "pre_tool_use_bash.json")));

    fn fixture(name: &str) -> serde_json::Value {
        kit::fixture("copilot", name)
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
                assert_eq!(*capabilities, FULL);
                assert_eq!(agent.harness, "copilot");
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
    fn an_allowed_call_skips_copilots_own_prompt() {
        let (result, gate) = decide(&fixture("pre_tool_use_bash.json"), kit::allow());
        result.assert_prints(
            r#"{"permissionDecision":"allow","permissionDecisionReason":"Latch: allowed (decided by: phone)"}"#,
        );
        assert_eq!((gate.agent.adapter.as_str(), gate.agent.harness.as_str()), ("A1", "copilot"));
        assert_eq!(gate.agent.session_id, "b0a7c7b2-2f5e-4c53-8a51-0d3a55e1f4c9");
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
        result.assert_prints(concat!(
            r#"{"permissionDecision":"deny","#,
            r#""permissionDecisionReason":"User feedback via Latch: keep three retries"}"#
        ));
        assert_eq!(gate.action.tool, "Edit");

        let (result, _) = decide(&fixture("pre_tool_use_bash.json"), ask());
        result.assert_silent();

        let (result, _) =
            decide(&fixture("pre_tool_use_bash.json"), kit::allow_with(json!({"command": "npm test parser"})));
        result.assert_prints(concat!(
            r#"{"modifiedArgs":{"command":"npm test parser"},"permissionDecision":"allow","#,
            r#""permissionDecisionReason":"Latch: allowed (decided by: phone)"}"#
        ));
        let (result, _) = decide(&fixture("pre_tool_use_bash.json"), kit::allow_with(json!(7)));
        result.assert_prints(&format!(
            r#"{{"permissionDecision":"deny","permissionDecisionReason":"{}"}}"#,
            latch_adapters::hookkit::EDIT_NOT_APPLIED
        ));
    }

    #[test]
    fn arguments_sent_as_a_string_are_parsed() {
        let (_, gate) = decide(&fixture("pre_tool_use_args_as_string.json"), kit::allow());
        assert_eq!(gate.action.args, Some(json!({"command": "git status"})));
        assert_eq!(gate.action.command.as_deref(), Some("git status"));
    }

    #[test]
    fn copilots_own_field_and_tool_names_are_understood_when_the_event_is_named() {
        let mut input = fixture("pre_tool_use_camel_case.json");
        input["hook_event_name"] = json!("preToolUse");
        let (result, gate) = decide(&input, deny("no"));
        result
            .assert_prints(r#"{"permissionDecision":"deny","permissionDecisionReason":"User feedback via Latch: no"}"#);
        assert_eq!(gate.agent.session_id, "b0a7c7b2-2f5e-4c53-8a51-0d3a55e1f4c9");
        assert_eq!(gate.action.tool, "Bash");
        assert_eq!(gate.action.command.as_deref(), Some("npm test"));
        table_is_applied(harness::TOOL_NAMES, "pre_tool_use_bash.json", &["ask_user"]);
    }

    #[test]
    fn input_without_the_event_name_is_not_acted_on() {
        // What Copilot CLI sends for events configured under its own
        // lower-case names. Latch does not install those; if one arrives, the
        // hook cannot tell a call that is about to run from one that has
        // run, and gives no answer.
        silent_and_unsent(&fixture("pre_tool_use_camel_case.json"));
    }

    #[test]
    fn a_finished_turn_and_a_wait_for_the_user_are_reported() {
        let (result, operations) = exchange(&fixture("stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(run_complete(&operations), ("completed".to_owned(), None));
        let (result, operations) = exchange(&fixture("notification_permission.json"), kit::allow());
        result.assert_silent();
        assert_eq!(attention(&operations), "Copilot needs your permission to run a command");
    }

    #[test]
    fn a_finished_subagent_is_reported_with_its_name_and_last_words() {
        let (result, operations) = exchange(&fixture("subagent_stop.json"), kit::allow());
        result.assert_silent();
        assert_eq!(
            run_complete(&operations),
            ("completed".to_owned(), Some("Subagent explore finished: Found three call sites.".to_owned()))
        );
        let [Operation::Notify { agent, .. }] = operations.as_slice() else { panic!("{operations:?}") };
        assert_eq!((agent.agent_id.as_deref(), agent.agent_type.as_deref()), (Some("agent-7"), Some("explore")));
        // The name shown to the user is preferred when there is one.
        let mut named = fixture("subagent_stop.json");
        named["agent_display_name"] = json!("Explore agent");
        let (_, operations) = exchange(&named, kit::allow());
        assert_eq!(
            run_complete(&operations).1.as_deref(),
            Some("Subagent Explore agent finished: Found three call sites.")
        );
        // Copilot CLI's own spelling of the same input.
        let camel = json!({
            "hook_event_name": "subagentStop", "sessionId": "s-1", "cwd": "/work/project",
            "agentName": "task", "response": "Done."
        });
        let (result, operations) = exchange(&camel, kit::allow());
        result.assert_silent();
        assert_eq!(run_complete(&operations).1.as_deref(), Some("Subagent task finished: Done."));
    }

    #[test]
    fn other_events_and_questions_to_the_user_do_nothing() {
        silent_and_unsent(&fixture("notification_shell_completed.json"));
        silent_and_unsent(&fixture("pre_tool_use_ask_user.json"));
        silent_and_unsent(&json!({"hook_event_name": "PreToolUse"}));
    }
}
