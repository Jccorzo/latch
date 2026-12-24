//! Helpers shared by the tests of the adapters built on `hookkit`: running a
//! hook, reading what the stand-in daemon received, and two suites that
//! every adapter must pass unchanged: failing open, and installer round
//! trips.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use latch_adapters::hookkit::install::{Change, ChangeKind};
use latch_adapters::hookkit::HookEnv;
use latch_adapters::ordered_json::Node;
use latch_adapters::settings_file::SettingsError;
use latch_proto::event::{AgentInfo, Capabilities};
use latch_proto::local::{ActionInput, DecidedBy, GateMode, GateOutcome, Operation, Verdict};

use crate::common::Scratch;

/// What one hook call did.
#[derive(Debug)]
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub elapsed: Duration,
}

impl Run {
    /// Exit code 0 and nothing printed: what every harness reads as "no
    /// opinion".
    pub fn assert_silent(&self) {
        assert_eq!(self.code, 0, "the hook must exit with 0");
        assert_eq!(self.stdout, "", "the hook must print nothing");
    }

    /// Exit code 0 and exactly this line.
    pub fn assert_prints(&self, line: &str) {
        assert_eq!(self.code, 0, "the hook must exit with 0");
        assert_eq!(self.stdout, format!("{line}\n"));
    }
}

/// Makes the deadlines short enough for tests and long enough for a slow
/// machine.
pub fn test_limits(mut env: HookEnv) -> HookEnv {
    env.gate_deadline = Duration::from_secs(10);
    env.notify_deadline = Duration::from_secs(10);
    env.input_deadline = Duration::from_secs(10);
    env
}

/// A daemon answer.
pub fn outcome(verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>) -> GateOutcome {
    GateOutcome {
        verdict,
        decided_by,
        reason: reason.map(str::to_owned),
        edited_args: None,
        event_id: Some("evt_0001".into()),
        stop_run: false,
    }
}

/// The user stopped the run on the phone, with these words.
pub fn stop(reason: &str) -> GateOutcome {
    GateOutcome { stop_run: true, event_id: None, ..outcome(Verdict::Deny, DecidedBy::Phone, Some(reason)) }
}

/// An approval from the phone.
pub fn allow() -> GateOutcome {
    outcome(Verdict::Allow, DecidedBy::Phone, None)
}

/// An approval from the phone with changed arguments.
pub fn allow_with(args: serde_json::Value) -> GateOutcome {
    GateOutcome { edited_args: Some(args), ..allow() }
}

/// One sample payload of a harness, parsed.
pub fn fixture(harness: &str, name: &str) -> serde_json::Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(harness).join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()))
}

/// The names of a harness's sample payloads.
pub fn fixture_names(harness: &str) -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(harness);
    let mut names: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert!(!names.is_empty(), "no fixtures in {}", dir.display());
    names
}

/// What a hook tells the agent about a call that is too large to read.
pub const TOO_LARGE: &str = "this call is too large for Latch to check. Make it smaller, or ask the user.";
/// What a hook tells the agent about a call that it cannot parse.
pub const UNREADABLE: &str = "Latch cannot read this call: its arguments are nested too deeply or hold text that is \
                              not valid. Change it, or ask the user.";

/// Whether a payload carries the tool's arguments as an object. One that
/// does not (a shell hook with the command at the top) has only strings
/// for the agent to fill.
pub fn has_arguments(sample: &serde_json::Value) -> bool {
    sample.as_object().expect("a payload is an object").values().any(serde_json::Value::is_object)
}

/// A sample payload in which the agent's part holds `value`: as one more
/// member of the first object in the payload, which is where every harness
/// puts the tool's arguments, or, in a payload with no object, in place of
/// the command.
pub fn with_argument(sample: &serde_json::Value, value: serde_json::Value) -> serde_json::Value {
    let mut input = sample.clone();
    let fields = input.as_object_mut().expect("a payload is an object");
    match fields.values_mut().find(|member| member.is_object()) {
        Some(arguments) => arguments["latch_test_argument"] = value,
        None => *fields.get_mut("command").expect("a payload without arguments has a command") = value,
    }
    input
}

/// A payload as bytes ready to feed to the hook.
pub fn bytes(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

/// The parts of a `gate` request.
pub struct Gate {
    pub agent: AgentInfo,
    pub action: ActionInput,
    pub capabilities: Capabilities,
    pub max_wait_ms: Option<u64>,
}

/// The single `gate` request among `operations`.
pub fn only_gate(operations: Vec<Operation>) -> Gate {
    assert_eq!(operations.len(), 1, "expected one request, got {operations:?}");
    match operations.into_iter().next() {
        Some(Operation::Gate { agent, action, capabilities, diff, max_wait_ms, mode, withdraw_key, .. }) => {
            assert_eq!(diff, None);
            assert_eq!(mode, GateMode::Decide);
            // A hook withdraws by going away, so it sends no key.
            assert_eq!(withdraw_key, None);
            Gate { agent, action, capabilities, max_wait_ms }
        }
        other => panic!("expected a gate request, got {other:?}"),
    }
}

/// The hook log under a Latch home directory, or an empty string.
pub fn log_text(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs").join("hooks.log")).unwrap_or_default()
}

/// Input that never ends within any test's patience.
pub struct Stalled;

impl Read for Stalled {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_secs(60));
        Ok(0)
    }
}

/// Input that cannot be read.
pub struct Unreadable;

impl Read for Unreadable {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the pipe broke"))
    }
}

/// Input whose reader has a bug.
pub struct Panicking;

impl Read for Panicking {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        panic!("a bug in the reader");
    }
}

/// Output that cannot be written.
pub struct Unwritable;

impl Write for Unwritable {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Defines `env_in`, `run` and `run_reader` for one adapter module.
#[allow(unused_macros)]
macro_rules! hook_glue {
    ($module:path) => {
        use $module as harness;

        /// A hook environment inside `home`, with limits fit for tests.
        fn env_in(home: &std::path::Path) -> latch_adapters::hookkit::HookEnv {
            kit::test_limits(harness::hook_env(home))
        }

        fn run_reader<R: std::io::Read + Send + 'static>(stdin: R, env: &latch_adapters::hookkit::HookEnv) -> kit::Run {
            let mut stdout = Vec::new();
            let started = std::time::Instant::now();
            let code = harness::run_hook(stdin, &mut stdout, env);
            kit::Run { code, stdout: String::from_utf8(stdout).unwrap(), elapsed: started.elapsed() }
        }

        fn run(input: Vec<u8>, env: &latch_adapters::hookkit::HookEnv) -> kit::Run {
            run_reader(std::io::Cursor::new(input), env)
        }

        /// Runs the hook on `input` against a daemon that answers every
        /// `gate` with `answer`. Returns what the hook did and everything
        /// the daemon was sent, greeting aside.
        fn exchange(
            input: &serde_json::Value,
            answer: latch_proto::local::GateOutcome,
        ) -> (kit::Run, Vec<latch_proto::local::Operation>) {
            let home = crate::common::Scratch::new();
            let daemon = crate::common::FakeDaemon::answering(&home.path, answer);
            let result = run(kit::bytes(input), &env_in(&home.path));
            let client = daemon.requests().first().map(|request| request.operation.clone());
            if let Some(latch_proto::local::Operation::Hello { client, .. }) = client {
                assert_eq!(client, harness::CLIENT_NAME);
            }
            (result, daemon.operations())
        }

        /// Like `exchange`, for an input that must be sent for a decision.
        fn decide(input: &serde_json::Value, answer: latch_proto::local::GateOutcome) -> (kit::Run, kit::Gate) {
            let (result, operations) = exchange(input, answer);
            (result, kit::only_gate(operations))
        }
    };
}
#[allow(unused_imports)]
pub(crate) use hook_glue;

/// Every way a hook call can go wrong, for one adapter. In each, the hook
/// must exit with 0, print nothing, and be done within its deadline.
///
/// `$gated` is an expression that gives the bytes of an input the adapter
/// sends to the daemon for a decision. `$harness_name` is the fixture
/// directory.
#[allow(unused_macros)]
macro_rules! fail_open_suite {
    ($harness_name:literal, $gated:expr) => {
        mod fail_open {
            use std::time::Duration;

            use latch_proto::local::{LocalErrorCode, Operation, Outcome};

            use super::{env_in, harness, kit, run, run_reader};
            use crate::common::{hello, FakeDaemon, Reply, Scratch};

            fn gated() -> Vec<u8> {
                $gated
            }

            #[test]
            fn the_sample_input_is_gated_when_a_daemon_answers() {
                let home = Scratch::new();
                let daemon = FakeDaemon::answering(&home.path, kit::allow());
                assert_eq!(run(gated(), &env_in(&home.path)).code, 0);
                kit::only_gate(daemon.operations());
            }

            #[test]
            fn an_odd_value_in_a_field_that_only_describes_the_call_does_not_stop_the_gate() {
                // The fields that say which event and which call this is.
                const CALL: [&str; 7] =
                    ["hook_event_name", "event", "tool_name", "toolName", "command", "tool_input", "toolArgs"];
                let sample: serde_json::Value = serde_json::from_slice(&gated()).unwrap();
                let mut tried = 0;
                for (key, value) in sample.as_object().unwrap() {
                    if CALL.contains(&key.as_str()) {
                        continue;
                    }
                    // A value of another type than the harness documents.
                    let odd = if value.is_number() { serde_json::json!("7") } else { serde_json::json!(-7) };
                    for odd in [odd, serde_json::Value::Null] {
                        let mut input = sample.clone();
                        input[key] = odd;
                        let home = Scratch::new();
                        let daemon = FakeDaemon::answering(&home.path, kit::allow());
                        assert_eq!(run(kit::bytes(&input), &env_in(&home.path)).code, 0);
                        let seen = daemon.operations();
                        assert!(
                            matches!(seen.as_slice(), [Operation::Gate { .. }]),
                            "with an odd {key}, the daemon was sent {seen:?}"
                        );
                        tried += 1;
                    }
                }
                assert!(tried >= 4, "the sample has too few fields to say anything: {tried}");
            }

            #[test]
            fn every_fixture_is_silent_without_a_daemon() {
                let home = Scratch::new();
                for name in kit::fixture_names($harness_name) {
                    let started = std::time::Instant::now();
                    run(kit::bytes(&kit::fixture($harness_name, &name)), &env_in(&home.path)).assert_silent();
                    assert!(started.elapsed() < Duration::from_secs(3), "{name} took {:?}", started.elapsed());
                }
                assert!(kit::log_text(&home.path).contains("no decision"));
            }

            #[test]
            fn a_stale_socket_file_with_no_listener_is_silent() {
                let home = Scratch::new();
                drop(std::os::unix::net::UnixListener::bind(home.path.join("latchd.sock")).unwrap());
                run(gated(), &env_in(&home.path)).assert_silent();
                home.write("other/latchd.sock", "not a socket");
                let mut env = env_in(&home.path);
                env.socket_path = home.path.join("other").join("latchd.sock");
                run(gated(), &env).assert_silent();
            }

            #[test]
            fn a_daemon_that_closes_early_is_silent() {
                let home = Scratch::new();
                let _daemon = FakeDaemon::start(&home.path, |_| Reply::Close);
                run(gated(), &env_in(&home.path)).assert_silent();
                let other = Scratch::new();
                let _daemon = FakeDaemon::start(&other.path, |request| match &request.operation {
                    Operation::Hello { .. } => Reply::Send(hello()),
                    _ => Reply::Close,
                });
                run(gated(), &env_in(&other.path)).assert_silent();
            }

            #[test]
            fn a_daemon_that_is_too_slow_or_never_answers_is_given_up_on_at_the_deadline() {
                for silent in [false, true] {
                    let home = Scratch::new();
                    let _daemon = FakeDaemon::start(&home.path, move |request| match &request.operation {
                        Operation::Hello { .. } => Reply::Send(hello()),
                        _ if silent => Reply::Silent,
                        _ => Reply::SendAfter(Duration::from_secs(3), Outcome::Gate { outcome: kit::allow() }),
                    });
                    let mut env = env_in(&home.path);
                    env.gate_deadline = Duration::from_millis(400);
                    let result = run(gated(), &env);
                    result.assert_silent();
                    assert!(result.elapsed >= Duration::from_millis(250), "gave up early: {:?}", result.elapsed);
                    assert!(result.elapsed < Duration::from_millis(2500), "gave up late: {:?}", result.elapsed);
                }
            }

            #[test]
            fn a_daemon_that_never_greets_is_given_up_on() {
                let home = Scratch::new();
                let _daemon = FakeDaemon::start(&home.path, |_| Reply::Silent);
                let mut env = env_in(&home.path);
                env.gate_deadline = Duration::from_millis(400);
                let result = run(gated(), &env);
                result.assert_silent();
                assert!(result.elapsed < Duration::from_millis(2500), "gave up late: {:?}", result.elapsed);
            }

            #[test]
            fn replies_that_make_no_sense_are_silent() {
                let replies: Vec<fn() -> Reply> = vec![
                    || Reply::Raw("this is not JSON".into()),
                    || Reply::Raw("{\"id\":\"2\",\"outcome\":\"gate\"}".into()),
                    || Reply::Raw(String::new()),
                    || Reply::Send(Outcome::Ok),
                    || Reply::Send(hello()),
                    || {
                        Reply::Send(Outcome::Error {
                            code: LocalErrorCode::Internal,
                            message: "the daemon is not paired".into(),
                        })
                    },
                ];
                for reply in replies {
                    let home = Scratch::new();
                    let _daemon = FakeDaemon::start(&home.path, move |request| match &request.operation {
                        Operation::Hello { .. } => Reply::Send(hello()),
                        _ => reply(),
                    });
                    run(gated(), &env_in(&home.path)).assert_silent();
                }
            }

            #[test]
            fn a_daemon_that_refuses_the_greeting_is_silent() {
                let home = Scratch::new();
                let daemon = FakeDaemon::start(&home.path, |_| {
                    Reply::Send(Outcome::Error { code: LocalErrorCode::UnsupportedVersion, message: "too old".into() })
                });
                run(gated(), &env_in(&home.path)).assert_silent();
                assert!(daemon.operations().is_empty());
            }

            #[test]
            fn input_that_is_not_a_hook_payload_is_silent_and_not_sent() {
                let home = Scratch::new();
                let daemon = FakeDaemon::answering(&home.path, kit::allow());
                let inputs: [&[u8]; 9] = [
                    b"",
                    b"   \n",
                    b"not json",
                    b"[]",
                    b"\"PreToolUse\"",
                    b"{}",
                    b"{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"ls\"}}",
                    b"{\"hook_event_name\":7,\"event\":7}",
                    b"\xff\xfe{\"hook_event_name\":\"PreToolUse\"}",
                ];
                for input in inputs {
                    run(input.to_vec(), &env_in(&home.path)).assert_silent();
                }
                // Half of a real input: cut off in the middle.
                let whole = gated();
                run(whole[..whole.len() / 2].to_vec(), &env_in(&home.path)).assert_silent();
                assert!(daemon.requests().is_empty(), "nothing may reach the daemon: {:?}", daemon.requests());
                let log = kit::log_text(&home.path);
                assert!(log.contains("the hook input is not understood"), "{log}");
            }

            /// What the hook prints when the daemon denies the sample call
            /// with `reason`: this harness's way to say no.
            fn denial(reason: &str) -> String {
                let home = Scratch::new();
                let deny = latch_proto::local::Verdict::Deny;
                let by = latch_proto::local::DecidedBy::Policy;
                let _daemon = FakeDaemon::answering(&home.path, kit::outcome(deny, by, Some(reason)));
                let result = run(gated(), &env_in(&home.path));
                assert_eq!(result.code, 0);
                assert!(result.stdout.contains("too large") || result.stdout.contains("cannot read"), "{result:?}");
                result.stdout
            }

            /// A call the hook cannot read whole is a call nobody judged. It
            /// is refused, with words for the agent, and never "no opinion":
            /// in a session without permission prompts that would run it.
            #[test]
            fn a_call_too_large_to_read_is_denied_and_not_sent() {
                let home = Scratch::new();
                let daemon = FakeDaemon::answering(&home.path, kit::allow());
                let expected = denial(kit::TOO_LARGE);
                // One byte over the limit.
                let mut env = env_in(&home.path);
                env.max_input_bytes = gated().len() - 1;
                let result = run(gated(), &env);
                assert_eq!((result.code, result.stdout.as_str()), (0, expected.as_str()));
                // Arguments far over the default limit.
                let sample: serde_json::Value = serde_json::from_slice(&gated()).unwrap();
                let limit = env_in(&home.path).max_input_bytes;
                let huge = kit::with_argument(&sample, serde_json::json!("x".repeat(limit + 1)));
                let result = run(kit::bytes(&huge), &env_in(&home.path));
                assert_eq!((result.code, result.stdout.as_str()), (0, expected.as_str()));
                assert!(result.elapsed < Duration::from_secs(8), "{:?}", result.elapsed);
                assert!(daemon.requests().is_empty(), "nothing may reach the daemon");
                let log = kit::log_text(&home.path);
                assert!(log.contains("denied: the hook input is larger than"), "{log}");
            }

            /// The same for a call that fits and that the parser refuses
            /// because of what the agent put into its arguments.
            #[test]
            fn a_call_whose_arguments_cannot_be_parsed_is_denied_and_not_sent() {
                let home = Scratch::new();
                let daemon = FakeDaemon::answering(&home.path, kit::allow());
                let expected = denial(kit::UNREADABLE);
                let sample: serde_json::Value = serde_json::from_slice(&gated()).unwrap();
                let marked = String::from_utf8(kit::bytes(&kit::with_argument(&sample, serde_json::json!("MARK")))).unwrap();
                let with = |bytes: &[u8]| {
                    let (before, after) = marked.split_once("\"MARK\"").expect("the mark is in the input");
                    [before.as_bytes(), bytes, after.as_bytes()].concat()
                };
                let deep = [vec![b'['; 300], vec![b']'; 300]].concat();
                let mut inputs: Vec<(&str, Vec<u8>)> = vec![
                    ("half a surrogate pair", with(br#""\ud83d""#)),
                    ("bytes that are not UTF-8", with(b"\"\xff\xfe\"")),
                ];
                if kit::has_arguments(&sample) {
                    inputs.push(("nested deeper than the parser reads", with(&deep)));
                    inputs.push(("a number that is not one", with(b"01")));
                }
                for (what, input) in inputs {
                    assert!(serde_json::from_slice::<serde_json::Value>(&input).is_err(), "{what}");
                    let result = run(input, &env_in(&home.path));
                    assert_eq!((result.code, result.stdout.as_str()), (0, expected.as_str()), "{what}");
                }
                assert!(daemon.requests().is_empty(), "nothing may reach the daemon");
                let log = kit::log_text(&home.path);
                assert!(log.contains("denied: the hook input cannot be parsed"), "{log}");
            }

            #[test]
            fn input_that_is_too_large_and_is_not_a_tool_call_is_silent() {
                let home = Scratch::new();
                let daemon = FakeDaemon::answering(&home.path, kit::allow());
                // A huge input, far over the default limit, read from a
                // source that never runs dry.
                let endless = std::io::repeat(b' ');
                let result = run_reader(endless, &env_in(&home.path));
                result.assert_silent();
                assert!(result.elapsed < Duration::from_secs(8), "{:?}", result.elapsed);
                // An event this adapter does not know, too large to read.
                let mut env = env_in(&home.path);
                env.max_input_bytes = 64;
                let unknown = serde_json::json!({
                    "hook_event_name": "LatchTestUnknown", "event": "LatchTestUnknown", "payload": "x".repeat(200)
                });
                run(kit::bytes(&unknown), &env).assert_silent();
                assert!(daemon.requests().is_empty());
                assert!(kit::log_text(&home.path).contains("larger than"));
            }

            #[test]
            fn input_that_never_arrives_is_given_up_on() {
                let home = Scratch::new();
                let daemon = FakeDaemon::answering(&home.path, kit::allow());
                let mut env = env_in(&home.path);
                env.input_deadline = Duration::from_millis(300);
                let result = run_reader(kit::Stalled, &env);
                result.assert_silent();
                assert!(result.elapsed < Duration::from_millis(2500), "{:?}", result.elapsed);
                assert!(daemon.requests().is_empty());
            }

            #[test]
            fn a_read_error_or_a_panic_is_silent() {
                let home = Scratch::new();
                run_reader(kit::Unreadable, &env_in(&home.path)).assert_silent();
                run_reader(kit::Panicking, &env_in(&home.path)).assert_silent();
            }

            #[test]
            fn output_that_cannot_be_written_still_exits_with_zero() {
                let home = Scratch::new();
                let _daemon = FakeDaemon::answering(
                    &home.path,
                    kit::outcome(latch_proto::local::Verdict::Deny, latch_proto::local::DecidedBy::Policy, None),
                );
                let code = harness::run_hook(std::io::Cursor::new(gated()), kit::Unwritable, &env_in(&home.path));
                assert_eq!(code, 0);
            }

            #[test]
            fn the_hook_works_with_logging_off_or_impossible() {
                let home = Scratch::new();
                let _daemon = FakeDaemon::answering(&home.path, kit::allow());
                let mut env = env_in(&home.path);
                env.log_path = None;
                assert_eq!(run(gated(), &env).code, 0);
                assert!(!home.path.join("logs").exists());
                home.write("blocked", "a file where the log directory should be");
                env.log_path = Some(home.path.join("blocked").join("hooks.log"));
                assert_eq!(run(gated(), &env).code, 0);
            }

            #[test]
            fn the_log_never_holds_what_the_input_said() {
                let home = Scratch::new();
                let _daemon = FakeDaemon::answering(
                    &home.path,
                    kit::outcome(
                        latch_proto::local::Verdict::Deny,
                        latch_proto::local::DecidedBy::Phone,
                        Some("zebra-reason"),
                    ),
                );
                let text = String::from_utf8(gated()).unwrap();
                run(gated(), &env_in(&home.path));
                let log = kit::log_text(&home.path);
                assert!(log.contains("deny (decided by Phone)"), "{log}");
                assert!(!log.contains("zebra-reason"), "{log}");
                // No string value of the input longer than a tool name.
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                let mut stack = vec![&value];
                while let Some(node) = stack.pop() {
                    match node {
                        serde_json::Value::String(s) if s.len() > 24 => assert!(!log.contains(s.as_str()), "{s}"),
                        serde_json::Value::Array(items) => stack.extend(items),
                        serde_json::Value::Object(fields) => stack.extend(fields.values()),
                        _ => {}
                    }
                }
            }
        }
    };
}
#[allow(unused_imports)]
pub(crate) use fail_open_suite;

/// The functions of one adapter's installer, and the file they edit.
pub struct Installer {
    pub install: fn(&Path, &Path) -> Result<Change, SettingsError>,
    pub uninstall: fn(&Path) -> Result<Change, SettingsError>,
    pub installed_events: fn(&Path) -> Result<Vec<String>, SettingsError>,
    /// The events the adapter installs, in order.
    pub events: &'static [&'static str],
    /// The harness's word in the hook command.
    pub harness: &'static str,
}

const LATCH: &str = "/opt/latch/bin/latch";

/// Installs into a user's existing configuration and checks what every
/// installer promises: the user's content stays, a second install changes
/// nothing, a backup of the original is kept, and uninstalling gives back
/// what the user had. `target` is the path given to the installer and
/// `file` the JSON file it edits, both inside `scratch`; `original` is the
/// user's file. Returns the file's text after installing.
pub fn user_file_round_trip(
    installer: &Installer,
    scratch: &Scratch,
    target: &Path,
    file: &Path,
    original: &str,
) -> String {
    let relative = file.strip_prefix(&scratch.path).unwrap().to_str().unwrap();
    scratch.write(relative, original);
    let before = Node::parse(original).unwrap();

    let change = (installer.install)(target, Path::new(LATCH)).unwrap();
    assert_eq!(change.kind, ChangeKind::Updated);
    assert_eq!(change.path, file);
    let mut touched = change.events.clone();
    touched.sort();
    let mut wanted: Vec<String> = installer.events.iter().map(|e| (*e).to_owned()).collect();
    wanted.sort();
    assert_eq!(touched, wanted);
    let backup = change.backup.expect("the first change keeps a backup");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);

    let installed = std::fs::read_to_string(file).unwrap();
    let after = Node::parse(&installed).unwrap();
    // Every top-level setting the user had is still there, in order.
    let user_keys: Vec<&String> = before.as_object().unwrap().iter().map(|(key, _)| key).collect();
    let kept_keys: Vec<&String> =
        after.as_object().unwrap().iter().map(|(key, _)| key).filter(|key| user_keys.contains(key)).collect();
    assert_eq!(kept_keys, user_keys);
    for (key, value) in before.as_object().unwrap() {
        if key != "hooks" {
            assert_eq!(after.get(key), Some(value), "{key} changed");
        }
    }
    // Every command the user had is still there.
    for command in commands_in(&before) {
        assert!(commands_in(&after).contains(&command), "lost the user's hook {command}");
    }
    let mut events = (installer.installed_events)(target).unwrap();
    events.sort();
    assert_eq!(events, wanted);
    let ours = commands_in(&after).into_iter().filter(|c| c.contains(LATCH)).count();
    assert_eq!(ours, installer.events.len(), "one Latch entry per event");

    // Again: nothing changes, nothing is written.
    let again = (installer.install)(target, Path::new(LATCH)).unwrap();
    assert_eq!(again.kind, ChangeKind::Unchanged);
    assert_eq!(again.backup, None);
    assert_eq!(std::fs::read_to_string(file).unwrap(), installed);

    // A new location of the binary updates the entries in place.
    let moved = (installer.install)(target, Path::new("/somewhere else/latch")).unwrap();
    assert_eq!(moved.kind, ChangeKind::Updated);
    assert_eq!(moved.backup, None, "the backup of the original is not overwritten");
    let text = std::fs::read_to_string(file).unwrap();
    assert!(!text.contains(LATCH));
    assert_eq!(text.matches("'/somewhere else/latch' hook").count(), installer.events.len());
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);

    // Removing gives back what the user had.
    let removed = (installer.uninstall)(target).unwrap();
    assert_eq!(removed.kind, ChangeKind::Updated);
    assert_eq!(std::fs::read_to_string(file).unwrap(), before.to_pretty_string());
    assert!((installer.installed_events)(target).unwrap().is_empty());
    assert_eq!((installer.uninstall)(target).unwrap().kind, ChangeKind::Unchanged);
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);

    // Put it back for the caller to look at.
    (installer.install)(target, Path::new(LATCH)).unwrap();
    std::fs::read_to_string(file).unwrap()
}

/// Files the installer must refuse and leave exactly as they are.
pub fn bad_files_are_left_untouched(installer: &Installer, scratch: &Scratch, target: &Path, file: &Path) {
    let relative = file.strip_prefix(&scratch.path).unwrap().to_str().unwrap();
    type Check = fn(&SettingsError) -> bool;
    let cases: [(&str, Check); 5] = [
        ("{ this is not JSON", |e| matches!(e, SettingsError::InvalidJson { .. })),
        ("{\"hooks\": {\"a\": [1,] }}", |e| matches!(e, SettingsError::InvalidJson { .. })),
        ("[1, 2, 3]\n", |e| matches!(e, SettingsError::UnexpectedShape { .. })),
        ("{\"hooks\": [\"mine\"]}\n", |e| matches!(e, SettingsError::UnexpectedShape { .. })),
        ("{\"hooks\": \"none\"}\n", |e| matches!(e, SettingsError::UnexpectedShape { .. })),
    ];
    for (content, expected) in cases {
        scratch.write(relative, content);
        let error = (installer.install)(target, Path::new(LATCH)).expect_err(content);
        assert!(expected(&error), "{content}: {error}");
        assert!(error.to_string().contains("left untouched"), "{error}");
        assert_eq!(std::fs::read_to_string(file).unwrap(), content);
        let siblings = scratch.names(Path::new(relative).parent().unwrap().to_str().unwrap());
        assert_eq!(siblings.len(), 1, "no backup or temporary file may be left: {siblings:?}");
    }
    // The event Latch wants holds something that is not a list.
    let content = format!("{{\"hooks\": {{\"{}\": {{\"mine\": true}}}}}}\n", installer.events[0]);
    scratch.write(relative, &content);
    let error = (installer.install)(target, Path::new(LATCH)).expect_err(&content);
    assert!(matches!(error, SettingsError::UnexpectedShape { .. }), "{error}");
    assert_eq!(std::fs::read_to_string(file).unwrap(), content);
    std::fs::remove_file(file).unwrap();
    // A relative or empty binary path is the caller's mistake.
    assert!(matches!((installer.install)(target, Path::new("")), Err(SettingsError::BadArgument(_))));
    assert!(!file.exists());
}

/// Every hook command in a configuration, whatever key holds it.
pub fn commands_in(root: &Node) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            Node::Array(items) => stack.extend(items),
            Node::Object(fields) => {
                for (key, value) in fields {
                    match value.as_str() {
                        Some(text) if key == "command" || key == "bash" => found.push(text.to_owned()),
                        _ => stack.push(value),
                    }
                }
            }
            _ => {}
        }
    }
    found
}

/// A file made executable, for detection tests.
pub fn executable(scratch: &Scratch, relative: &str) -> PathBuf {
    let path = scratch.write(relative, "#!/bin/sh\necho 1.2.3\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}
