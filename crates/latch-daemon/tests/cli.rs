//! The `latch` command against a running daemon: the program a person types
//! into a terminal, the real daemon, the reference relay and the test phone.
//!
//! The command is built by its own crate. This test asks cargo to build it
//! (a no-op when it is fresh) and runs the binary cargo produced.

#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{blocking, Gate, Phone, World, STEP};
use latch_proto::local::{DecidedBy, Verdict};
use latch_testphone::TestPhone;
use serde_json::Value;

/// Builds the `latch` program and returns its path.
///
/// Cargo is asked where it put the program, because the layout of the target
/// directory differs between cargo versions. The profile is taken from this
/// test's own path so that a release test run builds a release program.
fn latch_program() -> PathBuf {
    let own = std::env::current_exe().unwrap();
    let release = own.components().any(|part| part.as_os_str() == "release");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut build = Command::new(cargo);
    build.args(["build", "--quiet", "--locked", "-p", "latch-cli", "--bin", "latch", "--message-format=json"]);
    build.current_dir(env!("CARGO_MANIFEST_DIR"));
    if release {
        build.arg("--release");
    }
    let built = build.output().expect("cargo runs");
    assert!(built.status.success(), "building latch failed:\n{}", String::from_utf8_lossy(&built.stderr));
    let program = String::from_utf8_lossy(&built.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact" && message["target"]["name"] == "latch")
        .filter_map(|message| message["executable"].as_str().map(PathBuf::from))
        .next_back()
        .expect("cargo names the latch program it built");
    assert!(program.exists(), "{} was not built", program.display());
    program
}

/// The program, seeing only the test's directories.
fn latch(program: &Path, world: &World, args: &[&str]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(world.home.path())
        .env("LATCH_HOME", world.home.path())
        .env("HOME", world.phones.path())
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Runs the program to its end and returns its one line of JSON.
async fn json_of(program: &Path, world: &World, args: &[&str]) -> Value {
    let mut command = latch(program, world, args);
    let output = blocking(move || command.output().expect("latch runs")).await;
    let (stdout, stderr) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "latch {args:?} failed: {stdout} {stderr}");
    serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{e}: {stdout:?}"))
}

fn next_json(lines: &mut impl Iterator<Item = std::io::Result<String>>) -> Value {
    let line = lines.next().expect("latch printed another line").unwrap();
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_latch_command_shows_status_and_pairs_a_phone() {
    let program = blocking(latch_program).await;
    let world = World::start().await;
    let workstation_id = world.daemon.as_ref().unwrap().workstation_id().to_owned();

    // The command checks these before it talks to the daemon.
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(world.home.path()), 0o700);
    assert_eq!(mode(&world.socket()), 0o600);

    let status = json_of(&program, &world, &["status", "--json"]).await;
    assert_eq!(status["workstation_id"], workstation_id.as_str());
    assert_eq!(status["relay_connected"], true);
    assert_eq!(status["devices"], serde_json::json!([]));
    assert_eq!(status["away_mode"], "auto");

    // `latch pair --json --accept-code -` prints the link, waits for the
    // phone, prints the code, and reads the code the phone shows from
    // standard input.
    let phone_dir = world.phones.path().join("cli-phone");
    let mut command = latch(&program, &world, &["pair", "--json", "--accept-code", "-"]);
    let (device, phone, status) = blocking(move || {
        let mut child = command.spawn().expect("latch runs");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let started = next_json(&mut lines);
        assert_eq!(started["event"], "started");
        let link = started["app_url"].as_str().unwrap().to_owned();
        let (phone, phone_code) = TestPhone::pair(&link, &phone_dir, "Command line phone").unwrap();
        let code = next_json(&mut lines);
        assert_eq!(code["event"], "code");
        assert_eq!(code["code"], phone_code.as_str(), "both sides show the same code");
        assert_eq!(code["device_label"], "Command line phone");
        // The script passes on what the phone shows.
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{phone_code}").unwrap();
        drop(stdin);
        let paired = next_json(&mut lines);
        assert_eq!(paired["event"], "paired");
        let status = child.wait().unwrap();
        (paired["device"].clone(), phone, status)
    })
    .await;
    assert!(status.success());
    assert_eq!(device["device_id"], phone.device_id());
    assert_eq!(device["label"], "Command line phone");

    let status = json_of(&program, &world, &["status", "--json"]).await;
    assert_eq!(status["devices"].as_array().unwrap().len(), 1);
    assert_eq!(status["devices"][0]["device_id"], phone.device_id());
    let devices = json_of(&program, &world, &["devices", "--json"]).await;
    assert_eq!(devices["devices"][0]["device_id"], phone.device_id());

    // The phone paired by the command answers a request.
    let phone = Phone::new(phone);
    phone.wait_for(|item| matches!(item, latch_testphone::Item::Paired { .. })).await;
    let gate = world.gate(Gate::bash("npm install left-pad"));
    let event = phone.next_event().await;
    phone.approve(&event).await;
    let outcome = tokio::time::timeout(STEP, gate).await.unwrap().unwrap();
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Allow, DecidedBy::Phone));

    // `latch log` shows who decided, from the record the daemon wrote, and
    // nothing of what the command was.
    let mut command = latch(&program, &world, &["log"]);
    let output = blocking(move || command.output().expect("latch runs")).await;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = text.lines().last().expect("a decision is shown");
    for part in ["  allow  ", &format!("phone {}", phone.device_id), "Bash: npm", "APPROVE", &event.event_id] {
        assert!(line.contains(part), "{part:?} is not in {text:?}");
    }
    assert!(!text.contains("left-pad"), "{text}");
    let last = json_of(&program, &world, &["log", "--json", "-n", "1"]).await;
    assert_eq!(
        (&last["event_id"], &last["verdict"]),
        (&serde_json::json!(event.event_id), &serde_json::json!("allow"))
    );

    // A wrong code pairs nothing.
    let other_dir = world.phones.path().join("other-phone");
    let mut command = latch(&program, &world, &["pair", "--json", "--accept-code", "-"]);
    let status = blocking(move || {
        let mut child = command.spawn().expect("latch runs");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let link = next_json(&mut lines)["app_url"].as_str().unwrap().to_owned();
        let (_phone, phone_code) = TestPhone::pair(&link, &other_dir, "Other phone").unwrap();
        assert_eq!(next_json(&mut lines)["code"], phone_code.as_str());
        let wrong = if phone_code == "000000" { "000001" } else { "000000" };
        writeln!(child.stdin.take().unwrap(), "{wrong}").unwrap();
        child.wait().unwrap()
    })
    .await;
    assert!(!status.success());
    assert_eq!(json_of(&program, &world, &["status", "--json"]).await["devices"].as_array().unwrap().len(), 1);

    // Ctrl-C while the command waits for a phone: its connection closes,
    // and the daemon drops the attempt.
    let mut command = latch(&program, &world, &["pair", "--json", "--accept-code", "-"]);
    let slot_id = blocking(move || {
        let mut child = command.spawn().expect("latch runs");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let slot_id = next_json(&mut lines)["slot_id"].as_str().unwrap().to_owned();
        child.kill().unwrap();
        child.wait().unwrap();
        slot_id
    })
    .await;
    world.wait_for_log(&["pair.abandoned", &slot_id]).await;

    // Revoking through the command.
    let device_id = phone.device_id.clone();
    let revoked = json_of(&program, &world, &["devices", "revoke", &device_id, "--json"]).await;
    assert_eq!(revoked["revoked"], device_id.as_str());
    assert_eq!(json_of(&program, &world, &["status", "--json"]).await["devices"], serde_json::json!([]));

    world.stop().await;
}

/// With a mistake in `daemon.toml` the daemon does not start, so the daemon
/// cannot say what is wrong. `latch doctor` asks the `latchd` program, which
/// reads the file and starts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_doctor_asks_latchd_whether_daemon_toml_can_be_used() {
    let program = blocking(latch_program).await;
    let latchd = PathBuf::from(env!("CARGO_BIN_EXE_latchd"));
    assert_eq!(latchd.parent(), program.parent(), "cargo puts both programs in one directory");
    let (home, user_home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let file = home.path().join("daemon.toml");
    let settings_check = |text: Option<&str>| {
        match text {
            Some(text) => std::fs::write(&file, text).unwrap(),
            None => drop(std::fs::remove_file(&file)),
        }
        let mut command = Command::new(&program);
        command.args(["doctor", "--json"]).current_dir(home.path());
        command.env("LATCH_HOME", home.path()).env("HOME", user_home.path()).env("PATH", "").env("NO_COLOR", "1");
        let output = command.output().expect("latch runs");
        let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON object");
        let check = report["checks"].as_array().unwrap().iter().find(|check| check["name"] == "settings").unwrap();
        (check["state"].as_str().unwrap().to_owned(), check["detail"].as_str().unwrap().to_owned())
    };
    let (state, detail) = settings_check(None);
    assert_eq!(state, "ok");
    assert!(detail.ends_with("daemon.toml; the defaults apply"), "{detail}");
    let (state, detail) = settings_check(Some("relay = \"https://relay.example\"\ndecision_record_keep_files = 3\n"));
    assert_eq!(state, "ok", "{detail}");
    assert!(detail.ends_with("daemon.toml is valid"), "{detail}");
    let (state, detail) = settings_check(Some("relay = \"https://relay.example\"\nlog_levl = \"debug\"\n"));
    assert_eq!(state, "fail");
    assert!(detail.contains("unknown field `log_levl`") && detail.contains("latchd does not start"), "{detail}");
    // A value from the file is not repeated.
    let (state, detail) = settings_check(Some("log_level = \"hunter2\"\n"));
    assert_eq!(state, "fail");
    assert!(detail.contains("log_level") && !detail.contains("hunter2"), "{detail}");
    let (state, detail) = settings_check(Some("relay = \"http://relay.example\"\n"));
    assert_eq!(state, "fail", "plain HTTP to another machine is refused: {detail}");

    // The check started nothing and left nothing behind.
    let mut left: Vec<String> = std::fs::read_dir(home.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["daemon.toml"]);
    // The option by itself: 0 for a file that can be used, 1 for one that cannot.
    let check = |text: &str| {
        std::fs::write(&file, text).unwrap();
        let output = Command::new(&latchd).arg("--check-config").arg("--home").arg(home.path()).output().unwrap();
        (output.status.code(), String::from_utf8_lossy(&output.stdout).into_owned())
    };
    assert_eq!(check("").0, Some(0));
    assert_eq!(check("label = \"x\"\n").1, "the settings are valid; the relay is not set\n");
    assert_eq!(check("nonsense = 1\n").0, Some(1));
}
