//! Runs a small system program with a deadline, a bounded output and a
//! minimal environment.

use crate::source::SourceError;
use rustix::process::{kill_process_group, Pid, Signal};
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

/// Most output that is read from a program. More is an error.
const MAX_OUTPUT: u64 = 256 * 1024;

/// A program file cannot be started while it is open for writing, and a child
/// started by another test holds the open file for a moment. Tests that write
/// programs take this for writing, and everything that starts one for reading.
#[cfg(test)]
pub(crate) static SPAWN: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Runs a program and returns its standard output if it succeeds. The child
/// gets only `env`, plus `LC_ALL=C` and a fixed `PATH`.
pub(crate) fn run(
    program: &Path,
    args: &[&str],
    env: &[(&str, OsString)],
    deadline: Instant,
) -> Result<String, SourceError> {
    let name = program.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let failed = |detail: String| SourceError::Failed { program: name.clone(), detail };
    if deadline <= Instant::now() {
        return Err(SourceError::Timeout(name));
    }
    #[cfg(test)]
    let _guard = SPAWN.read().unwrap();
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .envs(env.iter().map(|(key, value)| (key, value)))
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Its own group, so that a timeout also ends what it started.
        .process_group(0)
        .spawn()
        .map_err(|e| failed(e.to_string()))?;

    let mut stdout = child.stdout.take().expect("stdout is piped");
    let (sender, output) = channel();
    let reader = std::thread::Builder::new().name("latch-afk-read".into()).spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout.by_ref().take(MAX_OUTPUT + 1).read_to_end(&mut bytes).map(|_| bytes);
        let _ = sender.send(result);
    });
    if let Err(error) = reader {
        stop(child);
        return Err(failed(error.to_string()));
    }

    let bytes = match output.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(bytes)) if bytes.len() as u64 <= MAX_OUTPUT => bytes,
        Ok(result) => {
            stop(child);
            return Err(failed(result.err().map_or("too much output".into(), |e| e.to_string())));
        }
        Err(_) => {
            stop(child);
            return Err(SourceError::Timeout(name));
        }
    };
    match wait_until(&mut child, deadline) {
        Ok(Some(status)) if status.success() => {}
        Ok(Some(status)) => return Err(failed(status.to_string())),
        Ok(None) => {
            stop(child);
            return Err(SourceError::Timeout(name));
        }
        Err(error) => return Err(failed(error.to_string())),
    }
    String::from_utf8(bytes).map_err(|_| SourceError::BadOutput(name))
}

fn wait_until(child: &mut Child, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Kills the program's group. The child has not been waited for at any call,
/// so its process id cannot belong to another program yet.
fn stop(mut child: Child) {
    if let Some(group) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
        let _ = kill_process_group(group, Signal::KILL);
    }
    let _ = child.kill();
    // A killed process is normally gone at once. One that is stuck in the
    // kernel is waited for on a thread, not here.
    if let Ok(None) = wait_until(&mut child, Instant::now() + Duration::from_millis(50)) {
        let _ = std::thread::Builder::new().name("latch-afk-reap".into()).spawn(move || child.wait());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str, timeout_ms: u64) -> Result<String, SourceError> {
        let env = [("LATCH_TEST", OsString::from("given"))];
        run(Path::new("/bin/sh"), &["-c", script], &env, Instant::now() + Duration::from_millis(timeout_ms))
    }

    #[test]
    fn returns_output_and_passes_only_the_given_environment() {
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert_eq!(sh("echo $LATCH_TEST$CARGO_MANIFEST_DIR$HOME; pwd", 5_000).unwrap(), "given\n/\n");
    }

    #[test]
    fn slow_programs_and_their_children_are_killed() {
        // `$$` names the group; the background child would outlive its parent.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pids");
        let script = format!("sleep 30 & echo $! > {}; sleep 30", file.display());
        let start = Instant::now();
        assert_eq!(sh(&script, 300), Err(SourceError::Timeout("sh".into())));
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());

        let pid: i32 = std::fs::read_to_string(&file).unwrap().trim().parse().unwrap();
        let gone = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            !is_running(pid)
        });
        assert!(gone, "the background child still runs");
    }

    /// False also for a process that is dead but not yet collected.
    fn is_running(pid: i32) -> bool {
        let _guard = SPAWN.read().unwrap();
        let output = Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().unwrap();
        let stat = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        !stat.is_empty() && !stat.starts_with('Z')
    }

    #[test]
    fn a_program_that_closes_its_output_and_goes_on_times_out() {
        let start = Instant::now();
        assert_eq!(sh("exec >&-; sleep 30", 200), Err(SourceError::Timeout("sh".into())));
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn failure_endless_output_and_a_missing_program_are_errors() {
        assert!(matches!(sh("echo x; exit 3", 5_000), Err(SourceError::Failed { .. })));
        let endless =
            sh("while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done", 5_000);
        assert!(matches!(endless, Err(SourceError::Failed { .. } | SourceError::Timeout(_))), "{endless:?}");
        let big = sh("head -c 300000 /dev/zero", 5_000);
        assert!(matches!(&big, Err(SourceError::Failed { detail, .. }) if detail == "too much output"), "{big:?}");
        assert_eq!(sh("printf '\\377'", 5_000), Err(SourceError::BadOutput("sh".into())));
        let missing = run(Path::new("/nonexistent/x"), &[], &[], Instant::now() + Duration::from_secs(1));
        assert!(matches!(missing, Err(SourceError::Failed { .. })));
    }
}
