//! Starting the wrapped command and returning its exit code.

use std::ffi::OsString;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use crate::hooklog::HookLog;

/// Exit code of a bridge when the wrapped command could not be started.
pub(crate) const EXIT_NOT_STARTED: i32 = 127;

/// Starts `command` with its standard input and output as pipes, calls
/// `run` with them, and then waits for the command to exit.
///
/// `run` gets the command's output to read and its input to write. It must
/// close that input before it returns, which is what tells the command to
/// finish. The command then has `grace` to exit by itself before it is
/// stopped.
///
/// The command's standard error is passed through untouched. Returns the
/// command's own exit code when it has one, [`EXIT_NOT_STARTED`] when it
/// could not be started, 1 otherwise.
pub(crate) fn run_child<F>(command: &[OsString], log: &HookLog, grace: Duration, run: F) -> i32
where
    F: FnOnce(ChildStdout, ChildStdin),
{
    let Some((program, arguments)) = command.split_first() else {
        log.error("not started: no command was given");
        return EXIT_NOT_STARTED;
    };
    let spawned = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            log.error(&format!("not started: the command could not be run: {error}"));
            return EXIT_NOT_STARTED;
        }
    };
    let (Some(child_in), Some(child_out)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return EXIT_NOT_STARTED;
    };
    run(child_out, child_in);

    // Its input is closed now. Give it time to finish, then stop it.
    let waited = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) if waited.elapsed() < grace => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return 1;
            }
        }
    }
}
