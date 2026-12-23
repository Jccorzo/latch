//! `latchd`: the Latch workstation daemon.
//!
//! ```text
//! latchd [--home <dir>] [--relay <url>] [--foreground] [--headless]
//! latchd --check-config [--home <dir>] [--relay <url>]
//! ```
//!
//! Without `--foreground`, `latchd` starts itself again in the background,
//! waits until that process answers on the socket, and returns.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use latch_daemon::config::{RelayUrl, Settings};
use latch_daemon::Daemon;

const USAGE: &str = "\
latchd: the Latch workstation daemon

Usage: latchd [options]

Options:
  --home <dir>    Use this Latch home directory (default: $LATCH_HOME, or ~/.latch)
  --relay <url>   Use this relay instead of the one in daemon.toml
  --foreground    Stay in the foreground and also log to standard error
  --headless      Nobody is ever at this machine: in away mode `auto`, always
                  ask the phone
  --check-config  Read daemon.toml, say whether latchd would start with it, and
                  exit: 0 when it would, 1 when not. Starts nothing
  --version       Print the version
  --help          Print this text
";

struct Args {
    home: Option<PathBuf>,
    relay: Option<String>,
    foreground: bool,
    headless: bool,
    check_config: bool,
}

enum Parsed {
    Run(Args),
    Print(String),
}

fn parse(args: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut parsed = Args { home: None, relay: None, foreground: false, headless: false, check_config: false };
    let mut args = args;
    while let Some(arg) = args.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name.to_owned(), Some(value.to_owned())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| inline.clone().or_else(|| args.next()).ok_or(format!("{name} needs a value"));
        match name.as_str() {
            "--home" => parsed.home = Some(PathBuf::from(value("--home")?)),
            "--relay" => parsed.relay = Some(value("--relay")?),
            "--foreground" => parsed.foreground = true,
            "--headless" => parsed.headless = true,
            "--check-config" => parsed.check_config = true,
            "--version" | "-V" => return Ok(Parsed::Print(format!("latchd {}\n", env!("CARGO_PKG_VERSION")))),
            "--help" | "-h" => return Ok(Parsed::Print(USAGE.to_owned())),
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(Parsed::Run(parsed))
}

fn settings(args: &Args) -> Result<Settings, String> {
    let home = args.home.clone().unwrap_or_else(latch_client::latch_home);
    // The socket path and the policy files are found from the home
    // directory, so it has to be a full path.
    let home = std::path::absolute(&home).map_err(|e| format!("cannot use {}: {e}", home.display()))?;
    let mut settings = Settings::load(&home).map_err(|e| e.to_string())?;
    if let Some(relay) = &args.relay {
        settings.relay = Some(RelayUrl::parse(relay).map_err(|e| e.to_string())?);
    }
    settings.headless = args.headless;
    settings.log_to_stderr = args.foreground;
    Ok(settings)
}

/// Stops the background process from inheriting this program's input and
/// output. Windows hands down every handle marked as inheritable, whatever
/// the child is given as its own, and a caller that reads our output to its
/// end would then wait for as long as the daemon runs.
#[cfg(windows)]
fn keep_own_output() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
    let (stdin, stdout, stderr) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
    for handle in [stdin.as_raw_handle(), stdout.as_raw_handle(), stderr.as_raw_handle()] {
        // SAFETY: changes one flag of a handle that stays open. A handle that
        // is missing or cannot be changed only makes the call fail. The
        // standard library has no call for this.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    }
}

/// Starts this program again, detached, and waits until it answers.
fn start_in_background(settings: &Settings) -> Result<(), String> {
    let socket = settings.home.join("latchd.sock");
    let greet = || latch_client::Client::connect_and_greet(&socket, "latchd", Duration::from_secs(1));
    if greet().is_ok() {
        return Err(format!("a latchd is already running for {}", settings.home.display()));
    }
    let program = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let mut command = std::process::Command::new(program);
    command
        .args(std::env::args_os().skip(1))
        .arg("--foreground")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        // Its own process group, so that Ctrl-C in this terminal does not
        // reach it.
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        // A console of its own that has no window, so that closing this
        // terminal does not end it, and programs it starts open no window
        // either. A process group of its own, so that Ctrl-C does not reach
        // it.
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        keep_own_output();
    }
    let mut child = command.spawn().map_err(|e| format!("cannot start the background process: {e}"))?;
    let give_up = Instant::now() + Duration::from_secs(10);
    loop {
        if greet().is_ok() {
            return Ok(());
        }
        let log = settings.home.join("logs").join("latchd.log");
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("the background process stopped at once ({status}); see {}", log.display()));
        }
        if Instant::now() > give_up {
            return Err(format!("the background process does not answer; see {}", log.display()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Returns when the process is asked to end: Ctrl-C, on Unix a termination
/// signal, on Windows also Ctrl-Break or the closing of the console window.
async fn end_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_close};
        if let (Ok(mut ctrl_break), Ok(mut ctrl_close)) = (ctrl_break(), ctrl_close()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = ctrl_break.recv() => {}
                _ = ctrl_close.recv() => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn run(settings: Settings) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("latchd")
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    runtime.block_on(async {
        let daemon = Daemon::start(settings).await.map_err(|e| e.to_string())?;
        tokio::select! {
            _ = daemon.stop_requested() => {}
            _ = end_signal() => {}
        }
        daemon.shutdown().await;
        Ok(())
    })
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(Parsed::Run(args)) => args,
        Ok(Parsed::Print(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("latchd: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = settings(&args).and_then(|settings| {
        if args.check_config {
            // Only the reading above: nothing is started or created.
            let relay = settings.relay.as_ref().map(|relay| relay.base_url());
            println!("the settings are valid; the relay is {}", relay.as_deref().unwrap_or("not set"));
            Ok(())
        } else if args.foreground {
            run(settings)
        } else {
            start_in_background(&settings)
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("latchd: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<Parsed, String> {
        parse(list.iter().map(|s| s.to_string()))
    }

    #[test]
    fn flags_are_read_in_both_spellings() {
        let Ok(Parsed::Run(parsed)) = args(&["--home", "/tmp/h", "--relay=http://127.0.0.1:1", "--headless"]) else {
            panic!("not parsed");
        };
        assert_eq!(parsed.home, Some(PathBuf::from("/tmp/h")));
        assert_eq!(parsed.relay.as_deref(), Some("http://127.0.0.1:1"));
        assert!(parsed.headless && !parsed.foreground);
        let Ok(Parsed::Run(parsed)) = args(&["--foreground"]) else { panic!("not parsed") };
        assert!(parsed.foreground && parsed.home.is_none() && parsed.relay.is_none());
    }

    #[test]
    fn mistakes_are_errors_and_help_is_printed() {
        assert!(args(&["--home"]).is_err());
        assert!(args(&["--verbose"]).is_err());
        assert!(args(&["start"]).is_err());
        assert!(matches!(args(&["--help"]), Ok(Parsed::Print(text)) if text.contains("--foreground")));
        assert!(matches!(args(&["--version"]), Ok(Parsed::Print(text)) if text.starts_with("latchd ")));
    }

    #[test]
    fn flags_override_the_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("daemon.toml"), "relay = \"https://relay.example\"\n").unwrap();
        let from_file = settings(&Args {
            home: Some(dir.path().to_owned()),
            relay: None,
            foreground: false,
            headless: false,
            check_config: false,
        });
        assert_eq!(from_file.unwrap().relay.unwrap().signing_host(), "relay.example");
        let overridden = settings(&Args {
            home: Some(dir.path().to_owned()),
            relay: Some("http://localhost:8787".into()),
            foreground: true,
            headless: true,
            check_config: false,
        })
        .unwrap();
        assert_eq!(overridden.relay.unwrap().signing_host(), "localhost:8787");
        assert!(overridden.headless && overridden.log_to_stderr);
        let refused = settings(&Args {
            home: Some(dir.path().to_owned()),
            relay: Some("http://relay.example".into()),
            foreground: false,
            headless: false,
            check_config: false,
        });
        assert!(refused.is_err());
    }
}
