//! Signals on Linux: logind through `loginctl`, GNOME's idle monitor through
//! `gdbus`, `xprintidle` on X11, and terminal access times.

use crate::parse::{self, Session};
use crate::presence::{SessionKind, Signals};
use crate::run::run;
use crate::source::{Hints, IdleSource, SourceError, SOURCE_BUDGET};
use crate::tty::least_idle_ms;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Where system programs are looked up. The user's `PATH` is not used: an
/// agent may be able to write to a directory in it, and could then put a
/// program there that always says "present" or "away". The last entry is for
/// NixOS.
const SYSTEM_DIRS: &[&str] =
    &["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/run/current-system/sw/bin"];

/// Finds a program in these directories.
fn find(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter().map(|dir| dir.join(name)).find(|path| path.is_file())
}

/// The desktop's variables, read once when the source is made.
#[derive(Debug, Clone, Default)]
struct Environment {
    display: Option<OsString>,
    wayland: bool,
    ssh: bool,
    xauthority: Option<OsString>,
    home: Option<OsString>,
    runtime_dir: Option<OsString>,
    session_bus: Option<OsString>,
}

impl Environment {
    fn read() -> Self {
        let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
        Environment {
            display: var("DISPLAY"),
            wayland: var("WAYLAND_DISPLAY").is_some(),
            ssh: var("SSH_CONNECTION").is_some() || var("SSH_TTY").is_some(),
            xauthority: var("XAUTHORITY"),
            home: var("HOME"),
            runtime_dir: var("XDG_RUNTIME_DIR"),
            session_bus: var("DBUS_SESSION_BUS_ADDRESS"),
        }
    }
}

/// Reads presence signals on Linux.
#[derive(Debug, Clone)]
pub struct LinuxSource {
    uid: u32,
    environment: Environment,
    program_dirs: Vec<PathBuf>,
    /// Exists when systemd runs, which logind needs.
    systemd_marker: PathBuf,
    lid_dir: PathBuf,
    budget: Duration,
}

impl Default for LinuxSource {
    fn default() -> Self {
        LinuxSource::new()
    }
}

impl LinuxSource {
    /// A source for the current user and environment.
    pub fn new() -> Self {
        LinuxSource {
            uid: rustix::process::getuid().as_raw(),
            environment: Environment::read(),
            program_dirs: SYSTEM_DIRS.iter().map(PathBuf::from).collect(),
            systemd_marker: "/run/systemd/system".into(),
            lid_dir: "/proc/acpi/button/lid".into(),
            budget: SOURCE_BUDGET,
        }
    }

    /// The user's sessions, or `None` when logind does not know the user or is
    /// not there.
    fn sessions(&self, deadline: Instant) -> Result<Option<Vec<Session>>, SourceError> {
        if !self.systemd_marker.exists() {
            return Ok(None);
        }
        let Some(loginctl) = find(&self.program_dirs, "loginctl") else { return Ok(None) };
        let uid = self.uid.to_string();
        let user = match run(&loginctl, &["show-user", &uid, "--property=Sessions"], &[], deadline) {
            Ok(text) => text,
            // logind reports an error for a user without a session.
            Err(SourceError::Failed { .. }) => return Ok(None),
            Err(error) => return Err(error),
        };
        let ids = parse::session_ids(&user).ok_or_else(|| SourceError::BadOutput("loginctl".into()))?;
        if ids.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut args = vec!["show-session"];
        args.extend(ids);
        args.extend([
            "--property=Id",
            "--property=Class",
            "--property=Type",
            "--property=State",
            "--property=Remote",
            "--property=Active",
            "--property=TTY",
            "--property=Display",
            "--property=IdleHint",
            "--property=LockedHint",
        ]);
        match run(&loginctl, &args, &[], deadline) {
            Ok(text) => Ok(Some(parse::sessions(&text))),
            // A session can end between the two calls.
            Err(SourceError::Failed { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The exact idle time of a desktop, if a program can tell. A program that
    /// is missing or refuses is no error; one that hangs is.
    fn desktop_idle(&self, x11_display: Option<OsString>, deadline: Instant) -> Result<Option<u64>, SourceError> {
        let env = &self.environment;
        let mut bus: Vec<(&str, OsString)> = Vec::new();
        bus.extend(env.runtime_dir.clone().map(|v| ("XDG_RUNTIME_DIR", v)));
        bus.extend(env.session_bus.clone().map(|v| ("DBUS_SESSION_BUS_ADDRESS", v)));
        if !bus.is_empty() {
            if let Some(gdbus) = find(&self.program_dirs, "gdbus") {
                let args = [
                    "call",
                    "--session",
                    "--dest=org.gnome.Mutter.IdleMonitor",
                    "--object-path=/org/gnome/Mutter/IdleMonitor/Core",
                    "--method=org.gnome.Mutter.IdleMonitor.GetIdletime",
                ];
                match run(&gdbus, &args, &bus, deadline) {
                    Ok(text) => {
                        if let Some(idle) = parse::gdbus_uint64(&text) {
                            return Ok(Some(idle));
                        }
                    }
                    Err(error @ SourceError::Timeout(_)) => return Err(error),
                    Err(_) => {}
                }
            }
        }
        let (Some(display), Some(program)) = (x11_display, find(&self.program_dirs, "xprintidle")) else {
            return Ok(None);
        };
        let mut x11 = vec![("DISPLAY", display)];
        x11.extend(env.xauthority.clone().map(|v| ("XAUTHORITY", v)));
        x11.extend(env.home.clone().map(|v| ("HOME", v)));
        match run(&program, &[], &x11, deadline) {
            Ok(text) => Ok(text.trim().parse().ok()),
            Err(error @ SourceError::Timeout(_)) => Err(error),
            Err(_) => Ok(None),
        }
    }

    fn desktop_signals(&self, session: &Session, deadline: Instant) -> Result<Signals, SourceError> {
        // Under Wayland, X11 only sees input to X11 programs.
        let display = (session.kind == "x11")
            .then(|| session.display.clone().map(OsString::from).or(self.environment.display.clone()))
            .flatten();
        Ok(Signals {
            idle_ms: self.desktop_idle(display, deadline)?,
            idle_hint: session.idle_hint,
            screen_locked: session.locked,
            session_active: session.active,
            lid_closed: self.lid_closed(),
            session: SessionKind::Desktop,
            harness_focused: None,
        })
    }

    /// What the environment of the daemon says, when logind cannot help.
    fn signals_without_logind(&self, deadline: Instant) -> Result<Signals, SourceError> {
        let env = &self.environment;
        // A display inside an SSH session is on another computer.
        if env.ssh {
            return Ok(Signals { session: SessionKind::Ssh, ..Signals::default() });
        }
        if env.wayland || env.display.is_some() {
            let display = env.display.clone().filter(|_| !env.wayland);
            return Ok(Signals {
                idle_ms: self.desktop_idle(display, deadline)?,
                lid_closed: self.lid_closed(),
                session: SessionKind::Desktop,
                ..Signals::default()
            });
        }
        Ok(Signals { session: SessionKind::Headless, ..Signals::default() })
    }

    /// `/proc/acpi/button/lid/LID0/state` holds `state:      open`.
    fn lid_closed(&self) -> Option<bool> {
        let lids = std::fs::read_dir(&self.lid_dir).ok()?;
        let states = lids.flatten().filter_map(|lid| std::fs::read_to_string(lid.path().join("state")).ok());
        states.filter_map(|state| parse::lid_state(&state)).reduce(|a, b| a || b)
    }
}

impl IdleSource for LinuxSource {
    fn name(&self) -> &'static str {
        "linux"
    }

    fn sample(&mut self, hints: &Hints) -> Result<Signals, SourceError> {
        let deadline = Instant::now() + self.budget;
        let sessions = self.sessions(deadline)?.unwrap_or_default();
        let mut terminals = hints.terminals.clone();

        let mut signals = if let Some(desktop) = parse::best_desktop(&sessions) {
            self.desktop_signals(desktop, deadline)?
        } else if sessions.is_empty() {
            self.signals_without_logind(deadline)?
        } else {
            // A console that is not on the screen can still be the last one
            // that was used, so all terminals count.
            terminals.extend(sessions.iter().filter_map(|s| s.tty.as_ref()).map(|tty| Path::new("/dev").join(tty)));
            let ssh = sessions.iter().all(|s| s.remote);
            Signals { session: if ssh { SessionKind::Ssh } else { SessionKind::Terminal }, ..Signals::default() }
        };

        if let Some(idle) = least_idle_ms(&terminals, self.uid) {
            signals.idle_ms = Some(signals.idle_ms.map_or(idle, |other| other.min(idle)));
            if signals.session == SessionKind::Headless {
                signals.session = SessionKind::Terminal;
            }
        }
        Ok(signals)
    }
}

/// The terminal of a process, or of its nearest ancestor that has one, such as
/// `/dev/pts/3`. A harness may start its hooks without a terminal, so pass the
/// process id of the hook and the harness's terminal is found.
pub fn terminal_of(pid: u32) -> Option<PathBuf> {
    let mut pid = pid;
    for _ in 0..16 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (parent, terminal) = parse::proc_stat(&stat)?;
        if let Some(terminal) = terminal {
            return Some(Path::new("/dev").join(terminal));
        }
        if parent <= 1 {
            return None;
        }
        pid = parent;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run::SPAWN;
    use crate::{PresenceConfig, PresenceState, PresenceTracker, Reason, Sampler, SAMPLE_BOUND};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn state(signals: &Signals) -> (PresenceState, Reason) {
        let verdict = PresenceTracker::new(PresenceConfig::default()).update(signals, 1_000_000);
        (verdict.state, verdict.reason)
    }

    /// A source whose programs are the scripts in a directory of its own.
    struct Fake {
        dir: TempDir,
        source: LinuxSource,
    }

    impl Fake {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let source = LinuxSource {
                uid: rustix::process::getuid().as_raw(),
                environment: Environment { runtime_dir: Some("/run/user/test".into()), ..Environment::default() },
                program_dirs: vec![dir.path().into()],
                systemd_marker: dir.path().into(),
                lid_dir: dir.path().join("lid"),
                // Long, so that a busy computer does not fail the tests.
                budget: Duration::from_secs(20),
            };
            Fake { dir, source }
        }

        fn program(self, name: &str, script: &str) -> Self {
            let _guard = SPAWN.write().unwrap();
            let path = self.dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            self
        }

        /// A `loginctl` that knows one session with these properties.
        fn session(self, properties: &str) -> Self {
            let script = format!(
                "case $1 in\nshow-user) echo Sessions=2;;\nshow-session) [ \"$2\" = 2 ] || exit 1\ncat <<'END'\nId=2\nClass=user\nState=active\n{properties}\nEND\n;;\nesac"
            );
            self.program("loginctl", &script)
        }

        fn lid(self, state: &str) -> Self {
            let lid = self.dir.path().join("lid/LID0");
            std::fs::create_dir_all(&lid).unwrap();
            std::fs::write(lid.join("state"), format!("state:      {state}\n")).unwrap();
            self
        }

        fn sample(&mut self) -> Result<Signals, SourceError> {
            self.source.sample(&Hints::default())
        }
    }

    const WAYLAND: &str = "Type=wayland\nTTY=tty2\nRemote=no\nActive=yes\nIdleHint=no\nLockedHint=no";

    #[test]
    fn gnome_gives_the_exact_idle_time() {
        let gdbus = "[ \"$2\" = --session ] && [ \"$XDG_RUNTIME_DIR\" = /run/user/test ] && echo '(uint64 1234,)'";
        let mut fake = Fake::new().session(WAYLAND).program("gdbus", gdbus).lid("open");
        let signals = fake.sample().unwrap();
        assert_eq!(signals, Signals { idle_hint: Some(false), lid_closed: Some(false), ..Signals::desktop(1234) });
        assert_eq!(state(&signals).0, PresenceState::Present);
    }

    #[test]
    fn logind_saying_not_idle_is_not_presence() {
        let mut fake = Fake::new().session(WAYLAND).program("gdbus", "exit 1").program("xprintidle", "echo 5");
        let signals = fake.sample().unwrap();
        assert_eq!(signals.idle_ms, None, "xprintidle is not asked under Wayland");
        assert_eq!(state(&signals), (PresenceState::Unknown, Reason::CannotTell));
        let mut fake = Fake::new().session(&WAYLAND.replace("IdleHint=no", "IdleHint=yes"));
        assert_eq!(state(&fake.sample().unwrap()).0, PresenceState::Idle);
    }

    #[test]
    fn lock_and_user_switch_are_read() {
        let gdbus = "echo '(uint64 10,)'";
        let mut fake = Fake::new().session(&WAYLAND.replace("LockedHint=no", "LockedHint=yes")).program("gdbus", gdbus);
        assert_eq!(state(&fake.sample().unwrap()).0, PresenceState::Locked);
        let mut fake = Fake::new().session(&WAYLAND.replace("Active=yes", "Active=no")).program("gdbus", gdbus);
        assert_eq!(state(&fake.sample().unwrap()), (PresenceState::Away, Reason::SessionInactive));
        let mut fake = Fake::new().session(WAYLAND).lid("closed");
        assert_eq!(state(&fake.sample().unwrap()), (PresenceState::Away, Reason::LidClosed));
    }

    #[test]
    fn x11_uses_xprintidle_with_the_display_of_the_session() {
        let x11 = "Type=x11\nDisplay=:7\nTTY=tty2\nRemote=no\nActive=yes\nIdleHint=no\nLockedHint=no";
        let mut fake = Fake::new().session(x11).program("xprintidle", "[ \"$DISPLAY\" = :7 ] && echo 60000");
        let signals = fake.sample().unwrap();
        assert_eq!(signals.idle_ms, Some(60_000));
        assert_eq!(state(&signals).0, PresenceState::Idle);
    }

    #[test]
    fn ssh_only_and_console_sessions_are_reported_as_such() {
        let mut fake = Fake::new().session("Type=tty\nTTY=pts/999999\nRemote=yes\nActive=yes\nIdleHint=no");
        let signals = fake.sample().unwrap();
        assert_eq!((signals.session, signals.idle_ms), (SessionKind::Ssh, None));
        assert_eq!(state(&signals).0, PresenceState::Unknown);
        let mut fake = Fake::new().session("Type=tty\nTTY=tty999\nRemote=no\nActive=yes\nIdleHint=no");
        assert_eq!(fake.sample().unwrap().session, SessionKind::Terminal);
    }

    #[test]
    fn without_logind_the_environment_decides() {
        let mut fake = Fake::new().program("loginctl", "exit 1").program("xprintidle", "echo 7");
        assert_eq!(state(&fake.sample().unwrap()), (PresenceState::Away, Reason::NoSession));
        fake.source.environment.display = Some(":0".into());
        assert_eq!(fake.sample().unwrap().idle_ms, Some(7));
        fake.source.environment.wayland = true;
        assert_eq!(state(&fake.sample().unwrap()).0, PresenceState::Unknown);
        fake.source.environment.ssh = true;
        assert_eq!(fake.sample().unwrap().session, SessionKind::Ssh);
    }

    #[test]
    fn slow_programs_end_in_an_error_within_the_budget() {
        for name in ["loginctl", "gdbus"] {
            let mut fake = Fake::new().session(WAYLAND).program(name, "sleep 30");
            fake.source.budget = SOURCE_BUDGET;
            let start = Instant::now();
            assert_eq!(fake.sample(), Err(SourceError::Timeout(name.into())));
            assert!(start.elapsed() < SAMPLE_BOUND, "{name}: {:?}", start.elapsed());
        }
    }

    #[test]
    fn nonsense_from_loginctl_is_an_error() {
        let mut fake = Fake::new().program("loginctl", "echo hello");
        assert_eq!(fake.sample(), Err(SourceError::BadOutput("loginctl".into())));
    }

    #[test]
    fn finds_the_terminal_of_a_process_and_of_its_children() {
        use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
        let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&controller).unwrap();
        unlockpt(&controller).unwrap();
        let path = PathBuf::from(ptsname(&controller, Vec::new()).unwrap().into_string().unwrap());
        let terminal = std::fs::File::options().read(true).write(true).open(&path).unwrap();
        // The inner process has left the terminal, as a hook may. The outer
        // shell waits for it, so it is still the inner one's parent.
        let script = "setsid --fork --wait sh -c 'echo $PPID $$; exec sleep 20'; true";
        let guard = SPAWN.read().unwrap();
        let mut child = std::process::Command::new("setsid")
            .args(["--ctty", "sh", "-c", script])
            .stdin(terminal)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(guard);
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
        let inner: u32 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        let found = (terminal_of(child.id()), terminal_of(inner));
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_raw(inner as i32).unwrap(),
            rustix::process::Signal::KILL,
        );
        child.wait().unwrap();
        assert_eq!(found, (Some(path.clone()), Some(path)));
        assert_eq!(terminal_of(1), None);
        assert_eq!(terminal_of(u32::MAX), None);
    }

    /// Runs the real source on the machine the tests run on.
    #[test]
    fn the_real_source_answers_in_time_and_is_not_present_without_a_session() {
        let source = LinuxSource::new();
        let env = source.environment.clone();
        let logind = source.systemd_marker.exists();
        let start = Instant::now();
        let sample = Sampler::new(Box::new(source)).sample(&Hints::default(), 0);
        assert!(start.elapsed() < SAMPLE_BOUND + Duration::from_millis(500), "{:?}", start.elapsed());
        let signals = sample.unwrap_or_default();
        println!("signals here: {signals:?}");
        // In a container or on a build server. Elsewhere any answer is right.
        if !logind && !env.wayland && env.display.is_none() {
            assert!(matches!(signals.session, SessionKind::Headless | SessionKind::Ssh), "{signals:?}");
            assert!(matches!(state(&signals).0, PresenceState::Away | PresenceState::Unknown));
        }
    }
}
