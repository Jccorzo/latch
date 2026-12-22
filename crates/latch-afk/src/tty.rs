//! Idle time of a terminal, from its access time.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Most terminals that are looked at in one sample.
const MAX_TERMINALS: usize = 64;

/// The idle time of the most recently used of these terminals. A path that is
/// not a terminal device under `/dev` owned by this user is skipped.
pub(crate) fn least_idle_ms<'a>(terminals: impl IntoIterator<Item = &'a PathBuf>, uid: u32) -> Option<u64> {
    terminals.into_iter().take(MAX_TERMINALS).filter_map(|path| idle_ms(path, uid)).min()
}

fn idle_ms(path: &Path, uid: u32) -> Option<u64> {
    let plain = path.components().all(|part| !matches!(part, std::path::Component::ParentDir));
    if !path.starts_with("/dev") || !plain {
        return None;
    }
    let metadata = std::fs::metadata(path).ok()?;
    // `/dev/tty` belongs to root, and `/dev/null` and the like to nobody.
    if !metadata.file_type().is_char_device() || metadata.uid() != uid || !is_terminal_name(path) {
        return None;
    }
    // A time in the future says nothing, so it is unknown and not zero.
    let idle = SystemTime::now().duration_since(metadata.accessed().ok()?).ok()?;
    u64::try_from(idle.as_millis()).ok()
}

/// `/dev/pts/3`, `/dev/tty2`, `/dev/ttyS0` or `/dev/ttys003`, but not
/// `/dev/tty`, which means a different terminal for each process.
fn is_terminal_name(path: &Path) -> bool {
    let name = path.strip_prefix("/dev").ok().and_then(Path::to_str).unwrap_or_default();
    let number = |rest: &str| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric());
    name.strip_prefix("pts/").is_some_and(|n| number(n) && n != "ptmx") || name.strip_prefix("tty").is_some_and(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_numbered_terminals_have_an_idle_time() {
        for name in ["/dev/pts/0", "/dev/pts/12", "/dev/tty2", "/dev/ttyS0", "/dev/ttys003"] {
            assert!(is_terminal_name(Path::new(name)), "{name}");
        }
        for name in ["/dev/tty", "/dev/null", "/dev/pts/ptmx", "/dev/pts/", "/tmp/tty1"] {
            assert!(!is_terminal_name(Path::new(name)), "{name}");
        }
        let uid = rustix::process::getuid().as_raw();
        for name in ["/dev/null", "/dev/tty", "/dev/pts/../null", "/etc/passwd", "/dev/pts/999999", "pts/0"] {
            assert_eq!(idle_ms(Path::new(name), uid), None, "{name}");
        }
    }
}

/// These run on Linux only: other systems have not been checked.
#[cfg(all(test, target_os = "linux"))]
mod pty_tests {
    use super::*;
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    use std::fs::{File, FileTimes};
    use std::io::{Read, Write};
    use std::time::Duration;

    #[test]
    fn reading_input_from_a_real_terminal_resets_its_idle_time() {
        let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&controller).unwrap();
        unlockpt(&controller).unwrap();
        let path = PathBuf::from(ptsname(&controller, Vec::new()).unwrap().into_string().unwrap());
        let mut controller = File::from(controller);
        let mut terminal = File::options().read(true).write(true).open(&path).unwrap();
        let uid = rustix::process::getuid().as_raw();

        let hour_ago = SystemTime::now() - Duration::from_secs(3600);
        terminal.set_times(FileTimes::new().set_accessed(hour_ago)).unwrap();
        let idle = idle_ms(&path, uid).unwrap();
        assert!((3_600_000..3_700_000).contains(&idle), "{idle}");
        assert_eq!(idle_ms(&path, uid + 1), None, "another user's terminal");

        // Output by a program is not input.
        terminal.write_all(b"output\r\n").unwrap();
        assert!(idle_ms(&path, uid).unwrap() >= 3_600_000);

        controller.write_all(b"typed\n").unwrap();
        let mut line = [0; 16];
        assert!(terminal.read(&mut line).unwrap() > 0);
        let idle = idle_ms(&path, uid).unwrap();
        assert!(idle < 10_000, "{idle}");
        let missing = PathBuf::from("/dev/pts/999999");
        assert!(least_idle_ms([&missing, &path], uid).unwrap() < 10_000);
    }
}
