//! Pseudo-terminals and waiting for file descriptors.
//!
//! This uses `rustix` directly. The alternatives looked at were
//! `portable-pty`, which brings a Windows layer and hides the terminal
//! settings, and `pty-process`, which is a thin layer over the same `rustix`
//! calls but does not leave a choice about standard error. What is needed is
//! two short functions.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use rustix::event::{fd_set_insert, fd_set_num_elements, FdSetElement, FdSetIter, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::process::Pid;
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};

/// A new pseudo-terminal: the side that Latch reads and writes, and the side
/// the program sees as its terminal.
pub fn open() -> io::Result<(OwnedFd, OwnedFd)> {
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
    // `openpt` has no such flag on macOS. No other thread starts a program
    // between the two calls.
    rustix::io::fcntl_setfd(&ours, rustix::io::FdFlags::CLOEXEC)?;
    grantpt(&ours)?;
    unlockpt(&ours)?;
    let name = ptsname(&ours, Vec::new())?;
    let theirs = rustix::fs::open(name, OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC, Mode::empty())?;
    Ok((ours, theirs))
}

/// Starts `command` in a session of its own with `terminal` as its
/// controlling terminal, standard input and output. Standard error is the
/// terminal too, unless `keep_stderr`.
///
/// The process is not reaped when the returned identifier is dropped.
pub fn spawn(mut command: Command, terminal: OwnedFd, keep_stderr: bool) -> io::Result<Pid> {
    command.stdin(Stdio::from(terminal.try_clone()?)).stdout(Stdio::from(terminal.try_clone()?));
    command.stderr(if keep_stderr { Stdio::inherit() } else { Stdio::from(terminal) });
    // SAFETY: the closure runs in the new process between `fork` and `exec`,
    // where only async-signal-safe calls are allowed. It makes two system
    // calls and allocates nothing. The standard library has no safe way to
    // start a session with a controlling terminal.
    unsafe {
        command.pre_exec(|| {
            rustix::process::setsid()?;
            rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?;
            Ok(())
        });
    }
    pid_of(&command.spawn()?)
}

/// The process identifier of a child, for the calls of `rustix`.
pub(crate) fn pid_of(child: &std::process::Child) -> io::Result<Pid> {
    i32::try_from(child.id()).ok().and_then(Pid::from_raw).ok_or_else(|| io::Error::other("no process identifier"))
}

/// Waits until one of `readable` can be read, or `limit` has passed. Returns
/// which can be read, in the same order. End of file counts as readable.
pub(crate) fn wait_readable<const N: usize>(
    readable: [BorrowedFd<'_>; N],
    limit: Option<Duration>,
) -> io::Result<[bool; N]> {
    select(&readable, None, limit).map(|(ready, _)| readable.map(|fd| ready.contains(&fd.as_raw_fd())))
}

/// Whether a small write to `fd` can be done now without waiting.
pub(crate) fn is_writable(fd: BorrowedFd<'_>) -> bool {
    select(&[], Some(fd), Some(Duration::ZERO)).is_ok_and(|(_, writable)| writable)
}

/// `select` and not `poll`, because `poll` on macOS does not support
/// terminals. The wrapper of `rustix` has no limit on descriptor numbers.
fn select(
    readable: &[BorrowedFd<'_>],
    writable: Option<BorrowedFd<'_>>,
    limit: Option<Duration>,
) -> io::Result<(Vec<i32>, bool)> {
    let highest = readable.iter().chain(&writable).map(|fd| fd.as_raw_fd()).max().unwrap_or(-1);
    let count = highest + 1;
    let empty = || vec![FdSetElement::default(); fd_set_num_elements(readable.len() + 1, count)];
    let (mut reading, mut writing) = (empty(), empty());
    readable.iter().for_each(|fd| fd_set_insert(&mut reading, fd.as_raw_fd()));
    writable.iter().for_each(|fd| fd_set_insert(&mut writing, fd.as_raw_fd()));
    let limit = limit.map(|limit| Timespec { tv_sec: limit.as_secs() as _, tv_nsec: limit.subsec_nanos() as _ });
    // SAFETY: every descriptor in the sets is borrowed for the whole call,
    // so it is open, and the sets are sized for the highest one.
    let ready = unsafe { rustix::event::select(count, Some(&mut reading), Some(&mut writing), None, limit.as_ref()) };
    match ready {
        Ok(_) => Ok((FdSetIter::new(&reading).collect(), FdSetIter::new(&writing).next().is_some())),
        // Interrupted: nothing is known to be ready. Callers ask again.
        Err(rustix::io::Errno::INTR) => Ok((Vec::new(), false)),
        Err(e) => Err(e.into()),
    }
}

/// Writes all of `bytes`, also after interruptions.
pub(crate) fn write_all(fd: impl AsFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match rustix::io::write(&fd, bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => bytes = &bytes[written..],
            Err(rustix::io::Errno::INTR) => {}
            // The terminal is in non-blocking mode, which another program
            // that shares it can cause. Wait for room.
            Err(rustix::io::Errno::AGAIN) => {
                select(&[], Some(fd.as_fd()), None)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
