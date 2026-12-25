//! Opening files whose place somebody else chose.
//!
//! A hook and the daemon look into the project an agent works in: the
//! settings of a harness, `.git`, `.latch.toml`. Whoever wrote the project
//! chose what lies there. It can be a pipe that nobody writes to, a device
//! that never ends, or a link to the hook's own input. [`open_regular`] opens
//! none of them, and never waits.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

/// Opens the regular file at `path` for reading. Links are followed.
/// Everything that is no regular file is an error.
pub fn open_regular(path: &Path) -> io::Result<File> {
    // Opening is enough to make some devices do something, so the path is
    // looked at first.
    is_regular(std::fs::metadata(path)?)?;
    // By now something else can lie there. So the open does not wait for the
    // other end of a pipe, and what counts is the file that was opened.
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32);
    }
    let file = options.open(path)?;
    is_regular(file.metadata()?)?;
    Ok(file)
}

/// Reads the regular file at `path`: at most `limit` bytes and one more, by
/// which the caller sees that it is larger.
pub fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn is_regular(metadata: std::fs::Metadata) -> io::Result<()> {
    if metadata.is_file() {
        Ok(())
    } else {
        Err(io::Error::other("it is not a regular file"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_read_up_to_the_limit_and_one_byte_more() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "12345").unwrap();
        assert_eq!(read_regular(&file, 5).unwrap(), b"12345");
        assert_eq!(read_regular(&file, 3).unwrap(), b"1234");
        assert_eq!(read_regular(&dir.path().join("none"), 3).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(open_regular(dir.path()).is_err(), "a directory");
    }

    /// Something in the project swaps the file for a pipe again and again.
    /// Whatever moment is hit, nothing waits and nothing but a file is read.
    #[cfg(unix)]
    #[test]
    fn a_file_that_is_swapped_for_a_pipe_never_makes_the_reader_wait() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{mpsc, Arc};
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let [path, file, pipe, spare] = ["path", "file", "pipe", "spare"].map(|name| dir.path().join(name));
        std::fs::write(&file, "text").unwrap();
        rustix::fs::mknodat(rustix::fs::CWD, &pipe, rustix::fs::FileType::Fifo, 0o600.into(), 0).unwrap();
        assert!(open_regular(&pipe).is_err());
        std::os::unix::fs::symlink(&file, &path).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
        assert!(open_regular(&link).is_err());

        let stop = Arc::new(AtomicBool::new(false));
        let swap = std::thread::spawn({
            let (stop, path) = (stop.clone(), path.clone());
            move || {
                while !stop.load(Ordering::Relaxed) {
                    for target in [&pipe, &file] {
                        std::os::unix::fs::symlink(target, &spare).unwrap();
                        std::fs::rename(&spare, &path).unwrap();
                    }
                }
            }
        });
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let reads = (0..20_000).filter(|_| match read_regular(&path, 100) {
                Ok(bytes) => {
                    assert_eq!(bytes, b"text");
                    true
                }
                Err(_) => false,
            });
            done.send(reads.count()).unwrap();
        });
        let reads = finished.recv_timeout(Duration::from_secs(60));
        stop.store(true, Ordering::Relaxed);
        swap.join().unwrap();
        assert!(reads.expect("the reader waits for a pipe") > 0);
    }
}
