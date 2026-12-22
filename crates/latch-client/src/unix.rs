//! The Unix domain socket.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::connection::Transport;

/// Connects. The limit is not used: the standard library cannot bound a
/// connect to a Unix socket. It waits only when the daemon has stopped
/// accepting and its queue is full.
pub(crate) fn connect(path: &Path, _limit: Duration) -> std::io::Result<UnixStream> {
    UnixStream::connect(path)
}

// Setting a timeout can fail once the daemon has closed its end (macOS
// answers "invalid argument"). The write or read that follows reports the
// closed socket properly, so the failure is not an error.
impl Transport for UnixStream {
    fn read(&mut self, buf: &mut [u8], limit: Duration) -> std::io::Result<usize> {
        let _ = self.set_read_timeout(Some(limit));
        Read::read(self, buf)
    }

    fn write(&mut self, buf: &[u8], limit: Duration) -> std::io::Result<usize> {
        let _ = self.set_write_timeout(Some(limit));
        Write::write(self, buf)
    }
}
