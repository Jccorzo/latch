//! The named pipe the daemon listens on, on Windows. It offers what
//! `server.rs` uses of a Unix socket; how requests are read and answered is
//! shared.
//!
//! A pipe has one name and several instances, each good for one caller. The
//! listener always holds one instance that waits for the next caller, and
//! makes a new one before it hands a connected one over, so the name never
//! goes away while the daemon runs.
//!
//! The access rules on the pipe let in only the user the daemon runs as, so
//! there is no second check on each connection as there is on Unix. See the
//! documentation of `latch-client` for the whole picture.
//!
//! A pipe cannot be closed in one direction. A caller that stops sending is
//! gone, and its requests are cancelled.

use std::ffi::c_void;
use std::path::Path;

use latch_client::windows::SecurityDescriptor;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::ERROR_NO_DATA;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

pub(crate) type Stream = NamedPipeServer;
pub(crate) type WriteHalf = tokio::io::WriteHalf<NamedPipeServer>;

/// Accepts callers on the daemon's pipe.
pub(crate) struct Listener {
    name: String,
    security: SecurityDescriptor,
    /// The instance that waits for the next caller.
    waiting: NamedPipeServer,
}

/// Creates the pipe under a new random name, and writes the name to the file
/// at `path`, where clients look for it. The file is written last, so a
/// client that finds it finds the pipe too. A file left by an earlier daemon
/// is replaced: the caller holds the home directory's lock.
pub(crate) fn bind(path: &Path) -> std::io::Result<Listener> {
    let name = latch_client::pipe_file::new_name();
    let security = SecurityDescriptor::for_pipe()?;
    // The first instance: fails when anybody already has a pipe with this
    // name.
    let waiting = instance(&name, &security, true)?;
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    std::fs::write(&temp, &name)?;
    crate::store::rename(Path::new(&temp), path)?;
    Ok(Listener { name, security, waiting })
}

fn instance(name: &str, security: &SecurityDescriptor, first: bool) -> std::io::Result<NamedPipeServer> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.as_ptr(),
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first).reject_remote_clients(true);
    // SAFETY: the pointer is to a valid `SECURITY_ATTRIBUTES`, and the
    // descriptor it names outlives the call. There is no safe way to give a
    // pipe its access rules.
    unsafe { options.create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>()) }
}

impl Listener {
    /// Waits for the next caller. Dropping the future loses no caller.
    pub(crate) async fn accept(&mut self) -> std::io::Result<(Stream, ())> {
        loop {
            let connected = self.waiting.connect().await;
            // When this fails after a caller connected, the caller stays with
            // `waiting` and the next call returns it.
            let next = instance(&self.name, &self.security, false)?;
            let used = std::mem::replace(&mut self.waiting, next);
            match connected {
                Ok(()) => return Ok((used, ())),
                // The caller came and went before we looked.
                Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

pub(crate) fn split(stream: Stream) -> (tokio::io::ReadHalf<Stream>, WriteHalf) {
    tokio::io::split(stream)
}
