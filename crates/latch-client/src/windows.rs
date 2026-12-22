//! The named pipe, and the access rules that make it and the Latch home
//! private to one user.
//!
//! This module calls Windows directly, because no safe wrapper covers what is
//! needed: a blocking pipe read that ends at a deadline, the current user's
//! identifier, and the access rules of a pipe or directory.
//!
//! The pipe is opened for overlapped I/O. A read or write is started, waited
//! for up to the limit, cancelled when the limit passes, and then always
//! waited for to its end, so Windows never holds a buffer after a call
//! returned. (A pipe opened the plain way cannot time out, and a read that
//! waits would also block writes.)

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED,
    HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::connection::Transport;
use crate::sddl::{self, Access};

/// How long to wait before asking again when every pipe instance is taken.
const BUSY_WAIT: Duration = Duration::from_millis(5);

/// A connected pipe.
pub(crate) struct Pipe {
    file: File,
    /// Signalled when the read or write in progress ends.
    done: OwnedHandle,
}

/// Connects to the pipe named in the file at `path`, and checks that the pipe
/// belongs to this user.
pub(crate) fn connect(path: &Path, limit: Duration) -> std::io::Result<Pipe> {
    let give_up = Instant::now() + limit;
    let file = loop {
        // Read again on each round: a daemon that restarts has a new name.
        let name = crate::pipe_file::read_name(path)?;
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            // Whoever holds the other end may learn who we are, not act as us.
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name);
        match opened {
            Ok(file) => break file,
            // The daemon is between two callers.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                if Instant::now() >= give_up {
                    return Err(ErrorKind::TimedOut.into());
                }
                std::thread::sleep(BUSY_WAIT);
            }
            Err(e) => return Err(e),
        }
    };
    // Another user could have made a pipe with the name of a daemon that has
    // ended. Windows does not let them make this user its owner.
    let rules = SecurityDescriptor::of_pipe(&file)?.to_sddl()?;
    if sddl::owner(&rules) != Some(user_in_sddl()?.as_str()) {
        return Err(Error::new(ErrorKind::PermissionDenied, "the pipe belongs to another user"));
    }
    // SAFETY: no pointers are passed but null ones. Manual reset, not
    // signalled, no name.
    let done = unsafe { CreateEventW(null(), 1, 0, null()) };
    if done.is_null() {
        return Err(Error::last_os_error());
    }
    // SAFETY: the event was just made and nothing else owns it.
    let done = unsafe { OwnedHandle::from_raw_handle(done) };
    Ok(Pipe { file, done })
}

impl Pipe {
    /// Runs one read or write to its end, or cancels it after `limit`.
    ///
    /// `start` must begin exactly one operation on the handle with the
    /// `OVERLAPPED` it is given and return what Windows returned, and the
    /// buffer it passes must live until this function returns.
    fn transfer(&self, limit: Duration, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL) -> std::io::Result<usize> {
        let handle = self.file.as_raw_handle();
        // At least one millisecond, and never the value that means "for ever".
        let millis = limit.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32;
        let mut overlapped = OVERLAPPED { hEvent: self.done.as_raw_handle(), ..Default::default() };
        let overlapped = &raw mut overlapped;
        if start(handle, overlapped) == 0 {
            let error = Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
        }
        let mut moved = 0;
        // SAFETY: both handles are open for as long as `self` lives, and
        // `overlapped` and `moved` are locals. The last call waits until the
        // operation has ended, cancelled or not, so Windows has let go of
        // `overlapped` and of the buffer when this function returns.
        let ok = unsafe {
            if WaitForSingleObject(self.done.as_raw_handle(), millis) != WAIT_OBJECT_0 {
                CancelIoEx(handle, overlapped);
            }
            GetOverlappedResult(handle, overlapped, &mut moved, 1)
        };
        if ok == 0 {
            let error = Error::last_os_error();
            return Err(match error.raw_os_error() {
                Some(code) if code == ERROR_OPERATION_ABORTED as i32 => ErrorKind::TimedOut.into(),
                _ => error,
            });
        }
        Ok(moved as usize)
    }
}

/// A length as Windows takes it. More than that is left for the next call.
fn length(buf: &[u8]) -> u32 {
    u32::try_from(buf.len()).unwrap_or(u32::MAX)
}

impl Transport for Pipe {
    fn read(&mut self, buf: &mut [u8], limit: Duration) -> std::io::Result<usize> {
        // SAFETY: `buf` is valid for `length(buf)` writes until `transfer`
        // returns.
        let read = self.transfer(limit, |handle, overlapped| unsafe {
            ReadFile(handle, buf.as_mut_ptr(), length(buf), null_mut(), overlapped)
        });
        match read {
            // The other end was closed. The other systems call that the end
            // of the stream.
            Err(e)
                if [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED]
                    .map(|c| Some(c as i32))
                    .contains(&e.raw_os_error()) =>
            {
                Ok(0)
            }
            other => other,
        }
    }

    fn write(&mut self, buf: &[u8], limit: Duration) -> std::io::Result<usize> {
        // SAFETY: `buf` is valid for `length(buf)` reads until `transfer`
        // returns.
        self.transfer(limit, |handle, overlapped| unsafe {
            WriteFile(handle, buf.as_ptr(), length(buf), null_mut(), overlapped)
        })
    }
}

/// The owner and access rules of an object, in memory that Windows allocated.
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the memory is owned by this value alone and never changed after it
// was made.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above.
unsafe impl Sync for SecurityDescriptor {}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: every constructor takes the pointer from a function whose
        // result is to be freed with `LocalFree`.
        unsafe { LocalFree(self.0) };
    }
}

impl SecurityDescriptor {
    /// Rules for the daemon's pipe: it belongs to the current user, and
    /// nobody else may open it or add an instance.
    pub fn for_pipe() -> std::io::Result<Self> {
        let user = current_user_sid()?;
        Self::from_sddl(&format!("O:{user}D:P(A;;GA;;;{user})"))
    }

    fn from_sddl(text: &str) -> std::io::Result<Self> {
        let text = wide(text);
        let mut descriptor = null_mut();
        // SAFETY: `text` ends with a zero and `descriptor` is valid for one
        // write. The size is not asked for.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        checked(ok)?;
        Ok(SecurityDescriptor(descriptor))
    }

    fn of_pipe(pipe: &File) -> std::io::Result<Self> {
        let mut descriptor = null_mut();
        // SAFETY: the handle is open, and `descriptor` is valid for one
        // write. The parts are not asked for.
        let code = unsafe {
            GetSecurityInfo(
                pipe.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        checked_code(code)?;
        Ok(SecurityDescriptor(descriptor))
    }

    fn of_path(path: &Path) -> std::io::Result<Self> {
        let path = wide_path(path);
        let mut descriptor = null_mut();
        // SAFETY: `path` ends with a zero, and `descriptor` is valid for one
        // write. The parts are not asked for.
        let code = unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        checked_code(code)?;
        Ok(SecurityDescriptor(descriptor))
    }

    fn to_sddl(&self) -> std::io::Result<String> {
        let mut text = null_mut();
        // SAFETY: the descriptor is valid while `self` lives, and `text` is
        // valid for one write. The length is not asked for.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.0,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            )
        };
        checked(ok)?;
        // SAFETY: on success `text` is a string to be freed with `LocalFree`.
        Ok(unsafe { take_string(text) })
    }

    /// The pointer Windows calls take. Valid while `self` lives.
    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

/// The current user's security identifier, as text (`S-1-5-...`).
pub fn current_user_sid() -> std::io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the process handle is a constant, and `token` is valid for one
    // write.
    checked(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: the token was just opened and nothing else owns it.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // A `TOKEN_USER` followed by the identifier it points to, which is at
    // most 68 bytes long. Made of `u64` so that it is aligned for both.
    let mut buffer = [0u64; 32];
    let mut used = 0;
    // SAFETY: `buffer` is valid for writes of the size given.
    checked(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut used,
        )
    })?;
    let mut text = null_mut();
    // SAFETY: the call above filled `buffer` with a `TOKEN_USER` whose
    // identifier lies in the same buffer, and `text` is valid for one write.
    checked(unsafe {
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW(user.User.Sid, &mut text)
    })?;
    // SAFETY: on success `text` is a string to be freed with `LocalFree`.
    Ok(unsafe { take_string(text) })
}

/// The current user as Windows names it in access rules: the identifier, or
/// for a few accounts a two-letter alias.
fn user_in_sddl() -> std::io::Result<String> {
    let rules = SecurityDescriptor::from_sddl(&format!("O:{}", current_user_sid()?))?.to_sddl()?;
    sddl::owner(&rules).map(str::to_owned).ok_or_else(|| Error::other("the current user has no name in access rules"))
}

/// Who can get at the file or directory at `path`. Changes nothing.
pub fn access(path: &Path) -> std::io::Result<Access> {
    Ok(sddl::access(&SecurityDescriptor::of_path(path)?.to_sddl()?, &user_in_sddl()?))
}

/// Makes a directory and what is in it private to the current user, the
/// system and the administrators, unless it is already. Rules inherited from
/// the parent directory stop applying.
///
/// Fails when the directory belongs to another user, or when it is still
/// open to others afterwards, for example because its file system keeps no
/// access rules.
pub fn make_private(dir: &Path) -> std::io::Result<()> {
    match access(dir)? {
        Access::Private => return Ok(()),
        Access::OtherOwner => return Err(Error::new(ErrorKind::PermissionDenied, "it belongs to another user")),
        Access::OpenTo(_) => {}
    }
    let user = current_user_sid()?;
    set_rules(dir, &format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"))?;
    match access(dir)? {
        Access::Private => Ok(()),
        _ => Err(Error::new(ErrorKind::PermissionDenied, "it cannot be made private to this user")),
    }
}

/// Replaces the access rules of a directory, and what its content inherits.
fn set_rules(dir: &Path, sddl: &str) -> std::io::Result<()> {
    let rules = SecurityDescriptor::from_sddl(sddl)?;
    let (mut present, mut list, mut defaulted) = (0, null_mut(), 0);
    // SAFETY: the descriptor is valid while `rules` lives, and the other
    // pointers are valid for one write each.
    checked(unsafe { GetSecurityDescriptorDacl(rules.as_ptr(), &mut present, &mut list, &mut defaulted) })?;
    let path = wide_path(dir);
    // SAFETY: `path` ends with a zero, and `list` points into `rules`.
    checked_code(unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            list,
            null(),
        )
    })
}

/// For functions that return zero on failure and set the last error.
fn checked(ok: BOOL) -> std::io::Result<()> {
    if ok == 0 {
        Err(Error::last_os_error())
    } else {
        Ok(())
    }
}

/// For functions that return the error.
fn checked_code(code: u32) -> std::io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::from_raw_os_error(code as i32))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// Copies a string that Windows allocated, and frees it.
///
/// # Safety
///
/// `text` must point to UTF-16 text that ends with a zero and is to be freed
/// with `LocalFree`. It must not be used afterwards.
unsafe fn take_string(text: *mut u16) -> String {
    let mut length = 0;
    // SAFETY: the caller promises a zero at the end, so every index read here
    // is inside the text.
    let copy = unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    // SAFETY: the caller promises that this frees it.
    unsafe { LocalFree(text.cast()) };
    copy
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::path::PathBuf;
    use std::sync::mpsc;

    use latch_proto::local::{Operation, Outcome, Request};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    use super::*;
    use crate::{Client, ClientError};

    /// A pipe served from a thread of its own, and the file that names it.
    struct Server {
        dir: tempfile::TempDir,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Server {
        /// Serves one instance with `serve`. No second one is ever made.
        fn start<F: std::future::Future<Output = ()>>(
            security: SecurityDescriptor,
            serve: impl FnOnce(NamedPipeServer) -> F + Send + 'static,
        ) -> std::io::Result<Server> {
            let dir = tempfile::tempdir()?;
            let name = crate::pipe_file::new_name();
            std::fs::write(dir.path().join("latchd.sock"), &name)?;
            let (ready, is_ready) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                runtime.block_on(async {
                    let mut attributes = SECURITY_ATTRIBUTES {
                        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                        lpSecurityDescriptor: security.as_ptr(),
                        bInheritHandle: 0,
                    };
                    let mut options = ServerOptions::new();
                    options.first_pipe_instance(true).max_instances(1);
                    // SAFETY: the pointer is to a valid structure that
                    // outlives the call.
                    let made = unsafe {
                        options.create_with_security_attributes_raw(&name, (&raw mut attributes).cast::<c_void>())
                    };
                    match made {
                        Ok(pipe) => {
                            ready.send(Ok(())).unwrap();
                            pipe.connect().await.unwrap();
                            serve(pipe).await;
                        }
                        Err(e) => ready.send(Err(e)).unwrap(),
                    }
                });
            });
            is_ready.recv().unwrap()?;
            Ok(Server { dir, thread: Some(thread) })
        }

        fn path(&self) -> PathBuf {
            self.dir.path().join("latchd.sock")
        }

        fn join(mut self) {
            self.thread.take().unwrap().join().unwrap();
        }
    }

    fn own() -> SecurityDescriptor {
        SecurityDescriptor::for_pipe().unwrap()
    }

    const LONG: Duration = Duration::from_secs(10);

    #[test]
    fn a_call_gets_its_reply_and_a_large_request_goes_through() {
        let server = Server::start(own(), |pipe| async move {
            let mut pipe = BufReader::new(pipe);
            for _ in 0..2 {
                let mut line = String::new();
                pipe.read_line(&mut line).await.unwrap();
                let request: Request = serde_json::from_str(&line).unwrap();
                let replies = format!(
                    "{{\"id\":\"other\",\"result\":\"ok\"}}\n{{\"id\":\"{}\",\"result\":\"ok\"}}\n",
                    request.id
                );
                pipe.write_all(replies.as_bytes()).await.unwrap();
            }
        })
        .unwrap();
        let mut client = Client::connect(&server.path()).unwrap();
        assert_eq!(client.call(Operation::Status, LONG).unwrap(), Outcome::Ok);
        // Far more than the pipe holds at once.
        let large = Operation::PairStart { referrer: Some("x".repeat(1024 * 1024)) };
        assert_eq!(client.call(large, LONG).unwrap(), Outcome::Ok);
        server.join();
    }

    #[test]
    fn a_silent_daemon_times_out_on_time_and_the_connection_stays_usable() {
        let server = Server::start(own(), |pipe| async move {
            let mut pipe = BufReader::new(pipe);
            let mut line = String::new();
            pipe.read_line(&mut line).await.unwrap();
            // Only now that the first call has given up.
            pipe.read_line(&mut line).await.unwrap();
            pipe.write_all(b"{\"id\":\"1\",\"result\":\"ok\"}\n{\"id\":\"2\",\"result\":\"ok\"}\n").await.unwrap();
        })
        .unwrap();
        let mut client = Client::connect(&server.path()).unwrap();
        let started = Instant::now();
        let result = client.call(Operation::Status, Duration::from_millis(200));
        assert!(matches!(result, Err(ClientError::Timeout)), "{result:?}");
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(190) && took < Duration::from_secs(2), "{took:?}");
        assert_eq!(client.call(Operation::Status, LONG).unwrap(), Outcome::Ok);
        server.join();
    }

    #[test]
    fn a_daemon_that_does_not_read_cannot_hold_a_large_request() {
        let (stop, stopped) = mpsc::channel::<()>();
        let server = Server::start(own(), |pipe| async move {
            stopped.recv().unwrap();
            drop(pipe);
        })
        .unwrap();
        let mut client = Client::connect(&server.path()).unwrap();
        let started = Instant::now();
        let large = Operation::PairStart { referrer: Some("x".repeat(4 * 1024 * 1024)) };
        let result = client.call(large, Duration::from_millis(200));
        assert!(matches!(result, Err(ClientError::Timeout)), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
        stop.send(()).unwrap();
        server.join();
    }

    #[test]
    fn a_daemon_that_goes_away_ends_the_call_at_once() {
        let server = Server::start(own(), |pipe| async move {
            let mut pipe = BufReader::new(pipe);
            pipe.read_line(&mut String::new()).await.unwrap();
        })
        .unwrap();
        let mut client = Client::connect(&server.path()).unwrap();
        let started = Instant::now();
        let result = client.call(Operation::Status, LONG);
        assert!(matches!(&result, Err(ClientError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        server.join();
    }

    #[test]
    fn no_daemon_and_a_file_left_by_a_crash_look_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("latchd.sock");
        let kind = |path: &Path| match Client::connect(path) {
            Err(ClientError::Unreachable { source, .. }) => source.kind(),
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("connected to nothing"),
        };
        assert_eq!(kind(&path), ErrorKind::NotFound);
        std::fs::write(&path, crate::pipe_file::new_name()).unwrap();
        assert_eq!(kind(&path), ErrorKind::NotFound);
    }

    #[test]
    fn a_busy_daemon_is_waited_for_within_the_limit() {
        let (stop, stopped) = mpsc::channel::<()>();
        let server = Server::start(own(), |_pipe| async move { stopped.recv().unwrap() }).unwrap();
        // The only instance is taken.
        let _first = Client::connect(&server.path()).unwrap();
        let started = Instant::now();
        let second = Client::connect_and_greet(&server.path(), "test", Duration::from_millis(200));
        assert!(matches!(second, Err(ClientError::Timeout)));
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(190) && took < Duration::from_secs(2), "{took:?}");
        stop.send(()).unwrap();
        server.join();
    }

    #[test]
    fn the_pipe_is_for_this_user_alone() {
        let server = Server::start(own(), |_pipe| async {}).unwrap();
        let pipe = connect(&server.path(), LONG).unwrap();
        let rules = SecurityDescriptor::of_pipe(&pipe.file).unwrap().to_sddl().unwrap();
        let user = user_in_sddl().unwrap();
        assert_eq!(sddl::owner(&rules), Some(user.as_str()), "{rules}");
        assert_eq!(sddl::access(&rules, &user), Access::Private, "{rules}");
        // One rule, and it is ours: not even the system is let in.
        assert_eq!(rules.matches('(').count(), 1, "{rules}");
        assert!(rules.contains(&format!(";;;{user})")), "{rules}");
        server.join();
    }

    /// Stands in for a pipe that another user made: this one belongs to the
    /// administrators. Making it needs an elevated process, as CI has.
    #[test]
    fn a_pipe_with_another_owner_is_refused() {
        let foreign = SecurityDescriptor::from_sddl("O:BAD:(A;;GA;;;WD)").unwrap();
        let server = match Server::start(foreign, |_pipe| async {}) {
            Ok(server) => server,
            Err(e) => return eprintln!("not checked: this process cannot make such a pipe ({e})"),
        };
        match Client::connect(&server.path()) {
            Err(ClientError::Unreachable { source, .. }) => assert_eq!(source.kind(), ErrorKind::PermissionDenied),
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("connected to a pipe of another owner"),
        }
        server.join();
    }

    #[test]
    fn an_open_directory_and_its_files_are_made_private() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let user = current_user_sid().unwrap();
        assert!(user.starts_with("S-1-5-"), "{user}");
        set_rules(&home, &format!("D:P(A;OICI;FA;;;{user})(A;OICI;FR;;;WD)")).unwrap();
        let file = home.join("identity.json");
        std::fs::write(&file, "secret").unwrap();
        let everyone = Access::OpenTo(vec!["WD".into()]);
        assert_eq!(access(&home).unwrap(), everyone);
        assert_eq!(access(&file).unwrap(), everyone);

        make_private(&home).unwrap();
        assert_eq!(access(&home).unwrap(), Access::Private);
        assert_eq!(access(&file).unwrap(), Access::Private);
        let later = home.join("later.json");
        std::fs::write(&later, "secret").unwrap();
        assert_eq!(access(&later).unwrap(), Access::Private);
        // Still ours to use, and doing it again changes nothing.
        make_private(&home).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"secret");
    }
}
