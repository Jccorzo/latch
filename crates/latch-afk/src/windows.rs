//! Signals on Windows, from `GetLastInputInfo` and the session's state.
//!
//! To verify: this module has only been compiled. It has never run on
//! Windows. The mapping from raw values to signals is tested elsewhere.

use crate::parse::{self, WindowsSession};
use crate::presence::Signals;
use crate::source::{Hints, IdleSource, SourceError};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW,
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Reads presence signals on Windows.
#[derive(Debug, Clone, Default)]
pub struct WindowsSource;

impl WindowsSource {
    /// A source for the session this process runs in.
    pub fn new() -> Self {
        WindowsSource
    }
}

impl IdleSource for WindowsSource {
    fn name(&self) -> &'static str {
        "windows"
    }

    fn sample(&mut self, _hints: &Hints) -> Result<Signals, SourceError> {
        let session_id = session_id();
        if session_id == Some(0) {
            // Services have no desktop, and no input to ask about.
            return Ok(parse::windows_signals(session_id, None, None));
        }
        Ok(parse::windows_signals(session_id, Some(ticks_since_input()?), session_state()))
    }
}

// The standard library has none of these calls, so they need unsafe code.

fn session_id() -> Option<u32> {
    let mut id = 0;
    // SAFETY: `id` is valid for one write during the call.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut id) };
    (ok != 0).then_some(id)
}

/// The tick count now and at the last input in this session.
fn ticks_since_input() -> Result<(u32, u32), SourceError> {
    let mut info = LASTINPUTINFO { cbSize: size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
    // SAFETY: `info` is valid for writes and `cbSize` holds its size.
    if unsafe { GetLastInputInfo(&mut info) } == 0 {
        let detail = std::io::Error::last_os_error().to_string();
        return Err(SourceError::Failed { program: "GetLastInputInfo".into(), detail });
    }
    // SAFETY: the call has no arguments and cannot fail.
    Ok((unsafe { GetTickCount() }, info.dwTime))
}

fn session_state() -> Option<WindowsSession> {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes = 0;
    // SAFETY: both pointers are valid for one write during the call.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 || buffer.is_null() {
        return None;
    }
    let mut session = None;
    if bytes as usize >= size_of::<WTSINFOEXW>() {
        // SAFETY: Windows returned at least one whole structure. It holds only
        // integers, so every value is valid; the read allows any alignment.
        let info = unsafe { buffer.cast::<WTSINFOEXW>().read_unaligned() };
        if info.Level == 1 {
            // SAFETY: level 1 means that this member of the union is in use.
            let data = unsafe { info.Data.WTSInfoExLevel1 };
            session = Some(WindowsSession { connect_state: data.SessionState, flags: data.SessionFlags as u32 });
        }
    }
    // SAFETY: Windows allocated the buffer, and it is not used after this.
    unsafe { WTSFreeMemory(buffer.cast()) };
    session
}
