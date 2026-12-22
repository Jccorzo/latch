//! Reads the answers of the operating systems, and durations from the command
//! line. Compiled on every system, so that every parser is tested on every
//! system.
#![cfg_attr(not(test), allow(dead_code))]

use crate::presence::{SessionKind, Signals};
use std::time::Duration;

/// Why a duration could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cannot read the duration {0:?}; write it like 90s, 30m, 2h, 1h30m or 1d, up to 365 days")]
pub struct DurationError(String);

/// Reads the duration of `latch away on 2h`: whole numbers with the units `d`,
/// `h`, `m` and `s`, from large to small, each at most once. A number without
/// a unit and a duration of zero are errors.
pub fn parse_duration(text: &str) -> Result<Duration, DurationError> {
    let error = || DurationError(text.chars().take(40).collect());
    let mut rest = text.trim();
    let mut units = [('d', 86_400u64), ('h', 3_600), ('m', 60), ('s', 1)].iter();
    let mut seconds = 0u64;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let number: u64 = rest[..digits].parse().map_err(|_| error())?;
        let unit = rest[digits..].chars().next().ok_or_else(error)?;
        let (_, factor) = units.find(|(name, _)| *name == unit).ok_or_else(error)?;
        seconds = number.checked_mul(*factor).and_then(|part| seconds.checked_add(part)).ok_or_else(error)?;
        rest = &rest[digits + unit.len_utf8()..];
    }
    if seconds == 0 || seconds > 365 * 86_400 {
        return Err(error());
    }
    Ok(Duration::from_secs(seconds))
}

/// One session, from `loginctl show-session`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Session {
    /// `x11`, `wayland`, `mir`, `tty` or `unspecified`.
    pub kind: String,
    pub remote: bool,
    pub active: Option<bool>,
    /// Without `/dev/`, such as `pts/0`.
    pub tty: Option<String>,
    pub display: Option<String>,
    pub idle_hint: Option<bool>,
    pub locked: Option<bool>,
}

/// The ids in the `Sessions=` line of `loginctl show-user`. `None` if there is
/// no such line. An id that could be read as an option is left out.
pub(crate) fn session_ids(text: &str) -> Option<Vec<&str>> {
    let ids = text.lines().find_map(|line| line.strip_prefix("Sessions="))?;
    Some(ids.split_whitespace().filter(|id| id.bytes().all(|b| b.is_ascii_alphanumeric())).collect())
}

/// The sessions of people in the output of `loginctl show-session`: blocks of
/// `Key=value` lines with an empty line between them. Sessions of login
/// screens and services, and those that are ending, are left out.
pub(crate) fn sessions(text: &str) -> Vec<Session> {
    text.split("\n\n")
        .filter_map(|block| {
            let get = |key: &str| {
                block.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).filter(|value| !value.is_empty())
            };
            let yes_no = |key: &str| match get(key) {
                Some("yes") => Some(true),
                Some("no") => Some(false),
                _ => None,
            };
            if !get("Class")?.starts_with("user") || get("State") == Some("closing") {
                return None;
            }
            Some(Session {
                kind: get("Type").unwrap_or_default().to_owned(),
                remote: yes_no("Remote") == Some(true),
                active: yes_no("Active"),
                tty: get("TTY").map(str::to_owned),
                display: get("Display").map(str::to_owned),
                idle_hint: yes_no("IdleHint"),
                locked: yes_no("LockedHint"),
            })
        })
        .collect()
}

/// The desktop session to watch: an active one if there is one.
pub(crate) fn best_desktop(sessions: &[Session]) -> Option<&Session> {
    let desktops = || sessions.iter().filter(|s| matches!(s.kind.as_str(), "x11" | "wayland" | "mir"));
    desktops().find(|s| s.active == Some(true)).or_else(|| desktops().next())
}

/// The number in `(uint64 1234,)`, as `gdbus call` prints it.
pub(crate) fn gdbus_uint64(text: &str) -> Option<u64> {
    text.trim().strip_prefix("(uint64 ")?.strip_suffix(",)")?.parse().ok()
}

/// Whether `state:      closed` is closed.
pub(crate) fn lid_state(text: &str) -> Option<bool> {
    match text.trim().strip_prefix("state:")?.trim() {
        "closed" => Some(true),
        "open" => Some(false),
        _ => None,
    }
}

/// The parent and the terminal in `/proc/<pid>/stat`. The name in parentheses
/// can hold any character, so reading starts after the last `)`.
pub(crate) fn proc_stat(text: &str) -> Option<(u32, Option<String>)> {
    let mut fields = text.rsplit_once(')')?.1.split_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let device: i32 = fields.nth(2)?.parse().ok()?;
    let device = device as u32;
    let major = (device >> 8) & 0xfff;
    let minor = (device & 0xff) | ((device >> 12) & 0xfff00);
    let terminal = match (major, minor) {
        (136..=143, _) => Some(format!("pts/{}", (major - 136) * 256 + minor)),
        (4, 1..=63) => Some(format!("tty{minor}")),
        (4, 64..) => Some(format!("ttyS{}", minor - 64)),
        _ => None,
    };
    Some((parent, terminal))
}

/// The value of `"key" = value` in the text output of `ioreg`, where nested
/// entries are written `"key"=value`.
fn ioreg_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let quoted = format!("\"{key}\"");
    text.match_indices(&quoted).find_map(|(at, _)| {
        let rest = text[at + quoted.len()..].trim_start_matches(' ').strip_prefix('=')?;
        let rest = rest.trim_start_matches(' ');
        Some(&rest[..rest.find([',', '}', ')', '\n']).unwrap_or(rest.len())])
    })
}

pub(crate) fn ioreg_bool(text: &str, key: &str) -> Option<bool> {
    match ioreg_value(text, key)?.trim() {
        "Yes" => Some(true),
        "No" => Some(false),
        _ => None,
    }
}

/// `HIDIdleTime` of `IOHIDSystem`, which is in nanoseconds.
pub(crate) fn mac_hid_idle_ms(text: &str) -> Option<u64> {
    ioreg_value(text, "HIDIdleTime")?.trim().parse::<u64>().ok().map(|ns| ns / 1_000_000)
}

/// Lock and session state from the root entry of `ioreg`, for this user.
///
/// To verify: `CGSSessionScreenIsLocked` is documented by its users only, as a
/// key that is there while the screen is locked and missing otherwise.
pub(crate) fn mac_console(text: &str, uid: u32) -> Signals {
    let Some(users) = text.lines().find(|line| line.contains("\"IOConsoleUsers\"")) else {
        return Signals::default();
    };
    let uid = uid.to_string();
    let Some(mine) = users.split('{').find(|user| ioreg_value(user, "kCGSSessionUserIDKey") == Some(uid.as_str()))
    else {
        // This user has no desktop session, for example over SSH.
        return Signals { session: SessionKind::Headless, ..Signals::default() };
    };
    Signals {
        screen_locked: Some(ioreg_bool(mine, "CGSSessionScreenIsLocked").unwrap_or(false)),
        session_active: ioreg_bool(mine, "kCGSSessionOnConsoleKey"),
        session: SessionKind::Desktop,
        ..Signals::default()
    }
}

/// `SessionState` and `SessionFlags` of `WTSINFOEX_LEVEL1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowsSession {
    pub connect_state: i32,
    pub flags: u32,
}

/// Maps raw Windows values to signals. `ticks` are the tick count now and at
/// the last input; the count starts again at 0 every 49.7 days.
pub(crate) fn windows_signals(
    session_id: Option<u32>,
    ticks: Option<(u32, u32)>,
    session: Option<WindowsSession>,
) -> Signals {
    // Session 0 holds the services and has no desktop.
    if session_id == Some(0) {
        return Signals { session: SessionKind::Headless, ..Signals::default() };
    }
    Signals {
        idle_ms: ticks.map(|(now, last)| u64::from(now.wrapping_sub(last))),
        // WTS_SESSIONSTATE_LOCK is 0 and WTS_SESSIONSTATE_UNLOCK is 1. (On
        // Windows 7 they were swapped; Latch does not support it.)
        screen_locked: session.and_then(|s| match s.flags {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        }),
        // WTSActive is 0.
        session_active: session.map(|s| s.connect_state == 0),
        session: SessionKind::Desktop,
        ..Signals::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        for (text, seconds) in
            [("90s", 90), ("30m", 1_800), ("2h", 7_200), ("1h30m", 5_400), (" 1d ", 86_400), ("1d2h3m4s", 93_784)]
        {
            assert_eq!(parse_duration(text), Ok(Duration::from_secs(seconds)), "{text}");
        }
        for text in [
            "",
            "2",
            "h",
            "0h",
            "-1h",
            "1.5h",
            "30m1h",
            "1h1h",
            "2 h",
            "2H",
            "2h5",
            "366d",
            "99999999999999999999h",
            "1é",
        ] {
            assert!(parse_duration(text).is_err(), "{text}");
        }
    }

    /// Printed by loginctl of systemd 255. The values came from a stand-in for
    /// logind on a private bus, not from a real desktop.
    const LOGINCTL: &str = "Id=5\nDisplay=\nState=active\nClass=user\nType=tty\nTTY=pts/0\nRemote=yes\nActive=yes\nIdleHint=no\nLockedHint=no\nIdleSinceHint=1797926664866213\n\nId=2\nDisplay=:0\nState=active\nClass=user\nType=wayland\nTTY=tty2\nRemote=no\nActive=yes\nIdleHint=yes\nLockedHint=yes\nIdleSinceHint=1797926664866213\n";

    #[test]
    fn loginctl_sessions() {
        assert_eq!(session_ids("Sessions=5 2\nDisplay=2\n"), Some(vec!["5", "2"]));
        assert_eq!(session_ids("Sessions=\n"), Some(vec![]));
        assert_eq!(session_ids("Sessions=c1 --host=x\n"), Some(vec!["c1"]));
        assert_eq!(session_ids(""), None);

        let all = sessions(LOGINCTL);
        assert_eq!(all.len(), 2);
        assert!(all[0].remote);
        assert_eq!(all[0].tty.as_deref(), Some("pts/0"));
        assert_eq!(all[0].display, None);
        let desktop = best_desktop(&all).unwrap();
        assert_eq!((desktop.idle_hint, desktop.locked, desktop.active), (Some(true), Some(true), Some(true)));
        assert_eq!(desktop.display.as_deref(), Some(":0"));
    }

    #[test]
    fn login_screens_and_ending_sessions_are_not_people() {
        assert_eq!(sessions(&LOGINCTL.replace("Class=user", "Class=greeter")), []);
        assert_eq!(sessions(&LOGINCTL.replace("State=active", "State=closing")), []);
        assert_eq!(sessions("nonsense\n\n\n"), []);
    }

    #[test]
    fn an_active_desktop_is_preferred() {
        let desktop = |active| Session { kind: "x11".into(), active: Some(active), ..Session::default() };
        let all = [desktop(false), desktop(true)];
        assert_eq!(best_desktop(&all), Some(&all[1]));
        assert_eq!(best_desktop(&all[..1]), Some(&all[0]));
        assert_eq!(best_desktop(&[Session { kind: "tty".into(), ..Session::default() }]), None);
    }

    #[test]
    fn small_linux_formats() {
        assert_eq!(gdbus_uint64("(uint64 1234,)\n"), Some(1234));
        for bad in ["", "(uint64 ,)", "(uint32 5,)", "1234", "(uint64 -1,)"] {
            assert_eq!(gdbus_uint64(bad), None, "{bad}");
        }
        // Shape from documentation.
        assert_eq!(lid_state("state:      open\n"), Some(false));
        assert_eq!(lid_state("state:      closed\n"), Some(true));
        assert_eq!(lid_state("state:      unsupported\n"), None);
    }

    #[test]
    fn proc_stat_terminals() {
        let stat = |device: &str| format!("42 (a) b (c) S 7 42 42 {device} 42 4194304 1 2");
        for (device, terminal) in [
            ("34816", Some("pts/0")),
            ("34827", Some("pts/11")),
            ("1083436", Some("pts/300")),
            ("1026", Some("tty2")),
            ("1088", Some("ttyS0")),
            ("0", None),
        ] {
            assert_eq!(proc_stat(&stat(device)), Some((7, terminal.map(str::to_owned))), "{device}");
        }
        assert_eq!(proc_stat("42 (cut"), None);
        assert_eq!(proc_stat("42 (cut) S"), None);
    }

    /// Shape from documentation, not captured on a Mac.
    const IOHID: &str = r#"+-o IOHIDSystem  <class IOHIDSystem, id 0x100000456, registered, matched, active, busy 0 (0 ms), retain 26>
    {
      "IOClass" = "IOHIDSystem"
      "HIDParameters" = {"HIDClickTime"=500000000,"HIDIdleTimeDelta"=7}
      "HIDIdleTime" = 61234567890
      "HIDPowerOnDelayNS" = 500000000
    }
"#;

    /// Shape from documentation, not captured on a Mac.
    const IOROOT: &str = r#"+-o Root  <class IORegistryEntry, id 0x100000100, retain 11>
    {
      "IOConsoleLocked" = No
      "IOConsoleUsers" = ({"kCGSSessionOnConsoleKey"=Yes,"kSCSecuritySessionID"=100007,"kCGSSessionSystemSafeBoot"=No,"kCGSSessionLoginDoneKey"=Yes,"kCGSSessionIDKey"=257,"kCGSSessionUserNameKey"="one","kCGSSessionGroupIDKey"=20,"kCGSSessionUserIDKey"=501},{"kCGSSessionOnConsoleKey"=No,"CGSSessionScreenIsLocked"=Yes,"kCGSSessionUserNameKey"="two","kCGSSessionUserIDKey"=5011})
      "IORegistryPlanes" = {"IOService"="IOService"}
    }
"#;

    #[test]
    fn mac_idle_time() {
        assert_eq!(mac_hid_idle_ms(IOHID), Some(61_234));
        assert_eq!(mac_hid_idle_ms("\"HIDIdleTime\" = <0011>"), None);
        assert_eq!(mac_hid_idle_ms(""), None);
        assert_eq!(ioreg_bool("  \"AppleClamshellState\" = Yes\n", "AppleClamshellState"), Some(true));
        assert_eq!(ioreg_bool("", "AppleClamshellState"), None);
    }

    #[test]
    fn mac_sessions_belong_to_the_right_user() {
        let one = mac_console(IOROOT, 501);
        assert_eq!((one.screen_locked, one.session_active), (Some(false), Some(true)));
        let two = mac_console(IOROOT, 5011);
        assert_eq!((two.screen_locked, two.session_active), (Some(true), Some(false)));
        assert_eq!(two.session, SessionKind::Desktop);
        assert_eq!(mac_console(IOROOT, 50).session, SessionKind::Headless);
        assert_eq!(mac_console("", 501), Signals::default());
    }

    #[test]
    fn windows_values() {
        let state = |connect_state, flags| Some(WindowsSession { connect_state, flags });
        assert_eq!(windows_signals(Some(1), Some((5_000, 2_000)), state(0, 1)), Signals::desktop(3_000));
        // The tick count started again between the last input and now.
        assert_eq!(windows_signals(Some(1), Some((500, u32::MAX - 499)), None).idle_ms, Some(1_000));
        assert_eq!(windows_signals(Some(1), Some((1, 0)), state(0, 0)).screen_locked, Some(true));
        assert_eq!(windows_signals(Some(1), Some((1, 0)), state(0, u32::MAX)).screen_locked, None);
        assert_eq!(windows_signals(Some(1), Some((1, 0)), state(4, 1)).session_active, Some(false));
        assert_eq!(windows_signals(Some(0), None, None).session, SessionKind::Headless);
    }
}
