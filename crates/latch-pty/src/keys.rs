//! Telling the user's typing apart from what the terminal sends by itself,
//! and making text safe to type.

/// Longest message that is typed. The limit of a terminal in line mode is
/// 1024 bytes on macOS and 4096 on Linux.
pub const MAX_MESSAGE: usize = 1000;

/// Whether input holds anything the user typed.
///
/// A terminal answers questions of the program (where is the cursor, what
/// are you) and reports gaining and losing focus on the same channel as the
/// keyboard. Only input made of nothing but such reports is not typing.
/// Whatever is unclear, such as half a report or a mouse event, is typing:
/// then no answer is typed for the user, which is the safe side.
pub fn is_typing(input: &[u8]) -> bool {
    let mut rest = input;
    while !rest.is_empty() {
        match report_length(rest) {
            Some(length) => rest = &rest[length..],
            None => return true,
        }
    }
    false
}

/// Length of the report at the start of `input`.
fn report_length(input: &[u8]) -> Option<usize> {
    match input.strip_prefix(b"\x1b")? {
        [b'[', b'I' | b'O', ..] => Some(3),
        [b'[', body @ ..] => {
            let end = body.iter().position(|b| (b'@'..=b'~').contains(b))?;
            let (parameters, last) = (&body[..end], body[end]);
            let own = match (parameters.first(), last) {
                // What are you; which keyboard mode; which mode is set.
                (Some(b'?' | b'>' | b'='), b'c' | b'u' | b'y' | b'n') => true,
                // The cursor's place: `row;column R`. Shift-F3 and its
                // relatives look like row 1, column 2 to 16.
                (_, b'R') => {
                    let mut numbers =
                        parameters.split(|b| *b == b';').map(|n| std::str::from_utf8(n).ok()?.parse().ok());
                    match (numbers.next().flatten(), numbers.next().flatten(), numbers.next()) {
                        (Some(row), Some(column), None) => row != 1u32 || !(2..=16u32).contains(&column),
                        _ => false,
                    }
                }
                _ => false,
            };
            own.then_some(2 + end + 1)
        }
        // A colour or another setting: ESC ] ... BEL, ESC P ... ESC \.
        [b']' | b'P', body @ ..] => {
            let bell = body.iter().position(|b| *b == 7).map(|at| at + 1);
            let end = body.windows(2).position(|w| w == b"\x1b\\").map(|at| at + 2);
            bell.into_iter().chain(end).min().map(|length| 2 + length)
        }
        _ => None,
    }
}

/// Whether input sends a line off.
pub fn has_enter(input: &[u8]) -> bool {
    input.iter().any(|b| matches!(b, b'\r' | b'\n'))
}

/// A message as one line that cannot do anything but be text: no control
/// characters, so no Enter, no escape sequence and no Ctrl key. `None` when
/// nothing is left, when it is too long, or when it starts with `/`, `!` or
/// `@`, which many agents read as a command, a shell command or a file.
pub fn safe_message(text: &str) -> Option<String> {
    let line = text.split(|c: char| c.is_control() || c.is_whitespace()).filter(|w| !w.is_empty()).collect::<Vec<_>>();
    let line = line.join(" ");
    let usable = !line.is_empty() && line.len() <= MAX_MESSAGE && !line.starts_with(['/', '!', '@']);
    usable.then_some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_of_the_terminal_are_not_typing() {
        for report in [
            "\x1b[I",
            "\x1b[O",
            "\x1b[24;80R",
            "\x1b[1;1R",
            "\x1b[?62;22c",
            "\x1b[>0;276;0c",
            "\x1b[?0u",
            "\x1b[?2026;2$y",
            "\x1b]11;rgb:0000/0000/0000\x07",
            "\x1b]11;rgb:0000/0000/0000\x1b\\\x1b[I",
            "",
        ] {
            assert!(!is_typing(report.as_bytes()), "{report:?}");
        }
        for typed in [
            "y",
            "\r",
            "\x1b",
            "\x1b[A",
            "\x1bOP",
            "\x1b[1;2R",
            "\x1b[Iy",
            "\x1b[",
            "\x1b[<0;5;5M",
            "\x1b[200~x",
            "\x1b]11;",
        ] {
            assert!(is_typing(typed.as_bytes()), "{typed:?}");
        }
    }

    #[test]
    fn a_message_cannot_press_keys() {
        assert_eq!(safe_message(" use\r\npnpm \x1b[A\x03 ").as_deref(), Some("use pnpm [A"));
        for refused in ["", "\r\n", "/clear", "!rm x", "  /quit", "@file", &"x".repeat(MAX_MESSAGE + 1)] {
            assert_eq!(safe_message(refused), None, "{refused:?}");
        }
    }
}
