//! Writes an argument vector as one shell command line.
//!
//! The result is valid UTF-8 and one Bash command that means exactly the
//! original bytes. Words that need it are put in single quotes. Words with
//! control characters or bytes that are not UTF-8 use Bash's `$'...'` form,
//! so that a newline or an escape sequence in an argument cannot change how
//! the command looks on a screen.

/// Quotes one argument.
///
/// In `NAME=value` only the value is quoted. That means the same to a shell,
/// and it lets the scrubber see where a secret with spaces in it ends.
pub fn quote(argument: &[u8]) -> String {
    let name = |b: &u8| b.is_ascii_alphanumeric() || b"_.-".contains(b);
    match argument.iter().position(|b| *b == b'=') {
        Some(at) if at > 0 && at + 1 < argument.len() && argument[..at].iter().all(name) => {
            let (name, value) = argument.split_at(at + 1);
            String::from_utf8_lossy(name).into_owned() + &quote_word(value)
        }
        _ => quote_word(argument),
    }
}

fn quote_word(argument: &[u8]) -> String {
    let safe = |b: &u8| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(b);
    match std::str::from_utf8(argument) {
        Ok(text) if !text.is_empty() && argument.iter().all(safe) => text.to_owned(),
        Ok(text) if !text.chars().any(is_unprintable) => format!("'{}'", text.replace('\'', "'\\''")),
        _ => quote_escaped(argument),
    }
}

/// Quotes a command and its arguments, separated by spaces.
pub fn command_line<'a>(arguments: impl IntoIterator<Item = &'a [u8]>) -> String {
    arguments.into_iter().map(quote).collect::<Vec<_>>().join(" ")
}

/// Control characters, and the invisible characters that can reorder or hide
/// text on a screen.
fn is_unprintable(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

fn quote_escaped(argument: &[u8]) -> String {
    let mut out = String::from("$'");
    for chunk in argument.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\'' => out.push_str("\\'"),
                '\\' => out.push_str("\\\\"),
                c if is_unprintable(c) => c.encode_utf8(&mut [0; 4]).bytes().for_each(|b| push_octal(&mut out, b)),
                c => out.push(c),
            }
        }
        chunk.invalid().iter().for_each(|b| push_octal(&mut out, *b));
    }
    out.push('\'');
    out
}

/// Three octal digits: unlike `\x`, the escape has a fixed length, so what
/// follows cannot be read as part of it.
fn push_octal(out: &mut String, byte: u8) {
    out.push_str(&format!("\\{byte:03o}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_words_stay_and_others_are_quoted() {
        let line = command_line([b"git".as_slice(), b"commit", b"-m", b"it's $HOME; `x`", b"", "caf\u{e9}".as_bytes()]);
        assert_eq!(line, r"git commit -m 'it'\''s $HOME; `x`' '' 'café'");
        assert_eq!(quote(b"--token=a b"), "--token='a b'");
        assert_eq!(quote(b"A="), "A=");
        assert_eq!(quote(b"a\nb\x1b[2J\xff1'\\"), r"$'a\nb\033[2J\3771\'\\'");
        assert_eq!(quote("a\u{202e}b".as_bytes()), r"$'a\342\200\256b'");
    }

    /// Bash itself reads the line back to the same bytes.
    #[cfg(unix)]
    #[test]
    fn bash_reads_the_original_bytes_back() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let every_byte: Vec<u8> = (1..=255).collect();
        let words: Vec<&[u8]> = vec![
            b"",
            b" ",
            b"a b",
            b"'",
            b"\"$(x)\"",
            b"*",
            b"~",
            &every_byte,
            b"\\",
            b"\xff7",
            b"#",
            b"A=b c",
            b"a b=c",
        ];
        let mut script = b"printf '%s\\0' ".to_vec();
        script.extend(command_line(words.iter().copied()).into_bytes());
        let out = match std::process::Command::new("bash").arg("-c").arg(OsStr::from_bytes(&script)).output() {
            Ok(out) => out,
            Err(e) => return eprintln!("skipped, no bash: {e}"),
        };
        let mut expected = Vec::new();
        words.iter().for_each(|w| {
            expected.extend_from_slice(w);
            expected.push(0);
        });
        assert_eq!(out.stdout, expected);
    }
}
