//! Quoting and splitting of POSIX shell command lines.
//!
//! Harness settings files hold hook commands as one string that a shell
//! runs. The installer has to write the path of the `latch` binary into such
//! a string safely, and later recognise its own entries again.

/// Quotes one word for a POSIX shell. Words made only of safe characters are
/// returned unchanged; anything else is wrapped in single quotes.
pub fn quote(word: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        return word.to_owned();
    }
    let mut out = String::with_capacity(word.len() + 2);
    out.push('\'');
    for c in word.chars() {
        if c == '\'' {
            // Close the quote, add an escaped quote, open it again.
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Splits a command line into words the way a POSIX shell would, for simple
/// commands: whitespace separates words, single quotes keep everything,
/// double quotes keep everything except `\"`, `\\`, `` \` `` and `\$`, and a
/// backslash outside quotes keeps the next character.
///
/// Returns `None` when a quote is left open. Operators such as `&&` or `|`
/// are not understood; they come back as ordinary words, so a caller that
/// compares the result against an expected command will not match them.
pub fn split(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        other => word.push(other),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            escaped @ ('"' | '\\' | '`' | '$') => word.push(escaped),
                            other => {
                                word.push('\\');
                                word.push(other);
                            }
                        },
                        other => word.push(other),
                    }
                }
            }
            '\\' => {
                in_word = true;
                word.push(chars.next()?);
            }
            other => {
                in_word = true;
                word.push(other);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_words_are_not_quoted() {
        assert_eq!(quote("/usr/local/bin/latch"), "/usr/local/bin/latch");
        assert_eq!(quote("latch"), "latch");
    }

    #[test]
    fn unsafe_words_are_single_quoted() {
        assert_eq!(quote("/Users/dev/My Tools/latch"), "'/Users/dev/My Tools/latch'");
        assert_eq!(quote("it's"), "'it'\\''s'");
        assert_eq!(quote(""), "''");
        assert_eq!(quote("$HOME/latch"), "'$HOME/latch'");
        assert_eq!(quote("a;b"), "'a;b'");
    }

    #[test]
    fn split_reverses_quote() {
        for word in ["/usr/bin/latch", "/My Tools/latch", "it's", "", "a\"b", "back\\slash", "$HOME `x` ~", "é ü"] {
            let line = format!("{} hook claude", quote(word));
            assert_eq!(split(&line).unwrap(), vec![word, "hook", "claude"], "line: {line}");
        }
    }

    #[test]
    fn split_handles_double_quotes_and_backslashes() {
        assert_eq!(split(r#""/My Tools/latch" hook claude"#).unwrap(), vec!["/My Tools/latch", "hook", "claude"]);
        assert_eq!(split(r#""a\"b\\c\$d\xe" f\ g"#).unwrap(), vec![r#"a"b\c$d\xe"#, "f g"]);
        assert_eq!(split("  a\t b\n").unwrap(), vec!["a", "b"]);
        assert_eq!(split("").unwrap(), Vec::<String>::new());
        assert_eq!(split("''").unwrap(), vec![""]);
        assert_eq!(split("a''b").unwrap(), vec!["ab"]);
    }

    #[test]
    fn open_quotes_are_rejected() {
        assert_eq!(split("'open"), None);
        assert_eq!(split("\"open"), None);
        assert_eq!(split("trailing\\"), None);
    }

    #[test]
    fn operators_stay_ordinary_words() {
        assert_eq!(split("latch hook claude && rm x").unwrap(), vec!["latch", "hook", "claude", "&&", "rm", "x"]);
    }
}
