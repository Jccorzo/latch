//! Characters that a person who reads a text does not see.
//!
//! An agent chooses the text of what it asks for. A character that shows
//! nothing, or that turns the text around it, makes somebody read another
//! command than the one that runs. [`is_hidden`] is the one list of them:
//! whoever shows such a text, escapes it or decides about it goes by it.

/// Whether `c` is one that a text can hold without showing it, or that
/// changes how the text around it is shown:
///
/// - the control characters (`Cc`), line breaks and the tab among them;
/// - the characters that Unicode says to show nothing for
///   (`Default_Ignorable_Code_Point`). The marks and overrides that turn the
///   direction of a text are among them, spaces of no width, fillers, and
///   the tags, which can spell a whole text;
/// - the separators of lines and paragraphs, and the marks around an
///   annotation.
///
/// Characters that look like others are not hidden, and not in the list.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}')
}

/// The list of [`is_hidden`] as ranges, first and last, for the vectors.
#[doc(hidden)]
pub fn hidden_ranges() -> Vec<(char, char)> {
    let mut ranges: Vec<(char, char)> = Vec::new();
    for c in ('\0'..=char::MAX).filter(|c| is_hidden(*c)) {
        match ranges.last_mut() {
            Some((_, last)) if u32::from(*last) + 1 == u32::from(c) => *last = c,
            _ => ranges.push((c, c)),
        }
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_person_sees_is_not_hidden() {
        for c in "aZ09 ~é日本עא✔€—\u{a0}\u{301}".chars() {
            assert!(!is_hidden(c), "{c:?}");
        }
    }

    #[test]
    fn what_shows_nothing_or_turns_the_text_is_hidden() {
        for c in ['\n', '\t', '\r', '\0', '\u{1b}', '\u{7f}', '\u{9b}', '\u{200b}', '\u{200d}', '\u{200f}', '\u{202e}']
        {
            assert!(is_hidden(c), "{c:?}");
        }
        for c in ['\u{ad}', '\u{2066}', '\u{feff}', '\u{fe0f}', '\u{3164}', '\u{fffb}', '\u{e0041}', '\u{e01ef}'] {
            assert!(is_hidden(c), "{c:?}");
        }
        let ranges = hidden_ranges();
        assert_eq!((ranges[0], ranges[1]), (('\0', '\u{1f}'), ('\u{7f}', '\u{9f}')));
        assert_eq!(ranges.last(), Some(&('\u{e0000}', '\u{e0fff}')));
    }
}
