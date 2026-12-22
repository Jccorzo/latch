//! Splits text into lines and finds the part of each line that may be changed.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

static HUNK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(@@+)(?: -\d+(?:,\d+)?)+ \+\d+(?:,\d+)? @@+").expect("valid pattern"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    /// Byte range that detectors read and redaction may change: no diff prefix, no line ending.
    pub body: Range<usize>,
    /// Hunk headers and file headers. Nothing continues across one of these.
    pub boundary: bool,
}

/// Lays out `text`. When it holds a unified diff, the prefix column and the
/// `@@ ... @@` ranges are left outside every body.
pub(crate) fn lines(text: &str) -> Vec<Line> {
    let mut out = Vec::new();
    let mut start = 0;
    // Number of prefix columns: 0 outside a diff, more than 1 in a merge diff.
    let mut columns = 0;
    for raw in text.split_inclusive('\n') {
        let content = raw.strip_suffix('\n').unwrap_or(raw);
        let content = content.strip_suffix('\r').unwrap_or(content);
        let end = start + content.len();
        let mut boundary = false;
        let skip = if let Some(m) = HUNK.captures(content) {
            boundary = true;
            columns = m[1].len() - 1;
            m[0].len()
        } else if content.starts_with("diff --git ") || content.starts_with("diff --cc ") {
            boundary = true;
            columns = 0;
            0
        } else {
            content.bytes().take(columns).take_while(|b| matches!(b, b'+' | b'-' | b' ' | b'\\')).count()
        };
        out.push(Line { body: start + skip..end, boundary });
        start += raw.len();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bodies(text: &str) -> Vec<&str> {
        lines(text).into_iter().map(|l| &text[l.body]).collect()
    }

    #[test]
    fn plain_text_is_all_body() {
        assert_eq!(bodies("+a\r\n-b\n\nc"), ["+a", "-b", "", "c"]);
    }

    #[test]
    fn diff_prefixes_and_ranges_are_outside_the_body() {
        let d = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@ fn f()\n a\n-b\n+c\n";
        assert_eq!(bodies(d), ["diff --git a/x b/x", "--- a/x", "+++ b/x", " fn f()", "a", "b", "c"]);
    }

    #[test]
    fn merge_diff_has_two_prefix_columns() {
        assert_eq!(bodies("@@@ -1,2 -1,2 +1,3 @@@\n++a\n +b\n  c\n"), ["", "a", "b", "c"]);
    }
}
