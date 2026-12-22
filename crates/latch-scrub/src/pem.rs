//! PEM, OpenSSH and PGP private key blocks, on one line or many.

use std::sync::LazyLock;

use regex::Regex;

use crate::layout::Line;
use crate::Span;

static BEGIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----").expect("valid pattern"));
static END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----").expect("valid pattern"));
static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID): ").expect("valid pattern")
});

/// How many lines a block may have before its end line is no longer looked for.
const MAX_BLOCK_LINES: usize = 1000;

/// Removes what surrounds key text in source code: comment signs, quotes, `\n`, `+`, commas.
pub(crate) fn strip_wrapping(line: &str) -> &str {
    let line = line.trim_start_matches(|c: char| c.is_whitespace() || "#/*\"'`".contains(c));
    let mut line = line;
    loop {
        let t = line.trim_end_matches(|c: char| c.is_whitespace() || "\"'`,;)\\".contains(c));
        let t = t.strip_suffix("\\n").or_else(|| t.strip_suffix("\\r")).or_else(|| t.strip_suffix(" +")).unwrap_or(t);
        if t.len() == line.len() {
            return t;
        }
        line = t;
    }
}

/// Number of key characters when the whole line is base64 text, otherwise 0.
fn key_text(line: &str) -> usize {
    let s = strip_wrapping(line);
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"+/=".contains(&b);
    if !s.is_empty() && s.bytes().all(ok) {
        s.len()
    } else {
        0
    }
}

/// `next_end[i]` is the first line at or after `i` that holds an END line.
fn next_ends(text: &str, lines: &[Line]) -> Vec<usize> {
    let mut next = usize::MAX;
    let mut out = vec![usize::MAX; lines.len()];
    for (i, l) in lines.iter().enumerate().rev() {
        if l.boundary {
            next = usize::MAX;
        }
        if END.is_match(&text[l.body.clone()]) {
            next = i;
        }
        out[i] = next;
    }
    out
}

pub(crate) fn detect(text: &str, lines: &[Line], out: &mut Vec<Span>) {
    if !text.contains("PRIVATE KEY") {
        return;
    }
    let ends = next_ends(text, lines);
    let mut covered = 0; // lines below this index are dealt with
    let mut i = 0;
    while i < lines.len() {
        let body = lines[i].body.clone();
        let line = &text[body.clone()];
        if let Some(begin) = BEGIN.find(line) {
            let rest = &line[begin.end()..];
            let start = body.start + begin.start();
            if let Some(end) = END.find(rest) {
                // The whole key on one line, normally with `\n` escapes. More may follow it.
                if end.start() >= 16 {
                    push(out, start..body.start + begin.end() + end.end());
                }
                covered = i + 1;
                one_line_repeats(rest, body.start + begin.end(), end.end(), out);
                i += 1;
                continue;
            }
            let last = block_end(text, lines, i, ends[i]);
            let long_rest =
                rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/').any(|r| r.len() >= 32);
            if last > i || long_rest {
                push(out, start..body.end);
                for l in &lines[i + 1..=last] {
                    push_line(text, l, out);
                }
                covered = last + 1;
                i = last + 1;
                continue;
            }
        } else if END.is_match(line) {
            // The start of the block is not shown, as in a diff that touches the end of a key.
            let mut first = i;
            while first > covered && !lines[first - 1].boundary && key_text(&text[lines[first - 1].body.clone()]) >= 16
            {
                first -= 1;
            }
            if first < i {
                lines[first..=i].iter().for_each(|l| push_line(text, l, out));
                covered = i + 1;
            }
        }
        i += 1;
    }
}

fn one_line_repeats(mut rest: &str, mut offset: usize, mut at: usize, out: &mut Vec<Span>) {
    loop {
        rest = &rest[at..];
        offset += at;
        let Some(b) = BEGIN.find(rest) else { return };
        let tail = &rest[b.end()..];
        let end = END.find(tail).map_or(rest.len(), |e| b.end() + e.end());
        if end - b.end() >= 16 {
            push(out, offset + b.start()..offset + end);
        }
        at = end;
    }
}

/// Last line of the block that begins on line `begin`, or `begin` when no key text follows it.
fn block_end(text: &str, lines: &[Line], begin: usize, end: usize) -> usize {
    let line = |i: usize| &text[lines[i].body.clone()];
    if end != usize::MAX && end - begin <= MAX_BLOCK_LINES && end > begin + 1 {
        let inner = begin + 1..end;
        let (mut key, mut other) = (0, 0);
        for i in inner {
            // A second block starts here, so the end line belongs to that one.
            // Stopping also keeps the work linear when many blocks have no end.
            if BEGIN.is_match(line(i)) {
                key = 0;
                break;
            }
            if key_text(line(i)) > 0 {
                key += 1;
            } else if !strip_wrapping(line(i)).is_empty() && !HEADER.is_match(strip_wrapping(line(i))) {
                other += 1;
            }
        }
        // Mostly key text: all of it is the key, including lines of an odd shape.
        if key > 0 && key >= other {
            return end;
        }
    }
    // No usable end line, as in a cut-off diff: take the lines that look like key text.
    let mut last = begin;
    let mut seen_key = false;
    for (i, l) in lines.iter().enumerate().skip(begin + 1) {
        if l.boundary {
            break;
        }
        let n = key_text(line(i));
        let stripped = strip_wrapping(line(i));
        if n >= 16 || (seen_key && n > 0) {
            seen_key = true;
            last = i;
        } else if seen_key || !(stripped.is_empty() || HEADER.is_match(stripped)) {
            break;
        }
    }
    last
}

fn push(out: &mut Vec<Span>, range: std::ops::Range<usize>) {
    out.push(Span::new("private_key", range, 0));
}

/// One span for the text of a line, leaving its indentation.
fn push_line(text: &str, line: &Line, out: &mut Vec<Span>) {
    let s = &text[line.body.clone()];
    let start = line.body.start + (s.len() - s.trim_start().len());
    if start < line.body.end {
        push(out, start..line.body.end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        detect(text, &crate::layout::lines(text), &mut out);
        out.iter().map(|s| text[s.range.clone()].to_string()).collect()
    }

    fn begin() -> String {
        ["-----BEGIN", " RSA PRIVATE ", "KEY-----"].concat()
    }
    fn end() -> String {
        ["-----END", " RSA PRIVATE ", "KEY-----"].concat()
    }

    #[test]
    fn a_block_is_covered_line_by_line() {
        let k = "k7Qz2".repeat(12);
        let t = format!("a\n{}\n{k}\nabc=\n{}\nb\n", begin(), end());
        assert_eq!(spans(&t), [begin(), k, "abc=".into(), end()]);
    }

    #[test]
    fn a_cut_off_block_stops_at_the_hunk() {
        let k = "k7Qz2".repeat(12);
        let t = format!("@@ -1,2 +1,3 @@\n+{}\n+{k}\n@@ -9,2 +9,2 @@\n {k}\n", begin());
        assert_eq!(spans(&t), [begin(), k]);
    }

    #[test]
    fn the_tail_of_a_block_is_covered() {
        let k = "k7Qz2".repeat(12);
        let t = format!("@@ -1,2 +1,3 @@\n+{k}\n {}\n", end());
        assert_eq!(spans(&t), [k, end()]);
    }

    #[test]
    fn a_header_in_code_is_not_a_key() {
        let t = format!("if s.contains(\"{}\") {{\n    parse(s)?;\n}}\nlet end = \"{}\";\n", begin(), end());
        assert!(spans(&t).is_empty());
    }

    #[test]
    fn a_key_on_one_line() {
        let k = "k7Qz2".repeat(12);
        let key = format!("{}\\n{k}\\n{}", begin(), end());
        assert_eq!(spans(&format!("{{\"k\": \"{key}\\n\"}}")), [key]);
    }
}
