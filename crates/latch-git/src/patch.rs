//! Turns git's patch into text that is safe to send.

use latch_scrub::{scrub, Options, Source};

use crate::path::{c_quoted, FilePath};
use crate::Error;

pub(crate) struct SafePatch {
    pub text: String,
    pub hidden: u32,
    pub hidden_by_repository: u32,
}

/// Scrubs a patch. `paths` are the paths it names.
///
/// Before the general scrub:
///
/// - a path the scrubber found a secret in is replaced whole in the file
///   headers, so the patch and the file list hide the same thing;
/// - the text git puts after the second `@@` is dropped. It is a source line cut
///   at 80 bytes, and a secret that was cut may no longer be recognised.
pub(crate) fn make_safe(raw: &[u8], paths: &[&FilePath], options: &Options) -> Result<SafePatch, Error> {
    let mut replace: Vec<(String, &str)> = Vec::new();
    for p in paths.iter().filter(|p| p.secrets_hidden() > 0) {
        replace.push((c_quoted(p.raw_never_send()), p.as_str()));
    }
    // Longest first, so that a path which contains another is replaced as a whole.
    replace.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));

    let raw = String::from_utf8_lossy(raw);
    let mut text = String::with_capacity(raw.len());
    // Lines still to come in the current hunk, on each side.
    let (mut old, mut new) = (0u64, 0u64);
    for line in raw.split_inclusive('\n') {
        if old > 0 || new > 0 {
            match line.as_bytes()[0] {
                b'-' => old = old.saturating_sub(1),
                b'+' => new = new.saturating_sub(1),
                b'\\' => {}
                _ => (old, new) = (old.saturating_sub(1), new.saturating_sub(1)),
            }
            text.push_str(line);
        } else if let Some((ranges, o, n)) = hunk_header(line) {
            (old, new) = (o, n);
            text.push_str(ranges);
            text.push('\n');
        } else {
            let mut line = line.to_owned();
            for (from, to) in &replace {
                line = line.replace(from.as_str(), to);
            }
            text.push_str(&line);
        }
    }
    let out = scrub(&text, options)?;
    let by_repo = out.findings.iter().filter(|f| f.source == Source::Repository).count();
    Ok(SafePatch { text: out.text, hidden: out.findings.len() as u32, hidden_by_repository: by_repo as u32 })
}

/// Splits `@@ -1,2 +3,4 @@ context` into `@@ -1,2 +3,4 @@`, 2 and 4.
fn hunk_header(line: &str) -> Option<(&str, u64, u64)> {
    let rest = line.strip_prefix("@@ -")?;
    let end = rest.find(" @@")?;
    let (old, new) = rest[..end].split_once(" +")?;
    let count = |range: &str| match range.split_once(',') {
        Some((_, n)) => n.parse().ok(),
        None => Some(1),
    };
    Some((&line[..4 + end + 3], count(old)?, count(new)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_after_the_ranges_is_dropped_only_in_headers() {
        let raw = b"diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1,2 @@ let key = \"cut\n-@@ -1 +1 @@ old\n+@@ -9 +9 @@ keep\n+b\n@@ -7,0 +8 @@ more\n+c\n";
        let out = make_safe(raw, &[], &Options::default()).unwrap();
        assert_eq!(
            out.text,
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1,2 @@\n-@@ -1 +1 @@ old\n+@@ -9 +9 @@ keep\n+b\n@@ -7,0 +8 @@\n+c\n"
        );
        assert_eq!(out.hidden, 0);
    }
}
