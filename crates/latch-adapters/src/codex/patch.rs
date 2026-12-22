//! Counting what a Codex patch changes.
//!
//! Codex edits files with its `apply_patch` tool. The patch is text in
//! Codex's own format (`codex-rs/apply-patch/src/parser.rs`):
//!
//! ```text
//! *** Begin Patch
//! *** Add File: notes.txt
//! +first line
//! *** Update File: src/main.rs
//! @@ fn main() {
//! -    old();
//! +    new();
//! *** Delete File: old.txt
//! *** End Patch
//! ```
//!
//! Only the counts are taken here, so the phone can show the size of a
//! change. The patch text itself travels in the action's arguments.

use latch_proto::event::DiffSummary;

const FILE_MARKERS: [&str; 3] = ["*** Add File: ", "*** Update File: ", "*** Delete File: "];

/// Files, added lines and removed lines in a patch. `None` when the text
/// names no file, which means it is not a patch in this format.
pub fn patch_summary(patch: &str) -> Option<DiffSummary> {
    let mut summary = DiffSummary::default();
    for line in patch.lines() {
        if FILE_MARKERS.iter().any(|marker| line.starts_with(marker)) {
            summary.files_changed += 1;
        } else if line.starts_with("***") {
            // `*** Begin Patch`, `*** Move to:`, `*** End of File` and others.
        } else if summary.files_changed > 0 && line.starts_with('+') {
            summary.insertions += 1;
        } else if summary.files_changed > 0 && line.starts_with('-') {
            summary.deletions += 1;
        }
    }
    (summary.files_changed > 0).then_some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_and_changed_lines_are_counted() {
        let patch = "*** Begin Patch\n*** Add File: notes.txt\n+one\n+two\n*** Update File: src/main.rs\n\
                     *** Move to: src/app.rs\n@@ fn main() {\n-    old();\n+    new();\n     keep();\n\
                     *** Delete File: old.txt\n*** End Patch\n";
        let summary = patch_summary(patch).unwrap();
        assert_eq!((summary.files_changed, summary.insertions, summary.deletions), (3, 3, 1));
        assert_eq!(summary.inline_hunks, None);
    }

    #[test]
    fn text_that_is_not_a_patch_gives_nothing() {
        assert_eq!(patch_summary(""), None);
        assert_eq!(patch_summary("+not a patch\n-at all\n"), None);
        assert_eq!(patch_summary("*** Begin Patch\n*** End Patch\n"), None);
    }
}
