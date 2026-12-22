//! Keeps the examples shown inside the markdown files equal to the generated
//! example files.
//!
//! A markdown file asks for an example with a comment line:
//!
//! ```text
//! <!-- include: examples/relay/hello.json -->
//! ```
//!
//! The fenced block that follows the comment is replaced with the file's
//! contents. If no fenced block follows, one is inserted.

use std::collections::BTreeMap;

const MARKER_START: &str = "<!-- include: ";
const MARKER_END: &str = " -->";
const FENCE: &str = "```";

/// The path named by an include comment, if the line is one.
fn include_path(line: &str) -> Option<&str> {
    line.trim().strip_prefix(MARKER_START)?.strip_suffix(MARKER_END).map(str::trim)
}

fn language(path: &str) -> &'static str {
    if path.ends_with(".json") {
        "json"
    } else {
        "text"
    }
}

/// Returns `markdown` with every included block brought up to date.
/// `files` maps a path under `docs/protocol/` to its contents.
pub fn embed(markdown: &str, files: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(markdown.len());
    let mut lines = markdown.lines().peekable();
    while let Some(line) = lines.next() {
        out.push_str(line);
        out.push('\n');
        let Some(path) = include_path(line) else { continue };
        let content = files.get(path).ok_or_else(|| format!("include of {path}, which is not a generated file"))?;
        // Drop the old block, if there is one.
        if lines.peek().is_some_and(|next| next.starts_with(FENCE)) {
            lines.next();
            loop {
                match lines.next() {
                    Some(old) if old.starts_with(FENCE) => break,
                    Some(_) => {}
                    None => return Err(format!("the block after the include of {path} is not closed")),
                }
            }
        }
        if content.lines().any(|l| l.starts_with(FENCE)) {
            return Err(format!("{path} contains a code fence and cannot be included"));
        }
        out.push_str(FENCE);
        out.push_str(language(path));
        out.push('\n');
        out.push_str(content.trim_end_matches('\n'));
        out.push('\n');
        out.push_str(FENCE);
        out.push('\n');
    }
    Ok(out)
}

/// Paths named by the include comments in `markdown`.
pub fn included(markdown: &str) -> Vec<String> {
    markdown.lines().filter_map(include_path).map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("examples/a.json".to_owned(), "{\n  \"a\": 1\n}\n".to_owned()),
            ("examples/b.txt".to_owned(), "line\n".to_owned()),
        ])
    }

    #[test]
    fn replaces_a_stale_block() {
        let before = "Intro\n\n<!-- include: examples/a.json -->\n```json\n{\"old\": true}\n```\n\nAfter\n";
        let after = embed(before, &files()).unwrap();
        assert_eq!(after, "Intro\n\n<!-- include: examples/a.json -->\n```json\n{\n  \"a\": 1\n}\n```\n\nAfter\n");
        assert_eq!(embed(&after, &files()).unwrap(), after, "a current file is left alone");
    }

    #[test]
    fn inserts_a_missing_block() {
        let after = embed("<!-- include: examples/b.txt -->\n\nAfter\n", &files()).unwrap();
        assert_eq!(after, "<!-- include: examples/b.txt -->\n```text\nline\n```\n\nAfter\n");
    }

    #[test]
    fn reports_an_unknown_file_and_an_open_block() {
        assert!(embed("<!-- include: examples/missing.json -->\n", &files()).is_err());
        assert!(embed("<!-- include: examples/a.json -->\n```json\n{}\n", &files()).is_err());
    }

    #[test]
    fn lists_included_paths() {
        let text = "x\n<!-- include: examples/a.json -->\n```json\n```\n<!-- include: examples/b.txt -->\n";
        assert_eq!(included(text), ["examples/a.json", "examples/b.txt"]);
    }
}
