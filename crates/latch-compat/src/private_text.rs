//! Words that belong to private planning notes and must not appear under
//! `compat/`. `check` looks for them in every file there, so they cannot come
//! back through a new import or a contributed file.

/// Lower-case phrases. "Gemini" alone is not here, because Gemini CLI is an
/// entry of the matrix.
pub const FORBIDDEN: &[&str] = &[
    "gtm",
    "go-to-market",
    "gemini plan",
    "gemini version",
    "comp-win",
    "p0-core",
    "p1-ally",
    "p2-auto",
    "p3-cloud",
    "rescue",
    "co-market",
    "landing page",
    "win developers",
    "upsell",
    "revenue",
    "competitor",
    "compete on",
    "latch wins",
    "beat on",
    "team tier",
    "pitch ",
    "row source",
];

/// The forbidden phrases found in `text`, with their line numbers.
pub fn find(text: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.to_lowercase();
        found.extend(FORBIDDEN.iter().filter(|phrase| line.contains(**phrase)).map(|phrase| (index + 1, *phrase)));
    }
    found
}
