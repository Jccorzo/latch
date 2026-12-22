//! `compat/matrix.csv`: one row per tool.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Columns of the matrix, in order.
pub const COLUMNS: [&str; 14] = [
    "rank",
    "id",
    "name",
    "category",
    "github_stars",
    "tier",
    "adapters",
    "primary_adapter",
    "lifecycle",
    "repository",
    "integration_note",
    "lab_wave",
    "lab_status",
    "docs_slug",
];

/// Defines an enum whose variants have one fixed spelling in the CSV.
macro_rules! words {
    ($(#[$meta:meta])* $name:ident, $what:literal { $($variant:ident = $word:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
        pub enum $name { $(#[serde(rename = $word)] $variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $word),+ }
            }

            pub fn parse(text: &str) -> Result<Self, String> {
                match text {
                    $($word => Ok($name::$variant),)+
                    other => Err(format!("unknown {} `{other}`", $what)),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

words!(
    /// What kind of tool it is. `unknown` when the directory did not say.
    Category, "category" {
        Desktop = "desktop", Terminal = "terminal", Web = "web", Ide = "ide", Mobile = "mobile", Unknown = "unknown",
    }
);
words!(
    /// Size by GitHub stars: T1 1,000 or more, T2 10 to 999, T3 fewer than 10, T4 no count.
    Tier, "tier" { T1 = "T1", T2 = "T2", T3 = "T3", T4 = "T4" }
);
words!(
    /// The part of Latch that connects to the tool. PROTOCOL.md describes each one.
    Adapter, "adapter" { A1 = "A1", A2 = "A2", A3 = "A3", A4 = "A4", A5 = "A5", A6 = "A6", A7 = "A7", A8 = "A8" }
);
words!(
    /// Whether the directory lists the project as alive.
    Lifecycle, "lifecycle" { Active = "active", Sunset = "sunset" }
);
words!(
    /// Order of testing. `guide` entries are closed projects that get a migration guide.
    Wave, "lab wave" { A = "A", B = "B", C = "C", D = "D", Guide = "guide" }
);
words!(
    /// What the lab knows about the tool. PROTOCOL.md defines each one.
    Status, "lab status" {
        NotTested = "not_tested",
        Works = "works",
        WorksWithLimits = "works_with_limits",
        Broken = "broken",
        NotApplicable = "not_applicable",
    }
);

impl Adapter {
    /// The adapter's name in the documentation.
    pub fn title(self) -> &'static str {
        match self {
            Adapter::A1 => "hooks of the harness",
            Adapter::A2 => "Codex app-server proxy",
            Adapter::A3 => "Pi and omp extension",
            Adapter::A4 => "ACP and MCP bridge",
            Adapter::A5 => "multiplexer bridge",
            Adapter::A6 => "terminal wrapper",
            Adapter::A7 => "headless daemon",
            Adapter::A8 => "migration guide",
        }
    }
}

impl Status {
    /// The status in words, for the pages.
    pub fn label(self) -> &'static str {
        match self {
            Status::NotTested => "Not tested yet",
            Status::Works => "Works",
            Status::WorksWithLimits => "Works with limits",
            Status::Broken => "Broken",
            Status::NotApplicable => "Not applicable",
        }
    }
}

/// One row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub rank: u32,
    pub id: String,
    pub name: String,
    pub category: Category,
    pub github_stars: Option<u64>,
    pub tier: Tier,
    /// Most important first. Empty when nobody has looked yet.
    pub adapters: Vec<Adapter>,
    pub lifecycle: Lifecycle,
    pub repository: Option<String>,
    pub integration_note: String,
    pub lab_wave: Wave,
    pub lab_status: Status,
    /// Path of the page under the documentation site, without a domain.
    pub docs_slug: String,
}

impl Entry {
    pub fn primary_adapter(&self) -> Option<Adapter> {
        self.adapters.first().copied()
    }

    fn to_record(&self) -> Vec<String> {
        vec![
            self.rank.to_string(),
            self.id.clone(),
            self.name.clone(),
            self.category.to_string(),
            self.github_stars.map(|n| n.to_string()).unwrap_or_default(),
            self.tier.to_string(),
            self.adapters.iter().map(|a| a.as_str()).collect::<Vec<_>>().join(";"),
            self.primary_adapter().map(|a| a.to_string()).unwrap_or_default(),
            self.lifecycle.to_string(),
            self.repository.clone().unwrap_or_default(),
            self.integration_note.clone(),
            self.lab_wave.to_string(),
            self.lab_status.to_string(),
            self.docs_slug.clone(),
        ]
    }

    /// Reads a row. Every problem of the row is reported, not only the first.
    fn from_record(record: &csv::StringRecord) -> Result<Entry, Vec<String>> {
        let mut problems = Vec::new();
        let field = |index: usize| record.get(index).unwrap_or_default();
        fn take<T>(problems: &mut Vec<String>, value: Result<T, String>) -> Option<T> {
            value.map_err(|e| problems.push(e)).ok()
        }

        let rank = take(&mut problems, field(0).parse().map_err(|_| format!("rank `{}` is not a number", field(0))));
        let id = field(1).to_string();
        if !is_slug(&id) {
            problems.push(format!("id `{id}` is not lower-case letters, digits and single hyphens"));
        }
        if field(2).trim().is_empty() {
            problems.push("name is empty".into());
        }
        let category = take(&mut problems, Category::parse(field(3)));
        let github_stars = match field(4) {
            "" => None,
            text => {
                take(&mut problems, text.parse::<u64>().map_err(|_| format!("github_stars `{text}` is not a number")))
            }
        };
        let tier = take(&mut problems, Tier::parse(field(5)));
        if let (Some(stars), Some(tier)) = (github_stars, tier) {
            let expected = tier_of(stars);
            if tier != expected {
                problems.push(format!("tier {tier} does not match {stars} stars, expected {expected}"));
            }
        }
        let mut adapters = Vec::new();
        for text in field(6).split(';').filter(|_| !field(6).is_empty()) {
            if let Some(adapter) = take(&mut problems, Adapter::parse(text)) {
                if adapters.contains(&adapter) {
                    problems.push(format!("adapter {adapter} is listed twice"));
                }
                adapters.push(adapter);
            }
        }
        let first = field(6).split(';').next().unwrap_or_default();
        if field(7) != first {
            problems.push(format!("primary_adapter `{}` is not the first of adapters, `{first}`", field(7)));
        }
        let lifecycle = take(&mut problems, Lifecycle::parse(field(8)));
        let repository = (!field(9).is_empty()).then(|| field(9).to_string());
        if let Some(url) = &repository {
            if !is_plain_https(url) {
                problems.push(format!("repository `{url}` is not a plain https URL"));
            }
        }
        let lab_wave = take(&mut problems, Wave::parse(field(11)));
        let lab_status = take(&mut problems, Status::parse(field(12)));
        let docs_slug = field(13).to_string();
        if !docs_slug.split('/').all(is_slug) {
            problems.push(format!("docs_slug `{docs_slug}` is not a path of slugs"));
        }

        match (rank, category, tier, lifecycle, lab_wave, lab_status) {
            (Some(rank), Some(category), Some(tier), Some(lifecycle), Some(lab_wave), Some(lab_status))
                if problems.is_empty() =>
            {
                Ok(Entry {
                    rank,
                    id,
                    name: field(2).to_string(),
                    category,
                    github_stars,
                    tier,
                    adapters,
                    lifecycle,
                    repository,
                    integration_note: field(10).to_string(),
                    lab_wave,
                    lab_status,
                    docs_slug,
                })
            }
            _ => Err(problems),
        }
    }
}

/// The tier a star count belongs to.
pub fn tier_of(stars: u64) -> Tier {
    match stars {
        1000.. => Tier::T1,
        10..=999 => Tier::T2,
        _ => Tier::T3,
    }
}

/// Lower-case ASCII letters and digits in groups joined by single hyphens.
pub fn is_slug(text: &str) -> bool {
    text.split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

/// An https URL that is safe inside Markdown: no spaces, quotes, brackets or control characters.
pub fn is_plain_https(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|rest| rest.contains('.') && !rest.starts_with(['/', '.']))
        && url.bytes().all(|b| b.is_ascii_graphic() && !b"<>()[]{}\"'`\\|^".contains(&b))
}

/// Reads the matrix. Returns the rows that could be read, and one line per problem.
pub fn parse(text: &str) -> (Vec<Entry>, Vec<String>) {
    let mut entries: Vec<Entry> = Vec::new();
    let mut problems = Vec::new();
    let mut reader = csv::Reader::from_reader(text.as_bytes());
    match reader.headers() {
        Ok(found) if found.iter().eq(COLUMNS) => {}
        Ok(found) => {
            let found: Vec<_> = found.iter().collect();
            return (
                entries,
                vec![format!("matrix.csv: header is `{}`, expected `{}`", found.join(","), COLUMNS.join(","))],
            );
        }
        Err(e) => return (entries, vec![format!("matrix.csv: {e}")]),
    }
    for (index, record) in reader.records().enumerate() {
        let record = match record {
            Ok(record) => record,
            Err(e) => {
                problems.push(format!("matrix.csv: {e}"));
                continue;
            }
        };
        let place = format!("matrix.csv row {} ({})", index + 1, record.get(1).unwrap_or_default());
        match Entry::from_record(&record) {
            Err(found) => problems.extend(found.into_iter().map(|p| format!("{place}: {p}"))),
            Ok(entry) => {
                if entries.iter().any(|other| other.id == entry.id) {
                    problems.push(format!("{place}: id `{}` is used twice", entry.id));
                }
                if entries.iter().any(|other| other.docs_slug == entry.docs_slug) {
                    problems.push(format!("{place}: docs_slug `{}` is used twice", entry.docs_slug));
                }
                if entries.last().is_some_and(|previous| previous.rank >= entry.rank) {
                    problems.push(format!("{place}: rank {} is not higher than the row before", entry.rank));
                }
                entries.push(entry);
            }
        }
    }
    (entries, problems)
}

/// Writes the matrix.
pub fn to_csv(entries: &[Entry]) -> Result<String, String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(COLUMNS).map_err(|e| e.to_string())?;
    for entry in entries {
        writer.write_record(entry.to_record()).map_err(|e| e.to_string())?;
    }
    let bytes = writer.into_inner().map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}
