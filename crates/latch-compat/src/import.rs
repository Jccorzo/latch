//! Builds `matrix.csv` from the private planning sheet.
//!
//! The sheet's note column mixes technical hints with private planning, so it
//! is never copied. Public notes come from `data/notes.csv`, where each one
//! was read and written for this repository. The sheet's column is used only
//! to report which notes have no public version. The sheet's status column is
//! not read either: a status comes from result files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::check::Results;
use crate::matrix::{is_plain_https, to_csv, Adapter, Category, Entry, Lifecycle, Tier, Wave};
use crate::results::combined_status;

/// Notes that were reviewed for publication, by entry id.
const NOTES: &str = include_str!("../data/notes.csv");

/// The new matrix and what was left out of it.
#[derive(Debug)]
pub struct Imported {
    pub csv: String,
    pub report: String,
}

/// Reads the sheet at `input`. `results` decide the statuses.
pub fn import(input: &Path, results: &Results) -> Result<Imported, String> {
    let bytes = fs::read(input).map_err(|e| format!("{}: {e}", input.display()))?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{}: not UTF-8", input.display()))?;
    import_text(&text, results)
}

/// The same as [`import`], from memory.
pub fn import_text(text: &str, results: &Results) -> Result<Imported, String> {
    let notes = reviewed_notes()?;
    let mut reader = csv::Reader::from_reader(text.trim_start_matches('\u{feff}').as_bytes());
    let headers = reader.headers().map_err(|e| e.to_string())?.clone();
    let column = |name: &str| {
        headers.iter().position(|h| h.trim() == name).ok_or_else(|| format!("the input has no column `{name}`"))
    };
    let rank = column("#")?;
    let name = column("Name")?;
    let category = column("Category")?;
    let stars = column("GitHub stars")?;
    let tier = column("Entry tier")?;
    let adapters = column("Adapters")?;
    let lifecycle = column("Lifecycle")?;
    let github = column("GitHub")?;
    let wave = column("Lab wave")?;
    let page = column("Integration page")?;
    let note = headers.iter().position(|h| h.starts_with("Integration note"));

    let mut entries = Vec::new();
    let mut used = BTreeSet::new();
    let (mut kept, mut edited, mut blanked, mut dropped_urls) = (0, 0, Vec::new(), Vec::new());
    let mut rows: Vec<(u32, csv::StringRecord)> = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|e| e.to_string())?;
        let number =
            record[rank].trim().parse().map_err(|_| format!("`{}` in column # is not a number", &record[rank]))?;
        rows.push((number, record));
    }
    rows.sort_by_key(|(number, _)| *number);

    for (rank, record) in rows {
        let field = |index: usize| record.get(index).unwrap_or_default().trim();
        let entry = || -> Result<Entry, String> {
            let mut id = slugify(field(name));
            if id.is_empty() {
                return Err(format!("the name `{}` has no ASCII letter or digit", field(name)));
            }
            if used.contains(&id) {
                id = format!("{id}-{rank}");
            }
            let github_stars = match field(stars) {
                "" => None,
                text => Some(text.parse().map_err(|_| format!("`{text}` stars is not a number"))?),
            };
            let repository = Some(field(github)).filter(|url| is_repository(url)).map(str::to_string);
            Ok(Entry {
                rank,
                name: field(name).to_string(),
                category: category_of(field(category))?,
                github_stars,
                tier: Tier::parse(field(tier).split(' ').next().unwrap_or_default())?,
                adapters: adapters_of(field(adapters))?,
                lifecycle: lifecycle_of(field(lifecycle))?,
                repository,
                integration_note: notes.get(&id).cloned().unwrap_or_default(),
                lab_wave: Wave::parse(if field(wave) == "Guide" { "guide" } else { field(wave) })?,
                lab_status: combined_status(results.get(&id).into_iter().flatten()),
                docs_slug: docs_slug(field(page), &id),
                id,
            })
        }()
        .map_err(|e| format!("row {rank}: {e}"))?;

        used.insert(entry.id.clone());
        if entry.repository.is_none() && !field(github).is_empty() {
            dropped_urls.push(entry.id.clone());
        }
        let private_note = note.map(field).unwrap_or_default();
        match (private_note, entry.integration_note.as_str()) {
            ("", _) => {}
            (_, "") => blanked.push(entry.id.clone()),
            (private, public) if private == public => kept += 1,
            _ => edited += 1,
        }
        entries.push(entry);
    }

    let mut report = format!("{} entries\n", entries.len());
    report += &format!("notes: {kept} unchanged, {edited} rewritten, {} blanked\n", blanked.len());
    if !blanked.is_empty() {
        report += &format!("blanked: {}\n", blanked.join(", "));
    }
    if !dropped_urls.is_empty() {
        report += &format!("GitHub links that are not a repository, left out: {}\n", dropped_urls.join(", "));
    }
    let unknown: Vec<_> = notes.keys().filter(|id| !used.contains(*id)).cloned().collect();
    if !unknown.is_empty() {
        report += &format!("reviewed notes with no entry: {}\n", unknown.join(", "));
    }
    Ok(Imported { csv: to_csv(&entries)?, report })
}

/// The reviewed notes by entry id.
pub fn reviewed_notes() -> Result<BTreeMap<String, String>, String> {
    let mut notes = BTreeMap::new();
    for record in csv::Reader::from_reader(NOTES.as_bytes()).records() {
        let record = record.map_err(|e| format!("data/notes.csv: {e}"))?;
        if notes.insert(record[0].to_string(), record[1].to_string()).is_some() {
            return Err(format!("data/notes.csv: `{}` is listed twice", &record[0]));
        }
    }
    Ok(notes)
}

/// Lower-case ASCII letters and digits, everything else becomes one hyphen.
pub fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_end_matches('-').to_string()
}

/// The sheet gives a page address with a domain. Only its section is kept:
/// `migrate` for closed projects, `integrations` for the others.
fn docs_slug(page: &str, id: &str) -> String {
    let section = if page.contains("/migrate/") { "migrate" } else { "integrations" };
    format!("{section}/{id}")
}

/// `https://github.com/<owner>/<name>`, and not one of GitHub's own product pages.
fn is_repository(url: &str) -> bool {
    let Some(path) = url.strip_prefix("https://github.com/") else { return false };
    let mut parts = path.split('/');
    let (owner, name) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    is_plain_https(url) && !owner.is_empty() && owner != "features" && !name.is_empty() && parts.next().is_none()
}

fn category_of(text: &str) -> Result<Category, String> {
    Ok(match text {
        "DESK" => Category::Desktop,
        "TERM" => Category::Terminal,
        "WEB" => Category::Web,
        "IDE" => Category::Ide,
        "MOB" => Category::Mobile,
        "" | "Not recovered" => Category::Unknown,
        other => return Err(format!("unknown category `{other}`")),
    })
}

fn lifecycle_of(text: &str) -> Result<Lifecycle, String> {
    match text {
        "Active" => Ok(Lifecycle::Active),
        other if other.starts_with("Sunset") => Ok(Lifecycle::Sunset),
        other => Err(format!("unknown lifecycle `{other}`")),
    }
}

fn adapters_of(text: &str) -> Result<Vec<Adapter>, String> {
    match text {
        "" | "Not specified" => Ok(Vec::new()),
        list => list.split(',').map(|a| Adapter::parse(a.trim())).collect(),
    }
}
