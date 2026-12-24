//! Integration pages: one Markdown file per entry, and an index.
//!
//! The same lab always gives the same bytes: no clock, no random order.

use std::fmt::Write;
use std::fs;
use std::path::Path;

use crate::check::Lab;
use crate::matrix::{Adapter, Entry, Lifecycle, Status};
use crate::recipe::Recipe;
use crate::results::{current, NotApplicableReason, Outcome, TestResult};
use crate::scenarios::{Need, Scenario};

/// A generated file: its path under the output directory, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub path: String,
    pub text: String,
}

/// Renders every page, in matrix order, with the index last.
pub fn render(lab: &Lab) -> Vec<Page> {
    let mut pages: Vec<Page> = lab
        .entries
        .iter()
        .map(|entry| Page {
            path: format!("{}.md", entry.docs_slug),
            text: entry_page(
                entry,
                &current(lab.results_of(&entry.id)),
                lab.recipes.iter().find(|recipe| recipe.tool == entry.id),
            ),
        })
        .collect();
    pages.push(Page { path: "index.md".into(), text: index_page(lab) });
    pages
}

/// Writes every page under `out` and returns the number of entries.
pub fn write(lab: &Lab, out: &Path) -> Result<usize, String> {
    for page in render(lab) {
        let path = out.join(&page.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        fs::write(&path, page.text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(lab.entries.len())
}

fn index_page(lab: &Lab) -> String {
    let mut text = format!(
        "# Integrations\n\n{} of {} tested. \"Not tested yet\" means nobody has tried Latch with that tool and \
         recorded the result.\n\n| Tool | Status | Adapter |\n|:--|:--|:--|\n",
        lab.tested(),
        lab.entries.len()
    );
    for entry in &lab.entries {
        let adapter = entry.primary_adapter().map_or("not chosen", Adapter::title);
        let _ = writeln!(
            text,
            "| [{}]({}.md) | {} | {adapter} |",
            escape(&entry.name),
            entry.docs_slug,
            entry.lab_status.label()
        );
    }
    text
}

fn entry_page(entry: &Entry, results: &[&TestResult], recipe: Option<&Recipe>) -> String {
    let mut text = format!("# Latch and {}\n\n", escape(&entry.name));
    match entry.lab_status {
        Status::NotTested => {
            text += "**Status: Not tested yet.** Nobody has tried Latch with this tool and recorded the result. \
                     What follows is what we expect from the tool's description, not what was seen.\n\n";
        }
        Status::NotApplicable => {
            let reason = results.first().and_then(|r| r.not_applicable_reason).map_or("", NotApplicableReason::label);
            let _ = write!(text, "**Status: Not applicable**, because {reason}.\n\n");
        }
        status => {
            let _ = write!(text, "**Status: {}**, for the versions listed below.\n\n", status.label());
        }
    }
    if let Some(url) = &entry.repository {
        let _ = write!(text, "Project: <{url}>\n\n");
    }
    if entry.lifecycle == Lifecycle::Sunset && entry.primary_adapter() != Some(Adapter::A8) {
        text += "The directory lists this project as archived, closed or gone.\n\n";
    }
    if !results.is_empty() {
        results_section(&mut text, results);
    }
    if entry.lab_status != Status::NotApplicable {
        adapter_sections(&mut text, entry, results, recipe);
    }
    text += "---\n\nThis page is generated from the compatibility lab. To add or correct a result, see \
             `compat/README.md` in the Latch repository.\n";
    text
}

fn results_section(text: &mut String, results: &[&TestResult]) {
    text.push_str("## Test results\n\n");
    for result in results {
        let version = |value: &Option<String>| escape(value.as_deref().unwrap_or("not recorded"));
        let _ = write!(text, "### {}, {}\n\n", result.date, escape(&result.os_version));
        let _ = writeln!(text, "- Result: {}", Status::from(result.status).label());
        if let Some(reason) = result.not_applicable_reason {
            let _ = writeln!(text, "- Reason: {}", reason.label());
        } else {
            let _ = writeln!(text, "- Tool version: {}", version(&result.ade_version));
            let _ = writeln!(text, "- Latch version: {}", version(&result.latch_version));
            let _ = writeln!(text, "- Answered from: {}", version(&result.phone));
        }
        if let Some(harness) = &result.harness {
            let _ = writeln!(text, "- Agent inside the tool: {} {}", escape(&harness.name), escape(&harness.version));
        }
        if let Some(adapter) = result.adapter {
            let _ = writeln!(text, "- Adapter: {adapter}, {}", adapter.title());
        }
        let _ = writeln!(text, "- Tested by: {}", escape(&result.tester));
        for link in &result.evidence {
            let _ = writeln!(text, "- Evidence: <{link}>");
        }
        text.push('\n');
        if !result.limits.is_empty() {
            text.push_str("Known limits:\n\n");
            for limit in &result.limits {
                let _ = writeln!(text, "- {}", escape(limit));
            }
            text.push('\n');
        }
        if let Some(adapter) = result.adapter.filter(|_| !result.scenarios.is_empty()) {
            text.push_str("| Scenario | Outcome | Note |\n|:--|:--|:--|\n");
            for scenario in Scenario::ALL.into_iter().filter(|s| !matches!(s.need(adapter), Need::None | Need::NotYet))
            {
                let note = result.scenarios.get(&scenario).map_or("", |s| s.note.as_str());
                let outcome: Outcome = result.outcome(scenario);
                let _ = writeln!(text, "| {} | {} | {} |", scenario.title(), outcome.label(), escape(note));
            }
            text.push('\n');
        }
        if !result.notes.trim().is_empty() {
            let _ = write!(text, "Notes: {}\n\n", escape(&result.notes));
        }
    }
}

fn adapter_sections(text: &mut String, entry: &Entry, results: &[&TestResult], recipe: Option<&Recipe>) {
    let untested = results.is_empty();
    // A test says which adapter was really used. Before one, the matrix says which is planned.
    let adapter = results.first().and_then(|r| r.adapter).or(entry.primary_adapter());
    let Some(adapter) = adapter else {
        text.push_str("## Connection\n\nNobody has chosen an adapter for this tool yet.\n\n");
        return;
    };
    let [expected, setup, planned] = template(adapter);
    let fill = |part: &str| part.replace("{{name}}", &escape(&entry.name));

    if untested {
        let _ = write!(text, "## How we expect it to connect\n\nPlanned adapter: {adapter}, {}.\n\n", adapter.title());
        let _ = write!(text, "{}\n\n", fill(expected));
        if !entry.integration_note.is_empty() {
            let _ = write!(text, "Planned approach: {}.\n\n", escape(&entry.integration_note));
        }
    } else {
        let _ = write!(text, "## Connection\n\nAdapter: {adapter}, {}.\n\n", adapter.title());
    }
    let others: Vec<String> =
        entry.adapters.iter().filter(|a| **a != adapter).map(|a| format!("{a} ({})", a.title())).collect();
    if !others.is_empty() {
        let _ = write!(text, "Other adapters that may apply: {}.\n\n", others.join(", "));
    }

    if adapter == Adapter::A8 {
        return;
    }
    text.push_str("## Setup\n\nLatch has only alpha releases. These steps use what is in the repository today.\n\n");
    // A recipe was written for this tool. The template only knows the adapter.
    if let Some(recipe) = recipe.filter(|r| r.adapter == adapter) {
        let mut steps = recipe.integration.steps.clone();
        if recipe.integration.planned.is_empty() {
            steps.push("Start `latchd`. Run `latch pair`, then `latch away on`.".into());
            steps.push("Ask the agent to run a harmless command, and look for the request.".into());
        }
        if steps.is_empty() {
            text.push_str("Latch cannot be connected to this tool yet.\n\n");
        }
        for (number, step) in steps.iter().enumerate() {
            let _ = writeln!(text, "{}. {}", number + 1, escape_code(step));
        }
        if !steps.is_empty() {
            text.push('\n');
        }
        let planned: Vec<String> =
            recipe.integration.planned.iter().map(|step| format!("- {}", escape_code(step))).collect();
        planned_section(text, &planned.join("\n"));
        let _ = write!(text, "How to test it: `compat/recipes/{}/recipe.toml`.\n\n", recipe.tool);
    } else {
        let _ = write!(text, "{}\n\n", fill(setup));
        planned_section(text, &fill(planned));
    }
}

fn planned_section(text: &mut String, planned: &str) {
    if !planned.is_empty() {
        let _ = write!(text, "Planned, not built yet:\n\n{planned}\n\n");
    }
}

/// The three parts of an adapter's template: what is expected, the steps that
/// exist today, and what is planned.
pub fn template(adapter: Adapter) -> [&'static str; 3] {
    let text = match adapter {
        Adapter::A1 => include_str!("../templates/adapter-a1.md"),
        Adapter::A2 => include_str!("../templates/adapter-a2.md"),
        Adapter::A3 => include_str!("../templates/adapter-a3.md"),
        Adapter::A4 => include_str!("../templates/adapter-a4.md"),
        Adapter::A5 => include_str!("../templates/adapter-a5.md"),
        Adapter::A6 => include_str!("../templates/adapter-a6.md"),
        Adapter::A7 => include_str!("../templates/adapter-a7.md"),
        Adapter::A8 => include_str!("../templates/adapter-a8.md"),
    };
    let (expected, rest) = text.split_once("<!-- setup -->").expect("every template has a setup part");
    let (setup, planned) = rest.split_once("<!-- planned -->").expect("every template has a planned part");
    [expected.trim_start_matches("<!-- expected -->").trim(), setup.trim(), planned.trim()]
}

/// Like [`escape`], but text between backticks stays code.
fn escape_code(text: &str) -> String {
    let parts: Vec<&str> = text.split('`').collect();
    if parts.len().is_multiple_of(2) {
        return escape(text);
    }
    let mut out = String::new();
    for (index, part) in parts.iter().enumerate() {
        if index % 2 == 1 {
            let _ = write!(out, "`{}`", part.split_whitespace().collect::<Vec<_>>().join(" "));
        } else {
            // `escape` trims, so the spaces beside the code are put back.
            let (left, right) = (part.starts_with(char::is_whitespace), part.ends_with(char::is_whitespace));
            let inner = escape(part);
            let _ = write!(
                out,
                "{}{inner}{}",
                if left { " " } else { "" },
                if right && !inner.is_empty() { " " } else { "" }
            );
        }
    }
    out
}

/// Makes contributed text safe on one line of Markdown: it cannot add HTML,
/// links with hidden targets, table cells or line breaks.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        for c in word.chars().filter(|c| !c.is_control()) {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '\\' | '`' | '*' | '_' | '[' | ']' | '|' | '~' | '#' => {
                    out.push('\\');
                    out.push(c);
                }
                _ => out.push(c),
            }
        }
    }
    out
}
