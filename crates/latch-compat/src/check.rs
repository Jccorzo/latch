//! Loads the lab and lists everything wrong with it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::matrix::{self, Entry, Status};
use crate::private_text;
use crate::results::{combined_status, same_day_duplicates, TestResult};

/// Valid results by entry id.
pub type Results = BTreeMap<String, Vec<TestResult>>;

/// The matrix and the results, with one line per problem.
#[derive(Debug, Default)]
pub struct Lab {
    pub entries: Vec<Entry>,
    /// Only results without a problem of their own. An invalid file earns nothing.
    pub results: Results,
    pub problems: Vec<String>,
}

impl Lab {
    /// Reads `dir` (normally `compat/`) and checks it.
    pub fn load(dir: &Path) -> Lab {
        let mut lab = Lab::default();
        match fs::read_to_string(dir.join("matrix.csv")) {
            Ok(text) => (lab.entries, lab.problems) = matrix::parse(&text),
            Err(e) => lab.problems.push(format!("matrix.csv: {e}")),
        }
        lab.load_results(&dir.join("results"));
        lab.check_statuses();
        lab.check_readme(dir);
        lab.check_private_text(dir);
        lab
    }

    fn load_results(&mut self, dir: &Path) {
        for (name, path) in list(dir, &mut self.problems) {
            // Names starting with an underscore are examples, not results.
            if name.starts_with('_') || name == "README.md" {
                continue;
            }
            if !path.is_dir() {
                self.problems.push(format!("results/{name}: only README.md and one directory per tool belong here"));
                continue;
            }
            let Some(entry) = self.entries.iter().find(|entry| entry.id == name).cloned() else {
                self.problems.push(format!("results/{name}: matrix.csv has no entry with this id"));
                continue;
            };
            let mut valid = Vec::new();
            for (file, path) in list(&path, &mut self.problems) {
                match load_result(&entry, &file, &path) {
                    Ok(result) => valid.push(result),
                    Err(found) => {
                        self.problems.extend(found.into_iter().map(|p| format!("results/{name}/{file}: {p}")))
                    }
                }
            }
            let duplicates = same_day_duplicates(&valid.iter().collect::<Vec<_>>());
            self.problems.extend(duplicates.into_iter().map(|p| format!("results/{name}: {p}")));
            if !valid.is_empty() {
                self.results.insert(name, valid);
            }
        }
    }

    fn check_statuses(&mut self) {
        for entry in &self.entries {
            let earned = combined_status(self.results_of(&entry.id));
            if entry.lab_status == earned {
                continue;
            }
            let id = &entry.id;
            self.problems.push(if earned == Status::NotTested {
                format!("matrix.csv ({id}): lab_status {} has no valid result file in results/{id}/", entry.lab_status)
            } else {
                format!("matrix.csv ({id}): lab_status is {}, but the results say {earned}", entry.lab_status)
            });
        }
    }

    /// The README states how much is tested. It must not drift from the matrix.
    fn check_readme(&mut self, dir: &Path) {
        let line = format!("{} of {} tested", self.tested(), self.entries.len());
        match fs::read_to_string(dir.join("README.md")) {
            Ok(text) if text.contains(&line) => {}
            Ok(_) => self.problems.push(format!("README.md: does not say `{line}`")),
            Err(e) => self.problems.push(format!("README.md: {e}")),
        }
    }

    fn check_private_text(&mut self, dir: &Path) {
        let mut pending = vec![dir.to_path_buf()];
        while let Some(current) = pending.pop() {
            for (_, path) in list(&current, &mut self.problems) {
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                let shown = path.strip_prefix(dir).unwrap_or(&path).display().to_string().replace('\\', "/");
                let text = fs::read(&path).unwrap_or_default();
                for (line, phrase) in private_text::find(&String::from_utf8_lossy(&text)) {
                    self.problems.push(format!("{shown} line {line}: `{phrase}` belongs to private planning"));
                }
            }
        }
    }

    /// Valid results of one entry.
    pub fn results_of(&self, id: &str) -> &[TestResult] {
        self.results.get(id).map_or(&[], Vec::as_slice)
    }

    /// Entries with a verdict from a test. `not_applicable` is not a test.
    pub fn tested(&self) -> usize {
        self.entries.iter().filter(|e| !matches!(e.lab_status, Status::NotTested | Status::NotApplicable)).count()
    }
}

/// Reads one result file and checks it against its place and its entry.
fn load_result(entry: &Entry, file: &str, path: &Path) -> Result<TestResult, Vec<String>> {
    let Some(stem) = file.strip_suffix(".toml") else {
        return Err(vec!["a result file ends in .toml".into()]);
    };
    let text = fs::read_to_string(path).map_err(|e| vec![e.to_string()])?;
    let result = parse_result(&text).map_err(|e| vec![e])?;
    let mut problems = result.problems();
    if result.ade_id != entry.id {
        problems.push(format!("ade_id `{}` is not the directory's id `{}`", result.ade_id, entry.id));
    }
    let expected = format!("{}-{}", result.date, result.os.as_str());
    let label = stem.strip_prefix(expected.as_str());
    if !label.is_some_and(|rest| rest.is_empty() || rest.strip_prefix('-').is_some_and(matrix::is_slug)) {
        problems.push(format!("the file name must be {expected}.toml or {expected}-<label>.toml"));
    }
    if let Some(adapter) = result.adapter.filter(|a| !entry.adapters.contains(a)) {
        problems.push(format!("adapter {adapter} is not in the matrix row; add it there if that is what you tested"));
    }
    if problems.is_empty() {
        Ok(result)
    } else {
        Err(problems)
    }
}

/// Parses a result file. The error is one line.
pub fn parse_result(text: &str) -> Result<TestResult, String> {
    toml::from_str(text).map_err(|e: toml::de::Error| {
        let line = e.span().map(|span| text[..span.start.min(text.len())].lines().count().max(1));
        let place = line.map(|n| format!("near line {n}: ")).unwrap_or_default();
        format!("{place}{}", e.message().replace('\n', " "))
    })
}

/// Names and paths in a directory, sorted, so problems come out in the same order everywhere.
fn list(dir: &Path, problems: &mut Vec<String>) -> Vec<(String, PathBuf)> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            problems.push(format!("{}: {e}", dir.display()));
            return Vec::new();
        }
    };
    let mut found: Vec<_> =
        entries.flatten().map(|entry| (entry.file_name().to_string_lossy().into_owned(), entry.path())).collect();
    found.sort();
    found
}
