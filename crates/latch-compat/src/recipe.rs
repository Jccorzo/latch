//! Recipes: `compat/recipes/<tool>/recipe.toml` says how one tool is
//! installed, connected and tested, and which parts a script can do.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::{from_toml, list};
use crate::matrix::{is_plain_https, is_slug, Adapter, Entry};
use crate::results::is_date;
use crate::scenarios::{missing_command, Need, Scenario};

/// Commands of `latch` that print "not built yet". A test compares this list
/// with `docs/commands.md`.
pub const NOT_BUILT: [&str; 7] = ["codex-server", "acp-wrap", "mcp-gate", "run", "shim", "login", "upgrade"];

/// The harnesses `latch hook` knows. The library has more than the command.
pub const HOOKS: [&str; 2] = ["claude", "codex"];

/// How to test one tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Latch compatibility recipe")]
pub struct Recipe {
    /// Version of this format. Always 1.
    #[schemars(extend("const" = 1))]
    pub schema_version: u32,
    /// `id` of the tool in matrix.csv. The same as the directory name.
    #[schemars(regex(pattern = "^[a-z0-9]+(-[a-z0-9]+)*$"))]
    pub tool: String,
    /// The recipe is for a kind of program and not for a tool of the matrix. It gives no result.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub generic: bool,
    /// The adapter it tests: the first one of the tool's row in the matrix.
    pub adapter: Adapter,
    /// Day the facts below were last checked, `YYYY-MM-DD`.
    #[schemars(regex(pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))]
    pub checked: String,
    pub state: State,
    /// What has to be built first. Only with the state `waiting`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waiting_for: String,
    /// The script that runs the automated scenarios, from the root of the repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// Other files of the repository the script needs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses: Vec<String>,
    pub install: Install,
    pub integration: Integration,
    pub account: Account,
    pub run: Run,
    pub scenarios: Scenarios,
    pub facts: Facts,
}

/// Whether the recipe can be followed with the Latch in this repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The script runs today.
    Runnable,
    /// A person can follow it today; there is no script.
    Manual,
    /// Latch still lacks something the recipe needs.
    Waiting,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Runnable => "runnable",
            State::Manual => "manual",
            State::Waiting => "waiting",
        }
    }
}

/// How to install the tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Install {
    #[schemars(length(min = 1))]
    pub command: String,
    /// The page or registry entry the command comes from.
    #[schemars(regex(pattern = "^https://"))]
    pub source: String,
    #[schemars(length(min = 1))]
    pub version_command: String,
    /// What that printed on the day the recipe was checked. Left out when nobody ran it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version_seen: String,
}

/// How to connect Latch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Integration {
    /// Steps that work today, in order.
    #[serde(default)]
    pub steps: Vec<String>,
    /// Steps that need something that is not built.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub planned: Vec<String>,
}

/// What the tool's own service needs. Nothing here is ever a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Account {
    #[schemars(length(min = 1))]
    pub needs: String,
    /// Names of the environment variables the script takes a key from. One is enough.
    #[serde(default)]
    #[schemars(inner(regex(pattern = "^[A-Z][A-Z0-9_]*$")))]
    pub variables: Vec<String>,
}

/// How to make the tool do one thing without a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Run {
    #[schemars(length(min = 1))]
    pub command: String,
    /// Variables the tool documents for the place of its configuration. A script needs one.
    #[serde(default)]
    #[schemars(inner(regex(pattern = "^[A-Z][A-Z0-9_]*$")))]
    pub config_variables: Vec<String>,
}

/// Who does which scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Scenarios {
    /// Done by the script.
    #[serde(default)]
    pub automated: Vec<Scenario>,
    /// Need a person.
    #[serde(default)]
    pub person: Vec<Scenario>,
    /// Cannot pass with this tool, with the reason. Never one of the four core scenarios.
    #[serde(default)]
    pub not_possible: BTreeMap<Scenario, String>,
}

/// Where the content of the recipe comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// Seen by running the tool, without an account and without a model.
    #[serde(default)]
    pub seen: Vec<String>,
    /// Read in the tool's documentation or its help text.
    #[serde(default)]
    pub read: Vec<String>,
    /// Not checked. Each one starts with "To verify:".
    #[serde(default)]
    pub to_verify: Vec<String>,
}

/// Reads every recipe under `compat`. Returns the ones without a problem, in
/// the order of their directories, and one line per problem.
pub fn load(compat: &Path, entries: &[Entry]) -> (Vec<Recipe>, Vec<String>) {
    let (mut recipes, mut problems) = (Vec::new(), Vec::new());
    // Scripts are named from the root of the repository, which holds `compat`.
    let absolute = compat.canonicalize().unwrap_or_else(|_| compat.to_path_buf());
    let root = absolute.parent().unwrap_or(&absolute);
    for (name, path) in list(&compat.join("recipes"), &mut problems) {
        // Names starting with an underscore are shared code.
        if name.starts_with('_') {
            continue;
        }
        let file = path.join("recipe.toml");
        let found = match fs::read_to_string(&file) {
            Err(e) => vec![e.to_string()],
            Ok(text) => match from_toml::<Recipe>(&text) {
                Err(e) => vec![e],
                Ok(recipe) => {
                    let found = recipe.problems(&name, entries, root);
                    if found.is_empty() {
                        recipes.push(recipe);
                    }
                    found
                }
            },
        };
        problems.extend(found.into_iter().map(|p| format!("recipes/{name}/recipe.toml: {p}")));
    }
    (recipes, problems)
}

impl Recipe {
    fn problems(&self, directory: &str, entries: &[Entry], root: &Path) -> Vec<String> {
        let mut problems = Vec::new();
        let mut say = |text: String| problems.push(text);
        if self.schema_version != 1 {
            say(format!("schema_version is {}, expected 1", self.schema_version));
        }
        if self.tool != directory || !is_slug(&self.tool) {
            say(format!("tool `{}` is not the directory's name `{directory}`", self.tool));
        }
        match (self.generic, entries.iter().find(|e| e.id == self.tool)) {
            (false, None) => say(format!("matrix.csv has no entry `{}`", self.tool)),
            (true, Some(_)) => say(format!("`{}` is in matrix.csv, so the recipe is not generic", self.tool)),
            (false, Some(entry)) if entry.primary_adapter() != Some(self.adapter) => {
                let row = entry.primary_adapter().map_or("none", Adapter::as_str);
                say(format!("adapter is {}, but the matrix row starts with {row}", self.adapter));
            }
            _ => {}
        }
        if !is_date(&self.checked) {
            say(format!("checked `{}` is not a day written YYYY-MM-DD", self.checked));
        }
        if !is_plain_https(&self.install.source) {
            say(format!("install.source `{}` is not a plain https URL", self.install.source));
        }
        for (field, value) in [
            ("install.command", &self.install.command),
            ("install.version_command", &self.install.version_command),
            ("account.needs", &self.account.needs),
            ("run.command", &self.run.command),
        ] {
            if value.trim().is_empty() {
                say(format!("{field} is empty"));
            }
        }
        for name in self.account.variables.iter().chain(&self.run.config_variables) {
            let plain = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
            if name.is_empty() || !name.bytes().all(plain) {
                say(format!("`{name}` is not the name of an environment variable"));
            }
        }
        for line in self.facts.to_verify.iter().filter(|line| !line.starts_with("To verify: ")) {
            say(format!("facts.to_verify: `{line}` does not start with `To verify: `"));
        }
        self.state_problems(&mut say);
        self.scenario_problems(&mut say);
        self.file_problems(root, &mut say);
        problems
    }

    fn state_problems(&self, say: &mut dyn FnMut(String)) {
        let waiting = self.state == State::Waiting;
        if waiting == self.waiting_for.trim().is_empty() {
            say("waiting_for belongs to the state `waiting`, and only to it".into());
        }
        if !waiting {
            if let Some(command) = missing_command(self.adapter) {
                say(format!("adapter {} needs {command}, which is not built; the state is `waiting`", self.adapter));
            }
            if self.integration.steps.is_empty() {
                say("integration.steps is empty".into());
            }
            if !self.integration.planned.is_empty() {
                say("a recipe with planned steps is `waiting`".into());
            }
        }
        for step in &self.integration.steps {
            if let Some(command) = unbuilt_command(step) {
                say(format!("integration.steps uses `{command}`, which is not built; move it to planned"));
            }
        }
        if self.state == State::Runnable && self.script.is_none() {
            say("a runnable recipe needs a script; without one it is `manual`".into());
        }
        if self.state == State::Manual && self.script.is_some() {
            say("a recipe with a script is `runnable` or `waiting`".into());
        }
    }

    fn scenario_problems(&self, say: &mut dyn FnMut(String)) {
        let Scenarios { automated, person, not_possible } = &self.scenarios;
        if self.script.is_some() == automated.is_empty() {
            say("scenarios.automated and script need each other".into());
        }
        let mut seen = BTreeSet::new();
        for scenario in automated.iter().chain(person).chain(not_possible.keys()) {
            let id = scenario.id();
            if !seen.insert(*scenario) {
                say(format!("scenario {id} is listed twice"));
            }
            match scenario.need(self.adapter) {
                Need::None => say(format!("scenario {id} does not belong to adapter {}", self.adapter)),
                Need::NotYet => say(format!("scenario {id} cannot be run yet; leave it out")),
                Need::Required | Need::Optional => {}
            }
        }
        for (scenario, reason) in not_possible {
            if scenario.is_core() {
                say(format!("core scenario {} cannot be not_possible", scenario.id()));
            }
            if reason.trim().is_empty() {
                say(format!("scenarios.not_possible.{} needs a reason", scenario.id()));
            }
        }
        for scenario in Scenario::ALL {
            if scenario.need(self.adapter) == Need::Required && !seen.contains(&scenario) {
                say(format!("required scenario {} is not listed", scenario.id()));
            }
        }
    }

    fn file_problems(&self, root: &Path, say: &mut dyn FnMut(String)) {
        if self.script.is_some() && self.run.config_variables.is_empty() {
            say("a script needs run.config_variables, so that it stays away from the user's configuration".into());
        }
        let own = format!("compat/recipes/{}/", self.tool);
        for (is_script, file) in self.script.iter().map(|f| (true, f)).chain(self.uses.iter().map(|f| (false, f))) {
            let parts_ok = file.split('/').all(|part| !matches!(part, "" | "." | "..")) && !file.contains('\\');
            if !parts_ok || (is_script && !file.starts_with(&own)) {
                say(format!("`{file}` is not a path under {own}"));
                continue;
            }
            match fs::metadata(root.join(file)) {
                Ok(found) if !found.is_file() => say(format!("`{file}` is not a file")),
                Ok(found) if is_script && !is_executable(&found) => say(format!("`{file}` is not executable")),
                Ok(_) => {}
                Err(e) => say(format!("`{file}`: {e}")),
            }
        }
    }

    /// The recipe as text for a terminal.
    pub fn to_text(&self) -> String {
        let mut text = format!("{} ({}, {})\n", self.tool, self.adapter.as_str(), self.state.as_str());
        let mut part = |title: &str, lines: Vec<String>| {
            if !lines.is_empty() {
                let _ = write!(text, "\n{title}\n");
                lines.iter().for_each(|line| {
                    let _ = writeln!(text, "  {line}");
                });
            }
        };
        let some = |line: &str| if line.is_empty() { vec![] } else { vec![line.to_string()] };
        let numbered = |lines: &[String]| lines.iter().enumerate().map(|(i, l)| format!("{}. {l}", i + 1)).collect();
        let ids = |list: &[Scenario]| list.iter().map(|s| s.id().to_string()).collect::<Vec<_>>();
        part("Waiting for", some(&self.waiting_for));
        part("Install the tool", vec![self.install.command.clone(), format!("source: {}", self.install.source)]);
        let version = if self.install.version_seen.is_empty() { "nobody ran it" } else { &self.install.version_seen };
        part("Version", vec![format!("{} (seen on {}: {version})", self.install.version_command, self.checked)]);
        part("Connect Latch", numbered(&self.integration.steps));
        part("Planned, not built", numbered(&self.integration.planned));
        part("Account", vec![self.account.needs.clone()]);
        part("A key is read from one of", self.account.variables.clone());
        part("Run without a person", some(&self.run.command));
        let script = self.script.iter().map(|script| match self.generic {
            true => format!("{script} --all"),
            false => format!("{script} --all --repeat 2 --result FILE.toml"),
        });
        part("Script", script.collect());
        part("Scenarios the script does", ids(&self.scenarios.automated));
        part("Scenarios for a person", ids(&self.scenarios.person));
        let reasons = self.scenarios.not_possible.iter().map(|(s, reason)| format!("{}: {reason}", s.id()));
        part("Not possible with this tool", reasons.collect());
        part("Seen here", self.facts.seen.clone());
        part("Read in documentation", self.facts.read.clone());
        part("Not checked", self.facts.to_verify.clone());
        text
    }
}

/// The first command in `text` that this version of Latch does not have.
pub fn unbuilt_command(text: &str) -> Option<String> {
    let words: Vec<&str> =
        text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))).collect();
    words.windows(3).chain(words.windows(2).last()).find_map(|part| match part {
        ["latch", command, ..] if NOT_BUILT.contains(command) => Some(format!("latch {command}")),
        ["latch", "hook", name] if !name.is_empty() && !HOOKS.contains(name) => Some(format!("latch hook {name}")),
        _ => None,
    })
}

#[cfg(unix)]
fn is_executable(file: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    file.permissions().mode() & 0o111 != 0
}

/// Other systems do not have the bit.
#[cfg(not(unix))]
fn is_executable(_: &fs::Metadata) -> bool {
    true
}

/// The JSON Schema of a recipe, as committed in `compat/schema/`.
pub fn json_schema() -> String {
    let mut text = serde_json::to_string_pretty(&schemars::schema_for!(Recipe)).expect("a schema is always valid JSON");
    text.push('\n');
    text
}
