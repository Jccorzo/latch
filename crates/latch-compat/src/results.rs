//! Result files: `compat/results/<id>/<date>-<os>[-<label>].toml`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::evidence::RecipeRun;
use crate::matrix::{is_plain_https, is_slug, Adapter, Status};
use crate::scenarios::{missing_command, Need, Scenario};

/// One run of the test protocol against one tool on one machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Latch compatibility result")]
pub struct TestResult {
    /// Version of this format. Always 1.
    #[schemars(extend("const" = 1))]
    pub schema_version: u32,
    /// `id` of the tool in matrix.csv. The same as the directory name.
    #[schemars(regex(pattern = "^[a-z0-9]+(-[a-z0-9]+)*$"))]
    pub ade_id: String,
    /// Day of the test, `YYYY-MM-DD`, as a string.
    #[schemars(regex(pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))]
    pub date: String,
    /// Operating system Latch and the tool ran on.
    pub os: Os,
    /// Its name and version, for example `macOS 27.1` or `Ubuntu 26.04`.
    #[schemars(length(min = 1))]
    pub os_version: String,
    /// The status this run earned. `check` compares it with the outcomes.
    pub status: EarnedStatus,
    /// GitHub handle of the tester, without the at sign, or `ci`.
    #[schemars(regex(pattern = "^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$"), length(max = 39))]
    pub tester: String,
    /// Links to a recording, a log or a CI run, https only. At least one, unless
    /// `recipe_run` holds the data of every scenario that was run.
    #[schemars(inner(regex(pattern = "^https://")))]
    pub evidence: Vec<String>,
    /// Adapter under test. Required unless the status is `not_applicable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<Adapter>,
    /// Output of `latch --version`. Required unless the status is `not_applicable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub latch_version: Option<String>,
    /// Version of the tool. Required unless the status is `not_applicable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub ade_version: Option<String>,
    /// What answered: a phone with its app version, or `latch-testphone`.
    /// Required unless the status is `not_applicable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub phone: Option<String>,
    /// The agent that ran inside the tool. Leave out when the tool is itself the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<Harness>,
    /// Why there is nothing to test. Only with the status `not_applicable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_applicable_reason: Option<NotApplicableReason>,
    /// What a user has to know, one sentence each. Required for
    /// `works_with_limits`, empty for `works`. Shown on the tool's page.
    #[serde(default)]
    #[schemars(inner(length(min = 1)))]
    pub limits: Vec<String>,
    /// Anything else worth keeping.
    #[serde(default)]
    pub notes: String,
    /// Outcome of each scenario, by its id in PROTOCOL.md.
    #[serde(default)]
    pub scenarios: BTreeMap<Scenario, ScenarioResult>,
    /// What a recipe's script recorded. It writes this table; nobody types it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_run: Option<RecipeRun>,
}

/// Operating system family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Macos,
    Linux,
    Windows,
}

impl Os {
    pub fn as_str(self) -> &'static str {
        match self {
            Os::Macos => "macos",
            Os::Linux => "linux",
            Os::Windows => "windows",
        }
    }
}

/// The statuses a result can earn. `not_tested` is the lack of a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EarnedStatus {
    Works,
    WorksWithLimits,
    Broken,
    NotApplicable,
}

impl From<EarnedStatus> for Status {
    fn from(status: EarnedStatus) -> Status {
        match status {
            EarnedStatus::Works => Status::Works,
            EarnedStatus::WorksWithLimits => Status::WorksWithLimits,
            EarnedStatus::Broken => Status::Broken,
            EarnedStatus::NotApplicable => Status::NotApplicable,
        }
    }
}

/// The agent inside the tool.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Harness {
    /// For example `Claude Code`.
    #[schemars(length(min = 1))]
    pub name: String,
    #[schemars(length(min = 1))]
    pub version: String,
}

/// Why a tool cannot be tested, ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotApplicableReason {
    /// The project is archived or its makers ended it.
    Abandoned,
    /// The repository or the download is gone.
    Deleted,
    /// It was closed to new users.
    Closed,
    /// It never runs an agent action, so there is nothing to approve.
    NoAgentActions,
}

impl NotApplicableReason {
    pub fn label(self) -> &'static str {
        match self {
            NotApplicableReason::Abandoned => "the project is abandoned",
            NotApplicableReason::Deleted => "the project was deleted",
            NotApplicableReason::Closed => "the project is closed to new users",
            NotApplicableReason::NoAgentActions => "it runs no agent actions that could be approved",
        }
    }
}

/// What happened in one scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScenarioResult {
    pub outcome: Outcome,
    /// Required for every outcome except `pass`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Everything PROTOCOL.md expects was seen.
    Pass,
    /// The purpose was met, with a difference the note describes.
    Limited,
    /// The purpose was not met.
    Fail,
    /// The tool has no such feature, for example no bypass mode.
    NotApplicable,
    /// The scenario was not tried.
    NotRun,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::Limited => "limited",
            Outcome::Fail => "fail",
            Outcome::NotApplicable => "not applicable",
            Outcome::NotRun => "not run",
        }
    }
}

impl TestResult {
    /// The outcome of a scenario. One that is not listed was not run.
    pub fn outcome(&self, scenario: Scenario) -> Outcome {
        self.scenarios.get(&scenario).map_or(Outcome::NotRun, |s| s.outcome)
    }

    /// Everything wrong with this file on its own, including a status its
    /// outcomes do not earn.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.schema_version != 1 {
            problems.push(format!("schema_version is {}, expected 1", self.schema_version));
        }
        if !is_slug(&self.ade_id) {
            problems.push(format!("ade_id `{}` is not a valid id", self.ade_id));
        }
        if !is_date(&self.date) {
            problems.push(format!("date `{}` is not a day written YYYY-MM-DD", self.date));
        }
        if !is_handle(&self.tester) {
            problems.push(format!("tester `{}` is not a GitHub handle or `ci`", self.tester));
        }
        if self.evidence.is_empty() && self.recipe_run.is_none() {
            problems.push("evidence is empty; add at least one link, or attach the run of a recipe".into());
        }
        for link in self.evidence.iter().filter(|link| !is_plain_https(link)) {
            problems.push(format!("evidence `{link}` is not a plain https URL"));
        }
        if self.os_version.trim().is_empty() {
            problems.push("os_version is empty".into());
        }
        if self.limits.iter().any(|limit| limit.trim().is_empty()) {
            problems.push("limits has an empty line".into());
        }
        if let Some(harness) = &self.harness {
            if harness.name.trim().is_empty() || harness.version.trim().is_empty() {
                problems.push("harness needs a name and a version".into());
            }
        }
        for (scenario, result) in &self.scenarios {
            if result.outcome != Outcome::Pass && result.note.trim().is_empty() {
                problems.push(format!("scenario {} is `{}` and needs a note", scenario.id(), result.outcome.label()));
            }
        }
        if self.status == EarnedStatus::NotApplicable {
            if self.not_applicable_reason.is_none() {
                problems.push("status not_applicable needs not_applicable_reason".into());
            }
            if !self.scenarios.is_empty() || self.recipe_run.is_some() {
                problems.push("status not_applicable must not list scenarios".into());
            }
        } else {
            self.tested_problems(&mut problems);
        }
        problems
    }

    fn tested_problems(&self, problems: &mut Vec<String>) {
        if self.not_applicable_reason.is_some() {
            problems.push("not_applicable_reason is only for the status not_applicable".into());
        }
        for (field, value) in
            [("latch_version", &self.latch_version), ("ade_version", &self.ade_version), ("phone", &self.phone)]
        {
            if value.as_deref().unwrap_or_default().trim().is_empty() {
                problems.push(format!("{field} is missing"));
            }
        }
        let Some(adapter) = self.adapter else {
            problems.push("adapter is missing".into());
            return;
        };
        if adapter == Adapter::A8 {
            problems.push("adapter A8 is a migration guide and can only have the status not_applicable".into());
            return;
        }
        if let Some(command) = missing_command(adapter) {
            problems.push(format!("adapter {adapter} cannot have been tested: {command} is not built yet"));
        }
        for (scenario, result) in &self.scenarios {
            match scenario.need(adapter) {
                Need::None => problems.push(format!("scenario {} does not belong to adapter {adapter}", scenario.id())),
                Need::NotYet if result.outcome != Outcome::NotRun => problems.push(format!(
                    "scenario {} is `{}`, but Latch cannot do that yet; only `not_run` is possible",
                    scenario.id(),
                    result.outcome.label()
                )),
                _ => {}
            }
        }
        if let Some(run) = &self.recipe_run {
            problems.extend(run.problems(self));
        }
        let status = Status::from(self.status);
        problems
            .extend(self.unmet(adapter).into_iter().map(|reason| format!("status {status} is not earned: {reason}")));
    }

    /// What stands between the outcomes and the claimed status.
    fn unmet(&self, adapter: Adapter) -> Vec<String> {
        let mut unmet = Vec::new();
        let failed_core: Vec<_> =
            Scenario::ALL.into_iter().filter(|s| s.is_core() && self.outcome(*s) == Outcome::Fail).collect();
        if self.status == EarnedStatus::Broken {
            if failed_core.is_empty() {
                unmet.push("none of the four core scenarios is `fail`".into());
            }
            return unmet;
        }

        let works = self.status == EarnedStatus::Works;
        for scenario in Scenario::ALL {
            let outcome = self.outcome(scenario);
            let required = scenario.need(adapter) == Need::Required;
            let accepted = match outcome {
                Outcome::Pass => true,
                Outcome::NotRun => !required,
                Outcome::Fail => !works && !scenario.is_core(),
                Outcome::Limited => !works && (!scenario.is_core() || scenario == Scenario::TimeoutFallsBack),
                // Only a tool without a bypass mode can skip a required scenario and still have
                // nothing to declare.
                Outcome::NotApplicable => {
                    !required || scenario == Scenario::BypassMode || (!works && !scenario.is_core())
                }
            };
            if !accepted {
                let need = if required { "required " } else { "" };
                unmet.push(format!("{need}scenario {} is `{}`", scenario.id(), outcome.label()));
            }
        }
        if works && !self.limits.is_empty() {
            unmet.push("limits is not empty, use works_with_limits".into());
        }
        if !works && self.limits.is_empty() {
            unmet.push("limits is empty, say what the limits are".into());
        }
        unmet
    }

    /// Results with the same key replace each other over time.
    fn key(&self) -> (Os, Option<Adapter>, Option<&str>) {
        (self.os, self.adapter, self.harness.as_ref().map(|h| h.name.as_str()))
    }
}

/// The newest result of each combination of system, adapter and harness,
/// newest first. These are the ones that count.
pub fn current<'a>(results: impl IntoIterator<Item = &'a TestResult>) -> Vec<&'a TestResult> {
    let mut sorted: Vec<&TestResult> = results.into_iter().collect();
    sorted.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.key().cmp(&b.key())));
    let mut seen = BTreeSet::new();
    sorted.retain(|result| seen.insert(result.key()));
    if sorted.first().is_some_and(|newest| newest.status == EarnedStatus::NotApplicable) {
        sorted.truncate(1);
    } else {
        sorted.retain(|result| result.status != EarnedStatus::NotApplicable);
    }
    sorted
}

/// The status an entry has earned: `not_tested` without results, the common
/// status when all current results agree, and `works_with_limits` when they differ.
pub fn combined_status<'a>(results: impl IntoIterator<Item = &'a TestResult>) -> Status {
    let statuses: BTreeSet<EarnedStatus> = current(results).iter().map(|result| result.status).collect();
    match statuses.len() {
        0 => Status::NotTested,
        1 => statuses.into_iter().next().map_or(Status::NotTested, Status::from),
        _ => Status::WorksWithLimits,
    }
}

/// Two results for the same combination on the same day: which one counts is not defined.
pub fn same_day_duplicates(results: &[&TestResult]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    results
        .iter()
        .filter(|r| !seen.insert((r.date.as_str(), r.key())))
        .map(|r| {
            let adapter = r.adapter.map_or("no adapter", Adapter::as_str);
            format!("two results on {} for {} with {adapter} and the same harness; keep one", r.date, r.os.as_str())
        })
        .collect()
}

/// The JSON Schema of a result file, as committed in `compat/schema/`.
pub fn json_schema() -> String {
    let schema = schemars::schema_for!(TestResult);
    let mut text = serde_json::to_string_pretty(&schema).expect("a schema is always valid JSON");
    text.push('\n');
    text
}

/// A day of the calendar written `YYYY-MM-DD`.
pub(crate) fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    let shape = bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| if i == 4 || i == 7 { *b == b'-' } else { b.is_ascii_digit() });
    if !shape {
        return false;
    }
    let number = |range: std::ops::Range<usize>| text[range].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    (1..=days).contains(&day)
}

fn is_handle(text: &str) -> bool {
    text.len() <= 39 && text.split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}
