//! Evidence from a recipe's script: the `[recipe_run]` table of a result file
//! and the log beside it.
//!
//! The rule: a person's word is not evidence. A result needs a link to a
//! recording or a log, or the data of a run made by a script of this
//! repository. That data names the commit of Latch, both versions, the model
//! and the time of every round, and the log has to say the same.
//!
//! None of this makes a forged file impossible. It makes a result something a
//! second person can repeat and compare, which is what review is for.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::results::{is_date, Outcome, TestResult};
use crate::scenarios::Scenario;

/// Runs of one scenario that a pass needs.
pub const ROUNDS: usize = 2;

/// What a recipe's script recorded about its run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecipeRun {
    /// The script, from the root of the repository. The one the tool's recipe names.
    pub script: String,
    /// Commit of this repository the Latch programs were built from.
    #[schemars(regex(pattern = "^[0-9a-f]{40}$"))]
    pub latch_commit: String,
    /// No tracked file was changed. Has to be true.
    pub clean_checkout: bool,
    /// The script built the Latch programs itself. Has to be true.
    pub built_by_script: bool,
    /// The model that ran. Not the stand-in that tests the recipes.
    #[schemars(length(min = 1))]
    pub model: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    #[schemars(regex(pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))]
    pub started_at: String,
    #[schemars(regex(pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))]
    pub finished_at: String,
    /// SHA-256 of the log with the same name as the result file and the ending `.log`.
    #[schemars(regex(pattern = "^[0-9a-f]{64}$"))]
    pub log_sha256: String,
    pub rounds: Vec<Round>,
}

/// One run of one scenario.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Round {
    pub scenario: Scenario,
    /// Counts from 1 for each scenario.
    pub round: u32,
    /// `pass`, `limited` or `fail`.
    pub outcome: Outcome,
    #[schemars(regex(pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))]
    pub started_at: String,
    /// How long the round took.
    pub seconds: f64,
    /// Requests for approval that reached the phone in the round's last run of the tool.
    pub requests: u32,
}

impl RecipeRun {
    /// Everything about this table that does not support `result`.
    pub(crate) fn problems(&self, result: &TestResult) -> Vec<String> {
        let mut problems = Vec::new();
        let mut say = |text: String| problems.push(format!("recipe_run: {text}"));
        if !is_hex(&self.latch_commit, 40) {
            say("latch_commit is not a full commit id".into());
        }
        if !is_hex(&self.log_sha256, 64) {
            say("log_sha256 is not a SHA-256 in hexadecimal".into());
        }
        if !self.clean_checkout {
            say("the checkout had changes, so the commit does not say what ran".into());
        }
        if !self.built_by_script {
            say("the script did not build the Latch programs, so the commit does not say what ran".into());
        }
        let model = self.model.trim().to_lowercase();
        if matches!(model.as_str(), "" | "none" | "default") || model.contains("scripted") {
            say(format!("model `{}` does not name a model", self.model));
        }
        let times = [&self.started_at, &self.finished_at];
        for time in times.into_iter().chain(self.rounds.iter().map(|r| &r.started_at)).filter(|t| !is_time(t)) {
            say(format!("`{time}` is not a time written YYYY-MM-DDTHH:MM:SSZ"));
        }
        // The fixed form sorts like the time it means.
        if self.rounds.iter().any(|r| r.started_at < self.started_at || r.started_at > self.finished_at) {
            say("a round started outside the time of the run".into());
        }
        if !self.rounds.windows(2).all(|pair| pair[0].started_at <= pair[1].started_at) {
            say("the rounds are not in the order they ran".into());
        }
        if !self.started_at.starts_with(&result.date) {
            say(format!("the run started at {}, not on {}", self.started_at, result.date));
        }

        let mut rounds: BTreeMap<Scenario, Vec<&Round>> = BTreeMap::new();
        for round in &self.rounds {
            rounds.entry(round.scenario).or_default().push(round);
        }
        for (scenario, rounds) in &rounds {
            let id = scenario.id();
            if !rounds.iter().map(|r| r.round).eq(1..=rounds.len() as u32) {
                say(format!("the rounds of {id} are not numbered 1, 2 and so on"));
            }
            if rounds.iter().any(|r| !(r.seconds > 0.0 && r.seconds.is_finite())) {
                say(format!("a round of {id} took no time"));
            }
            let needs_request = matches!(scenario, Scenario::ApproveRuns | Scenario::DenyBlocks);
            if needs_request && rounds.iter().any(|r| r.outcome == Outcome::Pass && r.requests == 0) {
                say(format!("a round of {id} passed without a request on the phone"));
            }
            let worst = rounds.iter().map(|r| r.outcome).max_by_key(|o| badness(*o)).unwrap_or(Outcome::NotRun);
            if badness(worst) == 3 {
                say(format!("a round of {id} is `{}`, which is no outcome of a round", worst.label()));
            } else if result.outcome(*scenario) != worst {
                let said = result.outcome(*scenario).label();
                say(format!("{id} is `{said}`, but its worst round is `{}`", worst.label()));
            }
            if worst != Outcome::Fail && rounds.len() < ROUNDS {
                say(format!("{id} has {} round, needs {ROUNDS}", rounds.len()));
            }
        }
        if result.evidence.is_empty() {
            for (scenario, outcome) in &result.scenarios {
                let tried = !matches!(outcome.outcome, Outcome::NotRun | Outcome::NotApplicable);
                if tried && !rounds.contains_key(scenario) {
                    say(format!("{} has no rounds; what a person did needs a link in evidence", scenario.id()));
                }
            }
        }
        problems
    }
}

/// Compares the log with the table and the result file.
pub(crate) fn log_problems(log: &[u8], run: &RecipeRun, result: &TestResult) -> Vec<String> {
    let digest: String = Sha256::digest(log).iter().map(|byte| format!("{byte:02x}")).collect();
    if digest != run.log_sha256 {
        return vec!["the log is not the one recipe_run.log_sha256 names".into()];
    }
    let mut lines = Vec::new();
    for (number, line) in String::from_utf8_lossy(log).lines().enumerate() {
        match serde_json::from_str::<Value>(line) {
            Ok(value) => lines.push(value),
            Err(_) => return vec![format!("the log is not JSON in line {}", number + 1)],
        }
    }
    let of = |what: &str| lines.iter().filter(|l| l["what"] == what).collect::<Vec<_>>();
    let (heads, ends) = (of("recipe"), of("end"));
    let ([head], [end]) = (heads.as_slice(), ends.as_slice()) else {
        return vec!["the log needs one `recipe` line and one `end` line".into()];
    };
    let mut problems = Vec::new();
    let text = |value: &Option<String>| Value::from(value.clone().unwrap_or_default());
    for (field, expected) in [
        ("ade_id", Value::from(result.ade_id.clone())),
        ("adapter", Value::from(result.adapter.map_or("", |a| a.as_str()))),
        ("ade_version", text(&result.ade_version)),
        ("latch_version", text(&result.latch_version)),
        ("phone", text(&result.phone)),
        ("os_version", Value::from(result.os_version.clone())),
        ("latch_commit", Value::from(run.latch_commit.clone())),
        ("clean_checkout", Value::from(run.clean_checkout)),
        ("built_by_script", Value::from(run.built_by_script)),
        ("model", Value::from(run.model.clone())),
        ("started_at", Value::from(run.started_at.clone())),
    ] {
        if head[field] != expected {
            problems.push(format!("the log says {field} is {}, not {expected}", head[field]));
        }
    }
    if end["finished_at"] != run.finished_at.as_str() {
        problems.push("the log says another finished_at".into());
    }
    let logged = of("round");
    let same = |(line, round): (&&Value, &Round)| {
        line["scenario"] == round.scenario.id()
            && line["round"] == round.round
            && serde_json::to_value(round.outcome).is_ok_and(|outcome| line["outcome"] == outcome)
            && line["started_at"] == round.started_at.as_str()
            && line["seconds"].as_f64() == Some(round.seconds)
            && line["requests"] == round.requests
    };
    if logged.len() != run.rounds.len() || !logged.iter().zip(&run.rounds).all(same) {
        problems.push("the rounds in the log are not the rounds of recipe_run".into());
    }
    problems
}

/// Orders the outcomes of a round from good to bad. 3 means: no outcome of a round.
fn badness(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Pass => 0,
        Outcome::Limited => 1,
        Outcome::Fail => 2,
        Outcome::NotApplicable | Outcome::NotRun => 3,
    }
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
fn is_time(text: &str) -> bool {
    let Some((day, clock)) = text.split_once('T') else { return false };
    let Some(clock) = clock.strip_suffix('Z') else { return false };
    let parts: Vec<&str> = clock.split(':').collect();
    let below = |part: &str, limit: u32| {
        part.len() == 2 && part.bytes().all(|b| b.is_ascii_digit()) && part.parse().is_ok_and(|n: u32| n < limit)
    };
    is_date(day) && parts.len() == 3 && below(parts[0], 24) && below(parts[1], 60) && below(parts[2], 60)
}
