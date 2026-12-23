//! Configuration: the user's file, the repository's file, and how they merge.

use std::collections::BTreeMap;
use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

use latch_proto::event::RiskLevel;
use serde::Deserialize;
use toml::de::{DeTable, DeValue};
use toml::Spanned;

use crate::loops::LoopLimits;
use crate::pattern::{glob_match, CommandPattern, PathPattern, PatternError};
use crate::rules::Reason;

/// Largest configuration file that is read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Most patterns that a repository's file may have. Every action is compared
/// with all of them, and a check that takes too long decides nothing.
const MAX_REPOSITORY_PATTERNS: usize = 2_000;

/// Which of the two files a setting or an error comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// `~/.latch/config.toml`
    User,
    /// `.latch.toml` in the repository
    Repository,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    #[error("cannot read {path}: the file is larger than 1 MiB")]
    TooLarge { path: PathBuf },
    /// The file is not valid TOML, or has a key or a value that is not known.
    #[error("{file}, line {line}, column {column}: {message}")]
    Invalid { layer: Layer, file: String, line: usize, column: usize, message: String },
}

/// A policy file that could not be used, from [`Config::load_tightened`]. Its
/// text says what is wrong and what that does to the policy.
#[derive(Debug, thiserror::Error)]
#[error("{error}. {}", self.effect())]
pub struct Problem {
    pub layer: Layer,
    pub error: ConfigError,
}

impl Problem {
    /// What the policy does while the file is broken.
    pub fn effect(&self) -> &'static str {
        match self.layer {
            Layer::User => {
                "Until it is fixed, Latch asks about every action. Deny rules that can still be read stay in force"
            }
            Layer::Repository => {
                "Until it is fixed, your own rules apply and Latch asks about every other action in this repository"
            }
        }
    }
}

/// What to do when nobody answers in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutAction {
    Deny,
    /// Leave the decision to the harness's own prompt.
    FallbackLocal,
}

/// Whether the shims in the user's `PATH` only observe or also guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShimMode {
    Observe,
    Guard,
}

/// The `[general]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct General {
    pub afk_threshold_sec: u64,
    pub local_grace_sec: u64,
    pub default_timeout_action: TimeoutAction,
    pub approval_timeout_min: u64,
    pub redact_secrets: bool,
    /// Actions at or above this level ask, unless a rule allows them.
    pub ask_threshold: RiskLevel,
    /// The same, when the harness runs without its own permission prompts.
    ///
    /// The default is medium, as with prompts. A session without prompts has
    /// no second question to fall back on: a medium-risk action that policy
    /// allows runs with nobody asked. Writing a script and running it is
    /// medium risk, and the script can do what a direct command may not.
    pub bypass_ask_threshold: RiskLevel,
}

impl Default for General {
    fn default() -> Self {
        General {
            afk_threshold_sec: 45,
            local_grace_sec: 30,
            default_timeout_action: TimeoutAction::Deny,
            approval_timeout_min: 30,
            redact_secrets: true,
            ask_threshold: RiskLevel::Medium,
            bypass_ask_threshold: RiskLevel::Medium,
        }
    }
}

/// A time limit of the user that a harness's hook does not wait for. From
/// [`General::unreachable_timeout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreachableTimeout {
    pub approval_timeout_min: u64,
    pub action: TimeoutAction,
    /// How long the daemon can wait before it must answer the hook.
    pub answer_within: Duration,
}

impl UnreachableTimeout {
    /// The largest `approval_timeout_min` that this hook does wait for.
    pub fn longest_effective_min(&self) -> Option<u64> {
        // The limit must end before the hook's, so a whole minute is too long.
        let whole_minutes = self.answer_within.saturating_sub(Duration::from_nanos(1)).as_secs() / 60;
        (whole_minutes > 0).then_some(whole_minutes)
    }
}

impl std::fmt::Display for UnreachableTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let action = match self.action {
            TimeoutAction::Deny => "deny",
            TimeoutAction::FallbackLocal => "fallback_local",
        };
        write!(
            f,
            "`approval_timeout_min = {}` with `default_timeout_action = \"{action}\"` has no effect here: this harness \
             stops waiting after {} seconds, and then its own prompt decides, or a deny when it runs without prompts.",
            self.approval_timeout_min,
            self.answer_within.as_secs(),
        )?;
        match self.longest_effective_min() {
            Some(minutes) => write!(f, " The longest limit that works is {minutes}."),
            None => write!(f, " No limit is short enough."),
        }
    }
}

impl General {
    /// Checks whether the end of `approval_timeout_min`, and so
    /// `default_timeout_action`, can ever be reached for a caller that waits
    /// `caller_wait` at most. For a hook that is the `max_wait_ms` it sends.
    ///
    /// The daemon answers a little before the caller's limit, by a twentieth
    /// of it but one second at most. This counts the same way.
    pub fn unreachable_timeout(&self, caller_wait: Duration) -> Option<UnreachableTimeout> {
        let margin = (caller_wait / 20).clamp(Duration::from_millis(20), Duration::from_secs(1));
        let answer_within = caller_wait.saturating_sub(margin);
        let approval = Duration::from_secs(self.approval_timeout_min.saturating_mul(60));
        (answer_within <= approval).then_some(UnreachableTimeout {
            approval_timeout_min: self.approval_timeout_min,
            action: self.default_timeout_action,
            answer_within,
        })
    }
}

/// A part of Latch that has settings here and needs other code to work. The
/// caller of [`Config::settings_without_effect`] says which ones it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Feature {
    /// `local_grace_sec`
    GracePeriod,
    /// `[loop_detection]`
    LoopDetection,
    /// `[shim]`
    Shim,
    /// The second person that `escalate_paths` was made for. The paths do
    /// have an effect: they always ask, with high risk.
    SecondApprover,
}

impl Feature {
    pub const ALL: &'static [Feature] =
        &[Feature::GracePeriod, Feature::LoopDetection, Feature::Shim, Feature::SecondApprover];

    /// What the settings do not do while the feature is missing.
    pub fn missing_effect(self) -> &'static str {
        match self {
            Feature::GracePeriod => "the grace period is not built yet, so this has no effect",
            Feature::LoopDetection => "loop detection is not built yet, so this has no effect",
            Feature::Shim => "the shim is not built yet, so this has no effect",
            Feature::SecondApprover => {
                "a second approver is not built yet: these paths always ask, and one approval is enough"
            }
        }
    }

    fn of_setting(key: &str) -> Option<Feature> {
        match key {
            "local_grace_sec" => Some(Feature::GracePeriod),
            "enabled"
            | "max_identical_failures"
            | "stdin_deadlock_sec"
            | "max_files_per_turn"
            | "max_deleted_lines_per_turn"
            | "window_sec"
            | "max_files_per_window"
            | "max_tokens_per_window"
            | "max_turns_per_window" => Some(Feature::LoopDetection),
            "shim" => Some(Feature::Shim),
            "escalate_paths" => Some(Feature::SecondApprover),
            _ => None,
        }
    }
}

/// A setting in one of the files that was accepted and needs a [`Feature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureSetting {
    pub feature: Feature,
    pub file: String,
    pub line: usize,
    pub key: String,
}

impl std::fmt::Display for FeatureSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}, line {}: `{}`: {}", self.file, self.line, self.key, self.feature.missing_effect())
    }
}

/// A pattern for tool names. Case is ignored and `*` matches any characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPattern(String);

impl ToolPattern {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn matches(&self, tool: &str) -> bool {
        glob_match(&self.0.to_lowercase(), &tool.to_lowercase())
    }
}

/// Rules of one strength.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    pub tools: Vec<ToolPattern>,
    pub commands: Vec<CommandPattern>,
    /// Always empty for allow rules.
    pub paths: Vec<PathPattern>,
}

/// The `[rules]` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// Run without asking. Only the user's file can add these.
    pub allow: RuleSet,
    /// Always ask, whatever the risk.
    pub ask: RuleSet,
    /// Always ask, and at least high risk.
    pub high_risk: RuleSet,
    /// Never run.
    pub deny: RuleSet,
}

/// The `[shim]` section. Only the user's file is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shim {
    pub mode: ShimMode,
    pub guard_tools: Vec<String>,
}

impl Default for Shim {
    fn default() -> Self {
        Shim { mode: ShimMode::Observe, guard_tools: Vec::new() }
    }
}

/// A setting in the repository's file that was not applied, because it would
/// have loosened the user's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredSetting {
    /// The file, as given to [`Config::load`].
    pub file: String,
    pub key: String,
    pub line: usize,
    pub why: &'static str,
}

impl std::fmt::Display for IgnoredSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}, line {}: `{}` is ignored: {}", self.file, self.line, self.key, self.why)
    }
}

/// The merged configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub general: General,
    pub loops: LoopLimits,
    pub rules: Rules,
    pub shim: Shim,
    /// Paths that always ask, with high risk. They are meant for a second
    /// approver, which does not exist yet: one approval is enough.
    pub escalate_paths: Vec<PathPattern>,
    /// Changed levels, by reason.
    pub risk: BTreeMap<Reason, RiskLevel>,
    /// Show these to the user, so that a repository's author knows why a
    /// setting has no effect.
    pub ignored: Vec<IgnoredSetting>,
    /// Accepted settings that need a feature. Read them with
    /// [`Config::settings_without_effect`].
    pub feature_settings: Vec<FeatureSetting>,
    /// Nothing runs without a question, not even with an allow rule or a
    /// temporary grant. Set while a policy file is broken.
    pub ask_about_everything: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl From<Level> for RiskLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::Low => RiskLevel::Low,
            Level::Medium => RiskLevel::Medium,
            Level::High => RiskLevel::High,
            Level::Critical => RiskLevel::Critical,
        }
    }
}

type Patterns = Option<Vec<Spanned<String>>>;

// The files as written. Every key is optional, and unknown keys are errors.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct File {
    general: FileGeneral,
    loop_detection: FileLoops,
    rules: FileRules,
    risk: BTreeMap<Spanned<String>, Spanned<Level>>,
    shim: Option<Spanned<FileShim>>,
    team: FileTeam,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileGeneral {
    afk_threshold_sec: Option<Spanned<u64>>,
    local_grace_sec: Option<Spanned<u64>>,
    default_timeout_action: Option<Spanned<TimeoutAction>>,
    approval_timeout_min: Option<Spanned<u64>>,
    redact_secrets: Option<Spanned<bool>>,
    ask_threshold: Option<Spanned<Level>>,
    bypass_ask_threshold: Option<Spanned<Level>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileLoops {
    enabled: Option<Spanned<bool>>,
    max_identical_failures: Option<Spanned<u64>>,
    stdin_deadlock_sec: Option<Spanned<u64>>,
    max_files_per_turn: Option<Spanned<u64>>,
    max_deleted_lines_per_turn: Option<Spanned<u64>>,
    window_sec: Option<Spanned<u64>>,
    max_files_per_window: Option<Spanned<u64>>,
    max_tokens_per_window: Option<Spanned<u64>>,
    max_turns_per_window: Option<Spanned<u64>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileRules {
    auto_allow_tools: Patterns,
    auto_allow_bash_prefixes: Patterns,
    ask_tools: Patterns,
    ask_bash_patterns: Patterns,
    ask_paths: Patterns,
    high_risk_bash_patterns: Patterns,
    high_risk_paths: Patterns,
    deny_tools: Patterns,
    deny_bash_patterns: Patterns,
    deny_paths: Patterns,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileShim {
    mode: Option<ShimMode>,
    guard_tools: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileTeam {
    escalate_paths: Patterns,
}

/// One file being applied to the configuration.
struct Source<'s> {
    layer: Layer,
    name: &'s str,
    text: &'s str,
    ignored: Vec<IgnoredSetting>,
    feature_settings: Vec<FeatureSetting>,
}

impl<'s> Source<'s> {
    fn new(layer: Layer, name: &'s str, text: &'s str) -> Self {
        Source { layer, name, text, ignored: Vec::new(), feature_settings: Vec::new() }
    }

    fn position(&self, at: usize) -> (usize, usize) {
        let before = &self.text.as_bytes()[..at.min(self.text.len())];
        let line_start = before.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let line = before.iter().filter(|b| **b == b'\n').count() + 1;
        (line, String::from_utf8_lossy(&before[line_start..]).chars().count() + 1)
    }

    fn error(&self, span: Range<usize>, message: impl Into<String>) -> ConfigError {
        let (line, column) = self.position(span.start);
        ConfigError::Invalid { layer: self.layer, file: self.name.to_owned(), line, column, message: message.into() }
    }

    fn ignore(&mut self, key: &str, span: Range<usize>, why: &'static str) {
        let line = self.position(span.start).0;
        self.ignored.push(IgnoredSetting { file: self.name.to_owned(), key: key.to_owned(), line, why });
    }

    /// Remembers an accepted setting when it needs a feature.
    fn accept(&mut self, key: &str, span: Range<usize>) {
        if let Some(feature) = Feature::of_setting(key) {
            let line = self.position(span.start).0;
            self.feature_settings.push(FeatureSetting {
                feature,
                file: self.name.to_owned(),
                line,
                key: key.to_owned(),
            });
        }
    }

    /// Applies a setting. A repository can only move it in the direction for
    /// which `tightens(old, new)` is true.
    fn set<T: Clone + PartialEq, F: Copy + Into<T>>(
        &mut self,
        key: &str,
        current: &mut T,
        new: Option<Spanned<F>>,
        tightens: fn(T, T) -> bool,
    ) {
        let Some(new) = new else { return };
        let value: T = (*new.get_ref()).into();
        if self.layer == Layer::User || tightens(current.clone(), value.clone()) {
            *current = value;
            self.accept(key, new.span());
        } else if value != *current {
            self.ignore(key, new.span(), "a repository can only tighten the user's policy");
        }
    }

    fn patterns<T>(
        &self,
        key: &str,
        list: Patterns,
        parse: impl Fn(&str) -> Result<T, PatternError>,
    ) -> Result<Vec<T>, ConfigError> {
        let mut parsed = Vec::new();
        for item in list.unwrap_or_default() {
            let pattern = parse(item.get_ref())
                .map_err(|e| self.error(item.span(), format!("invalid pattern in `{key}`: {e}")))?;
            parsed.push(pattern);
        }
        Ok(parsed)
    }

    /// Keeps the allow rules of the user's file, and drops the repository's.
    fn allow<T: PartialEq>(
        &mut self,
        key: &str,
        list: Patterns,
        parse: impl Fn(&str) -> Result<T, PatternError>,
        current: &mut Vec<T>,
    ) -> Result<(), ConfigError> {
        let spans: Vec<_> = list.iter().flatten().map(Spanned::span).collect();
        for (pattern, span) in self.patterns(key, list, parse)?.into_iter().zip(spans) {
            if self.layer == Layer::User {
                current.push(pattern);
            } else if !current.contains(&pattern) {
                self.ignore(key, span, "a repository cannot allow anything; add this rule to your own file");
            }
        }
        Ok(())
    }
}

fn tool_pattern(text: &str) -> Result<ToolPattern, PatternError> {
    match text.trim() {
        "" => Err(PatternError::Empty),
        text => Ok(ToolPattern(text.to_owned())),
    }
}

fn allow_tool_pattern(text: &str) -> Result<ToolPattern, PatternError> {
    tool_pattern(text).and_then(|p| if p.0.starts_with('*') { Err(PatternError::WildcardCommand) } else { Ok(p) })
}

impl Config {
    /// Reads and merges the two files. A file that does not exist counts as
    /// empty. Any other problem is an error, for a command that checks the
    /// files. To judge actions, use [`Config::load_tightened`]: a caller that
    /// replaces the policy after an error here loses the user's deny rules,
    /// also when only the repository's file is broken.
    pub fn load(user_path: Option<&Path>, repo_path: Option<&Path>) -> Result<Config, ConfigError> {
        let read = |path: Option<&Path>| match path {
            Some(path) => read_file(path),
            None => Ok(None),
        };
        let user = read(user_path)?;
        let repo = read(repo_path)?;
        let name = |path: Option<&Path>| path.map(|p| p.display().to_string()).unwrap_or_default();
        Self::merge(user.as_deref().map(|t| (name(user_path), t)), repo.as_deref().map(|t| (name(repo_path), t)))
    }

    /// The same as [`Config::load`], for text that is already in memory.
    pub fn from_strs(user: Option<&str>, repo: Option<&str>) -> Result<Config, ConfigError> {
        Self::merge(user.map(|t| ("config.toml".to_owned(), t)), repo.map(|t| (".latch.toml".to_owned(), t)))
    }

    /// Reads and merges the two files for judging actions. It always gives a
    /// policy, and a broken file never makes that policy weaker:
    ///
    /// - **The repository's file is broken.** The user's policy stays as it
    ///   is, deny rules above all. Nothing else of the broken file is used.
    ///   The file may have had rules that nobody can read now, so every action
    ///   that is not denied asks, whatever allow rules and grants say.
    /// - **The user's file is broken.** The policy is [`Config::locked_down`]
    ///   with the deny rules that can still be read from the file. A
    ///   repository's file still adds its rules.
    ///
    /// The built-in rule that protects Latch is not part of the configuration
    /// and applies in both cases.
    ///
    /// Show the problems to the user.
    pub fn load_tightened(user_path: Option<&Path>, repo_path: Option<&Path>) -> (Config, Vec<Problem>) {
        let read = |path: Option<&Path>| {
            let path = path?;
            let text = read_file(path).transpose()?;
            Some((path.display().to_string(), text))
        };
        Self::merge_tightened(read(user_path), read(repo_path))
    }

    /// The same as [`Config::load_tightened`], for text that is already in
    /// memory.
    pub fn from_strs_tightened(user: Option<&str>, repo: Option<&str>) -> (Config, Vec<Problem>) {
        let file = |name: &str, text: Option<&str>| text.map(|text| (name.to_owned(), Ok(text.to_owned())));
        Self::merge_tightened(file("config.toml", user), file(".latch.toml", repo))
    }

    /// The accepted settings that have no effect, or not all of it, because
    /// the program does not have the feature they belong to. `built` lists the
    /// features that it has.
    pub fn settings_without_effect(&self, built: &[Feature]) -> Vec<&FeatureSetting> {
        self.feature_settings.iter().filter(|setting| !built.contains(&setting.feature)).collect()
    }

    /// The policy to use when nothing else is known: it allows nothing without
    /// asking, also in bypass mode. It has none of the user's deny rules, so
    /// prefer [`Config::load_tightened`].
    pub fn locked_down() -> Config {
        let general =
            General { ask_threshold: RiskLevel::Low, bypass_ask_threshold: RiskLevel::Low, ..General::default() };
        Config { general, ask_about_everything: true, ..Config::default() }
    }

    /// The level of a reason, after changes by the `[risk]` section.
    pub fn level_of(&self, reason: Reason) -> RiskLevel {
        self.risk.get(&reason).cloned().unwrap_or_else(|| reason.default_level())
    }

    fn merge(user: Option<(String, &str)>, repo: Option<(String, &str)>) -> Result<Config, ConfigError> {
        let mut config = Config::default();
        for (layer, file) in [(Layer::User, user), (Layer::Repository, repo)] {
            if let Some((name, text)) = file {
                config.apply(Source::new(layer, &name, text))?;
            }
        }
        Ok(config)
    }

    fn merge_tightened(user: Option<ReadFile>, repo: Option<ReadFile>) -> (Config, Vec<Problem>) {
        let mut config = Config::default();
        let mut problems = Vec::new();
        for (layer, file) in [(Layer::User, user), (Layer::Repository, repo)] {
            let Some((name, text)) = file else { continue };
            let mut readable = None;
            let result = text.and_then(|text| {
                // A file that fails half-way must leave nothing behind.
                let mut next = config.clone();
                let result = next.apply(Source::new(layer, &name, &text)).map(|()| next);
                readable = Some(text);
                result
            });
            match result {
                Ok(next) => config = next,
                Err(error) => {
                    problems.push(Problem { layer, error });
                    if layer == Layer::User {
                        config = Config::locked_down();
                        config.rules.deny = readable.as_deref().map(readable_deny_rules).unwrap_or_default();
                    }
                    config.ask_about_everything = true;
                }
            }
        }
        (config, problems)
    }

    fn apply(&mut self, mut source: Source) -> Result<(), ConfigError> {
        let file: File =
            toml::from_str(source.text).map_err(|e| source.error(e.span().unwrap_or(0..0), e.message().to_owned()))?;
        let s = &mut source;

        for (value, name) in [
            (&file.general.approval_timeout_min, "approval_timeout_min"),
            (&file.loop_detection.max_identical_failures, "max_identical_failures"),
            (&file.loop_detection.window_sec, "window_sec"),
        ] {
            if let Some(value) = value.as_ref().filter(|v| *v.get_ref() == 0) {
                return Err(s.error(value.span(), format!("`{name}` must be at least 1")));
            }
        }
        let from = &file.rules;
        let lists = [
            &from.auto_allow_tools,
            &from.auto_allow_bash_prefixes,
            &from.ask_tools,
            &from.ask_bash_patterns,
            &from.ask_paths,
            &from.high_risk_bash_patterns,
            &from.high_risk_paths,
            &from.deny_tools,
            &from.deny_bash_patterns,
            &from.deny_paths,
            &file.team.escalate_paths,
        ];
        let patterns: usize = lists.iter().map(|list| list.as_ref().map_or(0, Vec::len)).sum();
        if s.layer == Layer::Repository && patterns > MAX_REPOSITORY_PATTERNS {
            let message = format!("a repository can have {MAX_REPOSITORY_PATTERNS} patterns at most, not {patterns}");
            return Err(s.error(0..0, message));
        }

        let general = &mut self.general;
        let lower: fn(u64, u64) -> bool = |old, new| new < old;
        let lower_level: fn(RiskLevel, RiskLevel) -> bool = |old, new| new < old;
        let turn_on: fn(bool, bool) -> bool = |_, new| new;
        // A repository that asks earlier means it for bypass mode as well.
        let repository_threshold = file.general.ask_threshold.as_ref().map(|t| RiskLevel::from(*t.get_ref()));
        s.set("afk_threshold_sec", &mut general.afk_threshold_sec, file.general.afk_threshold_sec, lower);
        s.set("local_grace_sec", &mut general.local_grace_sec, file.general.local_grace_sec, lower);
        s.set(
            "default_timeout_action",
            &mut general.default_timeout_action,
            file.general.default_timeout_action,
            |_, new| new == TimeoutAction::Deny,
        );
        s.set("approval_timeout_min", &mut general.approval_timeout_min, file.general.approval_timeout_min, lower);
        s.set("redact_secrets", &mut general.redact_secrets, file.general.redact_secrets, turn_on);
        s.set("ask_threshold", &mut general.ask_threshold, file.general.ask_threshold, lower_level);
        s.set(
            "bypass_ask_threshold",
            &mut general.bypass_ask_threshold,
            file.general.bypass_ask_threshold,
            lower_level,
        );
        if let (Layer::Repository, Some(level)) = (s.layer, repository_threshold) {
            general.bypass_ask_threshold = general.bypass_ask_threshold.clone().min(level);
        }

        // `None` means no limit, so any limit is tighter.
        let limit: fn(Option<u64>, Option<u64>) -> bool =
            |old, new| old.is_none_or(|old| new.is_some_and(|new| new < old));
        let (loops, from) = (&mut self.loops, file.loop_detection);
        s.set("enabled", &mut loops.enabled, from.enabled, turn_on);
        s.set("max_identical_failures", &mut loops.max_identical_failures, from.max_identical_failures, lower);
        s.set("stdin_deadlock_sec", &mut loops.stdin_deadlock_sec, from.stdin_deadlock_sec, lower);
        s.set("max_files_per_turn", &mut loops.max_files_per_turn, from.max_files_per_turn, lower);
        s.set(
            "max_deleted_lines_per_turn",
            &mut loops.max_deleted_lines_per_turn,
            from.max_deleted_lines_per_turn,
            lower,
        );
        // A longer window counts more, so it is the tighter one.
        s.set("window_sec", &mut loops.window_sec, from.window_sec, |old, new| new > old);
        s.set("max_files_per_window", &mut loops.max_files_per_window, from.max_files_per_window, lower);
        s.set("max_tokens_per_window", &mut loops.max_tokens_per_window, from.max_tokens_per_window, limit);
        s.set("max_turns_per_window", &mut loops.max_turns_per_window, from.max_turns_per_window, limit);

        let (rules, from) = (&mut self.rules, file.rules);
        s.allow("auto_allow_tools", from.auto_allow_tools, allow_tool_pattern, &mut rules.allow.tools)?;
        s.allow(
            "auto_allow_bash_prefixes",
            from.auto_allow_bash_prefixes,
            CommandPattern::for_allow,
            &mut rules.allow.commands,
        )?;
        let command = CommandPattern::for_restriction;
        rules.ask.tools.extend(s.patterns("ask_tools", from.ask_tools, tool_pattern)?);
        rules.ask.commands.extend(s.patterns("ask_bash_patterns", from.ask_bash_patterns, command)?);
        rules.ask.paths.extend(s.patterns("ask_paths", from.ask_paths, PathPattern::parse)?);
        rules.high_risk.commands.extend(s.patterns(
            "high_risk_bash_patterns",
            from.high_risk_bash_patterns,
            command,
        )?);
        rules.high_risk.paths.extend(s.patterns("high_risk_paths", from.high_risk_paths, PathPattern::parse)?);
        rules.deny.tools.extend(s.patterns("deny_tools", from.deny_tools, tool_pattern)?);
        rules.deny.commands.extend(s.patterns("deny_bash_patterns", from.deny_bash_patterns, command)?);
        rules.deny.paths.extend(s.patterns("deny_paths", from.deny_paths, PathPattern::parse)?);
        if let Some(first) = file.team.escalate_paths.iter().flatten().next() {
            s.accept("escalate_paths", first.span());
        }
        self.escalate_paths.extend(s.patterns("escalate_paths", file.team.escalate_paths, PathPattern::parse)?);

        for (name, level) in file.risk {
            let Some(reason) = Reason::from_name(name.get_ref()) else {
                return Err(s.error(name.span(), format!("unknown risk reason `{}` in `[risk]`", name.get_ref())));
            };
            let (old, new) = (self.level_of(reason), RiskLevel::from(*level.get_ref()));
            if new < old && reason.is_fixed() {
                return Err(s.error(level.span(), format!("the level of `{}` cannot be lowered", reason.as_str())));
            }
            if s.layer == Layer::User || new >= old {
                self.risk.insert(reason, new);
            } else {
                s.ignore(reason.as_str(), level.span(), "a repository cannot lower a risk level");
            }
        }

        if let Some(shim) = file.shim {
            if s.layer == Layer::User {
                s.accept("shim", shim.span());
                let shim = shim.into_inner();
                self.shim.mode = shim.mode.unwrap_or(self.shim.mode);
                self.shim.guard_tools = shim.guard_tools.unwrap_or_default();
            } else {
                s.ignore("shim", shim.span(), "only your own file can configure the shim");
            }
        }
        self.ignored.append(&mut source.ignored);
        self.feature_settings.append(&mut source.feature_settings);
        Ok(())
    }
}

/// The name of a file and what reading it gave.
type ReadFile = (String, Result<String, ConfigError>);

/// The deny rules of a file that is not valid as a whole. Whatever does not
/// look like one is left out.
fn readable_deny_rules(text: &str) -> RuleSet {
    let (table, _) = DeTable::parse_recoverable(text);
    let list = |key: &str| -> Vec<&str> {
        let Some(DeValue::Table(rules)) = table.get_ref().get("rules").map(Spanned::get_ref) else { return Vec::new() };
        let Some(DeValue::Array(items)) = rules.get(key).map(Spanned::get_ref) else { return Vec::new() };
        items.iter().filter_map(|item| item.get_ref().as_str()).collect()
    };
    RuleSet {
        tools: list("deny_tools").into_iter().filter_map(|text| tool_pattern(text).ok()).collect(),
        commands: list("deny_bash_patterns")
            .into_iter()
            .filter_map(|text| CommandPattern::for_restriction(text).ok())
            .collect(),
        paths: list("deny_paths").into_iter().filter_map(|text| PathPattern::parse(text).ok()).collect(),
    }
}

fn read_file(path: &Path) -> Result<Option<String>, ConfigError> {
    let error = |source| ConfigError::Read { path: path.to_owned(), source };
    match std::fs::metadata(path) {
        // A link that leads nowhere is there, but its rules are missing.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && std::fs::symlink_metadata(path).is_err() => {
            return Ok(None);
        }
        Err(e) => return Err(error(e)),
        // A repository can hold a link to a device or a pipe, and reading that
        // may never end.
        Ok(metadata) if !metadata.is_file() => return Err(error(std::io::Error::other("it is not a regular file"))),
        Ok(_) => {}
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path).and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)).map_err(error)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(ConfigError::TooLarge { path: path.to_owned() });
    }
    let text = String::from_utf8(bytes).map_err(|e| error(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    Ok(Some(text))
}
