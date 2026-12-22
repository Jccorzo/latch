//! Scores an action: finds the reasons that apply to each command and path.

use std::sync::LazyLock;

use latch_proto::local::ActionInput;
use serde_json::Value;

use crate::analysis::{self, base_name, interpreter, is_known, operands, option_value, Input, Invocation, Layer, Line};
use crate::paths::{self, Access, Base, PathUse, Places, Reach, Resolved};
use crate::pattern::{glob_match, is_flag, operands_match, PathPattern};
use crate::rules::{self, one_of, CommandRule, Reason, ToolKind};
use crate::shell::{RedirectKind, Word};
use crate::tamper;

/// Deleting more lines than this is high risk.
const MANY_LINES: usize = 100;

/// One command, or the whole action for a tool that is not a shell.
#[derive(Debug, Clone, Default)]
pub(crate) struct Part {
    pub reasons: Vec<Reason>,
    pub layers: Vec<Layer>,
    /// Allow rules may cover this part, if they match a layer.
    pub allow: bool,
    pub paths: Vec<PathUse>,
}

impl Part {
    pub fn add(&mut self, reason: Reason) {
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }
}

/// The result of looking at an action, before the configuration is applied.
#[derive(Debug, Clone)]
pub(crate) struct Analysis {
    pub parts: Vec<Part>,
    /// The action runs commands, so command rules apply to it.
    pub is_command: bool,
}

pub(crate) fn analyse(action: &ActionInput, places: &Places) -> Analysis {
    let kind = rules::tool_kind(&action.tool);
    let from_args = action.args.as_ref().map(command_arguments).unwrap_or_default();
    let is_patch = |text: &str| kind == ToolKind::Edit && text.trim_start().starts_with("*** Begin Patch");
    let mut parts = Vec::new();
    let mut is_command = false;

    // The harness runs what is in the arguments. When it also sent a separate
    // command text, both are examined, in case they differ.
    let command = action.command.as_deref().filter(|c| !c.trim().is_empty());
    match command {
        Some(text) if is_patch(text) => {}
        Some(text) => {
            is_command = true;
            parts.extend(score_line(text, places));
        }
        None => {}
    }
    if kind == ToolKind::Shell || (kind == ToolKind::Unknown && command.is_none()) {
        for argument in &from_args {
            is_command = true;
            match argument {
                CommandArgument::Line(line) if Some(line.as_str()) == command => {}
                CommandArgument::Line(line) => parts.extend(score_line(line, places)),
                CommandArgument::Vector(argv) => {
                    parts.extend(score_parsed(&analysis::analyse_argv(argv), &argv.join(" "), places));
                }
            }
        }
    }
    if kind == ToolKind::Shell && parts.is_empty() {
        is_command = true;
        parts.push(Part { reasons: vec![Reason::UnparsedCommand], ..Default::default() });
    }
    if kind != ToolKind::Shell {
        parts.push(score_tool(kind, action, places));
    }
    if asks_for_wider_permissions(&action.tool, action.args.as_ref()) {
        parts.push(Part { reasons: vec![Reason::WiderPermissions], ..Default::default() });
    }
    if places.reach(&places.resolve(&places.cwd, ".")) == Some(Reach::Inside) {
        // Every relative path is one of Latch's files.
        parts.push(Part { reasons: vec![Reason::LatchTampering], ..Default::default() });
    }
    Analysis { parts, is_command }
}

enum CommandArgument {
    Line(String),
    Vector(Vec<String>),
}

/// Commands in structured arguments, under the names harnesses use.
fn command_arguments(args: &Value) -> Vec<CommandArgument> {
    let Value::Object(map) = args else { return Vec::new() };
    let mut found = Vec::new();
    for key in ["command", "cmd", "script", "commands", "argv"] {
        match map.get(key) {
            Some(Value::String(line)) => found.push(CommandArgument::Line(line.clone())),
            Some(Value::Array(items)) => {
                let words: Option<Vec<String>> = items.iter().map(|i| i.as_str().map(str::to_owned)).collect();
                match words {
                    Some(lines) if key == "commands" => found.extend(lines.into_iter().map(CommandArgument::Line)),
                    Some(argv) => found.push(CommandArgument::Vector(argv)),
                    // An unterminated quote never parses.
                    None => found.push(CommandArgument::Line("'".to_owned())),
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => found.push(CommandArgument::Line("'".to_owned())),
        }
    }
    found
}

fn score_line(line: &str, places: &Places) -> Vec<Part> {
    score_parsed(&analysis::analyse_line(line), line, places)
}

fn score_parsed(line: &Line, text: &str, places: &Places) -> Vec<Part> {
    let mut parts = score_all(&line.invocations, line.has_loops, places);
    let directories = Directories { places, bases: vec![places.cwd.clone()] };
    let mut reasons = tamper::score_together(&line.invocations, &line.list_words, &directories);
    // The parser gave up on some of it, so the text itself has to do.
    let is_unparsed = parts.iter().any(|part| part.reasons.contains(&Reason::UnparsedCommand));
    if is_unparsed && tamper::mentions(text, places).is_tampering() {
        reasons.push(Reason::LatchTampering);
    }
    if !reasons.is_empty() {
        parts.push(Part { reasons, ..Default::default() });
    }
    parts
}

/// Directories the commands of a line may run in. `cd` adds to the set and
/// never removes from it, because the command may fail or run in a subshell.
/// Only a command that is sure to run after a `cd`, as in `cd dir && command`,
/// is scored with the new directory alone.
#[derive(Clone)]
pub(crate) struct Directories<'p> {
    pub places: &'p Places,
    pub bases: Vec<Base>,
}

impl Directories<'_> {
    fn follow(&mut self, invocation: &Invocation) {
        // Not knowing the directory already gives the highest score.
        if !matches!(invocation.name.as_str(), "cd" | "pushd" | "popd" | "chdir") || self.bases.contains(&Base::Unknown)
        {
            return;
        }
        let target = invocation.args.iter().find(|w| w.text != "--" && !is_flag(&w.text));
        for base in self.targets(target, invocation.name == "popd") {
            if !self.bases.contains(&base) {
                self.bases.push(base);
            }
        }
    }

    /// Where a change to `target` leads, from every directory in the set.
    fn targets(&self, target: Option<&Word>, is_unknown: bool) -> Vec<Base> {
        let known = target.is_none_or(|w| (!w.dynamic || is_known_variable(&w.text)) && !w.glob && w.text != "-");
        let mut next = Vec::new();
        if !known || is_unknown || self.bases.len() >= 8 || self.bases.contains(&Base::Unknown) {
            next.push(Base::Unknown);
        } else {
            let text = target.map_or("~", |w| w.text.as_str());
            for base in &self.bases {
                let resolved = self.places.resolve(base, text);
                next.push(match (base, &resolved.in_repository) {
                    (Base::Unstated, Some(_)) => Base::Unstated,
                    _ => Base::Known(resolved.components),
                });
            }
        }
        next
    }

    pub fn resolve(&self, text: &str) -> Vec<Resolved> {
        self.bases.iter().map(|base| self.places.resolve(base, text)).collect()
    }

    fn all_inside(&self) -> bool {
        self.bases.iter().all(|base| self.places.is_inside(base))
    }
}

fn score_all(invocations: &[Invocation], has_loops: bool, places: &Places) -> Vec<Part> {
    let mut directories = Directories { places, bases: vec![places.cwd.clone()] };
    if has_loops {
        // A later `cd` can affect an earlier command.
        for _ in 0..2 {
            invocations.iter().for_each(|i| directories.follow(i));
        }
    }
    let mut downloads: Vec<String> = Vec::new();
    let mut parts = Vec::new();
    for invocation in invocations {
        let mut part = match &invocation.entered {
            // An absolute target does not depend on where the line started.
            Some(target) => score(invocation, &Directories { places, bases: directories.targets(Some(target), false) }),
            None => score(invocation, &directories),
        };
        if runs_download(invocation, &downloads) {
            part.add(Reason::NetworkPipeToShell);
        }
        downloads.extend(downloaded_files(invocation));
        directories.follow(invocation);
        parts.push(part);
    }
    parts
}

fn score(invocation: &Invocation, directories: &Directories) -> Part {
    let messages = message_arguments(invocation);
    let mut part = Part {
        reasons: Vec::new(),
        layers: invocation.layers.clone(),
        allow: directories.all_inside(),
        paths: collect_paths(invocation, directories, &messages),
    };
    invocation.findings.iter().for_each(|r| part.add(*r));
    score_variables(invocation, &mut part);
    score_redirects(invocation, &mut part);
    if !invocation.handled {
        score_command(invocation, &mut part, directories);
    } else if invocation.findings.contains(&Reason::RunsScript) {
        let texts: Vec<String> = invocation.args.iter().map(|w| w.text.clone()).collect();
        score_targets(&texts, false, false, &mut part);
    }
    if !one_of(rules::TEXT_COMMANDS, &invocation.name) || invocation.name == "test" {
        score_arguments(invocation, &mut part);
    }
    // Listing or testing a name does not show what the file holds.
    let only_names = one_of(rules::NAME_COMMANDS, &invocation.name);
    score_paths(&mut part, only_names);
    tamper::score(invocation, directories, &messages, &mut part);
    for possible in &invocation.possible {
        let hidden = score(possible, directories);
        for reason in hidden.reasons {
            if reason.default_level().requires_biometric() {
                part.add(reason);
            }
        }
        part.layers.extend(hidden.layers.into_iter().map(|layer| Layer { allow: false, ..layer }));
    }
    part
}

/// Whether text is only a variable with a well-known meaning, and a suffix.
fn is_known_variable(text: &str) -> bool {
    ["$HOME", "${HOME}", "$PWD", "${PWD}", "$TMPDIR", "${TMPDIR}"].iter().any(|name| {
        text.strip_prefix(name)
            .is_some_and(|rest| (rest.is_empty() || rest.starts_with('/')) && !rest.contains(['$', '`', '{']))
    })
}

fn is_unknown(word: &Word) -> bool {
    word.dynamic && !is_known_variable(&word.text)
}

fn mentions(text: &str, names: &[&str]) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric()).any(|token| names.contains(&token.to_lowercase().as_str()))
}

const PRODUCTION: &[&str] = &["prod", "production", "prd"];
/// Without an option that names an environment, `deploy` is a hint as well.
const PRODUCTION_HINTS: &[&str] = &["prod", "production", "prd", "deploy"];
const MIGRATION: &[&str] = &["migrate", "migration", "migrations", "migrator"];

fn score_variables(invocation: &Invocation, part: &mut Part) {
    for assignment in &tamper::assignments(invocation) {
        let harmless = one_of(rules::HARMLESS_VARIABLES, &assignment.name);
        if !harmless {
            part.allow = false;
            if one_of(rules::DANGEROUS_VARIABLES, &assignment.name) {
                part.add(Reason::EnvironmentInjection);
            }
        }
        if assignment.name != "NODE_ENV" && mentions(&assignment.value.text, PRODUCTION) {
            part.add(Reason::ProductionFlagCandidate);
        }
    }
}

fn score_redirects(invocation: &Invocation, part: &mut Part) {
    for redirect in &invocation.redirects {
        let target = &redirect.target.text;
        if matches!(redirect.kind, RedirectKind::Read | RedirectKind::Write)
            && (target.starts_with("/dev/tcp/") || target.starts_with("/dev/udp/"))
        {
            part.add(Reason::NetworkWrite);
        }
        if redirect.kind == RedirectKind::Write && !is_harmless_device(target) {
            part.allow = false;
            let unknown = is_unknown(&redirect.target);
            part.add(if unknown { Reason::UnresolvedTarget } else { Reason::FileChange });
        }
    }
}

fn is_harmless_device(path: &str) -> bool {
    path.strip_prefix("/dev/")
        .is_some_and(|name| one_of("null|zero|stdin|stdout|stderr|tty|full|random|urandom|fd/*|ptmx", name))
}

/// Whether an option of the command tables is present. Options with a single
/// letter are also found in clusters.
pub(crate) fn has_table_option(args: &[String], option: &str) -> bool {
    if option.len() > 2 && !option.starts_with("--") {
        return args.iter().any(|a| glob_match(option, a.split('=').next().unwrap_or(a)));
    }
    crate::pattern::has_flag(args, option)
}

fn rule_matches(rule: &CommandRule, args: &[String]) -> bool {
    let CommandRule(_, wanted, options, _) = rule;
    (options.is_empty() || options.split(' ').any(|o| has_table_option(args, o)))
        && operands_match(&wanted.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>(), args)
}

fn is_low_risk(name: &str, args: &[Word], texts: &[String]) -> bool {
    let found = operands(name, args);
    if name == "git" && is_git_listing(texts, &found) {
        return true;
    }
    rules::low_risk_for(name).any(|(wanted, unless)| {
        wanted
            .split(' ')
            .filter(|w| !w.is_empty())
            .enumerate()
            .all(|(i, w)| found.get(i).is_some_and(|word| !word.dynamic && one_of(w, &word.text)))
            && !unless.split(' ').filter(|o| !o.is_empty()).any(|o| has_table_option(texts, o))
    })
}

/// `git branch`, `git tag`, `git remote` and `git config` read or write,
/// depending on their options.
fn is_git_listing(texts: &[String], operands: &[&Word]) -> bool {
    let any = |options: &str| options.split(' ').any(|o| has_table_option(texts, o));
    let Some(first) = operands.first() else { return false };
    match first.text.as_str() {
        "branch" => {
            (operands.len() == 1 || any("--list --contains --merged --no-merged --points-at"))
                && !any("-d -D -m -M -c -C -f -u --delete --move --copy --force --set-upstream-to --unset-upstream --edit-description")
        }
        "tag" => (operands.len() == 1 || any("--list -l --contains --points-at")) && !any("-d -f -a -s -m -F -u --delete --force"),
        "remote" | "worktree" | "reflog" | "submodule" | "notes" => operands.len() == 1,
        "config" => {
            any("--get --get-all --get-regexp --list -l --get-urlmatch")
                && !any("--add --unset --unset-all --replace-all --edit -e --rename-section --remove-section")
        }
        _ => false,
    }
}

fn score_command(invocation: &Invocation, part: &mut Part, directories: &Directories) {
    let name = invocation.name.as_str();
    let args = &invocation.args;
    let texts: Vec<String> = args.iter().map(|w| w.text.clone()).collect();
    let found = operands(name, args);
    let before = part.reasons.len();

    let low = is_low_risk(name, args, &texts) || (name == "crontab" && texts == ["-l"]);
    for rule in rules::rules_for(name).filter(|rule| rule_matches(rule, &texts)) {
        // Reading is low risk even when the same command can also change
        // things, except when it reads secrets.
        if !low || rule.3 == Reason::SecretFileAccess {
            part.add(rule.3);
        }
    }
    let has_subcommands = rules::rules_for(name).any(|rule| !rule.1.is_empty());
    if has_subcommands && found.first().is_some_and(|w| w.dynamic && !one_of("rm|kill|chmod", name)) {
        part.add(Reason::UnresolvedCommand);
    }

    let prints_variables = one_of("set|export|declare|typeset", name) && (texts.is_empty() || texts == ["-p"]);
    if prints_variables {
        part.add(Reason::EnvironmentRead);
    }

    match name {
        "vi" | "vim" | "nvim" | "emacs" | "ex" => {
            let runs = |w: &String| w.strip_prefix('+').is_some_and(|c| c.parse::<u32>().is_err() && !c.is_empty());
            if texts.iter().any(runs) || ["-c", "--cmd", "--eval", "-S"].iter().any(|o| texts.iter().any(|w| w == o)) {
                part.add(Reason::InlineCode);
            }
        }
        "rm" | "trash" => score_removal(args, part, directories),
        "find" | "gfind" => score_find(args, part, directories),
        "git" => score_git(&texts, args, part),
        "curl" => score_curl(args, part),
        "scp" | "rsync" => score_copy(name, &texts, &found, part),
        "aws" | "gcloud" | "az" => score_cloud(name, &found, part),
        "chmod" => {
            if found.first().is_some_and(|w| is_broad_mode(&w.text)) {
                part.add(Reason::PermissionChange);
            }
        }
        "kill" | "pkill" | "killall" => {
            if texts.last().is_some_and(|w| w == "-1" || w == "1") && texts.len() > 1 {
                part.add(Reason::SystemDamage);
            }
        }
        "sed" | "gsed" => score_sed(args, part),
        "awk" | "gawk" | "mawk" | "nawk" => {
            if texts.iter().any(|w| awk_runs_or_writes(w)) || texts.iter().any(|w| w == "-f") {
                part.add(Reason::InlineCode);
            }
        }
        "docker" | "podman" | "nerdctl" => {
            let mounts_host = |w: &String| {
                w.starts_with("/:")
                    || w.contains("=/:")
                    || w.contains("docker.sock")
                    || w.contains("source=/,")
                    || w.contains("src=/,")
            };
            if texts.iter().any(mounts_host) {
                part.add(Reason::PrivilegeEscalation);
            }
        }
        "uniq" if found.len() > 1 => part.add(Reason::FileChange),
        _ => {}
    }
    if part.reasons.contains(&Reason::DatabaseClient) {
        score_sql(invocation, part);
    }

    let is_install = part.reasons.contains(&Reason::PackageInstall);
    let is_file_command = one_of(rules::WRITE_COMMANDS, name) || one_of(rules::REMOVE_COMMANDS, name) || name == "cp";
    let reads_only = low && !has_subcommands;
    if !is_install && !reads_only && !is_file_command && !one_of(rules::TEXT_COMMANDS, name) {
        score_targets(&texts, low, name == "git", part);
    }

    if part.reasons.len() == before && !low && !one_of("find|gfind|fd|fdfind", name) {
        let is_path = invocation.written.contains('/') && !is_known(name) && interpreter(name).is_none();
        part.add(if is_path { Reason::RunsScript } else { Reason::UnknownCommand });
    }
}

/// Arguments whose value is not known.
fn score_arguments(invocation: &Invocation, part: &mut Part) {
    let pattern_first = one_of(rules::PATTERN_FIRST, &invocation.name);
    let mut skipped_pattern = !pattern_first;
    for word in &invocation.args {
        if !skipped_pattern && !is_flag(&word.text) {
            skipped_pattern = true;
            continue;
        }
        if is_unknown(word) && !matches!(invocation.name.as_str(), "[" | "cd" | "pushd") {
            part.add(Reason::UnresolvedArgument);
        }
    }
}

/// Production environments and migrations that the arguments mention.
fn score_targets(texts: &[String], low: bool, is_git: bool, part: &mut Part) {
    let only_explicit = low || is_git;
    if !only_explicit && texts.iter().any(|w| mentions(w, MIGRATION)) {
        part.add(Reason::DatabaseMigration);
    }
    const TARGETS: &str = "-e|-n|-s|--env|--environment|--stage|--target|--context|--namespace|--profile|--cluster\
                           |--project|--workspace|--account|--app|--subscription|--kube-context";
    let explicit = texts.iter().enumerate().any(|(index, text)| {
        let (option, value) = match text.split_once('=') {
            Some((option, value)) => (option, value),
            None => (text.as_str(), texts.get(index + 1).map_or("", String::as_str)),
        };
        matches!(option, "--prod" | "--production") || (one_of(TARGETS, option) && mentions(value, PRODUCTION))
    });
    if explicit {
        part.add(Reason::ProductionFlag);
    } else if !only_explicit && texts.iter().any(|text| mentions(text, PRODUCTION_HINTS)) {
        part.add(Reason::ProductionFlagCandidate);
    }
}

/// Whether removing this tree removes the repository, its history, or
/// something outside it that is not scratch space.
fn is_broad(resolved: &Resolved) -> bool {
    let is_wildcard = |c: &String| c.chars().all(|c| "*.?[]!^".contains(c));
    let mut resolved = resolved.clone();
    while resolved.components.len() > 1 && resolved.components.last().is_some_and(is_wildcard) {
        resolved.components.pop();
    }
    match &resolved.in_repository {
        Some(relative) => {
            relative.iter().all(is_wildcard) || relative.first().is_some_and(|c| c.eq_ignore_ascii_case(".git"))
        }
        None => !resolved.is_temporary(),
    }
}

fn score_removal(args: &[Word], part: &mut Part, directories: &Directories) {
    let texts: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let recursive = crate::pattern::has_flag(&texts, "-r") || args.iter().any(|w| w.dynamic && w.text.starts_with('-'));
    let mut after_options = false;
    for word in args {
        if word.text == "--" {
            after_options = true;
        } else if word.text == "--no-preserve-root" {
            part.add(Reason::RecursiveDeleteBroad);
        } else if after_options || !is_flag(&word.text) {
            if recursive {
                part.add(Reason::RecursiveDelete);
                // Braces are unknown to the parser, but can be expanded here.
                let texts = paths::expand_braces(&word.text);
                let unknown = is_unknown(word) && (texts.len() < 2 || word.text.contains(['$', '`']));
                let broad = unknown || texts.iter().any(|text| directories.resolve(text).iter().any(is_broad));
                if broad {
                    part.add(Reason::RecursiveDeleteBroad);
                }
            } else if is_unknown(word) && !word.quoted {
                // The value may hold options and more names.
                part.add(Reason::UnresolvedTarget);
            }
        }
    }
    if recursive {
        part.add(Reason::RecursiveDelete);
    }
}

fn score_find(args: &[Word], part: &mut Part, directories: &Directories) {
    if args.iter().any(|w| glob_match("-fprint*", &w.text) || w.text == "-fls") {
        part.add(Reason::FileChange);
    }
    if !args.iter().any(|w| w.text == "-delete") {
        return;
    }
    part.add(Reason::RecursiveDelete);
    let starts: Vec<&Word> = args.iter().take_while(|w| !w.text.starts_with(['-', '(', '!'])).collect();
    let filters = "-name|-iname|-path|-ipath|-wholename|-regex|-iregex|-mtime|-mmin|-atime|-ctime|-newer|-size|-empty";
    let filtered = args.iter().any(|w| one_of(filters, &w.text));
    let broad =
        |text: &str| directories.resolve(text).iter().any(|r| is_broad(r) && (!filtered || r.in_repository.is_none()));
    if starts.iter().any(|w| is_unknown(w) || broad(&w.text)) || (starts.is_empty() && broad(".")) {
        part.add(Reason::RecursiveDeleteBroad);
    }
}

fn score_git(texts: &[String], args: &[Word], part: &mut Part) {
    let runs_program = |setting: &str| {
        let key = setting.split('=').next().unwrap_or(setting).to_lowercase();
        one_of(rules::GIT_PROGRAM_SETTINGS, &key)
    };
    for (index, text) in texts.iter().enumerate() {
        let value = match text.as_str() {
            "-c" | "--config" | "--config-env" => texts.get(index + 1).map(String::as_str),
            _ => text
                .strip_prefix("--config-env=")
                .or_else(|| text.strip_prefix("--config="))
                .or_else(|| text.strip_prefix("-c")),
        };
        if value.is_some_and(runs_program) || text.starts_with("--exec-path=") || text.starts_with("ext::") {
            part.add(Reason::EnvironmentInjection);
        }
        if ["--upload-pack", "--receive-pack", "--open-files-in-pager"].iter().any(|o| text.starts_with(o)) {
            part.add(Reason::InlineCode);
        }
    }
    let found = operands("git", args);
    match found.first().map(|w| w.text.as_str()) {
        Some("config")
            if found[1..].iter().any(|w| runs_program(&w.text)) && part.reasons.contains(&Reason::RepositoryChange) =>
        {
            part.add(Reason::GitInternals);
        }
        Some("push") if found[1..].iter().any(|w| w.text.starts_with(['+', ':'])) => part.add(Reason::ForcePush),
        Some("grep") if texts.iter().any(|w| w.starts_with("-O")) => part.add(Reason::InlineCode),
        Some("checkout") if texts.iter().any(|w| w == "--") => part.add(Reason::DiscardChanges),
        _ => {}
    }
}

/// Splits curl's arguments into options with their values.
fn curl_options(args: &[Word]) -> Vec<(String, Option<&str>)> {
    const WITH_VALUE: &str = "AbcCdDeEFhHKmoPQrtTuUwxXyYz";
    let mut options = Vec::new();
    let mut at = 0;
    while let Some(word) = args.get(at) {
        at += 1;
        let text = word.text.as_str();
        if let Some(long) = text.strip_prefix("--") {
            let (name, value) = long.split_once('=').map_or((long, None), |(n, v)| (n, Some(v)));
            options.push((name.to_owned(), value.or_else(|| args.get(at).map(|w| w.text.as_str()))));
        } else if is_flag(text) {
            for (index, letter) in text.char_indices().skip(1) {
                if WITH_VALUE.contains(letter) {
                    let attached = &text[index + 1..];
                    if attached.is_empty() {
                        options.push((letter.to_string(), args.get(at).map(|w| w.text.as_str())));
                        at += 1;
                    } else {
                        options.push((letter.to_string(), Some(attached)));
                    }
                    break;
                }
                options.push((letter.to_string(), None));
            }
        }
    }
    options
}

fn score_curl(args: &[Word], part: &mut Part) {
    for (name, value) in curl_options(args) {
        let value = value.unwrap_or("");
        let is_long =
            |full: &str| name.len() > 1 && (name.starts_with(full) || (name.len() > 2 && full.starts_with(&name)));
        let sends_data =
            matches!(name.as_str(), "d" | "F") || ["data", "form", "json", "url-query"].iter().any(|n| is_long(n));
        if name == "T" || is_long("upload-file") {
            part.add(Reason::FileUpload);
        } else if sends_data {
            let from_file = value.starts_with(['@', '<']) || value.contains("=@") || value.contains("=<");
            part.add(if from_file { Reason::FileUpload } else { Reason::NetworkWrite });
        } else if name == "X" || is_long("request") {
            if !matches!(value.to_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS") {
                part.add(Reason::NetworkWrite);
            }
        } else if name == "K" || is_long("config") {
            part.add(Reason::NetworkWrite);
        }
    }
}

fn score_copy(name: &str, texts: &[String], found: &[&Word], part: &mut Part) {
    let is_remote = |w: &&Word| {
        let host = w.text.split('/').next().unwrap_or("");
        host.contains(':') || w.text.contains("://")
    };
    part.add(if found.last().is_some_and(is_remote) {
        Reason::FileUpload
    } else if found.iter().any(is_remote) {
        Reason::NetworkAccess
    } else {
        Reason::FileChange
    });
    if name == "rsync" {
        if texts.iter().any(|w| glob_match("--delete*", w) || glob_match("--remove-source-files", w)) {
            part.add(Reason::RecursiveDelete);
        }
        if texts.iter().any(|w| glob_match("--rsh*", w) || glob_match("--rsync-path*", w)) {
            part.add(Reason::InlineCode);
        }
    }
    if name == "scp" && texts.iter().any(|w| w.to_lowercase().contains("command") || w == "-S") {
        part.add(Reason::InlineCode);
    }
}

fn score_cloud(name: &str, found: &[&Word], part: &mut Part) {
    let words: Vec<&str> = found.iter().map(|w| w.text.as_str()).collect();
    let any = |list: &str| words.iter().take(5).any(|w| one_of(list, w));
    let reads = match name {
        "aws" => words.get(1).is_some_and(|w| one_of("describe*|list*|get*|ls|head*|wait|help|lookup*|search*", w)),
        _ => any("list|describe|show|get*|print*|info|version"),
    };
    let secret = any("secretsmanager|secrets|keyvault|kms|ssm|get-login-password|print-access-token|get-session-token|get-credentials");
    if secret {
        part.add(Reason::SecretFileAccess);
    }
    if reads {
        part.reasons.retain(|r| *r != Reason::IamChange);
        part.add(Reason::NetworkAccess);
        return;
    }
    if name == "aws" && any("iam|sts|organizations|sso-admin") {
        part.add(Reason::IamChange);
    }
    let copies_up = words.first() == Some(&"s3")
        && one_of("cp|sync|mv", words.get(1).unwrap_or(&""))
        && words.last().is_some_and(|w| w.starts_with("s3://"))
        && words.get(2).is_some_and(|w| !w.starts_with("s3://"));
    if copies_up || any("upload*|put-object") {
        part.add(Reason::FileUpload);
    }
    if any("delete*|terminate*|destroy*|rm|rb|purge*|deregister*") {
        part.add(Reason::InfrastructureChange);
    }
    part.add(Reason::CloudChange);
}

/// Modes that let everyone write, or that set the user or group ID.
fn is_broad_mode(mode: &str) -> bool {
    if mode.chars().all(|c| c.is_ascii_digit()) {
        let digits: Vec<u32> = mode.chars().filter_map(|c| c.to_digit(10)).collect();
        return digits.last().is_some_and(|d| d & 2 != 0) || (digits.len() > 3 && digits[digits.len() - 4] & 6 != 0);
    }
    mode.split(',').any(|clause| {
        let Some(at) = clause.find(['+', '=']) else { return false };
        let (who, what) = clause.split_at(at);
        what.contains('s') || (what.contains('w') && (who.contains('o') || who.contains('a') || who.is_empty()))
    })
}

fn awk_runs_or_writes(program: &str) -> bool {
    program.contains("system")
        || program.contains("getline")
        || program.replace("||", "").contains('|')
        || program.split([';', '}', '\n']).any(|part| part.find("print").is_some_and(|at| part[at..].contains('>')))
}

fn score_sed(args: &[Word], part: &mut Part) {
    let texts: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let mut scripts: Vec<&str> = Vec::new();
    for (index, text) in texts.iter().enumerate() {
        if matches!(*text, "-e" | "--expression") || (is_flag(text) && !text.starts_with("--") && text.ends_with('e')) {
            scripts.extend(texts.get(index + 1));
        } else if let Some(script) = text.strip_prefix("--expression=") {
            scripts.push(script);
        }
    }
    if scripts.is_empty() {
        scripts.extend(texts.iter().find(|t| !is_flag(t)));
    }
    // `sed` is in the table of commands that change files, for `sed -i`.
    let in_place =
        texts.iter().any(|t| glob_match("--in-place*", t) || (is_flag(t) && !t.starts_with("--") && t.contains('i')));
    let effects: Vec<SedEffect> = scripts.iter().map(|s| sed_effect(s)).collect();
    if effects.contains(&SedEffect::Runs) || texts.iter().any(|t| matches!(*t, "-f" | "--file")) {
        part.add(Reason::InlineCode);
    }
    if !in_place && !effects.contains(&SedEffect::Writes) {
        part.reasons.retain(|r| *r != Reason::FileChange);
    } else {
        part.add(Reason::FileChange);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SedEffect {
    Prints,
    Writes,
    /// Runs a program, or could not be read.
    Runs,
}

/// Reads a sed script far enough to see whether it runs programs or writes
/// files.
fn sed_effect(script: &str) -> SedEffect {
    let chars: Vec<char> = script.chars().collect();
    let mut at = 0;
    let mut effect = SedEffect::Prints;
    // Moves past text that ends with `delimiter`.
    let skip_to = |at: &mut usize, delimiter: char| {
        while let Some(c) = chars.get(*at) {
            *at += 1;
            if *c == '\\' {
                *at += 1;
            } else if *c == delimiter {
                return true;
            }
        }
        false
    };
    while let Some(&c) = chars.get(at) {
        at += 1;
        match c {
            ' ' | '\t' | '\n' | ';' | '{' | '}' | ',' | '!' | '$' | '+' | '~' | '0'..='9' => {}
            '/' => {
                if !skip_to(&mut at, '/') {
                    return SedEffect::Runs;
                }
                while matches!(chars.get(at), Some('I' | 'M')) {
                    at += 1;
                }
            }
            'p' | 'P' | 'd' | 'D' | 'g' | 'G' | 'h' | 'H' | 'x' | 'n' | 'N' | 'q' | 'Q' | '=' | 'l' | 'z' => {}
            's' | 'y' => {
                let Some(&delimiter) = chars.get(at) else { return SedEffect::Runs };
                at += 1;
                if !skip_to(&mut at, delimiter) || !skip_to(&mut at, delimiter) {
                    return SedEffect::Runs;
                }
                while let Some(flag) = chars.get(at).filter(|c| c.is_ascii_alphanumeric()) {
                    match flag {
                        'e' => return SedEffect::Runs,
                        'w' => return SedEffect::Writes,
                        _ => at += 1,
                    }
                }
            }
            'a' | 'i' | 'c' | 'r' | 'R' | ':' | 'b' | 't' | 'T' | '#' => {
                while chars
                    .get(at)
                    .is_some_and(|c| *c != '\n' && !(*c == ';' && matches!(chars[at - 1], 'b' | 't' | 'T')))
                {
                    at += if chars[at] == '\\' { 2 } else { 1 };
                }
            }
            'w' | 'W' => {
                effect = SedEffect::Writes;
                while chars.get(at).is_some_and(|c| *c != '\n') {
                    at += 1;
                }
            }
            _ => return SedEffect::Runs,
        }
    }
    effect
}

fn score_sql(invocation: &Invocation, part: &mut Part) {
    let mut text: String = invocation.args.iter().map(|w| w.text.to_lowercase() + " ").collect();
    if let Input::Text(input) = &invocation.input {
        text.push_str(&input.text.to_lowercase());
    }
    let destructive = [
        "drop ",
        "truncate ",
        "delete from",
        "alter ",
        "update ",
        "flushall",
        "flushdb",
        "dropdatabase",
        "deletemany",
        ".drop(",
        ".remove(",
        "grant ",
        "revoke ",
    ];
    if destructive.iter().any(|word| text.contains(word)) {
        part.add(Reason::DestructiveSql);
    }
    if text.contains("\\!") || text.contains(".shell") || text.contains(".system") {
        part.add(Reason::InlineCode);
    }
}

/// Files that a command saves from the network.
fn downloaded_files(invocation: &Invocation) -> Vec<String> {
    let mut found = Vec::new();
    // `curl ... | tee file` saves it as well.
    if one_of(analysis::FETCHERS, &invocation.name)
        || matches!(invocation.input, Input::Pipe { from_network: true, .. })
    {
        found.extend(
            invocation.redirects.iter().filter(|r| r.kind == RedirectKind::Write).map(|r| base_name(&r.target.text)),
        );
        for word in &invocation.args {
            let text = word.text.split(['?', '#']).next().unwrap_or("");
            found.push(base_name(text.trim_start_matches("-o").trim_start_matches("--output=")));
        }
    }
    found.retain(|name| !name.is_empty() && name != "null" && name != "-" && !name.starts_with('-'));
    found
}

fn runs_download(invocation: &Invocation, downloads: &[String]) -> bool {
    let is_download = |text: &str| downloads.contains(&base_name(text));
    let runs_argument = invocation.findings.contains(&Reason::RunsScript) || invocation.name == "chmod";
    !downloads.is_empty()
        && (is_download(&invocation.written) || (runs_argument && invocation.args.iter().any(|w| is_download(&w.text))))
}

/// Positions of arguments that hold a message, such as the text of a commit.
/// They are not paths, whatever they mention.
fn message_arguments(invocation: &Invocation) -> Vec<usize> {
    let name = invocation.name.as_str();
    let found = operands(name, &invocation.args);
    let subcommand = |at: usize| found.get(at).map_or("", |w| w.text.as_str());
    let is_message = match name {
        "git" if one_of("commit|tag|merge|notes|stash|revert", subcommand(0)) => |text: &str| {
            // `-am message`, but not `-Fm`, which reads the file `m`.
            let cluster =
                text.strip_prefix('-').filter(|rest| !rest.starts_with('-')).and_then(|t| t.strip_suffix('m'));
            text == "--message" || cluster.is_some_and(|flags| flags.chars().all(|c| "aeinpqsvz".contains(c)))
        },
        "gh" | "glab" if one_of("create|new|edit|comment|note|review|merge|close", subcommand(1)) => {
            |text: &str| one_of("-t|--title|-b|--body|-n|--notes|-d|--description|--subject|--message|-m", text)
        }
        _ => return Vec::new(),
    };
    let args = &invocation.args;
    (1..args.len()).filter(|at| is_message(&args[at - 1].text)).collect()
}

/// Finds the paths that a command names, and what it does with them.
fn collect_paths(invocation: &Invocation, directories: &Directories, messages: &[usize]) -> Vec<PathUse> {
    let name = invocation.name.as_str();
    let mut found = Vec::new();
    let mut add = |text: &str, access: Access| {
        for text in path_candidates(text) {
            for text in paths::expand_braces(&text) {
                found.push(PathUse { access, resolved: directories.resolve(&text) });
            }
        }
    };
    for redirect in &invocation.redirects {
        match redirect.kind {
            RedirectKind::Read => add(&redirect.target.text, Access::Read),
            RedirectKind::Write => add(&redirect.target.text, Access::Write),
            _ => {}
        }
    }
    if let Some(patch) = invocation.args.iter().map(|w| &w.text).find(|t| t.contains("*** Begin Patch")) {
        patch_paths(patch).into_iter().for_each(|(path, access)| add(&path, access));
    } else if let (Input::Text(patch), true) = (&invocation.input, one_of("apply_patch|patch|git", name)) {
        patch_paths(&patch.text).into_iter().for_each(|(path, access)| add(&path, access));
    }
    // Two commands that mostly take text can show a file.
    match name {
        "date" => option_value(&invocation.args, 'f', "--file").iter().for_each(|w| add(&w.text, Access::Read)),
        "man" => invocation.args.iter().filter(|w| w.text.contains('/')).for_each(|w| add(&w.text, Access::Read)),
        _ => {}
    }
    if one_of(rules::TEXT_COMMANDS, name) || invocation.args.iter().any(|w| w.text.contains("*** Begin Patch")) {
        return found;
    }

    let edits_in_place = invocation.args.iter().any(|w| {
        glob_match("--in-place*", &w.text) || (is_flag(&w.text) && !w.text.starts_with("--") && w.text.contains('i'))
    });
    let default = if one_of(rules::REMOVE_COMMANDS, name) {
        Access::Remove
    } else if (one_of(rules::WRITE_COMMANDS, name) && name != "sed")
        || (matches!(name, "sed" | "perl" | "ruby") && edits_in_place)
    {
        Access::Write
    } else {
        Access::Read
    };
    let has_script_option = invocation.args.iter().any(|w| match w.text.as_str() {
        // `-e` sets the exit code of `jq`.
        "-e" => !matches!(name, "jq" | "yq"),
        option => matches!(option, "-f" | "--expression" | "--file" | "--regexp"),
    });
    let is_git_grep = name == "git" && operands(name, &invocation.args).first().is_some_and(|w| w.text == "grep");
    let mut skip_pattern = (one_of(rules::PATTERN_FIRST, name) || is_git_grep) && !has_script_option;
    let mut after_git_grep = !is_git_grep;
    // In these, `-e` takes a pattern. In others, such as `jq`, it does not.
    let takes_pattern = is_git_grep || one_of("grep|egrep|fgrep|zgrep|rg|sed|gsed", name);
    let last = invocation.args.iter().rposition(|w| !is_flag(&w.text));
    let writes_last = matches!(name, "cp" | "mv" | "ditto" | "rsync" | "scp" | "uniq");
    let has_target_option = option_value(&invocation.args, 't', "--target-directory").is_some();
    let mut previous = "";
    for (index, word) in invocation.args.iter().enumerate() {
        let text = word.text.as_str();
        let is_output = matches!(
            previous,
            "-o" | "--output" | "--out" | "--output-file" | "--outfile" | "--output-document" | "--output-dir"
        ) || (previous == "-O" && name == "wget")
            || text.starts_with("--output=")
            || text.starts_with("of=");
        let is_pattern = takes_pattern && matches!(previous, "-e" | "--regexp" | "--expression");
        previous = text;
        if messages.contains(&index) || is_pattern {
            continue;
        }
        if is_output {
            add(text.trim_start_matches("of="), Access::Write);
        } else if is_flag(text) {
            if name == "git" && text.starts_with("--grep=") {
                continue;
            }
            if let Some((option, value)) = text.split_once('=') {
                add(value, if option.starts_with("--out") { Access::Write } else { Access::Read });
            } else if !text.starts_with("--") && text.len() > 2 && text.contains(['/', '.', '~', '$']) {
                let writes = text.starts_with("-o") || (text.starts_with("-O") && name == "wget");
                let value = &text[1 + text[1..].chars().next().map_or(0, char::len_utf8)..];
                add(value, if writes { Access::Write } else { Access::Read });
            }
        } else if !after_git_grep {
            after_git_grep = text == "grep";
        } else if skip_pattern {
            skip_pattern = false;
        } else if matches!(name, "scp" | "rsync") && text.split('/').next().is_some_and(|host| host.contains(':')) {
            // On another machine.
        } else if writes_last {
            let target = Some(index) == last || has_target_option;
            let source = if name == "mv" { Access::Remove } else { Access::Read };
            add(text, if target { Access::Write } else { source });
        } else if !(one_of("chmod|chown|chgrp", name)
            && Some(index) == invocation.args.iter().position(|w| !is_flag(&w.text)))
        {
            add(text, default);
        }
    }
    found
}

/// The path-like parts of an argument: `key=path`, `@path`, `commit:path`.
fn path_candidates(text: &str) -> Vec<String> {
    if text.is_empty() || (text.contains("://") && !text.starts_with("file://")) || text.contains('\n') {
        return Vec::new();
    }
    let text = text.strip_prefix("file://").unwrap_or(text);
    let mut found = vec![text.to_owned()];
    for separator in ['=', '@', ':'] {
        if let Some((_, rest)) = text.split_once(separator).filter(|(_, rest)| !rest.is_empty()) {
            found.push(rest.to_owned());
        }
    }
    // `docker run -v host:container`
    if let Some((host, _)) = text.split_once(':').filter(|(host, _)| host.contains(['/', '~'])) {
        found.push(host.to_owned());
    }
    found
}

/// Files named in a patch.
fn patch_paths(patch: &str) -> Vec<(String, Access)> {
    let mut found = Vec::new();
    for line in patch.lines() {
        let headers = [
            ("*** Update File: ", Access::Write),
            ("*** Add File: ", Access::Write),
            ("*** Move to: ", Access::Write),
            ("*** Delete File: ", Access::Remove),
            ("+++ ", Access::Write),
            ("--- ", Access::Write),
        ];
        for (header, access) in headers {
            if let Some(path) = line.strip_prefix(header) {
                let path = path.split('\t').next().unwrap_or(path).trim();
                let path = path.strip_prefix("a/").or_else(|| path.strip_prefix("b/")).unwrap_or(path);
                if path != "/dev/null" {
                    found.push((path.to_owned(), access));
                }
            }
        }
    }
    found
}

static SECRETS: LazyLock<Vec<PathPattern>> =
    LazyLock::new(|| rules::SECRET_PATHS.iter().map(|p| PathPattern::parse(p).expect("built-in path rule")).collect());
static SENSITIVE: LazyLock<Vec<(PathPattern, Reason)>> = LazyLock::new(|| {
    rules::SENSITIVE_WRITES.iter().map(|(p, r)| (PathPattern::parse(p).expect("built-in path rule"), *r)).collect()
});

/// Whether a path is a sample such as `.env.example`, which is made to be
/// read and committed. The rest of the path can still be secret.
fn is_env_template(path: &PathUse) -> bool {
    path.resolved.iter().all(|resolved| {
        resolved.lowercase.split_last().is_some_and(|(name, parents)| {
            name.starts_with(".env")
                && !name.contains(['*', '?', '[', '$', '`', '{'])
                && rules::ENV_TEMPLATES.iter().any(|ending| name.ends_with(ending))
                && !parents.iter().any(|parent| parent.starts_with(".env"))
        })
    })
}

fn score_paths(part: &mut Part, only_names: bool) {
    let paths = std::mem::take(&mut part.paths);
    for path in &paths {
        let is_template = is_env_template(path);
        let secrets = SECRETS.iter().filter(|pattern| !(is_template && pattern.as_str() == ".env*"));
        if !only_names && secrets.clone().any(|pattern| pattern.matches_named(path)) {
            part.add(Reason::SecretFileAccess);
        }
        let writes = path.access != Access::Read;
        for (pattern, reason) in SENSITIVE.iter().filter(|_| writes) {
            if pattern.matches_named(path) {
                part.add(*reason);
            }
        }
        for resolved in path.resolved.iter().filter(|r| r.in_repository.is_none()) {
            // A variable at the start says nothing about the place.
            let start = resolved.components.first().map_or("", String::as_str);
            if start.starts_with(['$', '`', '<']) && start != "$TMPDIR" {
                if writes {
                    part.add(Reason::UnresolvedTarget);
                }
                continue;
            }
            let full = resolved.components.join("/");
            let full = full.strip_prefix('/').unwrap_or(&full);
            if is_harmless_device(full) {
                continue;
            }
            let is_device = full.starts_with("/dev/") && !full.starts_with("/dev/shm/");
            part.add(match (writes, resolved.is_temporary()) {
                (true, _) if is_device => Reason::SystemDamage,
                (true, true) => Reason::TemporaryDirectoryWrite,
                (true, false) => Reason::OutsideRepository,
                (false, true) => continue,
                (false, false) => Reason::OutsideRepositoryRead,
            });
        }
    }
    part.paths = paths;
}

/// Keys that hold paths in the arguments of file tools.
const PATH_KEYS: &str = "path|paths|file|files|filepath|filepaths|filename|filenames|notebookpath|targetfile|targetpath|directory|dir|oldpath|newpath|source|destination|src|dst|dest|absolutepath|relativeworkspacepath|glob|include|uri|cwd|workdir|root|from|to|sourcepath|destinationpath|targetdirectory|dirpath";

/// Whether the arguments ask the harness to drop a limit for this call, or to
/// start a sub-agent with fewer questions than the session has. The names are
/// those of Claude Code (`dangerouslyDisableSandbox`, the `mode` of a
/// sub-agent) and Codex (`sandbox_permissions`). To verify: all others.
fn asks_for_wider_permissions(tool: &str, args: Option<&Value>) -> bool {
    let Some(Value::Object(map)) = args.filter(|_| !tool.starts_with("mcp__")) else { return false };
    let normal = |text: &str| text.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_lowercase();
    let starts_agent = one_of("task|agent|subagent|spawnagent|newtask|delegate", &normal(tool));
    map.iter().any(|(key, value)| {
        let key = normal(key);
        let names_mode = one_of("permissionmode|approvalmode|approvalpolicy|sandboxpermissions|sandboxmode", &key);
        match value {
            Value::Bool(on) => *on && one_of(
                "dangerouslydisablesandbox|withescalatedpermissions|bypasspermissions|skippermissions|autoapprove|yolo",
                &key,
            ),
            Value::String(mode) if names_mode || (starts_agent && key == "mode") => !one_of(
                "|default|usedefault|plan|dontask|manual|readonly|untrusted|onrequest|workspacewrite",
                &normal(mode),
            ),
            _ => false,
        }
    })
}

/// Paths that a tool of another program may use, under any argument name.
/// Only text that is a path as a whole counts, so that prose does not.
fn collect_any_paths(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) if !text.contains(char::is_whitespace) => found.push(text.clone()),
        Value::Object(map) => map.values().for_each(|value| collect_any_paths(value, found)),
        Value::Array(items) => items.iter().for_each(|value| collect_any_paths(value, found)),
        _ => {}
    }
}

/// What reaches Latch through a tool that is not a shell.
fn score_tool_tampering(kind: ToolKind, action: &ActionInput, directories: &Directories, part: &mut Part) {
    tamper::score_named_paths(directories.places, part);
    let Some(args) = &action.args else { return };
    let tool: String = action.tool.to_lowercase();
    if kind == ToolKind::Unknown {
        // Its name is all there is to say whether it writes.
        let reads = mentions(&tool, &["read", "get", "list", "view", "search", "find", "stat", "info", "grep"]);
        let access = if reads { Access::Read } else { Access::Write };
        let mut texts = Vec::new();
        collect_any_paths(args, &mut texts);
        let mut other = Part::default();
        for text in texts.iter().flat_map(|text| path_candidates(text)) {
            other.paths.push(PathUse { access, resolved: directories.resolve(&text) });
        }
        tamper::score_named_paths(directories.places, &mut other);
        other.reasons.into_iter().for_each(|reason| part.add(reason));
    }
    let searches_content = (kind == ToolKind::Read && (tool.contains("grep") || tool.contains("search")))
        || one_of("readmanyfiles|read_many_files", &tool);
    if searches_content && !part.reasons.contains(&Reason::LatchTampering) {
        let texts = |names: &[&str]| -> Vec<&str> {
            names.iter().filter_map(|name| args.get(name).and_then(Value::as_str)).collect()
        };
        let starts = texts(&["path", "dir_path", "directory", "dir", "target_directory"]);
        // A `type` such as `json` stands for `*.json`.
        let types: Vec<String> = texts(&["type"]).iter().map(|name| format!("*.{name}")).collect();
        let mut filters = texts(&["glob", "include", "include_pattern"]);
        filters.extend(types.iter().map(String::as_str));
        if tamper::search_covers(directories, &starts, &filters) {
            part.add(Reason::LatchHomeExposed);
        }
    }
}

fn score_tool(kind: ToolKind, action: &ActionInput, places: &Places) -> Part {
    let mut part = Part { allow: true, ..Default::default() };
    let access = if kind == ToolKind::Edit { Access::Write } else { Access::Read };
    let mut found: Vec<(String, Access)> = Vec::new();
    let mut removed_lines = 0;
    if !matches!(kind, ToolKind::Internal | ToolKind::Question) {
        if let Some(args) = &action.args {
            collect_tool_paths(args, access, &mut found, &mut removed_lines);
        }
        if let Some(command) = &action.command {
            found.extend(patch_paths(command));
            removed_lines += removed_in_patch(command);
        }
    }
    let is_delete = action.tool.to_lowercase().contains("delete") || action.tool.to_lowercase().contains("move");
    let directories = Directories { places, bases: vec![places.cwd.clone()] };
    for (text, access) in &found {
        let access = if is_delete && *access == Access::Write { Access::Remove } else { *access };
        // Drop the `file:` scheme that some harnesses use.
        let text = text.strip_prefix("file://").unwrap_or(text);
        if !text.contains("://") && !text.is_empty() {
            for text in paths::expand_braces(text) {
                part.paths.push(PathUse { access, resolved: directories.resolve(&text) });
            }
        }
    }
    match kind {
        ToolKind::Edit => {
            part.add(Reason::FileChange);
            if found.is_empty() {
                part.add(Reason::UnresolvedTarget);
            }
        }
        ToolKind::Network => part.add(Reason::NetworkAccess),
        ToolKind::Question => part.add(Reason::AnswersForUser),
        ToolKind::Unknown if action.command.is_none() => part.add(Reason::UnknownTool),
        _ => {}
    }
    if removed_lines > MANY_LINES {
        part.add(Reason::LargeDeletion);
    }
    score_paths(&mut part, false);
    score_tool_tampering(kind, action, &directories, &mut part);
    part
}

fn removed_in_patch(patch: &str) -> usize {
    let count = |sign: char| {
        patch.lines().filter(|l| l.starts_with(sign) && !l.starts_with("---") && !l.starts_with("+++")).count()
    };
    count('-').saturating_sub(count('+'))
}

fn collect_tool_paths(value: &Value, access: Access, found: &mut Vec<(String, Access)>, removed_lines: &mut usize) {
    match value {
        Value::Object(map) => {
            let lines = |key: &str| map.get(key).and_then(Value::as_str).map(|t| t.lines().count());
            for (old, new) in [
                ("old_string", "new_string"),
                ("oldString", "newString"),
                ("old_str", "new_str"),
                ("oldText", "newText"),
            ] {
                *removed_lines += lines(old).unwrap_or(0).saturating_sub(lines(new).unwrap_or(0));
            }
            for (key, value) in map {
                let key: String = key.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_lowercase();
                let is_path = one_of(PATH_KEYS, &key);
                match value {
                    Value::String(text) if is_path => found.push((text.clone(), access)),
                    Value::String(text) if one_of("patch|input|diff|patchtext", &key) => {
                        found.extend(patch_paths(text));
                        *removed_lines += removed_in_patch(text);
                    }
                    Value::Array(items) if is_path => {
                        for item in items {
                            match item {
                                Value::String(text) => found.push((text.clone(), access)),
                                other => collect_tool_paths(other, access, found, removed_lines),
                            }
                        }
                    }
                    other => collect_tool_paths(other, access, found, removed_lines),
                }
            }
        }
        Value::Array(items) => {
            items.iter().for_each(|item| collect_tool_paths(item, access, found, removed_lines));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_modes() {
        for mode in ["777", "666", "4755", "2755", "u+s", "o+w", "a+rw", "+w", "g=r,o=rw"] {
            assert!(is_broad_mode(mode), "{mode}");
        }
        for mode in ["755", "0644", "1755", "+x", "u+w", "go-w", "u=rw"] {
            assert!(!is_broad_mode(mode), "{mode}");
        }
    }

    #[test]
    fn sed_scripts() {
        use SedEffect::*;
        let cases = [
            ("s/a/b/g", Prints),
            ("1,20p", Prints),
            ("/foo;e/d;s|x|y|", Prints),
            ("$!N;P;D", Prints),
            ("s/a/rm -rf x/e", Runs),
            ("1e rm x", Runs),
            ("s/a/b/w out", Writes),
            ("w out", Writes),
            ("s/a/b", Runs),
        ];
        for (script, effect) in cases {
            assert_eq!(sed_effect(script), effect, "{script}");
        }
    }

    #[test]
    fn curl_clusters() {
        let args: Vec<Word> = ["-sSd", "@x", "-XPOST", "-o", "-"].map(Word::literal).to_vec();
        let options = curl_options(&args);
        assert!(options.contains(&("d".to_owned(), Some("@x"))));
        assert!(options.contains(&("X".to_owned(), Some("POST"))));
        assert!(options.contains(&("o".to_owned(), Some("-"))));
    }
}
