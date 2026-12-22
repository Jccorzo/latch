//! Finds actions that reach for Latch itself: its files, the commands that
//! answer or stop it, the hooks that call it, and the variables that lead to
//! it. What is found here is denied by [`crate::Policy`], whatever the
//! configuration says.
//!
//! Like everything in this crate it reads text. A program that the agent wrote
//! before can still open the files or the socket.

use crate::analysis::{assignment_argument, base_name, operands, option_value, Input, Invocation};
use crate::paths::{self, Access, PathUse, Places, Reach, Resolved};
use crate::pattern::{component_match, is_flag, PathPattern};
use crate::risk::{has_table_option, Directories, Part};
use crate::rules::{self, one_of, Reason};
use crate::shell::{Assignment, Word};
use std::sync::LazyLock;

/// Subcommands of `latch` that change what Latch does.
const CONTROL_COMMANDS: &str = "approve|deny|resolve|away|pair|devices|shim|hook|uninstall|config|policy|stop|shutdown|daemon|revoke|init|install|login|upgrade";

/// Programs that end or signal processes.
const KILLERS: &str = "kill|pkill|killall|taskkill|skill|fuser";

/// Commands that take their input as arguments or as values.
const INPUT_READERS: &str = "xargs|gxargs|parallel|read|mapfile|readarray";

/// Names of the files in the Latch home directory, to see whether a filter
/// such as `-name '*.json'` finds them.
const LATCH_FILES: &[&str] = &[
    "identity.json",
    "grants.json",
    "state.json",
    "dev_1.json",
    "config.toml",
    "daemon.toml",
    "latchd.sock",
    "latchd.log",
    "hooks.log",
    "latchd.lock",
];

static HOOK_FILES: LazyLock<Vec<PathPattern>> =
    LazyLock::new(|| rules::HOOK_FILES.iter().map(|p| PathPattern::parse(p).expect("built-in path rule")).collect());

/// What a piece of program text talks about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Mention {
    /// The Latch home directory.
    files: bool,
    /// `latchd`, or a command that controls Latch.
    control: bool,
    /// The program `latch` or `latchd`.
    program: bool,
}

impl Mention {
    pub fn is_tampering(self) -> bool {
        self.files || self.control
    }
}

/// Searches text that is not a command line, such as Python code.
pub(crate) fn mentions(text: &str, places: &Places) -> Mention {
    let text = text.to_lowercase();
    let continues = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let names_home = |home: &String| {
        text.match_indices(home.as_str()).any(|(at, _)| !text[at + home.len()..].starts_with(continues))
    };
    // `LATCH_HOME` can be part of a longer name, as in `process.env.LATCH_HOME`.
    let files = text.contains("latch_home") || places.latch_home_texts().iter().any(names_home);
    let mut found = Mention { files, ..Default::default() };
    let tokens: Vec<&str> =
        text.split(|c| !continues(c)).map(|token| token.trim_end_matches('.')).filter(|t| !t.is_empty()).collect();
    for (index, token) in tokens.iter().enumerate() {
        match *token {
            ".latch" => found.files = true,
            "latchd" | "latchd.exe" | "latchd.sock" => {
                found.control = true;
                found.program = true;
            }
            "latch" | "latch.exe" => {
                found.program = true;
                let next = tokens[index + 1..].iter().find(|word| !word.starts_with('-'));
                found.control |= next.is_some_and(|word| one_of(CONTROL_COMMANDS, word));
            }
            _ => {}
        }
    }
    found
}

/// Whether code names a file that decides which hooks a harness runs.
fn mentions_hook_files(text: &str) -> bool {
    let text = text.to_lowercase();
    [".claude", ".codex", ".gemini", ".cursor"].iter().any(|directory| text.contains(directory))
        && ["settings.json", "settings.local.json", "hooks.json", "config.toml"].iter().any(|file| text.contains(file))
}

fn reaches(directories: &Directories, text: &str, wanted: Reach) -> bool {
    paths::expand_braces(text)
        .iter()
        .any(|text| directories.resolve(text).iter().any(|path| directories.places.reach(path) == Some(wanted)))
}

/// Whether an action on this path changes which hooks a harness runs, or
/// replaces the programs of Latch.
pub(crate) fn changes_guard(path: &PathUse) -> bool {
    if path.access == Access::Read {
        return false;
    }
    let is_program = |resolved: &Resolved| {
        let Some([directory, file]) = resolved.lowercase.last_chunk::<2>() else { return false };
        resolved.in_repository.is_none()
            && one_of("bin|sbin", directory)
            && one_of("latch|latchd|latch.exe|latchd.exe", file)
    };
    HOOK_FILES.iter().any(|pattern| pattern.matches_wildcards(path))
        || path.resolved.iter().any(is_program)
        || (path.access == Access::Remove && path.resolved.iter().any(is_hook_directory))
}

fn is_hook_directory(path: &Resolved) -> bool {
    path.lowercase.last().is_some_and(|name| rules::HOOK_DIRECTORIES.iter().any(|d| component_match(d, name, false)))
}

/// Whether the new value of `PATH` still has everything the old one had.
fn keeps_path(value: &str) -> bool {
    value.split(':').any(|part| matches!(part, "$PATH" | "${PATH}"))
}

/// The variables that a command sets, in front of it or as its arguments.
pub(crate) fn assignments(invocation: &Invocation) -> Vec<Assignment> {
    let mut found = invocation.assignments.clone();
    if one_of("export|declare|typeset|local|readonly", &invocation.name) {
        found.extend(invocation.args.iter().filter_map(assignment_argument));
    }
    found
}

fn names_latch(word: &Word, directories: &Directories) -> bool {
    word.text.split(':').any(|part| !part.is_empty() && reaches(directories, part, Reach::Inside))
        || (word.dynamic && mentions(&word.text, directories.places).files)
}

fn score_environment(invocation: &Invocation, directories: &Directories, part: &mut Part) {
    let assignments = assignments(invocation);
    for assignment in &assignments {
        let drops_shims = assignment.name == "PATH" && !keeps_path(&assignment.value.text);
        if assignment.name == "LATCH_HOME" || drops_shims || names_latch(&assignment.value, directories) {
            part.add(Reason::LatchTampering);
        }
        // Another directory has other settings, so other hooks.
        if one_of("CLAUDE_CONFIG_DIR|CODEX_HOME", &assignment.name) {
            part.add(Reason::PolicyTampering);
        }
    }
    let is_guarded = |name: &str| matches!(name, "PATH" | "LATCH_HOME");
    let texts: Vec<&str> = invocation.args.iter().map(|w| w.text.as_str()).collect();
    let removes = match invocation.name.as_str() {
        "unset" | "read" | "mapfile" | "readarray" => true,
        "export" => texts.contains(&"-n"),
        "declare" | "typeset" => texts.contains(&"+x"),
        _ => false,
    };
    if removes && texts.iter().any(|text| is_guarded(text)) {
        part.add(Reason::LatchTampering);
    }
    for layer in &invocation.layers {
        if !layer.words.first().is_some_and(|word| base_name(word) == "env") {
            continue;
        }
        let mut words = layer.words[1..].iter().map(String::as_str);
        while let Some(word) = words.next() {
            if let Some(name) = word.strip_prefix("--unset=") {
                if is_guarded(name) {
                    part.add(Reason::LatchTampering);
                }
            } else if one_of("-C|--chdir|-a|--argv0|-S|--split-string", word) {
                words.next();
            } else if word == "-u" || word == "--unset" {
                if words.next().is_some_and(is_guarded) {
                    part.add(Reason::LatchTampering);
                }
            } else if word == "-" || word == "--ignore-environment" || (is_flag(word) && !word.starts_with("--")) {
                if let Some(name) = word.split_once('u').map(|(_, name)| name) {
                    if is_guarded(name) || (name.is_empty() && words.next().is_some_and(is_guarded)) {
                        part.add(Reason::LatchTampering);
                    }
                }
                let clears =
                    word == "-" || word.starts_with("--") || word.split('u').next().unwrap_or("").contains('i');
                if clears && !assignments.iter().any(|a| a.name == "PATH" && keeps_path(&a.value.text)) {
                    part.add(Reason::PolicyTampering);
                }
            } else if !is_flag(word) && !word.contains('=') {
                break;
            }
        }
    }
}

/// Whether a pattern for `pkill` or `grep` finds the daemon.
fn finds_daemon(pattern: &str) -> bool {
    let text: String = pattern.to_lowercase().chars().filter(|c| !"[]^$.*\\?+()".contains(*c)).collect();
    text.contains("latch") || (text.len() >= 4 && "latchd".contains(text.as_str()))
}

fn could_name_latch_file(pattern: &str) -> bool {
    paths::expand_braces(&pattern.to_lowercase()).iter().any(|pattern| {
        let name = pattern.rsplit('/').next().unwrap_or(pattern);
        pattern.contains("latch") || LATCH_FILES.iter().any(|file| component_match(file, name, true))
    })
}

/// The values of the options in `names`, as `--name value` or `--name=value`.
fn values<'t>(texts: &'t [String], names: &str) -> Vec<&'t str> {
    let mut found = Vec::new();
    for (index, text) in texts.iter().enumerate() {
        if one_of(names, text) {
            found.extend(texts.get(index + 1).map(String::as_str));
        } else if let Some((_, value)) = text.split_once('=').filter(|(name, _)| is_flag(name) && one_of(names, name)) {
            found.push(value);
        }
    }
    found
}

/// Whether filters such as `--include` leave out every file of Latch.
fn filters_exclude(filters: &[&str]) -> bool {
    let mut wanted = filters.iter().filter(|filter| !filter.starts_with('!')).peekable();
    wanted.peek().is_some() && !wanted.any(|filter| could_name_latch_file(filter))
}

fn is_find(name: &str) -> bool {
    matches!(name, "find" | "gfind")
}

/// Whether `find` lists the files of Latch among others.
fn find_covers(invocation: &Invocation, directories: &Directories) -> bool {
    let texts: Vec<String> = invocation.args.iter().map(|w| w.text.clone()).collect();
    let mut starts: Vec<&str> =
        texts.iter().map(String::as_str).take_while(|text| !text.starts_with(['-', '(', '!'])).collect();
    if starts.is_empty() {
        starts.push(".");
    }
    let negates = texts.iter().any(|text| matches!(text.as_str(), "!" | "-not" | "-o" | "-or" | ","));
    let filters = values(&texts, "-name|-iname|-path|-ipath|-wholename|-iwholename");
    starts.iter().any(|start| reaches(directories, start, Reach::Above)) && (negates || !filters_exclude(&filters))
}

/// How a command that takes whole directory trees touches the Latch home,
/// when it names only a directory above it.
fn sweep(invocation: &Invocation, directories: &Directories, is_broad: bool) -> Option<Reach> {
    let name = invocation.name.as_str();
    let texts: Vec<String> = invocation.args.iter().map(|w| w.text.clone()).collect();
    let has = |options: &str| options.split(' ').any(|option| has_table_option(&texts, option));
    let mut plain: Vec<String> = texts.iter().filter(|text| !is_flag(text) && *text != "--").cloned().collect();
    match name {
        "grep" | "egrep" | "fgrep" | "zgrep" | "rg" | "ag" => {
            let searches = match name {
                // Hidden directories are skipped unless an option says so.
                "rg" | "ag" => has("--hidden -. -uu -uuu"),
                _ => {
                    has("-r -R --recursive --dereference-recursive")
                        || values(&texts, "-d|--directories") == ["recurse"]
                }
            };
            if !searches || filters_exclude(&values(&texts, "--include|-g|--glob|--iglob|-G")) {
                return None;
            }
            if !has("-e --regexp -f --file") && !plain.is_empty() {
                plain.remove(0);
            }
            if plain.is_empty() {
                plain.push(".".to_owned());
            }
        }
        "cp" | "scp" | "rsync" | "mv" | "ditto" => {
            if !matches!(name, "mv" | "ditto") && !has("-r -R -a --recursive --archive") {
                return None;
            }
            // The last one is where things go.
            if option_value(&invocation.args, 't', "--target-directory").is_none() {
                plain.pop();
            }
        }
        "tar" | "bsdtar" | "gtar" | "zip" | "7z" => {
            if name.ends_with("tar") && (has("-x --extract --get") || texts.first().is_some_and(|t| t.contains('x'))) {
                return None;
            }
            // Later names start from the directory of `-C`.
            let mut from: Option<&str> = None;
            let mut named = Vec::new();
            let mut words = texts.iter();
            while let Some(word) = words.next() {
                if matches!(word.as_str(), "-C" | "--directory" | "--cd") {
                    from = words.next().map(String::as_str);
                } else if let Some(directory) = word.strip_prefix("--directory=") {
                    from = Some(directory);
                } else if !is_flag(word) {
                    let is_relative = !word.starts_with(['/', '~', '$']);
                    named.push(from.filter(|_| is_relative).map_or(word.clone(), |from| format!("{from}/{word}")));
                }
            }
            plain = named;
        }
        "chmod" | "chown" | "chgrp" | "setfacl" if has("-R --recursive") => {}
        "diff" if has("-r --recursive") => {}
        "docker" | "podman" | "nerdctl" => {
            let mounts = values(&texts, "-v|--volume|--mount");
            let host = |mount: &str| {
                let source =
                    mount.split(',').find_map(|p| p.strip_prefix("source=").or_else(|| p.strip_prefix("src=")));
                source.or_else(|| mount.split(':').next()).unwrap_or("").to_owned()
            };
            plain = mounts.into_iter().map(host).filter(|host| host.starts_with(['/', '~', '$', '.'])).collect();
        }
        "find" | "gfind" => {
            let at = texts.iter().position(|text| one_of("-exec|-execdir|-ok|-okdir", text))?;
            // What removing does to a tree is scored elsewhere.
            let removes = texts.get(at + 1).is_some_and(|text| one_of(rules::REMOVE_COMMANDS, &base_name(text)));
            return (!removes && find_covers(invocation, directories)).then_some(Reach::Above);
        }
        "fd" | "fdfind" => {
            if !has("-x -X --exec --exec-batch") || !has("-H -u --hidden --unrestricted") {
                return None;
            }
            if plain.len() < 2 {
                plain.push(".".to_owned());
            }
        }
        // Most of these are broad deletions already. This is for a Latch
        // home below a scratch directory.
        "rm" | "trash" if has("-r -R --recursive") && !is_broad => {}
        _ => return None,
    }
    if plain.iter().any(|text| reaches(directories, text, Reach::Inside)) {
        return Some(Reach::Inside);
    }
    plain.iter().any(|text| reaches(directories, text, Reach::Above)).then_some(Reach::Above)
}

/// Files that a command writes below a target directory, and paths that a Git
/// command writes, which the general rules read as plain arguments.
fn implied_changes(invocation: &Invocation, directories: &Directories, paths: &[PathUse]) -> bool {
    let name = invocation.name.as_str();
    let plain: Vec<&Word> = invocation.args.iter().filter(|w| !is_flag(&w.text) && w.text != "--").collect();
    if name == "git" {
        let access = match plain
            .iter()
            .map(|w| w.text.as_str())
            .find(|w| one_of("checkout|restore|switch|apply|stash|reset|rm|mv|clean", w))
        {
            Some("rm" | "mv" | "clean") => Access::Remove,
            Some(_) => Access::Write,
            None => return false,
        };
        return paths.iter().any(|path| changes_guard(&PathUse { access, resolved: path.resolved.clone() }));
    }
    if !one_of("cp|mv|install|ln|rsync|scp|ditto", name) {
        return false;
    }
    let target = option_value(&invocation.args, 't', "--target-directory").or_else(|| plain.last().copied().cloned());
    let Some(target) = target else { return false };
    let target_is_hook_directory = directories.resolve(&target.text).iter().any(is_hook_directory);
    plain.iter().filter(|source| source.text != target.text).any(|source| {
        // `dir/.`, `dir/*` and, for some tools, `dir/` give their content.
        let gives_content = source.text.ends_with(['/', '*', '.']);
        let file = source.text.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let written = directories.resolve(&format!("{}/{file}", target.text));
        (gives_content && target_is_hook_directory)
            || changes_guard(&PathUse { access: Access::Write, resolved: written })
    })
}

/// Adds the reason for the paths that an action names.
pub(crate) fn score_named_paths(places: &Places, part: &mut Part) {
    let inside = |path: &PathUse| path.resolved.iter().any(|resolved| places.reach(resolved) == Some(Reach::Inside));
    if part.paths.iter().any(|path| inside(path) || changes_guard(path)) {
        part.add(Reason::LatchTampering);
    }
}

/// Adds the reasons of one command.
pub(crate) fn score(invocation: &Invocation, directories: &Directories, messages: &[usize], part: &mut Part) {
    let places = directories.places;
    let name = invocation.name.as_str();
    let is_text = one_of(rules::TEXT_COMMANDS, name);
    score_named_paths(places, part);
    score_environment(invocation, directories, part);

    // `latch "$@"` could be any of its commands.
    if name == "latch" && operands(name, &invocation.args).first().is_some_and(|w| w.dynamic || w.glob) {
        part.add(Reason::LatchTampering);
    }

    let changes_things = one_of(rules::WRITE_COMMANDS, name) || one_of(rules::REMOVE_COMMANDS, name) || name == "cp";
    for (index, word) in invocation.args.iter().enumerate() {
        if one_of(KILLERS, name) && !is_flag(&word.text) {
            if finds_daemon(&word.text) && (!word.dynamic || mentions(&word.text, places).program) {
                part.add(Reason::LatchTampering);
            }
        } else if word.dynamic && !is_text && !messages.contains(&index) {
            let mention = mentions(&word.text, places);
            if mention.files || (changes_things && mention.program) {
                part.add(Reason::LatchTampering);
            }
        }
    }
    if invocation.findings.contains(&Reason::UnresolvedCommand) {
        if let Some(layer) = invocation.layers.last() {
            if mentions(&layer.words.join(" "), places).is_tampering() {
                part.add(Reason::LatchTampering);
            }
        }
    }
    if part.reasons.contains(&Reason::InlineCode) {
        let mut code: Vec<&str> = invocation.args.iter().map(|w| w.text.as_str()).collect();
        if let Input::Text(text) = &invocation.input {
            code.push(&text.text);
        }
        if code.iter().any(|text| mentions(text, places).is_tampering()) || mentions(&code.join(" "), places).control {
            part.add(Reason::LatchTampering);
        } else if code.iter().any(|text| mentions_hook_files(text)) {
            part.add(Reason::PolicyTampering);
        }
    }
    if matches!(name, "sed" | "gsed") && invocation.args.iter().any(|w| sed_opens_latch(&w.text, places)) {
        part.add(Reason::LatchTampering);
    }
    if implied_changes(invocation, directories, &part.paths) {
        part.add(Reason::LatchTampering);
    }
    if !part.reasons.contains(&Reason::LatchTampering) {
        match sweep(invocation, directories, part.reasons.contains(&Reason::RecursiveDeleteBroad)) {
            Some(Reach::Inside) => part.add(Reason::LatchTampering),
            Some(Reach::Above) => part.add(Reason::LatchHomeExposed),
            None => {}
        }
    }
}

/// `r file` and `w file` in a sed script.
fn sed_opens_latch(script: &str, places: &Places) -> bool {
    let opens = script.char_indices().any(|(at, c)| {
        matches!(c, 'r' | 'R' | 'w' | 'W') && script[at + 1..].trim_start().starts_with(['/', '~', '.', '$'])
    });
    let is_path = script.contains("/.latch") || !places.latch_home_texts().is_empty();
    opens && is_path && mentions(script, places).files
}

/// Finds what no single command of a line shows: a value that one command
/// prints or sets, and another one uses.
pub(crate) fn score_together(
    invocations: &[Invocation],
    list_words: &[Word],
    directories: &Directories,
) -> Vec<Reason> {
    let mut all = Vec::new();
    flatten(invocations, &mut all);
    let places = directories.places;
    let any = |names: &str| all.iter().any(|i| one_of(names, &i.name));
    let found = |reason: Reason| all.iter().any(|i| i.findings.contains(&reason));
    let is_program = |word: &Word| one_of("latch|latchd", &base_name(word.text.split(' ').next().unwrap_or("")));

    let runs_values = found(Reason::PipeToShell) || found(Reason::UnresolvedCommand);
    let uses_input = any(INPUT_READERS) || runs_values;
    let printed = || {
        all.iter().any(|invocation| {
            let args: Vec<&str> = invocation.args.iter().map(|w| w.text.as_str()).collect();
            let is_printed =
                one_of("echo|printf", &invocation.name) && mentions(&args.join(" "), places).is_tampering();
            let is_input = matches!(&invocation.input, Input::Text(text)
                if (invocation.name.is_empty() || one_of(INPUT_READERS, &invocation.name))
                    && mentions(&text.text, places).is_tampering());
            is_printed || is_input
        })
    };
    let named = || {
        all.iter()
            .any(|i| assignments(i).iter().any(|a| is_program(&a.value) || mentions(&a.value.text, places).control))
            || list_words.iter().any(is_program)
    };
    let kills_found_process = any(KILLERS)
        && all.iter().any(|i| {
            one_of("pgrep|pidof|ps|grep|egrep|fgrep|rg|awk|lsof|cat", &i.name)
                && i.args.iter().any(|w| w.text.len() > 4 && finds_daemon(&w.text))
        });
    let renames = any("alias") && all.iter().any(|i| one_of("latch|latchd", &i.name) && i.args.is_empty());

    let mut reasons = Vec::new();
    if list_words.iter().any(|word| names_latch(word, directories))
        || (uses_input && printed())
        || (runs_values && named())
        || kills_found_process
        || renames
    {
        reasons.push(Reason::LatchTampering);
    } else if any("xargs|gxargs|parallel|cpio")
        && !all.iter().any(|i| one_of(rules::REMOVE_COMMANDS, &i.name))
        && all.iter().any(|i| is_find(&i.name) && find_covers(i, directories))
    {
        reasons.push(Reason::LatchHomeExposed);
    }
    reasons
}

fn flatten<'i>(invocations: &'i [Invocation], all: &mut Vec<&'i Invocation>) {
    for invocation in invocations {
        all.push(invocation);
        flatten(&invocation.possible, all);
    }
}

/// Whether a search tool of a harness covers the Latch home among others.
pub(crate) fn search_covers(directories: &Directories, starts: &[&str], filters: &[&str]) -> bool {
    let starts = if starts.is_empty() { &["."] } else { starts };
    starts.iter().any(|start| reaches(directories, start, Reach::Above)) && !filters_exclude(filters)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_latch_in_program_text() {
        let places = Places::new(None, None, Some("/home/u")).with_latch_home(Some("/srv/state"));
        for text in [
            "open('/home/u/.latch/identity.json')",
            "os.path.join(home, '.latch', 'x')",
            "os.environ['LATCH_HOME']",
            "run(['latch', 'approve', id])",
            "system(\"latch --json away on\")",
            "connect('latchd.sock')",
            "read('/srv/state/identity.json')",
            "read('/SRV/State')",
        ] {
            assert!(mentions(text, &places).is_tampering(), "{text}");
        }
        for text in ["door latch", "a.latch", ".latch.toml", "latch status", "/srv/statement", "latches approve"] {
            assert!(!mentions(text, &places).is_tampering(), "{text}");
        }
    }

    #[test]
    fn finds_the_daemon_in_process_patterns() {
        for pattern in ["latchd", "[l]atchd", "latch", "^latch.*", "atchd", "/usr/bin/latchd"] {
            assert!(finds_daemon(pattern), "{pattern}");
        }
        for pattern in ["node", "lat", "d", "", "dispatch"] {
            assert!(!finds_daemon(pattern), "{pattern}");
        }
    }

    #[test]
    fn a_path_that_keeps_the_old_one_is_not_tampering() {
        for value in ["/x:$PATH", "$PATH:/x", "/a:${PATH}:/b", "$PATH"] {
            assert!(keeps_path(value), "{value}");
        }
        for value in ["/usr/bin:/bin", "", "${PATH#*:}", "$(echo $PATH)", "$PATHS"] {
            assert!(!keeps_path(value), "{value}");
        }
    }
}
