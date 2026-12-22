//! Turns a parsed command line into the commands that really run, by removing
//! wrappers such as `sudo`, `env`, `xargs` and `bash -c`.

use crate::pattern::{glob_match, is_flag, operands_match};
use crate::rules::{self, one_of, Reason, Wrapper, INTERPRETERS, SHELLS, WRAPPERS};
use crate::shell::{self, Assignment, Redirect, RedirectKind, Script, SimpleCommand, Word};

/// Upper bound on the words examined for one line. Words inside several
/// wrappers count several times.
const MAX_WORDS: usize = 20_000;
/// Deepest nesting of scripts inside arguments.
const MAX_DEPTH: usize = 12;

/// Directories whose programs an allow rule may name without the path.
const SYSTEM_DIRECTORIES: &[&str] =
    &["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/opt/homebrew/bin/"];

pub(crate) const FETCHERS: &str = "curl|wget|http|https|xh|aria2c|axel|fetch|lynx|w3m|links|nc|ncat|netcat|socat|ssh";

/// The command as seen at one level of wrapping.
#[derive(Debug, Clone)]
pub(crate) struct Layer {
    pub words: Vec<String>,
    /// An allow rule or a grant may match this layer.
    pub allow: bool,
}

/// What a command reads from standard input.
#[derive(Debug, Clone)]
pub(crate) enum Input {
    Inherited,
    Pipe {
        from_network: bool,
        /// The text, when the other side is an `echo` with known arguments.
        printed: Option<String>,
    },
    Text(Word),
    File,
}

/// One command that runs, with its wrappers removed.
#[derive(Debug, Clone)]
pub(crate) struct Invocation {
    /// Lower-case name without directory. Empty for bare assignments and
    /// redirections.
    pub name: String,
    /// The command word as written.
    pub written: String,
    pub args: Vec<Word>,
    pub assignments: Vec<Assignment>,
    pub redirects: Vec<Redirect>,
    pub input: Input,
    /// From the outermost wrapper to the command itself.
    pub layers: Vec<Layer>,
    /// Reasons found while removing wrappers.
    pub findings: Vec<Reason>,
    /// The command itself is fully described by `findings`; the command
    /// tables do not apply.
    pub handled: bool,
    /// Commands that might be hidden in the arguments. Only their high
    /// findings count.
    pub possible: Vec<Invocation>,
    /// The argument of the `cd` that must have succeeded for this command to
    /// run, when nothing after it can have changed the directory again.
    pub entered: Option<Word>,
}

/// Everything that a line could run.
#[derive(Debug, Clone, Default)]
pub(crate) struct Line {
    pub invocations: Vec<Invocation>,
    /// Commands may run in another order than they are written.
    pub has_loops: bool,
    /// See [`Script::list_words`].
    pub list_words: Vec<Word>,
}

/// Finds every command that `line` could run.
pub(crate) fn analyse_line(line: &str) -> Line {
    let mut expander = Expander { distrust_cd: changes_cd(line), ..Default::default() };
    match shell::parse(line) {
        Ok(script) => {
            expander.script(&script, &Command::default());
            Line { invocations: expander.out, has_loops: script.has_loops, list_words: expander.list_words }
        }
        Err(_) => Line { invocations: vec![unparsed(line)], ..Default::default() },
    }
}

/// `CDPATH`, an alias or a function can give `cd dir` another meaning.
fn changes_cd(text: &str) -> bool {
    text.contains("CDPATH") || text.contains("alias")
}

/// The same for a command given as an argument vector.
pub(crate) fn analyse_argv(argv: &[String]) -> Line {
    let mut expander = Expander { distrust_cd: argv.iter().any(|word| changes_cd(word)), ..Default::default() };
    let words = argv.iter().map(Word::literal).collect();
    expander.command(Command { words, ..Default::default() });
    Line { invocations: expander.out, has_loops: false, list_words: expander.list_words }
}

/// The stand-in for a line that could not be parsed. Its layers are every
/// suffix of the raw text, so that deny rules still have a chance to match.
fn unparsed(line: &str) -> Invocation {
    let words: Vec<String> = line
        .split(|c: char| c.is_whitespace() || ";&|()<>`'\"".contains(c))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect();
    let layers = (0..words.len().min(256))
        .map(|i| Layer { words: words[i..words.len().min(i + 64)].to_vec(), allow: false })
        .collect();
    Command { layers, findings: vec![Reason::UnparsedCommand], ..Default::default() }.finish(true)
}

/// A command on its way through the wrappers.
#[derive(Debug, Clone)]
struct Command {
    words: Vec<Word>,
    assignments: Vec<Assignment>,
    redirects: Vec<Redirect>,
    input: Input,
    layers: Vec<Layer>,
    allow: bool,
    findings: Vec<Reason>,
    possible: Vec<Invocation>,
    entered: Option<Word>,
    depth: usize,
}

impl Default for Command {
    fn default() -> Self {
        Command {
            words: Vec::new(),
            assignments: Vec::new(),
            redirects: Vec::new(),
            input: Input::Inherited,
            layers: Vec::new(),
            allow: true,
            findings: Vec::new(),
            possible: Vec::new(),
            entered: None,
            depth: 0,
        }
    }
}

impl Command {
    fn finish(self, handled: bool) -> Invocation {
        let mut words = self.words.into_iter();
        let written = words.next().map(|w| w.text).unwrap_or_default();
        Invocation {
            name: base_name(&written),
            written,
            args: words.collect(),
            assignments: self.assignments,
            redirects: self.redirects,
            input: self.input,
            layers: self.layers,
            findings: self.findings,
            handled,
            possible: self.possible,
            entered: self.entered,
        }
    }

    /// Starting point for commands found inside this one.
    fn inner(&self) -> Command {
        Command {
            input: self.input.clone(),
            layers: self.layers.clone(),
            allow: self.allow,
            depth: self.depth + 1,
            ..Default::default()
        }
    }
}

pub(crate) fn base_name(word: &str) -> String {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word).to_lowercase();
    name.strip_suffix(".exe").map(str::to_owned).unwrap_or(name)
}

/// Whether a bare name, or a path in a system directory, was used. Then the
/// base name says which program runs.
fn is_trusted_location(word: &str) -> bool {
    !word.contains(['/', '\\'])
        || SYSTEM_DIRECTORIES.iter().any(|d| word.strip_prefix(d).is_some_and(|rest| !rest.contains('/')))
}

/// Whether the built-in tables know the command.
pub(crate) fn is_known(name: &str) -> bool {
    rules::rules_for(name).next().is_some() || rules::low_risk_for(name).next().is_some()
}

fn is_risky_name(name: &str) -> bool {
    rules::rules_for(name).next().is_some()
        || one_of(SHELLS, name)
        || interpreter(name).is_some()
        || WRAPPERS.iter().any(|w| one_of(w.command.split(' ').next().unwrap_or(""), name))
        || one_of("xargs|eval|find|fd|su|aws", name)
}

pub(crate) fn interpreter(name: &str) -> Option<&'static str> {
    INTERPRETERS.iter().find(|(names, _)| one_of(names, name)).map(|(_, options)| *options)
}

fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Reads `NAME=value` from an argument of `env`, `export` and similar, where
/// quoting does not matter.
pub(crate) fn assignment_argument(word: &Word) -> Option<Assignment> {
    let (name, value) = word.text.split_once('=')?;
    if let Some(name) = name.strip_suffix('+').filter(|name| is_name(name)) {
        // `export NAME+=x` keeps the old value.
        let value = word.with_text(format!("${{{name}}}{value}"));
        return Some(Assignment { name: name.to_owned(), value });
    }
    is_name(name).then(|| {
        let mut value = Word::literal(value);
        value.dynamic = word.dynamic;
        Assignment { name: name.to_owned(), value }
    })
}

/// Removes the options of a wrapper. Returns the assignments and the words of
/// the inner command, and whether an option was not in the table.
fn strip_options(wrapper: &Wrapper, args: &[Word]) -> (Vec<Assignment>, Vec<Word>, bool) {
    let takes_value = |option: &str| wrapper.value_options.split(' ').any(|o| o == option);
    let is_plain = |option: &str| wrapper.flags.split(' ').any(|o| o == option);
    // `watch 'A=1 cmd'` and `ssh` hand the whole text to a shell instead.
    let takes_assignments = !wrapper.command.is_empty();
    let mut assignments = Vec::new();
    let mut unknown = false;
    let mut skip = wrapper.skip;
    let mut at = 0;
    while let Some(word) = args.get(at) {
        let text = word.text.as_str();
        if text == "--" {
            at += 1 + std::mem::take(&mut skip);
            while let Some(assignment) = args.get(at).and_then(assignment_argument).filter(|_| takes_assignments) {
                assignments.push(assignment);
                at += 1;
            }
            break;
        } else if text == "-" && is_plain("-") {
        } else if is_flag(text) && !word.dynamic {
            if takes_value(text) {
                at += 1;
            } else if is_plain(text) {
            } else if text.starts_with("--") {
                let name = text.split('=').next().unwrap_or(text);
                unknown |= !(text.contains('=') && (takes_value(name) || is_plain(name)));
            } else {
                // A cluster such as `-nu root`, or an attached value.
                for (index, letter) in text[1..].char_indices() {
                    let option = format!("-{letter}");
                    if takes_value(&option) {
                        if text.len() == 1 + index + letter.len_utf8() {
                            at += 1;
                        }
                        break;
                    }
                    unknown |= !is_plain(&option) && !letter.is_ascii_digit();
                }
            }
        } else if let Some(assignment) = assignment_argument(word).filter(|_| takes_assignments) {
            assignments.push(assignment);
        } else if skip > 0 {
            skip -= 1;
        } else {
            break;
        }
        at += 1;
    }
    (assignments, args.get(at..).unwrap_or_default().to_vec(), unknown)
}

/// The operands of a command, without options and without the values of the
/// options that come before the subcommand.
pub(crate) fn operands<'w>(name: &str, args: &'w [Word]) -> Vec<&'w Word> {
    let value_options =
        rules::GLOBAL_VALUE_OPTIONS.iter().find(|(names, _)| one_of(names, name)).map_or("", |(_, options)| *options);
    let mut found = Vec::new();
    let mut args = args.iter();
    let mut only_operands = false;
    while let Some(word) = args.next() {
        if !only_operands && word.text == "--" {
            only_operands = true;
        } else if !only_operands && is_flag(&word.text) {
            if found.is_empty() && value_options.split(' ').any(|o| o == word.text) {
                args.next();
            }
        } else if !(name == "cargo" && found.is_empty() && word.text.starts_with('+')) {
            found.push(word);
        }
    }
    found
}

#[derive(Default)]
struct Expander {
    out: Vec<Invocation>,
    examined: usize,
    list_words: Vec<Word>,
    /// `cd` may be something else than the command of the shell.
    distrust_cd: bool,
}

/// Longest distance from a `cd` to a command that is sure to run after it.
const MAX_AFTER_CD: usize = 32;

/// Whether a command cannot change the directory of the shell. Only commands
/// from the tables count, because another name could be a shell function.
fn stays_in_directory(command: &SimpleCommand) -> bool {
    const CHANGES: &str = "cd|pushd|popd|dirs|chdir|eval|source|.|builtin|command|exec|trap|alias|noglob|nocorrect|-";
    command.words.first().is_none_or(|word| {
        !word.dynamic && !word.glob && !one_of(CHANGES, &word.text) && is_known(&base_name(&word.text))
    })
}

/// The argument of the `cd` that must have run just before `command`.
fn entered_directory(script: &Script, index: usize) -> Option<Word> {
    let at = script.commands[index].after_cd.filter(|at| index - at <= MAX_AFTER_CD)?;
    let stays = script.commands[at + 1..index].iter().all(stays_in_directory);
    let target = script.commands[at].words[1..].iter().find(|word| word.text != "--" && !is_flag(&word.text));
    (stays && !script.has_loops).then(|| target.cloned().unwrap_or_else(|| Word::literal("~")))
}

impl Expander {
    fn script(&mut self, script: &Script, outer: &Command) {
        self.distrust_cd |= !script.functions.is_empty();
        self.list_words.extend(script.list_words.iter().cloned());
        for (index, command) in script.commands.iter().enumerate() {
            let mut inner = outer.inner();
            inner.input = input_of(command, script, &outer.input);
            inner.words = command.words.clone();
            inner.assignments = command.assignments.clone();
            inner.redirects = command.redirects.clone();
            if !self.distrust_cd {
                inner.entered = entered_directory(script, index);
            }
            // A function that calls itself, as in a fork bomb.
            let name = command.words.first().map(|w| w.text.as_str());
            if script.functions.iter().any(|(f, body)| Some(f.as_str()) == name && body.contains(&index)) {
                inner.findings.push(Reason::SystemDamage);
            }
            // After a definition, a name may mean something else.
            inner.allow &= script.functions.is_empty();
            self.command(inner);
        }
    }

    /// Parses text that a shell will run, and expands it.
    fn text(&mut self, text: &Word, outer: &mut Command) {
        if text.dynamic {
            outer.findings.push(Reason::UnresolvedCommand);
        }
        match shell::parse(&text.text) {
            Ok(script) if outer.depth < MAX_DEPTH => {
                let mut from = outer.clone();
                from.input = Input::Inherited;
                if matches!(outer.input, Input::Pipe { .. }) {
                    from.input = outer.input.clone();
                }
                self.script(&script, &from);
            }
            _ => outer.findings.push(Reason::UnparsedCommand),
        }
    }

    /// Expands the commands that could be hidden in `args`.
    fn guess(&mut self, args: &[Word], outer: &Command) -> Vec<Invocation> {
        let kept = std::mem::take(&mut self.out);
        for (index, word) in args.iter().enumerate() {
            if self.examined > MAX_WORDS {
                break;
            }
            let mut inner =
                Command { depth: outer.depth + 1, allow: false, input: outer.input.clone(), ..Default::default() };
            if word.text.contains([' ', ';', '&', '|', '\t', '\n']) {
                if let (Ok(script), true) = (shell::parse(&word.text), inner.depth < MAX_DEPTH) {
                    self.script(&script, &inner);
                }
            } else if !word.dynamic && is_risky_name(&base_name(&word.text)) {
                inner.words = args[index..].to_vec();
                self.command(inner);
            }
        }
        std::mem::replace(&mut self.out, kept)
    }

    fn finish(&mut self, command: Command, handled: bool) {
        self.out.push(command.finish(handled));
    }

    fn command(&mut self, mut command: Command) {
        loop {
            self.examined += 8 + command.words.len();
            if self.examined > MAX_WORDS || command.depth > MAX_DEPTH {
                command.findings.push(Reason::UnparsedCommand);
                return self.finish(command, true);
            }
            let Some(head) = command.words.first().cloned() else { return self.finish(command, true) };
            let texts = command.words.iter().map(|w| w.text.clone());
            let mut layer: Vec<String> = texts.collect();
            let is_bracket = head.text == "[";
            if head.dynamic || (head.glob && !is_bracket) || head.text.starts_with('=') {
                command.layers.push(Layer { words: layer, allow: false });
                command.findings.push(Reason::UnresolvedCommand);
                command.possible = self.guess(&command.words[1..], &command);
                return self.finish(command, true);
            }
            let name = base_name(&head.text);
            let trusted = is_trusted_location(&head.text);
            // Allow rules compare the word as written, so that `./git` is not
            // `git`. Restrictions also compare the bare name.
            if trusted {
                layer[0] = head.text.rsplit('/').next().unwrap_or(&name).to_owned();
            }
            let allow = command.allow && command.words.iter().all(|w| !w.dynamic);
            command.layers.push(Layer { words: layer, allow });
            let args = command.words[1..].to_vec();

            if !trusted {
                // `./ls` can be anything.
                command.findings.push(Reason::RunsScript);
            } else if args.len() == 1
                && matches!(args[0].text.as_str(), "--version" | "--help")
                && (is_known(&name) || is_risky_name(&name))
            {
                return self.finish(command, true);
            }
            if one_of(SHELLS, &name) {
                return self.shell(command, &name, &args);
            }
            match name.as_str() {
                "eval" => {
                    let mut text = Word::literal(join(&args));
                    text.dynamic = args.iter().any(|w| w.dynamic);
                    self.text(&text, &mut command);
                    return self.finish(command, true);
                }
                "source" | "." => {
                    match args.first() {
                        Some(script) if !script.dynamic => command.findings.push(Reason::RunsScript),
                        _ => command.findings.push(Reason::UnresolvedCommand),
                    }
                    add_fetched_argument(&mut command, &args);
                    return self.finish(command, true);
                }
                "xargs" | "gxargs" | "parallel" => return self.xargs(command, &name, &args),
                "find" | "gfind" | "fd" | "fdfind" => return self.find(command, &args),
                "ssh" | "autossh" => return self.ssh(command, &args),
                "su" | "sg" | "script" | "flock" if option_value(&args, 'c', "--command").is_some() => {
                    if matches!(name.as_str(), "su" | "sg") {
                        command.findings.push(Reason::PrivilegeEscalation);
                    }
                    let text = option_value(&args, 'c', "--command").unwrap_or_default();
                    command.allow = false;
                    self.text(&text, &mut command);
                    return self.finish(command, true);
                }
                "su" => {
                    command.findings.push(Reason::PrivilegeEscalation);
                    return self.finish(command, true);
                }
                "watch" => {
                    let watch = wrapper_for("watch");
                    let (_, inner, _) = strip_options(&watch, &args);
                    let mut text = Word::literal(join(&inner));
                    text.dynamic = inner.iter().any(|w| w.dynamic);
                    self.text(&text, &mut command);
                    return self.finish(command, true);
                }
                "alias" => {
                    for alias in args.iter().filter_map(|w| Some(w.with_text(w.text.split_once('=')?.1))) {
                        self.text(&alias, &mut command);
                    }
                    // Later commands may mean something else now.
                    command.findings.push(Reason::UnknownCommand);
                    return self.finish(command, true);
                }
                "trap" => {
                    if let Some(handler) = args.first().filter(|w| !is_flag(&w.text)) {
                        self.text(handler, &mut command);
                    }
                    return self.finish(command, true);
                }
                "command" if args.first().is_some_and(|w| matches!(w.text.as_str(), "-v" | "-V")) => {
                    return self.finish(command, true);
                }
                "git" => {
                    self.git_hooks(&mut command, &args);
                    return self.finish(command, false);
                }
                "python" | "python2" | "python3" | "pypy3" if module_position(&args).is_some() => {
                    let at = module_position(&args).unwrap_or(0);
                    command.words = args[at..].to_vec();
                    continue;
                }
                _ => {}
            }
            if let Some(options) = interpreter(&name) {
                if self.interpreter(&mut command, &name, options, &args) {
                    return self.finish(command, true);
                }
            }
            if name == "env" {
                if let Some(text) = option_value(&args, 'S', "--split-string") {
                    let rest: Vec<Word> =
                        args.iter().skip_while(|w| !w.text.contains(&text.text)).skip(1).cloned().collect();
                    let mut joined = Word::literal(format!("env {} {}", text.text, join(&rest)));
                    joined.dynamic = text.dynamic || rest.iter().any(|w| w.dynamic);
                    command.allow = false;
                    self.text(&joined, &mut command);
                    return self.finish(command, true);
                }
            }
            if let Some((wrapper, args)) = find_wrapper(&name, &args) {
                let (assignments, inner, unknown) = strip_options(wrapper, &args);
                command.findings.extend(wrapper.reason);
                command.allow &= wrapper.transparent && trusted && !unknown;
                command.assignments.extend(assignments);
                if unknown {
                    let guesses = self.guess(&args, &command);
                    command.possible.extend(guesses);
                }
                if let Some(text) =
                    option_value(&args, 'c', "--call").filter(|_| wrapper.reason == Some(Reason::PackageRunner))
                {
                    self.text(&text, &mut command);
                }
                if inner.is_empty() {
                    if name == "env" {
                        command.findings.push(Reason::EnvironmentRead);
                    }
                    return self.finish(command, true);
                }
                command.words = inner;
                // The wrapper may start the command in another directory.
                command.entered = None;
                continue;
            }
            // `pnpm prisma ...` runs a program of the project.
            if one_of("pnpm|yarn|bun", &name) {
                let first = operands(&name, &args).first().map(|w| w.text.clone());
                if let Some(first) = first.filter(|word| !is_subcommand(&name, word)) {
                    let at = args.iter().position(|w| w.text == first).unwrap_or(0);
                    command.words = args[at..].to_vec();
                    command.allow = false;
                    continue;
                }
            }
            if one_of(rules::RUNNERS, &name) || !is_known(&name) {
                let guesses = self.guess(&args, &command);
                command.possible.extend(guesses);
            }
            return self.finish(command, false);
        }
    }

    fn shell(&mut self, mut command: Command, name: &str, args: &[Word]) {
        let mut inline = false;
        let mut stdin = false;
        let mut at = 0;
        while let Some(word) = args.get(at).filter(|w| !w.dynamic) {
            let text = word.text.as_str();
            if text == "--" || text == "-" {
                at += 1;
                break;
            } else if text == "--rcfile" || text == "--init-file" {
                command.findings.push(Reason::RunsScript);
                at += 1;
            } else if text.eq_ignore_ascii_case("-command") || text == "--command" || text.eq_ignore_ascii_case("/c") {
                inline = true;
            } else if text.starts_with("--") {
            } else if text.starts_with(['-', '+']) && text.len() > 1 {
                inline |= text.contains('c') && text.starts_with('-');
                stdin |= text.contains('s') && text.starts_with('-');
                at += text.chars().filter(|c| matches!(c, 'o' | 'O')).count().min(1);
            } else {
                break;
            }
            at += 1;
        }
        let is_posix = one_of("sh|bash|zsh|dash|ksh|ash|mksh|rbash|yash", name);
        let operand = args.get(at);
        match operand {
            Some(script) if inline => {
                if !is_posix {
                    command.findings.push(Reason::UnparsedCommand);
                }
                self.text(script, &mut command);
            }
            Some(script)
                if !stdin && !matches!(script.text.as_str(), "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0") =>
            {
                let reason = if script.dynamic { Reason::UnresolvedCommand } else { Reason::RunsScript };
                command.findings.push(reason);
                add_fetched_argument(&mut command, args);
            }
            _ => match command.input.clone() {
                Input::Text(text) => {
                    if !is_posix {
                        command.findings.push(Reason::UnparsedCommand);
                    }
                    command.input = Input::Inherited;
                    self.text(&text, &mut command);
                }
                Input::Pipe { from_network, printed } => {
                    command.findings.push(pipe_reason(from_network));
                    if let Some(text) = printed.filter(|_| is_posix) {
                        command.input = Input::Inherited;
                        self.text(&Word::literal(text), &mut command);
                    }
                }
                Input::File | Input::Inherited => command.findings.push(Reason::RunsScript),
            },
        }
        self.finish(command, true);
    }

    /// Returns true when the interpreter is fully described by its findings.
    fn interpreter(&mut self, command: &mut Command, name: &str, options: &str, args: &[Word]) -> bool {
        let before_script: Vec<&Word> = args.iter().take_while(|w| is_flag(&w.text)).collect();
        let inline = before_script.iter().any(|word| {
            options.split(' ').any(|option| {
                word.text.split('=').next() == Some(option)
                    || (option.len() == 2 && !word.text.starts_with("--") && word.text.contains(&option[1..]))
            })
        });
        if inline || (name == "deno" && operands(name, args).first().is_some_and(|w| w.text == "eval")) {
            command.findings.push(Reason::InlineCode);
            if args.iter().any(|w| w.dynamic && !w.quoted) {
                command.findings.push(Reason::UnresolvedCommand);
            }
            command.possible = self.guess(args, command);
            return true;
        }
        if matches!(name, "deno" | "bun") {
            return false;
        }
        let script = args[before_script.len()..].iter().find(|w| w.text != "-" && w.text != "/dev/stdin");
        match (script, &command.input) {
            (Some(script), _) if script.dynamic => command.findings.push(Reason::UnresolvedCommand),
            (Some(_), _) => command.findings.push(Reason::RunsScript),
            (None, Input::Pipe { from_network, .. }) => command.findings.push(pipe_reason(*from_network)),
            (None, Input::Text(_)) => command.findings.push(Reason::InlineCode),
            (None, _) => command.findings.push(Reason::RunsScript),
        }
        add_fetched_argument(command, args);
        true
    }

    fn xargs(&mut self, mut command: Command, name: &str, args: &[Word]) {
        let (_, mut inner, unknown) = strip_options(&wrapper_for(name), args);
        command.allow = false;
        let placeholder = option_value(args, 'I', "--replace").map(|w| w.text);
        let placeholder = placeholder.filter(|p| !p.is_empty()).unwrap_or_else(|| "{}".to_owned());
        let mut replaced = false;
        for word in &mut inner {
            if word.text.contains(&placeholder) {
                word.dynamic = true;
                replaced = true;
            }
            if name == "parallel" && word.text == ":::" {
                replaced = true;
            }
        }
        if unknown || name == "parallel" {
            command.possible = self.guess(args, &command);
        }
        if inner.is_empty() {
            // Without a command, `xargs` prints and `parallel` runs its input.
            if name == "parallel" {
                command.findings.push(Reason::PipeToShell);
            }
            return self.finish(command, true);
        }
        if !replaced {
            let known = match &command.input {
                Input::Pipe { printed: Some(text), .. } => text.as_str(),
                Input::Text(text) if !text.dynamic => text.text.as_str(),
                _ => "",
            };
            inner.extend(known.split_whitespace().take(64).map(Word::literal));
            inner.push(Word::unknown("$ARGUMENTS_FROM_INPUT"));
        }
        // `parallel` hands the joined words to a shell.
        if name == "parallel" && inner[0].text.contains(' ') {
            let text = inner[0].clone();
            self.text(&text, &mut command);
            return self.finish(command, true);
        }
        let mut next = command.inner();
        next.input = Input::Inherited;
        next.words = inner;
        self.command(next);
        self.finish(command, true);
    }

    fn find(&mut self, mut command: Command, args: &[Word]) {
        let is_exec = |w: &Word| {
            matches!(w.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir" | "-x" | "-X" | "--exec" | "--exec-batch")
        };
        let starts: Vec<Word> = args.iter().take_while(|w| !w.text.starts_with(['-', '(', '!'])).cloned().collect();
        let starts = if starts.is_empty() { vec![Word::literal(".")] } else { starts };
        let mut at = 0;
        while let Some(offset) = args[at..].iter().position(is_exec) {
            let from = at + offset + 1;
            let len = args[from..].iter().position(|w| w.text == ";" || w.text == "+").unwrap_or(args.len() - from);
            let mut words = Vec::new();
            for (index, word) in args[from..from + len].iter().enumerate() {
                if word.text == "{}" && index > 0 {
                    // Something below a starting point.
                    words.extend(starts.iter().map(|start| start.with_text(format!("{}/{{}}", start.text))));
                } else if word.text.contains("{}") {
                    words.push(Word::unknown(word.text.clone()));
                } else {
                    words.push(word.clone());
                }
            }
            if words.first().is_some_and(|w| base_name(&w.text) == "rm") {
                command.findings.push(Reason::RecursiveDelete);
            }
            let mut inner = command.inner();
            inner.allow = false;
            inner.words = words;
            self.command(inner);
            at = from + len;
        }
        self.finish(command, false);
    }

    fn ssh(&mut self, mut command: Command, args: &[Word]) {
        let (_, rest, _) = strip_options(&wrapper_for("ssh"), args);
        command.allow = false;
        // The first operand is the host.
        if let Some(remote) = rest.get(1..).filter(|words| !words.is_empty()) {
            let mut text = Word::literal(join(remote));
            text.dynamic = remote.iter().any(|w| w.dynamic);
            self.text(&text, &mut command);
        } else if let Input::Text(text) = command.input.clone() {
            self.text(&text, &mut command);
        }
        if args.iter().any(|w| w.text.to_lowercase().contains("command")) {
            // `-o ProxyCommand=...` runs a program on this machine.
            command.findings.push(Reason::InlineCode);
        }
        command.findings.push(Reason::RemoteExecution);
        self.finish(command, true);
    }

    /// Commands that Git runs for the caller.
    fn git_hooks(&mut self, command: &mut Command, args: &[Word]) {
        let texts: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
        let after = |words: [&str; 2]| {
            operands_match(&words, &texts).then(|| texts.iter().position(|w| *w == words[1]).map_or(0, |i| i + 1))
        };
        let mut inner = command.inner();
        inner.allow = false;
        if let Some(at) = after(["bisect", "run"]) {
            inner.words = args[at..].to_vec();
            self.command(inner);
        } else if let Some(at) = after(["submodule", "foreach"]) {
            let words: Vec<Word> = args[at..].iter().skip_while(|w| is_flag(&w.text)).cloned().collect();
            let mut text = Word::literal(join(&words));
            text.dynamic = words.iter().any(|w| w.dynamic);
            self.text(&text, command);
        } else if operands_match(&["rebase"], &texts) {
            if let Some(text) = option_value(args, 'x', "--exec") {
                self.text(&text, command);
            }
        }
    }
}

fn pipe_reason(from_network: bool) -> Reason {
    if from_network {
        Reason::NetworkPipeToShell
    } else {
        Reason::PipeToShell
    }
}

/// `bash <(curl ...)`: the argument itself fetches the code.
fn add_fetched_argument(command: &mut Command, args: &[Word]) {
    if args.iter().any(|w| w.dynamic && mentions_fetcher(&w.text)) {
        command.findings.push(Reason::NetworkPipeToShell);
    }
}

fn mentions_fetcher(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).any(|word| one_of(FETCHERS, word))
}

fn input_of(command: &SimpleCommand, script: &Script, outer: &Input) -> Input {
    let from_redirect = command.redirects.iter().rev().find_map(|r| match &r.kind {
        RedirectKind::HereDoc(index) => Some(Input::Text(script.heredocs[*index].body.clone())),
        RedirectKind::HereString => Some(Input::Text(r.target.clone())),
        RedirectKind::Read => Some(Input::File),
        _ => None,
    });
    from_redirect.unwrap_or_else(|| match &command.upstream {
        Some(range) => {
            let sources = &script.commands[range.clone()];
            Input::Pipe {
                from_network: sources.iter().any(|c| c.words.iter().any(|w| mentions_fetcher(&w.text))),
                printed: printed_text(sources),
            }
        }
        None => outer.clone(),
    })
}

/// What `echo ...` or `printf ...` prints, when the shell expands nothing.
fn printed_text(sources: &[SimpleCommand]) -> Option<String> {
    let [command] = sources else { return None };
    let (name, args) = command.words.split_first()?;
    let is_known = matches!(name.text.as_str(), "echo" | "printf") && args.iter().all(|w| !w.dynamic);
    let start =
        args.iter().take_while(|w| matches!(w.text.as_str(), "-e" | "-n" | "-E" | "-en" | "-ne" | "--")).count();
    // A line break written as `\n` separates commands here.
    is_known.then(|| join(&args[start..]).replace("\\n", "\n"))
}

fn join(words: &[Word]) -> String {
    words.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ")
}

/// The value of an option, as `-c value`, `-cvalue`, `-xc value`,
/// `--long value` or `--long=value`.
pub(crate) fn option_value(args: &[Word], short: char, long: &str) -> Option<Word> {
    args.iter().take_while(|w| w.text != "--").enumerate().find_map(|(index, word)| {
        if word.text == long {
            return args.get(index + 1).cloned();
        }
        if let Some(value) = word.text.strip_prefix(long).and_then(|rest| rest.strip_prefix('=')) {
            return Some(word.with_text(value));
        }
        if !is_flag(&word.text) || word.text.starts_with("--") {
            return None;
        }
        let at = word.text.find(short)?;
        let rest = &word.text[at + short.len_utf8()..];
        if rest.is_empty() {
            args.get(index + 1).cloned()
        } else {
            Some(word.with_text(rest))
        }
    })
}

fn wrapper_for(name: &str) -> Wrapper {
    let (value_options, flags) = match name {
        "ssh" => (
            "-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w",
            "-4 -6 -A -a -C -f -G -g -K -k -M -N -n -q -s -T -t -V -v -X -x -Y -y",
        ),
        "watch" => ("-n --interval -q --equexit", "-b -c -d -e -g -p -r -t -w -x --color --differences --no-title"),
        "parallel" => (
            "-j --jobs -a --arg-file -I --joblog --results -S --sshlogin --timeout --retries --delay --colsep -n -N -L",
            "-k --keep-order -0 --null -v --verbose --bar --progress --dry-run --halt -q --quote -X -m -u --ungroup",
        ),
        _ => (
            "-I -n -P -L -d -E -s -a -J -R -S --max-args --max-procs --max-lines --delimiter --arg-file --max-chars --process-slot-var",
            "-0 -r -t -p -x -o -i -l -e --null --no-run-if-empty --verbose --interactive --exit --open-tty --replace",
        ),
    };
    Wrapper { command: "", value_options, flags, skip: 0, transparent: false, reason: None }
}

/// Finds the wrapper entry for a command. For entries such as `npm exec`, the
/// returned arguments start after the subcommand.
fn find_wrapper(name: &str, args: &[Word]) -> Option<(&'static Wrapper, Vec<Word>)> {
    WRAPPERS.iter().find_map(|wrapper| match wrapper.command.split_once(' ') {
        None => one_of(wrapper.command, name).then(|| (wrapper, args.to_vec())),
        Some((names, subcommands)) => {
            if !one_of(names, name) {
                return None;
            }
            let first = operands(name, args).first().map(|w| w.text.clone())?;
            if !one_of(subcommands, &first) {
                return None;
            }
            let at = args.iter().position(|w| w.text == first)?;
            Some((wrapper, args[at + 1..].to_vec()))
        }
    })
}

fn is_subcommand(name: &str, word: &str) -> bool {
    let first_matches = |sub: &str| sub.split(' ').next().is_some_and(|s| !s.is_empty() && one_of(s, word));
    rules::rules_for(name).any(|rule| first_matches(rule.1))
        || rules::low_risk_for(name).any(|(sub, _)| first_matches(sub))
}

/// Where the module name of `python -m module` is.
fn module_position(args: &[Word]) -> Option<usize> {
    let at = args.iter().take_while(|w| is_flag(&w.text)).position(|w| glob_match("-*m", &w.text))?;
    (!args[..=at].iter().any(|w| w.text.contains('c')) && at + 1 < args.len()).then_some(at + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The commands left after removing wrappers, without the wrappers.
    fn inner(line: &str) -> Vec<String> {
        analyse_line(line)
            .invocations
            .iter()
            .filter(|i| !i.handled)
            .map(|i| format!("{} {}", i.name, join(&i.args)).trim().to_owned())
            .collect()
    }

    #[test]
    fn removes_wrappers() {
        for line in [
            "rm -rf x",
            "/bin/rm -rf x",
            "\\rm -rf x",
            "sudo rm -rf x",
            "sudo -u root -- rm -rf x",
            "sudo -nu root A=1 rm -rf x",
            "sudo -uroot rm -rf x",
            "A=1 env -i B=2 rm -rf x",
            "env -S 'rm -rf x'",
            "nohup nice -n 10 time -p rm -rf x",
            "timeout -k 5 10s rm -rf x",
            "bash -c 'rm -rf x'",
            "bash -lc 'rm -rf x'",
            "bash -euo pipefail -c 'rm -rf x'",
            "sh -c \"bash -c 'rm -rf x'\"",
            "bash <<< 'rm -rf x'",
            "bash <<'E'\nrm -rf x\nE",
            "eval rm -rf x",
            "eval 'rm -rf' x",
            "su - bob -c 'rm -rf x'",
            "watch -n 1 rm -rf x",
            "command rm -rf x",
            "exec -a ls rm -rf x",
            "npx rm -rf x",
            "busybox rm -rf x",
            "find . -exec rm -rf x \\;",
            "ssh -p 22 host rm -rf x",
            "trap 'rm -rf x' EXIT",
        ] {
            assert!(inner(line).contains(&"rm -rf x".to_owned()), "{line}: {:?}", inner(line));
        }
    }

    #[test]
    fn only_transparent_wrappers_keep_allow_rules() {
        let allowed = |line: &str| {
            analyse_line(line)
                .invocations
                .iter()
                .flat_map(|i| &i.layers)
                .any(|l| l.allow && l.words.join(" ") == "git status")
        };
        for line in
            ["git status", "/usr/bin/git status", "time git status", "timeout 5 git status", "bash -c 'git status'"]
        {
            assert!(allowed(line), "{line}");
        }
        for line in [
            "sudo git status",
            "./git status",
            "/tmp/git status",
            "git() { rm x; }; git status",
            "nice --odd git status",
        ] {
            assert!(!allowed(line), "{line}");
        }
    }

    #[test]
    fn option_values_in_every_spelling() {
        let args = |line: &str| line.split(' ').map(Word::literal).collect::<Vec<_>>();
        for line in ["-c v", "-cv", "-xc v", "--call v", "--call=v"] {
            assert_eq!(option_value(&args(line), 'c', "--call").unwrap().text, "v", "{line}");
        }
        assert!(option_value(&args("-- -c v"), 'c', "--call").is_none());
    }
}
