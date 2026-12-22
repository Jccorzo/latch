//! A small parser for POSIX and Bash command lines.
//!
//! It answers one question: which simple commands could this line run? Nothing
//! is executed or expanded. The result is a flat list, in source order, that
//! includes commands inside pipelines, subshells, loops, functions, command
//! substitutions, process substitutions and here-documents.
//!
//! The parser is strict. Syntax it does not know is an error, and the caller
//! scores an error as the highest risk. It must never return a command list
//! that silently leaves something out.

use std::ops::Range;

/// Longest command line the parser accepts, in characters.
const MAX_CHARS: usize = 64 * 1024;
/// Deepest nesting of substitutions and compound commands.
const MAX_DEPTH: usize = 40;
/// Upper bound on work, so that backtracking on odd input stays cheap.
const MAX_STEPS: usize = 200_000;

const KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "fi", "while", "until", "do", "done", "for", "select", "case", "esac", "function",
    "{", "}", "!", "time", "coproc", "[[",
];

/// Why a command line could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(&'static str);

/// One word of a command after quote removal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Word {
    /// The text. An expansion is kept as its source, for example `$HOME`.
    pub text: String,
    /// True when the final value is not known: the word has a variable, a
    /// substitution or a brace expansion.
    pub dynamic: bool,
    /// True when any part was quoted or escaped.
    pub quoted: bool,
    /// True when the word has an unquoted `*`, `?` or `[`.
    pub glob: bool,
    /// Byte position of `=` when the word could be an assignment.
    assign: Option<usize>,
}

impl Word {
    /// A word whose text is known.
    pub fn literal(text: impl Into<String>) -> Self {
        Word { text: text.into(), ..Default::default() }
    }

    /// A word whose value is not known.
    pub fn unknown(text: impl Into<String>) -> Self {
        Word { text: text.into(), dynamic: true, ..Default::default() }
    }

    /// The same word with other text.
    pub fn with_text(&self, text: impl Into<String>) -> Self {
        Word { text: text.into(), assign: None, ..self.clone() }
    }

    /// Splits `NAME=value` into its parts.
    pub fn as_assignment(&self) -> Option<Assignment> {
        let at = self.assign?;
        let name = self.text[..at].trim_end_matches('+');
        let name = name.split('[').next().unwrap_or(name).to_owned();
        let value = &self.text[at + 1..];
        // `NAME+=x` keeps the old value.
        let appends = self.text[..at].ends_with('+');
        let value = if appends { self.with_text(format!("${{{name}}}{value}")) } else { self.with_text(value) };
        Some(Assignment { name, value })
    }
}

/// `NAME=value` in front of a command, or on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub name: String,
    pub value: Word,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectKind {
    Read,
    /// Any operator that can create or change the target.
    Write,
    /// `2>&1` and similar: no file is involved.
    Duplicate,
    /// Index into [`Script::heredocs`].
    HereDoc(usize),
    HereString,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub kind: RedirectKind,
    pub target: Word,
}

/// A command with its words, as written, before wrappers are removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimpleCommand {
    pub assignments: Vec<Assignment>,
    /// Empty when the command only has assignments or redirections.
    pub words: Vec<Word>,
    pub redirects: Vec<Redirect>,
    /// Set when standard input comes from a pipe or from the redirection of an
    /// enclosing group. The range names the commands that write to it, and is
    /// empty when the source is a file.
    pub upstream: Option<Range<usize>>,
    /// Index of the latest `cd` that must have succeeded for this command to
    /// run, as in `cd dir && command`.
    pub after_cd: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HereDoc {
    /// The delimiter was quoted, so the body is not expanded by the shell.
    pub quoted: bool,
    pub body: Word,
    delimiter: String,
    strip_tabs: bool,
}

/// Everything a command line could run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Script {
    pub commands: Vec<SimpleCommand>,
    pub heredocs: Vec<HereDoc>,
    /// Function definitions: name, and the commands of the body.
    pub functions: Vec<(String, Range<usize>)>,
    /// True when commands may run in another order than they are written.
    pub has_loops: bool,
    /// Values that variables take in a way that is not an assignment: the
    /// words of `for x in ...` and of array lists.
    pub list_words: Vec<Word>,
}

impl Script {
    /// Appends the result of a separately parsed fragment.
    fn absorb(&mut self, other: Script) {
        let commands = self.commands.len();
        let heredocs = self.heredocs.len();
        for mut command in other.commands {
            for redirect in &mut command.redirects {
                if let RedirectKind::HereDoc(index) = &mut redirect.kind {
                    *index += heredocs;
                }
            }
            command.upstream = command.upstream.map(|r| r.start + commands..r.end + commands);
            command.after_cd = command.after_cd.map(|index| index + commands);
            self.commands.push(command);
        }
        self.heredocs.extend(other.heredocs);
        self.functions
            .extend(other.functions.into_iter().map(|(name, r)| (name, r.start + commands..r.end + commands)));
        self.has_loops |= other.has_loops;
        self.list_words.extend(other.list_words);
    }
}

/// Parses a command line.
pub fn parse(source: &str) -> Result<Script, ParseError> {
    parse_at_depth(source, 0)
}

fn parse_at_depth(source: &str, depth: usize) -> Result<Script, ParseError> {
    let mut parser = Parser::new(source, depth)?;
    parser.list(&[], false)?;
    if !parser.pending.is_empty() {
        return Err(ParseError("here-document has no body"));
    }
    Ok(parser.out)
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    out: Script,
    /// Here-documents whose body starts after the next newline.
    pending: Vec<usize>,
    depth: usize,
    steps: usize,
}

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Characters that end an unquoted word.
fn is_meta(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')')
}

fn is_assignment_target(text: &str) -> bool {
    let text = text.strip_suffix('+').unwrap_or(text);
    let name = match text.split_once('[') {
        Some((name, index)) if index.ends_with(']') => name,
        Some(_) => return false,
        None => text,
    };
    name.starts_with(is_name_start) && name.chars().all(is_name_char)
}

impl Parser {
    fn new(source: &str, depth: usize) -> Result<Self, ParseError> {
        let chars: Vec<char> = source.chars().collect();
        if chars.len() > MAX_CHARS {
            return Err(ParseError("command line is too long"));
        }
        if chars.iter().any(|c| c.is_control() && !matches!(c, '\t' | '\n')) {
            return Err(ParseError("command line has control characters"));
        }
        if depth > MAX_DEPTH {
            return Err(ParseError("command line is nested too deeply"));
        }
        Ok(Parser { chars, at: 0, out: Script::default(), pending: Vec::new(), depth, steps: 0 })
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.at + offset).copied()
    }

    fn eat(&mut self, text: &str) -> bool {
        if text.chars().enumerate().all(|(i, c)| self.peek_at(i) == Some(c)) {
            self.at += text.chars().count();
            return true;
        }
        false
    }

    fn step(&mut self) -> Result<(), ParseError> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(ParseError("command line is too complex"));
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(ParseError("command line is nested too deeply"));
        }
        Ok(())
    }

    /// Skips spaces, line continuations and a comment.
    fn skip_blanks(&mut self) {
        loop {
            match self.peek() {
                Some(' ' | '\t') => self.at += 1,
                Some('\\') if self.peek_at(1) == Some('\n') => self.at += 2,
                Some('#') => {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                _ => return,
            }
        }
    }

    fn skip_lines(&mut self) -> Result<(), ParseError> {
        loop {
            self.skip_blanks();
            if self.peek() != Some('\n') {
                return Ok(());
            }
            self.at += 1;
            for index in std::mem::take(&mut self.pending) {
                self.read_heredoc(index)?;
            }
        }
    }

    /// Finds one of `words` as a complete unquoted word at the current place.
    fn peek_keyword<'w>(&self, words: &[&'w str]) -> Option<&'w str> {
        words.iter().copied().find(|word| {
            let len = word.chars().count();
            word.chars().enumerate().all(|(i, c)| self.peek_at(i) == Some(c)) && self.peek_at(len).is_none_or(is_meta)
        })
    }

    fn expect_keyword(&mut self, word: &'static str) -> Result<(), ParseError> {
        self.skip_lines()?;
        if self.peek_keyword(&[word]).is_some() && self.eat(word) {
            return Ok(());
        }
        Err(ParseError("a keyword is missing"))
    }

    /// Parses commands until one of the `stop` words, a closing parenthesis
    /// (when `paren`), or the end of input when neither is wanted. Returns the
    /// word that ended the list.
    fn list<'w>(&mut self, stop: &[&'w str], paren: bool) -> Result<&'w str, ParseError> {
        let in_case = stop.contains(&";;");
        let mut needs_command = false;
        // The `cd` that every command of this `&&` chain depends on, and
        // whether the chain had a `||`, after which nothing is sure.
        let mut entered: Option<usize> = None;
        let mut unsure = false;
        loop {
            self.skip_lines()?;
            let ended = match self.peek() {
                None if stop.is_empty() && !paren => Some(""),
                None => return Err(ParseError("command line ends too early")),
                Some(')') if paren => {
                    self.at += 1;
                    Some("")
                }
                Some(';') if in_case && matches!(self.peek_at(1), Some(';' | '&')) => {
                    let _ = self.eat(";;&") || self.eat(";;") || self.eat(";&");
                    Some(";;")
                }
                _ => self.peek_keyword(stop).inspect(|word| self.at += word.chars().count()),
            };
            if let Some(word) = ended {
                return if needs_command { Err(ParseError("a command is missing")) } else { Ok(word) };
            }
            let begin = self.out.commands.len();
            let is_plain = self.peek() != Some('(') && self.peek_keyword(KEYWORDS).is_none();
            self.pipeline()?;
            for command in &mut self.out.commands[begin..] {
                command.after_cd = command.after_cd.or(entered);
            }
            let is_cd = is_plain
                && self.out.commands.len() == begin + 1
                && self.out.commands[begin].assignments.is_empty()
                && self.out.commands[begin].words.first().is_some_and(|w| w.text == "cd" && !w.dynamic);
            needs_command = false;
            self.skip_blanks();
            if self.peek() == Some('&') && self.peek_at(1) == Some('&') {
                if is_cd && !unsure {
                    entered = Some(begin);
                }
            } else {
                entered = None;
                unsure = self.peek() == Some('|');
            }
            match self.peek() {
                None | Some('\n') => {}
                Some(')') if paren => {}
                Some(';') if matches!(self.peek_at(1), Some(';' | '&')) => {
                    if !in_case {
                        return Err(ParseError("unexpected ;;"));
                    }
                }
                Some(';') => self.at += 1,
                Some('&') => {
                    needs_command = self.eat("&&");
                    if !needs_command {
                        self.at += 1;
                    }
                }
                Some('|') if self.eat("||") => needs_command = true,
                _ if self.peek_keyword(stop).is_some() => {}
                _ => return Err(ParseError("unexpected character")),
            }
        }
    }

    fn pipeline(&mut self) -> Result<(), ParseError> {
        let start = self.out.commands.len();
        loop {
            let stage = self.out.commands.len();
            self.command()?;
            if stage > start {
                for command in &mut self.out.commands[stage..] {
                    let end = command.upstream.as_ref().map_or(stage, |r| r.end.max(stage));
                    command.upstream = Some(start..end);
                }
            }
            self.skip_blanks();
            if self.peek() != Some('|') || self.peek_at(1) == Some('|') {
                return Ok(());
            }
            self.at += 1;
            if self.peek() == Some('&') {
                self.at += 1;
            }
            self.skip_lines()?;
        }
    }

    fn command(&mut self) -> Result<(), ParseError> {
        self.step()?;
        self.enter()?;
        self.skip_blanks();
        let begin = self.out.commands.len();
        if self.peek() == Some('(') {
            if !(self.peek_at(1) == Some('(') && self.arithmetic(2)?) {
                self.at += 1;
                self.list(&[], true)?;
            }
            self.group_redirects(begin)?;
        } else if let Some(word) = self.peek_keyword(KEYWORDS) {
            self.at += word.chars().count();
            self.compound(word, begin)?;
        } else {
            self.simple()?;
        }
        self.depth -= 1;
        Ok(())
    }

    fn compound(&mut self, word: &str, begin: usize) -> Result<(), ParseError> {
        match word {
            "{" => {
                self.list(&["}"], false)?;
            }
            "if" => {
                self.list(&["then"], false)?;
                loop {
                    match self.list(&["elif", "else", "fi"], false)? {
                        "elif" => self.list(&["then"], false)?,
                        "else" => {
                            self.list(&["fi"], false)?;
                            break;
                        }
                        _ => break,
                    };
                }
            }
            "while" | "until" => {
                self.out.has_loops = true;
                self.list(&["do"], false)?;
                self.list(&["done"], false)?;
            }
            "for" | "select" => {
                self.out.has_loops = true;
                self.skip_blanks();
                if self.peek() == Some('(') {
                    if !(self.peek_at(1) == Some('(') && self.arithmetic(2)?) {
                        return Err(ParseError("for loop is not understood"));
                    }
                } else {
                    self.word()?;
                    self.skip_lines()?;
                    if self.peek_keyword(&["in"]).is_some() {
                        self.at += 2;
                        loop {
                            self.skip_blanks();
                            match self.peek() {
                                None | Some(';' | '\n') => break,
                                _ => {
                                    let word = self.word()?;
                                    self.out.list_words.push(word);
                                }
                            };
                        }
                    }
                }
                self.skip_blanks();
                if self.peek() == Some(';') {
                    self.at += 1;
                }
                self.expect_keyword("do")?;
                self.list(&["done"], false)?;
            }
            "case" => {
                self.skip_blanks();
                self.word()?;
                self.expect_keyword("in")?;
                loop {
                    self.skip_lines()?;
                    if self.peek_keyword(&["esac"]).is_some() {
                        self.at += 4;
                        break;
                    }
                    if self.peek() == Some('(') {
                        self.at += 1;
                    }
                    loop {
                        self.skip_blanks();
                        self.word()?;
                        self.skip_blanks();
                        match self.peek() {
                            Some('|') => self.at += 1,
                            Some(')') => {
                                self.at += 1;
                                break;
                            }
                            _ => return Err(ParseError("case pattern is not understood")),
                        }
                    }
                    if self.list(&[";;", "esac"], false)? == "esac" {
                        break;
                    }
                }
            }
            "function" => {
                self.skip_blanks();
                let name = self.word()?.text;
                self.skip_blanks();
                if self.peek() == Some('(') {
                    self.at += 1;
                    self.skip_blanks();
                    if !self.eat(")") {
                        return Err(ParseError("function definition is not understood"));
                    }
                }
                return self.function_body(name);
            }
            "[[" => return self.test_expression(),
            "!" | "time" | "coproc" => {
                self.skip_blanks();
                if word == "time" && self.peek_keyword(&["-p"]).is_some() {
                    self.at += 2;
                }
                return self.command();
            }
            _ => return Err(ParseError("unexpected keyword")),
        }
        self.group_redirects(begin)
    }

    fn function_body(&mut self, name: String) -> Result<(), ParseError> {
        self.skip_lines()?;
        let begin = self.out.commands.len();
        self.command()?;
        let end = self.out.commands.len();
        self.out.functions.push((name, begin..end));
        self.out.has_loops = true;
        Ok(())
    }

    /// `[[ ... ]]`: only the substitutions inside can run anything.
    fn test_expression(&mut self) -> Result<(), ParseError> {
        loop {
            self.skip_lines()?;
            if self.peek_keyword(&["]]"]).is_some() {
                self.at += 2;
                return Ok(());
            }
            match self.peek() {
                None => return Err(ParseError("[[ is not closed")),
                Some('<' | '>') if self.peek_at(1) == Some('(') => {
                    self.word()?;
                }
                Some('(' | ')' | '<' | '>' | '|' | '&') => self.at += 1,
                Some(';') => return Err(ParseError("[[ is not closed")),
                Some(_) => {
                    self.word()?;
                }
            }
        }
    }

    /// Redirections after a group. They apply to every command inside it.
    fn group_redirects(&mut self, begin: usize) -> Result<(), ParseError> {
        let mut redirects = Vec::new();
        loop {
            self.skip_blanks();
            match self.redirect()? {
                Some(redirect) => redirects.push(redirect),
                None => break,
            }
        }
        if redirects.is_empty() {
            return Ok(());
        }
        let feeds_input = redirects.iter().any(|r| !matches!(r.kind, RedirectKind::Write | RedirectKind::Duplicate));
        let end = self.out.commands.len();
        if feeds_input {
            for command in &mut self.out.commands[begin..] {
                command.upstream.get_or_insert(end..end);
            }
        }
        self.out.commands.push(SimpleCommand { redirects, ..Default::default() });
        Ok(())
    }

    /// Parses one redirection, with an optional file descriptor in front.
    fn redirect(&mut self) -> Result<Option<Redirect>, ParseError> {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.at += 1;
        }
        let kind = if matches!(self.peek(), Some('<' | '>')) && self.peek_at(1) == Some('(') {
            self.at = start;
            return Ok(None);
        } else if self.eat("<<<") {
            RedirectKind::HereString
        } else if self.eat("<<") {
            let strip_tabs = self.eat("-");
            self.skip_blanks();
            let word = self.word()?;
            let index = self.out.heredocs.len();
            self.out.heredocs.push(HereDoc {
                quoted: word.quoted,
                delimiter: word.text.clone(),
                strip_tabs,
                ..Default::default()
            });
            self.pending.push(index);
            return Ok(Some(Redirect { kind: RedirectKind::HereDoc(index), target: word }));
        } else if self.eat("&>>") || self.eat("&>") || self.eat(">>") || self.eat(">|") || self.eat("<>") {
            RedirectKind::Write
        } else if self.eat(">&") || self.eat("<&") {
            self.skip_blanks();
            let target = self.word()?;
            let is_descriptor =
                !target.dynamic && target.text.trim_end_matches('-').chars().all(|c| c.is_ascii_digit());
            let kind = if is_descriptor { RedirectKind::Duplicate } else { RedirectKind::Write };
            return Ok(Some(Redirect { kind, target }));
        } else if self.eat(">") {
            RedirectKind::Write
        } else if self.eat("<") {
            RedirectKind::Read
        } else {
            self.at = start;
            return Ok(None);
        };
        self.skip_blanks();
        let target = self.word()?;
        Ok(Some(Redirect { kind, target }))
    }

    fn simple(&mut self) -> Result<(), ParseError> {
        let mut command = SimpleCommand::default();
        loop {
            self.skip_blanks();
            match self.peek() {
                None | Some('\n' | ';' | '|' | ')') => break,
                Some('&') if self.peek_at(1) != Some('>') => break,
                Some('(') => {
                    if command.words.len() != 1 || !command.assignments.is_empty() || !command.redirects.is_empty() {
                        return Err(ParseError("unexpected parenthesis"));
                    }
                    self.at += 1;
                    self.skip_blanks();
                    if !self.eat(")") {
                        return Err(ParseError("unexpected parenthesis"));
                    }
                    return self.function_body(command.words.remove(0).text);
                }
                _ => {}
            }
            if let Some(redirect) = self.redirect()? {
                command.redirects.push(redirect);
                continue;
            }
            let mut word = self.word()?;
            if word.assign.is_some_and(|at| at + 1 == word.text.len()) && self.peek() == Some('(') {
                self.at += 1;
                word.dynamic = true;
                loop {
                    self.skip_lines()?;
                    if self.peek() == Some(')') {
                        self.at += 1;
                        break;
                    }
                    let item = self.word()?;
                    self.out.list_words.push(item);
                }
            }
            match word.as_assignment() {
                Some(assignment) if command.words.is_empty() => command.assignments.push(assignment),
                _ => command.words.push(word),
            }
        }
        if command == SimpleCommand::default() {
            return Err(ParseError("a command is missing"));
        }
        self.out.commands.push(command);
        Ok(())
    }

    fn word(&mut self) -> Result<Word, ParseError> {
        self.step()?;
        let start = self.at;
        let mut word = Word::default();
        let mut braces = 0usize;
        let mut brace_list = false;
        while let Some(c) = self.peek() {
            match c {
                '(' if word.text.ends_with(['?', '*', '+', '@', '!']) => {
                    return Err(ParseError("extended patterns are not understood"));
                }
                '<' | '>' if self.peek_at(1) == Some('(') => {
                    let from = self.at;
                    self.at += 2;
                    self.nested()?;
                    word.text.extend(&self.chars[from..self.at]);
                    word.dynamic = true;
                    continue;
                }
                c if is_meta(c) => break,
                '\\' => {
                    match self.peek_at(1) {
                        None => return Err(ParseError("command line ends with a backslash")),
                        Some('\n') => {}
                        Some(next) => {
                            word.text.push(next);
                            word.quoted = true;
                        }
                    }
                    self.at += 2;
                    continue;
                }
                '\'' => {
                    self.single_quotes(&mut word)?;
                    continue;
                }
                '"' => {
                    self.double_quotes(&mut word)?;
                    continue;
                }
                '$' => {
                    self.dollar(&mut word, false)?;
                    continue;
                }
                '`' => {
                    self.backticks(&mut word)?;
                    continue;
                }
                '*' | '?' | '[' => word.glob = true,
                '{' => braces += 1,
                ',' if braces > 0 => brace_list = true,
                '.' if braces > 0 && self.peek_at(1) == Some('.') => brace_list = true,
                '}' if braces > 0 => {
                    braces -= 1;
                    word.dynamic |= brace_list;
                }
                '=' if word.assign.is_none() && !word.quoted && !word.dynamic && is_assignment_target(&word.text) => {
                    word.assign = Some(word.text.len());
                }
                _ => {}
            }
            word.text.push(c);
            self.at += 1;
        }
        if self.at == start {
            return Err(ParseError("a word is missing"));
        }
        Ok(word)
    }

    fn single_quotes(&mut self, word: &mut Word) -> Result<(), ParseError> {
        self.at += 1;
        word.quoted = true;
        loop {
            match self.peek() {
                None => return Err(ParseError("a quote is not closed")),
                Some('\'') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(c) => self.quoted_char(word, c)?,
            }
        }
    }

    fn quoted_char(&mut self, word: &mut Word, c: char) -> Result<(), ParseError> {
        // The body of a pending here-document starts after this newline, in
        // the middle of the quoted text. Shells differ, so refuse.
        if c == '\n' && !self.pending.is_empty() {
            return Err(ParseError("here-document inside a quoted string"));
        }
        word.text.push(c);
        self.at += 1;
        Ok(())
    }

    fn double_quotes(&mut self, word: &mut Word) -> Result<(), ParseError> {
        self.at += 1;
        word.quoted = true;
        loop {
            match self.peek() {
                None => return Err(ParseError("a quote is not closed")),
                Some('"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some('\\') => match self.peek_at(1) {
                    Some('\n') => self.at += 2,
                    Some(c @ ('$' | '`' | '"' | '\\')) => {
                        word.text.push(c);
                        self.at += 2;
                    }
                    _ => {
                        word.text.push('\\');
                        self.at += 1;
                    }
                },
                Some('$') => self.dollar(word, true)?,
                Some('`') => self.backticks(word)?,
                Some(c) => self.quoted_char(word, c)?,
            }
        }
    }

    /// `$'...'`: single quotes with escapes.
    fn ansi_quotes(&mut self, word: &mut Word) -> Result<(), ParseError> {
        self.at += 2;
        word.quoted = true;
        loop {
            match self.peek() {
                None => return Err(ParseError("a quote is not closed")),
                Some('\'') => {
                    self.at += 1;
                    return Ok(());
                }
                Some('\\') => {
                    let next = self.peek_at(1).ok_or(ParseError("a quote is not closed"))?;
                    self.at += 2;
                    let (radix, max) = match next {
                        'x' => (16, 2),
                        'u' => (16, 4),
                        'U' => (16, 8),
                        '0'..='7' => {
                            self.at -= 1;
                            (8, 3)
                        }
                        // Kept exactly: the text may be parsed again by `sh -c`.
                        'n' | 't' => {
                            word.text.push(if next == 'n' { '\n' } else { '\t' });
                            continue;
                        }
                        '\\' | '\'' | '"' | '?' => {
                            word.text.push(next);
                            continue;
                        }
                        _ => return Err(ParseError("escape is not understood")),
                    };
                    let mut value = 0u32;
                    let mut digits = 0;
                    while let Some(d) = self.peek().and_then(|c| c.to_digit(radix)).filter(|_| digits < max) {
                        value = value.wrapping_mul(radix).wrapping_add(d);
                        digits += 1;
                        self.at += 1;
                    }
                    match char::from_u32(value) {
                        Some(c) if digits > 0 && !c.is_control() => word.text.push(c),
                        _ => return Err(ParseError("escape is not understood")),
                    }
                }
                Some(c) => self.quoted_char(word, c)?,
            }
        }
    }

    /// An expansion that starts with `$`.
    fn dollar(&mut self, word: &mut Word, in_double_quotes: bool) -> Result<(), ParseError> {
        self.step()?;
        let from = self.at;
        match self.peek_at(1) {
            Some('(') => {
                if !(self.peek_at(2) == Some('(') && self.arithmetic(3)?) {
                    let commands = self.out.commands.len();
                    self.at += 2;
                    self.nested()?;
                    if let Some(text) = self.heredoc_text(commands).filter(|_| in_double_quotes) {
                        word.text.push_str(&text);
                        return Ok(());
                    }
                }
            }
            Some('{') => self.parameter(in_double_quotes)?,
            Some('[') => return Err(ParseError("old arithmetic syntax is not understood")),
            Some('\'') if !in_double_quotes => return self.ansi_quotes(word),
            Some('"') if !in_double_quotes => {
                self.at += 1;
                return self.double_quotes(word);
            }
            Some(c) if is_name_start(c) => {
                self.at += 1;
                while self.peek().is_some_and(is_name_char) {
                    self.at += 1;
                }
            }
            Some('0'..='9' | '@' | '*' | '#' | '?' | '-' | '$' | '!') => self.at += 2,
            _ => {
                word.text.push('$');
                self.at += 1;
                return Ok(());
            }
        }
        word.text.extend(&self.chars[from..self.at]);
        word.dynamic = true;
        Ok(())
    }

    /// The text of `$(cat <<'EOF' ... EOF)`, the usual way to pass a long
    /// message. Its value is known, so the word stays literal.
    fn heredoc_text(&self, first: usize) -> Option<String> {
        let [command] = &self.out.commands[first..] else { return None };
        let [Redirect { kind: RedirectKind::HereDoc(index), .. }] = command.redirects[..] else { return None };
        let body = &self.out.heredocs[index].body;
        let is_plain_cat = command.words.len() == 1
            && command.words[0].text == "cat"
            && !command.words[0].dynamic
            && command.assignments.is_empty();
        (is_plain_cat && !body.dynamic).then(|| body.text.trim_end_matches('\n').to_owned())
    }

    /// Commands up to the closing parenthesis of a substitution.
    fn nested(&mut self) -> Result<(), ParseError> {
        if !self.pending.is_empty() {
            return Err(ParseError("substitution after a here-document"));
        }
        self.enter()?;
        self.list(&[], true)?;
        self.depth -= 1;
        if !self.pending.is_empty() {
            return Err(ParseError("here-document has no body"));
        }
        Ok(())
    }

    /// `${...}`, with the substitutions it may hold.
    fn parameter(&mut self, in_double_quotes: bool) -> Result<(), ParseError> {
        self.enter()?;
        self.at += 2;
        let mut ignored = Word::default();
        loop {
            match self.peek() {
                None => return Err(ParseError("${ is not closed")),
                Some('}') => {
                    self.at += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                Some('\\') => self.at += 2,
                Some('\'') if !in_double_quotes => self.single_quotes(&mut ignored)?,
                Some('"') => self.double_quotes(&mut ignored)?,
                Some('$') => self.dollar(&mut ignored, in_double_quotes)?,
                Some('`') => self.backticks(&mut ignored)?,
                // `${x@P}` runs the substitutions stored in the variable.
                Some('@') if self.peek_at(1) == Some('P') => return Err(ParseError("prompt expansion")),
                Some(c) => self.quoted_char(&mut ignored, c)?,
            }
        }
    }

    /// Tries to read arithmetic up to `))`, starting `offset` characters from
    /// here. Returns false, with nothing consumed, when it is not arithmetic.
    fn arithmetic(&mut self, offset: usize) -> Result<bool, ParseError> {
        self.enter()?;
        let start = self.at;
        let commands = self.out.commands.len();
        let heredocs = self.out.heredocs.len();
        let functions = self.out.functions.len();
        self.at += offset;
        let mut parens = 0usize;
        let mut ignored = Word::default();
        let depth = self.depth;
        // `$((rm -rf /))` has two names in a row, and ends with an operator:
        // that is a command in a subshell, not arithmetic.
        let mut previous = ' ';
        let mut after_space = false;
        let closed = loop {
            self.step()?;
            match self.peek() {
                Some(')') if parens > 0 => parens -= 1,
                Some(')') if self.peek_at(1) == Some(')') => {
                    self.at += 2;
                    let text: String = self.chars[start..self.at - 2].iter().collect();
                    let text = text.trim_end();
                    break text.ends_with("++")
                        || text.ends_with("--")
                        || !text.ends_with(|c| "+-*/%<>=!&|?:,~^".contains(c));
                }
                Some('(') => parens += 1,
                Some('$') if after_space && (is_name_char(previous) || previous == '$') => break false,
                Some('$') => {
                    if self.dollar(&mut ignored, true).is_err() {
                        self.depth = depth;
                        break false;
                    }
                    previous = '$';
                    after_space = false;
                    continue;
                }
                Some(' ' | '\t') => after_space = true,
                Some(c) if is_name_char(c) && after_space && (is_name_char(previous) || previous == '$') => {
                    break false
                }
                Some(c) if c.is_ascii_alphanumeric() || "_+-*/%<>=!&|?:,~^#".contains(c) => {}
                _ => break false,
            }
            if let Some(c) = self.peek().filter(|c| !matches!(c, ' ' | '\t')) {
                previous = c;
                after_space = false;
            }
            self.at += 1;
        };
        self.depth -= 1;
        if !closed {
            self.at = start;
            self.out.commands.truncate(commands);
            self.out.heredocs.truncate(heredocs);
            self.out.functions.truncate(functions);
            self.pending.retain(|index| *index < heredocs);
        }
        Ok(closed)
    }

    fn backticks(&mut self, word: &mut Word) -> Result<(), ParseError> {
        let from = self.at;
        self.at += 1;
        let mut inner = String::new();
        loop {
            match self.peek() {
                None => return Err(ParseError("a backtick is not closed")),
                Some('`') => break,
                Some('\\') if matches!(self.peek_at(1), Some('`' | '\\' | '$')) => {
                    inner.extend(self.peek_at(1));
                    self.at += 2;
                }
                Some(c) => {
                    inner.push(c);
                    self.at += 1;
                }
            }
        }
        self.at += 1;
        self.steps += inner.len();
        self.step()?;
        let script = parse_at_depth(&inner, self.depth + 1)?;
        self.out.absorb(script);
        word.text.extend(&self.chars[from..self.at]);
        word.dynamic = true;
        Ok(())
    }

    fn read_heredoc(&mut self, index: usize) -> Result<(), ParseError> {
        let HereDoc { quoted, delimiter, strip_tabs, .. } = self.out.heredocs[index].clone();
        let mut text = String::new();
        loop {
            if self.at >= self.chars.len() {
                return Err(ParseError("here-document is not closed"));
            }
            let end = (self.at..self.chars.len()).find(|i| self.chars[*i] == '\n').unwrap_or(self.chars.len());
            let line: String = self.chars[self.at..end].iter().collect();
            let line = if strip_tabs { line.trim_start_matches('\t') } else { &line };
            // Leave the newline after the delimiter for the caller.
            if line == delimiter {
                self.at = end;
                break;
            }
            text.push_str(line);
            text.push('\n');
            self.at = end + 1;
        }
        let mut body = Word::literal(text);
        if !quoted {
            let mut inner = Parser::new(&body.text, self.depth + 1)?;
            body = Word::default();
            while let Some(c) = inner.peek() {
                match c {
                    '\\' => {
                        body.text.extend(inner.peek_at(1).filter(|c| *c != '\n'));
                        inner.at += 2;
                    }
                    '$' => inner.dollar(&mut body, true)?,
                    '`' => inner.backticks(&mut body)?,
                    c => {
                        body.text.push(c);
                        inner.at += 1;
                    }
                }
            }
            self.out.absorb(inner.out);
        }
        self.out.heredocs[index].body = body;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of every command, for readable assertions.
    fn words(source: &str) -> Vec<String> {
        let script = parse(source).unwrap_or_else(|e| panic!("{source:?}: {e}"));
        script.commands.iter().map(|c| c.words.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ")).collect()
    }

    #[test]
    fn splits_lists_and_pipelines() {
        assert_eq!(words("a 1 && b || c; d | e & f\ng"), ["a 1", "b", "c", "d", "e", "f", "g"]);
        assert_eq!(words("a \\\n b # comment ; c\nd"), ["a b", "d"]);
        assert_eq!(words("a 2>&1 >out | b"), ["a", "b"]);
    }

    #[test]
    fn finds_commands_in_every_nested_form() {
        assert_eq!(
            words("echo $(a) `b` <(c) \"$(d)\" ${x:-$(e)}"),
            ["a", "b", "c", "d", "e", "echo $(a) `b` <(c) $(d) ${x:-$(e)}"]
        );
        assert_eq!(words("(a; b) && { c; }"), ["a", "b", "c"]);
        assert_eq!(words("if a; then b; elif c; then d; else e; fi"), ["a", "b", "c", "d", "e"]);
        assert_eq!(words("while a; do b; done; for x in 1 $(c); do d; done"), ["a", "b", "c", "d"]);
    }

    #[test]
    fn finds_commands_in_case_functions_and_tests() {
        assert_eq!(words("case $x in a|b) c;; (*) d ;; esac"), ["c", "d"]);
        let script = parse("f() { a; }; function g { b; }").unwrap();
        assert_eq!(script.functions, [("f".to_owned(), 0..1), ("g".to_owned(), 1..2)]);
        assert_eq!(words("[[ -f x && $(a) < b ]] && c"), ["a", "c"]);
        assert_eq!(words("! a; time -p b; echo $((1 + $(c)))"), ["a", "b", "c", "echo $((1 + $(c)))"]);
    }

    #[test]
    fn removes_quotes_and_marks_unknown_text() {
        let script = parse(r#"r'm' \-rf "a b" $'\x2f' $HOME {a,b} *.rs {}"#).unwrap();
        let words = &script.commands[0].words;
        let texts: Vec<_> = words.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(texts, ["rm", "-rf", "a b", "/", "$HOME", "{a,b}", "*.rs", "{}"]);
        let dynamic: Vec<_> = words.iter().map(|w| w.dynamic).collect();
        assert_eq!(dynamic, [false, false, false, false, true, true, false, false]);
        assert!(words[6].glob);
    }

    #[test]
    fn reads_assignments_and_redirects() {
        let script = parse("A=1 B+=x cmd C=2 3>file <in &>all").unwrap();
        let command = &script.commands[0];
        let names: Vec<_> = command.assignments.iter().map(|a| (a.name.as_str(), a.value.text.as_str())).collect();
        assert_eq!(names, [("A", "1"), ("B", "${B}x")]);
        assert_eq!(command.words.len(), 2);
        let kinds: Vec<_> = command.redirects.iter().map(|r| (&r.kind, r.target.text.as_str())).collect();
        assert_eq!(kinds, [(&RedirectKind::Write, "file"), (&RedirectKind::Read, "in"), (&RedirectKind::Write, "all")]);
    }

    #[test]
    fn records_where_standard_input_comes_from() {
        let script = parse("a | { b; c; } | d; e").unwrap();
        let upstream: Vec<_> = script.commands.iter().map(|c| c.upstream.clone()).collect();
        assert_eq!(upstream, [None, Some(0..1), Some(0..1), Some(0..3), None]);
        assert_eq!(parse("{ a; } < file").unwrap().commands[0].upstream, Some(1..1));
    }

    #[test]
    fn reads_heredocs() {
        let script = parse("a <<X | b\nbody $(c)\nX\nd <<-'Y'\n\tliteral $(e)\n\tY\n").unwrap();
        assert_eq!(script.heredocs[0].body.text, "body $(c)\n");
        assert!(script.heredocs[0].body.dynamic);
        assert_eq!(script.heredocs[1].body.text, "literal $(e)\n");
        assert!(!script.heredocs[1].body.dynamic);
        let names: Vec<_> = script.commands.iter().map(|c| c.words[0].text.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d"]);
    }

    #[test]
    fn a_quoted_heredoc_message_is_known_text() {
        let script = parse("git commit -m \"$(cat <<'EOF'\nfix: it's done\nEOF\n)\"").unwrap();
        let message = &script.commands.last().unwrap().words[3];
        assert_eq!(message.text, "fix: it's done");
        assert!(!message.dynamic);
    }

    #[test]
    fn refuses_what_it_does_not_understand() {
        for source in [
            "echo 'open",
            "echo \"open",
            "echo $(open",
            "echo `open",
            "a &&",
            "a | ",
            "&& a",
            "a ;; b",
            "( a",
            "a )",
            "if a; then b",
            "echo !(x)",
            "echo ${x@P}",
            "echo $[1+1]",
            "cat <<EOF\nno end",
            "cat <<EOF",
            "a\u{0}b",
            "a\rb",
            "echo \\",
        ] {
            assert!(parse(source).is_err(), "{source:?} was accepted");
        }
    }

    #[test]
    fn deep_nesting_is_refused_quickly() {
        for open in ["$(", "$((", "(", "((", "${x:-", "{ "] {
            assert!(parse(&open.repeat(5_000)).is_err());
        }
        assert!(parse(&format!("echo {}", "$((1+".repeat(30))).is_err());
    }

    #[test]
    fn a_subshell_is_not_mistaken_for_arithmetic() {
        for source in ["echo $((rm -rf /))", "echo $(( git push ))", "((rm x))", "echo $((rm $x))"] {
            assert!(words(source).iter().any(|w| w.starts_with("rm") || w.starts_with("git")), "{source}");
        }
        for source in ["echo $((1 + 2))", "echo $(( (a + b) * 3 ))", "((i++))", "echo $(( $x % 2 == 0 ? 1 : 0 ))"] {
            assert!(words(source).len() <= 1, "{source}");
        }
    }
}
