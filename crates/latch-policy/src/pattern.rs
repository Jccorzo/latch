//! Command patterns and path patterns. The syntax is described in the crate
//! documentation.

use crate::paths::{self, PathUse};

/// Why a pattern was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("the pattern is empty")]
    Empty,
    #[error("an allow pattern must start with a literal command name, without `*`")]
    WildcardCommand,
    #[error("`{0}` cannot be used: a pattern describes one plain command, without quotes, variables or operators")]
    UnsupportedCharacter(char),
    #[error("a path pattern cannot contain `..`")]
    ParentDirectory,
}

/// A pattern for one simple command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPattern {
    source: String,
    words: Vec<String>,
}

impl CommandPattern {
    /// Parses a pattern for an allow rule or a temporary grant. The command
    /// name must be literal, so that a grant always names what it covers.
    pub fn for_allow(source: &str) -> Result<Self, PatternError> {
        let pattern = Self::for_restriction(source)?;
        if pattern.words[0].contains('*') {
            return Err(PatternError::WildcardCommand);
        }
        Ok(pattern)
    }

    /// Parses a pattern for a rule that denies, asks or raises risk.
    pub fn for_restriction(source: &str) -> Result<Self, PatternError> {
        if let Some(c) = source.chars().find(|c| "|;&<>()$`'\"\\".contains(*c) || (c.is_control() && *c != '\t')) {
            return Err(PatternError::UnsupportedCharacter(c));
        }
        let words: Vec<String> = source.split_whitespace().map(str::to_owned).collect();
        if words.is_empty() {
            return Err(PatternError::Empty);
        }
        Ok(CommandPattern { source: source.trim().to_owned(), words })
    }

    /// The pattern as written.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// The matcher for allow rules and grants: words in order, from the start
    /// of the command. Extra arguments at the end are accepted.
    pub fn matches<S: AsRef<str>>(&self, command: &[S]) -> bool {
        match_words(&self.words, command)
    }

    /// The matcher for restrictions. It accepts everything [`Self::matches`]
    /// accepts, and also other spellings of the same command: options in
    /// another order or in long form, and options between the words.
    pub fn matches_loosely<S: AsRef<str>>(&self, command: &[S]) -> bool {
        if self.matches(command) {
            return true;
        }
        if self.words[0].starts_with('*') {
            return (1..command.len()).any(|start| self.matches(&command[start..]));
        }
        let Some((name, args)) = command.split_first() else { return false };
        glob_match(&self.words[0].to_lowercase(), &name.as_ref().to_lowercase()) && self.matches_reordered(args)
    }

    fn matches_reordered<S: AsRef<str>>(&self, args: &[S]) -> bool {
        let (flags, operands): (Vec<&str>, Vec<&str>) =
            self.words[1..].iter().map(String::as_str).filter(|w| *w != "*").partition(|w| is_flag(w));
        flags.iter().all(|flag| has_flag(args, flag)) && operands_match(&operands, args)
    }
}

/// True for `-x` and `--long`, but not for `-` and `--`.
pub(crate) fn is_flag(word: &str) -> bool {
    word.len() > 1 && word.starts_with('-') && word != "--"
}

/// Long and short names that mean the same in the common file tools.
const FLAG_ALIASES: &[(char, &str)] = &[('r', "--recursive"), ('R', "--recursive"), ('f', "--force")];

/// Whether `args` has the option `flag`, in any usual spelling: inside a
/// cluster (`-rf` has `-f`), with a value (`--force=x`), or shortened
/// (`--forc`), which many tools accept.
pub(crate) fn has_flag<S: AsRef<str>>(args: &[S], flag: &str) -> bool {
    let options: Vec<&str> = args.iter().map(AsRef::as_ref).take_while(|a| *a != "--").filter(|a| is_flag(a)).collect();
    let long = |name: &str| {
        options.iter().any(|option| {
            let option = option.split('=').next().unwrap_or(option);
            option == name || (option.len() >= 5 && option.starts_with("--") && name.starts_with(option))
        })
    };
    let short = |letter: char| options.iter().any(|o| !o.starts_with("--") && o[1..].contains(letter));
    if options.iter().any(|o| glob_match(flag, o)) {
        return true;
    }
    if flag.starts_with("--") {
        return long(flag) || FLAG_ALIASES.iter().any(|(letter, name)| *name == flag && short(*letter));
    }
    flag[1..].chars().all(|letter| {
        short(letter)
            || FLAG_ALIASES
                .iter()
                .any(|(l, name)| *l == letter && (long(name) || (*name == "--recursive" && (short('r') || short('R')))))
    })
}

/// Whether `wanted` are the first operands of `args`. A word right after an
/// option may be the value of that option, so it can be skipped.
/// An entry of `wanted` may list alternatives with `|`.
pub(crate) fn operands_match<S: AsRef<str>>(wanted: &[&str], args: &[S]) -> bool {
    let mut wanted = wanted.iter();
    let Some(mut next) = wanted.next() else { return true };
    let mut after_flag = false;
    let mut only_operands = false;
    for arg in args.iter().map(AsRef::as_ref) {
        if !only_operands && arg == "--" {
            only_operands = true;
        } else if !only_operands && is_flag(arg) {
            after_flag = !arg.contains('=');
        } else if next.split('|').any(|word| glob_match(word, arg)) {
            match wanted.next() {
                Some(word) => next = word,
                None => return true,
            }
            after_flag = false;
        } else if after_flag {
            after_flag = false;
        } else {
            return false;
        }
    }
    false
}

/// Matches a sequence of words. A lone `*` stands for any number of words.
fn match_words<S: AsRef<str>>(pattern: &[String], command: &[S]) -> bool {
    // Index of the last lone `*`, and where its match ends: the usual
    // backtracking for a single kind of wildcard, linear in practice.
    let (mut p, mut c) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if p == pattern.len() {
            return true;
        }
        if pattern[p] == "*" {
            star = Some((p, c));
            p += 1;
        } else if c < command.len() && glob_match(&pattern[p], command[c].as_ref()) {
            p += 1;
            c += 1;
        } else if let Some((at, end)) = star.filter(|(_, end)| *end < command.len()) {
            star = Some((at, end + 1));
            p = at + 1;
            c = end + 1;
        } else {
            return false;
        }
    }
}

/// Matches text against a pattern in which `*` stands for any characters.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = text.strip_prefix(first) else { return false };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else { return rest.is_empty() };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Whether one path component can match. Both sides may have wildcards: the
/// pattern from the rule, and the text from an unquoted shell argument. With
/// `wide`, a bare `*` in the argument matches everything.
pub(crate) fn component_match(pattern: &str, text: &str, wide: bool) -> bool {
    if glob_match(pattern, text) {
        return true;
    }
    // A bare `*` could be any file, but it does not name this one.
    if !text.contains(['*', '?', '[']) || (!wide && text.chars().all(|c| c == '*')) {
        return false;
    }
    // A shell wildcard does not match a leading dot unless it is written.
    if pattern.starts_with('.') && !text.starts_with(['.', '[']) {
        return false;
    }
    let mut simplified = String::new();
    let mut in_class = false;
    for c in text.chars() {
        match c {
            '[' => in_class = true,
            ']' if in_class => {
                in_class = false;
                simplified.push('*');
            }
            _ if in_class => {}
            '?' => simplified.push('*'),
            c => simplified.push(c),
        }
    }
    if in_class {
        simplified.push('*');
    }
    glob_match(&simplified, &pattern.replace('*', ""))
}

/// Matches a whole path. A component `**` stands for any number of them. A
/// pattern comes from a file that anyone may have written, so this must not
/// take long: only the last `**` is ever tried again.
fn match_components(pattern: &[String], path: &[String], wide: bool) -> bool {
    let (mut p, mut c) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while c < path.len() {
        if pattern.get(p).is_some_and(|word| word == "**") {
            star = Some((p, c));
            p += 1;
        } else if pattern.get(p).is_some_and(|word| component_match(word, &path[c], wide)) {
            p += 1;
            c += 1;
        } else if let Some((at, end)) = star {
            star = Some((at, end + 1));
            p = at + 1;
            c = end + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|word| word == "**")
}

/// A pattern for file paths. Matching ignores case, because the file systems
/// of two of the three supported platforms do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    source: String,
    components: Vec<String>,
    /// Without a slash, the pattern matches one component at any depth.
    any_depth: bool,
    /// Starts with `/` or `~/`, so it is not relative to the repository.
    absolute: bool,
}

impl PathPattern {
    pub fn parse(source: &str) -> Result<Self, PatternError> {
        let text = source.trim().to_lowercase();
        let text = text.strip_prefix("./").unwrap_or(&text);
        if text.trim_matches('/').is_empty() && text != "/" {
            return Err(PatternError::Empty);
        }
        if text.split('/').any(|c| c == "..") {
            return Err(PatternError::ParentDirectory);
        }
        let absolute = text.starts_with('/') || text == "~" || text.starts_with("~/");
        let mut components: Vec<String> = text.split('/').filter(|c| !c.is_empty()).map(str::to_owned).collect();
        if text.starts_with('/') {
            components.insert(0, "/".to_owned());
        }
        let any_depth = !absolute && components.len() == 1 && components[0] != "**" && !text.contains('/');
        // `infra/` means the directory and everything in it.
        if text.ends_with('/') && components.last().is_some_and(|c| c != "**") {
            components.push("**".to_owned());
        }
        Ok(PathPattern { source: source.trim().to_owned(), components, any_depth, absolute })
    }

    /// The pattern as written.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// Whether the pattern covers a path that an action uses. An action that
    /// changes `*`, or that removes a directory above the one the pattern
    /// names, is covered as well.
    pub(crate) fn matches(&self, path: &PathUse) -> bool {
        self.covers(path, path.access != paths::Access::Read, path.access == paths::Access::Remove)
    }

    /// Whether the action names a path that the pattern covers.
    pub(crate) fn matches_named(&self, path: &PathUse) -> bool {
        self.covers(path, false, false)
    }

    /// The same, where `*` in the path covers names as well.
    pub(crate) fn matches_wildcards(&self, path: &PathUse) -> bool {
        self.covers(path, true, false)
    }

    fn covers(&self, path: &PathUse, wide: bool, below: bool) -> bool {
        path.resolved.iter().any(|resolved| {
            let full = resolved.lowercase.as_slice();
            if self.any_depth {
                return full.iter().any(|c| component_match(&self.components[0], c, wide));
            }
            let covers = |components: &[String]| {
                match_components(&self.components, components, wide) || (below && self.is_below(components))
            };
            if self.absolute {
                return covers(full);
            }
            match resolved.lowercase_in_repository() {
                Some(relative) => covers(relative),
                None => self.components[0] == "**" && match_components(&self.components, full, wide),
            }
        })
    }

    fn is_below(&self, directory: &[String]) -> bool {
        directory.len() < self.components.len()
            && directory.iter().zip(&self.components).all(|(d, p)| !p.contains('*') && component_match(p, d, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(pattern: &str, command: &str) -> bool {
        let words: Vec<&str> = command.split_whitespace().collect();
        CommandPattern::for_allow(pattern).unwrap().matches(&words)
    }

    fn restrict(pattern: &str, command: &str) -> bool {
        let words: Vec<&str> = command.split_whitespace().collect();
        CommandPattern::for_restriction(pattern).unwrap().matches_loosely(&words)
    }

    #[test]
    fn allow_patterns_match_whole_words_from_the_start() {
        assert!(allow("git status", "git status"));
        assert!(allow("git status", "git status --short"));
        assert!(!allow("git status", "git statusx"));
        assert!(!allow("git status", "git"));
        assert!(!allow("git status", "sudo git status"));
        assert!(!allow("git status", "git -C /tmp status"));
        assert!(!allow("cargo check", "cargo checkout"));
    }

    #[test]
    fn a_lone_star_matches_any_number_of_words() {
        assert!(allow("pnpm * test", "pnpm test"));
        assert!(allow("pnpm * test", "pnpm --filter web test"));
        assert!(!allow("pnpm * test", "pnpm --filter web build"));
        assert!(allow("a * b * c", "a x b b y c z"));
    }

    #[test]
    fn a_star_inside_a_word_stays_inside_it() {
        assert!(allow("pnpm test:*", "pnpm test:unit --run"));
        assert!(!allow("pnpm test:*", "pnpm test"));
        assert!(!allow("npm run*x", "npm run x"));
    }

    #[test]
    fn allow_patterns_need_a_literal_command() {
        assert_eq!(CommandPattern::for_allow("*"), Err(PatternError::WildcardCommand));
        assert_eq!(CommandPattern::for_allow("git* status"), Err(PatternError::WildcardCommand));
        assert_eq!(CommandPattern::for_allow("  "), Err(PatternError::Empty));
        assert_eq!(CommandPattern::for_allow("ls; rm"), Err(PatternError::UnsupportedCharacter(';')));
        assert_eq!(CommandPattern::for_allow("echo $X"), Err(PatternError::UnsupportedCharacter('$')));
    }

    #[test]
    fn restrictions_see_through_other_spellings() {
        for command in ["rm -rf x", "rm -fr x", "rm -r -f x", "rm x -rf", "rm --recursive --force x", "rm -Rfv x"] {
            assert!(restrict("rm -rf *", command), "{command}");
        }
        assert!(!restrict("rm -rf *", "rm -r x"));
        assert!(!restrict("rm -rf *", "rmdir x"));
        assert!(restrict("git push*", "git -C /x push origin"));
        assert!(restrict("git push*", "git --no-pager push"));
        assert!(!restrict("git push*", "git stash push"));
        assert!(!restrict("git push*", "git commit -m push"));
        assert!(restrict("git push --force", "git push origin main -f"));
        assert!(restrict("*migrate*", "pnpm prisma migrate deploy"));
        assert!(restrict("*migrate*", "npm run db:migrate"));
        assert!(!restrict("*migrate*", "npm run build"));
        assert!(restrict("kubectl *", "kubectl"));
    }

    #[test]
    fn path_patterns_with_many_wildcards_are_fast() {
        let split = |text: &str| text.split('/').map(str::to_owned).collect::<Vec<_>>();
        let matches = |pattern: &str, path: &str| match_components(&split(pattern), &split(path), false);
        for (pattern, path, expected) in [
            ("a/**", "a", true),
            ("a/**", "a/b/c", true),
            ("**/a/**/b", "x/a/b/a/c/b", true),
            ("**/a/**/b", "x/a/b/c", false),
            ("**/a/b", "a/a/b", true),
            ("a/**/b", "b", false),
            ("a", "a/b", false),
        ] {
            assert_eq!(matches(pattern, path), expected, "{pattern} {path}");
        }
        let started = std::time::Instant::now();
        assert!(!matches(&format!("{}z", "**/a/".repeat(40)), &"a/".repeat(200)));
        assert!(started.elapsed().as_secs() < 5, "took {:?}", started.elapsed());
    }

    #[test]
    fn text_wildcards() {
        assert!(glob_match("a*b*c", "a--b--c"));
        assert!(!glob_match("a*b*c", "a--c--b"));
        assert!(!glob_match("ab*ba", "aba"));
        assert!(glob_match("*", ""));
        assert!(!glob_match("a", "ab"));
    }

    #[test]
    fn components_with_wildcards_on_both_sides() {
        assert!(component_match(".env*", ".e*", false));
        assert!(component_match(".env*", ".en?", false));
        assert!(component_match("id_rsa", "id_[r]sa", false));
        assert!(!component_match(".env*", "*", true));
        assert!(!component_match("id_rsa", "id_dsa", true));
        assert!(component_match("infra", "inf*", false));
        assert!(!component_match("infra", "*", false));
        assert!(component_match("infra", "*", true));
    }
}
