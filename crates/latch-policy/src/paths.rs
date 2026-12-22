//! Paths as text. Nothing here touches the file system, so symbolic links are
//! not followed.

use crate::pattern::component_match;

/// Stands for a directory that is not known.
const UNKNOWN: &str = "(unknown)";

/// What an action does with a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    Read,
    Write,
    /// Removes or moves the path itself, with everything below it.
    Remove,
}

/// A path that an action names, with every place it could refer to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathUse {
    pub(crate) access: Access,
    pub(crate) resolved: Vec<Resolved>,
}

/// One possible location of a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolved {
    /// The first component is `/`, `~`, a drive such as `C:`, or
    /// [`UNKNOWN`].
    pub components: Vec<String>,
    /// Components below the repository root, when the path is inside it.
    pub in_repository: Option<Vec<String>>,
    /// The components in lower case, for path patterns.
    pub lowercase: Vec<String>,
}

impl Resolved {
    fn new(components: Vec<String>, in_repository: Option<Vec<String>>) -> Self {
        let lowercase = components.iter().map(|c| c.to_lowercase()).collect();
        Resolved { components, in_repository, lowercase }
    }

    /// The part below the repository root, in lower case.
    pub fn lowercase_in_repository(&self) -> Option<&[String]> {
        self.in_repository.as_ref().map(|relative| &self.lowercase[self.lowercase.len() - relative.len()..])
    }

    /// A directory for scratch files, shared by every program.
    pub fn is_temporary(&self) -> bool {
        let parts: Vec<&str> = self.components.iter().map(String::as_str).collect();
        matches!(
            parts[..],
            ["/", "tmp", _, ..] | ["/", "var", "tmp", _, ..] | ["/", "private", "tmp", _, ..] | ["$TMPDIR", ..]
        )
    }
}

/// A directory that relative paths may start from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Base {
    Known(Vec<String>),
    /// The caller gave no working directory. Relative paths count as inside
    /// the repository unless they climb out.
    Unstated,
    /// The command changes to a directory that is not known.
    Unknown,
}

/// The name of the Latch home directory, unless `LATCH_HOME` moves it.
const LATCH_DIRECTORY: &str = ".latch";

/// How a path relates to the Latch home directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// It is the directory, or something in it.
    Inside,
    /// It is a directory above it, or a `*` that covers it among others.
    Above,
}

/// Where the action runs.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    pub cwd: Base,
    pub root: Option<Vec<String>>,
    pub home: Option<Vec<String>>,
    /// The Latch home directory in use, when it is known. `~/.latch` is
    /// protected as well, whatever this says.
    latch_home: Option<Vec<String>>,
}

impl Places {
    pub fn new(cwd: Option<&str>, root: Option<&str>, home: Option<&str>) -> Self {
        let absolute = |text: &str| split_absolute(text).map(|(root, rest)| normalise(vec![root], rest));
        let cwd = cwd.map_or(Base::Unstated, |c| absolute(c).map_or(Base::Unknown, Base::Known));
        let root = root.and_then(absolute).or_else(|| match &cwd {
            Base::Known(components) => Some(components.clone()),
            _ => None,
        });
        Places { cwd, root, home: home.and_then(absolute), latch_home: None }
    }

    /// Adds the directory that `LATCH_HOME` or the daemon's settings name. A
    /// path that is not absolute is ignored.
    pub fn with_latch_home(mut self, path: Option<&str>) -> Self {
        self.latch_home = path
            .filter(|path| split_absolute(path).is_some_and(|(start, _)| !start.starts_with(['$', '`'])))
            .map(|path| self.resolve(&Base::Unknown, path).components);
        self
    }

    /// `~/.latch`, with the home directory filled in when it is known.
    fn conventional_latch_home(&self) -> Vec<String> {
        let mut path = self.home.clone().unwrap_or_else(|| vec!["~".to_owned()]);
        path.push(LATCH_DIRECTORY.to_owned());
        path
    }

    /// The Latch home directories, as text to look for in program code.
    pub fn latch_home_texts(&self) -> Vec<String> {
        self.latch_home
            .iter()
            .map(|path| path.join("/").to_lowercase())
            .map(|text| text.strip_prefix("//").map(|rest| format!("/{rest}")).unwrap_or(text))
            .filter(|text| text.len() > 1)
            .collect()
    }

    /// Whether a path leads to the Latch home directory.
    ///
    /// A directory called `.latch` counts wherever it is, because the text
    /// does not always say where a command looks for a relative path.
    pub fn reach(&self, path: &Resolved) -> Option<Reach> {
        let inside_repository = path.in_repository.is_some();
        let is_named = |component: &String| {
            // In a repository `.*` is an ordinary way to list files.
            component == LATCH_DIRECTORY
                || ((!inside_repository || component.contains(".lat"))
                    && component_match(LATCH_DIRECTORY, component, false))
        };
        if path.lowercase.iter().any(is_named) {
            return Some(Reach::Inside);
        }
        let conventional = self.conventional_latch_home();
        let homes = self.latch_home.iter().chain([&conventional]);
        let reached = homes.filter_map(|home| reach_of(home, &path.lowercase)).min_by_key(|reach| *reach as u8);
        let could_be_a_parent = || {
            // Without the user's home directory, the usual places count.
            let parts: Vec<&str> = path.lowercase.iter().map(String::as_str).collect();
            self.home.is_none() && matches!(parts[..], ["/"] | ["/", "home" | "users"] | ["/", "home" | "users", _])
        };
        reached.or_else(|| could_be_a_parent().then_some(Reach::Above))
    }

    /// Resolves path text against one base directory.
    pub fn resolve(&self, base: &Base, text: &str) -> Resolved {
        let text = without_variable_prefix(text);
        let latch_home = ["$LATCH_HOME", "${LATCH_HOME}"]
            .iter()
            .find_map(|name| text.strip_prefix(name))
            .filter(|rest| rest.is_empty() || rest.starts_with('/'));
        let components = if let Some(rest) = latch_home {
            normalise(self.latch_home.clone().unwrap_or_else(|| self.conventional_latch_home()), rest)
        } else if let Some((start, rest)) = split_absolute(&text) {
            match &self.home {
                Some(home) if start == "~" => normalise(home.clone(), rest),
                _ => normalise(vec![start], rest),
            }
        } else {
            match base {
                Base::Known(directory) => normalise(directory.clone(), &text),
                Base::Unknown => normalise(vec![UNKNOWN.to_owned()], &text),
                Base::Unstated => {
                    let relative = normalise(Vec::new(), &text);
                    if relative.first().is_none_or(|c| c != "..") {
                        let mut components = self.root.clone().unwrap_or_else(|| vec![UNKNOWN.to_owned()]);
                        components.extend(relative.iter().cloned());
                        return Resolved::new(components, Some(relative));
                    }
                    let mut components = vec![UNKNOWN.to_owned()];
                    components.extend(relative);
                    components
                }
            }
        };
        let in_repository =
            self.root.as_ref().and_then(|root| components.strip_prefix(root.as_slice())).map(<[String]>::to_vec);
        Resolved::new(components, in_repository)
    }

    /// Whether relative paths from `base` stay in the repository.
    pub fn is_inside(&self, base: &Base) -> bool {
        self.resolve(base, ".").in_repository.is_some()
    }
}

/// Compares a path, in lower case, with a Latch home directory.
fn reach_of(home: &[String], path: &[String]) -> Option<Reach> {
    let mut only_covered = false;
    for (index, wanted) in home.iter().enumerate() {
        let Some(found) = path.get(index) else { return (index > 0).then_some(Reach::Above) };
        let wanted = wanted.to_lowercase();
        if !component_match(&wanted, found, false) {
            // A lone `*` names this directory among others.
            if index == 0 || !component_match(&wanted, found, true) {
                return None;
            }
            only_covered = true;
        }
    }
    Some(if only_covered { Reach::Above } else { Reach::Inside })
}

/// `$HOME/x` is `~/x`, `$PWD/x` is `./x`, and `$TMPDIR` is a scratch area.
fn without_variable_prefix(text: &str) -> String {
    let text = text.replace('\\', "/");
    for (name, value) in [("HOME", "~"), ("PWD", "."), ("TMPDIR", "$TMPDIR")] {
        for prefix in [format!("${name}"), format!("${{{name}}}")] {
            if let Some(rest) = text.strip_prefix(&prefix).filter(|r| r.is_empty() || r.starts_with('/')) {
                return format!("{value}{rest}");
            }
        }
    }
    text
}

/// Splits off the start of an absolute path: `/`, `~`, `~user`, a drive, or a
/// variable, whose value is taken to be somewhere else.
fn split_absolute(text: &str) -> Option<(String, &str)> {
    let first = text.split('/').next().unwrap_or("");
    let is_drive = first.len() == 2 && first.ends_with(':') && first.starts_with(|c: char| c.is_ascii_alphabetic());
    if let Some(rest) = text.strip_prefix('/') {
        Some(("/".to_owned(), rest))
    } else if first.starts_with(['~', '$', '`']) || is_drive {
        Some((first.to_owned(), &text[first.len()..]))
    } else {
        None
    }
}

fn normalise(mut components: Vec<String>, rest: &str) -> Vec<String> {
    let is_relative = components.is_empty();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                let can_climb = if is_relative {
                    components.last().is_some_and(|c| c != "..")
                } else {
                    components.len() > 1 && components.last().is_some_and(|c| c != "..")
                };
                if can_climb {
                    components.pop();
                } else if is_relative || components[0] != "/" {
                    components.push("..".to_owned());
                }
            }
            part => components.push(part.to_owned()),
        }
    }
    components
}

/// Expands `{a,b}` in path text, so that each result can be checked. Returns
/// the text itself when there is nothing to expand.
pub(crate) fn expand_braces(text: &str) -> Vec<String> {
    const MAX: usize = 64;
    let mut done = Vec::new();
    let mut todo = vec![text.to_owned()];
    while let Some(text) = todo.pop() {
        match split_braces(&text).filter(|_| todo.len() + done.len() < MAX) {
            Some((before, items, after)) => todo.extend(items.iter().map(|item| format!("{before}{item}{after}"))),
            None => done.push(text),
        }
    }
    done.sort_unstable();
    done.dedup();
    done
}

fn split_braces(text: &str) -> Option<(&str, Vec<&str>, &str)> {
    // The last `{` opens an innermost group.
    text.rmatch_indices('{').find_map(|(open, _)| {
        let close = open + text[open..].find('}')?;
        let items: Vec<&str> = text[open + 1..close].split(',').collect();
        let is_variable = text[..open].ends_with('$');
        (items.len() > 1 && !is_variable).then(|| (&text[..open], items, &text[close + 1..]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places::new(Some("/work/repo/sub"), Some("/work/repo"), None)
    }

    fn inside(text: &str) -> Option<String> {
        let places = places();
        places.resolve(&places.cwd, text).in_repository.map(|c| c.join("/"))
    }

    #[test]
    fn finds_paths_inside_and_outside_the_repository() {
        assert_eq!(inside("a.rs").as_deref(), Some("sub/a.rs"));
        assert_eq!(inside("../b/./c").as_deref(), Some("b/c"));
        assert_eq!(inside("/work/repo//x").as_deref(), Some("x"));
        assert_eq!(inside("$PWD/x").as_deref(), Some("sub/x"));
        assert_eq!(inside(".."), Some(String::new()));
        for outside in ["../../x", "/work/repository/x", "/", "~/x", "$HOME/x", "${HOME}", "$X/y", "~root/x", "C:\\x"] {
            assert_eq!(inside(outside), None, "{outside}");
        }
    }

    #[test]
    fn a_known_home_directory_can_hold_the_repository() {
        let places = Places::new(Some("/home/u/repo"), None, Some("/home/u"));
        assert!(places.resolve(&places.cwd, "~/repo/a").in_repository.is_some());
        assert!(places.resolve(&places.cwd, "~/other").in_repository.is_none());
    }

    #[test]
    fn without_a_working_directory_only_climbing_leaves() {
        let places = Places::new(None, None, None);
        assert!(places.resolve(&Base::Unstated, "a/../b").in_repository.is_some());
        assert!(places.resolve(&Base::Unstated, "a/../../b").in_repository.is_none());
        assert!(places.resolve(&Base::Unknown, "a").in_repository.is_none());
    }

    #[test]
    fn knows_what_leads_to_the_latch_home() {
        let reach = |places: &Places, text: &str| places.reach(&places.resolve(&places.cwd, text));
        let known =
            Places::new(Some("/work/repo"), None, Some("/home/u")).with_latch_home(Some("/srv/State/latch-data"));
        let unknown = Places::new(Some("/work/repo"), None, None);
        for places in [&known, &unknown] {
            for text in
                ["~/.latch", "$HOME/.latch/x", "/home/u/.latch/x", "$LATCH_HOME", "${LATCH_HOME}/x", "~/.LATCH/x"]
            {
                assert_eq!(reach(places, text), Some(Reach::Inside), "{text}");
            }
            for text in ["~/.l*/x", "~/x/../.latch", "~/.lat[c]h", ".latch/x", "/root/.latch", "$X/.latch/y"] {
                assert_eq!(reach(places, text), Some(Reach::Inside), "{text}");
            }
            for text in ["~", "/", "/home", "/home/u"] {
                assert_eq!(reach(places, text), Some(Reach::Above), "{text}");
            }
            for text in [".", "src", ".*", "~/.latch.toml", "~/latch", "/srv/x", "~/work", "/tmp/a"] {
                assert_eq!(reach(places, text), None, "{text}");
            }
        }
        for text in ["/srv/state/latch-data/identity.json", "/srv/x/../state/latch-data", "/srv/state/latch*/x"] {
            assert_eq!(reach(&known, text), Some(Reach::Inside), "{text}");
        }
        for text in ["/srv", "/srv/state", "/srv/state/*", "/srv/*/latch-data/x"] {
            assert_eq!(reach(&known, text), Some(Reach::Above), "{text}");
        }
        assert_eq!(known.latch_home_texts(), ["/srv/state/latch-data"]);
        let tilde = Places::new(None, None, Some("/home/u")).with_latch_home(Some("~/state"));
        assert_eq!(reach(&tilde, "/home/u/state/x"), Some(Reach::Inside));
        let relative = Places::new(None, None, None).with_latch_home(Some("state"));
        assert_eq!(reach(&relative, "state/x"), None);
    }

    #[test]
    fn brace_expansion() {
        let mut all = expand_braces("a/{b,{c,d}}.x");
        all.sort();
        assert_eq!(all, ["a/b.x", "a/c.x", "a/d.x"]);
        assert_eq!(expand_braces("${HOME}/x"), ["${HOME}/x"]);
        assert_eq!(expand_braces("{}"), ["{}"]);
        assert!(expand_braces(&"{a,b}".repeat(40)).len() <= 130);
    }
}
