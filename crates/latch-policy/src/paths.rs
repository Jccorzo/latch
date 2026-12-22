//! Paths as text. Nothing here touches the file system, so symbolic links are
//! not followed.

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

/// Where the action runs.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    pub cwd: Base,
    pub root: Option<Vec<String>>,
    pub home: Option<Vec<String>>,
}

impl Places {
    pub fn new(cwd: Option<&str>, root: Option<&str>, home: Option<&str>) -> Self {
        let absolute = |text: &str| split_absolute(text).map(|(root, rest)| normalise(vec![root], rest));
        let cwd = cwd.map_or(Base::Unstated, |c| absolute(c).map_or(Base::Unknown, Base::Known));
        let root = root.and_then(absolute).or_else(|| match &cwd {
            Base::Known(components) => Some(components.clone()),
            _ => None,
        });
        Places { cwd, root, home: home.and_then(absolute) }
    }

    /// Resolves path text against one base directory.
    pub fn resolve(&self, base: &Base, text: &str) -> Resolved {
        let text = without_variable_prefix(text);
        let components = if let Some((start, rest)) = split_absolute(&text) {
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
    fn brace_expansion() {
        let mut all = expand_braces("a/{b,{c,d}}.x");
        all.sort();
        assert_eq!(all, ["a/b.x", "a/c.x", "a/d.x"]);
        assert_eq!(expand_braces("${HOME}/x"), ["${HOME}/x"]);
        assert_eq!(expand_braces("{}"), ["{}"]);
        assert!(expand_braces(&"{a,b}".repeat(40)).len() <= 130);
    }
}
