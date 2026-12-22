//! Decides, without the daemon, that a command line is not worth asking about.
//!
//! The rule: **a command is skipped only when the daemon's answer is already
//! known to be `allow`.** Two things must both hold.
//!
//! 1. The whole argument vector is one of a few harmless forms, such as
//!    `git status --short`. Every option must be on a list and no other
//!    operand is accepted, because options such as `git diff --output=x`
//!    write files, and an operand can name a file with secrets. A test checks
//!    that the policy engine, with its default settings, allows every form.
//! 2. No policy file exists that could say otherwise: not the user's
//!    `config.toml`, and no `.latch.toml` in the working directory or above
//!    it. With such a file a rule may deny even `git status`, and reading
//!    the rules here would repeat the policy engine. So the shim asks.
//!
//! In observe mode nothing is blocked whatever happens, so only the first
//! part applies. What is lost is a log line for a command with low risk.
//!
//! A command that is not skipped is not suspicious. It is only asked about.

use std::path::Path;

/// A harmless form: the command, its subcommand, and the options that may
/// follow in any number.
struct Form(&'static str, &'static str, &'static str);

const FORMS: &[Form] = &[
    Form("git", "status", "-s --short -b --branch --porcelain --porcelain=v1 --porcelain=v2 --long -uno -unormal -uall --untracked-files=no --untracked-files=all -z --show-stash --ahead-behind"),
    Form("git", "diff", "--stat --shortstat --numstat --name-only --name-status --cached --staged --quiet --exit-code --no-color -w --check --no-ext-diff"),
    Form("git", "log", "--oneline --stat --graph --decorate --all --no-color --name-only -1 -5 -10 -20"),
    Form("git", "rev-parse", "--show-toplevel --abbrev-ref --is-inside-work-tree --git-dir"),
    Form("git", "branch", "--show-current -a --all -r -v -vv --no-color"),
    Form("docker", "ps", "-a --all -q --quiet --no-trunc"),
    Form("docker", "images", "-a --all -q --quiet"),
    Form("npm", "ls", "--depth=0"),
    Form("kubectl", "version", "--client"),
    Form("terraform", "version", ""),
];

/// Whether the arguments (without the command's own name) are one of the
/// harmless forms.
pub fn is_harmless(command: &str, arguments: &[&[u8]]) -> bool {
    let Some((subcommand, options)) = arguments.split_first() else { return false };
    FORMS.iter().any(|Form(name, sub, allowed)| {
        *name == command
            && sub.as_bytes() == *subcommand
            && options.iter().all(|o| allowed.split(' ').any(|a| !a.is_empty() && a.as_bytes() == *o))
    })
}

/// Whether no policy file can apply to a command in `cwd`. Anything that
/// cannot be checked counts as a file.
pub fn has_no_policy_file(latch_home: &Path, cwd: &Path) -> bool {
    let missing =
        |path: &Path| matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    missing(&latch_home.join("config.toml")) && cwd.ancestors().all(|dir| missing(&dir.join(".latch.toml")))
}

#[cfg(test)]
mod tests {
    use latch_policy::{Config, Context, Policy, PolicyDecision};
    use latch_proto::local::ActionInput;

    use super::*;

    /// Every form with every option, alone and all together, is something the
    /// default policy allows.
    #[test]
    fn the_default_policy_allows_everything_that_is_skipped() {
        let policy = Policy::new(Config::from_strs(None, None).unwrap());
        let context = Context {
            working_directory: Some("/work/app".into()),
            repository_root: Some("/work/app".into()),
            ..Default::default()
        };
        let mut checked = 0;
        for Form(name, sub, options) in FORMS {
            let options: Vec<&str> = options.split(' ').filter(|o| !o.is_empty()).collect();
            let mut vectors = vec![vec![*sub], [vec![*sub], options.clone()].concat()];
            vectors.extend(options.iter().map(|o| vec![*sub, *o]));
            for vector in vectors {
                let bytes: Vec<&[u8]> = vector.iter().map(|a| a.as_bytes()).collect();
                assert!(is_harmless(name, &bytes), "{name} {vector:?}");
                let line = format!("{name} {}", vector.join(" "));
                let action = ActionInput { tool: "Bash".into(), command: Some(line.clone()), args: None, cwd: None };
                let decision = policy.evaluate(&action, &context);
                assert!(matches!(decision, PolicyDecision::Allow { .. }), "{line}: {decision:?}");
                checked += 1;
            }
        }
        assert!(checked > FORMS.len());
    }

    #[test]
    fn anything_else_is_not_skipped() {
        for line in [
            "git",
            "git push",
            "git status .env",
            "git -c core.fsmonitor=evil status",
            "git diff --output=x",
            "git diff --ext-diff",
            "git log main",
            "git branch topic",
            "git branch -D",
            "docker run",
            "rm status",
            "terraform version -x",
        ] {
            let mut words = line.split(' ');
            let name = words.next().unwrap();
            let rest: Vec<&[u8]> = words.map(str::as_bytes).collect();
            assert!(!is_harmless(name, &rest), "{line}");
        }
        assert!(!is_harmless("terraform", &[b"version", b""]));
        assert!(!is_harmless("git", &[b"status", b"\xff"]));
    }

    #[test]
    fn any_policy_file_turns_skipping_off() {
        let dir = tempfile::tempdir().unwrap();
        let (home, work) = (dir.path().join("home"), dir.path().join("work"));
        let deep = work.join("a/b");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&deep).unwrap();
        assert!(has_no_policy_file(&home, &deep));
        std::fs::write(work.join(".latch.toml"), "").unwrap();
        assert!(!has_no_policy_file(&home, &deep));
        std::fs::remove_file(work.join(".latch.toml")).unwrap();
        assert!(has_no_policy_file(&home, &deep));
        std::fs::write(home.join("config.toml"), "").unwrap();
        assert!(!has_no_policy_file(&home, &deep));
    }
}
