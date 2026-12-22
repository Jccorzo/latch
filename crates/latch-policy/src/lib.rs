//! The policy engine of Latch: it scores the risk of an agent's action, and
//! decides whether the action runs, stops, or needs a person.
//!
//! The crate does no input or output, except that [`Config::load`] reads the
//! two files it is given. It never runs a command and never reads a clock.
//!
//! ```
//! use latch_policy::{Config, Context, Policy, PolicyDecision};
//! use latch_proto::local::ActionInput;
//!
//! let config = Config::from_strs(Some("[rules]\nauto_allow_bash_prefixes = [\"cargo build\"]"), None)?;
//! let policy = Policy::new(config);
//! let context = Context { working_directory: Some("/work/app".into()), ..Default::default() };
//! let action = |command: &str| ActionInput {
//!     tool: "Bash".into(),
//!     command: Some(command.into()),
//!     args: None,
//!     cwd: None,
//! };
//! assert!(matches!(policy.evaluate(&action("cargo build --release"), &context), PolicyDecision::Allow { .. }));
//! assert!(matches!(policy.evaluate(&action("cargo build && rm -rf /"), &context), PolicyDecision::Ask { .. }));
//! # Ok::<(), latch_policy::ConfigError>(())
//! ```
//!
//! # Limits
//!
//! This is a guard against mistakes, not a sandbox. It reads command text. It
//! cannot see what a script, a build or a test does, it does not follow
//! symbolic links, and it does not know about shell aliases. Command lines are
//! read as POSIX shell or Bash. Syntax it cannot read, and a command name that
//! is only known at run time, have critical risk.
//!
//! # Configuration
//!
//! The user's file is `~/.latch/config.toml`. A repository can add
//! `.latch.toml` with the same keys, but it can only tighten: allow rules,
//! lower risk levels, longer timeouts and turned-off protections in it have no
//! effect, and are listed in [`Config::ignored`]. An unknown key is an error.
//! When loading fails, use [`Config::locked_down`].
//!
//! | Section | Keys |
//! |:--|:--|
//! | `[general]` | `afk_threshold_sec`, `local_grace_sec`, `default_timeout_action`, `approval_timeout_min`, `redact_secrets`, `ask_threshold`, `bypass_ask_threshold` |
//! | `[rules]` | `auto_allow_tools`, `auto_allow_bash_prefixes`, and `ask_*`, `high_risk_*`, `deny_*` with `tools`, `bash_patterns` and `paths` (`high_risk` has no `tools`) |
//! | `[risk]` | A reason from [`Reason`] and its level, such as `git_push = "critical"` |
//! | `[loop_detection]` | See [`LoopLimits`] |
//! | `[shim]` | `mode`, `guard_tools`; only in the user's file |
//! | `[team]` | `escalate_paths` |
//!
//! # Command patterns
//!
//! Allow rules and temporary grants share this syntax. A pattern describes one
//! command, as words separated by spaces:
//!
//! - A word matches one argument exactly: `cargo check` does not match
//!   `cargo checkout`.
//! - `*` inside a word matches any characters of that argument:
//!   `pnpm test:*` matches `pnpm test:unit`.
//! - `*` as a word of its own matches any number of arguments, also none:
//!   `pnpm * test` matches `pnpm --filter web test`.
//! - The pattern is a prefix. More arguments may follow: `git status` matches
//!   `git status --short`.
//! - Quotes, variables and operators such as `|` and `&&` are errors.
//!
//! An allow pattern must start with a literal command name. It never covers a
//! command that writes to a file with `>`, has an argument only known at run
//! time, sets a variable that is not known to be harmless, runs through `sudo`
//! or a similar wrapper, or runs outside the repository. In a line with
//! several commands, each one needs its own permission.
//!
//! Rules that restrict (`ask`, `high_risk`, `deny`) use the same syntax but
//! match more widely. They look inside wrappers and nested scripts, ignore the
//! directory of a program, accept options in any order and spelling, so that
//! `rm -rf *` also matches `rm --recursive --force x`, and may start with `*`:
//! `*migrate*` matches a command with that text in any argument.
//!
//! # Path patterns
//!
//! - `*` matches inside one directory or file name, and `**` matches any
//!   number of directories. `infra/**` includes `infra` itself.
//! - A pattern with a slash starts at the repository root, or at the file
//!   system when it starts with `/` or `~/`. Start with `**/` for any depth.
//! - A pattern without a slash matches a name at any depth: `*.env*`.
//! - Case is ignored. A path rule applies to reading as well as to writing.

mod analysis;
mod config;
mod grants;
mod loops;
mod paths;
mod pattern;
mod policy;
mod risk;
mod rules;
mod shell;

pub use config::{
    Config, ConfigError, General, IgnoredSetting, Layer, RuleSet, Rules, Shim, ShimMode, TimeoutAction, ToolPattern,
};
pub use grants::{ActiveGrant, GrantError, GrantStore, MAX_TTL_SECONDS};
pub use loops::{
    check_budget, check_turn, detect_repeat, detect_repeated_failure, normalise_output, Activity, CallRecord,
    LoopLimits, HISTORY_WINDOW,
};
pub use pattern::{CommandPattern, PathPattern, PatternError};
pub use policy::{Assessment, Context, Policy, PolicyDecision};
pub use rules::Reason;
