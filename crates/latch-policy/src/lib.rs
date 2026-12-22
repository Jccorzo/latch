//! The policy engine of Latch: it scores the risk of an agent's action, and
//! decides whether the action runs, stops, or needs a person.
//!
//! The crate does no input or output, except that [`Config::load`] and
//! [`Config::load_tightened`] read the two files they are given. It never runs a command and never reads a clock.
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
//! # Protection of Latch itself
//!
//! An agent that reads Latch's keys or answers its own questions is not
//! guarded by anything. So these actions are denied by a built-in rule, with
//! the reason [`Reason::LatchTampering`]. No configuration, no grant and no
//! broken file can lift it. A person can do the same in a terminal of their
//! own.
//!
//! - Reading, writing or listing anything in the Latch home directory, with
//!   any tool. That is the directory given to [`Policy::with_latch_home`],
//!   `~/.latch`, `$LATCH_HOME`, and any directory called `.latch`. Pass the
//!   real one: a moved directory cannot be known otherwise.
//! - The commands of `latch` that change something, such as `approve`, `deny`,
//!   `away`, `pair` and `devices revoke`; starting `latchd`; and ending it by
//!   name. `latch status` and `latch doctor` are not affected.
//! - Writing the files that hold the hooks: `settings.json` and
//!   `settings.local.json` in `.claude`, `hooks.json` and `config.toml` in
//!   `.codex`, `settings.json` in `.gemini`, `hooks.json` in `.cursor`.
//!   Reading them is fine.
//! - Changing `LATCH_HOME`, and removing or replacing `PATH`. `PATH` may get
//!   more directories, as in `PATH=/opt/bin:$PATH`.
//!
//! Two neighbours are critical and ask, but are not denied, because they have
//! honest uses:
//!
//! - [`Reason::LatchHomeExposed`]: an action takes a whole directory above the
//!   Latch home, such as `grep -r key ~` or `tar c ~`. Listing it (`ls ~`), or
//!   a filter that leaves Latch's files out, does not count.
//! - [`Reason::PolicyTampering`]: `.latch.toml`, other files of the harnesses
//!   that can run code, and options that turn hooks or questions off.
//!
//! What this cannot see: `kill` with a process id, a script or program that
//! was written before and opens the files or the socket, a link that leads to
//! the directory, and a path that is put together or decoded at run time in a
//! way that no longer shows the name.
//!
//! # Questions to the user
//!
//! To allow a tool that puts a question to the user can answer the question.
//! `ExitPlanMode` is one: allowing it approves the plan. Such tools have the
//! reason [`Reason::AnswersForUser`] and always ask, unless `auto_allow_tools`
//! names the tool. A call that asks for fewer limits, such as a sub-agent in
//! `bypassPermissions` mode, is [`Reason::WiderPermissions`], with high risk.
//!
//! # Configuration
//!
//! The user's file is `~/.latch/config.toml`. A repository can add
//! `.latch.toml` with the same keys, but it can only tighten: allow rules,
//! lower risk levels, longer timeouts and turned-off protections in it have no
//! effect, and are listed in [`Config::ignored`]. An unknown key is an error.
//!
//! To judge actions, load the files with [`Config::load_tightened`]. A broken
//! file never makes the policy weaker. While the repository's file is broken,
//! the user's rules stay, and what they do not deny asks. While the user's
//! file is broken, everything asks, except what its readable deny rules deny.
//! [`Config::load`] fails instead, for a command that checks the files.
//!
//! Some settings need code outside this crate. [`Config::settings_without_effect`]
//! lists those in the files that the program has no use for yet. A second
//! approver for `escalate_paths` does not exist: these paths always ask, with
//! high risk, and one approval is enough.
//!
//! `approval_timeout_min` and `default_timeout_action` matter only when the
//! harness waits that long. A hook that gives up first lets the harness
//! decide. The hooks wait about ten minutes, so the default of 30 minutes with
//! `deny` is never reached there. [`General::unreachable_timeout`] finds this.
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
mod tamper;

pub use config::{
    Config, ConfigError, Feature, FeatureSetting, General, IgnoredSetting, Layer, Problem, RuleSet, Rules, Shim,
    ShimMode, TimeoutAction, ToolPattern, UnreachableTimeout,
};
pub use grants::{ActiveGrant, GrantError, GrantStore, MAX_TTL_SECONDS};
pub use loops::{
    check_budget, check_turn, detect_repeat, detect_repeated_failure, normalise_output, Activity, CallRecord,
    LoopLimits, HISTORY_WINDOW,
};
pub use pattern::{CommandPattern, PathPattern, PatternError};
pub use policy::{Assessment, Context, Policy, PolicyDecision};
pub use rules::Reason;
