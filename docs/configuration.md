# Configuration

There are three files, all TOML and all optional.

| File | What it sets | Read |
|:--|:--|:--|
| `~/.latch/daemon.toml` | The daemon: relay, label, presence, logging | When `latchd` starts |
| `~/.latch/config.toml` | Your policy | On every request |
| `.latch.toml` in a repository | Additions to your policy, tightening only | On every request |

`~/.latch` stands for the Latch home directory. `LATCH_HOME` or
`latchd --home` moves it.

A key that Latch does not know is an error in all three files, so a spelling
mistake does not pass unnoticed.

## daemon.toml

Restart `latchd` after a change. With an error in this file the daemon does not
start, and says why.

| Key | Default | Meaning |
|:--|:--|:--|
| `relay` | none | The relay's address: scheme, host and port only. `https://` is required; `http://` works only for this machine. Without it no request leaves the workstation. `latchd --relay` wins over it |
| `label` | the host name | The name the phone shows for this workstation. The host name is read once, at the first start, and kept |
| `log_level` | `"info"` | `"error"`, `"warn"`, `"info"` or `"debug"` |
| `presence` | `"away"` | `"away"`: always send to the phone. `"present"`: do not, except in bypass mode. `"system"`: use keyboard and mouse idle time |
| `away_override_min` | `720` | How long `latch away on` and `latch away off` last, in minutes. At least 1 |
| `relay_accept_wait_ms` | `3000` | How long the relay may take to accept a request before Latch gives up on it. 100 to 60000 |
| `relay_ca_file` | none | A PEM file with extra root certificates, for a relay with a private certificate |
| `compress_events` | `true` | Compress a request that is too long for a push message, when that makes it fit. The size of a compressed request tells the relay a little about what it says. With `false`, the phone fetches such a request from the relay. Nothing is left out of it either way |
| `decision_record_keep_files` | all | How many closed files of the [decision record](privacy.md#the-decision-record) are kept, 8 MiB each. Without the key nothing of the record is ever deleted |
| `grant_ttl_seconds` | `900` | How long a temporary permission given on the phone lasts, in seconds. 28800 (8 hours) at most. `0` turns these permissions off: the phone is offered none. A stop from a phone ends them for the stopped session |

`latchd --headless` sets presence to "always away" whatever the file says.

Source: [`latch-daemon/src/config.rs`](../crates/latch-daemon/src/config.rs).

## The policy files

`config.toml` is your own. `.latch.toml` is read from the root of the
repository the action runs in: the nearest directory, going up from the
action's working directory, that holds `.git`. Outside a repository there is
none.

**A repository can only tighten.** Anyone who can write to a repository
controls its `.latch.toml`, so that file cannot give an agent more freedom:

| Setting in `.latch.toml` | What happens |
|:--|:--|
| Allow rules, and all of `[shim]` | ignored |
| Ask, high-risk and deny rules, `escalate_paths` | added to yours |
| Thresholds, time limits and counts | used only when stricter than yours |
| `default_timeout_action` | only `"deny"` has an effect |
| `redact_secrets`, `enabled` | only `true` has an effect |
| `[risk]` | can raise a level, not lower it |

A repository's `ask_threshold` also lowers the threshold of bypass mode.

What is ignored is counted in the daemon log (`policy.config`,
`ignored_repository_settings`). `latch doctor`, run inside the repository,
names each ignored setting with its line.

**Settings that do nothing.** Some keys are accepted and have no effect in
this release: `local_grace_sec`, everything in `[loop_detection]` and
`[shim]`, and the second approver that `escalate_paths` was made for (the
paths themselves do ask). The tables below mark them. So that you do not
count on a guard that is not there, Latch tells you when a file has one:
`latchd` writes `policy.setting_without_effect` to its log when it starts
and when the setting appears, `latch status` shows it in the `Config` line,
and `latch doctor` lists every one. The same three places say when
`approval_timeout_min` is longer than the hooks wait.

Two limits of this rule:

- A repository can still be a nuisance: it can deny or ask about everything.
- A `.latch.toml` with a mistake in it makes Latch ask about every action in
  that repository. See the next paragraph.

**When a policy file is wrong**, Latch does not fall back to its defaults:

- **A broken `.latch.toml`** is not used at all. Your own file stays in force,
  deny rules included. Every action in that repository that you do not deny is
  asked about.
- **A broken `config.toml`** is replaced by a policy that asks about every
  action, with the deny rules that can still be read from the file. A
  repository's file still adds its rules.

In both cases no allow rule and no temporary grant counts until the file is
fixed, and the daemon log has `policy.config` with `locked_down: true` and the
mistakes under `problems`. `latch status` shows one of them, with the sentence
"every action that a deny rule does not deny is asked about".
`latch doctor` finds errors in `config.toml`, in `daemon.toml`, and in the
`.latch.toml` of the repository you run it in.

Source: [`latch-policy/src/config.rs`](../crates/latch-policy/src/config.rs).

### `[general]`

| Key | Default | Meaning |
|:--|:--|:--|
| `ask_threshold` | `"medium"` | Actions of this risk or more need a person. `"low"`, `"medium"`, `"high"` or `"critical"` |
| `bypass_ask_threshold` | `"medium"` | The same, for a session that runs without permission prompts. Such a session has no prompt of its own, so what policy allows there runs with nobody asked. If you raise this to `"high"`, medium risk runs unasked: that includes writing a script and running it, and Latch does not read what the script holds |
| `approval_timeout_min` | `30` | How long a request stays open, in minutes. At least 1. The Claude Code and Codex hooks give up after just under 10 |
| `default_timeout_action` | `"deny"` | What happens when `approval_timeout_min` ends: `"deny"`, or `"fallback_local"` for the harness's prompt. Used only when that limit is reached before the hook's own |
| `redact_secrets` | `true` | Scrub commands, arguments and diffs before they are sent. With `false` they are only cut to size. End-of-run and attention texts are always scrubbed |
| `afk_threshold_sec` | `45` | Idle seconds before you count as away. Used only with `presence = "system"`, from your own file, and read when `latchd` starts |
| `local_grace_sec` | `30` | **No effect yet.** The grace period is not built |

### `[rules]`

All lists are empty by default.

| Key | Effect |
|:--|:--|
| `auto_allow_tools` | Run without asking, up to medium risk. Your file only |
| `auto_allow_bash_prefixes` | Run matching commands without asking, up to high risk. Your file only |
| `ask_tools`, `ask_bash_patterns`, `ask_paths` | Always ask |
| `high_risk_bash_patterns`, `high_risk_paths` | Always ask, with at least high risk |
| `deny_tools`, `deny_bash_patterns`, `deny_paths` | Never run |

The order is: the built-in rule that protects Latch, deny rules, then temporary
permissions from the phone (grants), then allow rules, then the threshold. An `ask` or `high_risk` rule wins over an allow
rule; a grant can answer an `ask` rule, because it is your later answer. No
allow rule and no grant covers critical risk; a grant does not cover high risk
either, nor more risk than the action it came from. In a line with several commands, each one needs its own
permission.

**Latch protects itself.** A tool call that reads or changes something in the
Latch home directory, that runs a command such as `latch approve` or `latch
away`, that ends `latchd` by name, or that writes the hook files of Claude Code,
Codex, Gemini CLI or Cursor is denied. No key in these files changes that, and
no grant does. The rule uses the real Latch home, also when `LATCH_HOME` moves
it, and any directory named `.latch`. Other files that decide whether you are
asked, such as `.latch.toml`, are critical and always ask. What the rule cannot
see is in [threat-model.md](threat-model.md#the-coding-agent-itself).

**Command patterns** are words separated by spaces, and match from the start:

- `git status` matches `git status --short`. `cargo check` does not match
  `cargo checkout`.
- `*` inside a word matches any characters of that word: `pnpm test:*`.
- `*` as a word matches any number of words: `pnpm * test`.
- Quotes, variables and operators such as `&&` are errors.

An allow pattern must start with a command name. It never covers a command that
writes a file with `>`, has a part only known at run time, sets a variable that
is not known to be harmless, runs through `sudo` or a similar wrapper, or runs
outside the repository. Ask, high-risk and deny patterns match more widely:
they look inside wrappers and nested scripts, accept options in any order, and
may start with `*`.

**Path patterns:** `*` matches inside one name, `**` any number of
directories. With a slash the pattern starts at the repository root, or at the
file system when it starts with `/` or `~/`. Without a slash it matches a name
at any depth. Case is ignored. Path rules apply to reading as well as writing.

**Tool patterns** ignore case, and `*` matches any characters. In
`auto_allow_tools` a pattern may not start with `*`.

### `[risk]`

Changes the level of a reason, such as `git_push = "critical"`. The action has
the level of its most serious reason. An action with no reason has low risk.

| Default | Reasons |
|:--|:--|
| critical | `unparsed_command`, `unresolved_command`, `network_pipe_to_shell`, `pipe_to_shell`, `secret_file_access`, `recursive_delete_broad`, `force_push`, `infrastructure_change`, `cluster_delete`, `iam_change`, `production_flag`, `file_upload`, `package_publish`, `system_damage`, `latch_tampering` (always denied), `latch_home_exposed`, `policy_tampering` |
| high | `unresolved_target`, `recursive_delete`, `privilege_escalation`, `database_migration`, `production_flag_candidate`, `destructive_sql`, `git_push`, `discard_changes`, `outside_repository`, `remote_execution`, `remote_change`, `network_write`, `cluster_change`, `cloud_change`, `ci_workflow`, `container_config`, `auth_code`, `git_internals`, `persistence`, `environment_injection`, `inline_code`, `large_deletion`, `permission_change`, `high_risk_rule`, `escalated_path`, `wider_permissions` |
| medium | `unresolved_argument`, `answers_for_user`, `ask_rule`, `outside_repository_read`, `temporary_directory_write`, `file_change`, `file_delete`, `lockfile_change`, `package_install`, `package_runner`, `build`, `runs_script`, `repository_change`, `network_access`, `container_run`, `process_control`, `environment_read`, `database_client`, `unknown_command`, `unknown_tool` |

These cannot be lowered, and trying is an error: `unparsed_command`,
`unresolved_command`, `latch_tampering`, `latch_home_exposed`,
`policy_tampering`, `high_risk_rule`, `escalated_path`, `ask_rule`.
`second_approver_required` is the old name of `escalated_path` and still works.

What each reason means is in
[`latch-policy/src/rules.rs`](../crates/latch-policy/src/rules.rs).

**Low risk is not the same as harmless.** Reading files in the repository is
low risk. So are commands such as `cargo test`, `npm test` and linters, and
those run code from the repository.

### `[loop_detection]`

**No effect yet.** The keys are read and checked, and the daemon does not
detect loops. The terminal wrapper `latch-pty-run` does, with limits of its own
that these keys do not change.

| Key | Default |
|:--|:--|
| `enabled` | `true` |
| `max_identical_failures` | `3` |
| `stdin_deadlock_sec` | `45` |
| `max_files_per_turn` | `25` |
| `max_deleted_lines_per_turn` | `500` |
| `window_sec` | `300` |
| `max_files_per_window` | `30` |
| `max_tokens_per_window` | none |
| `max_turns_per_window` | none |

### `[shim]`

**No effect yet.** `latch shim` is not built, and the program `latch-shim`, which
is, does not read this file. Keys: `mode` (`"observe"` or
`"guard"`, default `"observe"`) and `guard_tools` (default empty). Your file
only.

### `[team]`

| Key | Default | Meaning |
|:--|:--|:--|
| `escalate_paths` | empty | Actions on these paths always ask, with the reason `escalated_path` and high risk |

**There is no second approver.** One approval is enough.

## Examples

### A usual policy

```toml
[general]
ask_threshold = "medium"

[rules]
auto_allow_bash_prefixes = ["cargo build", "pnpm run gen:*"]
high_risk_paths = ["billing/**"]
deny_bash_patterns = ["git push --force"]

[risk]
git_push = "critical"
```

### Ask about more

By default Latch allows low-risk calls itself, and the harness then does not
ask. This includes test runs. To be asked about them:

```toml
[rules]
ask_bash_patterns = ["cargo test", "npm test"]
```

A tool that puts a question to you, such as `ExitPlanMode`, which ends plan mode,
always asks. If you name it in `auto_allow_tools`, Latch answers yes for you.

To be asked about everything, set `ask_threshold = "low"` and
`bypass_ask_threshold = "low"`.

### A repository's file

```toml
# .latch.toml: every rule here can only add restrictions
[rules]
high_risk_paths = ["infra/**", "**/migrations/**"]
deny_paths = ["legal/**"]
```

## Environment variables

| Variable | Read by | Meaning |
|:--|:--|:--|
| `LATCH_HOME` | `latch`, `latchd`, the hooks | The Latch home directory |
| `NO_COLOR` | `latch` | No colours |
| `CLAUDE_CONFIG_DIR` | `latch init`, `latch doctor` | Where Claude Code's settings are |
| `HOSTNAME`, `COMPUTERNAME` | `latchd` | The default label, at the first start |

There is no setting for an HTTP proxy. The daemon connects to the relay
directly.
