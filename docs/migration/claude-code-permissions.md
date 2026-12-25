# From Claude Code's permission prompts to Latch

## What changes

Today Claude Code asks in the terminal, and its own rules say what needs no
question. With Latch, a policy in `~/.latch/config.toml` decides first, and
questions can be answered from a paired phone.

What gets better: you can answer away from the terminal, one policy serves
every agent that has a Latch adapter, and bypass mode gets a check for high and
critical risk.

What gets worse, or is easy to miss:

- **Latch allows low-risk calls itself, and Claude Code then does not ask.**
  You may see fewer questions than before, for example for `cargo test`; step 3
  changes that. Plans are still asked about.
- `acceptEdits` mode no longer means that edits go through. Latch asks about
  file changes in every mode except bypass, until you allow them.
- One more program must run. When `latchd` is stopped, Claude Code's rules are
  all that is left. **So do not delete them.**

## What this guide is based on

- The Latch side was checked against the code in this repository.
- What Claude Code does with a hook's answer comes from its documentation, read
  on 2026-12-22 and recorded in the
  [adapter notes](../../crates/latch-adapters/docs/claude-code.md).
- Allow, deny, instructions, changed arguments, a silent phone and bypass mode were
  each seen once with Claude Code 2.1.355 on Linux, in runs without a screen.
- To verify: everything else in a live session, above all an answer from the
  phone while Claude Code's own screen is open.
- To verify: the form of Claude Code's own rules. The adapter does not read
  them, so this repository has no checked description of them. This guide
  assumes lists named `allow`, `ask` and `deny` under `permissions` in
  `settings.json`, with entries such as `Bash(npm run test:*)`. Check yours
  against Claude Code's documentation.

## How the two fit together

The hook runs before Claude Code looks at its permission mode.

| Latch says | Claude Code then |
|:--|:--|
| allow | runs the call without asking, unless your own Claude Code `deny` or `ask` rules cover it. Those still count |
| deny | does not run it, in any mode |
| nothing | does what it would do without Latch: rules first, then the prompt |

Latch says nothing when it has no answer: the daemon is stopped, no phone is
paired, the relay is down, you switched away mode off, or nobody answered in
time. In bypass mode a running daemon denies in these cases instead.

This has three consequences:

- **Your Claude Code `deny` rules keep working.** Leave them.
- **An `ask` rule in Claude Code asks again** after you approved on the phone,
  and then the phone cannot help. For those, move the rule to Latch.
- **An `allow` rule in Claude Code does not silence Latch.** Latch still asks.
  But it applies when Latch has no answer, so a wide `allow` rule is a hole
  whenever the phone does not respond.

## Mapping

### Rules

| Claude Code (assumed form) | Latch, in `~/.latch/config.toml` |
|:--|:--|
| allow `Bash(cargo build:*)` | `auto_allow_bash_prefixes = ["cargo build"]` |
| allow `Bash(npm run test:*)` | nothing needed: test scripts have low risk |
| allow `Bash(git status:*)` | nothing needed: low risk |
| allow `Read` | nothing needed inside the repository. Outside it is medium risk, and secret files such as `.env` are critical |
| allow `Edit` or `Write` | `auto_allow_tools = ["Edit", "Write", "MultiEdit"]`. Sensitive paths still ask |
| allow `WebFetch` | `auto_allow_tools = ["WebFetch"]`. No rule per domain |
| allow an MCP tool | `auto_allow_tools = ["mcp__docs__*"]` |
| ask `Bash(git push:*)` | nothing needed: high risk. To be explicit, `ask_bash_patterns = ["git push"]` |
| deny `Bash(curl:*)` | `deny_bash_patterns = ["curl"]` |
| deny `Read(./secrets/**)` | `deny_paths = ["secrets/**"]`. It applies to reading and writing |
| rules in a repository's own settings | ask, high-risk and deny rules in `.latch.toml`. A repository cannot allow anything |

Differences that matter:

- A Latch allow rule for commands covers up to high risk, never critical. A
  rule for a tool covers up to medium.
- In a line with several commands, each needs its own permission.
- An allow rule does not cover a command that writes with `>`, uses `sudo`, or
  has a part that is only known when it runs.
- A path without a slash matches at any depth: `*.env*`. With a slash it starts
  at the root of the repository.

The full syntax is in [configuration.md](../configuration.md#rules).

### Permission modes

| Mode | With Latch and its defaults |
|:--|:--|
| `default` | Low risk runs. From medium up, the phone is asked |
| `acceptEdits` | The same as `default`. File changes are medium risk, so they are asked until you allow them |
| `plan` | The same. The end of plan mode asks |
| `auto`, `dontAsk` | The same. When Latch has no answer, Claude Code does what that mode does |
| `bypassPermissions` | Low and medium risk runs. High and critical is asked. No answer means no. **With the daemon stopped, everything runs** |

## Steps

**1. Set Latch up** as in [getting-started.md](../getting-started.md). Do not
run `latch init` yet.

**2. Write your allow rules** into `~/.latch/config.toml`. Start with few. Take
over only the ones you still need after reading the table.

```toml
[rules]
auto_allow_bash_prefixes = ["cargo build", "pnpm run gen:*"]
```

**3. Decide about tests.** To keep being asked:

```toml
[rules]
auto_allow_bash_prefixes = ["cargo build", "pnpm run gen:*"]
ask_bash_patterns = ["cargo test", "npm test"]
```

This is one file with one `[rules]` section, not two.

**4. Copy your deny rules** to Latch. Keep them in Claude Code too.

```toml
deny_bash_patterns = ["git push --force"]
deny_paths = ["secrets/**"]
```

**5. Check the file.** `latch doctor` says whether it is valid and names the
line if it is not. Fix that first: with a broken file Latch asks about
everything, and only the deny rules that can still be read apply.

**6. Check the rules** as described below.

**7. Install the hooks** with `latch init`, and start Claude Code again. A
`PermissionRequest` hook of Latch that you added by hand only reports now: the
question goes to the phone from `PreToolUse`.

**8. Clean up Claude Code's rules.** Remove `ask` rules that Latch covers, or
you are asked twice. Make wide `allow` rules narrower. Leave `deny` rules.

## Check it

There is no command that only shows what the policy would do. But the hook is a
program, so you can ask it. It runs nothing by itself. Use the root of a real
repository:

```sh
check() {
  printf '%s' '{"hook_event_name":"PreToolUse","session_id":"check","cwd":"'"$PWD"'","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"'"$1"'"}}' | latch hook claude
}
check 'cargo build'
check 'git push --force'
```

Use commands without quotes or backslashes in them, so that the JSON stays
valid.

| You see | It means |
|:--|:--|
| `"permissionDecision":"allow"` at once | the policy allows it |
| `"permissionDecision":"deny"` at once | a deny rule stops it, and the reason names the rule |
| nothing for a while | the phone is being asked. Answer it, or run `latch deny` |
| nothing, and it ends at once | Latch has no answer. Claude Code would use its own rules. If you expected `allow`, see [troubleshooting.md](../troubleshooting.md#the-hook-does-nothing) |

Change `"default"` to `"bypassPermissions"` to see what happens in bypass mode.

## Going back

Remove Latch's entries from `~/.claude/settings.json`: the ones whose command
ends with `latch hook claude`. The file from before is
`settings.json.latch-backup`; use it only if you changed nothing since. Then
stop `latchd`. If you made Claude Code's rules narrower in step 8, undo that
too.
