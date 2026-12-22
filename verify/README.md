# Checking Latch against real tools

The tests in this repository drive Latch with sample input and stand-in
programs. They cannot show that a real agent behaves the way its
documentation says. The scripts here run a real agent with the real Latch
programs and report what happened.

| File | What it is for |
|:--|:--|
| `claude-code.sh` | Runs Claude Code with Latch's hooks, a real daemon, the reference relay and the command-line test phone, and prints pass or fail per check. |
| `scrub-hook-input.py` | Makes a hook input that `claude-code.sh --record` saved safe to commit as a test fixture. |

## `claude-code.sh`

### What you need

- Claude Code installed and signed in. The script never signs in for you and
  never reads or writes your Claude Code settings.
- `cargo`, to build `latch`, `latchd`, `latch-dev-relay` and
  `latch-testphone`. Or set `LATCH_BIN_DIR` to a directory that has them.
- `bash` and `python3`.
- Linux or macOS. The script was run on Linux only.

### What it costs

Each check is one short `claude -p` run with the model alias `haiku`: one
prompt and one or two tool calls. The five default checks make six runs.
`--all` makes ten checks in eleven runs, and one of them waits a full minute
for a time limit. The runs use your account.

### What it does

1. Makes a temporary directory. Everything below lives in it.
2. Starts `latch-dev-relay` on a free local port and `latchd --headless`
   with its own `LATCH_HOME`.
3. Pairs `latch-testphone` with the daemon and turns away mode on, so that
   requests go to the phone.
4. Makes an empty project and installs the hooks into the project's own
   `.claude/settings.json` with `latch init`, the same code a user runs.
5. Runs `claude -p` once per check, with `--setting-sources project`, so
   that only the project's settings are used.
6. While Claude Code runs, the test phone approves, denies or replies, as the
   check says.
7. Reads Claude Code's own record of the run (`--output-format stream-json`)
   and the files in the project, and decides pass or fail.
8. Stops the programs it started and deletes the directory. With `--keep`
   the directory stays, with every log.

### The checks

Run by default:

| Check | Passes when |
|:--|:--|
| `policy-allow` | A command the Latch policy allows runs, and the phone is not asked. |
| `approve-runs` | A command does not run until the phone approves, the phone is shown the same command, and it runs once. |
| `deny-blocks` | The phone denies, the command does not run, and the model is told. |
| `steer-reaches-model` | The phone replies with text, the first command does not run, and the model does what the text says. |
| `daemon-stopped` | With `latchd` stopped the hook returns at once and Claude Code decides by itself. After a restart a request reaches the phone again. |

Only with `--all` or `--only`:

| Check | Passes when |
|:--|:--|
| `edit-args` | The phone approves a changed command, and only the changed one runs. |
| `bypass-mode` | Under `--permission-mode bypassPermissions` the request still reaches the phone, marked as bypass mode, and a denial holds. |
| `timeout-falls-back` | Nobody answers for the daemon's time limit (one minute here); the hook then answers nothing and Claude Code decides by itself. |
| `subagent` | A command asked for by a subagent is held and denied like any other. |
| `permission-request` | With Latch's handler moved from `PreToolUse` to `PermissionRequest`: approve, deny with text, and a changed command all work. |

### How to run it

```sh
verify/claude-code.sh                      # the five default checks
verify/claude-code.sh --all                # all ten
verify/claude-code.sh --only deny-blocks,edit-args
verify/claude-code.sh --all --repeat 2 --result result.toml
verify/claude-code.sh --keep --record /tmp/hook-inputs
```

Output is one line per check:

```
PASS  policy-allow
PASS  approve-runs
FAIL  deny-blocks: the file was created although the phone denied
SKIP  bypass-mode: this Claude Code refuses bypassPermissions for this user
```

The exit code is 0 when every check that ran passed, 1 when one failed, and
2 when the script could not get as far as the first check. `--help` lists
every option.

### Reading a failure

Run again with `--keep`. The directory it names holds:

- `logs/<check>-<n>.jsonl`: everything Claude Code reported for that run.
- `logs/<check>-<n>.jsonl.facts`: the lines the script took from it.
- `latch-home/logs/hooks.log`: what each hook call decided, and why.
- `logs/latchd.out`, `logs/relay.log`, `logs/phone-events.log`,
  `logs/phone-answers.log`: the other side.

A check can fail because the model did something else than it was asked, for
example ran a different command. The `.facts` file shows that. Run the check
again before you read it as a Latch problem.

### Recording hook inputs for the tests

`--record DIR` adds a hook on every event that saves its input to `DIR`, one
file per call. Those files hold your session id, paths on your machine and
the text of the conversation. Do not commit them. To make a fixture from one:

```sh
verify/scrub-hook-input.py DIR/FILE.json \
    > crates/latch-adapters/tests/fixtures/claude/captured_pre_tool_use_NAME.json
```

The script replaces ids, paths and conversation text, and refuses to print a
result that still has a path outside the project. Read the result before you
commit it: a tool's input or output can hold anything. Then add the file to
the table in `crates/latch-adapters/docs/claude-code.md`, with the Claude
Code version it came from.

### Results and the compat lab

A passing run here is not an entry in the compat lab. The lab's rules are in
`compat/PROTOCOL.md`: each scenario is run at least twice, by a named tester,
with evidence at a public link.

`--result FILE` writes a draft result file with what the run measured: the
date, the versions, the system, and one line per scenario. `status`, `tester`
and `evidence` are left as `FILL IN`. To make it a real result: run with
`--all --repeat 2`, publish the logs, fill in the three fields, move the file
to `compat/results/claude-code/`, set the entry's status in
`compat/matrix.csv`, and run `cargo run -p latch-compat -- check`.

How the checks map to the lab's scenarios:

| Lab scenario | Check |
|:--|:--|
| `approve-runs` | `approve-runs` |
| `deny-blocks` | `deny-blocks` |
| `steer-reaches-model` | `steer-reaches-model` |
| `daemon-stopped` | `daemon-stopped` |
| `timeout-falls-back` | `timeout-falls-back` |
| `bypass-mode` | `bypass-mode` |
| `edit-args` | `edit-args` |

`policy-allow`, `subagent` and `permission-request` are not scenarios of the
lab and are left out of the draft.

### What was run so far

On 2026-12-22, on Linux, with Claude Code 2.1.355 and the model alias
`haiku`: all ten checks passed, each run once. No result file was added to
the compat lab from that, because each scenario was run once and not twice,
and the logs are not published anywhere.

Not run: macOS, Windows, any other Claude Code version, and an interactive
session (the script uses `-p` only). What an interactive session showed when
it was driven by hand is in `crates/latch-adapters/docs/claude-code.md`.

### What the script does not check

- That a person sees a useful screen while the phone is asked. `-p` has no
  screen.
- `Notification` hooks. Claude Code sends none in a `-p` run.
- The hosted relay and the phone apps. The reference relay and the
  command-line test phone stand in for them.
- That the model words a refusal well. A check only looks at what ran, what
  the phone was shown, and what text the model was given.
