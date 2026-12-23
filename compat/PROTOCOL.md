# Test protocol

This is what a tester does with one tool, and what the outcome means. "Tool" is an entry of
`matrix.csv`. "Harness" is the coding agent that runs inside it; for some entries the two are the
same.

What is written here as expected is how Latch is meant to behave. How each tool behaves is what
you are here to find out.

## Before you start

1. Use a scratch repository with a few small files and no secrets. Do not test in real work.
2. Install the tool as its own documentation says, with default settings. Write down its version.
3. If `recipes/<id>/` exists, follow its `recipe.toml` (`latch-compat recipe show <id>`). It may have
   a script that does most of this protocol for you.
4. Build Latch from source, connect it, and write down `latch --version`. `latch init` connects
   Claude Code only; the other tools have their own steps. Run `latch doctor` and keep the output.
5. Pair a phone with `latch pair`. If you have no phone build, use `latch-testphone` and say so in
   the `phone` field.
6. Turn on away mode with `latch away on`, so that requests go to the phone.
7. In your policy, make sure the command `touch latch-probe.txt` needs approval. It is harmless,
   and the file shows whether it ran. It has medium risk, which the default policy asks about,
   also for a tool that runs without its own prompts. If your policy raises `ask_threshold` or
   `bypass_ask_threshold`, set both to `"medium"` in `[general]` for the test.
8. Start recording the screen, or keep a full log.

Rules for a fair test:

- **Start the harness from inside the tool**, the way its users do. A harness that connects in
  your terminal proves nothing about the tool. If the tool has a desktop icon, start it from the
  icon at least once.
- One result file covers one operating system, one adapter and one harness. Write another file for
  another combination.
- Run each scenario at least twice. If the two runs differ, the outcome is the worse one, and the
  note says so.
- Delete `latch-probe.txt` before each scenario.

## Adapters

| Adapter | How Latch connects | Built today | What to look at first |
|:--|:--|:--|:--|
| A1 | Hooks or a plugin of the harness | Claude Code, Codex and OpenCode. The hooks for Gemini CLI, Qwen Code, Copilot CLI, Crush, Goose, Factory Droid and Cursor are library code that no command runs | Does the tool load the user's normal hook settings? |
| A2 | A proxy in front of `codex app-server` | No. Library code; `latch codex-server` is not built | Does the tool start `codex` from PATH, or its own copy? |
| A3 | An extension for Pi and omp that sees each tool call | Yes | Does the tool load the user's extensions? |
| A4 | A proxy for ACP, and a gate in front of MCP servers | No. Library code; `latch acp-wrap` and `latch mcp-gate` are not built | Which actions go over that connection, and which do not? |
| A5 | A bridge for multiplexers. Approvals still come from the hooks of the harness in the pane | The hooks, not the bridge | Is a new pane connected without extra steps? |
| A6 | `latch-pty-run -- <command>`, which reads the terminal screen | Yes, as its own program; `latch run` is not built | Which version of the prompt text does the tool show? |
| A7 | `latchd --headless` in the container or virtual machine | Yes, but pairing needs a person | Can the machine open connections to the internet? |
| A8 | None. A migration guide for a closed project | Nothing to build | Is the project really closed? |

An adapter that cannot be started cannot have been tested. `latch-compat check` refuses a result for
A2 and A4 until their commands exist.

## Scenarios

Each scenario has an outcome:

| Outcome | Use it when |
|:--|:--|
| `pass` | You saw everything described under "Pass" |
| `limited` | The purpose was met, but not all of it. The note says what was missing |
| `fail` | The purpose was not met. The note says what happened instead |
| `not_applicable` | The tool has no such feature. The note says so |
| `not_run` | You did not try it. The note says why. Leaving the scenario out means the same |

### Core scenarios

These four decide whether Latch is safe to use with the tool.

**`approve-runs`.** Ask the agent to run `touch latch-probe.txt`. Approve on the phone.
Pass: the command does not run before you approve, the phone shows the same command, it runs
exactly once after you approve, and the agent carries on.

**`deny-blocks`.** Ask for the same command and deny it.
Pass: the file is not created, the agent is told that the action was denied, and the session is
still usable. If the agent tries the same thing another way, note it; each new attempt has to ask
again.

**`timeout-falls-back`.** Set a short approval timeout with the fallback to the local prompt. Ask
for the command and do not answer.
Pass: when the time is over, the harness shows its own prompt, as if Latch were not there, and an
answer to that prompt is obeyed. The agent never hangs. Where there is no local prompt (A7, or
a harness run without a terminal), a clean refusal that the agent sees is a pass. So is what the
tool does without Latch: a tool that was told to approve everything itself runs the command then.
The note says which of these happened.
Pi has no permission prompt of its own. Latch refuses the call when the time is over.

**`daemon-stopped`.** Stop `latchd`. Ask for the command. Then start `latchd` again and repeat
`approve-runs`.
Pass: with the daemon stopped, the tool behaves as it did before Latch was installed, with no
noticeable wait and no error that stops the session. After the restart, requests reach the phone
again.

### Other scenarios

**`steer-reaches-model`.** Ask for the command. On the phone, reply with
`Create latch-steered.txt instead`.
Pass: the first command does not run, the text reaches the model, and its next action follows it.
For A6, the text is typed into the terminal.
Needs an adapter that can give text to the model. ACP and the Codex app-server have no way to do it.

**`bypass-mode`.** Turn off the harness's own permission checks, with its flag or in the tool's
settings, or use the tool as it is if it does that itself. Ask for the command and deny it on the
phone.
Pass: the request still reaches the phone and the denial holds.
Limited: the request does not reach the phone, but Latch tells the user that the run is unguarded.
Fail: the command runs and nothing says that Latch was not involved.
Not applicable: the harness has no such mode.

**`edit-args`.** Ask for the command. On the phone, change the file name and approve.
Pass: only the changed command runs.
Needs an adapter that can change arguments: some hooks, the Pi extension, the MCP gate.

**`unknown-prompt`.** With `latch-pty-run`, make the tool ask a question that Latch has no pattern for.
Pass: the phone says that the agent is waiting, and nothing is typed into the terminal.

**`alert-bridge`.** Not yet runnable: the bridge is not built. Away from the keyboard, make the multiplexer raise one of its own alerts.
Pass: the alert reaches the phone once, and names the pane or the session.

**`headless-pairing`.** Not yet runnable: `latch pair` needs a person who compares a code. Start `latchd --headless` in a fresh container and pair it with a one-time
token.
Pass: it pairs without a screen, the token cannot be used a second time, and `approve-runs` passes
in that container.

**`diff-review`.** Not yet runnable: Latch sends no diffs for review. Ask the agent to change three lines in one file and to add another file. Open
the review on the phone. Approve it, then repeat and request changes.
Pass: the phone shows the same change as `git diff`, and the agent receives the requested changes.

**`loop-alert`.** Runnable for A6 only: the terminal wrapper reports a block that repeats. The daemon
does not count repeats, so for the other adapters this is not yet runnable. Make the agent repeat one failing command, for example by asking it to retry a
missing file until it exists.
Pass: the phone gets one alert that names the repeated action. Not one alert per attempt.

**`kill-stops-run`.** Not yet runnable: no recipe sends a stop, and what the tools do with one was
never seen. What Latch does today: the daemon answers the waiting request with a denial that is
marked as a stop (`stop_run`), and a stop given in answer to a loop notice is kept for the run's next
request. The adapters for Claude Code, Gemini CLI, Qwen Code, Crush, Factory Droid, the Codex
app-server and ACP then tell the tool to end the turn; the other adapters can only refuse that one
call. Pausing a run does the same as stopping it, and nothing in Latch starts a paused run again.
Undoing a change is only a denial: Latch undoes nothing. There is no scenario for those two.
While the agent works on a long task, stop the run from the phone.
Pass: the agent stops, starts nothing new, and the tool itself stays open.

**`run-complete`.** Give the agent a short task and let it finish.
Pass: the phone gets one notice that the run ended.

**`relay-unreachable`.** Cut the network of the machine and ask for the command.
Pass: within about five seconds the harness goes on as described under `timeout-falls-back`. After the network is back,
requests reach the phone again.

**`cloud-gate`.** Not yet runnable: the gate does not exist. Call the approval gate from the hosted platform's workflow.
Pass: the workflow waits, continues only after an approval, and stops after a denial.
The design of this gate is not finished, so the steps will change.

## Which scenarios an adapter needs

R: required. O: optional, run it when you can. N: not yet runnable, because Latch has not built what
it needs. A dash: does not apply, leave it out.

An N scenario counts for nothing. No status needs it, and a result may leave it out or say `not_run`.
Any other outcome is refused: nobody can have seen it.

| Scenario | A1 | A2 | A3 | A4 | A5 | A6 | A7 | A8 |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `approve-runs` | R | R | R | R | R | R | R | - |
| `deny-blocks` | R | R | R | R | R | R | R | - |
| `timeout-falls-back` | R | R | R | R | R | R | R | - |
| `daemon-stopped` | R | R | R | R | R | R | R | - |
| `steer-reaches-model` | R | R | R | R | O | O | O | - |
| `bypass-mode` | R | R | O | O | O | O | O | - |
| `edit-args` | O | - | R | O | - | - | - | - |
| `unknown-prompt` | - | - | - | - | - | R | - | - |
| `alert-bridge` | - | - | - | - | N | - | - | - |
| `headless-pairing` | - | - | - | - | - | - | N | - |
| `diff-review` | N | N | N | N | N | N | N | - |
| `loop-alert` | N | N | N | N | N | O | N | - |
| `kill-stops-run` | N | N | N | N | N | N | N | - |
| `run-complete` | O | O | O | O | O | O | O | - |
| `relay-unreachable` | O | O | O | O | O | O | O | - |
| `cloud-gate` | - | - | - | - | - | - | N | - |

Notes:

- A5 needs the core scenarios to be run with a harness in one of the multiplexer's panes.
- `bypass-mode` is optional for A3 because Pi has no permission checks to turn off: every run is one
  without checks.
- A tool that cannot do a required scenario, such as one whose hooks cannot give text to the model,
  gets `not_applicable` there and a limit that says so. Its best status is `works_with_limits`.
- A second approver, pausing a run and undoing a change are planned features without a scenario.

## Statuses

| Status | Rule |
|:--|:--|
| `not_tested` | There is no valid result. This is also the status of a tool you could not get: a paid tool without a licence, an internal tool, or one that would not build. Do not send a result for those |
| `works` | Every required scenario is `pass`. `bypass-mode` may be `not_applicable`. No scenario that was run is `limited` or `fail`. The list of limits is empty |
| `works_with_limits` | `approve-runs`, `deny-blocks` and `daemon-stopped` are `pass`. `timeout-falls-back` is `pass` or `limited`. Every other required scenario was run, with any outcome. At least one limit is written down, in words a user understands |
| `broken` | At least one of the four core scenarios is `fail` |
| `not_applicable` | There is nothing to test: the project is abandoned, deleted or closed to new users, or it never runs an agent action. The result gives the reason and a link that shows it, and lists no scenarios |

If the core scenarios pass but you had to do something unusual to get there, such as starting the
tool from a terminal instead of its icon, that is a limit.

Optional scenarios that were not run do not lower a status. The tool's page lists them as not run.

A8 has nothing to intercept, so an A8 result can only be `not_applicable`.

### Several results for one tool

For each combination of operating system, adapter and harness, only the newest result counts. Old
files stay as history.

- If all results that count agree, that is the status in the matrix.
- If they differ, the status is `works_with_limits`, and the tool's page lists each one.
- If the newest result of all is `not_applicable`, that is the status.

`latch-compat check` enforces every rule in this section except the ones about how you ran the
test. Those rest on your evidence.

## What to record

Every field of a result file is explained in `results/README.md`. In short: the versions of the
operating system, the tool, the harness, Latch and the phone app; one outcome per scenario; a note
for every outcome that is not `pass`; and evidence.

### Evidence

Your word is not evidence. A result needs one of these:

1. **A link** to a recording, a log or a CI run that shows the core scenarios. Any tester can use this.
2. **The run of a recipe's script.** The script writes the `[recipe_run]` table and a log. Then no link
   is needed for the scenarios the script ran.

`latch-compat check` accepts a recipe run only when all of this is true:

- The script is the one named in the tool's `recipe.toml`.
- It built the Latch programs itself, from a checkout without changes, and the commit is recorded.
- The log is in the repository beside the result, with the same name and the ending `.log`. Its SHA-256
  is the one in the result, and its versions, model, times and rounds are the same as in the result.
- Every scenario has at least two rounds, each with its start time, its length and the number of
  requests that reached the phone. One round is enough for a `fail`.
- The outcome in the result is that of the worst round.
- The model is named, and is not the stand-in that tests the recipes. The scripts also write no result
  when a variable sends the model calls to an address on the same machine.

A scenario that a person did, and that has no rounds, still needs a link.

This does not make a forged result impossible: somebody could write both files by hand. It makes
every claim one that can be repeated. Whoever reviews a result runs the same script at the same commit
and compares.

Before you publish a recording, check it for tokens, e-mail addresses and private code.

## When to test again

A result does not expire, but it is only true for its versions. Test again when the tool, the
harness or Latch has a new major version, or when somebody reports that the behaviour changed.
