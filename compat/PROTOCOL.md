# Test protocol

This is what a tester does with one tool, and what the outcome means. "Tool" is an entry of
`matrix.csv`. "Harness" is the coding agent that runs inside it; for some entries the two are the
same.

What is written here as expected is how Latch is meant to behave. How each tool behaves is what
you are here to find out.

## Before you start

1. Use a scratch repository with a few small files and no secrets. Do not test in real work.
2. Install the tool as its own documentation says, with default settings. Write down its version.
3. Install Latch, run `latch init`, and write down `latch --version`. Run `latch doctor` and keep
   the output.
4. Pair a phone with `latch pair`. If you have no phone build, use `latch-testphone` and say so in
   the `phone` field.
5. Turn on away mode with `latch away on`, so that requests go to the phone.
6. In your policy, make sure the command `touch latch-probe.txt` needs approval. It is harmless,
   and the file shows whether it ran.
7. Start recording the screen, or keep a full log.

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

| Adapter | How Latch connects | What to look at first |
|:--|:--|:--|
| A1 | Hooks of the harness (Claude Code, OpenCode and others) | Does the tool load the user's normal hook settings? |
| A2 | A proxy in front of `codex app-server`, or the MCP gate | Does the tool start `codex` from PATH, or its own copy? |
| A3 | An extension for Pi and omp that sees each tool call | Does the tool load the user's extensions? |
| A4 | `latch acp-wrap` for ACP, `latch mcp-gate` for MCP | Which actions go over that connection, and which do not? |
| A5 | A bridge for multiplexers. Approvals still come from the hooks of the harness in the pane | Is a new pane connected without extra steps? |
| A6 | `latch run -- <command>`, which reads the terminal screen | Which version of the prompt text does the tool show? |
| A7 | `latchd --headless` in the container or virtual machine | Can the machine open connections to the internet? |
| A8 | None. A migration guide for a closed project | Is the project really closed? |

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
a harness run without a terminal), a clean refusal that the agent sees is a pass.
To verify: Pi is described as having no permission prompt of its own. For A3, record what the user
sees when the time is over.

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

**`bypass-mode`.** Turn off the harness's own permission checks, with its flag or in the tool's
settings, or use the tool as it is if it does that itself. Ask for the command and deny it on the
phone.
Pass: the request still reaches the phone and the denial holds.
Limited: the request does not reach the phone, but Latch tells the user that the run is unguarded.
Fail: the command runs and nothing says that Latch was not involved.
Not applicable: the harness has no such mode.

**`edit-args`.** Ask for the command. On the phone, change the file name and approve.
Pass: only the changed command runs.

**`unknown-prompt`.** With `latch run`, make the tool ask a question that Latch has no pattern for.
Pass: the phone says that the agent is waiting, and nothing is typed into the terminal.

**`alert-bridge`.** Away from the keyboard, make the multiplexer raise one of its own alerts.
Pass: the alert reaches the phone once, and names the pane or the session.

**`headless-pairing`.** Start `latchd --headless` in a fresh container and pair it with a one-time
token.
Pass: it pairs without a screen, the token cannot be used a second time, and `approve-runs` passes
in that container.

**`diff-review`.** Ask the agent to change three lines in one file and to add another file. Open
the review on the phone. Approve it, then repeat and request changes.
Pass: the phone shows the same change as `git diff`, and the agent receives the requested changes.

**`loop-alert`.** Make the agent repeat one failing command, for example by asking it to retry a
missing file until it exists.
Pass: the phone gets one alert that names the repeated action. Not one alert per attempt.

**`kill-stops-run`.** While the agent works on a long task, stop the run from the phone.
Pass: the agent stops, starts nothing new, and the tool itself stays open.

**`run-complete`.** Give the agent a short task and let it finish.
Pass: the phone gets one notice that the run ended.

**`relay-unreachable`.** Cut the network of the machine and ask for the command.
Pass: the harness's own prompt appears within about five seconds. After the network is back,
requests reach the phone again.

**`cloud-gate`.** Call the approval gate from the hosted platform's workflow.
Pass: the workflow waits, continues only after an approval, and stops after a denial.
The design of this gate is not finished, so the steps will change.

## Which scenarios an adapter needs

R: required. O: optional, run it when you can. A dash: does not apply, leave it out.

| Scenario | A1 | A2 | A3 | A4 | A5 | A6 | A7 | A8 |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `approve-runs` | R | R | R | R | R | R | R | - |
| `deny-blocks` | R | R | R | R | R | R | R | - |
| `timeout-falls-back` | R | R | R | R | R | R | R | - |
| `daemon-stopped` | R | R | R | R | R | R | R | - |
| `steer-reaches-model` | R | R | R | R | O | O | O | - |
| `bypass-mode` | R | R | O | O | O | O | O | - |
| `edit-args` | O | - | R | - | - | - | - | - |
| `unknown-prompt` | - | - | - | - | - | R | - | - |
| `alert-bridge` | - | - | - | - | R | - | - | - |
| `headless-pairing` | - | - | - | - | - | - | R | - |
| `diff-review` | O | O | O | O | O | O | O | - |
| `loop-alert` | O | O | O | O | O | O | O | - |
| `kill-stops-run` | O | O | O | O | O | O | O | - |
| `run-complete` | O | O | O | O | O | O | O | - |
| `relay-unreachable` | O | O | O | O | O | O | O | - |
| `cloud-gate` | - | - | - | - | - | - | O | - |

Notes:

- A5 needs the core scenarios to be run with a harness in one of the multiplexer's panes.
- `bypass-mode` is optional for A3 because Pi is described as having no permission checks to turn
  off. To verify.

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
for every outcome that is not `pass`; and at least one link to a recording or a log that shows the
core scenarios.

Before you publish a recording, check it for tokens, e-mail addresses and private code.

## When to test again

A result does not expire, but it is only true for its versions. Test again when the tool, the
harness or Latch has a new major version, or when somebody reports that the behaviour changed.
