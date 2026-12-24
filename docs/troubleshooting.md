# Troubleshooting

Start with `latch doctor`. Then look at the two logs.

- [latch doctor](#latch-doctor)
- [The logs](#the-logs)
- [The daemon does not start](#the-daemon-does-not-start)
- [Messages of latch](#messages-of-latch)
- [Pairing fails](#pairing-fails)
- [The hook does nothing](#the-hook-does-nothing)
- [Requests do not reach the phone](#requests-do-not-reach-the-phone)
- [Everything is asked](#everything-is-asked)
- [Actions are denied without a question](#actions-are-denied-without-a-question)
- [An answer from the phone is not accepted](#an-answer-from-the-phone-is-not-accepted)
- [Starting over](#starting-over)

## latch doctor

Each line starts with `ok`, `note` or `FAIL`. The command exits with 1 if
anything fails.

| Check | Message | What to do |
|:--|:--|:--|
| `directory` | `does not exist yet` | Start `latchd`; it creates it |
| | `is open to other users (mode ...)` | `chmod 700` on it |
| | `belongs to another user` | Use a directory of your own. `latchd` was perhaps started with `sudo` |
| `record` | `is not a directory`, `is not a regular file`, `cannot be written` | Move away what stands in the place of `decisions/` or `decisions.jsonl`, or free space on the disk. Until then `latchd` lets nothing through |
| | `is open to other users (mode ...)` | `chmod 700` on the directory, `chmod 600` on the file |
| `settings` | a message about `daemon.toml`, and `latchd does not start with this file` | Fix `daemon.toml`. `latch doctor` asks `latchd --check-config`, which reads the file and starts nothing |
| | `was not checked` | `latchd` is not next to `latch` or on `PATH`, or is too old to have `--check-config` |
| `config` | file, line and column | Fix `config.toml`. Until then everything is asked, except what a deny rule that can still be read denies |
| | `note`: a setting and `has no effect` | The setting is accepted and does nothing in this release. Nothing is broken, but a guard you set is not there. See [configuration.md](configuration.md) |
| | `note`: `approval_timeout_min = ...` `has no effect here` | The hooks stop waiting after just under 10 minutes, so a longer limit never ends a request. Set 9 or less for `default_timeout_action` to count |
| `repository` | file, line and column | Shown when you run the command inside a repository that has a `.latch.toml`. Fix the file. Until then every action in that repository is asked about, except what a deny rule of yours denies |
| | `note`: `... is ignored` | A repository can only tighten your policy. This setting would loosen it and is not applied |
| `socket` | `the daemon's socket ...` | Restart `latchd` |
| `daemon` | `the daemon is not running` | Start it with `latchd` |
| `protocol` | `latch and latchd do not match` | Build both from the same version and restart `latchd` |
| `relay` | `not connected to ...` | Check the address and the network. See [below](#requests-do-not-reach-the-phone) |
| | `no relay is set` | Set `relay` in `daemon.toml`, or start `latchd --relay URL`. Without a relay nothing reaches a phone |
| | `refused this workstation's login` | The network is fine. `relay.disconnected` in `logs/latchd.log` has the reason |
| | `note`: `still connecting` | The daemon has just started. Run `latch doctor` again |
| `phones` | `none paired` | `latch pair` |
| | `cannot use its pairing any more` | That phone lost its keys, and requests do not reach it. Pair it again with `latch pair` |
| `claude` | `was not found on this computer` | Latch looks for `claude` on `PATH` and for its settings directory |
| | `has no Latch hooks`, `no hook for ...` | `latch init` |
| | `the hooks run ..., which does not exist` | `latch` was moved. Run `latch init` again |
| | `disableAllHooks` | Remove that setting from Claude Code's settings |
| | `note`: `phones can't show whether its agents work` | Requests work. Only the state of the agents is missing, in `latch status` and on a phone's lock screen. Run `latch init` for hooks that are missing, or update Claude Code to 2.1.335 or later and run it then |
| `codex` | `note`: `has no Latch hooks` | Shown only when Codex is found. `latch init` does not set Codex up: see [adapters.md](adapters.md#codex) |
| | `no hook for ...`, `which does not exist`, `loads no hook` | Fix `~/.codex/hooks.json` as [adapters.md](adapters.md#codex) shows |

What it cannot see: whether you approved Latch's hooks inside Codex, the
`.latch.toml` of a repository other than the one you run it in, and a hook
that Claude Code was started without.

## The logs

| File | Written by |
|:--|:--|
| `~/.latch/logs/latchd.log` | the daemon, one JSON object per line |
| `~/.latch/logs/hooks.log` | the hooks, one line of text per event |

If you use `LATCH_HOME`, they are in that directory. `latchd --foreground`
also shows the daemon's log in the terminal. For more detail, set
`log_level = "debug"` in `daemon.toml` and restart.

Useful events in `latchd.log`:

| Event | Meaning |
|:--|:--|
| `relay.connected`, `relay.disconnected` | The connection. `reason` says why it ended |
| `gate.policy` | The policy decided |
| `gate.sent` | A request went to the phone |
| `gate.not_sent` | A person had to decide and the phone was not asked. `why` says the reason |
| `event.ended` | How a request ended, and who decided |
| `decision.refused` | An answer from the phone was not accepted. `why` says the reason |
| `notice.dropped` | A notice, such as the end of a run, was not sent. `why` says the reason |
| `session.broken` | A phone said that it cannot use its pairing any more |
| `gate.unreadable` | A call was too large to read, or could not be parsed, and was denied. `why` says which |
| `socket.request_too_large` | A request that asks for no decision was too large and got an error |
| `policy.config` | A policy file could not be used, or settings of a repository were ignored |
| `policy.setting_without_effect` | A setting in a policy file is accepted and does nothing. `note` names the file, the line and the setting. Written when the daemon starts and when the setting appears in a file |
| `policy.unreachable_timeout` | `approval_timeout_min` is longer than a harness's hook waits, so it never ends a request |
| `record.failed` | A line of the decision record could not be written. While this lasts, nothing is let through |

## The daemon does not start

| Message | What to do |
|:--|:--|
| `a latchd is already running for ...` | Nothing: it runs |
| `another latchd is already running with the home directory ...` | Another process holds the lock. Stop it, or use another `--home` |
| `the background process stopped at once (...); see ...` | Read that log, or run `latchd --foreground` |
| `the background process does not answer; see ...` | The same |
| A path and a line of `daemon.toml` | Fix the file. An unknown key is an error |
| `the relay URL ... cannot be used` | Use `https://`, without a path. `http://` works only for this machine |
| `it belongs to another user` | See `directory` above |
| `it is not a valid identity file` | `identity.json` is damaged. The daemon does not replace it by itself. Restore it, or [start over](#starting-over) |

## Messages of latch

| Message | What it means |
|:--|:--|
| `the daemon did not answer within N seconds` | Try again. If it stays, restart `latchd` |
| `the daemon closed the connection without an answer` | `latchd` stopped meanwhile |
| `nothing is waiting for a decision` | The request was answered or ran out |
| `N events are waiting; say which one` | Give the identifier from the list |
| `no supported agent harness was found` | `latch init` did not find Claude Code |
| `there was no answer to the question; nothing was changed` | `latch init` needs a terminal, or `--yes` |
| `this program is named ...` | The binary must be called `latch`. That is how Latch recognises its own hooks |
| `not valid JSON` | Claude Code's settings file is broken. Latch does not touch it |
| `` the `latch` command does not run on this platform yet `` | `latch` does not run on Windows. Use WSL |
| `` `auto` has no end, so --for has no meaning with it `` | Use `--for` with `on` or `off` |
| `` `latch X` is not built yet `` | See [commands.md](commands.md#not-built-yet) |

## Pairing fails

| Message | What to do |
|:--|:--|
| `no relay is configured` | Set `relay` in `daemon.toml`, or start `latchd --relay URL` |
| `the relay cannot be reached` | Check `latch status` |
| `the relay did not open a pairing slot in time` | Try again |
| `no phone answered before the pairing link expired` | The link lasts a few minutes. Run `latch pair` again |
| `the code is not the expected one; no device was paired` | Somebody else may have used the link. Run `latch pair` again, and do not show the code to others |
| `a device with this identifier is already paired` | The phone used an old key again. A phone must make a new one for every pairing |
| `the relay and the phone disagree about the device` | The relay reported something else than the phone. Do not use this relay until you know why |
| `too many devices are paired; revoke one first` | `latch devices revoke` |
| `too many pairing attempts are open` | Wait for one to expire |

The link must be in quotes on a command line, because it contains `&`. The
attempt ends when `latch pair` ends, so leave it open.

The code appears only after a phone has answered, never together with the link. If
the two codes differ, answer no.

**Pairing the same phone again.** If the phone says which device it was before,
`latch pair` tells you that the new pairing replaces it, and removes the old entry
when you confirm. If it does not say, both entries stay: remove the old one with
`latch devices revoke`.

**A phone marked `BROKEN since` a date** told the workstation that it can no longer
use the keys of this pairing. Pair it again.

## The hook does nothing

Claude Code behaves as if Latch were not installed. Look at `hooks.log`.

**There is a line with `no decision`.** The hook ran and got no answer:

| The line says | What to do |
|:--|:--|
| `latchd is not reachable at ...` | Start `latchd`. If the path is not the one you expect, Claude Code was started without your `LATCH_HOME` |
| `latchd did not answer before the hook's deadline` | The daemon hangs. Normally it answers before this deadline, also when nobody decided. Restart it |
| something else | The text names the problem |

**There is a line with `ask`.** The daemon answered that it has no decision.
Look for `gate.not_sent` in `latchd.log`.

**There is no line at all.** The hook did not run:

- Run `latch doctor`.
- Start Claude Code again. Sessions that already run may not have read the
  change.
- According to its documentation, Claude Code runs no hooks with `--bare`, nor
  before you trust a new folder, and managed settings can forbid them. To
  verify.
- For Codex, the hook must be added by hand and approved inside Codex. See
  [adapters.md](adapters.md#codex).

To try the hook without an agent, use the command in
[getting-started.md](getting-started.md#6-send-a-request-without-an-agent).

**In bypass mode this state is not harmless**: actions run and nobody is asked.
See [threat-model.md](threat-model.md#what-failing-open-means).

## Requests do not reach the phone

`gate.not_sent` in `latchd.log` has the reason in `why`:

| `why` | What to do |
|:--|:--|
| `sending to the phone is switched off` | `latch away auto` or `latch away on` |
| `you are at the workstation` | `presence` is not `"away"`. Use `latch away on` |
| `no phone is paired` | `latch pair` |
| `no relay is set, so no phone can be asked` | Set `relay` in `daemon.toml`, or start `latchd --relay URL` |
| `the relay cannot be reached` | See below |
| `the relay does not know the paired phone` | The relay lost the pairing. The reference relay forgets everything when it stops. Revoke the phone and pair again |
| `the relay has not answered an earlier request` | The relay is connected and slow or stuck |
| `the push quota is used up` | The relay refuses more for now. `latch status` shows the quota |
| `the request is too large to send` | Decide at the workstation |
| `too many requests are waiting` | Answer some of them first |
| `the action could not be checked for secrets, so it was not sent` | The scrubber refused the text. Decide at the workstation |

For a relay that cannot be reached, look for `relay.disconnected`. `reason`
says what failed: connecting, TLS, the WebSocket, or the login. For a private
certificate set `relay_ca_file`. The daemon does not use an HTTP proxy, so a
network that requires one blocks it.

If the log has `gate.policy` with `allow`, the policy allowed the action and
nobody was meant to be asked. See
[configuration.md](configuration.md#ask-about-more).

## Everything is asked

A policy file cannot be read. `latch status` has a line `Config` with the file and
the place of the mistake, and `latchd.log` has `policy.config` with
`locked_down: true`. `latch doctor` finds a mistake in `config.toml`, but not in
`.latch.toml` at the root of the repository.

Deny rules still deny: all of yours when `.latch.toml` is broken, and those that
can still be read when `config.toml` is. Allow rules and temporary permissions do
not count until the file is fixed.

`ignored_repository_settings` in the same line is a count of settings in
`.latch.toml` that would have loosened your policy. That is not an error.

## Actions are denied without a question

The agent sees the reason:

| Text | Meaning |
|:--|:--|
| `Blocked by the user's Latch policy: blocked by the deny rule ...` | A deny rule, yours or the repository's |
| `... blocked by a built-in rule: this touches Latch itself ...` | The agent wanted to read or change Latch's files, run a command such as `latch approve`, stop `latchd`, or write the hook files. No setting allows it. Do it yourself in a terminal |
| `The user stopped this run from their phone.` | "Stop" was the answer to a loop notice |
| `this action needs approval, and Latch could not get an answer: ...` | Bypass mode, and the phone could not be asked or did not answer. The end of the text says why |
| `the user did not answer in time` | `approval_timeout_min` passed, with `default_timeout_action = "deny"` |

## An answer from the phone is not accepted

`decision.refused` in `latchd.log` says why. The usual causes:

- High and critical risk needs a biometric confirmation, and every answer needs at
  least an unlocked phone. The test phone needs `--presence biometric` for the
  first.
- A temporary permission was not one that the workstation suggested.
- The request was answered already, or has expired.
- The workstation's clock is wrong. It decides about the expiry. A clock that
  is more than five minutes off can also make a relay refuse the phone.

If the phone cannot open requests any more, pair it again.

## Starting over

This removes the workstation's identity, every pairing, your policy and the
logs. Keep a copy of `config.toml` if you want it.

1. Stop `latchd`: find it with `pgrep -a latchd` and send it a normal `kill`.
2. Delete the Latch home directory.
3. Start `latchd` and pair again.
