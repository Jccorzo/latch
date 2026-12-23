# Questions

**Can I use Latch today?**
You can build it and try it on Linux, with the relay and the test phone in this
repository. There is no release. Do not rely on it.

**Does it work with Claude Code?**
Yes, on Linux, in what was tried: ten checks passed once each with Claude Code
2.1.355 and a real model, in runs without a screen. A phone's answer in an
interactive session was not tried, and neither was macOS. Codex was run with a
scripted stand-in for the model only. See [adapters.md](adapters.md).

**Which tools have been tested?**
By the rules of the [compatibility lab](../compat/README.md), none: 0 of 620.
What was tried outside those rules is in [adapters.md](adapters.md).

**Is there a phone app?**
Not here. The phone apps and the hosted relay are separate and not open source.
The protocol they use is [specified here](protocol/README.md).

**Can I run my own relay?**
Any relay that follows the protocol works, and `latch-conformance` tests one.
The relay in this repository is for development: it keeps everything in memory,
speaks plain HTTP, sends no push messages and lets anyone register.

**Can the relay read my commands or approve something?**
No. It carries ciphertext, and a decision needs the phone's signature. It cannot
invent a request either: the workstation signs each one. It can see when and how much you use Latch, and it can stop delivering. See
[privacy.md](privacy.md#what-the-relay-can-observe).

**Can the phone read my commands?**
Yes. That is its job. What looks like a secret is removed first, but the
scrubber misses some.

**Is it a sandbox?**
No. It asks before a risky tool call. It does not limit what a program does
once it runs.

**Can an agent approve its own request?**
Yes, if it runs a program that talks to the daemon's socket. Plain attempts,
such as running `latch approve`, are caught. See
[threat-model.md](threat-model.md#the-coding-agent-itself).

**What happens when Latch is not running?**
The agent behaves as if Latch were not installed. In bypass mode that means it
runs everything without asking.

**What happens when I do not answer?**
After just under 10 minutes the agent goes on as if Latch had said nothing, which
normally means its own prompt. In bypass mode the
action is denied. See
[how-it-works.md](how-it-works.md#what-happens-when-something-fails).

**Why was I not asked about something?**
The policy found low risk, or a rule or a temporary permission covered it. Low
risk includes running tests. See
[configuration.md](configuration.md#ask-about-more).

**Does it know when I am at the keyboard?**
Not by default: every request goes to the phone. `presence = "system"` in
`daemon.toml` turns idle detection on.

**Can I answer from the terminal?**
Yes: `latch approve` and `latch deny`.

**Can I stop an agent from the phone?**
Not whenever you want. You can deny the request that waits, with a reason, and the
agent goes on. The one exception is a notice that an agent repeats itself or
hangs, when it comes from the terminal wrapper `latch-pty-run`: "stop" is then an
answer, and it takes effect when the program asks its next question. See
[how-it-works.md](how-it-works.md#stopping-a-run).

**Does a fingerprint prove that I approved it?**
No. High and critical risk needs the phone app to say that a biometric check was
made. The workstation takes its word.

**Is there a record of what I approved?**
No lasting one. The daemon's log says how each request ended, without the command.
It is rotated and can lose lines.

**Has anyone reviewed the security?**
Nobody outside the project.

**Does it send telemetry?**
No. [How to check](privacy.md#how-to-check).

**Where are my keys?**
In files in `~/.latch`, readable by your user and not encrypted.

**I lost my phone.**
Run `latch devices revoke <device_id>` on the workstation. `latch devices`
shows the identifiers. Temporary permissions that the phone gave stay until they
end, 15 minutes by default.

**How do I remove it?**
Remove the hooks from the agent's settings, stop `latchd`, delete `~/.latch`.
There is no uninstall command. See
[getting-started.md](getting-started.md#8-clean-up).

**Does it run on Windows or macOS?**
Not on Windows: the daemon has code for it, but the `latch` command refuses to
run, and nobody has tried it. macOS is in the test set-up and has not been tried on real
hardware.
