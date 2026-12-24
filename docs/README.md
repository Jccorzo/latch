# Latch documentation

Latch is in early development. There are only alpha releases, and nobody outside
the project has reviewed its security. These documents describe the code in this
repository as it is. Where something is not built or not verified, they say so.

## For users

| Document | What it answers |
|:--|:--|
| [install.md](install.md) | How to install a release, verify a download and remove Latch completely |
| [getting-started.md](getting-started.md) | How to build Latch and approve a first request, with the relay and test phone in this repository |
| [how-it-works.md](how-it-works.md) | What happens to one tool call, who can see what, and what happens when a part fails |
| [configuration.md](configuration.md) | Every key of `daemon.toml`, `config.toml` and `.latch.toml` |
| [commands.md](commands.md) | Every command and flag of the programs |
| [adapters.md](adapters.md) | Which coding agents Latch connects to, what each adapter can do, and what was really run |
| [migration/](migration/README.md) | Moving to Latch from another way of approving actions |
| [troubleshooting.md](troubleshooting.md) | What a message means and what to do |
| [faq.md](faq.md) | Short answers |
| [embed.md](embed.md) | How another tool integrates Latch itself |
| [releasing.md](releasing.md) | For maintainers: how a release is made, and what has and has not been exercised |

## For security reviewers

| Document | What it answers |
|:--|:--|
| [threat-model.md](threat-model.md) | What each kind of attacker can and cannot do today, and every known weakness |
| [privacy.md](privacy.md) | What leaves the workstation, what the relay can observe, what is stored and logged |
| [protocol/](protocol/README.md) | The protocol specification, with schemas and test vectors |
| [protocol/open-items.md](protocol/open-items.md) | What the protocol leaves open, and the author's own review notes |
| [../SECURITY.md](../SECURITY.md) | How to report a vulnerability |

## For developers

| Document | What it answers |
|:--|:--|
| [bindings.md](bindings.md) | Swift and Kotlin bindings of the protocol |
| [protocol/06-local.md](protocol/06-local.md) | The local socket protocol, for adapters and embedding applications |
| [Claude Code adapter](../crates/latch-adapters/docs/claude-code.md) | What is known about Claude Code's hooks, and what is still to verify |
| [Codex adapter](../crates/latch-adapters/docs/codex.md) | The same for Codex |
| [Other adapters](adapters.md) | One document for each adapter is linked there |
| [Compatibility lab](../compat/README.md) | How a tool is tested, and how to add a result. 0 of 620 are tested |

## Checking the links

```sh
python3 docs/check-links.py
```

It checks every relative link and heading anchor in `docs/` and in the root
`README.md`. It does not open links to other sites.
