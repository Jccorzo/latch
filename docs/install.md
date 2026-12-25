# Install Latch

**Status.** There are only alpha releases, for trying Latch out. GitHub calls
none of them "latest", so **the version has to be named**, and the short
commands under [With the install script](#with-the-install-script) work only
from the first full release on. Today it is:

```sh
curl -fsSLO https://github.com/Jccorzo/latch/releases/download/v0.1.0-alpha.2/install.sh
less install.sh
sh install.sh --version 0.1.0-alpha.2
```

The other end is the development relay and the test phone, from the archive
`latch-dev-tools-...` of the same release; [getting-started.md](getting-started.md)
says how they work together. Latch is in early development and its cryptography
has had no external review.

| System | State |
|:--|:--|
| Linux, x86-64 | Developed and tested here |
| Linux, arm64 | Built by the release workflow; not tried by a person |
| macOS 11 or newer, Apple silicon and Intel | Built by the release workflow. Pairing and answering requests were tried on one Mac with Apple silicon, without a real coding agent |
| Windows | Not supported: `latch` refuses to run, and the daemon's code for Windows has not been tried by a person. Use WSL, which counts as Linux |

There are two programs. `latch` is the command you use, and the one your coding
agent's hooks call. `latchd` is the daemon that holds the keys and talks to the
relay. Keep both at the same version.

## With the install script

```sh
curl -fsSLO https://github.com/Jccorzo/latch/releases/latest/download/install.sh
less install.sh
sh install.sh
```

Or in one line, if you do not want to read it first:

```sh
curl -fsSL https://github.com/Jccorzo/latch/releases/latest/download/install.sh | sh
```

The script finds the build for your system, checks it, and puts `latch` and
`latchd` into `~/.latch/bin`. It never uses `sudo`. It prints the line that adds
the directory to your `PATH`; with `--modify-path` it writes that line into your
shell's start-up file.

| Option | Meaning |
|:--|:--|
| `--version 0.1.0` | Install this version. Also `LATCH_VERSION=0.1.0`. Pre-releases are installed only this way |
| `--prefix DIR` | Install into `DIR/bin` |
| `--modify-path` | Add the directory to `PATH` in `.zshrc`, `.bashrc` (`.bash_profile` on macOS), a file of its own for fish, or `.profile` |
| `--allow-downgrade` | Replace a newer version with an older one |
| `--checksum-only` | Skip the signature check |

With a pipe, options go after `-s --`: `... | sh -s -- --modify-path`.

It is safe to run again. If a check fails, or the download breaks off, the
installed version stays as it was. `LATCH_REPOSITORY=owner/name` downloads from
a fork. `LATCH_BASE_URL` is for testing the script and nothing else.

On x86-64 Linux with glibc older than 2.35, or without glibc (Alpine), the
script installs a static build. On arm64 there is no such build: glibc 2.35
(Ubuntu 22.04, Debian 12) or newer is needed.

`install.ps1` in this repository is for Windows, for when Latch supports it.

## By hand

Take three files from the release page: the archive for your system,
`SHA256SUMS`, and `provenance.sigstore.json`.

| System | Archive |
|:--|:--|
| Linux, x86-64 | `latch-v<version>-x86_64-unknown-linux-gnu.tar.gz` |
| Linux, x86-64, old glibc or musl | `latch-v<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux, arm64 | `latch-v<version>-aarch64-unknown-linux-gnu.tar.gz` |
| macOS, Apple silicon | `latch-v<version>-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `latch-v<version>-x86_64-apple-darwin.tar.gz` |

[Verify](#verify-a-download) them, unpack, and put `latch` and `latchd`
together in a directory on your `PATH`. Do not rename `latch`: it recognises
its own hooks by that name.

The archives named `latch-dev-tools-...` hold the test phone, the development
relay and the relay test suite. You need them only to develop against Latch.
`latch-bindings-...` is for the phone apps.

**On macOS**, a release that was made without an Apple certificate is not
notarised; its release notes say so. macOS blocks such a program when it was
downloaded with a browser. Files that `curl` or the install script downloads
are not marked as downloaded, so they start. For an archive from a browser that
you have verified, remove the mark: `xattr -d com.apple.quarantine latch latchd`.

## With Homebrew or npm

Not available. This repository has a Homebrew formula template and an npm
package skeleton in `packaging/`, and neither is published. A package named
Latch in a registry is not this project unless this page says so.

## Build from source

Needs Rust 1.88 or newer and a C compiler (the TLS library contains C and
assembly).

```sh
git clone https://github.com/Jccorzo/latch
cd latch
cargo build --release --locked -p latch-cli -p latch-daemon
mkdir -p ~/.latch/bin
cp target/release/latch target/release/latchd ~/.latch/bin/
```

Programs built like this hold paths of the computer that built them, with the
name of its account. To give them to other people, build as
`.github/workflows/release.yml` does, on a machine whose paths say nothing, or
run this first:
`export CARGO_ENCODED_RUSTFLAGS="$(crates/latch-crypto-ffi/scripts/path-remaps.sh)"`.

## Verify a download

There are two questions, and a checksum answers only the first.

**Is the file complete?** Compare it with `SHA256SUMS`:

```sh
sha256sum --check --ignore-missing SHA256SUMS          # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS      # macOS
```

`SHA256SUMS` comes from the same place as the archive. Someone who could replace
one could replace both.

**Did this project's release workflow build it?** Every file in a release has
signed build provenance, made with the identity GitHub gives the workflow run.
Check it with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify latch-v0.1.0-x86_64-unknown-linux-gnu.tar.gz \
    --bundle provenance.sigstore.json \
    --repo Jccorzo/latch \
    --signer-workflow Jccorzo/latch/.github/workflows/release.yml \
    --source-ref refs/tags/v0.1.0
```

Or check the signature of `SHA256SUMS` with
[cosign](https://github.com/sigstore/cosign) 3, then the checksum as above. This
needs `SHA256SUMS.sigstore.json` from the release:

```sh
cosign verify-blob SHA256SUMS \
    --bundle SHA256SUMS.sigstore.json \
    --certificate-identity https://github.com/Jccorzo/latch/.github/workflows/release.yml@refs/tags/v0.1.0 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The install script does the first of these if `gh` is installed, and otherwise
the second if `cosign` is. When neither is, it says that it checked only the
checksum. When the check fails it installs nothing. Both tools fetch Sigstore's
public keys, so they also fail without network access.

This shows which repository, workflow and tag a file came from. It does not show
that the code is good.

## First steps

```sh
latchd        # starts the daemon in the background
latch init    # shows what it will change in your agent's settings, and asks
latch doctor  # checks the installation
```

Without a relay in `~/.latch/daemon.toml` (`relay = "https://..."`), the daemon
runs but has nowhere to send requests, and pairing does not work.

### Start the daemon at login

There is no command for this yet. Do it by hand with the files from
`packaging/service/`. Stop a daemon you started yourself first: two cannot share
a home directory.

Linux with systemd:

```sh
mkdir -p ~/.config/systemd/user
cp packaging/service/latchd.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now latchd.service
systemctl --user status latchd.service
```

macOS:

```sh
sed "s|@LATCHD@|$HOME/.latch/bin/latchd|" packaging/service/latchd.plist.in \
    > ~/Library/LaunchAgents/latchd.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/latchd.plist
```

To verify: neither file has been run under a real systemd or launchd.

## Upgrade

Run the install script again, then restart the daemon, which keeps running the
old version until then:

```sh
pkill -u "$(id -u)" -x latchd    # ends every latchd of your user
latchd
```

With a service: `systemctl --user restart latchd.service`, or
`launchctl kickstart -k gui/$(id -u)/latchd`.

Hooks keep working, because they name the path of `latch`, which does not
change. If you move `latch`, run `latch init` again.

## What Latch writes, and where

| Path | What | Written by |
|:--|:--|:--|
| `~/.latch/bin/latch`, `latchd` | The programs | The install script |
| `~/.latch/identity.json` | **Secret.** This workstation's identity key | `latchd` |
| `~/.latch/devices/` | **Secret.** One file for each paired phone, with session keys | `latchd` |
| `~/.latch/grants.json`, `state.json` | Temporary allow rules; away mode and revocations not sent yet | `latchd` |
| `~/.latch/card.json` | When the last state for a phone's lock screen was sent | `latchd` |
| `~/.latch/latchd.lock`, `latchd.sock` | Lock and local socket | `latchd` |
| `~/.latch/decisions/` | The decision record: who decided what, without the commands | `latchd` |
| `~/.latch/logs/` | `latchd.log` and older copies, `hooks.log` | `latchd`, `latch hook` |
| `~/.latch/cache/` | The version of Claude Code that was found | `latch hook` |
| `~/.latch/shims/` | Stand-ins for commands, if you use them | `latch-shim install` |
| `~/.latch/daemon.toml`, `config.toml` | Your settings, if you make them | You |
| `~/.claude/settings.json` | Hooks for Claude Code | `latch init`, after asking |
| `~/.claude/settings.json.latch-backup` | The file as it was before Latch first changed it | `latch init` |
| A shell start-up file | One line and a comment | The install script, only with `--modify-path` |
| systemd or launchd files | As above | You |

`LATCH_HOME` replaces `~/.latch` for everything except the programs.
`CLAUDE_CONFIG_DIR` replaces `~/.claude`. A `.latch.toml` in a project is written
by people, not by Latch. The directory `~/.latch` can be read only by you. Do not
copy it to another machine or put it in a backup that others can read.

## Uninstall

In this order. If the program goes away before the hooks do, your agent goes on
calling a program that is not there.

1. **Revoke the phones,** while the daemon still runs: `latch devices`, then
   `latch devices revoke <device>` for each.
2. **Remove the hooks.** There is no command for this yet. In
   `~/.claude/settings.json`, under `hooks`, delete each entry whose `command`
   ends in `latch hook claude`. With [jq](https://jqlang.org), this removes
   Latch's entries and no others:

   ```sh
   cd ~/.claude
   jq '(.hooks // {}) |= (map_values(
           map(.hooks |= map(select((.command // "") | test("latch[\"'\'']? hook claude$") | not)))
           | map(select(.hooks | length > 0)))
         | with_entries(select(.value | length > 0)))' settings.json > settings.without-latch.json
   diff settings.json settings.without-latch.json
   mv settings.without-latch.json settings.json
   ```

   `settings.json.latch-backup` is the file from before Latch. Restore it only
   if you have changed nothing since. Restart agent sessions that are running.
3. **Stop the daemon.** With a service:

   ```sh
   systemctl --user disable --now latchd.service     # Linux
   rm ~/.config/systemd/user/latchd.service
   launchctl bootout gui/$(id -u)/latchd             # macOS
   rm ~/Library/LaunchAgents/latchd.plist
   ```

   Otherwise: `pkill -u "$(id -u)" -x latchd`, which ends every latchd of your
   user.
4. **Delete the files.** `rm -r ~/.latch` deletes the programs, the keys, your
   settings and the logs. Pairing cannot be restored afterwards. If you used
   `--prefix`, delete `latch` and `latchd` there as well.
5. **Remove what is left:** the line after `# Added by the Latch installer.` in
   your shell's start-up file (for fish, `~/.config/fish/conf.d/latch.fish`), and
   `~/.claude/settings.json.latch-backup`.
