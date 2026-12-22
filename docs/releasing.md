# Making a release

For maintainers. Users read [install.md](install.md).

**What has been exercised.** The workflow `.github/workflows/release.yml` has
**never run**. [What was checked](#what-was-checked) says what was tested on a
Linux machine instead. Do a dry run, then a release candidate, before the first
real release.

## Versions

**One version for the workspace.** Every crate, the bindings and the npm package
have the version in `[workspace.package]` of the root `Cargo.toml`. `latch` and
`latchd` are always released together. The tag is `v` and that version.

**The protocol has its own versions,** in the code: `PROTOCOL_VERSION`,
`SCHEMA_VERSION` and `LOCAL_PROTOCOL_VERSION`. A release does not change them,
and a new protocol does not follow from a new release. The other direction
holds: a change of a protocol version needs a new workspace version.

How the version moves:

| Change | While `0.x` | From `1.0` |
|:--|:--|:--|
| Fixes only | `0.1.0` to `0.1.1` | `1.2.0` to `1.2.1` |
| New command, option or setting | `0.1.1` to `0.2.0` | `1.2.1` to `1.3.0` |
| Something users, hooks or the bindings rely on changes or goes away; any change to the binding surface while `0.x` | `0.1.1` to `0.2.0` | `1.3.0` to `2.0.0` |
| A candidate for `0.2.0` | `0.2.0-rc.1`, `0.2.0-rc.2` | the same |

A version with a hyphen becomes a pre-release on GitHub. The install script
installs one only when asked for it by name.

## Checklist

1. **`main` is green.** CI passed on the commit you release. The release workflow
   does not run the test suite.
2. **Change the version:**

   ```sh
   packaging/bump-version.sh 0.2.0
   ```

   It changes the workspace version, the versions the crates ask of each other,
   the npm skeleton and the lock file. It leaves other dependencies alone, stops
   without a change when it finds a version it did not expect, and commits
   nothing.
3. **Write the changelog** when there is one. There is no `CHANGELOG.md` yet; the
   draft's notes are the commit subjects since the previous tag, for you to edit.
4. Commit, open a pull request, merge it.
5. **Dry run** on `main`; see [below](#dry-run).
6. **Tag the merged commit** and push the tag:

   ```sh
   git switch main && git pull
   git tag -a v0.2.0 -m "Latch 0.2.0"      # -s signs it, if you have a key
   git push origin v0.2.0
   ```

7. **Wait for the workflow.** It ends with a draft release.
8. **Check the draft.** Edit the notes. Then test the files as a user gets them.
   A draft's files cannot be downloaded without signing in, so take them with
   `gh`:

   ```sh
   gh release download v0.2.0 --dir site/download/v0.2.0
   LATCH_BASE_URL=file://$PWD/site sh site/download/v0.2.0/install.sh \
       --version 0.2.0 --prefix /tmp/latch-try
   ```

   Do this on each system you have. With `gh` installed it checks the provenance
   too.
9. **Publish the draft** on GitHub. This is the moment the version becomes public
   and `releases/latest` changes. Only a person does this.
10. Afterwards: run the one-line install from `docs/install.md`. For a Homebrew
    tap or npm, see [below](#homebrew-and-npm). Tell the phone apps' maintainers
    the tag; they pin it.

## Dry run

*Actions, Release, Run workflow*, or:

```sh
gh workflow run release.yml --ref main                  # dry_run is on by default
```

(GitHub offers this only once the workflow is on the default branch.) A dry run
builds everything, packs it, writes the checksums, and installs the Linux build
with the real install script. The files are in the run's artifact `release`. It
does **not** sign with certificates, make provenance, sign the checksums, or
create a release: provenance and Sigstore signatures go into public logs for good.

The way to rehearse those steps is a release candidate: set the version to
`0.2.0-rc.1`, tag it, look at the draft, and delete the draft and the tag if you
do not want to publish it.

Switching `dry_run` off works only on a tag that matches the version. It replaces
an existing draft and refuses when the release is published.

## What the workflow does

| Job | Runs on | Does | Extra permission |
|:--|:--|:--|:--|
| `plan` | Linux | Decides dry run or release; checks tag against version and the lock file; looks which certificates exist; writes the notes; sets the repository in the install scripts | none |
| `build` | six runners | `packaging/build-release.sh`: builds, starts every program with `--version`, packs | none |
| `bindings` | Linux, macOS | `packaging/build-bindings.sh`: Kotlin and Swift sources, Android and iOS libraries. On the Mac it also compiles the Swift and runs its smoke test | none |
| `sign-macos`, `sign-windows` | macOS, Windows | Only with certificates | none |
| `assemble` | Linux | `packaging/assemble.sh`: checks that no file is missing or extra, writes `SHA256SUMS`; installs from the result | none |
| `sign` | Linux | Provenance for every file, a Sigstore signature of `SHA256SUMS`; verifies both | `id-token: write`, `attestations: write` |
| `release` | Linux | Creates the draft | `contents: write` |

If any part fails there is no draft: a release has all of its files or does not
exist. That includes the bindings, because the phone apps pin the same tag.

The two jobs that can write anything run no code from this repository or its
dependencies. The jobs that do run such code have no secret and a read-only
token.

### Files

| Name | Holds |
|:--|:--|
| `latch-v<version>-<target>.tar.gz` (`.zip` for Windows) | `latch`, `latchd`, `LICENSE`, `README.md` |
| `latch-dev-tools-v<version>-<target>.tar.gz` (`.zip`) | `latch-testphone`, `latch-dev-relay`, `latch-conformance` |
| `latch-bindings-android-v<version>.tar.gz` | Kotlin source, `jniLibs/` with a shared library per ABI, static libraries |
| `latch-bindings-ios-v<version>.tar.gz` | Swift source, `LatchCryptoFFI.xcframework`, the header, static libraries |
| `install.sh`, `install.ps1` | The install scripts, set to the repository that made the release |
| `SHA256SUMS` | Checksums of all of the above |
| `provenance.sigstore.json` | Signed build provenance for all of the above |
| `SHA256SUMS.sigstore.json` | Sigstore signature of `SHA256SUMS` |

Every archive holds one directory with the archive's name. **These names are an
interface:** the install scripts, the npm package, the formula and other people's
scripts are built on them.

### Native builds, and cross-compilation only for phones

`rustls` uses `aws-lc-rs`, which compiles C and assembly for the target. Cross-
compiling it needs a C cross-compiler and system headers for each target, and the
result cannot be started where it was built. GitHub has a runner for every
workstation target, so each is built on its own kind of machine.

| Target | Runner | Why |
|:--|:--|:--|
| `x86_64-unknown-linux-gnu` | `ubuntu-22.04` | The program needs at most the glibc it is built with: 2.35. The build fails if it needs more |
| `aarch64-unknown-linux-gnu` | `ubuntu-22.04-arm` | The same |
| `x86_64-unknown-linux-musl` | `ubuntu-24.04` | `musl-gcc` compiles the C part. Static, for older systems and Alpine |
| `aarch64-apple-darwin` | `macos-15` | |
| `x86_64-apple-darwin` | `macos-15-intel` | A real Intel machine, so the result is started. When GitHub removes it, cross-compile on `macos-15`: Apple's compiler handles both |
| `x86_64-pc-windows-msvc` | `windows-2025` | The C runtime is linked in |
| iOS, Android | `macos-15`, `ubuntu-24.04` | There is no such runner. The binding has no C code; the NDK links the Android libraries |

When `ubuntu-22.04` goes away, move to the next oldest, and change the glibc
version in `packaging/build-release.sh`, `install/install.sh`,
`packaging/npm/lib/install.js` and `docs/install.md`.

There is no `aarch64-unknown-linux-musl` build. It should need only one more line
in the matrix, on an arm64 runner, and the install scripts would have to learn
it.

### Settings in the repository

- **Attestations need a public repository** (or GitHub Enterprise Cloud). In a
  private one the `sign` job fails.
- Protect tags that match `v*` with a ruleset, so that only maintainers can start
  a release.
- Turn on immutable releases, so that files of a published release cannot be
  replaced.

If the repository moves to another owner, new releases carry the new name by
themselves. The name is also written in `install/install.sh` and
`install/install.ps1` (used when run from a checkout), `docs/install.md`, and the
root `Cargo.toml`. Releases from before the move keep provenance for the old
name: check them with `LATCH_REPOSITORY=<old owner>/<name>`.

### Certificates

A release needs none of these secrets. Without them:

- **macOS:** the programs have only the ad-hoc signature the linker gives them.
  macOS blocks them when they come through a browser; see `docs/install.md`.
- **Windows:** the programs are not signed, and Windows warns about them.

The provenance and the Sigstore signature do not depend on certificates.

| Secret | Value |
|:--|:--|
| `APPLE_CERTIFICATE_P12` | Base64 of the Developer ID Application certificate with its key. **Its presence switches macOS signing on**, and then the other five must be there |
| `APPLE_CERTIFICATE_PASSWORD` | Password of that file |
| `APPLE_SIGNING_IDENTITY` | `Developer ID Application: <name> (<team>)` |
| `APPLE_API_KEY_P8` | Base64 of an App Store Connect API key, for notarisation |
| `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID` | Its identifiers |
| `WINDOWS_CERTIFICATE_PFX` | Base64 of a code signing certificate with its key. **Its presence switches Windows signing on** |
| `WINDOWS_CERTIFICATE_PASSWORD` | Password of that file |

To verify: `packaging/sign-macos.sh` and `packaging/sign-windows.ps1` have never
run. New Windows certificates usually keep their key in hardware or a cloud
service and have no `.pfx` file; then `sign-windows.ps1` needs that vendor's
command.

### Pinned versions

- **Actions** are pinned by commit. To update one, look up the commit of its new
  release and change both the commit and the comment:
  `git ls-remote --tags https://github.com/actions/checkout 'v*'`. A line ending
  in `^{}` is the commit of an annotated tag; use that one.
- **Rust** is `RUST_TOOLCHAIN` in the workflow. CI uses the current stable
  compiler, so raise this when CI has moved on.
- **cargo-ndk** is pinned in the `bindings` job.

## Taking a release back

Do not replace files of a published release or move its tag. People may have it,
and its checksum and provenance would no longer fit. Publish a fixed version.

**A serious fault in the latest version:**

1. Edit the release on GitHub and tick *Set as a pre-release*, or mark the
   previous one as latest. `releases/latest`, and so the install script, then
   gives the previous version.
2. Put a line at the top of its notes: what is wrong, and which version to use.
3. Release the fix as a new version. People who have the bad one get the fix by
   running the install script again. The script goes back to an older version only
   with `--allow-downgrade`.
4. For a security fault, publish an advisory in the repository's Security tab.

**Something that must not be downloadable** (a leaked secret, wrong files):
delete the release. Keep the tag, and do not use the version again. Provenance
and Sigstore entries stay in public logs. Treat a leaked secret as leaked, and
change it.

**Registries,** if they are used by then: `npm deprecate <name>@<version>
"<reason>"`; for Homebrew, put the previous version back in the tap. Crates are
not published; if they ever are, `cargo yank` stops new uses of a version without
deleting it.

## Homebrew and npm

Neither is set up, and the workflow publishes to neither. From a published
release:

```sh
gh release download v0.2.0 --pattern 'SHA256SUMS*'
# Check SHA256SUMS with cosign, as docs/install.md says. Then:
packaging/render.py --repository Jccorzo/latch --sums SHA256SUMS --out out
```

- `out/latch.rb` is the formula. To verify, because no Homebrew was available:
  run `brew audit --strict` and `brew install` on it before the first use, and
  look whether another formula is already named `latch`.
- `out/npm/` is the package, with the checksums of this release inside it. It
  cannot be published as it is: it has a placeholder name and `"private": true`.
  Choose a name first. npm's trusted publishing works with the workflow's
  identity token and needs no stored npm token.

## Testing

```sh
install/test.sh          # install.sh, in dash, bash and BusyBox if installed
pwsh install/test.ps1    # install.ps1, with made-up programs, on Linux
packaging/test.sh        # version bump, notes, archives, checksums, formula, npm
```

They use made-up releases. With a real build:

```sh
packaging/build-release.sh --target x86_64-unknown-linux-musl --out site/download/v0.0.1
(cd site/download/v0.0.1 && sha256sum latch-* > SHA256SUMS)
LATCH_BASE_URL=file://$PWD/site install/install.sh --version 0.0.1 \
    --prefix /tmp/latch-try --checksum-only
```

On a system newer than Ubuntu 22.04 a `-gnu` build needs a newer glibc than
releases promise, and the script refuses it. `ALLOW_NEWER_GLIBC=1` lets it pass
for a local test.

## What was checked

On Linux, x86-64 (Ubuntu 24.04), with the pinned Rust 1.100.1:

- `packaging/build-release.sh` for `x86_64-unknown-linux-gnu` and
  `x86_64-unknown-linux-musl`: every program starts and prints its version, and
  the musl programs need no shared library. The `-gnu` build was refused, as it
  should be, because that machine has glibc 2.39; it was then built with
  `ALLOW_NEWER_GLIBC=1`. **That a build on Ubuntu 22.04 stays within glibc 2.35
  has not been seen.**
- `install.sh` through a local web server: with the real musl and glibc builds,
  and with made-up releases in `dash`, `bash` and BusyBox `sh` for a wrong
  checksum, a missing file, a broken-off download, a program that does not start,
  unsupported systems, upgrades and downgrades.
- `cosign verify-blob` 3.1.7, with the options the install script uses, on a
  file from cosign's own release: it accepts the right identity and refuses
  another. Sigstore's root was given as a file, because its server could not be
  reached.
- `install.ps1`: its logic, with PowerShell 7.7 on Linux and made-up programs.
- All programs compile for `x86_64-pc-windows-gnu`, which is not the target of a
  release. They were not started.
- The version bump, the release notes, the archives, the checksums file, the
  formula (Ruby syntax only) and the npm package (Node 22).
- The generators for the Swift and Kotlin sources, and the static libraries for
  `aarch64-apple-ios` and `aarch64-linux-android`.
- `latch init`, then the removal of the hooks with the command in
  `docs/install.md`: the settings are again what they were.
- The workflow file: `actionlint` 1.7.12 with `shellcheck` 0.12.0, no findings.

Not run:

- The workflow, on any runner, and so every step that needs one: the arm64,
  macOS and Windows builds, provenance, the Sigstore signature, the draft
  release.
- `gh attestation verify` on a real Latch file. There is none yet.
- The iOS half of `packaging/build-bindings.sh` (`lipo`, `xcodebuild`, the Swift
  check) and the Android half (`cargo ndk`, the page size check).
- `packaging/sign-macos.sh` and `packaging/sign-windows.ps1`.
- `install.ps1` on Windows, and `install.sh` on macOS, arm64 or Alpine.
- Homebrew, a real npm installation, systemd and launchd.
