#!/usr/bin/env bash
# Tests the scripts in this directory that do not need a compiler or a Mac:
# archive.py, assemble.sh, bump-version.sh, release-notes.sh, render.py, and
# the npm package. Works on a copy; the checkout is not changed. Needs git,
# cargo with the dependencies already downloaded, python3, node and, if it is
# installed, ruby.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
die() { echo "FAILED: $1" >&2; exit 1; }
fails() { # text, command...: the command must fail and say the text
    local text=$1
    shift
    if "$@" >"$work/log" 2>&1; then die "succeeded: $*"; fi
    grep -qF -- "$text" "$work/log" || { cat "$work/log" >&2; die "\"$*\" did not say: $text"; }
}

# --- bump-version.sh, in a copy of the tracked files ---
copy=$work/copy
mkdir "$copy"
(cd "$root" && git ls-files -z | tar -cf - --null -T -) | tar -xf - -C "$copy"
cd "$copy"
git init -q .
git config user.name Test
git config user.email test@example.com
git add -A
git commit -qm "First @someone <b> commit"
old=$(packaging/version.sh)

fails usage packaging/bump-version.sh v9.9.9
fails usage packaging/bump-version.sh 9.9
[ -z "$(git status --porcelain)" ] || die "a refused version changed files"
packaging/bump-version.sh 9.8.7-rc.1 >/dev/null
[ "$(packaging/version.sh)" = 9.8.7-rc.1 ] || die "the version is $(packaging/version.sh)"
if git grep -nF "version = \"$old\"" -- '*Cargo.toml'; then die "the old version is still in a manifest"; fi
# In the lock file, exactly the crates of the workspace changed.
crates=$(find crates -mindepth 1 -maxdepth 1 -type d | wc -l)
[ "$(git diff --numstat Cargo.lock | cut -f 1,2)" = "$((crates))"$'\t'"$((crates))" ] || die "Cargo.lock: $(git diff --stat Cargo.lock)"
packaging/bump-version.sh "$old" >/dev/null
[ -z "$(git status --porcelain)" ] || die "going back does not give the same files"
sed -i.bak "s/\(latch-policy = .*version = \)\"$old\"/\1\"9.9.9\"/" crates/latch-cli/Cargo.toml && rm crates/latch-cli/Cargo.toml.bak
git commit -qam "Second"
fails "found version 9.9.9" packaging/bump-version.sh 1.0.0
[ -z "$(git status --porcelain)" ] || die "a failed bump changed files"
echo "ok: bump-version.sh"

# --- release-notes.sh ---
packaging/release-notes.sh HEAD owner/name >"$work/notes"
grep -q -- "--repo owner/name" "$work/notes" || die "the repository is not in the notes"
grep -q "First @&#8203;someone &lt;b&gt; commit\|First @&#8203;someone &lt;b> commit" "$work/notes" || die "a commit is missing or not escaped"
git tag v0.0.0 HEAD
git commit -q --allow-empty -m "Third"
packaging/release-notes.sh HEAD >"$work/notes"
grep -q "Changes since v0.0.0" "$work/notes" || die "the previous tag was not found"
grep -q "Third" "$work/notes" || die "the new commit is missing"
if grep -q "Second" "$work/notes"; then die "an old commit is in the notes"; fi
echo "ok: release-notes.sh"

# --- archive.py ---
mkdir -p "$work/in/sub"
echo program >"$work/in/tool" && chmod 700 "$work/in/tool"
echo text >"$work/in/sub/text"
for ending in tar.gz zip; do
    SOURCE_DATE_EPOCH=1700000000 packaging/archive.py "$work/one.$ending" top "$work/in/tool" "$work/in/sub=docs"
    touch -d '2001-01-01' "$work/in/tool"
    SOURCE_DATE_EPOCH=1700000000 packaging/archive.py "$work/two.$ending" top "$work/in/sub=docs" "$work/in/tool"
    cmp "$work/one.$ending" "$work/two.$ending" || die "$ending: the same input gives another archive"
done
mkdir "$work/unpacked"
tar -xzf "$work/one.tar.gz" -C "$work/unpacked"
[ -x "$work/unpacked/top/tool" ] && [ "$(cat "$work/unpacked/top/docs/text")" = text ] || die "wrong content"
fails "no such file" packaging/archive.py "$work/x.zip" top "$work/missing"
echo "ok: archive.py"

# --- assemble.sh and render.py ---
release=$work/release
mkdir "$release" "$work/signed"
for name in install.sh install.ps1 latch-bindings-{android,ios}-v1.2.3.tar.gz \
    latch-{,dev-tools-}v1.2.3-{x86_64-unknown-linux-{gnu,musl},aarch64-unknown-linux-gnu,{x86_64,aarch64}-apple-darwin}.tar.gz \
    latch-{,dev-tools-}v1.2.3-x86_64-pc-windows-msvc.zip; do
    echo "$name" >"$release/$name"
done
mv "$release/install.ps1" "$work/"
fails "< install.ps1" packaging/assemble.sh 1.2.3 "$release"
mv "$work/install.ps1" "$release/"
touch "$release/extra"
fails "> extra" packaging/assemble.sh 1.2.3 "$release"
rm "$release/extra"
echo signed >"$work/signed/latch-v1.2.3-aarch64-apple-darwin.tar.gz"
packaging/assemble.sh 1.2.3 "$release" "$work/signed" >/dev/null
[ "$(cat "$release/latch-v1.2.3-aarch64-apple-darwin.tar.gz")" = signed ] || die "the signed archive was not used"
(cd "$release" && sha256sum --check --quiet SHA256SUMS) || die "SHA256SUMS is wrong"
echo "ok: assemble.sh"

packaging/render.py --repository owner/name --sums "$release/SHA256SUMS" --out "$work/rendered" >/dev/null
digest=$(sha256sum "$release/latch-v1.2.3-aarch64-apple-darwin.tar.gz" | cut -d ' ' -f 1)
block=$(grep -A 1 "owner/name/releases/download/v1.2.3/latch-v1.2.3-aarch64-apple-darwin.tar.gz" "$work/rendered/latch.rb")
[[ "$block" == *"$digest"* ]] || die "latch.rb: the checksum does not follow its file"
if command -v ruby >/dev/null; then ruby -c "$work/rendered/latch.rb" >/dev/null; fi
grep -v x86_64-apple "$release/SHA256SUMS" >"$work/part"
fails "x86_64-apple-darwin" packaging/render.py --repository owner/name --sums "$work/part" --out "$work/rendered"
echo "ok: render.py"

(cd "$root/packaging/npm" && node --test test.js >"$work/log" 2>&1) || { cat "$work/log" >&2; die "npm package"; }
echo "ok: npm package"

echo "packaging: all tests passed"
