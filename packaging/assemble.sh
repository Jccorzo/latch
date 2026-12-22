#!/usr/bin/env bash
# Checks that a directory holds every file of a release and nothing else, and
# writes SHA256SUMS into it. Run by the release workflow.
#
#   packaging/assemble.sh <version> <directory> [directory with signed archives]
#
# A signed archive replaces the unsigned one of the same name.

set -euo pipefail

version=${1:?version}
dir=${2:?directory}
signed=${3:-}

if [ -n "$signed" ] && [ -d "$signed" ]; then
    for file in "$signed"/*; do
        [ -e "$file" ] || continue
        [ -f "$dir/$(basename "$file")" ] || { echo "signed but never built: $file" >&2; exit 1; }
        mv -f "$file" "$dir/"
        echo "signed: $(basename "$file")"
    done
fi

expected=(install.ps1 install.sh
    "latch-bindings-android-v$version.tar.gz" "latch-bindings-ios-v$version.tar.gz")
for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl \
    aarch64-apple-darwin x86_64-apple-darwin; do
    expected+=("latch-v$version-$target.tar.gz" "latch-dev-tools-v$version-$target.tar.gz")
done
expected+=("latch-v$version-x86_64-pc-windows-msvc.zip" "latch-dev-tools-v$version-x86_64-pc-windows-msvc.zip")

cd "$dir"
found=$(find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort)
wanted=$(printf '%s\n' "${expected[@]}" | LC_ALL=C sort)
if [ "$found" != "$wanted" ]; then
    echo "the files are not the ones a release has (< expected, > found):" >&2
    diff <(echo "$wanted") <(echo "$found") >&2 || true
    exit 1
fi
printf '%s\n' "$wanted" | xargs sha256sum >SHA256SUMS
cat SHA256SUMS
