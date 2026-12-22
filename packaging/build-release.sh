#!/usr/bin/env bash
# Builds the release archives for one target. The release workflow runs this
# on each runner, and it runs the same way on a developer's machine.
#
#   packaging/build-release.sh --target <triple> --out <directory> [--no-smoke-test]
#
# Writes two archives, with the version taken from the workspace:
#
#   latch-v<version>-<triple>.tar.gz             latch, latchd
#   latch-dev-tools-v<version>-<triple>.tar.gz   latch-testphone, latch-dev-relay,
#                                                latch-conformance
#
# (.zip for Windows.) Each holds one directory named like the archive, with
# the programs, LICENSE and README.md.
#
# The smoke test starts every program with `--version` and compares the
# answer. Leave it out only when the target cannot run on this machine.

set -euo pipefail

# The oldest glibc a *-linux-gnu build may need. install/install.sh has the
# same number: keep the two equal.
glibc_floor=2.35

target=""
out=""
smoke_test=yes
while [ $# -gt 0 ]; do
    case "$1" in
        --target) target=${2:?--target needs a value}; shift 2 ;;
        --out) out=${2:?--out needs a value}; shift 2 ;;
        --no-smoke-test) smoke_test=no; shift ;;
        *) echo "build-release.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$target" ] && [ -n "$out" ] || { echo "usage: build-release.sh --target <triple> --out <directory>" >&2; exit 2; }

root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"
python=$(command -v python3 || command -v python)
version=$(packaging/version.sh)
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
fi
export SOURCE_DATE_EPOCH

case "$target" in
    *-windows-*) exe=.exe; ending=zip ;;
    *) exe=""; ending=tar.gz ;;
esac
built=${CARGO_TARGET_DIR:-$root/target}/$target/release

# Two builds, not one: Cargo turns on every feature that any package of the
# same build asks for, and the programs users run must not gain a feature
# because a development tool wants it.
cargo build --release --locked --target "$target" -p latch-cli -p latch-daemon
product=(latch latchd)
mkdir -p "$out/.stage"
stage=$(mktemp -d "$out/.stage/XXXXXX")
trap 'rm -rf "$out/.stage"' EXIT
for program in "${product[@]}"; do cp "$built/$program$exe" "$stage/"; done
cargo build --release --locked --target "$target" -p latch-testphone -p latch-dev-relay -p latch-conformance
tools=(latch-testphone latch-dev-relay latch-conformance)
for program in "${tools[@]}"; do cp "$built/$program$exe" "$stage/"; done

for program in "${product[@]}" "${tools[@]}"; do
    file=$stage/$program$exe
    if [ "$smoke_test" = yes ]; then
        answer=$("$file" --version | tr -d '\r')
        if [ "$answer" != "$program $version" ]; then
            echo "$program --version printed \"$answer\", expected \"$program $version\"" >&2
            exit 1
        fi
    fi
    case "$target" in
        *-linux-gnu)
            needed=$(objdump -T "$file" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)
            if [ "$(printf '%s\n%s\n' "$needed" "$glibc_floor" | sort -V | tail -n 1)" != "$glibc_floor" ]; then
                if [ "${ALLOW_NEWER_GLIBC:-}" = 1 ]; then
                    echo "warning: $program needs glibc $needed, newer than $glibc_floor" >&2
                else
                    echo "$program needs glibc $needed; releases promise $glibc_floor." >&2
                    echo "Build on an older system, or set ALLOW_NEWER_GLIBC=1 for a local test." >&2
                    exit 1
                fi
            fi
            ;;
        *-linux-musl)
            libraries=$(objdump -p "$file" | grep NEEDED || true)
            if [ -n "$libraries" ]; then
                printf '%s is not fully static:\n%s\n' "$program" "$libraries" >&2
                exit 1
            fi
            ;;
    esac
done

archive() { # name, programs...
    local name=$1 files=()
    shift
    for program in "$@"; do files+=("$stage/$program$exe"); done
    "$python" packaging/archive.py "$out/$name.$ending" "$name" "${files[@]}" LICENSE README.md
    echo "wrote $out/$name.$ending"
}
archive "latch-v$version-$target" "${product[@]}"
archive "latch-dev-tools-v$version-$target" "${tools[@]}"
