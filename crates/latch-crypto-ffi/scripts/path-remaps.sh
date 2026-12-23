#!/usr/bin/env bash
# Prints the compiler flags that keep the paths of this computer out of a
# library or a program that other people get:
#
#   export CARGO_ENCODED_RUSTFLAGS="$(crates/latch-crypto-ffi/scripts/path-remaps.sh)"
#
# rustc writes the place of a source file into the text of a panic, and the
# home folder in it holds the name of an account. The browser package does the
# same in integrations/latch-crypto-web/scripts/build.mjs, `remaps`.
set -euo pipefail
cd "$(dirname "$0")/../../.."

sources="$(rustc --print sysroot)/lib/rustlib/src/rust"
commit="$(rustc -vV | sed -n 's/^commit-hash: //p')"
separator=$'\x1f'
flags=""
# When more than one fits, rustc takes the last. Each folder also under its
# real name, which is the one the compiler may see.
remap() {
  local real
  real="$(cd "$1" 2>/dev/null && pwd -P || printf '%s' "$1")"
  flags="$flags${flags:+$separator}--remap-path-prefix=$1=$2"
  if [ "$real" != "$1" ]; then
    flags="$flags$separator--remap-path-prefix=$real=$2"
  fi
}
remap "$HOME" /build
remap "${CARGO_HOME:-$HOME/.cargo}" /cargo
remap "$sources" "/rustc/$commit"
remap "$PWD" /latch
printf '%s' "$flags"
