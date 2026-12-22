#!/bin/sh
# Prints the version of the workspace, from `[workspace.package]` in the root
# Cargo.toml.
set -eu
cd "$(dirname "$0")/.."
version=$(awk '
    /^\[/ { inside = ($0 == "[workspace.package]") }
    inside && /^version *= *"/ { split($0, part, "\""); print part[2]; exit }
' Cargo.toml)
[ -n "$version" ] || { echo "version.sh: no version in Cargo.toml" >&2; exit 1; }
printf '%s\n' "$version"
