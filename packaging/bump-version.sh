#!/usr/bin/env bash
# Sets the version of every crate, of the dependencies between them, of the
# npm package skeleton, and of the lock file.
#
#   packaging/bump-version.sh <version>
#
# All crates share one version. The protocol versions (`PROTOCOL_VERSION`,
# `SCHEMA_VERSION`, `LOCAL_PROTOCOL_VERSION`) are separate and are not
# touched. Other dependencies stay at the versions in Cargo.lock. Commits
# nothing.

set -euo pipefail

new=${1:-}
if ! [[ "$new" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
    echo "usage: packaging/bump-version.sh <version>   (0.1.0 or 0.1.0-rc.1, without a \"v\")" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
old=$(packaging/version.sh)
if [ "$old" = "$new" ]; then
    echo "the version is $new already"
    exit 0
fi

python3 - "$old" "$new" <<'PY'
import pathlib, re, sys

old, new = sys.argv[1:]
root = pathlib.Path("Cargo.toml")
manifests = [root, *sorted(pathlib.Path("crates").glob("*/Cargo.toml"))]
# A dependency on another crate of the workspace: it has a `path`.
inner = re.compile(r'^([\w-]+ *= *\{(?=[^}\n]*\bpath *=)[^}\n]*\bversion *= *")([^"]+)(")', re.M)
own = re.compile(r'(^\[workspace\.package\]\n(?:[^\[\n][^\n]*\n|\n)*?version *= *")([^"]+)(")', re.M)

def change(pattern, text, path):
    def one(match):
        if match[2] != old:
            sys.exit(f"{path}: found version {match[2]} where {old} was expected; nothing was changed")
        return match[1] + new + match[3]
    return pattern.subn(one, text)

changed = {}
for path in manifests:
    text, count = change(inner, path.read_text(), path)
    if path == root:
        text, found = change(own, text, path)
        if found != 1:
            sys.exit("Cargo.toml: no version in [workspace.package]")
        count += found
    elif not re.search(r"^version\.workspace *= *true", text, re.M):
        sys.exit(f"{path}: the crate does not take its version from the workspace; nothing was changed")
    if count:
        changed[path] = text
npm = pathlib.Path("packaging/npm/package.json")
text, found = change(re.compile(r'^(  "version": ")([^"]+)(")', re.M), npm.read_text(), npm)
if found != 1:
    sys.exit(f"{npm}: no version")
changed[npm] = text
for path, text in changed.items():
    path.write_text(text)
    print(f"changed {path}")
PY

# Only the workspace's own entries in the lock file change.
cargo update --workspace --offline --quiet
cargo metadata --locked --offline --no-deps --format-version 1 |
    python3 -c '
import json, sys
wrong = [p["name"] for p in json.load(sys.stdin)["packages"] if p["version"] != sys.argv[1]]
sys.exit("not changed: " + ", ".join(wrong) if wrong else 0)' "$new"
echo "changed Cargo.lock"
echo "$old -> $new. Next: docs/releasing.md."
