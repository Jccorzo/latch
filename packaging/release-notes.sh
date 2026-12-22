#!/bin/sh
# Prints release notes: the commits since the previous version tag.
#
#   packaging/release-notes.sh [commit] [repository]
#
# `commit` defaults to HEAD. `repository`, such as owner/name, is used in the
# download commands. A maintainer edits the draft before publishing it.
set -eu
commit=${1:-HEAD}
repository=${2:-OWNER/REPOSITORY}
version=v$("$(dirname "$0")/version.sh")
previous=$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$commit^" 2>/dev/null || true)

cat <<END
Verify a download before you run it: \`docs/install.md\` in this repository says how.

\`\`\`sh
gh attestation verify latch-$version-<target>.tar.gz --repo $repository
\`\`\`

END
if [ -n "$previous" ]; then
    echo "## Changes since $previous"
    range=$previous..$commit
else
    echo "## Changes"
    range=$commit
fi
echo
# Text from commits is shown as it is, but must not notify people (`@name`),
# start HTML, or make the notes longer than GitHub accepts.
git log --no-merges --max-count=400 --format='- %s (%h)' "$range" |
    sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/@/@\&#8203;/g'
