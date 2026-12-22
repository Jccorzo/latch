#!/usr/bin/env python3
"""Fills in the Homebrew formula and the npm package for one release.

    render.py --repository OWNER/NAME --sums SHA256SUMS --out DIRECTORY

SHA256SUMS is the file of the release, checked as docs/install.md says. The
version comes from the file names in it. Writes DIRECTORY/latch.rb and
DIRECTORY/npm/. Publishes nothing: the npm package keeps `"private": true` and
its placeholder name until the owner changes them.
"""

import argparse
import json
import pathlib
import re
import shutil
import sys

here = pathlib.Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--sums", required=True, type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repository):
        sys.exit(f"render.py: {args.repository}: expected owner/name")

    sums, versions = {}, set()
    for line in args.sums.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](\S+)", line)
        if not match:
            sys.exit(f"render.py: not a line of a checksums file: {line}")
        archive = re.fullmatch(r"latch-v(\d[0-9A-Za-z.-]*?)-((?:x86_64|aarch64)-.+)\.tar\.gz", match[2])
        if archive:
            versions.add(archive[1])
            sums[archive[2]] = match[1]
    if len(versions) != 1:
        sys.exit(f"render.py: expected the archives of one version, found {sorted(versions) or 'none'}")
    version = versions.pop()

    values = {"@REPOSITORY@": args.repository, "@VERSION@": version}
    values.update({f"@SHA256:{target}@": digest for target, digest in sums.items()})
    # Everything above the class is about the template.
    formula = (here / "homebrew/latch.rb.in").read_text()
    formula = "# Made by packaging/render.py. Do not edit.\n" + formula[formula.index("class Latch"):]
    for name, value in values.items():
        formula = formula.replace(name, value)
    left = re.findall(r"@[A-Z0-9]+(?::[\w-]+)?@", formula)
    if left:
        sys.exit(f"render.py: the release has no value for {', '.join(sorted(set(left)))}")

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "latch.rb").write_text(formula)
    npm = args.out / "npm"
    if npm.exists():
        shutil.rmtree(npm)
    shutil.copytree(here / "npm", npm, ignore=shutil.ignore_patterns("vendor", "node_modules", "test.js"))
    release = {
        "repository": args.repository,
        "version": version,
        "sha256": {f"latch-v{version}-{target}.tar.gz": digest for target, digest in sorted(sums.items())},
    }
    (npm / "release.json").write_text(json.dumps(release, indent=2) + "\n")
    package = json.loads((npm / "package.json").read_text())
    package["version"] = version
    package["scripts"].pop("test")
    package["repository"] = {"type": "git", "url": f"git+https://github.com/{args.repository}.git"}
    (npm / "package.json").write_text(json.dumps(package, indent=2) + "\n")
    print(f"wrote {args.out / 'latch.rb'} and {npm} for version {version}")


if __name__ == "__main__":
    main()
