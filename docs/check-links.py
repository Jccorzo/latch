#!/usr/bin/env python3
"""Checks every relative link and anchor in docs/ and the root README.md.

    python3 docs/check-links.py

Prints one line per broken link and exits with 1 if there are any. Links to
other sites are not opened. Only the standard library is used.

Anchors follow GitHub's rule for headings: lower case, punctuation removed,
spaces turned into hyphens, and "-1", "-2" added to repeated headings.
"""

import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$")
INLINE = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*(<[^>]*>|[^\s)]*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
REFERENCE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)")
EXPLICIT = re.compile(r"<a\s+(?:id|name)=[\"']([^\"']+)[\"']")
OTHER_SITE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//)")


def lines_outside_code(path):
    """Yields (line number, text), leaving out fenced code blocks."""
    fence = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        found = FENCE.match(line)
        if fence is None and found:
            fence = found.group(1)
        elif fence is None:
            yield number, line
        elif found and found.group(1).startswith(fence) and line.strip() == found.group(1):
            fence = None


def without_code(line):
    """The line with the content of `code spans` blanked out."""
    return re.sub(r"(`+)(?!`).*?(?<!`)\1(?!`)", lambda m: " " * len(m.group(0)), line)


def slug(heading):
    text = re.sub(r"!?\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\([^)]*\)", r"\1", heading)
    text = text.replace("`", "").replace("*", "").lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path, cache={}):
    if path not in cache:
        found, seen = set(), {}
        for _, line in lines_outside_code(path):
            found.update(EXPLICIT.findall(line))
            heading = HEADING.match(line)
            if heading:
                name = slug(heading.group(1))
                count = seen.get(name, 0)
                seen[name] = count + 1
                found.add(f"{name}-{count}" if count else name)
        cache[path] = found
    return cache[path]


def problem(source, target):
    """Why a link target is wrong, or None."""
    target = target.strip("<>")
    if OTHER_SITE.match(target):
        return None
    if not target:
        return "the target is empty"
    file_part, _, fragment = target.partition("#")
    if file_part.startswith("/"):
        return "the path is not relative"
    path = source
    if file_part:
        path = (source.parent / urllib.parse.unquote(file_part)).resolve()
        if ROOT not in path.parents and path != ROOT:
            return "it leaves the repository"
        if not path.exists():
            return "no such file"
    if fragment and path.suffix == ".md" and urllib.parse.unquote(fragment) not in anchors(path):
        return "no such heading"
    return None


def main():
    files = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    links = broken = 0
    for source in files:
        for number, line in lines_outside_code(source):
            line = without_code(line)
            targets = [m.group(1) for m in INLINE.finditer(line)]
            reference = REFERENCE.match(line)
            if reference:
                targets.append(reference.group(1))
            for target in targets:
                links += 1
                why = problem(source, target)
                if why:
                    broken += 1
                    print(f"{source.relative_to(ROOT)}:{number}: {target}: {why}")
    print(f"{len(files)} files, {links} links, {broken} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
