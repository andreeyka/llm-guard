#!/usr/bin/env python3
"""Check relative links and anchors in the repository's Markdown files.

Usage: scripts/check-doc-links.py [file.md ...]   (default: all tracked *.md)

External links (http, https, mailto) are not fetched. A relative link must
point to an existing file or directory; a #fragment must match a heading of
the target file, using GitHub's anchor rules. Exits 1 on broken links.
"""

import os
import re
import subprocess
import sys
import unicodedata

SKIP_PREFIXES = ("third_party/", "plugins/cliproxy/patches/")
LINK = re.compile(r"(?<!!)\[(?:[^\]\\]|\\.)*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REF_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$")
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
HTML_ANCHOR = re.compile(r"<a\s+(?:name|id)=\"([^\"]+)\"")


def strip_code(lines):
    """Yield (line_number, line) outside fenced code blocks."""
    fence = None
    for number, line in enumerate(lines, 1):
        match = FENCE.match(line)
        if match:
            marker = match.group(1)
            if fence is None:
                fence = marker[0] * len(marker)
                continue
            if marker.startswith(fence):
                fence = None
                continue
        if fence is None:
            yield number, line


def slug(text):
    """Return the GitHub anchor for heading text."""
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").lower()
    out = []
    for char in text:
        category = unicodedata.category(char)
        if char in " -":
            out.append("-" if char == " " else char)
        elif char == "_" or category[0] in "LNM":
            out.append(char)
    return "".join(out)


def anchors(path, cache={}):
    if path not in cache:
        seen = {}
        result = set()
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().split("\n")
        for _, line in strip_code(lines):
            for name in HTML_ANCHOR.findall(line):
                result.add(name)
            match = HEADING.match(line)
            if not match:
                continue
            base = slug(match.group(2))
            count = seen.get(base, 0)
            seen[base] = count + 1
            result.add(base if count == 0 else f"{base}-{count}")
        cache[path] = result
    return cache[path]


def links(path):
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().split("\n")
    for number, line in strip_code(lines):
        line = re.sub(r"`[^`]*`", "", line)
        for match in LINK.finditer(line):
            yield number, match.group(1)
        match = REF_DEF.match(line)
        if match:
            yield number, match.group(1)


def check(path):
    errors = []
    for number, target in links(path):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
            continue
        file_part, _, fragment = target.partition("#")
        if file_part:
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), file_part))
        else:
            resolved = path
        if not os.path.exists(resolved):
            errors.append(f"{path}:{number}: missing target {target}")
            continue
        if fragment and resolved.endswith(".md") and os.path.isfile(resolved):
            from urllib.parse import unquote

            if unquote(fragment) not in anchors(resolved):
                errors.append(f"{path}:{number}: missing anchor {target}")
    return errors


def main(argv):
    files = argv or [
        name
        for name in subprocess.check_output(["git", "ls-files", "*.md"], text=True).split()
        if not name.startswith(SKIP_PREFIXES) and os.path.exists(name)
    ]
    errors = [error for name in files for error in check(name)]
    for error in errors:
        print(error)
    print(f"checked {len(files)} files, {len(errors)} broken links", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
