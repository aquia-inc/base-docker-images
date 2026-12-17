#!/usr/bin/env python3
"""Checks and rollback for the TEMP-UPSTREAM-OVERRIDE of nodejs-base.

What and why
------------
Chainguard's nodejs-24 package lagged a Node.js security release (24.24.0,
12 CVEs), so Dockerfile.nodejs-base installs the official Node.js binary from
nodejs.org instead, pinned per architecture by the sha256 published in the
release's GPG-signed SHASUMS256.txt. npm and node-gyp leave the image with
Chainguard's nodejs-24 (apk makes them depend on it); yarn stays.

The override is temporary. Every span it changed, in every file, is wrapped in
marker comments that keep the ORIGINAL lines verbatim, so the rollback is
mechanical and exact. This script reads those markers and:

  expiry FILE [--today YYYY-MM-DD]
      Fails once the date in the BEGIN markers has passed (UTC). The owner set
      the expiry at merge + 14 days: past it, renew or roll back on purpose.
  feed FILE RC OUTPUT
      Reads an apk resolve test of "nodejs-24>=<pinned version>" (its exit
      code RC and its OUTPUT file), run with the base image's exact world
      pins relaxed as the build relaxes them: Chainguard published it (exit
      1: roll back), did not (exit 0: apk's refusal, exit code 1, and nothing
      else wrong in the output), or the answer is unknown (exit 3: retry).
  floor FILE INDEX
      Fails when nodejs.org's release index (dist/index.json, file INDEX)
      lists ANY newer release of the same major than the pinned version
      (owner ruling: a fix to a bundled component can ship unflagged).
      Trivy reads apk's database and cannot see a binary installed outside
      it, so this is the CVE alert for the override's Node.js. It alerts; it
      does not gate the publish.
  version FILE
      Prints the pinned upstream version.
  image FILE
      Prints the image the final stage is built FROM, so the feed test runs
      the same apk, keys and repositories as the build.
  restore [--write] FILE...
      Prints each file (or with --write rewrites it in place) with every
      override block replaced by its ORIGINAL lines: the rollback.

Marker format (at column 0, one block per changed span):

  # BEGIN TEMP-UPSTREAM-OVERRIDE nodejs-24 -> Node.js 24.24.0 (expires 2026-12-31)
  # ORIGINAL (restore verbatim on rollback):
  #| <an original line, verbatim>     ("#|" alone stands for an empty line)
  # OVERRIDE:
  <the lines that replace them>
  # END TEMP-UPSTREAM-OVERRIDE nodejs-24

In Markdown each marker and ORIGINAL line is written inside a one-line HTML
comment, "<!-- # BEGIN ... -->", "<!-- #| <line> -->", so the page does not
show it; the rest is the same.

Every block of a file must name the same version and expiry. The pinned
version is the one the build installs: every "node_version=" assignment
outside comments must equal the version the markers name.

Rollback (when feed reports PUBLISHED, both architectures):
  1. python3 scripts/node-override-check.py restore --write \\
       Dockerfile.nodejs-base tests/container-structure/nodejs-base.yaml \\
       scripts/test_harden_npm_tar.py .github/workflows/harden-script-tests.yml README.md
  2. Port scripts/harden-npm-tar.cjs to the node-gyp in the feed (13.2.0 moved
     the tar call site the port anchors on) BEFORE building: the restored
     Dockerfile runs its self-test again.
  3. Delete this script, scripts/test_node_override_check.py and
     .github/workflows/node-override-check.yml. Add no scanner exception.
Moving the expiry (at merge: merge date + 14 days), one command for every
marker and the image label:
  perl -pi -e 's/\\(expires 2026-12-31\\)/(expires YYYY-MM-DD)/' \\
    Dockerfile.nodejs-base tests/container-structure/nodejs-base.yaml \\
    scripts/test_harden_npm_tar.py .github/workflows/harden-script-tests.yml README.md

Usage
-----
  python3 scripts/node-override-check.py expiry Dockerfile.nodejs-base
  python3 scripts/node-override-check.py feed Dockerfile.nodejs-base 1 apk.txt
  python3 scripts/node-override-check.py floor Dockerfile.nodejs-base index.json
  python3 scripts/node-override-check.py restore --write Dockerfile.nodejs-base ...

Inputs: the files named on the command line. No network, no Docker: the
workflow (.github/workflows/node-override-check.yml) fetches the apk answer
and the release index and hands them over as files.

Exit codes: 0 fine; 1 action needed (expired, published, a newer release);
2 usage error, unreadable input or malformed markers; 3 the feed answer is
unknown (retry). Errors go to stderr; the workflow folds them into the
tracking issue's line.

Side effects: only restore --write, which rewrites the files it is given.

Tests: scripts/test_node_override_check.py. Remove this script, its test and
the workflow at rollback.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

PACKAGE = "nodejs-24"
BEGIN_PREFIX = "# BEGIN TEMP-UPSTREAM-OVERRIDE "
BEGIN = re.compile(
    r"# BEGIN TEMP-UPSTREAM-OVERRIDE nodejs-24 -> Node\.js (?P<version>\d+\.\d+\.\d+)"
    r" \(expires (?P<expires>\d{4}-\d{2}-\d{2})\)"
)
ORIGINAL_HEAD = "# ORIGINAL (restore verbatim on rollback):"
OVERRIDE_HEAD = "# OVERRIDE:"
END = "# END TEMP-UPSTREAM-OVERRIDE nodejs-24"
ORIGINAL_MARK = "#|"
# The version the build installs, as the Dockerfile's RUN steps assign it.
NODE_VERSION = re.compile(r"\bnode_version=(\S+?)(?=\s|&&|;|$)")
RELEASE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")

FINE, ACTION, USAGE, UNKNOWN = 0, 1, 2, 3

# One line, because the tracking issue quotes the first line of a verdict.
ROLLBACK = (
    "Roll back: python3 scripts/node-override-check.py restore --write Dockerfile.nodejs-base "
    "tests/container-structure/nodejs-base.yaml scripts/test_harden_npm_tar.py "
    ".github/workflows/harden-script-tests.yml README.md; port scripts/harden-npm-tar.cjs to the "
    "feed's node-gyp before building (its self-test runs again); delete the checker script, its test "
    "and workflow (header of scripts/node-override-check.py)."
)


class MarkerError(Exception):
    """Override markers that cannot be read safely."""


@dataclass(frozen=True)
class Block:
    start: int  # index of the BEGIN line
    end: int  # index of the END line
    version: str
    expires: datetime.date
    original: tuple[str, ...]  # the ORIGINAL lines, unmarked, with line endings


def eol(line: str) -> str:
    return line[len(line.rstrip("\r\n")):]


HTML_OPEN, HTML_CLOSE = "<!-- ", " -->"


def marker_line(raw: str) -> str:
    """The marker text of one line: the line itself, or what a one-line HTML
    comment "<!-- ... -->" holds (the Markdown form of a marker)."""
    line = raw.rstrip("\r\n")
    if line.startswith(HTML_OPEN) and line.endswith(HTML_CLOSE):
        return line[len(HTML_OPEN):-len(HTML_CLOSE)]
    return line


def blocks(text: str) -> list[Block]:
    """Every override block of text, in order. Raises MarkerError on anything
    the rollback could get wrong: a missing or stray marker, a nested block,
    an ORIGINAL line without its prefix, or blocks that disagree."""
    lines = text.splitlines(keepends=True)
    found: list[Block] = []
    i = 0
    while i < len(lines):
        line = marker_line(lines[i])
        if line in (ORIGINAL_HEAD, OVERRIDE_HEAD, END):
            raise MarkerError(f"line {i + 1}: {line!r} outside an override block")
        if not line.startswith(BEGIN_PREFIX):
            i += 1
            continue
        match = BEGIN.fullmatch(line)
        if not match:
            raise MarkerError(f"line {i + 1}: a BEGIN marker not in the form {BEGIN.pattern!r}")
        try:
            expires = datetime.date.fromisoformat(match["expires"])
        except ValueError as error:
            raise MarkerError(f"line {i + 1}: expiry {match['expires']!r} is not a date") from error
        if i + 1 >= len(lines) or marker_line(lines[i + 1]) != ORIGINAL_HEAD:
            raise MarkerError(f"line {i + 2}: expected {ORIGINAL_HEAD!r} after the BEGIN marker")
        original: list[str] = []
        j = i + 2
        while j < len(lines) and marker_line(lines[j]) != OVERRIDE_HEAD:
            body = marker_line(lines[j])
            if body == ORIGINAL_MARK:
                original.append(eol(lines[j]))
            elif body.startswith(ORIGINAL_MARK + " "):
                original.append(body[len(ORIGINAL_MARK) + 1:] + eol(lines[j]))
            else:
                raise MarkerError(f"line {j + 1}: an ORIGINAL line must start with '{ORIGINAL_MARK} '")
            j += 1
        if j >= len(lines):
            raise MarkerError(f"line {i + 1}: no {OVERRIDE_HEAD!r} line after the ORIGINAL lines")
        k = j + 1
        while k < len(lines) and marker_line(lines[k]) != END:
            inner = marker_line(lines[k])
            if inner.startswith(BEGIN_PREFIX) or inner in (ORIGINAL_HEAD, OVERRIDE_HEAD):
                raise MarkerError(f"line {k + 1}: a marker inside the override block opened on line {i + 1}")
            k += 1
        if k >= len(lines):
            raise MarkerError(f"line {i + 1}: the override block is never closed with {END!r}")
        found.append(Block(i, k, match["version"], expires, tuple(original)))
        i = k + 1
    if len({(b.version, b.expires) for b in found}) > 1:
        raise MarkerError("the override blocks name different versions or expiry dates")
    return found


def restore(text: str) -> str:
    """text with every override block replaced by its ORIGINAL lines."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    position = 0
    for block in blocks(text):
        out += lines[position:block.start]
        out += block.original
        position = block.end + 1
    out += lines[position:]
    return "".join(out)


def read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as error:
        raise MarkerError(f"{path}: {error.strerror}") from error
    except UnicodeDecodeError as error:
        # An input error (exit 2), never "action needed" (exit 1).
        raise MarkerError(f"{path}: not UTF-8 text ({error.reason})") from error


def override(path: str) -> Block:
    """The first block of the file; the file must carry at least one."""
    found = blocks(read(path))
    if not found:
        raise MarkerError(f"{path}: no TEMP-UPSTREAM-OVERRIDE markers")
    return found[0]


def pinned_version(path: str) -> str:
    """The version the markers name, checked against what the build installs."""
    text = read(path)
    version = override(path).version
    live = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assigned = {m[1] for line in live for m in NODE_VERSION.finditer(line)}
    if not assigned:
        raise MarkerError(f"{path}: no node_version= assignment outside comments")
    if assigned != {version}:
        raise MarkerError(f"{path}: the build installs {sorted(assigned)}, the markers name {version}")
    return version


def release_key(version: str) -> tuple[int, int, int]:
    match = RELEASE.fullmatch(version)
    if not match:
        raise MarkerError(f"{version!r} is not a vX.Y.Z release")
    return int(match[1]), int(match[2]), int(match[3])


def cmd_expiry(args) -> int:
    block = override(args.file)
    if args.today:
        try:
            today = datetime.date.fromisoformat(args.today)
        except ValueError as error:
            raise MarkerError(f"--today {args.today!r} is not a YYYY-MM-DD date") from error
    else:
        today = datetime.datetime.now(datetime.timezone.utc).date()
    if today > block.expires:
        print(f"EXPIRED: the {PACKAGE} override (Node.js {block.version}) expired on "
              f"{block.expires.isoformat()}. If Chainguard published {PACKAGE} >= {block.version}: "
              f"{ROLLBACK} Otherwise ask the owner to renew it with a new date.")
        return ACTION
    print(f"OK: the {PACKAGE} override (Node.js {block.version}) is valid until "
          f"{block.expires.isoformat()} (today {today.isoformat()}, UTC).")
    return FINE


def cmd_feed(args) -> int:
    version = pinned_version(args.file)
    try:
        rc = int(args.rc)
    except ValueError as error:
        raise MarkerError(f"apk exit code {args.rc!r} is not a number") from error
    output = read(args.output)
    refusal = f"breaks: world[{PACKAGE}>={version}]"
    if rc == 0 and output.strip():
        print(f"PUBLISHED: apk resolves {PACKAGE}>={version} from the Chainguard feed. {ROLLBACK}")
        return ACTION
    # "Not published" only from apk's own refusal (exit code 1) and only when
    # nothing else went wrong: a mirror warning, another error, or another
    # constraint that breaks or conflicts could be what kept a published
    # package out, and reading that as "not published" would close the
    # tracking issue while the rollback is due.
    lines = [line.strip() for line in output.splitlines()]
    noise = [line for line in lines
             if line.startswith("WARNING")
             or (line.startswith("ERROR") and line != "ERROR: unable to select packages:")
             or ("breaks:" in line and line != refusal)
             or "conflicts:" in line]
    if rc == 1 and refusal in lines and not noise:
        print(f"NOT_PUBLISHED: the Chainguard feed has no {PACKAGE}>={version} yet; the override stays.")
        return FINE
    print(f"UNKNOWN: apk exit code {rc} without a clear answer for {PACKAGE}>={version}; retry.")
    print(output.strip()[-2000:])
    return UNKNOWN


def cmd_floor(args) -> int:
    version = pinned_version(args.file)
    pinned = release_key("v" + version)
    try:
        releases = json.loads(read(args.index))
    except json.JSONDecodeError as error:
        raise MarkerError(f"{args.index}: not JSON ({error.msg})") from error
    if not isinstance(releases, list) or not releases:
        raise MarkerError(f"{args.index}: not a non-empty list of releases")
    newer, listed = [], False
    for release in releases:
        if not isinstance(release, dict) or not isinstance(release.get("version"), str):
            raise MarkerError(f"{args.index}: a release without a version: {release!r}")
        key = release_key(release["version"])
        listed = listed or key == pinned
        # Any newer release of the same major, security flag or not (owner
        # ruling R16): a fix to a bundled component can ship unflagged.
        if key[0] == pinned[0] and key > pinned:
            newer.append(release["version"])
    if not listed:
        # An index without the pinned release is not the index the pin came
        # from (truncated, an error page in JSON, the wrong file).
        raise MarkerError(f"{args.index}: does not list v{version}, so it cannot vouch for it")
    if newer:
        print(f"NEWER_RELEASE: nodejs.org lists {', '.join(sorted(newer, key=release_key))} "
              f"after the pinned v{version}. Move the override to the newest one (new pins from "
              f"its signed SHASUMS256.txt), or roll back if Chainguard has it: {ROLLBACK}")
        return ACTION
    print(f"OK: no Node.js {pinned[0]}.x release newer than v{version}.")
    return FINE


def cmd_version(args) -> int:
    print(pinned_version(args.file))
    return FINE


def cmd_image(args) -> int:
    froms = [line.split() for line in read(args.file).splitlines() if re.match(r"FROM\s", line, re.IGNORECASE)]
    if not froms:
        raise MarkerError(f"{args.file}: no FROM line")
    words = [w for w in froms[-1][1:] if not w.startswith("--")]
    if not words:
        raise MarkerError(f"{args.file}: the last FROM names no image")
    print(words[0])
    return FINE


def cmd_restore(args) -> int:
    restored = {path: restore(read(path)) for path in args.files}  # all checked before any write
    for path, text in restored.items():
        if args.write:
            Path(path).write_text(text, encoding="utf-8")
            print(f"restored {path}", file=sys.stderr)
        else:
            sys.stdout.write(text)
    return FINE


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # usage errors exit 2, with the usage text
        self.print_usage(sys.stderr)
        print(f"usage: {message}", file=sys.stderr)
        sys.exit(USAGE)


def main(argv: list[str]) -> int:
    parser = Parser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    p = sub.add_parser("expiry")
    p.add_argument("file")
    p.add_argument("--today")
    p.set_defaults(fn=cmd_expiry)
    p = sub.add_parser("feed")
    p.add_argument("file")
    p.add_argument("rc")
    p.add_argument("output")
    p.set_defaults(fn=cmd_feed)
    p = sub.add_parser("floor")
    p.add_argument("file")
    p.add_argument("index")
    p.set_defaults(fn=cmd_floor)
    p = sub.add_parser("version")
    p.add_argument("file")
    p.set_defaults(fn=cmd_version)
    p = sub.add_parser("image")
    p.add_argument("file")
    p.set_defaults(fn=cmd_image)
    p = sub.add_parser("restore")
    p.add_argument("--write", action="store_true")
    p.add_argument("files", nargs="+")
    p.set_defaults(fn=cmd_restore)
    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except MarkerError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return USAGE


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
