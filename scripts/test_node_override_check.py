#!/usr/bin/env python3
"""Tests for scripts/node-override-check.py, the TEMP-UPSTREAM-OVERRIDE checks
of nodejs-base (upstream Node.js in place of Chainguard's nodejs-24).

The script decides when the override must end (expiry, Chainguard feed), keeps
the one CVE gate Trivy cannot provide for a binary installed outside apk (the
security release floor), and performs the rollback (restore). A bug in any of
those leaves a vulnerable image published while every check stays green, so
each mode is tested here, including the error paths a healthy run never takes.

The restore test is the proof that the rollback is exact: every overridden
file, with its override blocks replaced by their ORIGINAL lines, must match the
file as it was before the override, byte for byte (image digests and action
commits normalized, because Renovate moves them while the override is live).

Hermetic: temporary files only, no Docker, no network.
Run: python3 scripts/test_node_override_check.py (exit 0 = all passed)
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SCRIPT = HERE / "node-override-check.py"
DOCKERFILE = REPO / "Dockerfile.nodejs-base"

# The files the override edits, with the sha256 of each as it was before the
# override (main at 9143ae92), after normalize(). A change to one of these
# files outside its override blocks fails this test on purpose: decide whether
# the change belongs in the ORIGINAL lines too (the rollback brings those
# back), then print the new values with
#   python3 scripts/test_node_override_check.py --digests
PRE_OVERRIDE_SHA256 = {
    "Dockerfile.nodejs-base": "2f4e1e70ba15b0972984b7d6e4b97a22180f474ca73595a695543aad98da9864",
    # main's file with its three whitespace-only lines emptied and a final
    # newline added in the override PR (owner ruling R17a); everything else as on main.
    "tests/container-structure/nodejs-base.yaml": "617a5ee21d8bb5d680d5ddff9081bb41112b19c920e9650b105ce5d42c0cab7a",
    "scripts/test_harden_npm_tar.py": "82fa3b17c1ca35b5a7ce4b0f8e553c035cac2504d9ef2684db629cc047b7fe58",
    ".github/workflows/harden-script-tests.yml": "e2cc523bd04da3dbcf54c7b362bf8e6a5752886218a9083905c1c1f119409d8e",
    "README.md": "a11eda2f3718b8d2b2056c29049c690f3e851ddd598b11199f882cfc5be353db",
}
WORKFLOW = REPO / ".github/workflows/node-override-check.yml"

# The per-architecture sha256 of the Node.js 24.24.0 tarballs, as published in
# https://nodejs.org/dist/v24.24.0/SHASUMS256.txt.asc and checked against its GPG
# clearsignature (release key 5BE8A3F6C8A5C01D106C0AD820B1A390B168D356) when the
# override was written. A pin edit must change this table too, on purpose.
SIGNED_PINS = {
    "amd64": ("x64", "dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937"),
    "arm64": ("arm64", "b6f6681e3560e4d61ffbcd6686e25640624276f4b6b28015647bbeee0fb9a5a8"),
}
# The transport the owner ruled for every nodejs.org fetch of the override:
# HTTPS only (redirects too), TLS 1.3 only, hybrid X25519MLKEM768 key exchange only.
CURL_FLAGS = "--proto '=https' --proto-redir '=https' --tlsv1.3 --curves X25519MLKEM768"

# Tokens Renovate rewrites in these files while the override is live: image
# digests and pinned action commits (with their version comment).
RENOVATE_MOVED = (
    (re.compile(r"@sha256:[0-9a-f]{64}"), "@sha256:<digest>"),
    (re.compile(r"@[0-9a-f]{40}( # v?[0-9][^\s]*)?"), "@<commit>"),
)

BEGIN = "# BEGIN TEMP-UPSTREAM-OVERRIDE nodejs-24 -> Node.js {version} (expires {expires})"
HEAD = "# ORIGINAL (restore verbatim on rollback):"
OVERRIDE = "# OVERRIDE:"
END = "# END TEMP-UPSTREAM-OVERRIDE nodejs-24"


def load():
    spec = importlib.util.spec_from_file_location("node_override_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def normalize(text: str) -> str:
    for pattern, replacement in RENOVATE_MOVED:
        text = pattern.sub(replacement, text)
    return text


def digest(text: str) -> str:
    return hashlib.sha256(normalize(text).encode("utf-8")).hexdigest()


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def block(original: list[str], override: list[str], version="24.24.0", expires="2026-12-31") -> str:
    lines = [BEGIN.format(version=version, expires=expires), HEAD]
    lines += ["#|" if not line else "#| " + line for line in original]
    lines += [OVERRIDE, *override, END]
    return "\n".join(lines) + "\n"


def dockerfile(version="24.24.0", expires="2026-12-31", live_version=None) -> str:
    live = live_version or version
    return (
        block([], [
            "FROM cgr.dev/chainguard/wolfi-base:latest@sha256:" + "a" * 64 + " AS node-upstream",
            f"RUN node_version={live} && echo fetch",
        ], version, expires)
        + "FROM cgr.dev/chainguard/wolfi-base:latest@sha256:" + "b" * 64 + " AS builder\n"
        + block(["RUN apk add --no-cache nodejs npm"], [f"RUN node_version={live} && echo install"],
                version, expires)
        + "USER nobody\n"
    )


# --- restore: the rollback ---------------------------------------------------

def test_restore_brings_back_each_file_as_it_was_before_the_override():
    module = load()
    wrong = []
    for name, expected in PRE_OVERRIDE_SHA256.items():
        text = (REPO / name).read_text(encoding="utf-8")
        assert module.blocks(text), f"{name}: no override block, so there is nothing to roll back"
        got = digest(module.restore(text))
        if got != expected:
            wrong.append(f"{name}: {got}")
    assert not wrong, "restored file differs from the pre-override one: " + "; ".join(wrong)


def test_every_override_block_names_the_same_version_and_expiry():
    module = load()
    seen = set()
    for name in PRE_OVERRIDE_SHA256:
        for b in module.blocks((REPO / name).read_text(encoding="utf-8")):
            seen.add((b.version, b.expires))
    assert len(seen) == 1, seen


def test_the_image_label_names_the_markers_version_and_expiry():
    # The expiry moves at merge (merge date + 14 days): the label must move
    # with the markers, or the image would claim a different end date.
    module = load()
    text = DOCKERFILE.read_text(encoding="utf-8")
    first = module.blocks(text)[0]
    labels = re.findall(r'^LABEL com\.aquia\.temp-upstream-override="([^"]*)"$', text, re.MULTILINE)
    assert labels == [f"nodejs-24 -> Node.js {first.version} (expires {first.expires.isoformat()})"], labels


def instructions(text: str) -> list[str]:
    """Dockerfile instructions with comment lines dropped and continuations
    joined, whitespace collapsed, as Docker reads them."""
    found, pending = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        found.append(" ".join((pending + line).split()))
        pending = ""
    return found


def test_the_fetch_stage_keeps_its_transport_pins_and_checksum():
    # The controls the owner ruled on (R13): HTTPS only, TLS 1.3 only, hybrid
    # key exchange only, the signed sha256 for each architecture checked by
    # sha256sum -c, and no tarball for an architecture without a pin.
    runs = [i for i in instructions(DOCKERFILE.read_text(encoding="utf-8")) if i.startswith("RUN ")]
    fetch = [r for r in runs if "curl" in r]
    assert len(fetch) == 1, fetch
    fetch = fetch[0]
    assert fetch.count("curl -") == 1 and f"curl -fsS {CURL_FLAGS} --retry 3 -o /node.tar.gz" in fetch, fetch
    for target, (arch, pin) in SIGNED_PINS.items():
        assert f"{target}) arch={arch} sum={pin} ;;" in fetch, target
    assert re.search(r"\*\) echo [^;]*>&2; exit 1 ;; esac", fetch), "an unpinned architecture does not stop the build"
    assert fetch.endswith(
        "printf '%s /node.tar.gz\\n' \"${sum}\" > /node.tar.gz.sha256 && sha256sum -c /node.tar.gz.sha256"
    ), fetch
    assert not [i for i in instructions(DOCKERFILE.read_text(encoding="utf-8")) if i.startswith("ADD ")]


def test_the_install_step_keeps_the_tarball_out_of_the_image_and_checks_the_binary():
    text = DOCKERFILE.read_text(encoding="utf-8")
    steps = instructions(text)
    assert not [i for i in steps if i.startswith("COPY ") and "node.tar.gz" in i], "the tarball is copied into a layer"
    install = [i for i in steps if i.startswith("RUN --mount=type=bind,from=node-upstream,")]
    assert len(install) == 1, install
    install = install[0]
    for needed in ("source=/node.tar.gz,target=/tmp/node.tar.gz",
                   "rm -rf /tmp/node-dist",
                   'test "$(node --version)" = "v${node_version}"',
                   'test "$(node -p process.arch)" = "${arch}"'):
        assert needed in install, needed
    assert re.search(r"\*\) echo [^;]*>&2; exit 1 ;; esac", install), "an unknown architecture does not stop the build"
    assert install.endswith('test "$(node -p process.arch)" = "${arch}"'), "a step after the checks can change the binary"


def test_the_workflow_fetches_the_index_like_the_build_and_reads_the_feed_like_the_build():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert text.count("curl -") == 1 and f"curl -fsS {CURL_FLAGS} --retry 3 https://nodejs.org/dist/index.json" in text
    # The base image pins glibc, openssl, zlib and brotli exactly in
    # /etc/apk/world; the build relaxes them before it installs, and so must
    # the feed test, or a published nodejs-24 that needs a newer openssl would
    # read as not published.
    assert "sed -i -E 's/=[0-9].*$//' /etc/apk/world && apk add -U --simulate --no-cache --upgrade" in text


def test_only_main_reports_to_the_tracking_issue_one_run_at_a_time():
    # R13: ONE tracking issue. A dispatched run on another branch must not open
    # or close it, and two report jobs must not race to create two.
    text = WORKFLOW.read_text(encoding="utf-8")
    report = text[text.index("\n  report:\n"):]
    assert "github.ref == 'refs/heads/main'" in report.split("runs-on:", 1)[0], "the report job runs off main"
    assert re.search(r"\n    concurrency:\n      group: node-override-report\n      cancel-in-progress: false\n", report)


def test_restore_reads_markers_inside_html_comments(tmp: Path):
    # Markdown hides "# ..." lines only inside a comment, so README.md carries
    # each marker line as a one-line HTML comment.
    text = (
        "keep\n"
        "<!-- " + BEGIN.format(version="24.24.0", expires="2026-12-31") + " -->\n"
        "<!-- " + HEAD + " -->\n"
        "<!-- #| * old line with `code` -->\n"
        "<!-- #| -->\n"
        "<!-- " + OVERRIDE + " -->\n"
        "* new line\n"
        "<!-- " + END + " -->\n"
        "tail\n"
    )
    module = load()
    assert module.restore(text) == "keep\n* old line with `code`\n\ntail\n"
    path = tmp / "README.md"
    path.write_text(text.replace("<!-- " + END + " -->\n", ""), encoding="utf-8")
    assert run("restore", str(path)).returncode == 2, "an unclosed commented block was accepted"


def test_restore_keeps_everything_outside_the_blocks_and_empty_original_lines(tmp: Path):
    module = load()
    text = "keep 1\n" + block(["a", "", "  b"], ["new"]) + "keep 2\n" + block([], ["added"]) + "keep 3\n"
    assert module.restore(text) == "keep 1\na\n\n  b\nkeep 2\nkeep 3\n"
    path = tmp / "f.txt"
    path.write_text(text, encoding="utf-8")
    result = run("restore", str(path))
    assert result.returncode == 0 and result.stdout == "keep 1\na\n\n  b\nkeep 2\nkeep 3\n", result
    result = run("restore", "--write", str(path))
    assert result.returncode == 0, result
    assert path.read_text(encoding="utf-8") == "keep 1\na\n\n  b\nkeep 2\nkeep 3\n"


def test_malformed_markers_are_refused(tmp: Path):
    good = block(["a"], ["b"])
    cases = {
        "no END": good.replace(END + "\n", ""),
        "no ORIGINAL line": good.replace(HEAD + "\n", ""),
        "no OVERRIDE line": good.replace(OVERRIDE + "\n", ""),
        "an ORIGINAL line without the #| prefix": good.replace("#| a", "a"),
        "a nested BEGIN": good.replace("b\n", block([], ["c"])),
        "a stray END": good + END + "\n",
        "a stray OVERRIDE line": good + OVERRIDE + "\n",
        "a BEGIN in another form": good.replace("(expires 2026-12-31)", "(until 2026-12-31)"),
        "an impossible date": good.replace("2026-12-31", "2026-02-30"),
        "blocks that disagree": good + block(["x"], ["y"], expires="2027-01-31"),
    }
    accepted = []
    for name, text in cases.items():
        path = tmp / "f.txt"
        path.write_text(text, encoding="utf-8")
        result = run("restore", str(path))
        if result.returncode != 2:
            accepted.append(f"{name} (rc {result.returncode})")
    assert not accepted, "accepted: " + "; ".join(accepted)


# --- expiry ------------------------------------------------------------------

def test_expiry_passes_through_the_last_day_and_fails_the_day_after(tmp: Path):
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(expires="2026-12-31"), encoding="utf-8")
    assert run("expiry", str(path), "--today", "2026-12-17").returncode == 0
    assert run("expiry", str(path), "--today", "2026-12-31").returncode == 0
    late = run("expiry", str(path), "--today", "2027-01-01")
    assert late.returncode == 1 and "expired" in late.stdout + late.stderr, late


def test_expiry_refuses_a_file_without_markers_and_a_bad_date(tmp: Path):
    path = tmp / "Dockerfile"
    path.write_text("FROM scratch\n", encoding="utf-8")
    assert run("expiry", str(path), "--today", "2026-12-17").returncode == 2
    path.write_text(dockerfile(), encoding="utf-8")
    assert run("expiry", str(path), "--today", "2026-13-01").returncode == 2
    assert run("expiry", str(path), "--today", "yesterday").returncode == 2


def test_expiry_uses_today_in_utc_by_default(tmp: Path):
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(expires="2000-01-01"), encoding="utf-8")
    assert run("expiry", str(path)).returncode == 1
    path.write_text(dockerfile(expires="2999-01-01"), encoding="utf-8")
    assert run("expiry", str(path)).returncode == 0


# --- feed: the apk resolve test ------------------------------------------------

def test_feed_reads_the_apk_resolve_test(tmp: Path):
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(), encoding="utf-8")
    out = tmp / "apk.txt"
    cases = [
        # (apk exit code, apk output, expected exit code)
        ("0", "(1/1) Upgrading nodejs-24 (24.22.3-r2 -> 24.24.0-r0)\nOK: 0 MiB in 30 packages\n", 1),
        ("1", "ERROR: unable to select packages:\n  nodejs-24-24.22.3-r2:\n"
              "    breaks: world[nodejs-24>=24.24.0]\n", 0),
        # The same refusal for another version is not this override's answer.
        ("1", "ERROR: unable to select packages:\n    breaks: world[nodejs-24>=24.30.0]\n", 3),
        ("1", "ERROR: https://apk.cgr.dev/chainguard: temporary error (try again later)\n", 3),
        ("125", "docker: Error response from daemon\n", 3),
        ("0", "", 3),
        # The refusal next to anything else is not a clean answer: a mirror
        # warning, another constraint that breaks, an unrelated error, or an
        # exit code that is not apk's refusal.
        ("1", "WARNING: fetching https://apk.cgr.dev/chainguard: temporary error\n"
              "ERROR: unable to select packages:\n    breaks: world[nodejs-24>=24.24.0]\n", 3),
        ("1", "ERROR: unable to select packages:\n    breaks: world[nodejs-24>=24.24.0]\n"
              "  openssl-4.0-libcrypto-4.0.4-r5:\n    breaks: world[openssl-4.0-libcrypto=4.0.4-r0]\n", 3),
        ("1", "ERROR: unable to select packages:\n    breaks: world[nodejs-24>=24.24.0]\n"
              "  icu79-79.1-r3:\n    conflicts: icu79-data-full-79.1-r3\n", 3),
        ("1", "ERROR: https://apk.cgr.dev/chainguard: Permission denied\n"
              "ERROR: unable to select packages:\n    breaks: world[nodejs-24>=24.24.0]\n", 3),
        ("125", "ERROR: unable to select packages:\n    breaks: world[nodejs-24>=24.24.0]\n", 3),
        # docker's own pull lines around a clean refusal are fine.
        ("1", "Unable to find image 'cgr.dev/x' locally\nStatus: Downloaded newer image\n"
              "fetch https://apk.cgr.dev/chainguard/aarch64/APKINDEX.tar.gz\nERROR: unable to select packages:\n"
              "  nodejs-24-24.22.3-r2:\n    breaks: world[nodejs-24>=24.24.0]\n", 0),
    ]
    wrong = []
    for rc, text, expected in cases:
        out.write_text(text, encoding="utf-8")
        result = run("feed", str(path), rc, str(out))
        if result.returncode != expected:
            wrong.append(f"rc {rc} {text[:40]!r}: got {result.returncode}, expected {expected}")
    assert not wrong, "; ".join(wrong)


def test_feed_refuses_a_non_numeric_exit_code_and_unreadable_output(tmp: Path):
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(), encoding="utf-8")
    out = tmp / "apk.txt"
    out.write_text("x\n", encoding="utf-8")
    assert run("feed", str(path), "one", str(out)).returncode == 2
    # Bytes that are not UTF-8 are an input error (2), never "action needed" (1).
    out.write_bytes(b"\xff\xfe broken\n")
    assert run("feed", str(path), "1", str(out)).returncode == 2


def test_the_action_messages_carry_the_rollback_steps(tmp: Path):
    # The tracking issue quotes the first line; the steps must be in the repo,
    # not in a plan outside it, and name the tar port that a restore brings back.
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(expires="2000-01-01"), encoding="utf-8")
    out = tmp / "apk.txt"
    out.write_text("(1/1) Upgrading nodejs-24 (24.22.3-r2 -> 24.24.0-r0)\n", encoding="utf-8")
    for result in (run("feed", str(path), "0", str(out)), run("expiry", str(path))):
        assert result.returncode == 1, result
        first = result.stdout.splitlines()[0]
        assert "node-override-check.py restore --write" in first and "harden-npm-tar" in first, first


# --- floor: the security release gate ------------------------------------------

def index(*releases: tuple[str, bool]) -> str:
    return json.dumps([{"version": v, "security": s, "lts": "Krypton"} for v, s in releases])


def test_floor_fails_on_any_newer_release_of_the_same_major(tmp: Path):
    # Owner ruling R16: any newer 24.x, security flag or not (a fix to a
    # bundled component can ship in a release nodejs.org does not flag).
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(version="24.24.0"), encoding="utf-8")
    data = tmp / "index.json"
    cases = {
        "a newer security release": (index(("v25.4.0", True), ("v24.25.0", True), ("v24.24.0", True)), 1),
        "a newer plain release": (index(("v24.25.0", False), ("v24.24.0", True)), 1),
        "a newer patch release": (index(("v24.24.1", False), ("v24.24.0", True)), 1),
        "a newer security release of another major": (index(("v25.4.0", True), ("v24.24.0", True)), 0),
        "only older releases": (index(("v24.24.0", True), ("v24.22.3", True), ("v24.9.10", True)), 0),
        "a newer security release that sorts lower as text": (
            index(("v24.100.0", True), ("v24.24.0", True)), 1),
    }
    wrong = []
    for name, (text, expected) in cases.items():
        data.write_text(text, encoding="utf-8")
        result = run("floor", str(path), str(data))
        if result.returncode != expected:
            wrong.append(f"{name}: got {result.returncode}, expected {expected}")
    assert not wrong, "; ".join(wrong)


def test_floor_refuses_an_index_it_cannot_trust(tmp: Path):
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(version="24.24.0"), encoding="utf-8")
    data = tmp / "index.json"
    cases = {
        "not JSON": "<html>rate limited</html>",
        "an empty list": "[]",
        "not a list": '{"version": "v24.24.0"}',
        "no entry for the pinned version": index(("v24.25.0", False), ("v24.22.3", True)),
        "a version that is not a version": index(("v24.24.0", True), ("latest", True)),
    }
    accepted = []
    for name, text in cases.items():
        data.write_text(text, encoding="utf-8")
        if run("floor", str(path), str(data)).returncode != 2:
            accepted.append(name)
    assert not accepted, "accepted: " + "; ".join(accepted)


def test_the_installed_version_must_match_the_markers(tmp: Path):
    # A marker bumped without the build (or the other way round) would let the
    # floor vouch for a version the image does not have.
    path = tmp / "Dockerfile"
    path.write_text(dockerfile(version="24.24.0", live_version="24.22.3"), encoding="utf-8")
    data = tmp / "index.json"
    data.write_text(index(("v24.24.0", True)), encoding="utf-8")
    assert run("floor", str(path), str(data)).returncode == 2
    assert run("version", str(path)).returncode == 2
    path.write_text(dockerfile().replace("node_version=24.24.0 && echo fetch", "echo fetch")
                    .replace("node_version=24.24.0 && echo install", "echo install"), encoding="utf-8")
    assert run("version", str(path)).returncode == 2


# --- the real Dockerfile -------------------------------------------------------

def test_the_real_dockerfile_pins_one_version_and_names_its_base_image():
    result = run("version", str(DOCKERFILE))
    assert result.returncode == 0 and re.fullmatch(r"24\.\d+\.\d+\n", result.stdout), result
    image = run("image", str(DOCKERFILE))
    first = DOCKERFILE.read_text(encoding="utf-8")
    builder = [line for line in first.splitlines() if line.startswith("FROM ") and line.endswith(" AS builder")]
    assert len(builder) == 1, builder
    assert image.returncode == 0 and image.stdout == builder[0].split()[1] + "\n", image
    assert re.fullmatch(r"cgr\.dev/chainguard/wolfi-base:latest@sha256:[0-9a-f]{64}\n", image.stdout), image


def test_bad_usage_exits_2():
    for args in ([], ["bogus"], ["expiry"], ["feed", str(DOCKERFILE)], ["floor", str(DOCKERFILE)],
                 ["restore"], ["version"], ["image"], ["expiry", "/nonexistent/Dockerfile"]):
        result = run(*args)
        assert result.returncode == 2, (args, result.returncode, result.stderr)


def print_restored_digests() -> None:
    module = load()
    for name in PRE_OVERRIDE_SHA256:
        text = (REPO / name).read_text(encoding="utf-8")
        print(f'    "{name}": "{digest(module.restore(text))}",')


def main() -> int:
    import inspect

    if sys.argv[1:] == ["--digests"]:
        print_restored_digests()
        return 0
    failed = 0
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, func in tests:
        try:
            if inspect.signature(func).parameters:
                with tempfile.TemporaryDirectory() as tmp:
                    func(Path(tmp))
            else:
                func()
        # SystemExit counts as a failure: an exit inside a test must not end
        # the run as if it passed.
        except (Exception, SystemExit) as exc:
            failed += 1
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
        else:
            print(f"ok   {name}")
    print(f"{len(tests) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
