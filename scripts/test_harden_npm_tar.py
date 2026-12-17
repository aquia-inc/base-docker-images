"""Unit tests for harden-npm-tar.cjs: the tar 8 port of npm and node-gyp.

Hermetic: a fixture filesystem root holds the call sites (built from the
script's own anchors, so the fixtures follow the real upstream text), the
bundled packages and the distro SPDX documents; the replacement tarballs are
made here and pinned with --pins. No network, no npm. Needs node (22 or
later) and tar on PATH. The real npm is covered by the image build (the
script's --self-test) and the nodejs-base container structure tests.

Run with: python3 -B scripts/test_harden_npm_tar.py
"""

import base64
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE / "harden-npm-tar.cjs"
DOCKERFILE = HERE.parent / "Dockerfile.nodejs-base"
NPM = "usr/lib/node_modules/npm"
GYP = "usr/lib/node_modules/node-gyp"


def node_json(expr):
    out = subprocess.run(
        ["node", "-e", f"process.stdout.write(JSON.stringify({expr}))"],
        capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


EDITS = node_json(f"require({json.dumps(str(SCRIPT))}).EDITS")
PINS = node_json(f"require({json.dumps(str(SCRIPT))}).PINS")
STRUCTURE_TEST = HERE.parent / "tests/container-structure/nodejs-base.yaml"

# A stand-in for npm, installed into a fixture tree by the self-test test:
# just enough "pack" and "install" for the self-test to get past its first
# two steps, so every later check runs (and fails, as the fixture has no
# real pacote or node-gyp). Any other command exits 1.
FAKE_NPM = """'use strict'
const fs = require('node:fs')
const path = require('node:path')
const { execFileSync } = require('node:child_process')
const [cmd, ...args] = process.argv.slice(2)
if (cmd === 'pack') {
  const dest = args[args.indexOf('--pack-destination') + 1]
  const m = JSON.parse(fs.readFileSync('package.json', 'utf8'))
  const stage = fs.mkdtempSync(path.join(dest, 'stage-'))
  fs.cpSync('.', path.join(stage, 'package'), { recursive: true })
  execFileSync('tar', ['-czf', path.join(dest, m.name + '-' + m.version + '.tgz'), '-C', stage, 'package'])
} else if (cmd === 'install') {
  const tmp = fs.mkdtempSync(path.join(process.cwd(), 'x-'))
  execFileSync('tar', ['-xzf', args[args.length - 1], '-C', tmp])
  const m = JSON.parse(fs.readFileSync(path.join(tmp, 'package', 'package.json'), 'utf8'))
  fs.mkdirSync('node_modules', { recursive: true })
  fs.renameSync(path.join(tmp, 'package'), path.join('node_modules', m.name))
  for (const bin of Object.values(m.bin || {})) fs.chmodSync(path.join('node_modules', m.name, bin), 0o755)
} else {
  process.exit(1)
}
"""

# FAKE_NPM that takes 5 s for every command: pack and install each stay well
# under an 8 s deadline (about 3 s to spare), the two together do not (about
# 2 s over), so only a deadline over the whole self-test (not one per child)
# stops a run at install.
SLOW_NPM = FAKE_NPM + "Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5000)\n"

# Stand-ins with which every self-test check passes on a fixture tree (a
# healthy run): npm with `stage download`, tar 8's listSync, pacote and
# node-gyp giving the answers the real ones give. They prove the self-test's
# own logic; the image build runs it against the real npm, tar and node-gyp.
HEALTHY_NPM = FAKE_NPM.replace("} else {\n  process.exit(1)\n}", """} else if (cmd === 'stage') {
  fs.writeFileSync('harden-npm-tar-self-1.0.0-' + args[1] + '.tgz', '')
  console.log('harden-npm-tar-self')
} else {
  process.exit(1)
}""")
FAKE_TAR = """'use strict'
exports.listSync = ({ onentry }) => onentry({ path: 'package/package.json',
  bytes: () => Buffer.from(JSON.stringify({ name: 'harden-npm-tar-self' })) })
"""
FAKE_PACOTE = """'use strict'
const fs = require('node:fs')
const path = require('node:path')
const WRONG = 'sha512-' + Buffer.alloc(64).toString('base64')
exports.extract = async (spec, dest, opts) => {
  if (spec.endsWith('/cut.tgz')) throw Object.assign(new Error('cut'), { code: 'ECONNRESET' })
  if (opts.integrity === WRONG || opts.registry) throw Object.assign(new Error('bad'), { code: 'EINTEGRITY' })
  fs.mkdirSync(path.join(dest, 'lib'), { recursive: true })
  fs.writeFileSync(path.join(dest, 'lib', 'a.js'), '')
}
"""
# CUT is what node-gyp does with the download cut off: refuse (exit 1) by
# default; a test replaces it.
FAKE_GYP = """'use strict'
const fs = require('node:fs')
const path = require('node:path')
const arg = n => (process.argv.find(a => a.startsWith('--' + n + '=')) || '').split('=').slice(1).join('=')
const url = arg('dist-url')
if (url.endsWith('gyp-ok')) {
  const d = path.join(arg('devdir'), arg('target'), 'include', 'node')
  fs.mkdirSync(d, { recursive: true })
  fs.writeFileSync(path.join(d, 'node.h'), '')
} else if (url.endsWith('gyp-bad')) {
  process.stderr.write('Error: sum did not match remote\\n')
  process.exitCode = 1
} else {
  CUT
}
"""
GYP_REFUSES = "process.stderr.write('Error: terminated\\n')\n  process.exitCode = 1"
# A grandchild that lets go of the pipes and would run on after its parent.
LEAK = ("require('node:child_process').spawn(process.execPath, "
        "['-e', 'setInterval(() => {}, 1000)', __filename], { stdio: 'ignore' }).unref()\n")

# An npm that never ends and starts a grandchild that never ends either and
# holds its stdout and stderr: killing only the child would leave the
# grandchild running and the pipes open. Both command lines name this file,
# so `pgrep -f <temp dir>` finds whatever is left.
HANG_NPM = """'use strict'
const { spawn } = require('node:child_process')
spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)', __filename], { stdio: 'inherit' })
setInterval(() => {}, 1000)
"""


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def manifest(path, name, version, **extra):
    write(path / "package.json", json.dumps({"name": name, "version": version, **extra}))


def spdx_entry(name, version, rel):
    return {
        "name": name,
        "SPDXID": f"SPDXRef-Package-npm-{name}",
        "versionInfo": version,
        "sourceInfo": f"acquired package info from installed node module manifest file: {rel}/package.json",
        "externalRefs": [
            {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
             "referenceLocator": f"cpe:2.3:a:{name}_project:{name}:{version}:*:*:*:*:node.js:*:*"},
            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
             "referenceLocator": f"pkg:npm/{name}@{version}"},
        ],
    }


def make_root(base, tar_npm="7.5.21", tar_gyp="7.5.23", mini="11.0.7", sbom_tar="7.5.21",
              brace="5.0.12"):
    """A filesystem root as Wolfi installs npm-12 and node-gyp."""
    root = base / "root"
    files = {}
    for edit in EDITS:
        files.setdefault(edit["file"], []).append(edit["old"])
    for rel, olds in files.items():
        write(root / rel, "// upstream head\n" + "\n// between\n".join(olds) + "// upstream tail\n")
    manifest(root / NPM / "node_modules/tar", "tar", tar_npm)
    write(root / NPM / "node_modules/tar/index.js", "old tar\n")
    manifest(root / GYP / "node_modules/tar", "tar", tar_gyp)
    manifest(root / NPM / "node_modules/minimatch", "minimatch", mini)
    manifest(root / NPM / "node_modules/minimatch/node_modules/@isaacs/nonrecursive-glob-match",
             "@isaacs/nonrecursive-glob-match", "1.1.0")
    manifest(root / NPM / "node_modules/brace-expansion", "brace-expansion", brace)
    sbom = root / "var/lib/db/sbom"
    write(sbom / "npm-12-12.2.3-r2.spdx.json", json.dumps({"packages": [
        spdx_entry("tar", sbom_tar, f"{NPM}/node_modules/tar"),
        spdx_entry("minimatch", mini, f"{NPM}/node_modules/minimatch"),
        spdx_entry("semver", "7.7.3", f"{NPM}/node_modules/semver"),
    ]}, indent=2) + "\n")
    write(sbom / "node-gyp-13.1.0-r2.spdx.json", json.dumps({"packages": [
        spdx_entry("tar", tar_gyp, f"{GYP}/node_modules/tar"),
    ]}))
    return root


def make_tarballs(base, tar_version="8.0.5", mini_version="11.0.10", tamper=None, holds=None):
    """The replacement tarballs, and a pins file naming their digests.
    holds maps a package name to the (name, version) its tarball really
    holds, for tarballs that are not what their file name says."""
    out = base / "tarballs"
    out.mkdir()
    pins = {}
    for name, version, deps in (
            ("tar", tar_version, {}),
            ("minimatch", mini_version,
             {"brace-expansion": "^5.0.12", "@isaacs/nonrecursive-glob-match": "^1.1.0"})):
        src = base / f"src-{name}"
        inner_name, inner_version = (holds or {}).get(name, (name, version))
        manifest(src / "package", inner_name, inner_version, dependencies=deps)
        write(src / "package/index.js", f"new {name}\n")
        tgz = out / f"{name}-{version}.tgz"
        subprocess.run(["tar", "-czf", str(tgz), "-C", str(src), "package"], check=True)
        digest = "sha512-" + base64.b64encode(hashlib.sha512(tgz.read_bytes()).digest()).decode()
        pins[name] = {"version": version, "integrity": digest}
    if tamper:
        pins[tamper]["integrity"] = "sha512-" + base64.b64encode(bytes(64)).decode()
    pins_file = base / "pins.json"
    pins_file.write_text(json.dumps(pins))
    return out, pins_file


def command(root, tarballs, pins, *extra):
    return ["node", str(SCRIPT), "--root", str(root), "--tarballs", str(tarballs), "--pins", str(pins), *extra]


def run(root, tarballs, pins, *extra, timeout=None, env=None):
    return subprocess.run(command(root, tarballs, pins, *extra), capture_output=True, text=True,
                          timeout=timeout, env=env)


def make_healthy(base, cut=GYP_REFUSES):
    """A fixture tree on which every self-test check passes: tar and
    minimatch already at the pins (nothing to port or replace), every
    call-site file valid JavaScript, and the stand-ins above."""
    root = make_root(base, tar_npm=PINS["tar"]["version"], tar_gyp=PINS["tar"]["version"],
                     mini=PINS["minimatch"]["version"], sbom_tar=PINS["tar"]["version"])
    for edit in EDITS:
        write(root / edit["file"], "'use strict'\n")
    write(root / NPM / "bin/npm-cli.js", HEALTHY_NPM)
    write(root / NPM / "node_modules/tar/index.js", FAKE_TAR)
    write(root / NPM / "node_modules/pacote/index.js", FAKE_PACOTE)
    write(root / GYP / "bin/node-gyp.js", FAKE_GYP.replace("CUT", cut))
    tarballs, pins = make_tarballs(base)
    return root, tarballs, pins


def processes_under(tmp):
    """pgrep -f for processes whose command line names the temp directory;
    returncode 1 means none is left."""
    return subprocess.run(["pgrep", "-fl", tmp], capture_output=True, text=True)


def gone(tmp, seconds=10):
    """Wait (bounded) for every process under tmp to be gone: a killed
    process can take a moment to be reaped."""
    end = time.monotonic() + seconds
    left = processes_under(tmp)
    while left.returncode == 0 and time.monotonic() < end:
        time.sleep(0.2)
        left = processes_under(tmp)
    return left


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def version(root, rel):
    return json.loads((root / rel / "package.json").read_text())["version"]


def call_sites(root):
    """The text of every call-site file, by path."""
    return {edit["file"]: (root / edit["file"]).read_text() for edit in EDITS}


def port_by_hand(root, files):
    """Apply the port's own edits to the named call-site files, as a tree
    that an earlier run (or upstream) already moved to tar 8 would hold."""
    for edit in EDITS:
        if edit["file"] in files:
            target = root / edit["file"]
            target.write_text(target.read_text().replace(edit["old"], edit["new"], 1))


def test_ports_every_call_site_replaces_the_packages_and_keeps_the_sbom_true():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        result = run(root, tarballs, pins)
        assert result.returncode == 0, result.stderr
        for edit in EDITS:
            text = (root / edit["file"]).read_text()
            assert edit["new"] in text, edit["file"]
            assert "harden-npm-tar" in edit["new"], "each port names the script"
        assert version(root, f"{NPM}/node_modules/tar") == "8.0.5"
        assert version(root, f"{GYP}/node_modules/tar") == "8.0.5"
        assert version(root, f"{NPM}/node_modules/minimatch") == "11.0.10"
        # Only the package is replaced: its old files go, its nested
        # node_modules (a dependency the SBOM lists) stays.
        assert (root / NPM / "node_modules/tar/index.js").read_text() == "new tar\n"
        assert version(root, f"{NPM}/node_modules/minimatch/node_modules/@isaacs/nonrecursive-glob-match") == "1.1.0"
        npm_sbom = json.loads((root / "var/lib/db/sbom/npm-12-12.2.3-r2.spdx.json").read_text())
        by_name = {p["name"]: p for p in npm_sbom["packages"]}
        assert by_name["tar"]["versionInfo"] == "8.0.5"
        assert [r["referenceLocator"] for r in by_name["tar"]["externalRefs"]] == [
            "cpe:2.3:a:tar_project:tar:8.0.5:*:*:*:*:node.js:*:*", "pkg:npm/tar@8.0.5"]
        assert by_name["minimatch"]["versionInfo"] == "11.0.10"
        assert by_name["semver"]["versionInfo"] == "7.7.3", "an unrelated entry is untouched"
        gyp_sbom = json.loads((root / "var/lib/db/sbom/node-gyp-13.1.0-r2.spdx.json").read_text())
        assert gyp_sbom["packages"][0]["versionInfo"] == "8.0.5"
        assert "3 SBOM entries updated" in result.stdout
        # Each SPDX file keeps its layout: the indented one stays indented
        # with its final newline, the one-line one gets no newline added.
        npm_text = (root / "var/lib/db/sbom/npm-12-12.2.3-r2.spdx.json").read_text()
        assert npm_text.startswith('{\n  "packages": [\n    {\n') and npm_text.endswith("}\n")
        assert not (root / "var/lib/db/sbom/node-gyp-13.1.0-r2.spdx.json").read_text().endswith("\n")


def test_a_second_run_changes_nothing():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        assert run(root, tarballs, pins).returncode == 0
        before = snapshot(root)
        again = run(root, tarballs, pins)
        assert again.returncode == 0, again.stderr
        assert snapshot(root) == before
        assert "no call site to port" in again.stdout


def test_a_drifted_call_site_stops_the_run_and_changes_nothing():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        # Upstream rewrites the last call site; the earlier ones still match.
        last = EDITS[-1]
        target = root / last["file"]
        target.write_text(target.read_text().replace(last["old"], "// rewritten upstream\n"))
        before = snapshot(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 1
        assert "found 0 times" in result.stderr and last["file"] in result.stderr
        assert snapshot(root) == before


def test_a_tarball_that_does_not_match_its_pin_changes_nothing():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base, tamper="minimatch")
        before = snapshot(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 1
        assert re.search(r"minimatch-11\.0\.10\.tgz: integrity .* is not the pinned", result.stderr)
        assert snapshot(root) == before


def test_an_sbom_entry_for_another_version_changes_nothing():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base, sbom_tar="7.5.20"), make_tarballs(base)
        before = snapshot(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 1
        assert "is 7.5.20, expected 7.5.21" in result.stderr
        assert snapshot(root) == before


def test_a_missing_dependency_of_the_new_minimatch_changes_nothing():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        (root / NPM / "node_modules/brace-expansion/package.json").unlink()
        before = snapshot(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 1
        assert "dependency brace-expansion is not installed" in result.stderr
        assert snapshot(root) == before


def test_a_newer_major_tar_than_the_pin_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base, tar_npm="9.0.0"), make_tarballs(base)
        result = run(root, tarballs, pins)
        assert result.returncode == 1
        assert "a newer major than the pin" in result.stderr


def test_npm_already_on_tar_8_needs_no_port():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root = make_root(base, tar_npm="8.0.5", tar_gyp="8.0.5", mini="11.0.10", sbom_tar="8.0.5")
        tarballs, pins = make_tarballs(base)
        before = snapshot(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 0, result.stderr
        assert "no call site to port" in result.stdout
        assert snapshot(root) == before, "call sites of a tar 8 npm are never touched"


def test_the_caret_range_of_a_dependency_is_enforced_at_both_ends():
    # minimatch 11.0.10 needs brace-expansion ^5.0.12: below the range and
    # the next major are refused before anything changes; the lowest
    # version in the range and a later minor are accepted.
    for brace, accepted in (("5.0.11", False), ("6.0.0", False), ("5.0.12", True), ("5.9.0", True)):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root, (tarballs, pins) = make_root(base, brace=brace), make_tarballs(base)
            before = snapshot(root)
            result = run(root, tarballs, pins)
            if accepted:
                assert result.returncode == 0, (brace, result.stderr)
            else:
                assert result.returncode == 1, (brace, result.stdout)
                assert f"brace-expansion@{brace} does not satisfy ^5.0.12" in result.stderr, brace
                assert snapshot(root) == before, brace


def test_a_replaced_package_without_an_sbom_entry_changes_nothing():
    # The distro rewords the entry of npm's tar: the script cannot keep the
    # SBOM true for it, so it refuses before the first write.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        sbom = root / "var/lib/db/sbom/npm-12-12.2.3-r2.spdx.json"
        sbom.write_text(sbom.read_text().replace(
            f"installed node module manifest file: {NPM}/node_modules/tar/package.json",
            f"node module manifest (installed) {NPM}/node_modules/tar/package.json"))
        before = snapshot(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 1, result.stdout
        assert f"no SPDX entry in var/lib/db/sbom names {NPM}/node_modules/tar/package.json" in result.stderr
        assert snapshot(root) == before


def test_a_bundled_tar_8_below_the_pin_stops_the_run():
    # npm and node-gyp ship tar 8.0.4 with their own tar 8 call sites: the
    # tar 7 anchors are gone, so the script refuses (fail closed) rather
    # than swap the bundled tar under code it has not checked.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root = make_root(base, tar_npm="8.0.4", tar_gyp="8.0.4", sbom_tar="8.0.4")
        tarballs, pins = make_tarballs(base)
        for rel in {edit["file"] for edit in EDITS}:
            write(root / rel, "// upstream code written for tar 8\n")
        before = snapshot(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 1, result.stdout
        assert "found 0 times" in result.stderr
        assert snapshot(root) == before


def test_call_sites_already_ported_are_left_alone_and_tar_still_replaced():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        port_by_hand(root, {edit["file"] for edit in EDITS})
        before = call_sites(root)
        result = run(root, tarballs, pins)
        assert result.returncode == 0, result.stderr
        assert call_sites(root) == before, "a ported call site is never edited again"
        assert result.stdout.count("already ported:") == len(EDITS)
        assert version(root, f"{NPM}/node_modules/tar") == "8.0.5"
        assert version(root, f"{GYP}/node_modules/tar") == "8.0.5"


def test_a_partly_ported_tree_gets_the_rest_ported():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        (base / "full").mkdir()
        (base / "part").mkdir()
        full = make_root(base / "full")
        assert run(full, *make_tarballs(base / "full")).returncode == 0
        part = make_root(base / "part")
        port_by_hand(part, {EDITS[0]["file"]})
        result = run(part, *make_tarballs(base / "part"))
        assert result.returncode == 0, result.stderr
        assert call_sites(part) == call_sites(full)


def test_a_leftover_tar_7_call_site_next_to_the_port_is_ported_too():
    # A file that holds the port and, elsewhere, the tar 7 call site again:
    # it is not "already ported" - the leftover is ported, none remains.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        gyp = next(edit for edit in EDITS if edit["file"].startswith(GYP))
        port_by_hand(root, {gyp["file"]})
        target = root / gyp["file"]
        target.write_text(target.read_text() + gyp["old"])
        result = run(root, tarballs, pins)
        assert result.returncode == 0, result.stderr
        assert gyp["old"] not in target.read_text()


def test_a_tarball_that_holds_another_package_or_version_changes_nothing():
    # The digest matches the pin, but the package inside is not the one
    # (or not the version) the file name and the pin say.
    for holds, message in (({"tar": ("notar", "8.0.5")}, "tar tarball holds package notar"),
                           ({"tar": ("tar", "8.0.4")}, "tar tarball is 8.0.4, not 8.0.5")):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root, (tarballs, pins) = make_root(base), make_tarballs(base, holds=holds)
            before = snapshot(root)
            result = run(root, tarballs, pins)
            assert result.returncode == 1, (holds, result.stdout)
            assert message in result.stderr, (holds, result.stderr)
            assert snapshot(root) == before, holds


def test_the_self_test_runs_every_check_and_fails_the_run_when_one_fails():
    # A fixture tree has a stand-in npm but no real pacote, node-gyp or tar,
    # so the self-test gets past npm pack and install and every later check
    # fails: the run must reach and log each of them, then exit 1.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        write(root / NPM / "bin/npm-cli.js", FAKE_NPM)
        result = run(root, tarballs, pins, "--self-test")
        assert result.returncode == 1, result.stdout
        assert "self-test ok: npm pack and npm install a package" in result.stdout, result.stdout
        failed = result.stdout.count("self-test FAILED:")
        assert failed >= 15, result.stdout
        assert f"self-test: {failed} check(s) failed" in result.stderr, result.stderr
        assert "every check passed" not in result.stdout


def test_a_healthy_self_test_passes_within_the_default_deadline():
    # Every check passes on the stand-ins: exit 0 in seconds, with the
    # owner's 300 s deadline, and nothing left running. (A timer left armed
    # would hold the run open up to the deadline: hence the time bound.)
    with tempfile.TemporaryDirectory() as tmp:
        root, tarballs, pins = make_healthy(pathlib.Path(tmp))
        started = time.monotonic()
        try:
            result = run(root, tarballs, pins, "--self-test", timeout=60)
            elapsed = time.monotonic() - started
            left = gone(tmp)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert "self-test FAILED" not in result.stdout, result.stdout
        assert "self-test: every check passed in " in result.stdout, result.stdout
        assert "(deadline 300 s)" in result.stdout, result.stdout
        assert elapsed < 30, elapsed
        assert left.returncode == 1, left.stdout


def test_nothing_a_child_leaves_running_outlives_a_passing_self_test():
    # npm starts a grandchild that lets go of the pipes and runs on: the run
    # still passes, and the grandchild is killed with its parent's group.
    with tempfile.TemporaryDirectory() as tmp:
        root, tarballs, pins = make_healthy(pathlib.Path(tmp))
        write(root / NPM / "bin/npm-cli.js", HEALTHY_NPM + LEAK)
        try:
            result = run(root, tarballs, pins, "--self-test", timeout=60)
            left = gone(tmp)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert left.returncode == 1, left.stdout


def test_a_node_gyp_killed_by_a_signal_refuses_nothing():
    # A node-gyp killed by a signal on the cut-off download has no exit code:
    # that is not a refusal, so the check fails and so does the run.
    with tempfile.TemporaryDirectory() as tmp:
        root, tarballs, pins = make_healthy(pathlib.Path(tmp), cut="process.kill(process.pid, 'SIGKILL')")
        try:
            result = run(root, tarballs, pins, "--self-test", timeout=60)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert ("self-test FAILED: node-gyp refuses a headers download cut off on an entry boundary "
                "(signal SIGKILL") in result.stdout, result.stdout
        assert "every check passed" not in result.stdout


def test_a_system_tar_that_does_not_return_is_stopped_at_the_deadline():
    # The self-test runs the system tar to make its fixtures: one that hangs
    # (here with a helper it started, as tar -z starts a decompressor) is
    # killed at the deadline with its whole group, not waited for. Both
    # command lines name the temp dir, so a leftover would be seen.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, tarballs, pins = make_healthy(base)
        real_tar = shutil.which("tar")
        hang = f"{shutil.which('node')} -e 'setInterval(() => {{}}, 1000)' \"$0\""
        write(base / "bin/tar", f'#!/bin/sh\nfor a in "$@"; do last="$a"; done\n'
                                f'case "$last" in */unpacked) {hang} & exec {hang} ;; esac\n'
                                f'exec {real_tar} "$@"\n')
        (base / "bin/tar").chmod(0o755)
        env = {**os.environ, "PATH": f"{base / 'bin'}{os.pathsep}{os.environ['PATH']}"}
        started = time.monotonic()
        try:
            result = run(root, tarballs, pins, "--self-test", "--self-test-deadline", "6", timeout=60, env=env)
            elapsed = time.monotonic() - started
            left = gone(tmp)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert "self-test: stopped at the 6 s deadline while running tar -xzf" in result.stderr, result.stderr
        assert elapsed < 20, elapsed
        assert left.returncode == 1, left.stdout


def test_a_tar_listsync_that_does_not_return_is_stopped_at_the_deadline():
    # tar 8's listSync runs in a child, so a loop in the ported tar is bounded
    # by the deadline too.
    with tempfile.TemporaryDirectory() as tmp:
        root, tarballs, pins = make_healthy(pathlib.Path(tmp))
        write(root / NPM / "node_modules/tar/index.js", "exports.listSync = () => { for (;;) {} }\n")
        started = time.monotonic()
        try:
            result = run(root, tarballs, pins, "--self-test", "--self-test-deadline", "6", timeout=60)
            elapsed = time.monotonic() - started
            left = gone(tmp)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert "self-test: stopped at the 6 s deadline while running node list-child.cjs" in result.stderr, result.stderr
        assert elapsed < 20, elapsed
        assert left.returncode == 1, left.stdout


def test_the_deadline_message_names_the_child_and_the_checks_already_failed():
    # A call site that no longer parses fails its check; then pacote hangs.
    # The message names pacote's child (the head of its long command line)
    # and the failed check.
    with tempfile.TemporaryDirectory() as tmp:
        root, tarballs, pins = make_healthy(pathlib.Path(tmp))
        broken = EDITS[0]["file"]
        write(root / broken, "this is not javascript {\n")
        write(root / NPM / "node_modules/pacote/index.js",
              "exports.extract = () => new Promise(() => setInterval(() => {}, 1000))\n")
        try:
            result = run(root, tarballs, pins, "--self-test", "--self-test-deadline", "8", timeout=60)
            left = gone(tmp)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert "self-test: stopped at the 8 s deadline while running node pacote-child.cjs" in result.stderr, result.stderr
        assert f"; checks already failed: {broken} parses (" in result.stderr, result.stderr
        assert left.returncode == 1, left.stdout


def test_the_self_test_stops_at_one_deadline_for_the_whole_run():
    # pack and install take 5 s each: each is under the 8 s deadline, the two
    # together are not. An overall deadline stops the run during install; a
    # per-child timeout would let both finish and run every later check.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        write(root / NPM / "bin/npm-cli.js", SLOW_NPM)
        started = time.monotonic()
        try:
            result = run(root, tarballs, pins, "--self-test", "--self-test-deadline", "8", timeout=60)
            elapsed = time.monotonic() - started
            left = gone(tmp)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert "self-test: stopped at the 8 s deadline while running node npm-cli.js install" in result.stderr, result.stderr
        assert "self-test ok: npm pack and npm install a package" not in result.stdout, result.stdout
        assert "every check passed" not in result.stdout
        assert elapsed < 20, elapsed
        assert left.returncode == 1, left.stdout


def test_a_hung_child_and_its_grandchild_are_killed_at_the_deadline():
    # npm hangs and its grandchild holds the pipes: the run must still end at
    # the deadline, exit 1 and leave no process of either behind.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        root, (tarballs, pins) = make_root(base), make_tarballs(base)
        write(root / NPM / "bin/npm-cli.js", HANG_NPM)
        started = time.monotonic()
        try:
            result = run(root, tarballs, pins, "--self-test", "--self-test-deadline", "2", timeout=60)
            elapsed = time.monotonic() - started
            left = gone(tmp)
        finally:
            subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert "self-test: stopped at the 2 s deadline while running node npm-cli.js pack" in result.stderr, result.stderr
        assert elapsed < 20, elapsed
        assert left.returncode == 1, left.stdout


def test_a_self_test_stopped_by_a_signal_leaves_no_child_running():
    # SIGINT (Ctrl-C), SIGTERM or SIGHUP to the script while npm hangs: the
    # script dies of that same signal and takes every child and grandchild
    # with it.
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root, (tarballs, pins) = make_root(base), make_tarballs(base)
            write(root / NPM / "bin/npm-cli.js", HANG_NPM)
            # A script killed by a signal cannot remove its work directory:
            # keep it inside this test's temp dir.
            proc = subprocess.Popen(command(root, tarballs, pins, "--self-test"),
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    env={**os.environ, "TMPDIR": tmp})
            try:
                npm_cli = str(root / NPM / "bin/npm-cli.js")
                end = time.monotonic() + 20
                while processes_under(npm_cli).returncode != 0 and time.monotonic() < end:
                    time.sleep(0.2)
                # The hung npm must be running, or the signal would prove nothing.
                seen = processes_under(npm_cli).returncode == 0
                time.sleep(0.5)
                proc.send_signal(sig)
                code = proc.wait(timeout=10)
                left = gone(tmp)
            finally:
                proc.kill()
                subprocess.run(["pkill", "-KILL", "-f", tmp], capture_output=True)
            assert seen, sig
            assert code == -sig, (sig, code)
            assert left.returncode == 1, (sig, left.stdout)


def test_the_structure_test_expects_the_pinned_versions():
    # A pin bump must move the image's version check with it.
    def escape(version):
        return version.replace(".", "\\\\.")
    tar, mini = escape(PINS["tar"]["version"]), escape(PINS["minimatch"]["version"])
    assert f'"^{tar} {tar} {mini}\\\\n?$"' in STRUCTURE_TEST.read_text()


def test_bad_usage_exits_2():
    for args in (["--bogus"], ["--root"], ["--pins"], ["--self-test-deadline"],
                 ["--self-test-deadline", "0"], ["--self-test-deadline", "5m"],
                 ["--self-test-deadline", "-1"], ["--self-test-deadline", "3601"]):
        result = subprocess.run(["node", str(SCRIPT), *args], capture_output=True, text=True)
        assert result.returncode == 2 and "usage:" in result.stderr, args


# BEGIN TEMP-UPSTREAM-OVERRIDE nodejs-24 -> Node.js 24.24.0 (expires 2026-12-31)
# ORIGINAL (restore verbatim on rollback):
#| def test_the_image_runs_it_with_the_self_test_and_the_real_pins():
#|     text = DOCKERFILE.read_text()
#|     assert "COPY scripts/harden-npm-tar.cjs /tmp/harden-npm-tar.cjs\n" in text
#|     runs = [line for line in text.splitlines() if "harden-npm-tar.cjs" in line and line.startswith("RUN")]
#|     assert runs == ["RUN node /tmp/harden-npm-tar.cjs --self-test && rm -f /tmp/harden-npm-tar.cjs"]
#|     # The test-only options would let the build skip the pinned downloads or
#|     # move the self-test deadline the owner set.
#|     for option in ("--pins", "--tarballs", "--self-test-deadline"):
#|         assert option not in text, option
# OVERRIDE:
def test_the_image_runs_it_with_the_self_test_and_the_real_pins():
    # During the override npm and node-gyp are not in the image, so nothing
    # runs the port: no live line may call it. Its COPY and RUN wait in the
    # Dockerfile's ORIGINAL block and are checked as they will be after the
    # rollback, read through the rollback itself, so a commented copy that
    # merely contains the right text cannot pass.
    import importlib.util
    spec = importlib.util.spec_from_file_location("node_override_check", HERE / "node-override-check.py")
    override = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(override)
    text = DOCKERFILE.read_text()
    live = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in live if "harden-npm-tar" in line], "the port runs during the override"
    assert override.blocks(text), "no override block: restore the ORIGINAL test"
    text = override.restore(text)
    assert "COPY scripts/harden-npm-tar.cjs /tmp/harden-npm-tar.cjs\n" in text
    runs = [line for line in text.splitlines() if "harden-npm-tar.cjs" in line and line.startswith("RUN")]
    assert runs == ["RUN node /tmp/harden-npm-tar.cjs --self-test && rm -f /tmp/harden-npm-tar.cjs"]
    # The test-only options would let the build skip the pinned downloads or
    # move the self-test deadline the owner set.
    for option in ("--pins", "--tarballs", "--self-test-deadline"):
        assert option not in text, option
# END TEMP-UPSTREAM-OVERRIDE nodejs-24


if __name__ == "__main__":
    import sys
    import traceback
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    failed = []
    for name, fn in tests:
        try:
            fn()
        # SystemExit counts as a failure (an exit inside a test must not end
        # the run as if it passed); Ctrl-C still stops the run.
        except (Exception, SystemExit):
            failed.append(name)
            print(f"FAIL {name}")
            traceback.print_exc()
        else:
            print(f"ok   {name}")
    print(f"{len(tests) - len(failed)} passed, {len(failed)} failed")
    if failed:
        sys.exit(1)
