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
import pathlib
import re
import subprocess
import tempfile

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


def make_root(base, tar_npm="7.5.21", tar_gyp="7.5.23", mini="11.0.7", sbom_tar="7.5.21"):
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
    manifest(root / NPM / "node_modules/brace-expansion", "brace-expansion", "5.0.12")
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


def make_tarballs(base, tar_version="8.0.5", mini_version="11.0.10", tamper=None):
    """The replacement tarballs, and a pins file naming their digests."""
    out = base / "tarballs"
    out.mkdir()
    pins = {}
    for name, version, deps in (
            ("tar", tar_version, {}),
            ("minimatch", mini_version,
             {"brace-expansion": "^5.0.12", "@isaacs/nonrecursive-glob-match": "^1.1.0"})):
        src = base / f"src-{name}"
        manifest(src / "package", name, version, dependencies=deps)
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


def run(root, tarballs, pins, *extra):
    return subprocess.run(
        ["node", str(SCRIPT), "--root", str(root), "--tarballs", str(tarballs), "--pins", str(pins), *extra],
        capture_output=True, text=True)


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def version(root, rel):
    return json.loads((root / rel / "package.json").read_text())["version"]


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


def test_bad_usage_exits_2():
    result = subprocess.run(["node", str(SCRIPT), "--bogus"], capture_output=True, text=True)
    assert result.returncode == 2 and "usage:" in result.stderr


def test_the_image_runs_it_with_the_self_test_and_the_real_pins():
    text = DOCKERFILE.read_text()
    assert "COPY scripts/harden-npm-tar.cjs /tmp/harden-npm-tar.cjs\n" in text
    runs = [line for line in text.splitlines() if "harden-npm-tar.cjs" in line and line.startswith("RUN")]
    assert runs == ["RUN node /tmp/harden-npm-tar.cjs --self-test && rm -f /tmp/harden-npm-tar.cjs"]
    # The test-only options would let the build skip the pinned downloads.
    assert "--pins" not in text and "--tarballs" not in text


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
