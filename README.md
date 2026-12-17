
# Aquia Base Docker Images

This repository contains Dockerfiles and releases of hardened Aquia Base Docker Images.

[![Latest Repository Release](https://img.shields.io/github/v/release/aquia-inc/base-docker-images?label=Latest%20Repository%20Release&style=for-the-badge&logo=github)](https://github.com/aquia-inc/base-docker-images/releases/latest) [![Repository Release Date](https://img.shields.io/github/release-date/aquia-inc/base-docker-images?label=Repository%20Release%20Date&style=for-the-badge&logo=calendar)](https://github.com/aquia-inc/base-docker-images/releases/latest)

![Many Dockerfiles](dockerfiledotfinaldotv2dotfinallyfinal-v0-l7sfec8j2v5e1.png.webp)

## WiP

This repository is a work in progress, but the produced images are considered stable, unless otherwise noted below.

These images are **scanned daily and rebuilt whenever a fixable vulnerability is found**, so a quiet day means the published images were already clean rather than stale. Package fixes usually ship as apk updates with no base-image change, so the rebuild is driven by the scan result rather than by base-image freshness.

**Ensure you are using the `--pull` flag in your build scripts/CI/CD to pick up the latest CVE fixes.**

## Available Images

[![FIPS 140-3 Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/fips-140-3/*&label=fips-140-3&style=for-the-badge&logo=lock&color=darkgreen)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Ffips-140-3-linux-amd64) 

[![Go 1.26 Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/go-base/*&label=go-base&style=for-the-badge&logo=go&color=00ADD8)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fgo-base-linux-amd64) 

[![Go 1.27 Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/go-base-1.27/*&label=go-base-1.27&style=for-the-badge&logo=go&color=00ADD8)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fgo-base-1.27-linux-amd64) 

[![Nginx Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/nginx-base/*&label=nginx-base&style=for-the-badge&logo=nginx&color=009639)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fnginx-base-linux-amd64) 

[![Node.js v24.x Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/nodejs-base/*&label=nodejs-base&style=for-the-badge&logo=nodedotjs&color=339933)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-base-linux-amd64) 

[![OpenJDK 17 Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/openjdk17-base/*&label=openjdk17-base&style=for-the-badge&logo=openjdk&color=ED8B00)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fopenjdk17-base-linux-amd64) 

[![Python 3.13 Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/python-base/*&label=python-base&style=for-the-badge&logo=python&color=3776AB)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fpython-base-linux-amd64) 

[![Wolfi Base](https://img.shields.io/github/v/tag/aquia-inc/base-docker-images?filter=release/wolfi-base/*&label=wolfi-base&style=for-the-badge&logo=linux&color=FCC624)](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fwolfi-base-linux-amd64) 
 
### Latest linux/amd64 Releases

* [fips-140-3-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Ffips-140-3-linux-amd64)
* [go-base-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fgo-base-linux-amd64)
* [go-base-1.27-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fgo-base-1.27-linux-amd64)
* [nginx-base-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fnginx-base-linux-amd64)
* [nodejs-base-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-base-linux-amd64)
* [openjdk17-base-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fopenjdk17-base-linux-amd64)
* [python-base-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fpython-base-linux-amd64)
* [wolfi-base-linux-amd64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fwolfi-base-linux-amd64)

### Latest linux/arm64 Releases

* [fips-140-3-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Ffips-140-3-linux-arm64)
* [go-base-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fgo-base-linux-arm64)
* [go-base-1.27-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fgo-base-1.27-linux-arm64)
* [nginx-base-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fnginx-base-linux-arm64)
* [nodejs-base-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-base-linux-arm64)
* [openjdk17-base-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fopenjdk17-base-linux-arm64)
* [python-base-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fpython-base-linux-arm64)
* [wolfi-base-linux-arm64](https://github.com/aquia-inc/base-docker-images/pkgs/container/base-docker-images%2Fwolfi-base-linux-arm64)

## Hardening

Images are considered hardened when they do not contain fixable-today CVE vulnerabilities of the following severities: CRITICAL, HIGH, MEDIUM. They are based on [wolfi-base](<https://edu.chainguard.dev/open-source/wolfi/overview/>) from Chainguard. We use Renovate to automatically update each of these base images to the most recently published image ([`latest`](https://edu.chainguard.dev/chainguard/chainguard-images/reference/wolfi-base/tags_history/)).

### Accepted risks (time-boxed)

The Trivy gate runs at a MEDIUM severity floor with `ignore-unfixed`, so a finding normally blocks a build only when a fixed package actually exists. Occasionally an advisory names a fixed version that the distribution has not packaged yet: the finding counts as "fixed" and blocks the build, but no rebuild can clear it because the fixed package cannot be installed.

Those cases are recorded in [`.trivyignore.yaml`](./.trivyignore.yaml). Every entry carries a mandatory `expired_at` date which Trivy enforces - once the date passes the finding fails builds again, so an ignore cannot quietly become permanent.

An entry is an accepted risk, never a fix, and it is only justified while no fixed package is installable. As soon as the distribution ships a fix the entry is removed, because an ignore left in place would then mask a finding that is genuinely fixable.

**There are currently no accepted risks.** `.trivyignore.yaml` is empty and every image is expected to pass the gate on its own merit.

## Current Language Versions

* **Go**: 1.26.x (go-base, from wolfi-base with the go-1.26 package)
* **Go**: 1.27.x (go-base-1.27, from wolfi-base with the go-1.27 package)
<!-- # BEGIN TEMP-UPSTREAM-OVERRIDE nodejs-24 -> Node.js 24.24.0 (expires 2026-12-31) -->
<!-- # ORIGINAL (restore verbatim on rollback): -->
<!-- #| * **Node.js**: 24.x with npm 12.x (from wolfi-base with nodejs/npm packages). npm and node-gyp run on tar 8, and npm on a patched minimatch: the tar fixes of 2026-11-28 exist only in tar 8, which npm does not use yet, so `scripts/harden-npm-tar.cjs` ports their tar call sites at build time, installs the pinned, digest-verified packages, keeps the distro SBOM true, and self-tests the result before the image is published: npm pack and install, integrity refusal over HTTP, from a registry and past the end of an archive (no crash), and node-gyp's headers checksum, all within one 5-minute deadline. It refuses to run if a new npm changed one of those call sites. -->
<!-- # OVERRIDE: -->
* **Node.js**: 24.24.0, temporarily the official Node.js binary from nodejs.org (verified against the release's signed checksums) instead of Chainguard's nodejs-24 package, which lags the 24.24.0 security release. The image has `node` and yarn 1.22.x; **npm, npx, node-gyp and corepack are not included** until Chainguard publishes nodejs-24 24.24.0 or later. Install packages in a build stage with your own pinned npm, or use yarn. The scheduled `node-override-check` workflow tracks when the override ends.
<!-- # END TEMP-UPSTREAM-OVERRIDE nodejs-24 -->
* **Python**: 3.13.x (from wolfi-base with the python-3.13 package)
* **OpenJDK**: 17.x with Maven 3.9.8 (from wolfi-base with openjdk-17 package)
* **Wolfi Base**: Latest minimal Linux distribution
* **FIPS 140-3 Base** (`fips-140-3`): CMVP-validated OpenSSL FIPS Provider 3.1.2 (FIPS 140-3, cert #4985, sunset 2030-03-10), module-only on wolfi-base. User-affirmed per CMVP Management Manual 7.9.2 - NOT "FIPS validated on Wolfi". See [FIPS.md](./FIPS.md). ([beta](#beta-images))
* **Nginx**: 1.29.x with headers-more module (custom build)

`fips-base` is no longer listed above: it was retired on 2026-09-21 when its FIPS 140-2 certificates reached their NIST sunset date, and is no longer built. Its tags were republished onto `fips-140-3`, so existing `FROM ...fips-base...` references keep working unchanged. The reasoning, the per-tag mapping and the two compatibility caveats are in [FIPS-enabled base images](#fips-enabled-base-images) and [FIPS.md](./FIPS.md).

### Recommended Version Pinning

The images are tagged with [Semantic Versioning](https://semver.org/) and also with the installed language's major (i.e. `python-base:3`, `nodejs-base:24`) and major + minor (i.e. `python-base:3.13`, `go-base:1.26`, `nodejs-base:24.18`) versions (currently implemented for Python, Node.js, OpenJDK, and Go).

If you want to ensure that your image's installed language is not updated to a potentially non-backwards-compatible version, you can pin the version of the image you are using to the specific version of the language you want - i.e. `python-base:3.13` or `nodejs-base:24.18`.

Note, however, that due to the limitations of our using Chainguard's free tier, we can only keep the latest wolfi-base image up-to-date, so once wolfi-base moves to python 3.14 or nodejs 25 for example, the python-base:3.13 or nodejs-base:24.18 will no longer be automatically patched by our workflows.

On the other hand, pinning your image to `python-base:3` or `nodejs-base:24` for example, allows you to receive all security updates within that major version, but it will also force you to upgrade to the next minor version whenever wolfi-base is updated to that version of the language.

Both choices have tradeoffs and is a decision you need to make based on your project's needs.

The non-language-specific images, such as the `nginx-base` and `wolfi-base` images can be pinned to `:latest`, as they are unlikely to bring backwards-incompatible changes to your workloads.

### Image Retention

Old releases are removed from the registry. From **2026-10-26**, each image
keeps:

- its newest **30** releases, and
- every release from the last **90 days**,

whichever keeps more. Older releases are deleted along with their signatures
and attestations. Old releases are frozen at the vulnerabilities they had when
they were built, so leaving them pullable only exposes whoever still uses
them.

These tags are never removed: `:latest`, the major and major.minor tags that
still receive updates (for example `python-base:3.13`, `fips-base:fips3.1`),
and the frozen or retired tags described in [FIPS.md](FIPS.md).

A major.minor tag stops receiving updates once its version line ends, for
example `nodejs-base:24.9` after Node.js 24.10 shipped. When the image it
points at falls outside the window, the tag is retired: it is replaced by a
small image that fails with a message naming the tag to use instead, so a
build fails with an explanation rather than keep pulling an image that is
never patched again.

If you pin an exact release such as `python-base:v1.1.487`, it will stop
resolving once it falls outside the window. Pin a major.minor tag or
`:latest` instead, and build with `--pull` so you pick up each rebuild.

GitHub releases and git tags are kept as the historical and provenance
record, even after the image they describe has been removed.

## How to Use

### Ensure your base image is always fresh

By default, docker build will use a cached version of a base image if it already exists in the build environment. Because your Dockerfile uses mutable tags like :latest, there's a risk that your CI/CD pipeline could use a stale base image, potentially missing critical security patches.

To prevent this, you should add the `--pull` flag to your `docker build` command. This flag explicitly tells Docker to always attempt to pull a newer version of the base image from the remote registry before starting the build.

**In your CI/CD pipelines, always use:**

```shell
docker build --pull -t your-app .
```

**In your Dockerfile:**

```dockerfile
FROM ghcr.io/aquia-inc/base-docker-images/<image-name>:latest
```

### Verify an Image's Signature

Every tag a release publishes is signed before it is applied: the per-architecture images (`<image>-linux-amd64`, `<image>-linux-arm64`), the multi-arch `<image>` tags and the `fips-base` tracking tags. This holds for releases from 2026-10-08 on; earlier multi-arch and `fips-base` releases were published unsigned, as were the end-of-life markers and the frozen `fips-base:2.0.0` cutover tags. Verify with **cosign v3**. A v2 client cannot see v3 signatures and reports "no signatures found" against a correctly signed image.

```shell
cosign verify \
  --certificate-identity-regexp "^https://github.com/aquia-inc/base-docker-images/.github/workflows/publish-base-images.yml@refs/tags/release/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/aquia-inc/base-docker-images/python-base:latest
```

The identity names the publish workflow running for a release tag, which is the only place this repository signs. A signature made by any other workflow, or by this one on a branch or a pull request, does not match it.

The `:unsigned-staging` tag is internal: it is where a multi-arch index is assembled before it is signed. Never pull it.

### Authenticating to GHCR

While these images are public and can be pulled without authentication, anonymous pulls are subject to stricter rate limits. For use in CI/CD pipelines or for frequent local development, it is highly recommended to authenticate with a Personal Access Token (PAT) to avoid potential rate-limiting issues.

```shell
export CR_PAT=YOUR_TOKEN
$ echo $CR_PAT | docker login ghcr.io -u USERNAME --password-stdin
> Login Succeeded
```

### Use Base Image in Your Project

All currently available images are [listed here](https://github.com/orgs/aquia-inc/packages?repo_name=base-docker-images).

To use an image in your project, you can use the following snippet:

```shell
FROM ghcr.io/aquia-inc/base-docker-images/<docker-image-name>:<tag>
```

Anyone can pull the image locally with their Github [personal access token](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-to-the-container-registry).

### Beta images

The beta images are tested within limited scope and are generally stable but not recommended for production use without thorough testing in lower environments.  We encourage you to use them for testing and development and provide feedback to us to help us get them to GA faster.  If any bugs or unexpected behaviors are encountered, please open an issue using the BUG_REPORT template in this repository with enough detail to reproduce the issue.

#### FIPS-enabled base images

**`fips-140-3`** is the FIPS base image: OpenSSL FIPS Provider 3.1.2, NIST CMVP certificate #4985 (sunset 2030-03-10). New work should reference it by name.

**`fips-base` was retired on 2026-09-21** and is no longer built. Its FIPS 140-2 certificates (#4282 / #4811, OpenSSL 3.0.9) reached their NIST sunset date and moved to the Historical list; after that date an image branded "FIPS 140-2" is not defensible in a compliance audit.

**Nothing broke for consumers.** Rather than retiring the name, the `fips-base` tags were republished onto the FIPS 140-3 image, so an existing `FROM ...fips-base...` keeps resolving and transparently moved to 140-3 - no Dockerfile change was required. The tracking tags (`:latest`, `:fips3`, `:fips3.1`) follow the 140-3 image on every rebuild; the `:2` / `:2.0` / `:2.0.0` cutover markers are written once and never move. The full per-tag mapping is in [FIPS.md](./FIPS.md#how-the-tags-are-republished).

**What to check:** for most workloads, nothing. Two things matter, because the 140-3 image is built on Wolfi/glibc where the 140-2 `fips-base` was Alpine/musl:

- **Native binaries:** anything compiled on top of `fips-base` (Go cgo, C extensions) must be rebuilt on the new base - musl binaries do not run on glibc. Interpreted runtimes and OpenSSL-CLI usage are unaffected.
- **User/UID:** the default user changes from `nobody` (65534) to `nonroot` (65532); update any hardcoded UID, file ownership, or Kubernetes `runAsUser`.

The old `/usr/local/ssl` OpenSSL config paths are preserved on the 140-3 image, so FIPS stayed enforced through the cutover rather than silently turning off.

**Pinning after the cutover:** the cutover shipped as a new major version (`fips-base:2.0.0`) and introduced the descriptive tag `fips3.1` (FIPS 140-3):

- `fips-base:latest` or `fips-base:fips3.1` resolve to the FIPS 140-3 image. Referencing `fips-140-3` directly is clearer for new work.
- The pre-cutover `v1.x` tags are frozen at the last FIPS 140-2 build and no longer receive patches, so treat them as a signal to move rather than a place to stay. The FIPS 140-2 descriptive tags are retired; see [FIPS.md](./FIPS.md#how-the-tags-are-republished).

Full compliance detail is in [FIPS.md](./FIPS.md).

### Nginx Security

#### Overview

If you are using the nginx image provided in this repository, you should also use the `nginx.conf` file in this repository if you need to make any changes to it.  In most cases, you should not need to make any changes to the nginx configuration as it is already matching configuration set up in the container.

Starting nginx as user `root`

The nginx server in the nginx image should be run as user `nginx` for security reasons, but the server can also be started as user `root` in situations where nginx needs to bind to ports <= 1024, i.e. `0.0.0.0:80`.  In those scenarios nginx parent process will be started as `root`, then drop privileges when starting worker processes by switching to user `nginx`.
This mode of operation requires that the following stanza at the top of the [`nginx.conf`](./nginx.conf) config file is uncommented and looks as follows:

```shell
    user nginx;
```

#### Your nginx Container

Running nginx unprivileged, on ports > 1024:

      PID   USER     TIME  COMMAND
      1 nginx     0:00 nginx: master process /usr/sbin/nginx -c /etc/nginx/nginx.conf -e /dev/stderr -g daemon off;
      7 nginx     0:00 nginx: worker process
      8 nginx     0:00 nginx: worker process
      9 nginx     0:00 nginx: worker process
     10 nginx     0:00 nginx: worker process
     11 nginx     0:00 /bin/sh
    232 nginx     0:00 ps aux

Running on lower ports as user `root` and worker processes running as user `nginx` after starting the container, will look similar to the below:

    PID   USER     TIME  COMMAND
      1 root      0:00 nginx: master process /usr/sbin/nginx -c /etc/nginx/nginx.conf -e /dev/stderr -g daemon off;
      8 nginx     0:00 nginx: worker process
      9 nginx     0:00 nginx: worker process
     10 nginx     0:00 nginx: worker process
     11 nginx     0:00 nginx: worker process
     12 root      0:00 /bin/sh
     18 root      0:00 ps aux

Please see the <a href="examples/">examples</a> directory for an example nginx workload <A href="examples/default.conf">configuration</a> file and the corresponding <a href="examples/Dockerfile.example.nginx">Dockerfile</a>.

### Go Application Development

For Go applications, see the <a href="examples/">examples</a> directory for a simple Go hello world example and the corresponding <a href="examples/Dockerfile.example.go">Dockerfile</a> that demonstrates how to build secure, multi-stage Go applications using our hardened base images.

## Contributing

### Add New Image

PR to `main` with new Dockerfile in format `Dockerfile.<image-name>` and its container structure tests in `tests/container-structure/<image-name>.yaml`. This will build your Docker image with semver tag `0.0.1`.

The structure-test config is required: a build whose image has no config at that exact path fails, and the error lists the configs that do exist so a misnamed file is easy to spot.

### Update Image

1. Merge PR to main.
2. The release-tag workflow works out which images had a build input change since their newest release, and pushes a release tag for each, one patch version above that release.
3. The release tag triggers the publish workflow, which builds, tests and scans the image, then publishes it under that version and `latest`.

An image's build inputs are its `Dockerfile.<image-name>`, its `tests/container-structure/<image-name>.yaml`, every local file its Dockerfile `COPY`s or `ADD`s (for example `scripts/harden-pip-vendor.py` for `python-base`), and the inputs every image shares: `trivy.yaml`, `.trivyignore.yaml`, the publish workflow and its actions, the guard scripts (`scripts/check-*.sh`) and `scripts/sign-and-tag.sh`. The list is derived from each Dockerfile by `scripts/release-inputs.py`, so a new `COPY` needs no extra wiring. To see what an image depends on, or what would be released from your checkout:

```shell
python3 scripts/release-inputs.py inputs python-base
python3 scripts/release-inputs.py changed
```

### When a Publish Fails

A failed release publish opens an issue for that image, labelled `publish-failure`. The title names what failed: the number of fixable findings when the Trivy gate blocked it, "Trivy could not scan the image" when the scanner itself failed, or the failing step otherwise. The body links the run and carries the gate's own Trivy and structure-test output. A further failure of the same image comments on that issue, and the image's next successful publish closes it. Only an image's newest release opens or closes its issue, so re-running an older tag changes nothing.

The daily scan also compares every image's published `:latest`, on both architectures and the multi-arch tag, with its newest release tag. If they differ and that release is not still publishing, it opens or updates a `stale-latest` issue that says why (the publish failed, or never started) and fails the run. The issue closes once every `:latest` has caught up.

### CI Checks

Every pull request to `main` must pass these required checks:

- `publish_image (linux/amd64)` and `publish_image (linux/arm64)`, reported by the `pr_gate` job: the pull request builds, structure-tests and Trivy-scans every image whose release inputs it changes (the same inputs that release it after the merge, `scripts/release-inputs.py since`), one leg per image and architecture named `publish_image (<image>, <platform>)`, and runs the guards below. Each required check passes only when every leg of its architecture passed, with one exception: a leg of an image whose newest release on main already failed is built and reported but does not block the merge, so one red image does not hold up every other change while a pull request still cannot turn a green image red.
- `zizmor`: workflow security analysis. Findings fail the job rather than being uploaded to code scanning, so a finding has to be fixed or explicitly waived to merge.
- `Secret scanning`: TruffleHog, reporting only credentials it has confirmed are live. If it fires, rotate the credential first; removing the commit does not revoke it.
- `Analyze (python)`: CodeQL.

Guards cover what the scanner cannot see. Each runs against the built image before anything is pushed, says so when an image has nothing for it to check, and fails when it cannot inspect one:

- `scripts/check-virtualenv-seeds.sh`: virtualenv's seed wheels, which seed every virtualenv and poetry environment and which no scanner reads inside. One wheel per project, an inventory that matches the disk, nothing vendored older than the distro-patched wheel of the same version, and a new virtualenv that runs pip.
- `scripts/check-pip-vendor-bom.sh`: pip's vendored dependencies and the `vendor.txt` / `bom.cdx.json` that scanners read as their inventory. Runs `harden-pip-vendor.py`'s own checks against every pip tree in the image: both declarations agree with the vendored code, vendored msgpack meets the fix's floor, and pip works.
- `scripts/check-apk-sbom-disk.sh` (advisory): the distro's SPDX documents under `/var/lib/db/sbom`, which list the dependencies vendored inside each package. Every entry that names a manifest (a `package.json`, a lockfile, a wheel, Python metadata) must match that file, and the file must exist. Nothing in this repository writes those files, so a finding opens a `publish-advisory` issue instead of blocking the publish; it becomes a gate once a fix here edits apk-owned files.
- `scripts/check-package-freshness.sh`: no installed apk package may be older than the live repository offers. It needs no CVE database, so it covers content the scanner cannot see. The index is fetched into an empty cache and the comparison runs offline against it, so an index baked into the image cannot make a stale image read as current.

Branch protection matches these by name. On a pull request only `pr_gate` carries the two `publish_image (<platform>)` names; build legs are named per image and dispatched legs `publish_image (dispatch, <platform>)`, because a second job with a required name could hide a failed check behind a later success. Renaming `pr_gate`'s `name:` blocks every pull request until branch protection is updated to match.

Pinning rules for workflow changes:

- Every action, including composite actions under `.github/actions/`, is pinned to a full commit SHA with its version as a trailing comment: `uses: owner/action@<40-character SHA> # v1.2.3`. zizmor rejects tag and branch references, and Renovate needs the comment to know which version the SHA is.
- A tool version that is set apart from its action's pin (the version of the scanner an action downloads, for example) lives in a `NAME_VERSION` env var with a Renovate annotation directly above it:

  ```yaml
  # renovate: datasource=github-releases depName=aquasecurity/trivy
  TRIVY_VERSION: "0.75.0"
  ```

  Renovate reads only this form; a `# renovate:` comment above any other key is ignored. It updates each scanner's action pin and version pin together in one pull request.
- Never install a tool by piping a script fetched from a branch (`curl .../main/install.sh | sh`): what runs is whatever that branch holds at the time.

Before pushing a workflow change, run `make lint` (actionlint) and `make zizmor`.

### Run the Structure Tests Locally

Each image has a [container-structure-test](https://github.com/GoogleContainerTools/container-structure-test)
suite in `tests/container-structure/<image-name>.yaml`. CI pins the tool to
v1.22.1.

Always pass `--platform` matching the image. The tool creates its test
container for the host platform unless told otherwise, so testing an arm64
image on an amd64 machine (or the reverse) fails every command test with
"its platform ... does not match the specified platform":

```shell
container-structure-test test \
  --platform linux/arm64 \
  --image ghcr.io/aquia-inc/base-docker-images/python-base-linux-arm64:latest \
  --config tests/container-structure/python-base.yaml
```

### Rebuild an Image Manually

You must have permissions to push tags to this repository.

1. Make sure you are on the commit that you want to create the tag from.
2. Create tag in the format:

   ```shell
   git tag -a release/<docker-image-name>/vX.X.X -m "release description"
   ```

3. Push tag:

   ```shell
   git push origin <tag-name>
   ```

For example:

  ```shell
  git checkout main
  git pull
  git tag -a release/python-base/v0.0.2 -m "Rebuild to pickup fix for CVE-2023-43804 urllib3 MEDIUM"
  git push origin release/python-base/v0.0.2
  ```

## Credits

Our container base images are built from the base images provided by the excellent people at <a href="https://www.chainguard.dev/">Chainguard</a> and are the result of their dedication to the open-source spirit and a relentless focus on security. It's their commitment to exxcellence that allows us to provide reliable and efficient foundations for your projects.  We extend our deepest gratitude to the team at Chainguard for their pioneering work that has been an inspiration for this repository -  it has directly enabled us to build the secure images you are using today.  If you value a robust and secure software supply chain and appreciate the work that goes into building and maintaining these critical foundational images, we strongly encourage you to consider <a href="https://www.chainguard.dev/">Chainguard</a> for your business.
