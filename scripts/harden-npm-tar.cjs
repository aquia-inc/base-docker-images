#!/usr/bin/env node
'use strict'
/*
 * harden-npm-tar.cjs - move the npm CLI and node-gyp shipped by Wolfi onto tar 8.
 *
 * Why: Wolfi's npm-12 bundles tar 7.5.21 and node-gyp bundles tar 7.5.23. The
 * tar CVEs of 2026-11-28 (CVE-2026-140230..140252) are fixed only in tar 8,
 * which is a new API (promises and web streams, no Node.js streams), and
 * upstream npm, pacote and node-gyp still call tar 7's stream API. Copying tar
 * 8 over tar 7 breaks `npm install` (measured: exit 0 -> 1). So this script
 * moves each call site to the tar 8 API, then installs tar 8. It also
 * installs the patched minimatch npm bundles (11.0.7 -> 11.0.10), and keeps
 * the distro's SPDX SBOM documents true for every package it replaces, so the
 * check-apk-sbom-disk guard and scanners see what is really on disk.
 *
 * Call sites (npm 12.2.3, pacote 22.0.1, libnpmdiff 9.0.5, node-gyp 13.1.0):
 *   pacote/lib/fetcher.js       extract a package (npm install, npm ci, npx)
 *   pacote/lib/dir.js           pack a directory (npm pack, npm publish, git deps)
 *   npm/lib/utils/tar.js        list a packed tarball (npm pack/publish output)
 *   npm/lib/commands/stage/download.js  read package.json from a tarball
 *   libnpmdiff/lib/untar.js     read files for npm diff
 *   libnpmdiff/lib/tarball.js   pack node_modules content for npm diff
 *   node-gyp/lib/install.js     extract the Node.js headers tarball
 * Each edit is an exact text anchor that must occur once. A file that already
 * carries the new text is left alone, so the script can run twice. Anything
 * else - upstream changed a call site - stops the build (fail closed): the
 * port must then be re-checked against the new code. When npm and node-gyp
 * ship tar 8 themselves the script does nothing for tar, and it should then
 * be removed.
 *
 * tar 8 stops reading its input at the end of the archive and releases it.
 * npm checks a tarball's integrity, and node-gyp its checksum, only when the
 * stream ends, so both ports hand tar an iterator that leaves the stream open
 * and read the rest of the stream afterwards: a tampered tarball still fails.
 *
 * Usage:
 *   node harden-npm-tar.cjs [--root DIR] [--tarballs DIR] [--pins FILE] [--self-test]
 *     --root DIR      filesystem root holding usr/lib/node_modules and
 *                     var/lib/db/sbom (default /)
 *     --tarballs DIR  read tar-<v>.tgz and minimatch-<v>.tgz from DIR instead
 *                     of downloading them from registry.npmjs.org
 *     --pins FILE     JSON {name: {version, integrity}} replacing the pinned
 *                     versions; for the unit tests only (the Dockerfile must
 *                     not pass it - test_dockerfile_invariants checks that)
 *     --self-test     after the change, pack and install a package with the
 *                     real npm, offline, and check pacote's integrity check
 *
 * Inputs: the npm and node-gyp trees under --root; the two tarballs, each
 * verified against its pinned SRI sha512 before it is unpacked.
 * Outputs: edited call sites; replaced tar and minimatch directories; edited
 * SPDX documents; one log line per action on stdout.
 * Exit codes: 0 done (or nothing to do), 1 any failure (nothing is assumed),
 * 2 bad usage.
 * Side effects: writes under --root, creates and removes a temp directory.
 */

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const crypto = require('node:crypto')
const { spawnSync } = require('node:child_process')

// The versions installed, pinned by the registry's own SRI digest
// (dist.integrity), so a changed tarball can never be unpacked.
const PINS = {
  tar: {
    version: '8.0.5',
    integrity: 'sha512-iYroSHv/iVs5Bfy7uXCZVTye64oecqEETP3jvxksDcJlf8E3hreHYyhT+Qu7b+JgniditLaQbk4ZujNAnPEX9w==',
  },
  minimatch: {
    version: '11.0.10',
    integrity: 'sha512-L3/cjhQ5E6lft0VCp/2mO3Ic74RnutKy3rz7iGwp/6w1hKcO262g2rbfacFyw6eBig5OdI0nu5PpuA0/WQs9Tw==',
  },
}
const REGISTRY = 'https://registry.npmjs.org'
const MARK = 'harden-npm-tar'
const NPM = 'usr/lib/node_modules/npm'
const GYP = 'usr/lib/node_modules/node-gyp'
const SBOM_DIR = 'var/lib/db/sbom'

// The call-site edits: `old` is the tar 7 code exactly as upstream ships it,
// `new` its tar 8 port. Each new text names this script (MARK), so a reader
// of the installed npm can find why it differs from upstream.
const EDITS = [
  {
    file: `${NPM}/node_modules/pacote/lib/fetcher.js`,
    old: `  #extract (dest, tarball) {
    const extractor = tar.x(this.#tarxOptions({ cwd: dest }))
    const p = new Promise((resolve, reject) => {
      extractor.on('end', () => {
        resolve({
          resolved: this.resolved,
          integrity: this.integrity && String(this.integrity),
          from: this.from,
        })
      })

      extractor.on('error', er => {
        log.warn('tar', er.message)
        log.silly('tar', er)
        reject(er)
      })

      tarball.on('error', er => reject(er))
    })

    tarball.pipe(extractor)
    return p
  }
`,
    new: `  #extract (dest, tarball) {
    // tar 8 (${MARK}): extract() reads an async iterable and releases it at
    // the end of the archive. The integrity of the tarball is checked when
    // its stream ends, so tar gets an iterator that leaves the stream open,
    // and the rest of the stream is read afterwards. A stream error rejects
    // at once, as it did with tar 7.
    const failed = new Promise((resolve, reject) => tarball.on('error', reject))
    const chunks = tarball[Symbol.asyncIterator]()
    const input = {
      [Symbol.asyncIterator]: () => ({
        next: () => chunks.next(),
        return: async () => ({ value: undefined, done: true }),
      }),
    }
    const work = tar.x({ ...this.#tarxOptions({ cwd: dest }), input })
      .catch(er => {
        log.warn('tar', er.message)
        log.silly('tar', er)
        throw er
      })
      .then(async () => {
        while (!(await chunks.next()).done) {
          // read to the end of the stream, where its integrity is checked
        }
      })
    work.catch(() => {})
    failed.catch(() => {})
    return Promise.race([work, failed]).then(() => ({
      resolved: this.resolved,
      integrity: this.integrity && String(this.integrity),
      from: this.from,
    }))
  }
`,
  },
  {
    file: `${NPM}/node_modules/pacote/lib/dir.js`,
    old: `const tar = require('tar')
const { Minipass } = require('minipass')
`,
    new: `const tar = require('tar')
const { Minipass } = require('minipass')
const { Readable } = require('node:stream') // tar 8 (${MARK})
`,
  },
  {
    file: `${NPM}/node_modules/pacote/lib/dir.js`,
    old: `        const source = tar.c(options, files)
`,
    new: `        // tar 8 (${MARK}): create() returns a web ReadableStream
        const source = Readable.fromWeb(tar.c(options, files))
`,
  },
  {
    file: `${NPM}/node_modules/pacote/lib/dir.js`,
    old: `    options.onWriteEntry = (entry) => {
      if (entry.path === 'package.json') {
        entry.absolute = strippedPath
        entry.stat.size = size
        entry.stat.nlink = 1
      }
    }
`,
    new: `    // tar 8 (${MARK}): a WriteEntry carries its body and size, so the
    // stripped bytes replace the body of the top-level package.json
    options.onWriteEntry = (entry) => {
      if (entry.path === 'package.json') {
        entry.body = Buffer.from(stripped)
        entry.size = size
        entry.nlink = 1
      }
    }
`,
  },
  {
    file: `${NPM}/lib/utils/tar.js`,
    old: `  const stream = tar.t({
    onentry (entry) {
      totalEntries++
      totalEntrySize += entry.size
      const p = entry.path
      if (p.startsWith('package/node_modules/') && p !== 'package/node_modules/') {
        const name = p.match(/^package\\/node_modules\\/((?:@[^/]+\\/)?[^/]+)/)[1]
        bundled.add(name)
      }
      files.push({
        path: entry.path.replace(/^package\\//, ''),
        size: entry.size,
        mode: entry.mode,
      })
    },
  })
  stream.end(tarball)
`,
    new: `  // tar 8 (${MARK}): listSync() reads the bytes synchronously
  tar.listSync({
    input: tarball,
    onentry (entry) {
      totalEntries++
      totalEntrySize += entry.size
      const p = entry.path
      if (p.startsWith('package/node_modules/') && p !== 'package/node_modules/') {
        const name = p.match(/^package\\/node_modules\\/((?:@[^/]+\\/)?[^/]+)/)[1]
        bundled.add(name)
      }
      files.push({
        path: entry.path.replace(/^package\\//, ''),
        size: entry.size,
        mode: entry.mode,
      })
    },
  })
`,
  },
  {
    file: `${NPM}/lib/commands/stage/download.js`,
    old: `    const stream = tar.t({
      onentry (entry) {
        if (entry.path === 'package/package.json') {
          const chunks = []
          entry.on('data', c => chunks.push(c))
          entry.on('end', () => {
            manifestJson = JSON.parse(Buffer.concat(chunks).toString())
          })
        } else {
          entry.resume()
        }
      },
    })
    // node-tar uses Minipass which processes synchronously on .end()
    stream.end(tarballData)
`,
    new: `    // tar 8 (${MARK}): listSync() reads the bytes synchronously, and the
    // bytes() of a sync entry return its content
    tar.listSync({
      input: tarballData,
      onentry (entry) {
        if (entry.path === 'package/package.json') {
          manifestJson = JSON.parse(Buffer.from(entry.bytes()).toString())
        }
      },
    })
`,
  },
  {
    file: `${NPM}/node_modules/libnpmdiff/lib/untar.js`,
    old: `  tar.list({
    filter: (path, entry) => {
      const fileMatch = () =>
`,
    new: `  // tar 8 (${MARK}): listSync() reads the bytes synchronously; each
  // entry goes to onentry, which keeps the selection of the old filter
  tar.listSync({
    input: item,
    onentry: (entry) => {
      const path = entry.path
      const fileMatch = () =>
`,
  },
  {
    file: `${NPM}/node_modules/libnpmdiff/lib/untar.js`,
    old: `        let content
        try {
          content = entry.concat()
        } catch (e) {
`,
    new: `        let content
        try {
          content = Buffer.from(entry.bytes()) // tar 8 (${MARK})
        } catch (e) {
`,
  },
  {
    file: `${NPM}/node_modules/libnpmdiff/lib/untar.js`,
    old: `        return true
      }
    },
  })
    .on('error', /* istanbul ignore next */ e => {
      throw e
    })
    .end(item)
}
`,
    new: `        return true
      }
    },
  }) // tar 8 (${MARK}): listSync throws its errors
}
`,
  },
  {
    file: `${NPM}/node_modules/libnpmdiff/lib/tarball.js`,
    old: `      tar.c(tarCreateOptions(manifest), files).concat()
`,
    new: `      // tar 8 (${MARK}): create() returns a web ReadableStream
      new Response(tar.c(tarCreateOptions(manifest), files)).arrayBuffer()
        .then(bytes => Buffer.from(bytes))
`,
  },
  {
    file: `${GYP}/lib/install.js`,
    old: `              tar.extract({
                strip: 1,
                cwd: tarExtractDir,
                filter: isValid,
                onwarn
              })
            )
`,
    new: `              // tar 8 (${MARK}): extract() reads the chunks as its input
              // and releases it at the end of the archive; the rest is read
              // so that the checksum covers the whole download
              async function (source) {
                const chunks = source[Symbol.asyncIterator]()
                await tar.extract({
                  strip: 1,
                  cwd: tarExtractDir,
                  filter: isValid,
                  onwarn,
                  input: {
                    [Symbol.asyncIterator]: () => ({
                      next: () => chunks.next(),
                      return: async () => ({ value: undefined, done: true })
                    })
                  }
                })
                while (!(await chunks.next()).done) {
                  // read to the end of the download
                }
              }
            )
`,
  },
]

// The bundled copies replaced, relative to --root, and the pin for each.
const REPLACE = [
  { dir: `${NPM}/node_modules/tar`, name: 'tar' },
  { dir: `${GYP}/node_modules/tar`, name: 'tar' },
  { dir: `${NPM}/node_modules/minimatch`, name: 'minimatch' },
]

const log = msg => process.stdout.write(`${MARK}: ${msg}\n`)
class Refusal extends Error {}
const refuse = msg => { throw new Refusal(msg) }

function parseArgs (argv) {
  const opt = { root: '/', tarballs: null, pins: null, selfTest: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--self-test') opt.selfTest = true
    else if (['--root', '--tarballs', '--pins'].includes(a) && i + 1 < argv.length) {
      opt[a.slice(2)] = argv[++i]
    } else return null
  }
  return opt
}

// Numeric x.y.z comparison; a version that is not x.y.z is refused rather
// than guessed at.
function parseVersion (v) {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(v))
  if (!m) refuse(`not an x.y.z version: ${JSON.stringify(v)}`)
  return m.slice(1).map(Number)
}
function compare (a, b) {
  const [x, y] = [parseVersion(a), parseVersion(b)]
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1
  return 0
}

function readJson (file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

// Each anchor must occur exactly once, or the new text must already be there.
// Every edit is checked and computed in memory first; files are written only
// when all of them apply, so a drifted call site changes nothing.
function planEdits (root) {
  const texts = new Map()
  for (const edit of EDITS) {
    const file = path.join(root, edit.file)
    if (!texts.has(file)) {
      if (!fs.existsSync(file)) refuse(`${edit.file} is missing`)
      texts.set(file, fs.readFileSync(file, 'utf8'))
    }
    const text = texts.get(file)
    const oldCount = text.split(edit.old).length - 1
    // Ported already: the new text is there, and the old text only as the
    // part of the new text that some edits keep (an added line).
    if (text.includes(edit.new) && oldCount === (edit.new.includes(edit.old) ? 1 : 0)) {
      log(`already ported: ${edit.file}`)
      continue
    }
    if (oldCount !== 1) {
      refuse(`${edit.file}: the tar 7 call site was found ${oldCount} times, not once; ` +
        'upstream changed it, so the tar 8 port must be checked against the new code')
    }
    texts.set(file, text.replace(edit.old, () => edit.new))
    log(`ported: ${edit.file}`)
  }
  return texts
}

function sri (bytes) {
  return 'sha512-' + crypto.createHash('sha512').update(bytes).digest('base64')
}

async function fetchTarball (name, pin, tarballs) {
  const base = `${name}-${pin.version}.tgz`
  let bytes
  if (tarballs) {
    bytes = fs.readFileSync(path.join(tarballs, base))
  } else {
    const url = `${REGISTRY}/${name}/-/${base}`
    const res = await fetch(url)
    if (!res.ok) refuse(`GET ${url}: HTTP ${res.status}`)
    bytes = Buffer.from(await res.arrayBuffer())
  }
  const got = sri(bytes)
  if (got !== pin.integrity) {
    refuse(`${base}: integrity ${got} is not the pinned ${pin.integrity}`)
  }
  log(`verified ${base} (${pin.integrity.slice(0, 20)}...)`)
  return bytes
}

function unpack (bytes, name, work) {
  const file = path.join(work, `${name}.tgz`)
  const dest = path.join(work, name)
  fs.writeFileSync(file, bytes)
  fs.mkdirSync(dest)
  const r = spawnSync('tar', ['-xzf', file, '-C', dest], { encoding: 'utf8' })
  if (r.status !== 0) refuse(`unpacking ${name}: ${r.stderr || r.error}`)
  const pkg = path.join(dest, 'package')
  const manifest = readJson(path.join(pkg, 'package.json'))
  if (manifest.name !== name) refuse(`${name} tarball holds package ${manifest.name}`)
  return { dir: pkg, manifest }
}

// A caret range of the form ^x.y.z, the only form the pinned packages use.
function satisfiesCaret (version, range) {
  const m = /^\^(\d+\.\d+\.\d+)$/.exec(range)
  if (!m) refuse(`unsupported dependency range ${range}`)
  const [v, low] = [parseVersion(version), parseVersion(m[1])]
  if (v[0] !== low[0]) return false
  return compare(version, m[1]) >= 0
}

// Every dependency of an installed package must resolve, from where it is
// installed, to a version its range accepts.
function checkDependencies (root, target, manifest) {
  for (const [dep, range] of Object.entries(manifest.dependencies || {})) {
    let found = null
    for (let dir = path.join(root, target); dir.startsWith(root); dir = path.dirname(dir)) {
      const candidate = path.join(dir, 'node_modules', dep, 'package.json')
      if (fs.existsSync(candidate)) { found = readJson(candidate).version; break }
      if (dir === path.dirname(dir)) break
    }
    if (!found) refuse(`${target}: dependency ${dep} is not installed`)
    if (!satisfiesCaret(found, range)) refuse(`${target}: ${dep}@${found} does not satisfy ${range}`)
  }
}

// Rewrite the SPDX entries that name a replaced package.json. With write
// false it only checks that each entry still describes the old version.
function rewriteSboms (root, changed, write = true) {
  const dir = path.join(root, SBOM_DIR)
  if (!fs.existsSync(dir)) { if (write) log(`no ${SBOM_DIR}; no SBOM to update`); return 0 }
  let count = 0
  for (const name of fs.readdirSync(dir).filter(n => n.endsWith('.spdx.json')).sort()) {
    const file = path.join(dir, name)
    const raw = fs.readFileSync(file, 'utf8')
    const doc = JSON.parse(raw)
    let edited = false
    for (const pkg of doc.packages || []) {
      const info = pkg.sourceInfo || ''
      const hit = changed.find(c => info.endsWith(`: ${c.dir}/package.json`))
      if (!hit) continue
      if (pkg.versionInfo !== hit.from) {
        refuse(`${name}: ${pkg.name} is ${pkg.versionInfo}, expected ${hit.from} before the change`)
      }
      pkg.versionInfo = hit.to
      for (const ref of pkg.externalRefs || []) {
        ref.referenceLocator = ref.referenceLocator
          .split(`:${hit.from}:`).join(`:${hit.to}:`)
          .split(`@${hit.from}`).join(`@${hit.to}`)
      }
      edited = true
      count++
      if (write) log(`SBOM ${name}: ${pkg.name} ${hit.from} -> ${hit.to}`)
    }
    if (edited && write) {
      const indent = /^\{\n( +)"/.exec(raw)?.[1].length ?? 0
      fs.writeFileSync(file, JSON.stringify(doc, null, indent) + (raw.endsWith('\n') ? '\n' : ''))
    }
  }
  return count
}

// Pack and install a small package with the real npm, offline, then make
// pacote refuse a tarball whose integrity does not match.
function selfTest (root) {
  const npmCli = path.join(root, NPM, 'bin', 'npm-cli.js')
  const work = fs.mkdtempSync(path.join(os.tmpdir(), `${MARK}-self-`))
  const env = { ...process.env, npm_config_cache: path.join(work, 'cache'), npm_config_update_notifier: 'false' }
  const run = (args, cwd) => {
    const r = spawnSync(process.execPath, [npmCli, ...args], { cwd, env, encoding: 'utf8' })
    if (r.status !== 0) refuse(`self-test: npm ${args.join(' ')} failed (${r.status}): ${r.stderr}`)
    return r.stdout
  }
  try {
    const pkg = path.join(work, 'pkg')
    fs.mkdirSync(path.join(pkg, 'lib'), { recursive: true })
    fs.writeFileSync(path.join(pkg, 'package.json'), JSON.stringify({
      name: `${MARK}-self`, version: '1.0.0', bin: { 'harden-self': 'cli.js' },
    }))
    fs.writeFileSync(path.join(pkg, 'cli.js'), '#!/usr/bin/env node\nconsole.log("ok")\n', { mode: 0o644 })
    fs.writeFileSync(path.join(pkg, 'lib', 'a.js'), 'module.exports = 1\n')
    run(['pack', '--pack-destination', work], pkg)
    const tgz = path.join(work, `${MARK}-self-1.0.0.tgz`)
    const app = path.join(work, 'app')
    fs.mkdirSync(app)
    fs.writeFileSync(path.join(app, 'package.json'), '{"name":"app","version":"1.0.0"}')
    run(['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', tgz], app)
    const installed = path.join(app, 'node_modules', `${MARK}-self`)
    if (!fs.existsSync(path.join(installed, 'lib', 'a.js'))) refuse('self-test: lib/a.js not installed')
    if (!(fs.statSync(path.join(installed, 'cli.js')).mode & 0o111)) refuse('self-test: bin is not executable')
    // The integrity of a tarball is checked when its stream ends, after the
    // end of the archive. An uncompressed archive followed by 40 MiB of
    // padding is read in several chunks, so tar 8 sees the end of the archive
    // long before the stream ends: only a port that reads the stream to its
    // end refuses a wrong integrity here, and accepts the right one.
    const unpacked = path.join(work, 'unpacked')
    fs.mkdirSync(unpacked)
    const tr = spawnSync('tar', ['-xzf', tgz, '-C', unpacked], { encoding: 'utf8' })
    if (tr.status !== 0) refuse(`self-test: unpacking the packed tarball failed: ${tr.stderr}`)
    const padded = path.join(work, 'padded.tar')
    const tc = spawnSync('tar', ['-cf', padded, '-C', unpacked, 'package'], { encoding: 'utf8' })
    if (tc.status !== 0) refuse(`self-test: making the padded archive failed: ${tc.stderr}`)
    fs.appendFileSync(padded, Buffer.alloc(40 * 1024 * 1024))
    const pacote = path.join(root, NPM, 'node_modules', 'pacote')
    const extractWith = (integrity, dest) => spawnSync(process.execPath, ['-e', `
      require(${JSON.stringify(pacote)}).extract(${JSON.stringify(`file:${padded}`)}, ${JSON.stringify(dest)},
        { integrity: ${JSON.stringify(integrity)}, cache: ${JSON.stringify(path.join(work, 'cache2'))} })
        .then(() => { console.log('EXTRACTED'); process.exit(0) },
              er => { console.log(er.code || er.message); process.exit(5) })
    `], { encoding: 'utf8', env, timeout: 120000 })
    const bad = extractWith('sha512-' + Buffer.alloc(64).toString('base64'), path.join(work, 'x1'))
    if (bad.status !== 5 || bad.stdout.trim() !== 'EINTEGRITY') {
      refuse(`self-test: a tarball with a wrong integrity was not refused (${bad.status}: ${bad.stdout.trim()})`)
    }
    const good = extractWith(sri(fs.readFileSync(padded)), path.join(work, 'x2'))
    if (good.status !== 0 || !fs.existsSync(path.join(work, 'x2', 'lib', 'a.js'))) {
      refuse(`self-test: a tarball with the right integrity was not extracted (${good.status}: ${good.stdout.trim()})`)
    }
    log('self-test: npm pack and npm install work; past the end of an archive, a wrong integrity is refused (EINTEGRITY) and the right one accepted')
  } finally {
    fs.rmSync(work, { recursive: true, force: true })
  }
}

async function main (argv) {
  const opt = parseArgs(argv)
  if (!opt) {
    process.stderr.write('usage: harden-npm-tar.cjs [--root DIR] [--tarballs DIR] [--pins FILE] [--self-test]\n')
    return 2
  }
  const root = path.resolve(opt.root)
  const pins = opt.pins ? readJson(opt.pins) : PINS
  if (parseVersion(process.versions.node)[0] < 22) refuse(`tar 8 needs Node.js 22 or later, not ${process.versions.node}`)

  // Which bundled copies are older than the pins.
  const stale = REPLACE.map(r => {
    const manifest = path.join(root, r.dir, 'package.json')
    if (!fs.existsSync(manifest)) refuse(`${r.dir} is missing`)
    const from = readJson(manifest).version
    const pin = pins[r.name]
    if (parseVersion(from)[0] > parseVersion(pin.version)[0]) refuse(`${r.dir} is ${from}, a newer major than the pin ${pin.version}`)
    return { ...r, from, to: pin.version, stale: compare(from, pin.version) < 0 }
  })
  const work = fs.mkdtempSync(path.join(os.tmpdir(), `${MARK}-`))
  const changed = []
  try {
    // Every download is verified and unpacked before anything is changed.
    const unpacked = {}
    for (const s of stale.filter(x => x.stale)) {
      if (!unpacked[s.name]) unpacked[s.name] = unpack(await fetchTarball(s.name, pins[s.name], opt.tarballs), s.name, work)
      if (unpacked[s.name].manifest.version !== s.to) {
        refuse(`${s.name} tarball is ${unpacked[s.name].manifest.version}, not ${s.to}`)
      }
    }
    // Then every check that can refuse runs before the first write: the
    // call-site anchors, the dependencies of each new package from where it
    // will live, and the SBOM entries that describe the old versions.
    const toPort = stale.some(s => s.name === 'tar' && s.stale)
    const edits = toPort ? planEdits(root) : new Map()
    if (!toPort) log('npm and node-gyp already ship tar 8 or later: no call site to port')
    const replacing = stale.filter(x => x.stale)
    for (const s of replacing) checkDependencies(root, s.dir, unpacked[s.name].manifest)
    rewriteSboms(root, replacing, false)

    for (const [file, text] of edits) fs.writeFileSync(file, text)
    for (const s of replacing) {
      const { dir } = unpacked[s.name]
      const target = path.join(root, s.dir)
      // The package's own nested node_modules (dependencies installed under
      // it, which the SBOM also lists) is kept: only the package is replaced.
      for (const name of fs.readdirSync(target)) {
        if (name !== 'node_modules') fs.rmSync(path.join(target, name), { recursive: true, force: true })
      }
      fs.cpSync(dir, target, { recursive: true })
      changed.push(s)
      log(`replaced ${s.dir}: ${s.from} -> ${s.to}`)
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true })
  }
  for (const s of stale.filter(x => !x.stale)) log(`kept ${s.dir} ${s.from} (not older than ${s.to})`)
  const rewritten = rewriteSboms(root, changed)
  log(`done: ${changed.length} package(s) replaced, ${rewritten} SBOM entr${rewritten === 1 ? 'y' : 'ies'} updated`)
  if (opt.selfTest) selfTest(root)
  return 0
}

// Run as a program; loaded with require() (the unit tests) it only exports
// the edit table and the pins, so the fixtures follow the real anchors.
if (require.main === module) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code }, er => {
    process.stderr.write(`${MARK}: ERROR ${er instanceof Refusal ? er.message : er.stack}\n`)
    process.exitCode = 1
  })
} else {
  module.exports = { EDITS, PINS, REPLACE }
}
