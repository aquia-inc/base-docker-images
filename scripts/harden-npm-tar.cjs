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
 * port must then be re-checked against the new code. Once both bundled tars
 * are at or above the pinned version the script does nothing for tar, and it
 * should then be removed. A bundled tar 8 below the pin stops the build: its
 * call sites no longer match the tar 7 anchors.
 *
 * tar 8 stops reading its input at the end of the archive and releases it.
 * npm checks a tarball's integrity, and node-gyp its checksum, only when the
 * stream ends, so both ports hand tar an iterator that leaves the stream open
 * and read the rest of the stream afterwards: a tampered tarball still fails.
 * A stream error is never passed into tar's input: the input just ends, and
 * the error is still reported - pacote's port rejects with it, node-gyp's
 * throws it after tar stops - including a stream torn down without an error.
 * Passing it in aborts tar 8.0.5's gunzip with data in flight, which then
 * throws an uncaught ERR_INVALID_STATE instead of npm's EINTEGRITY.
 *
 * Usage:
 *   node harden-npm-tar.cjs [--root DIR] [--tarballs DIR] [--pins FILE] [--self-test]
 *                           [--self-test-deadline SECONDS]
 *     --root DIR      filesystem root holding usr/lib/node_modules and
 *                     var/lib/db/sbom (default /)
 *     --tarballs DIR  read tar-<v>.tgz and minimatch-<v>.tgz from DIR instead
 *                     of downloading them from registry.npmjs.org
 *     --pins FILE     JSON {name: {version, integrity}} replacing the pinned
 *                     versions; for the unit tests only (the Dockerfile must
 *                     not pass it - test_dockerfile_invariants checks that)
 *     --self-test     after the change, run the real npm, pacote and node-gyp
 *                     against a server on 127.0.0.1 (no other network): npm
 *                     pack and install, a syntax check of every edited file,
 *                     integrity refusal past the end of an archive, over HTTP
 *                     and from a registry, a cut download, and node-gyp's
 *                     checksum over a whole headers download (see selfTest),
 *                     all within one deadline of 300 s (a healthy run takes
 *                     well under a minute)
 *     --self-test-deadline SECONDS
 *                     that deadline, 1-3600; for the unit tests only (the
 *                     Dockerfile must not pass it)
 *
 * Inputs: the npm and node-gyp trees under --root; the two tarballs, each
 * verified against its pinned SRI sha512 before it is unpacked. The download
 * from registry.npmjs.org runs over TLS 1.2: the registry refused TLS 1.3
 * when measured on 2026-12-04 from a developer host and from the image on
 * both architectures (certificate CN=npmjs.org, issued by Google Trust
 * Services; not measured from the CI runners). The pinned digest, not the
 * transport, is what makes a changed tarball impossible to unpack.
 * Outputs: edited call sites; replaced tar and minimatch directories; edited
 * SPDX documents; one log line per action on stdout.
 * Exit codes: 0 done (or nothing to do), 1 any failure (nothing is assumed),
 * 2 bad usage.
 * Side effects: writes under --root, creates and removes a temp directory.
 */

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const http = require('node:http')
const zlib = require('node:zlib')
const crypto = require('node:crypto')
const { spawn, spawnSync } = require('node:child_process')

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
    // at once, as it did with tar 7; it only ends tar's input (passed in, it
    // would abort tar's gunzip mid-flight and crash the process), and it is
    // not logged as a tar warning, which tar 7 never did either. Any failure
    // of the stream rejects: an error event, or its iterator throwing (a
    // stream torn down without an error), never a quiet partial extract.
    let streamFailed = false
    let fail
    const failed = new Promise((resolve, reject) => {
      fail = er => {
        streamFailed = true
        reject(er)
      }
      tarball.on('error', fail)
    })
    const chunks = tarball[Symbol.asyncIterator]()
    const input = {
      [Symbol.asyncIterator]: () => ({
        next: () => chunks.next().catch(er => {
          fail(er)
          return { value: undefined, done: true }
        }),
        return: async () => ({ value: undefined, done: true }),
      }),
    }
    const work = tar.x({ ...this.#tarxOptions({ cwd: dest }), input })
      .catch(er => {
        if (!streamFailed) {
          log.warn('tar', er.message)
          log.silly('tar', er)
        }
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
              // so that the checksum covers the whole download. A download
              // error only ends tar's input (passed in, it would abort tar's
              // gunzip mid-flight), and is thrown here once tar has stopped.
              async function (source) {
                const chunks = source[Symbol.asyncIterator]()
                let failure = null
                await tar.extract({
                  strip: 1,
                  cwd: tarExtractDir,
                  filter: isValid,
                  onwarn,
                  input: {
                    [Symbol.asyncIterator]: () => ({
                      next: () => chunks.next().catch(er => {
                        failure = er
                        return { value: undefined, done: true }
                      }),
                      return: async () => ({ value: undefined, done: true })
                    })
                  }
                }).catch(er => { throw failure || er })
                if (failure) throw failure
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
  const opt = { root: '/', tarballs: null, pins: null, selfTest: false, deadline: SELF_TEST_DEADLINE_S }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--self-test') opt.selfTest = true
    else if (['--root', '--tarballs', '--pins'].includes(a) && i + 1 < argv.length) {
      opt[a.slice(2)] = argv[++i]
    } else if (a === '--self-test-deadline' && i + 1 < argv.length) {
      // Whole seconds, 1 to 3600; anything else is bad usage.
      const s = argv[++i]
      if (!/^[1-9][0-9]{0,3}$/.test(s) || Number(s) > 3600) return null
      opt.deadline = Number(s)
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
// false it only checks that each entry still describes the old version, and
// that every replaced package has an entry at all.
function rewriteSboms (root, changed, write = true) {
  const dir = path.join(root, SBOM_DIR)
  if (!fs.existsSync(dir)) { if (write) log(`no ${SBOM_DIR}; no SBOM to update`); return 0 }
  let count = 0
  const matched = new Set()
  for (const name of fs.readdirSync(dir).filter(n => n.endsWith('.spdx.json')).sort()) {
    const file = path.join(dir, name)
    const raw = fs.readFileSync(file, 'utf8')
    const doc = JSON.parse(raw)
    let edited = false
    for (const pkg of doc.packages || []) {
      const info = pkg.sourceInfo || ''
      const hit = changed.find(c => info.endsWith(`: ${c.dir}/package.json`))
      if (!hit) continue
      matched.add(hit.dir)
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
  // Fail closed: a replaced package that no SPDX entry names (the distro
  // reworded or moved its entry) would leave the SBOM on the old version,
  // and the CI guard skips entries whose wording it does not recognise.
  const missing = changed.filter(c => !matched.has(c.dir))
  if (missing.length) {
    refuse(`no SPDX entry in ${SBOM_DIR} names ${missing.map(c => `${c.dir}/package.json`).join(', ')}; ` +
      'the distro SBOM changed, so the SBOM rewrite must be re-checked')
  }
  return count
}

// The self-test runs the image's real npm, pacote and node-gyp, each in a
// child process that must end by itself (none calls process.exit, so a
// handle left open shows up as a hang), against a server on 127.0.0.1.
// Every check runs and is logged; the build stops if any of them failed.
// The self-test has ONE deadline, 300 s (a healthy run takes 4-6 s on arm64
// and 25-32 s on emulated amd64). Every child process - node or the system
// tar - gets the time left; when it runs out, the child's whole process
// group is killed and the build stops at once, so a hang fails the build in
// minutes, not hours (25 children with a timeout each could have taken two
// hours). Even tar 8's listSync runs in a child, so a loop in the ported tar
// is bounded too. Outside a child run only the fixture file writes, a gzip of
// about 140 KB and the server on 127.0.0.1.
const SELF_TEST_DEADLINE_S = 300
const WRONG_SRI = 'sha512-' + Buffer.alloc(64).toString('base64')
const GYP_TARGET = '24.0.0'
const STAGE_ID = '6f1c2b8e-1d2a-4c3b-9e8f-0a1b2c3d4e5f'

// One pacote.extract: prints {result, warnTar} as JSON, where warnTar counts
// the warn-level 'tar' log events that npm would print.
const PACOTE_CHILD = `'use strict'
const [pacoteDir, spec, dest, opts] = process.argv.slice(2)
let warnTar = 0
process.on('log', (level, prefix) => { if (level === 'warn' && prefix === 'tar') warnTar++ })
require(pacoteDir).extract(spec, dest, JSON.parse(opts)).then(
  () => 'EXTRACTED',
  er => 'ERR ' + (er.code || er.message)
).then(result => { process.stdout.write(JSON.stringify({ result, warnTar }) + '\\n') })
`

// tar 8's listSync with entry.bytes(), as npm stage download reads the
// package.json of a tarball: prints that package.json (or null) as JSON.
const LIST_CHILD = `'use strict'
const fs = require('node:fs')
const [tarDir, file] = process.argv.slice(2)
let manifest = null
require(tarDir).listSync({
  input: fs.readFileSync(file),
  onentry (entry) {
    if (entry.path === 'package/package.json') manifest = JSON.parse(Buffer.from(entry.bytes()).toString())
  },
})
process.stdout.write(JSON.stringify(manifest) + '\\n')
`

// tar -cf of DIR/NAME into FILE, with the system tar run by sysTar (the
// self-test's runner, which bounds it by the deadline).
async function tarCreate (file, dir, name, sysTar) {
  await sysTar(['-cf', file, '-C', dir, name])
  return fs.readFileSync(file)
}

// The offset just past the last whole entry of an uncompressed tar archive
// (where its end-of-archive blocks start): each entry is a 512-byte header,
// whose size field (octal, bytes 124-135) gives the data blocks after it.
function tarEntriesEnd (bytes) {
  let offset = 0
  while (offset + 512 <= bytes.length && bytes.subarray(offset, offset + 512).some(b => b !== 0)) {
    const field = bytes.subarray(offset + 124, offset + 136).toString('ascii')
    const nul = field.indexOf('\0')
    const size = parseInt((nul < 0 ? field : field.slice(0, nul)).trim() || '0', 8)
    offset += 512 + Math.ceil(size / 512) * 512
  }
  return offset
}

// A gzip package tarball of about 140 KB that does not compress well, so it
// is read in many chunks: tar is still inflating when the stream ends. (A
// small tarball arrives in one chunk and cannot show the crash.)
async function bigPackage (work, name, sysTar) {
  const src = path.join(work, `src-${name}`)
  fs.mkdirSync(path.join(src, 'package', 'lib'), { recursive: true })
  fs.writeFileSync(path.join(src, 'package', 'package.json'), JSON.stringify({ name, version: '1.0.0' }))
  let text = ''
  for (let i = 0; i < 4000; i++) text += crypto.createHash('sha256').update(`${name}${i}`).digest('hex')
  fs.writeFileSync(path.join(src, 'package', 'lib', 'a.js'), `module.exports = '${text}'\n`)
  return zlib.gzipSync(await tarCreate(path.join(work, `${name}.tar`), src, 'package', sysTar))
}

async function selfTest (root, deadlineS) {
  // A monotonic clock: a wall-clock change cannot move the deadline.
  const started = performance.now()
  const deadline = started + deadlineS * 1000
  const npmCli = path.join(root, NPM, 'bin', 'npm-cli.js')
  const pacote = path.join(root, NPM, 'node_modules', 'pacote')
  const gyp = path.join(root, GYP, 'bin', 'node-gyp.js')
  const work = fs.mkdtempSync(path.join(os.tmpdir(), `${MARK}-self-`))
  // No proxy: every request of the self-test goes to 127.0.0.1. Node's
  // compile cache (npm enables it) goes into the work directory too, so the
  // build leaves no root-owned /tmp/node-compile-cache in the image.
  const env = {
    ...process.env,
    NODE_COMPILE_CACHE: path.join(work, 'compile-cache'),
    npm_config_cache: path.join(work, 'cache'),
    npm_config_update_notifier: 'false',
    npm_config_proxy: '',
    npm_config_https_proxy: '',
    HTTP_PROXY: '',
    HTTPS_PROXY: '',
    http_proxy: '',
    https_proxy: '',
  }
  const oneLine = (s, n) => s.trim().replace(/\s+/g, ' ').slice(-n)
  // A command for a message: file names instead of paths, and its head (the
  // name of what ran), not its tail (a long integrity string).
  const shown = (cmd, args) => [cmd, ...args.map(a => path.isAbsolute(a) ? path.basename(a) : a)]
    .join(' ').replace(/\s+/g, ' ').slice(0, 200)
  // How a child ended, for a check's detail: its exit code, or the signal
  // that killed it.
  const status = r => (r.code === null ? `signal ${r.signal}` : `exit ${r.code}`)
  // A refusal needs a real, positive exit code: a child killed by a signal
  // (code null) or one that never started (a negative code) refused nothing.
  const refused = r => Number.isInteger(r.code) && r.code > 0
  const failures = []
  // Each child runs in its own process group (detached), so killing the
  // group also kills anything it started; a grandchild left holding the
  // pipes would otherwise outlive the child and keep its 'close' from firing.
  const children = new Set()
  const killGroup = child => {
    try { process.kill(-child.pid, 'SIGKILL') } catch {}
  }
  // A child in its own group misses the Ctrl-C (or the hangup) a terminal
  // sends to ours: on SIGINT, SIGTERM or SIGHUP kill every group, then die of
  // the same signal.
  const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP']
  const onSignal = sig => {
    for (const child of children) killGroup(child)
    process.kill(process.pid, sig)
  }
  for (const sig of SIGNALS) process.once(sig, onSignal)
  // Past the deadline the build stops at once, naming what was running (or
  // about to start) and every check that had already failed.
  const expired = (what, running) => new Refusal(`self-test: stopped at the ${deadlineS} s deadline ` +
    `${running ? 'while running' : 'before starting'} ${what}` +
    (failures.length ? `; checks already failed: ${failures.join('; ')}` : ''))
  // One child process (node, or the system tar), bounded by the time left.
  const runChild = (cmd, name, args, cwd) => new Promise((resolve, reject) => {
    const what = shown(name, args)
    const left = deadline - performance.now()
    if (left <= 0) {
      reject(expired(what, false))
      return
    }
    const child = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], detached: true })
    children.add(child)
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', d => { stdout += d })
    child.stderr.on('data', d => { stderr += d })
    // The timer settles the promise itself: it never waits for 'close', and
    // a child the deadline killed never comes back as a result.
    const timer = setTimeout(() => {
      killGroup(child)
      children.delete(child)
      child.stdout.destroy()
      child.stderr.destroy()
      reject(expired(what, true))
    }, left)
    child.on('error', er => { stderr += String(er) })
    child.on('close', (code, signal) => {
      clearTimeout(timer)
      // The child has ended; anything it left running in its group (a
      // grandchild that let go of the pipes) is killed now, so nothing the
      // self-test started outlives it, on a passing run too.
      killGroup(child)
      children.delete(child)
      resolve({ code, signal, stdout, stderr })
    })
  })
  const runNode = (args, cwd) => runChild(process.execPath, 'node', args, cwd)
  // The system tar that makes the fixtures, a child like the others: one
  // that does not return is killed at the deadline with its whole group (a
  // decompressor it started for -z included), and the build stops.
  const sysTar = async args => {
    const r = await runChild('tar', 'tar', args)
    if (r.code !== 0) refuse(`self-test: ${shown('tar', args)} failed (${status(r)}): ${oneLine(r.stderr, 300)}`)
  }
  const npm = async (args, cwd) => {
    const r = await runNode([npmCli, ...args], cwd)
    if (r.code !== 0) refuse(`self-test: npm ${args.join(' ')} failed (${status(r)}): ${oneLine(r.stderr, 500)}`)
  }
  const check = (ok, what, detail) => {
    if (ok) {
      log(`self-test ok: ${what}`)
    } else {
      failures.push(`${what} (${detail})`)
      log(`self-test FAILED: ${what} (${detail})`)
    }
  }
  const childFile = path.join(work, 'pacote-child.cjs')
  const listFile = path.join(work, 'list-child.cjs')
  let dests = 0
  const extract = async (spec, opts) => {
    const n = ++dests
    const dest = path.join(work, `x${n}`)
    const r = await runNode([childFile, pacote, spec, dest,
      JSON.stringify({ cache: path.join(work, `cache-x${n}`), fetchRetries: 0, ...opts })])
    let out = {}
    try { out = JSON.parse(r.stdout.trim().split('\n').pop()) } catch {}
    const crashed = r.stderr.includes('ERR_INVALID_STATE')
    const ended = r.code === 0 && !crashed
    return {
      dest,
      result: out.result || '',
      ok: want => ended && out.result === want,
      ended,
      warnTar: out.warnTar,
      text: `${status(r)}, ${out.result || 'no result'}, ` +
        `${out.warnTar ?? '?'} tar warning(s)${r.stderr.trim() ? `, stderr: ${oneLine(r.stderr, 300)}` : ''}`,
    }
  }
  let server = null
  try {
    fs.writeFileSync(childFile, PACOTE_CHILD)
    fs.writeFileSync(listFile, LIST_CHILD)
    // npm pack and npm install of a small package, offline.
    const pkg = path.join(work, 'pkg')
    fs.mkdirSync(path.join(pkg, 'lib'), { recursive: true })
    fs.writeFileSync(path.join(pkg, 'package.json'), JSON.stringify({
      name: `${MARK}-self`, version: '1.0.0', bin: { 'harden-self': 'cli.js' },
    }))
    fs.writeFileSync(path.join(pkg, 'cli.js'), '#!/usr/bin/env node\nconsole.log("ok")\n', { mode: 0o644 })
    fs.writeFileSync(path.join(pkg, 'lib', 'a.js'), 'module.exports = 1\n')
    await npm(['pack', '--pack-destination', work], pkg)
    const tgz = path.join(work, `${MARK}-self-1.0.0.tgz`)
    const app = path.join(work, 'app')
    fs.mkdirSync(app)
    fs.writeFileSync(path.join(app, 'package.json'), '{"name":"app","version":"1.0.0"}')
    await npm(['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', tgz], app)
    const installed = path.join(app, 'node_modules', `${MARK}-self`)
    check(fs.existsSync(path.join(installed, 'lib', 'a.js')), 'npm pack and npm install a package', 'lib/a.js not installed')
    check(fs.existsSync(path.join(installed, 'cli.js')) && (fs.statSync(path.join(installed, 'cli.js')).mode & 0o111),
      'npm install makes the bin executable', 'cli.js is not executable')

    // Every edited file still parses (some run only in rarely used commands).
    for (const file of [...new Set(EDITS.map(e => e.file))]) {
      const r = await runNode(['--check', path.join(root, file)])
      check(r.code === 0, `${file} parses`, oneLine(r.stderr, 300))
    }
    // tar 8 listSync with entry.bytes(), as npm stage download reads the
    // package.json of a tarball: in a child, so the deadline bounds it.
    const l = await runNode([listFile, path.join(root, NPM, 'node_modules', 'tar'), tgz])
    let manifest = null
    try { manifest = JSON.parse(l.stdout.trim().split('\n').pop()) } catch {}
    check(l.code === 0 && manifest && manifest.name === `${MARK}-self`, 'tar listSync reads a package.json with bytes()',
      `${status(l)}, ${JSON.stringify(manifest)}${l.stderr.trim() ? `, stderr: ${oneLine(l.stderr, 300)}` : ''}`)

    // Fixtures for the cases below, made before the server starts. An
    // uncompressed archive followed by 40 MiB of padding is read in many
    // chunks, so tar 8 sees the end of the archive long before the stream
    // ends: only a port that reads the stream to its end checks it at all.
    const unpacked = path.join(work, 'unpacked')
    fs.mkdirSync(unpacked)
    await sysTar(['-xzf', tgz, '-C', unpacked])
    const padded = path.join(work, 'padded.tar')
    await tarCreate(padded, unpacked, 'package', sysTar)
    fs.appendFileSync(padded, Buffer.alloc(40 * 1024 * 1024))
    const big = await bigPackage(work, `${MARK}-l1`, sysTar)
    const headersDir = path.join(work, 'headers')
    const include = path.join(headersDir, `node-v${GYP_TARGET}`, 'include', 'node')
    fs.mkdirSync(include, { recursive: true })
    fs.writeFileSync(path.join(include, 'node.h'), '#define HARDEN_NPM_TAR_SELF_TEST 1\n')
    fs.writeFileSync(path.join(include, 'common.gypi'), '{}\n')
    fs.writeFileSync(path.join(include, 'config.gypi'), '{}\n')
    const headersTar = await tarCreate(path.join(work, 'headers.tar'), headersDir, `node-v${GYP_TARGET}`, sysTar)
    const headers = Buffer.concat([headersTar, Buffer.alloc(40 * 1024 * 1024)])
    // Every whole entry and nothing after: tar alone is content with it.
    const headersCut = tarEntriesEnd(headersTar)
    const headersName = `node-v${GYP_TARGET}-headers.tar.gz`
    const headersSum = crypto.createHash('sha256').update(headers).digest('hex')

    // The server: a tarball, the same tarball cut off mid-archive, a
    // registry packument whose integrity is wrong, a staged package for npm
    // stage download, and two Node.js dist folders (right and wrong
    // SHASUMS256.txt).
    let base = ''
    const body = (res, bytes, type = 'application/octet-stream') => {
      res.writeHead(200, { 'content-type': type, 'content-length': bytes.length })
      res.end(bytes)
    }
    const routes = {
      '/big.tgz': (req, res) => body(res, big),
      '/cut.tgz': (req, res) => {
        res.writeHead(200, { 'content-length': big.length })
        res.write(big.subarray(0, big.length >> 1))
        setTimeout(() => req.socket.destroy(), 300).unref()
      },
      [`/${MARK}-l1`]: (req, res) => body(res, Buffer.from(JSON.stringify({
        name: `${MARK}-l1`,
        'dist-tags': { latest: '1.0.0' },
        versions: {
          '1.0.0': { name: `${MARK}-l1`, version: '1.0.0', dist: { tarball: `${base}/big.tgz`, integrity: WRONG_SRI } },
        },
      })), 'application/json'),
      [`/-/stage/${STAGE_ID}/tarball`]: (req, res) => body(res, fs.readFileSync(tgz)),
      [`/gyp-ok/v${GYP_TARGET}/${headersName}`]: (req, res) => body(res, headers),
      [`/gyp-ok/v${GYP_TARGET}/SHASUMS256.txt`]: (req, res) => body(res, Buffer.from(`${headersSum}  ${headersName}\n`)),
      [`/gyp-bad/v${GYP_TARGET}/${headersName}`]: (req, res) => body(res, headers),
      [`/gyp-bad/v${GYP_TARGET}/SHASUMS256.txt`]: (req, res) => body(res, Buffer.from(`${'0'.repeat(64)}  ${headersName}\n`)),
      [`/gyp-cut/v${GYP_TARGET}/${headersName}`]: (req, res) => {
        res.writeHead(200, { 'content-length': headers.length })
        res.write(headers.subarray(0, headersCut))
        setTimeout(() => req.socket.destroy(), 300).unref()
      },
      [`/gyp-cut/v${GYP_TARGET}/SHASUMS256.txt`]: (req, res) => body(res, Buffer.from(`${headersSum}  ${headersName}\n`)),
    }
    server = http.createServer((req, res) => {
      const route = routes[req.url]
      if (route) route(req, res)
      else { res.writeHead(404); res.end() }
    })
    await new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', resolve)
    })
    base = `http://127.0.0.1:${server.address().port}`

    // 1. Past the end of an archive, a wrong integrity is refused and the
    //    right one accepted.
    let r = await extract(`file:${padded}`, { integrity: WRONG_SRI })
    check(r.ok('ERR EINTEGRITY'), 'pacote refuses a wrong integrity found past the end of the archive', r.text)
    r = await extract(`file:${padded}`, { integrity: sri(fs.readFileSync(padded)) })
    check(r.ok('EXTRACTED') && fs.existsSync(path.join(r.dest, 'lib', 'a.js')),
      'pacote extracts that archive with the right integrity', r.text)
    // 2. A gzip tarball with a wrong integrity, over HTTP and from a
    //    registry: EINTEGRITY every time, no crash, the child ends by itself.
    //    The crash this guards against (a stream error passed into tar 8's
    //    input) does not happen on every run, hence five runs of each.
    for (let i = 1; i <= 5; i++) {
      r = await extract(`${base}/big.tgz`, { integrity: WRONG_SRI })
      check(r.ok('ERR EINTEGRITY'), `pacote refuses a wrong integrity over HTTP, run ${i} of 5`, r.text)
    }
    for (let i = 1; i <= 5; i++) {
      r = await extract(`${MARK}-l1@1.0.0`, { registry: `${base}/` })
      check(r.ok('ERR EINTEGRITY'), `pacote refuses a wrong integrity from a registry, run ${i} of 5`, r.text)
    }
    // 3. The right integrity with a cold cache: extracted, with no tar
    //    warning (the cache miss is a stream error, never a tar problem).
    r = await extract(`${base}/big.tgz`, { integrity: sri(big) })
    check(r.ok('EXTRACTED') && r.warnTar === 0 && fs.existsSync(path.join(r.dest, 'lib', 'a.js')),
      'pacote extracts over HTTP with a cold cache and logs no tar warning', r.text)
    // 4. A download cut off mid-archive is refused with the stream's own
    //    error, ECONNRESET, exactly as with tar 7 (not with tar's view of a
    //    truncated archive, TAR_BAD_ARCHIVE), and the child ends.
    r = await extract(`${base}/cut.tgz`, { integrity: sri(big) })
    check(r.ended && r.result === 'ERR ECONNRESET', 'pacote refuses a download cut off mid-archive with the stream error', r.text)
    // 5. npm stage download, which reads the package.json of a downloaded
    //    tarball with listSync and entry.bytes(), saves and lists it.
    const stageDir = path.join(work, 'stage')
    fs.mkdirSync(stageDir)
    const s = await runNode([npmCli, 'stage', 'download', STAGE_ID, `--registry=${base}/`, '--json', '--fetch-retries=0'], stageDir)
    const saved = path.join(stageDir, `${MARK}-self-1.0.0-${STAGE_ID}.tgz`)
    check(s.code === 0 && fs.existsSync(saved) && s.stdout.includes(`${MARK}-self`),
      'npm stage download reads, lists and saves a tarball',
      `${status(s)}, saved ${fs.existsSync(saved)}, stderr: ${oneLine(s.stderr, 300)}`)
    // 6. node-gyp checks the headers checksum over the whole download (40
    //    MiB of padding after the archive): installed when SHASUMS256.txt
    //    matches, refused when it does not.
    for (const kind of ['ok', 'bad', 'cut']) {
      const devdir = path.join(work, `gyp-${kind}`)
      const g = await runNode([gyp, 'install', `--target=${GYP_TARGET}`, `--dist-url=${base}/gyp-${kind}`, `--devdir=${devdir}`])
      const header = fs.existsSync(path.join(devdir, GYP_TARGET, 'include', 'node', 'node.h'))
      const text = `${status(g)}, node.h ${header ? 'installed' : 'absent'}, stderr: ${oneLine(g.stderr, 300)}`
      if (kind === 'ok') {
        check(g.code === 0 && header, 'node-gyp installs headers whose checksum matches', text)
      } else if (kind === 'bad') {
        check(refused(g) && !header && g.stderr.includes('not match remote'),
          'node-gyp refuses headers whose checksum does not match', text)
      } else {
        // Cut after the last whole entry: tar is content, so only the
        // download's own error can refuse it (and node-gyp must report it
        // with an exit code: a child killed by a signal refused nothing).
        check(refused(g) && !header, 'node-gyp refuses a headers download cut off on an entry boundary', text)
      }
    }
    if (failures.length) refuse(`self-test: ${failures.length} check(s) failed: ${failures.join('; ')}`)
    const took = ((performance.now() - started) / 1000).toFixed(1)
    log(`self-test: every check passed in ${took} s (deadline ${deadlineS} s)`)
  } finally {
    for (const child of children) killGroup(child)
    for (const sig of SIGNALS) process.removeListener(sig, onSignal)
    if (server) {
      server.closeAllConnections()
      server.close()
    }
    // A group killed at the deadline may still be exiting: retry the removal.
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 5 })
  }
}

async function main (argv) {
  const opt = parseArgs(argv)
  if (!opt) {
    process.stderr.write('usage: harden-npm-tar.cjs [--root DIR] [--tarballs DIR] [--pins FILE] [--self-test] ' +
      '[--self-test-deadline SECONDS]\n')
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
  if (opt.selfTest) await selfTest(root, opt.deadline)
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
