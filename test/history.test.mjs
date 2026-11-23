// history.test.mjs — the history proof (lib/history.mjs) on small real repositories: a genuine history proves; a release whose files are
// not the built bytes, a commit outside the history, an incomplete bundle and a corrupted bundle are each refused.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, readFileSync, rmSync, mkdirSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { proveHistory, archiveSha256, runGit, checkout } from '../lib/history.mjs'

const made = []
const tmp = () => { const d = mkdtempSync(join(tmpdir(), 'ar-hist-')); made.push(d); return d }
process.on('exit', () => { for (const d of made) rmSync(d, { recursive: true, force: true }) })
const ENV = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false']

async function repo (seed = '') {
  const d = tmp()
  await runGit(['init', '--quiet', '-b', 'master', d])
  const commit = async (files, msg) => {
    for (const [p, c] of Object.entries(files)) { mkdirSync(join(d, p, '..'), { recursive: true }); writeFileSync(join(d, p), c) }
    await runGit(['-C', d, 'add', '-A']); await runGit(['-C', d, ...ENV, 'commit', '--quiet', '-m', msg])
    return runGit(['-C', d, 'rev-parse', 'HEAD'])
  }
  const c1 = await commit({ 'a.txt': 'one\n' + seed, 'src/x.js': 'export const x = 1\n' }, 'first')
  const c2 = await commit({ 'a.txt': 'two\n' }, 'second')
  const c3 = await commit({ 'src/y.js': 'export const y = 2\n' }, 'third')
  const bundle = join(d, '..', 'b-' + Date.now() + '.bundle')
  await runGit(['-C', d, 'bundle', 'create', '--quiet', bundle, 'master'])
  return { d, c1, c2, c3, bundle, sha: (c) => archiveSha256(join(d, '.git'), c) }
}

test('★ a complete, genuine history proves: the release commit is under the tip and its files are the built bytes', async () => {
  const r = await repo()
  const out = await proveHistory({ bundlePath: r.bundle, workDir: tmp(), release: { commit: r.c2, sourceSha256: await r.sha(r.c2) } })
  assert.equal(out.ok, true, out.reason)
  assert.deepEqual([out.tip, out.commits], [r.c3, 3])
  const co = await checkout(out.gitDir, r.c2, join(tmp(), 'src'))
  assert.equal(readFileSync(join(co, 'a.txt'), 'utf8'), 'two\n')
  assert.ok(!readdirSync(co).includes('.git'))
})

test('★ a release whose built bytes are not that commit\'s files is refused (source.commit was only asserted)', async () => {
  const r = await repo()
  const out = await proveHistory({ bundlePath: r.bundle, workDir: tmp(), release: { commit: r.c2, sourceSha256: await r.sha(r.c1) } })
  assert.equal(out.ok, false)
  assert.match(out.reason, /do not hash to the built source/)
})

test('a commit that is not in the history, and a tip that is not the expected one, are refused', async () => {
  const r = await repo()
  const other = await repo('another repository\n')
  let out = await proveHistory({ bundlePath: r.bundle, workDir: tmp(), release: { commit: other.c1, sourceSha256: await other.sha(other.c1) } })
  assert.match(out.reason, /not in the history|not under/)
  out = await proveHistory({ bundlePath: r.bundle, workDir: tmp(), expectTip: r.c2, release: { commit: r.c1, sourceSha256: await r.sha(r.c1) } })
  assert.match(out.reason, /deposited tip/)
})

test('★ an incomplete bundle (a thin one needing earlier commits) is refused', async () => {
  const r = await repo()
  const thin = join(tmp(), 'thin.bundle')
  await runGit(['-C', r.d, 'bundle', 'create', '--quiet', thin, `${r.c1}..master`])
  const out = await proveHistory({ bundlePath: thin, workDir: tmp(), release: { commit: r.c3, sourceSha256: await r.sha(r.c3) } })
  assert.equal(out.ok, false)
  assert.match(out.reason, /not complete|does not verify/)
})

test('★ a corrupted bundle is refused (every object re-hashed)', async () => {
  const r = await repo()
  const b = readFileSync(r.bundle)
  const bad = Buffer.from(b); bad[bad.length - 40] ^= 0xff // inside the pack
  const p = join(tmp(), 'bad.bundle'); writeFileSync(p, bad)
  const out = await proveHistory({ bundlePath: p, workDir: tmp(), release: { commit: r.c2, sourceSha256: await r.sha(r.c2) } })
  assert.equal(out.ok, false)
})

test('the bundle must carry the named branch', async () => {
  const r = await repo()
  const out = await proveHistory({ bundlePath: r.bundle, workDir: tmp(), ref: 'refs/heads/main', release: { commit: r.c2, sourceSha256: await r.sha(r.c2) } })
  assert.match(out.reason, /has no refs\/heads\/main/)
})
