// noImports.test.mjs — the audit room is SEPARABLE from Witbitz (README § Separable): nothing under auditroom/ imports a file outside
// it. Shared pieces (Rekor, attestation checks, provenance checks) are COPIED in, never imported, so the directory can move to its own
// repository unchanged. Node built-ins and the npm packages named below are the only imports from outside.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve, relative, dirname, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PACKAGES = new Set(['@tinfoilsh/verifier']) // npm packages the audit room may use: Tinfoil's open-source attestation verifier (model.mjs)
const CODE = /\.(m?js|cjs|ts|go|py|sh)$/

function files (dir) {
  const out = []
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue
    const p = join(dir, name)
    if (statSync(p).isDirectory()) out.push(...files(p))
    else if (CODE.test(name)) out.push(p)
  }
  return out
}

/** Every module specifier a JS file names: static imports, export … from, dynamic import(), require(). */
export function specifiers (src) {
  const out = []
  const re = /(?:^|[^.\w])(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|export\s+(?:\*|\{[^}]*\})\s+from\s+|import\s*\(\s*|require\s*\(\s*)(['"`])([^'"`]+)\1/g
  for (const m of src.matchAll(re)) out.push(m[2])
  return out
}

test('★ nothing under auditroom/ imports from outside it (only node: built-ins and the listed packages)', () => {
  const bad = []
  for (const f of files(ROOT)) {
    if (!/\.(m?js|cjs|ts)$/.test(f) || f.endsWith('noImports.test.mjs')) continue // this file's own examples are strings
    for (const s of specifiers(readFileSync(f, 'utf8'))) {
      if (s.startsWith('node:')) continue
      if (s.startsWith('.') || s.startsWith('/')) {
        const to = resolve(dirname(f), s)
        if (relative(ROOT, to).split(sep)[0] === '..' || !to.startsWith(ROOT)) bad.push(`${relative(ROOT, f)} → ${s}`)
        continue
      }
      const pkg = s.startsWith('@') ? s.split('/').slice(0, 2).join('/') : s.split('/')[0]
      if (!PACKAGES.has(pkg)) bad.push(`${relative(ROOT, f)} → ${s} (an npm package not on the list)`)
    }
  }
  assert.deepEqual(bad, [])
})

test('★ no file names a Witbitz path or service as code (shell/Go/Python too)', () => {
  const bad = []
  const WITBITZ = /(?:\.\.\/)+(?:agent|spaces|infra|tools|control-plane|cloud-device|apphost|android|ios|windows|desktop)\//
  for (const f of files(ROOT)) {
    if (f.endsWith('noImports.test.mjs')) continue
    if (WITBITZ.test(readFileSync(f, 'utf8'))) bad.push(relative(ROOT, f))
  }
  assert.deepEqual(bad, [])
})

test('the specifier scanner sees every form', () => {
  assert.deepEqual(specifiers(`import a from './a.mjs'\nimport { b } from "../b.mjs"\nexport * from './c.mjs'\nconst d = await import('./d.mjs')\nimport './e.mjs'\nconst f = require('f')`),
    ['./a.mjs', '../b.mjs', './c.mjs', './d.mjs', './e.mjs', 'f'])
})
