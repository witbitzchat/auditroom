#!/usr/bin/env node
// verify/pushlog.mjs — check a vendor's push log yourself (README § The push log): every line signed by the vendor's key, chained to
// the one before, entered in Rekor (its signed entry timestamp, and the inclusion proof when present), times in order. Optionally:
// when was a commit first proven to exist (needs a clone that has the commit).
//
//   node auditroom/verify/pushlog.mjs --log <file|https URL> --key <vendor public key PEM file> [--repo <name>] [--ref refs/heads/master]
//        [--commit <sha> --git-dir <a clone>] [--complete]   --complete: Rekor's own index of the key holds exactly these entries
import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { parseLog, verifyPushLog, existedBy, checkComplete } from '../lib/pushlog.mjs'

const args = process.argv.slice(2)
const arg = (k, d = '') => { const i = args.indexOf(k); return i >= 0 && args[i + 1] ? args[i + 1] : d }
const src = arg('--log'), keyFile = arg('--key')
if (!src || !keyFile) { console.error('usage: node auditroom/verify/pushlog.mjs --log <file|URL> --key <pem> [--repo r] [--ref r] [--commit sha --git-dir dir]'); process.exit(2) }
const text = /^https:\/\//.test(src) ? await (await fetch(src)).text() : readFileSync(src, 'utf8')
const v = verifyPushLog(parseLog(text), { publicKey: readFileSync(keyFile, 'utf8'), repo: arg('--repo') || null, ref: arg('--ref') || null })
if (!v.ok) { console.error('✗ ' + v.reason); process.exit(1) }
const first = v.entries[0], last = v.entries[v.entries.length - 1]
const when = (t) => new Date(t * 1000).toISOString()
console.log(`✓ ${v.entries.length} pushes, ${first ? when(first.at) : '—'} → ${last ? when(last.at) : '—'}; ${v.rewrites} rewrite(s); ${v.entries.filter((e) => e.proven).length} with an inclusion proof`)
if (args.includes('--complete')) {
  const c = await checkComplete(parseLog(text), readFileSync(keyFile, 'utf8'))
  if (!c.ok) { console.error(`✗ incomplete: ${c.reason}`); process.exit(1) }
  console.log(`✓ complete: Rekor holds ${c.rekor} entries under the key, all of them in this log`)
}
const commit = arg('--commit')
if (commit) {
  const gitDir = arg('--git-dir', '.')
  const isAncestor = async (a, b) => { try { execFileSync('git', ['-C', gitDir, 'merge-base', '--is-ancestor', a, b], { stdio: 'ignore' }); return true } catch { return false } }
  const e = await existedBy(commit, v.entries, isAncestor)
  console.log(e ? `✓ ${commit} existed by ${when(e.at)} (under the logged head ${e.head})` : `… ${commit} is not under any logged head`)
}
