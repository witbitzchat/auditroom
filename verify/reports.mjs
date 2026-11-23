#!/usr/bin/env node
// verify/reports.mjs — check a vendor's PUBLIC REPORTS LOG (lib/reports.mjs): every report signed by an audit room whose attestation names
// a published image and this report's transcript, entered in Rekor, chained. Prints each audit and its filters (reasons and hashes).
//
//   node auditroom/verify/reports.mjs --log <reports.jsonl> --images <images.json>
import { readFileSync } from 'node:fs'
import { verifyReports } from '../lib/reports.mjs'
import { imagesOf } from '../lib/hello.mjs'

const args = process.argv.slice(2)
const arg = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : '' }
if (!arg('--log') || !arg('--images')) { console.error('usage: node auditroom/verify/reports.mjs --log <reports.jsonl> --images <images.json>'); process.exit(2) }
const lines = readFileSync(arg('--log'), 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l))
const v = await verifyReports(lines, { images: imagesOf(JSON.parse(readFileSync(arg('--images'), 'utf8'))) })
if (!v.ok) { console.error('✗ ' + v.reason); process.exit(1) }
console.log(`✓ ${v.reports} audit report(s), ${v.filters} filter(s) in all`)
for (const l of lines) {
  const r = l.report
  console.log(`  ${r.at} · ${r.release.subject} @ ${r.release.commit.slice(0, 12)} · ${r.questions} question(s), ${r.answered} answered · ${r.filters.length} filter(s)${r.filters.length ? ': ' + r.filters.map((f) => `${f.stage}/${f.id} ${f.action} (${f.reason})`).join('; ') : ''}`)
}
