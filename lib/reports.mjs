// reports.mjs — THE PUBLIC REPORTS LOG (Witbitz's docs/attested-audit.md § 11.2 step 8): each audit's public report — what was audited, by
// which room image, how many questions, every filter with its reason and the hash of what it removed, the usage; NO content — signed by the
// room's attested key, entered in Rekor, and appended to a chained log. So a filter cannot be hidden by keeping the transcript private,
// and anyone can count an audit's filters without being its auditor.
import { createHash } from 'node:crypto'
import { verifyAttestation } from './nitroVerify.js'
import { verifyJson } from './seal.mjs'
import { canonical, hashedRekord, verifyRecord } from './rekor.mjs'
import { userDataFor } from './verifyTranscript.mjs'

const lineHash = (l) => createHash('sha256').update(typeof l === 'string' ? l : JSON.stringify(l)).digest('hex')

/** One finished run → the line to append (after Rekor). `submit(entry)` → Rekor record. */
export async function reportLine ({ report, reportSignature, enclaveKey, attestation }, { submit, prev = null, images = [], allowUnattested = false, rekorKeys, root, now = Date.now() }) {
  const v = await checkReport({ report, reportSignature, enclaveKey, attestation }, { images, allowUnattested, root, now })
  if (!v.ok) throw new Error('the report does not verify: ' + v.reason)
  const spki = Buffer.from(enclaveKey, 'base64')
  const entry = hashedRekord(Buffer.from(canonical(report)), Buffer.from(reportSignature, 'base64'), spki)
  const rekor = await submit(entry)
  const r = verifyRecord(rekor, { expect: entry, ...(rekorKeys ? { keys: rekorKeys } : {}) })
  if (!r.ok) throw new Error('rekor: ' + r.reason)
  return { prev, report, reportSignature, enclaveKey, attestation, rekor }
}

/** A report against the room's attestation → { ok, reason, pcr0 } */
export async function checkReport ({ report, reportSignature, enclaveKey, attestation }, { images = [], allowUnattested = false, root, now = Date.now() } = {}) {
  if (!report || report._type !== 'urn:auditroom:report:v1') return { ok: false, reason: 'not a report' }
  const spki = Buffer.from(String(enclaveKey || ''), 'base64')
  if (!verifyJson(report, reportSignature, spki)) return { ok: false, reason: 'not signed by the room\'s key' }
  if (!attestation) return allowUnattested ? { ok: true, reason: 'UNATTESTED', pcr0: null } : { ok: false, reason: 'no attestation' }
  let doc
  try { doc = await verifyAttestation(Buffer.from(attestation, 'base64'), { ...(root ? { root } : {}), now, atDocTime: true }) } catch (e) { return { ok: false, reason: 'the attestation does not verify: ' + String(e.message || e).split('\n')[0] } }
  const pcr0 = String(doc.pcrs[0] || '').toLowerCase()
  if (!images.map((x) => String(x).toLowerCase()).includes(pcr0)) return { ok: false, pcr0, reason: 'not a published audit-room image' }
  if (!doc.publicKey || !Buffer.from(doc.publicKey).equals(spki)) return { ok: false, pcr0, reason: 'the attested key is not the report\'s' }
  if (!Buffer.from(doc.userData || []).equals(userDataFor(report.transcriptSha256))) return { ok: false, pcr0, reason: 'the attestation is not for this report\'s transcript' }
  return { ok: true, reason: '', pcr0 }
}

/** The whole log: the chain, every report, every Rekor record. → { ok, reason, reports, filters } */
export async function verifyReports (lines, opts = {}) {
  let prev = null, filters = 0
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]
    if ((l.prev ?? null) !== prev) return { ok: false, reason: `line ${i + 1}: the chain is broken` }
    const c = await checkReport(l, opts)
    if (!c.ok) return { ok: false, reason: `line ${i + 1}: ${c.reason}` }
    const entry = hashedRekord(Buffer.from(canonical(l.report)), Buffer.from(l.reportSignature, 'base64'), Buffer.from(l.enclaveKey, 'base64'))
    const r = verifyRecord(l.rekor, { expect: entry, ...(opts.rekorKeys ? { keys: opts.rekorKeys } : {}) })
    if (!r.ok) return { ok: false, reason: `line ${i + 1}: ${r.reason}` }
    filters += (l.report.filters || []).length
    prev = lineHash(l)
  }
  return { ok: true, reason: '', reports: lines.length, filters }
}
export { lineHash }
