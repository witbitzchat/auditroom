// release.mjs — A RELEASE RECORD from a Nitro BUILD ENCLAVE (Witbitz's design: docs/build-enclave.md, docs/trust-root.md), verified
// end to end: AWS's Nitro root → the build enclave's PCR0 (an anchor, or one a trusted build enclave REBUILT — a link) → its attested
// key → the signature over the record → Rekor's signed entry timestamp and inclusion proof. Nothing of the carrier is trusted.
//
// COPIED from Witbitz's tools/build-enclave/release.mjs (verifyRelease, artifactOf, userDataOf) and agent/buildEnclaveChain.mjs
// (the chain walk) on 2026-11-23 — not imported (README § Separable). Keep them in step by hand.
import { createHash, createPublicKey, verify as cverify } from 'node:crypto'
import { verifyAttestation } from './nitroVerify.js'
import { hashedRekord, verifyRecord, REKOR_KEYS } from './rekor.mjs'

export const ROLE = 'build-enclave'
const PROOF_FIELDS = ['attestation', 'signature', 'rekor']
const PCR0 = /^[0-9a-f]{96}$/
const hex = (b) => Buffer.from(b).toString('hex')

/** The bytes that are signed, attested and logged: the record without its proofs, in the order written. */
export function artifactOf (record) {
  const rest = {}
  for (const [k, v] of Object.entries(record)) if (!PROOF_FIELDS.includes(k)) rest[k] = v
  return Buffer.from(JSON.stringify(rest))
}
export const userDataOf = (record) => Buffer.from(JSON.stringify({ role: ROLE, verdict: hex(createHash('sha256').update(artifactOf(record)).digest()) }))

/** One record → { ok, reason, pcr0, loggedAt (ms) }. acceptedPCR0: the build enclaves whose records count. */
export async function verifyRelease (line, { root, now = Date.now(), acceptedPCR0 = [], rekorKeys = REKOR_KEYS } = {}) {
  let v; try { v = typeof line === 'string' ? JSON.parse(line) : line } catch { return { ok: false, reason: 'not JSON' } }
  if (!v || !v.attestation || !v.attestation.doc) return { ok: false, reason: 'not made by a build enclave (no attestation)' }
  if (!v.signature || !v.signature.key || !v.signature.sig) return { ok: false, reason: 'not signed' }
  let doc
  try { doc = await verifyAttestation(Buffer.from(v.attestation.doc, 'base64'), { ...(root ? { root } : {}), now, atDocTime: true }) } catch (e) { return { ok: false, reason: 'attestation does not verify: ' + String(e.message || e).split('\n')[0] } }
  const pcr0 = String(doc.pcrs[0] || '').toLowerCase()
  if (!acceptedPCR0.map((x) => x.toLowerCase()).includes(pcr0)) return { ok: false, pcr0, reason: `PCR0 ${pcr0.slice(0, 16)}… is not an accepted build-enclave image` }
  if (v.builder && v.builder.pcr0 && String(v.builder.pcr0).toLowerCase() !== pcr0) return { ok: false, pcr0, reason: 'the record names a builder PCR0 its attestation does not carry' }
  if (!Buffer.from(doc.userData || []).equals(userDataOf(v))) return { ok: false, pcr0, reason: 'the attestation was not made for this record (user_data)' }
  const spki = Buffer.from(v.signature.key, 'base64')
  if (!doc.publicKey || !Buffer.from(doc.publicKey).equals(spki)) return { ok: false, pcr0, reason: 'the signing key is not the one the enclave attested' }
  let pub; try { pub = createPublicKey({ key: spki, format: 'der', type: 'spki' }) } catch { return { ok: false, pcr0, reason: 'the signing key does not parse' } }
  const sig = Buffer.from(v.signature.sig, 'base64')
  const art = artifactOf(v)
  if (!cverify('sha256', art, pub, sig)) return { ok: false, pcr0, reason: 'the signature does not verify' }
  if (!v.rekor) return { ok: false, pcr0, reason: 'not in Rekor' }
  const r = verifyRecord(v.rekor, { keys: rekorKeys, expect: hashedRekord(art, sig, spki) })
  if (!r.ok) return { ok: false, pcr0, reason: r.reason }
  return { ok: true, pcr0, reason: '', loggedAt: r.integratedTime * 1000 }
}

/** The anchors + every build enclave a carried LINK (a passing `build-enclave` record) reaches from them, minus `deny`. Links may come
 *  in any order; a link that does not verify is skipped, never trusted. → [pcr0] (lowercase hex) */
export async function trustedBuilders (links = [], { anchors = [], deny = [], verify = verifyRelease, now = Date.now(), log = () => {} } = {}) {
  const denied = new Set(deny.map((x) => String(x).toLowerCase()))
  const trusted = new Set(anchors.map((x) => String(x).toLowerCase()).filter((x) => PCR0.test(x) && !denied.has(x)))
  let pending = Array.isArray(links) ? links.slice() : []
  for (let grew = true; grew && pending.length;) {
    grew = false
    const left = []
    for (const l of pending) {
      const r = l && typeof l === 'object' ? l : null
      const repro = r && Array.isArray(r.checks) && r.checks.find((c) => c && c.name === 'reproducible-build')
      const pcr0 = String((r && r.measurement && r.measurement.pcr0) || '').toLowerCase()
      if (!r || r.subject !== 'build-enclave' || r.verdict !== 'pass' || !repro || repro.ok !== true || !PCR0.test(pcr0)) { log('link skipped: not a passing build-enclave record'); continue }
      if (trusted.has(pcr0)) continue
      const v = await verify(r, { acceptedPCR0: [...trusted], now })
      if (v.ok) {
        if (denied.has(pcr0)) { log('link skipped: ' + pcr0.slice(0, 16) + '… is denied'); continue }
        trusted.add(pcr0); grew = true
      } else if (/not an accepted build-enclave image/.test(v.reason)) left.push(l)
      else log('link skipped: ' + v.reason)
    }
    pending = left
  }
  return [...trusted]
}

/** A release record of `subject`, verified against the vendor's trust root → { ok, reason, record, builder, loggedAt, commit, sourceSha256 }.
 *  Only a PASSING record whose source was escrowed counts: an audit is of what was released. */
export async function verifiedRelease (line, { subject, anchors, links = [], deny = [], now = Date.now(), root, rekorKeys } = {}) {
  let record; try { record = typeof line === 'string' ? JSON.parse(line) : line } catch { return { ok: false, reason: 'the release is not JSON' } }
  if (!record || record.kind !== 'release') return { ok: false, reason: 'not a release record' }
  if (subject && record.subject !== subject) return { ok: false, reason: `a ${record.subject} release, not ${subject}` }
  if (record.verdict !== 'pass') return { ok: false, reason: 'the release did not pass' }
  const src = record.source || {}
  if (!/^[0-9a-f]{40}$/.test(String(src.commit)) || !/^[0-9a-f]{64}$/.test(String(src.sha256))) return { ok: false, reason: 'the release names no commit and source hash' }
  const builders = await trustedBuilders(links, { anchors, deny, now, ...(root ? { verify: (r, o) => verifyRelease(r, { ...o, root, ...(rekorKeys ? { rekorKeys } : {}) }) } : {}) })
  const v = await verifyRelease(record, { acceptedPCR0: builders, now, ...(root ? { root } : {}), ...(rekorKeys ? { rekorKeys } : {}) })
  if (!v.ok) return { ok: false, reason: v.reason }
  return { ok: true, reason: '', record, builder: v.pcr0, loggedAt: v.loggedAt, commit: src.commit, sourceSha256: src.sha256, subject: record.subject, measurement: record.measurement }
}

/** The record's own id: sha256 of the line as logged (what a transcript names). */
export const recordId = (line) => createHash('sha256').update(typeof line === 'string' ? line.trim() : JSON.stringify(line)).digest('hex')
