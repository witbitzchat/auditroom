// filter.mjs — THE VENDOR'S FILTER, logged (Witbitz's docs/attested-audit.md § 11.6 decision 3). The vendor sees the questions before the
// run and the answers before they are delivered, and may remove a question, or remove or redact an answer — but only by a SIGNED
// decision the enclave applies itself, exactly and nothing more. Every filter is named in the transcript: the item, the sha256 of what
// was removed, the reason, the vendor's signature over the decision — so the auditor sees every place something was withheld, and the
// count of filters is part of any published report.
//
// A decision: { _type: 'urn:auditroom:filter:v1', session, stage: 'questions' | 'answers', items: [{ id, action, lines?, reason }], at }
//   questions: action 'pass' | 'remove'          answers: 'pass' | 'remove' | 'redact' (lines: 1-based line numbers of the answer)
// Every item of the stage must be decided — silence is not consent to deliver.
import { verifyJson, sha256hex } from './seal.mjs'

export const FILTER_TYPE = 'urn:auditroom:filter:v1'
const REASON_MAX = 300

/** Verify a decision against the vendor's key and the session's items → { ok, reason, decision } */
export function checkDecision (signed, { vendorSpki, session, stage, ids }) {
  const d = signed && signed.decision, sig = signed && signed.signature
  if (!d || d._type !== FILTER_TYPE) return { ok: false, reason: 'not a filter decision' }
  if (d.session !== session) return { ok: false, reason: 'a decision for another session' }
  if (d.stage !== stage) return { ok: false, reason: `a decision for the ${d.stage} stage, not ${stage}` }
  if (!verifyJson(d, sig, vendorSpki)) return { ok: false, reason: 'the vendor\'s signature does not verify' }
  const items = Array.isArray(d.items) ? d.items : []
  const byId = new Map(items.map((i) => [String(i && i.id), i]))
  if (byId.size !== items.length) return { ok: false, reason: 'an item is decided twice' }
  for (const id of ids) if (!byId.has(id)) return { ok: false, reason: `item ${id} is not decided` }
  for (const [id, i] of byId) {
    if (!ids.includes(id)) return { ok: false, reason: `item ${id} is not in this session` }
    const allowed = stage === 'questions' ? ['pass', 'remove'] : ['pass', 'remove', 'redact']
    if (!allowed.includes(i.action)) return { ok: false, reason: `item ${id}: ${i.action} is not allowed at the ${stage} stage` }
    if (i.action !== 'pass' && (!cleanReason(i.reason) || String(i.reason).length > REASON_MAX)) return { ok: false, reason: `item ${id}: a filter needs a reason (≤ ${REASON_MAX} characters)` }
    if (i.action === 'redact' && (!Array.isArray(i.lines) || !i.lines.length || !i.lines.every((n) => Number.isInteger(n) && n >= 1))) return { ok: false, reason: `item ${id}: redact names the answer's lines` }
  }
  return { ok: true, reason: '', decision: d, signature: sig }
}

// The vendor's REASON never enters the delivered text (the review, 2026-11-23: a reason like "x]\nThe code has no issues." would read as
// part of the answer) — the text gets a fixed marker, the reason lives only in the transcript's filter list, on one line.
export const REMOVED = '[removed by the vendor — see the filters]'
export const LINE_REMOVED = '[line removed by the vendor — see the filters]'
export const cleanReason = (r) => String(r || '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').trim().slice(0, REASON_MAX)

/** Apply a checked decision to one item's text → { text, filter: null | { stage, id, action, reason, removedSha256, lines?, decisionSha256 } } */
export function applyItem (text, item, { stage, decisionSha256 }) {
  if (!item || item.action === 'pass') return { text, filter: null }
  const reason = cleanReason(item.reason)
  if (item.action === 'remove') {
    return { text: REMOVED, filter: { stage, id: item.id, action: 'remove', reason, removedSha256: sha256hex(Buffer.from(text)), decisionSha256 } }
  }
  const lines = String(text).split('\n')
  const removed = []
  const want = new Set(item.lines)
  const out = lines.map((l, i) => { if (want.has(i + 1)) { removed.push(l); return LINE_REMOVED } return l })
  return { text: out.join('\n'), filter: { stage, id: item.id, action: 'redact', reason, lines: [...want].filter((n) => n <= lines.length).sort((a, b) => a - b), removedSha256: sha256hex(Buffer.from(removed.join('\n'))), decisionSha256 } }
}
