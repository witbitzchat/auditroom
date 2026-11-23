// pushlog.mjs — THE PUSH LOG: every move of a vendor's main branch, signed by the vendor's key and entered in Rekor
// (README § The push log; Witbitz's docs/attested-audit.md § 11.6 decision 4). A git commit's hash fixes its whole ancestry, so a
// logged head proves every commit under it existed by the time Rekor gives — "when was this commit made" becomes "it existed by T".
//
// One log line = { statement, signature, rekor }:
//   statement  { _type, repo, ref, commit, previous, ff, seenAt, prevLine }  — the signed bytes are canonical(statement)
//   signature  base64 DER ECDSA P-256 / SHA-256 over those bytes (the vendor's key)
//   rekor      the hashedrekord record Rekor answered (signed entry timestamp + inclusion proof)
// `prevLine` chains the lines (sha256 of the previous line's canonical statement), `previous` names the commit logged before, and
// `ff` says whether this head descends from it — a rewritten branch shows as ff:false, logged, never hidden.
//
// Pure: git, the signer and storage are passed in (vendor/pushlog.mjs wires them).
import { createHash, createPublicKey, verify as cverify } from 'node:crypto'
import { canonical, hashedRekord, verifyRecord } from './rekor.mjs'

export const PUSH_TYPE = 'urn:auditroom:push:v1' // a URN: the audit room owns no domain yet
const HEX40 = /^[0-9a-f]{40}$/
const sha256hex = (b) => createHash('sha256').update(b).digest('hex')

/** The bytes a statement is signed as. */
export const statementBytes = (s) => Buffer.from(canonical(s), 'utf8')
/** The chain link for a line: sha256 of its canonical statement. */
export const lineHash = (line) => sha256hex(statementBytes(line.statement))

/** The next statement, or null when `commit` is already the last one logged. */
export function nextStatement ({ repo, ref, commit, lastLine = null, ff = null, now = new Date() }) {
  if (!repo || !ref) throw new Error('pushlog: repo and ref are required')
  if (!HEX40.test(String(commit))) throw new Error('pushlog: commit must be a 40-hex sha1')
  const last = lastLine && lastLine.statement
  if (last && last.commit === commit) return null
  return {
    _type: PUSH_TYPE, repo: String(repo), ref: String(ref), commit,
    previous: last ? last.commit : null,
    ff: last ? (ff === true ? true : ff === false ? false : null) : null,
    seenAt: new Date(now).toISOString(),
    prevLine: lastLine ? lineHash(lastLine) : null,
  }
}

/** Sign + log one statement → the line to append. `sign(bytes)` → DER signature; `submit(entry)` → Rekor record. */
export async function logStatement (statement, { sign, spkiDer, submit, rekorKeys }) {
  const bytes = statementBytes(statement)
  const sig = Buffer.from(await sign(bytes))
  if (!cverify('sha256', bytes, createPublicKey({ key: spkiDer, format: 'der', type: 'spki' }), sig)) throw new Error('pushlog: the signer\'s signature does not verify under its own public key')
  const entry = hashedRekord(bytes, sig, spkiDer)
  const rekor = await submit(entry)
  const v = verifyRecord(rekor, { expect: entry, ...(rekorKeys ? { keys: rekorKeys } : {}) })
  if (!v.ok) throw new Error('pushlog: ' + v.reason)
  return { statement, signature: sig.toString('base64'), rekor }
}

/** Parse a JSONL log. Throws on a line that is not JSON. */
export function parseLog (text) {
  return String(text || '').split('\n').filter((l) => l.trim()).map((l, i) => {
    try { return JSON.parse(l) } catch { throw new Error('pushlog: line ' + (i + 1) + ' is not JSON') }
  })
}

/** Verify a whole log against the vendor's public key (PEM or SPKI DER) and Rekor's keys.
 *  → { ok, reason, entries: [{ commit, previous, ff, at (Rekor's integratedTime, seconds), logIndex }], rewrites } */
export function verifyPushLog (lines, { publicKey, repo = null, ref = null, rekorKeys } = {}) {
  const key = Buffer.isBuffer(publicKey) ? createPublicKey({ key: publicKey, format: 'der', type: 'spki' }) : createPublicKey(publicKey)
  const spkiDer = key.export({ format: 'der', type: 'spki' })
  const entries = []
  let prev = null, rewrites = 0
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i], s = line && line.statement
    const bad = (why) => ({ ok: false, reason: `line ${i + 1}: ${why}`, entries, rewrites })
    if (!s || s._type !== PUSH_TYPE || !HEX40.test(String(s.commit))) return bad('not a push statement')
    if (repo && s.repo !== repo) return bad('another repository (' + s.repo + ')')
    if (ref && s.ref !== ref) return bad('another ref (' + s.ref + ')')
    if (s.prevLine !== (prev ? lineHash(prev) : null)) return bad('the chain is broken (prevLine)')
    if (s.previous !== (prev ? prev.statement.commit : null)) return bad('previous names another commit than the line before')
    if (prev && s.commit === prev.statement.commit) return bad('the same commit logged twice in a row')
    const bytes = statementBytes(s), sig = Buffer.from(String(line.signature || ''), 'base64')
    if (!cverify('sha256', bytes, key, sig)) return bad('the vendor\'s signature does not verify')
    const v = verifyRecord(line.rekor, { expect: hashedRekord(bytes, sig, spkiDer), ...(rekorKeys ? { keys: rekorKeys } : {}) })
    if (!v.ok) return bad(v.reason)
    if (entries.length && v.integratedTime < entries[entries.length - 1].at) return bad('Rekor\'s time goes backwards')
    if (s.ff === false) rewrites++
    entries.push({ commit: s.commit, previous: s.previous, ff: s.ff, at: v.integratedTime, logIndex: Number(line.rekor.logIndex), proven: v.proven })
    prev = line
  }
  return { ok: true, reason: '', entries, rewrites }
}

/** The earliest time `commit` is proven to have existed: the first logged head that IS it or descends from it.
 *  `isAncestor(a, b)` → whether a is an ancestor of (or equal to) b. → { at, head } or null (never logged). */
export async function existedBy (commit, entries, isAncestor) {
  for (const e of entries) if (e.commit === commit || await isAncestor(commit, e.commit)) return { at: e.at, head: e.commit }
  return null
}

/** COMPLETENESS, from Rekor alone: every entry Rekor holds under the vendor's push-log key is a line of this log, and every line is one
 *  of them — so a vendor cannot sign a head and leave it out of the log it shows (a hidden fork), and a host cannot hand the room an
 *  old copy of the log without the difference showing. `retrieve(pem)` → Rekor's UUIDs for the key (index/retrieve).
 *  → { ok, reason, rekor: n, log: n, missing: [uuid], extra: [uuid] } */
export async function checkComplete (lines, publicKeyPem, { retrieve = rekorUuidsForKey } = {}) {
  const tail = (u) => String(u || '').slice(-64).toLowerCase()
  const inRekor = new Set((await retrieve(publicKeyPem)).map(tail))
  const inLog = new Set(lines.map((l) => tail(l.rekor && l.rekor.uuid)))
  const missing = [...inRekor].filter((u) => !inLog.has(u)) // signed by the vendor, absent from the log
  const extra = [...inLog].filter((u) => !inRekor.has(u))
  const ok = !missing.length && !extra.length
  return { ok, reason: ok ? '' : `${missing.length} entr${missing.length === 1 ? 'y' : 'ies'} under the key not in the log, ${extra.length} line(s) Rekor does not index`, rekor: inRekor.size, log: inLog.size, missing, extra }
}

/** Rekor's UUIDs for every entry under a public key (PEM). */
export async function rekorUuidsForKey (pem, { url = 'https://rekor.sigstore.dev', fetchImpl = fetch } = {}) {
  const r = await fetchImpl(url + '/api/v1/index/retrieve', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ publicKey: { format: 'x509', content: Buffer.from(pem).toString('base64') } }), signal: AbortSignal.timeout(30_000) })
  if (!r.ok) throw new Error('rekor index: ' + r.status)
  const j = await r.json()
  if (!Array.isArray(j)) throw new Error('rekor index: not a list')
  return j
}

/** THE ROOM SAW THE WHOLE LOG: Rekor's entries under the key, up to the transcript's last logIndex, number exactly the entries the room
 *  verified — so the host did not hand it an old copy. → { ok, reason, rekorUpTo, room } */
export async function checkCompleteAt ({ entries, lastLogIndex }, publicKeyPem, { url = 'https://rekor.sigstore.dev', fetchImpl = fetch, retrieve = (pem) => rekorUuidsForKey(pem, { url, fetchImpl }) } = {}) {
  const uuids = await retrieve(publicKeyPem)
  let upTo = 0
  for (let i = 0; i < uuids.length; i += 10) {
    const r = await fetchImpl(url + '/api/v1/log/entries/retrieve', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ entryUUIDs: uuids.slice(i, i + 10) }), signal: AbortSignal.timeout(30_000) })
    if (!r.ok) throw new Error('rekor retrieve: ' + r.status)
    for (const answer of await r.json()) for (const e of Object.values(answer)) if (Number(e.logIndex) <= Number(lastLogIndex)) upTo++
  }
  const ok = upTo === Number(entries)
  return { ok, reason: ok ? '' : `Rekor holds ${upTo} push entries up to log index ${lastLogIndex}, the room verified ${entries} — it was handed an incomplete log`, rekorUpTo: upTo, room: Number(entries) }
}
