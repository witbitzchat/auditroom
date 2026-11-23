// rekor.mjs — COPIED from Witbitz's tools/build-enclave/rekor.mjs (2026-11-23), not imported: the audit room keeps no import into
// Witbitz's code (README § Separable), so it can move to its own repository unchanged. Keep the two in step by hand.
//
// rekor.mjs — the PUBLIC half of the build enclave's log (docs/build-enclave.md §1.4; the owner, 2026-10-13: "Yes,
// Rekor"). Every release verdict is entered in Sigstore's transparency log as a `hashedrekord`: the sha256 of the
// verdict, the build enclave's signature over it, and its public key. Rekor answers with a SIGNED ENTRY TIMESTAMP and an
// INCLUSION PROOF, which ride back into our own log line — so a reader can check, offline and without trusting us, that
// a third party held this exact verdict at that time. Our own chained log can be rewritten by whoever holds the repo;
// this one cannot.
//
// Pure except `submit` (one POST). Verification takes Rekor's public keys by their log id (sha256 of the key's SPKI),
// as Sigstore's trusted root publishes them — the production key is compiled in below.
import { createHash, createPublicKey, verify as cverify } from 'node:crypto'

// Sigstore's production Rekor (v1, the log their signing config names for writes), from sigstore/root-signing
// targets/trusted_root.json, 2026-10-13. keyId = base64(sha256(SPKI)).
export const REKOR_URL = 'https://rekor.sigstore.dev'
export const REKOR_KEYS = Object.freeze({
  'wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==',
})

const sha256 = (b) => createHash('sha256').update(b).digest()
const b64 = (b) => Buffer.from(b).toString('base64')
const pemOf = (spkiDer) => `-----BEGIN PUBLIC KEY-----\n${b64(spkiDer).match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----\n`
const spkiKey = (spkiB64) => createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' })

/** RFC 8785-style canonical JSON for the objects Rekor signs (strings, integers, nested objects): keys sorted, no space. */
export function canonical (v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']'
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}'
}

/** The hashedrekord body for an artifact signed by `spkiDer`'s key (ECDSA P-256, SHA-256). */
export function hashedRekord (artifact, sigDer, spkiDer) {
  return {
    apiVersion: '0.0.1',
    kind: 'hashedrekord',
    spec: {
      data: { hash: { algorithm: 'sha256', value: sha256(artifact).toString('hex') } },
      signature: { content: b64(sigDer), publicKey: { content: b64(pemOf(spkiDer)) } },
    },
  }
}

/** POST the entry → the record we keep: { uuid, logIndex, logID, integratedTime, body, set, inclusionProof }. */
export async function submit (entry, { url = REKOR_URL, fetch = globalThis.fetch, timeoutMs = 30000 } = {}) {
  const r = await fetch(url + '/api/v1/log/entries', {
    method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(entry), signal: AbortSignal.timeout(timeoutMs),
  })
  const text = await r.text()
  // 409 = this exact entry is already in the log (a retry after a lost answer): Rekor names it, and it is fetched back.
  if (r.status === 409) {
    const loc = r.headers.get('location')
    if (!loc) throw new Error('rekor: 409 with no location')
    const g = await fetch(new URL(loc, url).toString(), { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(timeoutMs) })
    if (!g.ok) throw new Error('rekor: could not read back the existing entry: ' + g.status)
    return recordOf(JSON.parse(await g.text()))
  }
  if (!r.ok) throw new Error(`rekor: ${r.status} ${text.slice(0, 200)}`)
  return recordOf(JSON.parse(text))
}

/** Rekor's `{ <uuid>: entry }` answer → the record. */
export function recordOf (answer) {
  const [uuid, e] = Object.entries(answer || {})[0] || []
  if (!uuid || !e) throw new Error('rekor: empty answer')
  const v = e.verification || {}
  return {
    uuid, logIndex: e.logIndex, logID: e.logID, integratedTime: e.integratedTime, body: e.body,
    set: v.signedEntryTimestamp || null, inclusionProof: v.inclusionProof || null,
  }
}

/** A Sigstore bundle's tlogEntry (the shape sigstore clients store) → the same record. */
export function recordFromBundleEntry (t) {
  const p = t.inclusionProof
  return {
    uuid: null, logIndex: Number(t.logIndex), logID: Buffer.from(t.logId.keyId, 'base64').toString('hex'),
    integratedTime: Number(t.integratedTime), body: t.canonicalizedBody, set: t.inclusionPromise && t.inclusionPromise.signedEntryTimestamp,
    inclusionProof: p && { logIndex: Number(p.logIndex), treeSize: Number(p.treeSize), rootHash: Buffer.from(p.rootHash, 'base64').toString('hex'),
      hashes: p.hashes.map((h) => Buffer.from(h, 'base64').toString('hex')), checkpoint: p.checkpoint && p.checkpoint.envelope },
  }
}

/** RFC 9162 §2.1.3.2 — does `hashes` take leaf `index` of a tree of `size` to `root`? (all hex) */
export function verifyInclusion (index, size, leafHash, hashes, root) {
  let fn = BigInt(index), sn = BigInt(size) - 1n
  let r = Buffer.from(leafHash, 'hex')
  if (fn > sn) return false
  for (const ph of hashes) {
    const p = Buffer.from(ph, 'hex')
    if (sn === 0n) return false
    if ((fn & 1n) === 1n || fn === sn) {
      r = sha256(Buffer.concat([Buffer.from([1]), p, r]))
      if ((fn & 1n) === 0n) { do { fn >>= 1n; sn >>= 1n } while ((fn & 1n) === 0n && fn !== 0n) }
    } else {
      r = sha256(Buffer.concat([Buffer.from([1]), r, p]))
    }
    fn >>= 1n; sn >>= 1n
  }
  return sn === 0n && r.toString('hex') === String(root).toLowerCase()
}

/** A signed note (the checkpoint): its first lines name the tree, and one signature line is the log's.
 *  → { ok, size, rootHash, reason } */
export function verifyCheckpoint (note, logIdHex, spkiB64) {
  const at = note.indexOf('\n\n')
  if (at < 0) return { ok: false, reason: 'checkpoint: no signature block' }
  const text = note.slice(0, at + 1)
  const [, sizeLine, rootLine] = text.split('\n')
  const hint = Buffer.from(logIdHex, 'hex').subarray(0, 4)
  for (const line of note.slice(at + 2).split('\n')) {
    const m = /^— (\S+) (\S+)$/.exec(line)
    if (!m) continue
    const raw = Buffer.from(m[2], 'base64')
    if (raw.length < 5 || !raw.subarray(0, 4).equals(hint)) continue
    const ok = cverify('sha256', Buffer.from(text), spkiKey(spkiB64), raw.subarray(4))
    return ok ? { ok: true, size: Number(sizeLine), rootHash: Buffer.from(rootLine, 'base64').toString('hex') } : { ok: false, reason: 'checkpoint: the log\'s signature does not verify' }
  }
  return { ok: false, reason: 'checkpoint: no signature from this log' }
}

/** Verify a record against Rekor's keys: the signed entry timestamp, the inclusion proof and its checkpoint.
 *  `expect` (optional) = the body we submitted — the record must be FOR it. → { ok, reason, integratedTime } */
export function verifyRecord (rec, { keys = REKOR_KEYS, expect = null } = {}) {
  if (!rec || !rec.body) return { ok: false, reason: 'no record' }
  const keyId = Buffer.from(String(rec.logID || ''), 'hex').toString('base64')
  const spki = keys[keyId]
  if (!spki) return { ok: false, reason: `rekor: log ${String(rec.logID).slice(0, 12)}… is not a log we accept` }
  if (expect) {
    let got; try { got = JSON.parse(Buffer.from(rec.body, 'base64').toString('utf8')) } catch { return { ok: false, reason: 'rekor: body is not JSON' } }
    const a = got.spec || {}, b = expect.spec
    if (got.kind !== 'hashedrekord' || a.data?.hash?.value !== b.data.hash.value || a.signature?.content !== b.signature.content ||
        a.signature?.publicKey?.content !== b.signature.publicKey.content) return { ok: false, reason: 'rekor: the logged entry is not this verdict\'s' }
  }
  if (!rec.set) return { ok: false, reason: 'rekor: no signed entry timestamp' }
  const payload = canonical({ body: rec.body, integratedTime: Number(rec.integratedTime), logID: rec.logID, logIndex: Number(rec.logIndex) })
  if (!cverify('sha256', Buffer.from(payload), spkiKey(spki), Buffer.from(rec.set, 'base64'))) return { ok: false, reason: 'rekor: the signed entry timestamp does not verify' }
  const p = rec.inclusionProof
  if (p) {
    const leaf = sha256(Buffer.concat([Buffer.from([0]), Buffer.from(rec.body, 'base64')])).toString('hex')
    if (!verifyInclusion(p.logIndex, p.treeSize, leaf, p.hashes, p.rootHash)) return { ok: false, reason: 'rekor: the inclusion proof does not reach its root' }
    if (p.checkpoint) {
      const c = verifyCheckpoint(p.checkpoint, rec.logID, spki)
      if (!c.ok) return c
      if (c.size !== Number(p.treeSize) || c.rootHash !== String(p.rootHash).toLowerCase()) return { ok: false, reason: 'rekor: the checkpoint names another tree' }
    }
  }
  return { ok: true, reason: '', integratedTime: Number(rec.integratedTime), proven: !!p }
}
