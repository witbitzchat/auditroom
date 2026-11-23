// hello.mjs — BEFORE SEALING ANYTHING TO AN AUDIT ROOM (the auditor's request, the vendor's deposit): its /hello is checked here —
// AWS's Nitro root → the document's PCR0 is a PUBLISHED audit-room image (images.json) → its public key is the key we would seal to →
// its user_data names that key. A hello that fails is never sealed to: the bytes would reach something that is not the measured room.
import { verifyAttestation } from './nitroVerify.js'
import { keyId } from './seal.mjs'

/** → { ok, reason, spki (Buffer), pcr0, unattested? } */
export async function checkHello (hello, { images = [], allowUnattested = false, root, now = Date.now() } = {}) {
  if (!hello || hello.image !== 'auditroom' || !hello.enclaveKey) return { ok: false, reason: 'not an audit room\'s hello' }
  const spki = Buffer.from(String(hello.enclaveKey), 'base64')
  if (hello.keyId && hello.keyId !== keyId(spki)) return { ok: false, reason: 'the hello names another key' }
  if (!hello.attestation) return allowUnattested ? { ok: true, reason: 'UNATTESTED (development)', spki, pcr0: null, unattested: true } : { ok: false, reason: 'no attestation: this is not a measured audit room' }
  let doc
  try { doc = await verifyAttestation(Buffer.from(hello.attestation, 'base64'), { ...(root ? { root } : {}), now, maxAgeMs: 24 * 3600_000 }) } catch (e) { return { ok: false, reason: 'the attestation does not verify: ' + String(e.message || e).split('\n')[0] } }
  const pcr0 = String(doc.pcrs[0] || '').toLowerCase()
  if (!images.map((x) => String(x).toLowerCase()).includes(pcr0)) return { ok: false, pcr0, reason: `PCR0 ${pcr0.slice(0, 16)}… is not a published audit-room image` }
  if (!doc.publicKey || !Buffer.from(doc.publicKey).equals(spki)) return { ok: false, pcr0, reason: 'the attested key is not the hello\'s key' }
  if (!Buffer.from(doc.userData || []).equals(Buffer.from(JSON.stringify({ role: 'audit-room', hello: keyId(spki) })))) return { ok: false, pcr0, reason: 'the attestation was not made for this hello' }
  return { ok: true, reason: '', spki, pcr0 }
}

/** The published audit-room images: images.json → [pcr0] */
export const imagesOf = (j) => (Array.isArray(j && j.images) ? j.images.map((i) => String(i.pcr0 || i).toLowerCase()) : [])
