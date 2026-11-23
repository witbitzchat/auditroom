// verifyTranscript.mjs — THE VERIFIER's core (README § Pieces): a transcript is checked with nothing but public facts —
//   AWS's Nitro root → the attestation document → its PCR0 is a PUBLISHED audit-room image → its public key is the transcript's
//   enclaveKey and its user_data names this transcript's sha256 → the enclave's signature over the transcript.
// A report (the public statement) is checked the same way: signed by the same attested key, naming the same transcript hash.
import { verifyAttestation } from './nitroVerify.js'
import { verifyJson, sha256hex } from './seal.mjs'
import { canonical } from './rekor.mjs'

export const userDataFor = (transcriptSha256) => Buffer.from(JSON.stringify({ role: 'audit-room', transcript: transcriptSha256 }))

/** { transcript, signature, attestation (base64 COSE) } → { ok, reason, pcr0, transcriptSha256 } */
export async function verifyTranscript (bundle, { auditImages = [], root, now = Date.now(), allowUnattested = false } = {}) {
  const t = bundle && bundle.transcript
  if (!t || t._type !== 'urn:auditroom:transcript:v1') return { ok: false, reason: 'not a transcript' }
  const spki = Buffer.from(String(t.enclaveKey || ''), 'base64')
  if (!verifyJson(t, bundle.signature, spki)) return { ok: false, reason: 'the enclave\'s signature does not verify' }
  const tsha = sha256hex(Buffer.from(canonical(t)))
  if (!bundle.attestation) return allowUnattested ? { ok: true, reason: 'UNATTESTED (development run) — not an audit', pcr0: null, transcriptSha256: tsha, unattested: true } : { ok: false, reason: 'no attestation: not made by an audit-room enclave' }
  let doc
  try { doc = await verifyAttestation(Buffer.from(bundle.attestation, 'base64'), { ...(root ? { root } : {}), now, atDocTime: true }) } catch (e) { return { ok: false, reason: 'the attestation does not verify: ' + String(e.message || e).split('\n')[0] } }
  const pcr0 = String(doc.pcrs[0] || '').toLowerCase()
  if (!auditImages.map((x) => String(x).toLowerCase()).includes(pcr0)) return { ok: false, pcr0, reason: `PCR0 ${pcr0.slice(0, 16)}… is not a published audit-room image` }
  if (!doc.publicKey || !Buffer.from(doc.publicKey).equals(spki)) return { ok: false, pcr0, reason: 'the attested key is not the transcript\'s key' }
  if (!Buffer.from(doc.userData || []).equals(userDataFor(tsha))) return { ok: false, pcr0, reason: 'the attestation was not made for this transcript' }
  return { ok: true, reason: '', pcr0, transcriptSha256: tsha }
}

/** The public report, against the verified transcript's key and hash → { ok, reason } */
export function verifyReport (report, signature, { enclaveKey, transcriptSha256 }) {
  if (!report || report._type !== 'urn:auditroom:report:v1') return { ok: false, reason: 'not a report' }
  if (report.transcriptSha256 !== transcriptSha256) return { ok: false, reason: 'the report names another transcript' }
  if (!verifyJson(report, signature, Buffer.from(String(enclaveKey), 'base64'))) return { ok: false, reason: 'the report is not signed by the transcript\'s enclave' }
  return { ok: true, reason: '' }
}
