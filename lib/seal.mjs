// seal.mjs — keys, signatures and sealed boxes for the audit room, all P-256 (what AWS KMS, Rekor and Nitro tooling share):
//   sign/verify   ECDSA P-256 SHA-256, DER, over canonical JSON
//   seal/open     ECIES: an ephemeral P-256 key, ECDH with the recipient's key, HKDF-SHA256 → AES-256-GCM; the recipient's key id and
//                 a purpose are bound in (AAD), so a box for one purpose never opens as another
import { createECDH, createPublicKey, createPrivateKey, createHash, generateKeyPairSync, hkdfSync, randomBytes, createCipheriv, createDecipheriv, sign as csign, verify as cverify, diffieHellman } from 'node:crypto'
import { canonical } from './rekor.mjs'

export const sha256hex = (b) => createHash('sha256').update(b).digest('hex')
export const keyId = (spkiDer) => sha256hex(Buffer.from(spkiDer)).slice(0, 32)
export const spkiOf = (key) => (typeof key === 'string' && !key.includes('BEGIN') ? Buffer.from(key, 'base64') : createPublicKey(key).export({ format: 'der', type: 'spki' }))
const pubOf = (spki) => createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' })

export function newKeyPair () {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { privateKey, spki: publicKey.export({ format: 'der', type: 'spki' }) }
}

export const signJson = (obj, privateKey) => csign('sha256', Buffer.from(canonical(obj)), privateKey).toString('base64')
export function verifyJson (obj, sigB64, spki) {
  try { return cverify('sha256', Buffer.from(canonical(obj)), pubOf(spki), Buffer.from(String(sigB64), 'base64')) } catch { return false }
}

function derive (shared, info, salt) { return Buffer.from(hkdfSync('sha256', shared, salt, Buffer.from(info), 32)) }

/** Seal `plaintext` to the holder of `recipientSpki` for `purpose` → JSON-able box. */
export function seal (plaintext, recipientSpki, purpose) {
  const eph = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: pubOf(recipientSpki) })
  const ephSpki = eph.publicKey.export({ format: 'der', type: 'spki' })
  const head = { v: 1, alg: 'ecies-p256-hkdf-sha256-aes256gcm', purpose: String(purpose), to: keyId(recipientSpki), eph: ephSpki.toString('base64') }
  const aad = Buffer.from(canonical(head))
  const key = derive(shared, 'auditroom seal v1 ' + purpose, ephSpki)
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', key, iv); c.setAAD(aad)
  const ct = Buffer.concat([c.update(Buffer.from(plaintext)), c.final()])
  return { ...head, iv: iv.toString('base64'), ct: ct.toString('base64'), tag: c.getAuthTag().toString('base64') }
}

/** Open a box with our private key → Buffer. Throws on anything wrong (another key, another purpose, a changed byte). */
export function open (box, privateKey, ownSpki, purpose) {
  return openWithShared(box, (ephSpki) => diffieHellman({ privateKey, publicKey: pubOf(ephSpki) }), ownSpki, purpose)
}

/** The same, with the ECDH done elsewhere — `sharedFor(ephSpki)` → the raw shared secret (e.g. AWS KMS DeriveSharedSecret, where the
 *  private key never leaves KMS). May be async: then this returns a Promise. */
export function openWithShared (box, sharedFor, ownSpki, purpose) {
  if (!box || box.v !== 1 || box.purpose !== purpose) throw new Error('seal: not a box for ' + purpose)
  if (box.to !== keyId(ownSpki)) throw new Error('seal: not sealed to this key')
  const ephSpki = Buffer.from(box.eph, 'base64')
  const shared = sharedFor(ephSpki)
  return shared && typeof shared.then === 'function' ? shared.then((sh) => finishOpen(box, sh, ephSpki, purpose)) : finishOpen(box, shared, ephSpki, purpose)
}

function finishOpen (box, shared, ephSpki, purpose) {
  const head = { v: 1, alg: box.alg, purpose: box.purpose, to: box.to, eph: box.eph }
  const key = derive(Buffer.from(shared), 'auditroom seal v1 ' + purpose, ephSpki)
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64')); d.setAAD(Buffer.from(canonical(head))); d.setAuthTag(Buffer.from(box.tag, 'base64'))
  return Buffer.concat([d.update(Buffer.from(box.ct, 'base64')), d.final()])
}

export { createPrivateKey, createECDH }
