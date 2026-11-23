// helpers.mjs — a fake Rekor (its own key; signed entry timestamps, no inclusion proof) and an ECDSA signer, for the tests.
import { generateKeyPairSync, sign as csign, createHash } from 'node:crypto'
import { canonical } from '../lib/rekor.mjs'

export function fakeRekor ({ start = 1_800_000_000 } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const spki = publicKey.export({ format: 'der', type: 'spki' })
  const logID = createHash('sha256').update(spki).digest('hex')
  const keys = { [Buffer.from(logID, 'hex').toString('base64')]: spki.toString('base64') }
  let index = 100, time = start
  const entries = []
  const submit = async (entry) => {
    const body = Buffer.from(JSON.stringify(entry)).toString('base64')
    const rec = { uuid: 'u' + index, logIndex: index++, logID, integratedTime: time += 60, body }
    rec.set = csign('sha256', Buffer.from(canonical({ body, integratedTime: rec.integratedTime, logID, logIndex: rec.logIndex })), privateKey).toString('base64')
    rec.inclusionProof = null
    entries.push(rec)
    return rec
  }
  return { keys, submit, entries, setTime: (t) => { time = t } }
}

export function ecSigner () {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return {
    spkiDer: publicKey.export({ format: 'der', type: 'spki' }),
    publicPem: publicKey.export({ format: 'pem', type: 'spki' }),
    sign: async (bytes) => csign('sha256', bytes, privateKey),
  }
}
