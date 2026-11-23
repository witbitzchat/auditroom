// model.mjs — THE MODEL ROUTE: the one party outside the enclave that sees code, so it is reached ONLY on a confidential route whose
// hardware evidence is verified first and to which the connection is then PINNED (README; Witbitz's docs/audit-room-product.md § 6):
//   1. Tinfoil's Attestation Transparency Cache returns the router enclave's evidence (AMD SEV-SNP report, AMD's certificate for the chip,
//      the Sigstore provenance of tinfoilsh/confidential-model-router's release, the enclave's TLS certificate);
//   2. `@tinfoilsh/verifier` checks it offline — the report chains to AMD, the measured code is that repo's signed release, the report
//      binds the TLS key;
//   3. every request goes out on a TLS session whose leaf key IS that key (a proxy, a CDN, another instance: refused before a byte).
// The auditor's own API key pays (decision: the auditor pays). The verified facts are returned and named in the transcript.
//
// COPIED from Witbitz's agent/tinfoilAttest.mjs + agent/attestedTool.mjs (2026-11-23), not imported (README § Separable).
import https from 'node:https'
import tls from 'node:tls'
import { X509Certificate, createHash } from 'node:crypto'

export const TINFOIL = Object.freeze({ host: 'inference.tinfoil.sh', repo: 'tinfoilsh/confidential-model-router', atc: 'https://atc.tinfoil.sh/attestation' })
const HEX64 = /^[0-9a-f]{64}$/
const HEX96 = /^[0-9a-f]{96}$/
const fail = (code, detail) => Object.assign(new Error(`${code}${detail ? ': ' + detail : ''}`), { code })

// NO DNS IN THE ENCLAVE: the supervisor forwards a fixed local address per allowed host (enclave/supervisor/main.go), and this maps the
// two names to them. Outside the enclave (tests, a developer's run) there is no map and the system resolver answers.
export const ENCLAVE_HOSTS = Object.freeze({ 'inference.tinfoil.sh': '127.0.0.2', 'atc.tinfoil.sh': '127.0.0.3' })
export function lookupFor (map) {
  if (!map) return undefined
  return (hostname, opts, cb) => {
    const ip = Object.hasOwn(map, hostname) ? map[hostname] : null
    if (!ip) return cb(Object.assign(new Error(hostname + ' is not a host this enclave may reach'), { code: 'ENOTFOUND' }))
    if (opts && opts.all) return cb(null, [{ address: ip, family: 4 }])
    return cb(null, ip, 4)
  }
}

/** POST JSON over plain (unpinned) HTTPS → { status, json } — the attestation cache: its answer is checked offline, not trusted. */
export function httpsPostJson (url, body, { lookup, timeoutMs = 15_000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url)
    const payload = Buffer.from(JSON.stringify(body))
    const req = https.request({ host: u.hostname, path: u.pathname + u.search, method: 'POST', headers: { 'content-type': 'application/json', 'content-length': payload.length }, ...(lookup ? { lookup } : {}), agent: false }, (res) => {
      const c = []; res.on('data', (d) => c.push(d)); res.on('end', () => { try { resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(c).toString('utf8')) }) } catch { resolve({ status: res.statusCode, json: null }) } }); res.on('error', reject)
    })
    req.setTimeout(timeoutMs, () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    req.end(payload)
  })
}

/** Fetch + verify the router's evidence → { fingerprint, measurement, repo, host, releaseTag, at }. Throws `model_unattested`. */
export async function attestTinfoil ({ post = httpsPostJson, lookup, verifierImpl = null, host = TINFOIL.host, repo = TINFOIL.repo, atc = TINFOIL.atc } = {}) {
  let res
  try { res = await post(atc, { enclaveUrl: `https://${host}`, repo }, { lookup }) } catch (e) { throw fail('model_unattested', 'the attestation cache is unreachable (' + String(e && e.message).slice(0, 80) + ')') }
  if (!res || res.status !== 200 || !res.json) throw fail('model_unattested', 'attestation cache http ' + (res && res.status))
  const bundle = res.json
  if (!bundle || bundle.domain !== host || !bundle.enclaveAttestationReport) throw fail('model_unattested', 'the bundle is not for ' + host)
  const Verifier = verifierImpl || (await import('@tinfoilsh/verifier')).Verifier
  const v = new Verifier({ configRepo: repo })
  let r
  try { r = await v.verifyBundle(bundle) } catch (e) { throw fail('model_unattested', String(e && e.message || e).slice(0, 160)) }
  const fingerprint = String(r && r.tlsPublicKeyFingerprint || '').toLowerCase()
  const measurement = String(r && r.measurement && r.measurement.registers && r.measurement.registers[0] || '').toLowerCase()
  if (!HEX64.test(fingerprint) || !HEX96.test(measurement)) throw fail('model_unattested', 'no key binding in the evidence')
  const doc = typeof v.getVerificationDocument === 'function' ? v.getVerificationDocument() : null
  return { provider: 'tinfoil', host, repo, fingerprint, measurement, releaseTag: (doc && doc.releaseTag) || null, at: Date.now() }
}

export function spkiFingerprint (cert) {
  return createHash('sha256').update(new X509Certificate(cert.raw).publicKey.export({ type: 'spki', format: 'der' })).digest('hex')
}

/** One HTTPS POST pinned to `fingerprint` → { status, body:Buffer }. */
export function pinnedPost ({ host, path, headers = {}, body, fingerprint, timeoutMs = 180_000, port = 443, ca, lookup }) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(body)
    const req = https.request({
      host, port, servername: host, path, method: 'POST', headers: { ...headers, 'content-length': payload.length }, agent: false, ...(ca ? { ca } : {}), ...(lookup ? { lookup } : {}),
      checkServerIdentity: (h, cert) => {
        let got; try { got = spkiFingerprint(cert) } catch { return fail('model_pin_mismatch', 'unreadable certificate') }
        if (got !== String(fingerprint).toLowerCase()) return fail('model_pin_mismatch', 'the server key is not the attested key')
        return tls.checkServerIdentity(h, cert)
      },
    }, (res) => { const c = []; res.on('data', (d) => c.push(d)); res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(c) })); res.on('error', reject) })
    req.setTimeout(timeoutMs, () => req.destroy(fail('model_timeout', `no answer within ${timeoutMs} ms`)))
    req.on('error', reject)
    req.end(payload)
  })
}

/** A chat function over the attested route: chat({ messages, tools }) → { message, usage }. One re-attest on a pin mismatch. */
export function tinfoilChat ({ apiKey, model, lookup, attest = () => attestTinfoil({ lookup }), post = pinnedPost, host = TINFOIL.host }) {
  if (!apiKey || !model) throw new Error('tinfoil: an API key and a model are required')
  let att = null
  const chat = async ({ messages, tools = [] }) => {
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!att) att = await attest()
      const body = JSON.stringify({ model, messages, ...(tools.length ? { tools: tools.map((t) => ({ type: 'function', function: t })), tool_choice: 'auto' } : {}), temperature: 0 })
      let res
      try { res = await post({ host, path: '/v1/chat/completions', headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` }, body, fingerprint: att.fingerprint, lookup }) } catch (e) {
        if (e && e.code === 'model_pin_mismatch' && attempt === 0) { att = null; continue }
        throw e
      }
      if (res.status !== 200) throw fail('model_error', `http ${res.status}: ${res.body.toString('utf8').slice(0, 200)}`)
      const j = JSON.parse(res.body.toString('utf8'))
      const message = j.choices && j.choices[0] && j.choices[0].message
      if (!message) throw fail('model_error', 'no message in the answer')
      return { message, usage: j.usage || {} }
    }
    throw fail('model_unattested', 'the pin failed twice')
  }
  chat.attestation = () => att
  return chat
}
