// server.mjs — THE AUDIT ROOM ENCLAVE'S SERVER (auditroom/README.md). Runs inside the Nitro enclave, behind the supervisor
// (enclave/supervisor/main.go): the parent's requests arrive on 127.0.0.1:8080 through vsock; its only way out is Tinfoil (lib/model.mjs).
// Everything an outsider must not read arrives SEALED to this boot's attested key — the auditor's request (it holds their model key), the
// deposit's data key — and everything the auditor gets back is sealed to them and signed by this key (lib/session.mjs).
//
//   GET  /hello                 { enclaveKey, attestation } — user_data {role:'audit-room', hello: keyId}: check it before sealing anything
//   POST /deposit               the vendor's history: header x-deposit-box (sealed, purpose 'deposit': {key, iv, tag, tip, bundleSha256}),
//                               body = the bundle, AES-256-GCM — opened and checked here, kept for this boot
//   POST /session               { box (sealed, purpose 'request': {request, signature}), pushLog (the vendor's log, JSONL) } → the opened session
//   POST /session/questions     { decision } (the vendor's, signed)
//   POST /session/run           starts the agent (202); GET /session follows it
//   GET  /session               { state, answers? } — the answers for the vendor's review
//   POST /session/answers       { decision } → { sealed: { auditor, vendor }, report, reportSignature, enclaveKey, attestation }
//
// One session per boot: a boot's key, its deposit and its run are one audit. (Development: AUDITROOM_ENCLAVE unset → no attestation, the
// transcript is marked unattested and no verifier accepts it as an audit.)
import http from 'node:http'
import { createDecipheriv, createHash } from 'node:crypto'
import { createWriteStream, mkdirSync, readFileSync, renameSync, rmSync, chownSync, existsSync } from 'node:fs'
import { createConnection } from 'node:net'
import { join } from 'node:path'
import { pipeline } from 'node:stream/promises'
import { Transform } from 'node:stream'
import { newKeyPair, open as openBox, keyId } from '../lib/seal.mjs'
import { parseLog } from '../lib/pushlog.mjs'
import { createSession } from '../lib/session.mjs'
import { tinfoilChat, lookupFor, ENCLAVE_HOSTS } from '../lib/model.mjs'

const IN_ENCLAVE = process.env.AUDITROOM_ENCLAVE === '1'
const WORK = process.env.AUDITROOM_WORK || '/work'
const GIT_UID = Number(process.env.AUDITROOM_GIT_UID || 0)
const PORT = Number(process.env.AUDITROOM_PORT || 8080)
const MAX_JSON = 8 << 20
const MAX_DEPOSIT = 4 * 2 ** 30 // not 4 << 30: a 32-bit shift, which is 0

/** The vendor this image holds — BAKED into the image (vendor.json beside this file), so its PCR0 fixes it. */
export function loadVendor (path) {
  const v = JSON.parse(readFileSync(path, 'utf8'))
  const b64 = (x) => Buffer.from(String(x), 'base64')
  for (const k of ['name', 'repo', 'ref', 'vendorKey', 'boxKey', 'pushLogKey']) if (!v[k]) throw new Error('vendor.json: no ' + k)
  return { name: v.name, repo: v.repo, ref: v.ref, anchors: v.anchors || [], deny: v.deny || [], vendorKey: b64(v.vendorKey), boxKey: b64(v.boxKey), pushLogKey: v.pushLogKey }
}

/** The supervisor's attestation door (root-only unix socket) → base64 COSE document. */
function nsmAttest (userData, publicKey, sock = '/run/auditroom/nsm.sock') {
  return new Promise((resolve, reject) => {
    const c = createConnection(sock)
    let buf = ''
    c.on('data', (d) => { buf += d })
    c.on('end', () => { try { const j = JSON.parse(buf); j.doc ? resolve(Buffer.from(j.doc, 'base64')) : reject(new Error(j.error || 'no document')) } catch (e) { reject(e) } })
    c.on('error', reject)
    c.end(JSON.stringify({ userData: Buffer.from(userData).toString('base64'), publicKey: Buffer.from(publicKey).toString('base64') }) + '\n')
  })
}

export function makeServer ({ vendor, attest = IN_ENCLAVE ? nsmAttest : async () => null, chatFor, workDir = WORK, log = (l) => console.error(l), now = Date.now, verifyRelease, rekorKeys } = {}) {
  const key = newKeyPair()
  const kid = keyId(key.spki)
  let hello = null
  let deposit = null
  let session = null
  let running = null
  let opened = null
  mkdirSync(workDir, { recursive: true })
  if (GIT_UID) chownSync(workDir, GIT_UID, GIT_UID)
  const lookup = IN_ENCLAVE ? lookupFor(ENCLAVE_HOSTS) : undefined
  const chat = chatFor || ((m) => {
    if (m.provider !== 'tinfoil') throw new Error('the only model route is tinfoil')
    return tinfoilChat({ apiKey: m.apiKey, model: m.model, lookup })
  })

  async function getHello () {
    if (!hello) {
      const doc = await attest(Buffer.from(JSON.stringify({ role: 'audit-room', hello: kid })), key.spki)
      hello = { image: 'auditroom', enclaveKey: key.spki.toString('base64'), keyId: kid, attestation: doc ? Buffer.from(doc).toString('base64') : null, vendor: vendor.name }
    }
    return hello
  }

  async function takeDeposit (req) {
    if (deposit) throw Object.assign(new Error('this boot already holds a deposit'), { status: 409 })
    let meta
    try { meta = JSON.parse(openBox(JSON.parse(Buffer.from(String(req.headers['x-deposit-box'] || ''), 'base64').toString('utf8')), key.privateKey, key.spki, 'deposit').toString('utf8')) } catch (e) { throw Object.assign(new Error('the deposit box does not open: ' + e.message), { status: 400 }) }
    if (!/^[0-9a-f]{40}$/.test(String(meta.tip)) || !/^[0-9a-f]{64}$/.test(String(meta.bundleSha256))) throw Object.assign(new Error('the deposit names no tip and bundle hash'), { status: 400 })
    const dir = join(workDir, 'deposit'); rmSync(dir, { recursive: true, force: true }); mkdirSync(dir, { recursive: true })
    const tmp = join(dir, 'bundle.part'), out = join(dir, 'history.bundle')
    const d = createDecipheriv('aes-256-gcm', Buffer.from(meta.key, 'base64'), Buffer.from(meta.iv, 'base64'))
    d.setAuthTag(Buffer.from(meta.tag, 'base64'))
    const h = createHash('sha256')
    let n = 0
    const count = new Transform({ transform (chunk, _e, cb) { n += chunk.length; if (n > MAX_DEPOSIT) return cb(new Error('the deposit is too large')); cb(null, chunk) } })
    const hash = new Transform({ transform (chunk, _e, cb) { h.update(chunk); cb(null, chunk) } })
    await pipeline(req, count, d, hash, createWriteStream(tmp, { mode: 0o640 })) // d.final() throws on a changed byte: nothing is kept
    const got = h.digest('hex')
    if (got !== meta.bundleSha256) { rmSync(dir, { recursive: true, force: true }); throw Object.assign(new Error('the bundle is not the one the box names'), { status: 400 }) }
    renameSync(tmp, out)
    if (GIT_UID) { chownSync(dir, GIT_UID, GIT_UID); chownSync(out, GIT_UID, GIT_UID) }
    deposit = { bundlePath: out, bundleSha256: got, tip: meta.tip, bytes: n }
    log(`deposit: ${meta.tip.slice(0, 12)}, ${n} bytes`)
    return { tip: deposit.tip, bundleSha256: got, bytes: n }
  }

  async function openSession (body) {
    if (session) throw Object.assign(new Error('this boot already ran a session'), { status: 409 })
    if (!deposit) throw Object.assign(new Error('no deposit yet'), { status: 409 })
    let signed
    try { signed = JSON.parse(openBox(body.box, key.privateKey, key.spki, 'request').toString('utf8')) } catch (e) { throw Object.assign(new Error('the request box does not open: ' + e.message), { status: 400 }) }
    const lines = parseLog(String(body.pushLog || ''))
    const sdir = join(workDir, 'session'); mkdirSync(sdir, { recursive: true }); if (GIT_UID) chownSync(sdir, GIT_UID, GIT_UID)
    session = createSession({
      config: { vendor, ...(rekorKeys ? { rekorKeys } : {}) },
      deps: { workDir: sdir, key, attest: (ud, pk) => attest(ud, pk), pushLog: async () => lines, deposit: async () => deposit, chatFor: chat, now, log, ...(verifyRelease ? { verifyRelease } : {}) },
    })
    opened = await session.open(signed)
    return opened
  }

  const routes = {
    'GET /hello': async () => getHello(),
    'POST /deposit': async (req) => takeDeposit(req),
    'POST /session': async (req) => openSession(await readJson(req)),
    'POST /session/questions': async (req) => { need(); return session.reviewQuestions((await readJson(req)).decision) },
    'POST /session/run': async () => {
      need()
      if (running) throw Object.assign(new Error('already running'), { status: 409 })
      running = session.run().then((r) => { running = { done: r } }, (e) => { running = { error: String(e && e.message || e).slice(0, 300) } })
      return { state: 'running', status: 202 }
    },
    'GET /session': async () => {
      if (!session) return { state: 'none', deposit: deposit ? { tip: deposit.tip } : null }
      const r = running && running.done
      return { state: session.state(), ...(running && running.error ? { error: running.error } : {}), ...(r ? { answers: r.answers } : {}), ...(opened ? { opened } : {}) }
    },
    'POST /session/answers': async (req) => { need(); session.reviewAnswers((await readJson(req)).decision); return session.finish() },
  }
  const need = () => { if (!session) throw Object.assign(new Error('no session'), { status: 409 }) }

  const server = http.createServer(async (req, res) => {
    const route = routes[`${req.method} ${new URL(req.url, 'http://x').pathname}`]
    const send = (status, obj) => { const b = JSON.stringify(obj); res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b) }); res.end(b) }
    if (!route) return send(404, { error: 'no such route' })
    try { const out = await route(req); send(out && out.status === 202 ? 202 : 200, out) } catch (e) { log(`${req.method} ${req.url}: ${e.message}`); send(e.status || 400, { error: String(e.message || e).slice(0, 500) }) }
  })
  return { server, key, getHello }
}

function readJson (req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0
    req.on('data', (d) => { n += d.length; if (n > MAX_JSON) { req.destroy(); reject(Object.assign(new Error('the body is too large'), { status: 413 })) } else chunks.push(d) })
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')) } catch { reject(Object.assign(new Error('not JSON'), { status: 400 })) } })
    req.on('error', reject)
  })
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const here = new URL('.', import.meta.url).pathname
  const vendor = loadVendor(process.env.AUDITROOM_VENDOR || (existsSync(join(here, 'vendor.json')) ? join(here, 'vendor.json') : '/opt/auditroom/vendor.json'))
  const { server } = makeServer({ vendor })
  server.listen(PORT, '127.0.0.1', () => console.error(`auditroom: listening on 127.0.0.1:${PORT}${IN_ENCLAVE ? '' : ' (DEVELOPMENT: unattested)'}, vendor ${vendor.name}`))
}
