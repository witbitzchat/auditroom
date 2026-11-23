// server.test.mjs — the enclave's server (enclave/server.mjs) over real HTTP, development mode (no NSM): hello, an encrypted deposit,
// a sealed request, both reviews, the run, and the sealed transcript — with a scripted model. A deposit with a changed byte is refused.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createCipheriv, createHash, randomBytes } from 'node:crypto'
import { makeServer } from '../enclave/server.mjs'
import { runGit, archiveSha256 } from '../lib/history.mjs'
import { nextStatement, logStatement } from '../lib/pushlog.mjs'
import { newKeyPair, seal, open, signJson } from '../lib/seal.mjs'
import { checkHello } from '../lib/hello.mjs'
import { verifyTranscript } from '../lib/verifyTranscript.mjs'
import { REQUEST_TYPE, ADMISSION_TYPE } from '../lib/session.mjs'
import { FILTER_TYPE } from '../lib/filter.mjs'
import { fakeRekor, ecSigner } from './helpers.mjs'

const made = []
const tmp = () => { const d = mkdtempSync(join(tmpdir(), 'ar-srv-')); made.push(d); return d }
process.on('exit', () => { for (const d of made) rmSync(d, { recursive: true, force: true }) })
const GIT = ['-c', 'user.name=v', '-c', 'user.email=v@example.invalid', '-c', 'commit.gpgsign=false']

async function setup () {
  const d = tmp()
  await runGit(['init', '--quiet', '-b', 'master', d])
  mkdirSync(join(d, 'src')); writeFileSync(join(d, 'src/a.mjs'), 'export const a = () => fetch("https://x.example.invalid")\n')
  await runGit(['-C', d, 'add', '-A']); await runGit(['-C', d, ...GIT, 'commit', '--quiet', '-m', 'one'])
  const release = await runGit(['-C', d, 'rev-parse', 'HEAD'])
  const bundle = readFileSync(await (async () => { const p = join(tmp(), 'b.bundle'); await runGit(['-C', d, 'bundle', 'create', '--quiet', p, 'master']); return p })())
  const rekor = fakeRekor(), pl = ecSigner()
  const log = [await logStatement(nextStatement({ repo: 'acme', ref: 'refs/heads/master', commit: release }), { ...pl, submit: rekor.submit, rekorKeys: rekor.keys })]
  const vendorSign = newKeyPair(), vendorBox = newKeyPair(), auditor = newKeyPair()
  const vendor = { name: 'acme', repo: 'acme', ref: 'refs/heads/master', anchors: [], deny: [], vendorKey: vendorSign.spki, boxKey: vendorBox.spki, pushLogKey: pl.publicPem }
  const record = { kind: 'release', subject: 'web-app', verdict: 'pass', source: { commit: release, sha256: await archiveSha256(join(d, '.git'), release) } }
  const chatFor = () => Object.assign(async ({ messages }) => (messages.some((m) => m.role === 'tool')
    ? { message: { content: 'It calls fetch [src/a.mjs:L1].' }, usage: {} }
    : { message: { content: '', tool_calls: [{ id: 't', type: 'function', function: { name: 'search', arguments: '{"pattern":"fetch"}' } }] }, usage: {} }), { attestation: () => null })
  const verifyRelease = async (line) => { const r = JSON.parse(line); return { ok: true, record: r, builder: 'b', loggedAt: 1, commit: r.source.commit, sourceSha256: r.source.sha256, subject: r.subject } }
  const { server } = makeServer({ vendor, chatFor, workDir: tmp(), verifyRelease, rekorKeys: rekor.keys, log: () => {} })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const base = `http://127.0.0.1:${server.address().port}`
  const call = async (method, path, body, headers = {}) => { const r = await fetch(base + path, { method, headers: { 'content-type': 'application/json', ...headers }, body: body === undefined ? undefined : Buffer.isBuffer(body) ? body : JSON.stringify(body) }); return { status: r.status, json: await r.json() } }
  return { server, call, bundle, release, log, vendorSign, vendorBox, auditor, record }
}

function encrypt (bundle, tip) {
  const key = randomBytes(32), iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([c.update(bundle), c.final()])
  return { ct, meta: { key: key.toString('base64'), iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), tip, bundleSha256: createHash('sha256').update(bundle).digest('hex') } }
}

test('★★ the server end to end: hello → deposit → sealed request → reviews → run → a transcript only the auditor and the vendor can open', async () => {
  const w = await setup()
  try {
    const hello = (await w.call('GET', '/hello')).json
    const h = await checkHello(hello, { allowUnattested: true })
    assert.equal(h.ok, true)
    assert.equal((await checkHello(hello, {})).ok, false, 'an unattested room is refused unless asked for')
    const { ct, meta } = encrypt(w.bundle, w.release)
    const boxHeader = Buffer.from(JSON.stringify(seal(Buffer.from(JSON.stringify(meta)), h.spki, 'deposit'))).toString('base64')
    const bad = Buffer.from(ct); bad[10] ^= 1
    assert.equal((await w.call('POST', '/deposit', bad, { 'x-deposit-box': boxHeader })).status, 400, 'a changed byte is refused')
    const dep = await w.call('POST', '/deposit', ct, { 'x-deposit-box': boxHeader })
    assert.equal(dep.status, 200, JSON.stringify(dep.json))
    const admission = { _type: ADMISSION_TYPE, auditor: { name: 'A', key: w.auditor.spki.toString('base64') }, subjects: ['*'], expires: '2099-01-01T00:00:00Z', at: new Date().toISOString() }
    const request = { _type: REQUEST_TYPE, vendor: 'acme', auditor: { name: 'A', key: w.auditor.spki.toString('base64') }, admission: { admission, signature: signJson(admission, w.vendorSign.privateKey) }, release: JSON.stringify(w.record), links: [], questions: [{ id: 'q1', text: 'Network calls?' }], rules: [], model: { provider: 'tinfoil', model: 'm', apiKey: 'secret-key' }, nonce: randomBytes(16).toString('hex'), at: new Date().toISOString() }
    const box = seal(Buffer.from(JSON.stringify({ request, signature: signJson(request, w.auditor.privateKey) })), h.spki, 'request')
    const opened = await w.call('POST', '/session', { box, pushLog: w.log.map((l) => JSON.stringify(l)).join('\n') })
    assert.equal(opened.status, 200, JSON.stringify(opened.json))
    assert.ok(!JSON.stringify(opened.json).includes('secret-key'))
    const sid = opened.json.session
    const dec = (stage, items) => { const d = { _type: FILTER_TYPE, session: sid, stage, items, at: new Date().toISOString() }; return { decision: { decision: d, signature: signJson(d, w.vendorSign.privateKey) } } }
    assert.equal((await w.call('POST', '/session/questions', dec('questions', [{ id: 'q1', action: 'pass' }]))).status, 200)
    assert.equal((await w.call('POST', '/session/run', {})).status, 202)
    let st
    for (let i = 0; i < 50; i++) { st = (await w.call('GET', '/session')).json; if (st.state === 'answers') break; await new Promise((r) => setTimeout(r, 50)) }
    assert.equal(st.state, 'answers')
    assert.match(st.answers[0].text, /calls fetch/)
    const fin = await w.call('POST', '/session/answers', dec('answers', [{ id: 'q1', action: 'pass' }]))
    assert.equal(fin.status, 200, JSON.stringify(fin.json))
    const mine = JSON.parse(open(fin.json.sealed.auditor, w.auditor.privateKey, w.auditor.spki, 'transcript').toString())
    const theirs = JSON.parse(open(fin.json.sealed.vendor, w.vendorBox.privateKey, w.vendorBox.spki, 'transcript').toString())
    assert.deepEqual(mine, theirs)
    const v = await verifyTranscript(mine, { allowUnattested: true })
    assert.equal(v.ok, true, v.reason); assert.equal(v.unattested, true)
    assert.equal((await verifyTranscript(mine, {})).ok, false, 'an unattested transcript is never an audit')
    assert.equal((await w.call('POST', '/session', { box, pushLog: '' })).status, 409, 'one session per boot')
  } finally { w.server.close() }
})
