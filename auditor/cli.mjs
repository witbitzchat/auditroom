#!/usr/bin/env node
// auditor/cli.mjs — THE AUDITOR'S SIDE (README): a key of your own, a request sealed to the audit room you checked, and your copy of the
// transcript opened and VERIFIED. Nothing you send can be read on the way: the request (with your model key — you pay the model) is
// sealed to the room's attested key, and the transcript comes back sealed to yours.
//
//   keygen   --out <dir>                                   auditor.key.pem (keep it) + auditor.pub.pem (give it to the vendor)
//   request  --hello <hello.json> --images <images.json> --key <auditor.key.pem> --name <s> --admission <admission.json>
//            --release <file: one release record line> [--links <build-enclave.jsonl>] --questions <questions.json> [--rules <rules.json>]
//            --model <name> [--second-model <name>] --api-key-file <file> --out <request.box.json> [--allow-unattested]
//   open     --box <sealed.json> --key <auditor.key.pem> --images <images.json> --out <transcript.json> [--vendor <vendors/x.json>] [--allow-unattested]
//            --vendor: the transcript's trusted keys must be the vendor's published ones, and Rekor must hold exactly the push entries the
//            room verified (it was not handed an old copy of the log)
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { createPrivateKey, randomBytes } from 'node:crypto'
import { join } from 'node:path'
import { newKeyPair, seal, open, signJson, spkiOf } from '../lib/seal.mjs'
import { checkHello, imagesOf } from '../lib/hello.mjs'
import { REQUEST_TYPE } from '../lib/session.mjs'
import { verifyTranscript, verifyReport } from '../lib/verifyTranscript.mjs'
import { trustOf } from '../lib/session.mjs'
import { checkCompleteAt } from '../lib/pushlog.mjs'

const [cmd, ...rest] = process.argv.slice(2)
const arg = (k, d = '') => { const i = rest.indexOf(k); return i >= 0 && rest[i + 1] ? rest[i + 1] : d }
const need = (k) => { const v = arg(k); if (!v) { console.error(`${cmd}: ${k} is required`); process.exit(2) } return v }
const say = (l) => console.error('· ' + l)
const json = (f) => JSON.parse(readFileSync(f, 'utf8'))
const lines = (f) => readFileSync(f, 'utf8').split('\n').filter((l) => l.trim())

function keygen () {
  const dir = need('--out'); mkdirSync(dir, { recursive: true })
  const k = newKeyPair()
  writeFileSync(join(dir, 'auditor.key.pem'), k.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
  writeFileSync(join(dir, 'auditor.pub.pem'), `-----BEGIN PUBLIC KEY-----\n${k.spki.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----\n`)
  say(`your key is in ${dir}/auditor.key.pem (keep it private); give the vendor ${dir}/auditor.pub.pem`)
}

async function request () {
  const hello = json(need('--hello'))
  const h = await checkHello(hello, { images: imagesOf(json(need('--images'))), allowUnattested: rest.includes('--allow-unattested') })
  if (!h.ok) { console.error('✗ not a room to send to: ' + h.reason); process.exit(1) }
  if (h.unattested) say('⚠ UNATTESTED room (development): what it signs is not an audit')
  else say(`the room is a published audit-room image (PCR0 ${h.pcr0.slice(0, 16)}…)`)
  const privateKey = createPrivateKey(readFileSync(need('--key'), 'utf8'))
  const spki = spkiOf(privateKey)
  const req = {
    _type: REQUEST_TYPE, vendor: hello.vendor, auditor: { name: need('--name').slice(0, 120), key: spki.toString('base64') },
    admission: json(need('--admission')), release: lines(need('--release'))[0], links: arg('--links') ? lines(arg('--links')).map((l) => JSON.parse(l)) : [],
    questions: json(need('--questions')), rules: arg('--rules') ? json(arg('--rules')) : [],
    model: { provider: 'tinfoil', model: need('--model'), ...(arg('--second-model') ? { second: arg('--second-model') } : {}), apiKey: readFileSync(need('--api-key-file'), 'utf8').trim() },
    nonce: randomBytes(16).toString('hex'), at: new Date().toISOString(),
  }
  const box = seal(Buffer.from(JSON.stringify({ request: req, signature: signJson(req, privateKey) })), h.spki, 'request')
  writeFileSync(need('--out'), JSON.stringify({ box }) + '\n')
  say(`request sealed to the room's key ${hello.keyId} (${req.questions.length} question(s)) → ${arg('--out')} — send it within 10 minutes`)
}

async function openTranscript () {
  const privateKey = createPrivateKey(readFileSync(need('--key'), 'utf8'))
  const spki = spkiOf(privateKey)
  const got = json(need('--box'))
  const bundle = JSON.parse(open(got.box || got, privateKey, spki, 'transcript').toString('utf8'))
  const v = await verifyTranscript(bundle, { auditImages: imagesOf(json(need('--images'))), allowUnattested: rest.includes('--allow-unattested') })
  if (!v.ok) { console.error('✗ the transcript does not verify: ' + v.reason); process.exit(1) }
  if (got.report) {
    const r = verifyReport(got.report, got.reportSignature, { enclaveKey: bundle.transcript.enclaveKey, transcriptSha256: v.transcriptSha256 })
    if (!r.ok) { console.error('✗ the public report does not match: ' + r.reason); process.exit(1) }
  }
  writeFileSync(need('--out'), JSON.stringify(bundle, null, 1) + '\n')
  const t = bundle.transcript
  if (arg('--vendor')) {
    const v = json(arg('--vendor'))
    const b64 = (x) => Buffer.from(String(x), 'base64')
    const want = trustOf({ ...v, vendorKey: b64(v.vendorKey), boxKey: b64(v.boxKey) })
    for (const k of ['vendor', 'repo', 'ref', 'vendorKey', 'boxKey', 'pushLogKey', 'anchorsSha256', 'denySha256']) if (t.trust[k] !== want[k]) { console.error(`✗ the room trusted another ${k} than the vendor publishes`); process.exit(1) }
    const c = await checkCompleteAt(t.history.pushLog, v.pushLogKey)
    if (!c.ok) { console.error('✗ ' + c.reason); process.exit(1) }
    console.log(`✓ the room trusted the vendor's published keys and anchors, and saw all ${c.room} push entries Rekor holds up to index ${t.history.pushLog.lastLogIndex}`)
  }
  console.log(`${v.unattested ? '⚠ ' + v.reason : '✓ verified: audit-room image ' + v.pcr0.slice(0, 16) + '…'} · transcript ${v.transcriptSha256.slice(0, 16)}…`)
  console.log(`  ${t.release.subject} @ ${t.release.commit.slice(0, 12)} · history ${t.history.commits} commits, tip ${t.history.tip.slice(0, 12)}${t.history.releaseExistedBy ? ', the release commit existed by ' + new Date(t.history.releaseExistedBy.at * 1000).toISOString() : ''}`)
  console.log(`  ${t.questions.length} question(s), ${t.filters.length} filter(s) by the vendor, ${t.planted.found} place(s) addressed to an AI, model ${t.model.model}`)
}

const CMDS = { keygen, request, open: openTranscript }
if (!CMDS[cmd]) { console.error('usage: node auditroom/auditor/cli.mjs keygen|request|open … (see the header)'); process.exit(2) }
Promise.resolve(CMDS[cmd]()).catch((e) => { console.error('✗ ' + String(e && e.message || e)); process.exit(1) })
