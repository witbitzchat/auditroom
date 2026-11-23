#!/usr/bin/env node
// vendor/cli.mjs — THE VENDOR'S SIDE of an audit (README): admit an auditor, deposit the history, review questions and answers, open the
// vendor's copy of a transcript. Keys are AWS KMS keys (vendor/kms.mjs); nothing here holds a private key.
//
//   admit    --auditor-key <pem> --name <s> [--subjects '*'|a,b] [--days 365] [--per-answer 20 --per-run 200] --kms <sign alias> --out <f>
//   deposit  --git-dir <bare repo> --ref refs/heads/master --push-log <log.jsonl> --hello <hello.json> --images <images.json> [--allow-unattested] --out <dir>
//   decide   --session <id> --stage questions|answers --items <json: [{id, action, reason?, lines?}] | pass-all:<state.json>> --kms <alias> --out <f>
//   open     --box <sealed.json> --kms <box alias> --out <f>
import { readFileSync, writeFileSync, mkdirSync, createReadStream, createWriteStream } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { createCipheriv, createHash, randomBytes } from 'node:crypto'
import { join } from 'node:path'
import { pipeline } from 'node:stream/promises'
import { Transform } from 'node:stream'
import { seal, openWithShared, spkiOf } from '../lib/seal.mjs'
import { checkHello, imagesOf } from '../lib/hello.mjs'
import { ADMISSION_TYPE } from '../lib/session.mjs'
import { FILTER_TYPE } from '../lib/filter.mjs'
import { kmsPublicKey, kmsSignJson, kmsShared } from './kms.mjs'

const [cmd, ...rest] = process.argv.slice(2)
const arg = (k, d = '') => { const i = rest.indexOf(k); return i >= 0 && rest[i + 1] ? rest[i + 1] : d }
const need = (k) => { const v = arg(k); if (!v) { console.error(`${cmd}: ${k} is required`); process.exit(2) } return v }
const say = (l) => console.error('· ' + l)

async function admit () {
  const auditorSpki = spkiOf(readFileSync(need('--auditor-key'), 'utf8'))
  const days = Math.min(366, Math.max(1, Number(arg('--days', '365'))))
  const admission = {
    _type: ADMISSION_TYPE, auditor: { name: need('--name').slice(0, 120), key: auditorSpki.toString('base64') },
    subjects: arg('--subjects', '*').split(',').map((s) => s.trim()).filter(Boolean),
    quote: { perAnswer: Number(arg('--per-answer', '20')), perRun: Number(arg('--per-run', '200')) },
    expires: new Date(Date.now() + days * 86400_000).toISOString(), at: new Date().toISOString(),
  }
  const signature = kmsSignJson(need('--kms'), admission)
  writeFileSync(need('--out'), JSON.stringify({ admission, signature }, null, 1) + '\n')
  say(`admitted ${admission.auditor.name} for ${admission.subjects.join(', ')} until ${admission.expires.slice(0, 10)}`)
}

async function deposit () {
  const gitDir = need('--git-dir'), ref = arg('--ref', 'refs/heads/master'), out = need('--out')
  const hello = JSON.parse(readFileSync(need('--hello'), 'utf8'))
  const h = await checkHello(hello, { images: imagesOf(JSON.parse(readFileSync(need('--images'), 'utf8'))), allowUnattested: rest.includes('--allow-unattested') })
  if (!h.ok) { console.error('✗ the room is not one to deposit into: ' + h.reason); process.exit(1) }
  if (h.unattested) say('⚠ UNATTESTED room (development) — never deposit real history into one')
  mkdirSync(out, { recursive: true })
  const tip = execFileSync('git', ['--git-dir', gitDir, 'rev-parse', '--verify', ref + '^{commit}'], { encoding: 'utf8' }).trim()
  // the room refuses a tip its push log did not log, and any logged head the deposit lacks: deposit exactly the log's newest head
  const log = readFileSync(need('--push-log'), 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l))
  const last = log.length ? log[log.length - 1].statement.commit : null
  if (tip !== last) { console.error(`✗ ${ref} is at ${tip.slice(0, 12)} but the push log's newest head is ${String(last).slice(0, 12)} — log it first (the push logger), then deposit`); process.exit(1) }
  const logged = execFileSync('git', ['--git-dir', gitDir, 'for-each-ref', '--format=%(refname)', 'refs/auditroom/logged/'], { encoding: 'utf8' }).split('\n').filter(Boolean)
  const bundle = join(out, 'history.bundle')
  execFileSync('git', ['--git-dir', gitDir, 'bundle', 'create', '--quiet', bundle, ref, ...logged])
  const key = randomBytes(32), iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', key, iv)
  const sha = createHash('sha256')
  await pipeline(createReadStream(bundle), new Transform({ transform (chunk, _e, cb) { sha.update(chunk); cb(null, chunk) } }), c, createWriteStream(join(out, 'deposit.bin')))
  const meta = { key: key.toString('base64'), iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), tip, bundleSha256: sha.digest('hex') }
  const box = seal(Buffer.from(JSON.stringify(meta)), h.spki, 'deposit')
  writeFileSync(join(out, 'deposit-box.b64'), Buffer.from(JSON.stringify(box)).toString('base64') + '\n')
  execFileSync('rm', ['-f', bundle])
  say(`deposit for room ${hello.keyId}: ${ref} at ${tip.slice(0, 12)} + ${logged.length} kept head(s), bundle ${meta.bundleSha256.slice(0, 12)}… → ${out}/deposit.bin + deposit-box.b64`)
}

async function decide () {
  const stage = need('--stage')
  if (!['questions', 'answers'].includes(stage)) { console.error('--stage questions|answers'); process.exit(2) }
  const spec = need('--items')
  let items
  if (spec.startsWith('pass-all:')) {
    const st = JSON.parse(readFileSync(spec.slice(9), 'utf8'))
    const ids = stage === 'questions' ? [...(st.opened || st).questions.map((q) => q.id), ...((st.opened || st).rules || []).map((r) => r.id)] : st.answers.filter((a) => !a.skipped).map((a) => a.id)
    items = ids.map((id) => ({ id, action: 'pass' }))
  } else items = JSON.parse(readFileSync(spec, 'utf8'))
  const decision = { _type: FILTER_TYPE, session: need('--session'), stage, items, at: new Date().toISOString() }
  const signature = kmsSignJson(need('--kms'), decision)
  writeFileSync(need('--out'), JSON.stringify({ decision: { decision, signature } }) + '\n')
  say(`${stage}: ${items.filter((i) => i.action === 'pass').length} passed, ${items.filter((i) => i.action !== 'pass').length} filtered — signed`)
}

async function openBox () {
  const box = JSON.parse(readFileSync(need('--box'), 'utf8'))
  const alias = need('--kms')
  const plain = await openWithShared(box, kmsShared(alias), kmsPublicKey(alias), 'transcript')
  writeFileSync(need('--out'), plain)
  say('opened the vendor\'s copy → ' + arg('--out'))
}

const CMDS = { admit, deposit, decide, open: openBox }
if (!CMDS[cmd]) { console.error('usage: node auditroom/vendor/cli.mjs admit|deposit|decide|open … (see the header)'); process.exit(2) }
CMDS[cmd]().catch((e) => { console.error('✗ ' + String(e && e.message || e)); process.exit(1) })
