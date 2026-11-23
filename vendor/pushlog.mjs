#!/usr/bin/env node
// vendor/pushlog.mjs — a VENDOR's push logger (README § The push log): run it every few minutes; when the branch moved, it signs the
// new head with the vendor's key, enters it in Rekor and appends the line to the log. A missed move is covered by the next one — a
// commit's hash fixes its ancestors.
//
//   node auditroom/vendor/pushlog.mjs --git-dir <bare repo> --remote <url> --ref refs/heads/master --repo <name>
//        --kms-key <alias|arn> [--region eu-central-1] (--log-file <path> | --log-s3 s3://bucket/key [--log-file <local copy>])
//        [--dry-run]
//
// Prints one JSON line: { logged, commit, previous, ff, logIndex } (logged:false when nothing moved). The signer is an AWS KMS
// asymmetric key (ECC_NIST_P256) through the aws CLI — the private key never leaves KMS. Exit 0 on success, 1 on any failure.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync, mkdirSync, renameSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { nextStatement, logStatement, parseLog } from '../lib/pushlog.mjs'
import { submit } from '../lib/rekor.mjs'

const args = process.argv.slice(2)
const arg = (k, d = '') => { const i = args.indexOf(k); return i >= 0 && args[i + 1] ? args[i + 1] : d }
const gitDir = arg('--git-dir'), remote = arg('--remote'), ref = arg('--ref', 'refs/heads/master'), repo = arg('--repo')
const kmsKey = arg('--kms-key'), region = arg('--region', 'eu-central-1'), logFile = arg('--log-file'), logS3 = arg('--log-s3')
const dry = args.includes('--dry-run')
if (!gitDir || !remote || !repo || !kmsKey || !(logFile || logS3)) { console.error('usage: see the header of auditroom/vendor/pushlog.mjs'); process.exit(2) }
if (!/^refs\/heads\/[A-Za-z0-9._/-]+$/.test(ref)) { console.error('--ref must be refs/heads/<name>'); process.exit(2) }

const git = (...a) => execFileSync('git', ['--git-dir', gitDir, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
const aws = (...a) => execFileSync('aws', [...a, '--region', region], { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], maxBuffer: 64 << 20 })

function fetchHead () {
  if (!existsSync(gitDir)) { mkdirSync(dirname(gitDir), { recursive: true }); execFileSync('git', ['init', '--bare', '--quiet', gitDir]) }
  git('fetch', '--quiet', '--no-tags', remote, `+${ref}:${ref}`)
  return git('rev-parse', '--verify', ref + '^{commit}')
}
const isAncestor = (a, b) => { try { git('merge-base', '--is-ancestor', a, b); return true } catch { return false } }
// EVERY LOGGED HEAD IS KEPT (refs/auditroom/logged/<sha>): the audit room refuses a deposit missing any head the log names, so a force
// push can never quietly drop the history it replaced — the deposit (vendor/deposit.mjs) bundles these refs with the branch
function keepLogged (commits) {
  for (const c of commits) {
    if (!/^[0-9a-f]{40}$/.test(c)) continue
    try { git('update-ref', `refs/auditroom/logged/${c}`, c) } catch { console.error(`pushlog: ⚠ the logged head ${c.slice(0, 12)} is not in ${gitDir} — a deposit will be refused until it is`) }
  }
}

function readLogText () {
  if (logS3) {
    const m = /^s3:\/\/([^/]+)\/(.+)$/.exec(logS3)
    if (!m) throw new Error('--log-s3 must be s3://bucket/key')
    const dir = mkdtempSync(join(tmpdir(), 'pushlog-'))
    try {
      aws('s3api', 'get-object', '--bucket', m[1], '--key', m[2], join(dir, 'log'))
      return readFileSync(join(dir, 'log'), 'utf8')
    } catch (e) {
      if (/NoSuchKey/.test(String(e.stderr || e.message))) return ''
      throw new Error('could not read the log: ' + String(e.stderr || e.message).slice(0, 200))
    } finally { rmSync(dir, { recursive: true, force: true }) }
  }
  return existsSync(logFile) ? readFileSync(logFile, 'utf8') : ''
}
function writeLogText (text) {
  if (logFile) { mkdirSync(dirname(logFile), { recursive: true }); writeFileSync(logFile + '.tmp', text); renameSync(logFile + '.tmp', logFile) }
  if (logS3) execFileSync('aws', ['s3', 'cp', '-', logS3, '--quiet', '--content-type', 'application/x-ndjson', '--region', region], { input: text, stdio: ['pipe', 'ignore', 'pipe'] })
}

function kmsSigner () {
  const spkiDer = Buffer.from(aws('kms', 'get-public-key', '--key-id', kmsKey, '--query', 'PublicKey', '--output', 'text').trim(), 'base64')
  const sign = async (bytes) => {
    const dir = mkdtempSync(join(tmpdir(), 'pushlog-'))
    try {
      writeFileSync(join(dir, 'm'), bytes)
      const out = aws('kms', 'sign', '--key-id', kmsKey, '--message', 'fileb://' + join(dir, 'm'), '--message-type', 'RAW',
        '--signing-algorithm', 'ECDSA_SHA_256', '--query', 'Signature', '--output', 'text')
      return Buffer.from(out.trim(), 'base64')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  }
  return { spkiDer, sign }
}

try {
  const commit = fetchHead()
  const text = readLogText()
  const lines = parseLog(text)
  const lastLine = lines.length ? lines[lines.length - 1] : null
  const ff = lastLine ? isAncestor(lastLine.statement.commit, commit) : null
  const statement = nextStatement({ repo, ref, commit, lastLine, ff })
  if (!dry) keepLogged(lines.map((l) => l.statement && l.statement.commit))
  if (!statement) { console.log(JSON.stringify({ logged: false, commit })); process.exit(0) }
  if (dry) { console.log(JSON.stringify({ logged: false, dryRun: true, statement })); process.exit(0) }
  const { spkiDer, sign } = kmsSigner()
  const line = await logStatement(statement, { sign, spkiDer, submit })
  writeLogText(text + (text && !text.endsWith('\n') ? '\n' : '') + JSON.stringify(line) + '\n')
  keepLogged([commit])
  console.log(JSON.stringify({ logged: true, commit, previous: statement.previous, ff: statement.ff, logIndex: line.rekor.logIndex }))
} catch (e) {
  console.error('pushlog: ' + String(e && e.message || e).slice(0, 500))
  process.exit(1)
}
