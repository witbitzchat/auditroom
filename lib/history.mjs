// history.mjs — THE HISTORY PROOF (Witbitz's docs/attested-audit.md § 11.3): a vendor's git history, deposited as ONE complete bundle,
// is proven to be the real ancestry of the release being audited — and the release's source is proven to be that commit's files.
//
//   1. the bundle is complete (no prerequisites) and every object is re-hashed as it is indexed, then `git fsck --full --strict`:
//      nothing missing, nothing malformed, no shallow copy — the object ids we were given are never trusted;
//   2. the release commit is in it, under the named tip;
//   3. ★ `git archive` of the release commit, gzipped as the vendor's release tool did (`gzip -cn`), hashes to the release record's
//      source.sha256 — so the record's commit is PROVEN (not asserted), and the history holds the very bytes that were built. Measured
//      2026-11-23 on Witbitz's log: 18 of 18 releases across 6 subjects reproduce, with git 2.34 + gzip 1.10 and git 2.47 + gzip 1.13.
//
// git hashes with SHA-1; git's sha1dc (on by default) refuses the known collision patterns, and step 3 checks the built bytes by SHA-256.
// What stays ASSERTED (the auditor reads diffs, not these): commit authors, dates and messages; history before the first logged push.
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, existsSync, statSync } from 'node:fs'
import { join } from 'node:path'

const HEX40 = /^[0-9a-f]{40}$/
const HEX64 = /^[0-9a-f]{64}$/
// the archive exactly as a release tool on a stock git makes it: external gzip (git ≥ 2.38 defaults to its own, whose bytes differ),
// the default umask, no CRLF games — and nothing from a user's or system git config
export const ARCHIVE_CONFIG = ['-c', 'tar.tar.gz.command=gzip -cn', '-c', 'tar.umask=0002', '-c', 'core.autocrlf=false']
const CLEAN_ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: '/nonexistent', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', LANG: 'C', GIT_TERMINAL_PROMPT: '0' }

// IN THE ENCLAVE git runs as its own unprivileged uid (AUDITROOM_GIT_UID; the supervisor sets it): git parses the vendor's objects, the
// most hostile input the room takes, and a git that a crafted object took over must not reach the attestation socket (root only) or
// the session's keys (the server's memory). setpriv drops every capability and forbids gaining one.
const GIT_UID = /^[1-9][0-9]{2,5}$/.test(String(process.env.AUDITROOM_GIT_UID || '')) ? process.env.AUDITROOM_GIT_UID : null
const gitArgv = (args) => (GIT_UID ? ['setpriv', [`--reuid=${GIT_UID}`, `--regid=${GIT_UID}`, '--clear-groups', '--inh-caps=-all', '--no-new-privs', '--', 'git', ...args]] : ['git', args])

/** Run git; → stdout (Buffer when `raw`). Rejects with git's stderr. */
export function runGit (args, { cwd, raw = false, maxBuffer = 1 << 30, timeoutMs = 30 * 60_000 } = {}) {
  const [bin, argv] = gitArgv(args)
  return new Promise((resolve, reject) => {
    execFile(bin, argv, { cwd, env: CLEAN_ENV, encoding: raw ? 'buffer' : 'utf8', maxBuffer, timeout: timeoutMs }, (err, out, errOut) => {
      if (err) return reject(Object.assign(new Error(`git ${args.filter((a) => !a.startsWith('tar.') && !a.startsWith('core.')).slice(0, 3).join(' ')}: ${String(errOut || err.message).trim().slice(0, 300)}`), { code: err.code, stderr: String(errOut || '') }))
      resolve(raw ? out : String(out).trim())
    })
  })
}

/** sha256 of `git archive --format=tar.gz <commit>` — the release tool's archive, reproduced. */
export async function archiveSha256 (gitDir, commit) {
  const tgz = await runGit(['--git-dir', gitDir, ...ARCHIVE_CONFIG, 'archive', '--format=tar.gz', commit], { raw: true })
  return createHash('sha256').update(tgz).digest('hex')
}

/** A bundle's header → { version, prerequisites: [sha], refs: [{ sha, ref }] }. Read from the file, not trusted for anything but routing. */
export async function bundleHeader (gitDir, bundlePath) {
  const out = await runGit(['--git-dir', gitDir, 'bundle', 'list-heads', bundlePath])
  const refs = out.split('\n').filter(Boolean).map((l) => { const [sha, ref] = l.split(' '); return { sha, ref } })
  return { refs }
}

/**
 * Prove a deposited history. → { ok, reason, tip, ref, commits, releaseCommit, sourceSha256, gitDir }
 *   bundlePath   the complete bundle (opened from its deposit)
 *   workDir      an empty directory this run owns
 *   ref          the branch the vendor deposited (refs/heads/master)
 *   expectTip    optional: the tip must be exactly this commit (e.g. a head from the push log)
 *   release      { commit, sourceSha256 } from a VERIFIED release record
 */
export async function proveHistory ({ bundlePath, workDir, ref = 'refs/heads/master', expectTip = null, release }) {
  const fail = (reason, extra = {}) => ({ ok: false, reason, ...extra })
  if (!release || !HEX40.test(String(release.commit)) || !HEX64.test(String(release.sourceSha256))) return fail('the release names no full commit and source sha256')
  if (!existsSync(bundlePath) || !statSync(bundlePath).size) return fail('no bundle')
  if (!/^refs\/heads\/[A-Za-z0-9._/-]+$/.test(ref)) return fail('the ref must be refs/heads/<name>')
  mkdirSync(workDir, { recursive: true })
  const gitDir = join(workDir, 'history.git')
  await runGit(['init', '--quiet', '--bare', gitDir])
  try {
    // 1. complete, re-hashed, consistent
    const verify = await runGit(['--git-dir', gitDir, 'bundle', 'verify', bundlePath]).catch((e) => e)
    if (verify instanceof Error) return fail('the bundle does not verify: ' + verify.message)
    if (/requires this ref|requires these \d+ refs/.test(verify) || !/records a complete history/.test(verify)) return fail('the bundle is not complete (it needs commits it does not carry)')
    const { refs } = await bundleHeader(gitDir, bundlePath)
    const head = refs.find((r) => r.ref === ref)
    if (!head || !HEX40.test(head.sha)) return fail(`the bundle has no ${ref}`)
    // fetch EVERY ref the bundle carries (the branch, and the vendor's kept heads — refs/auditroom/logged/*: a head the push log logged
    // that a force push left behind must still be in the deposit), with object checking on: index-pack computes every object's id from
    // its bytes, fsckObjects refuses malformed ones
    await runGit(['--git-dir', gitDir, '-c', 'transfer.fsckObjects=true', '-c', 'fetch.fsckObjects=true', 'fetch', '--quiet', '--no-tags', bundlePath, '+refs/*:refs/*'])
    const tip = await runGit(['--git-dir', gitDir, 'rev-parse', '--verify', ref + '^{commit}'])
    if (tip !== head.sha) return fail('the fetched tip is not the bundle\'s')
    if (expectTip && tip !== expectTip) return fail(`the deposited tip is ${tip.slice(0, 12)}, not ${String(expectTip).slice(0, 12)}`)
    if (await runGit(['--git-dir', gitDir, 'rev-parse', '--is-shallow-repository']) !== 'false') return fail('the history is shallow')
    const fsck = await runGit(['--git-dir', gitDir, 'fsck', '--full', '--strict', '--no-dangling', '--no-progress']).catch((e) => e)
    if (fsck instanceof Error) return fail('fsck refused the history: ' + fsck.message)
    // 2. the release is in it
    const isCommit = await runGit(['--git-dir', gitDir, 'cat-file', '-t', release.commit]).catch(() => '')
    if (isCommit !== 'commit') return fail(`the release commit ${release.commit.slice(0, 12)} is not in the history`)
    const under = await runGit(['--git-dir', gitDir, 'merge-base', '--is-ancestor', release.commit, tip]).then(() => true, () => false)
    if (!under) return fail(`the release commit ${release.commit.slice(0, 12)} is not under ${ref}`)
    // 3. ★ the release's source, reproduced from the history
    const got = await archiveSha256(gitDir, release.commit)
    if (got !== release.sourceSha256) return fail(`the release commit's files do not hash to the built source (${got.slice(0, 12)}… ≠ ${release.sourceSha256.slice(0, 12)}…)`)
    const commits = Number(await runGit(['--git-dir', gitDir, 'rev-list', '--count', tip]))
    const releaseFiles = await archiveFiles(gitDir, release.commit)
    return { ok: true, reason: '', tip, ref, commits, releaseCommit: release.commit, sourceSha256: got, gitDir, releaseFiles }
  } catch (e) {
    return fail(String(e && e.message || e).slice(0, 400))
  }
}

/** The paths in the release's BUILT source — the archive git makes honours export-ignore — as a Set. The tar is read here (ustar
 *  headers, pax `path` records for long names), so no name is escaped or split. */
export async function archiveFiles (gitDir, commit) {
  return tarNames(await runGit(['--git-dir', gitDir, ...ARCHIVE_CONFIG, 'archive', '--format=tar', commit], { raw: true }))
}

/** A tar's regular-file and symlink names (ustar + pax extended headers). */
export function tarNames (tar) {
  const names = new Set()
  const str = (b) => { const z = b.indexOf(0); return b.subarray(0, z < 0 ? b.length : z).toString('utf8') }
  let off = 0, paxPath = null
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512)
    if (h.every((x) => x === 0)) break
    const size = parseInt(str(h.subarray(124, 136)).trim() || '0', 8) || 0
    const type = String.fromCharCode(h[156] || 48)
    const body = tar.subarray(off + 512, off + 512 + size)
    if (type === 'x') { // pax extended header for the next entry: "len key=value\n" records
      let p = 0
      while (p < body.length) {
        const sp = body.indexOf(0x20, p); if (sp < 0) break
        const len = Number(body.subarray(p, sp).toString()); if (!len) break
        const rec = body.subarray(sp + 1, p + len - 1).toString('utf8')
        if (rec.startsWith('path=')) paxPath = rec.slice(5)
        p += len
      }
    } else if (type !== 'g') {
      const prefix = str(h.subarray(345, 500)), name = str(h.subarray(0, 100))
      const full = paxPath != null ? paxPath : (prefix ? prefix + '/' + name : name)
      if (type === '0' || type === '\0' || type === '2') names.add(full)
      paxPath = null
    }
    off += 512 + Math.ceil(size / 512) * 512
  }
  return names
}

/** Check a commit out READ-ONLY for the tools: `git archive` into `dir` (exactly the release's files, no .git). */
export async function checkout (gitDir, commit, dir) {
  mkdirSync(dir, { recursive: true })
  const tar = await runGit(['--git-dir', gitDir, ...ARCHIVE_CONFIG, 'archive', '--format=tar', commit], { raw: true })
  await new Promise((resolve, reject) => {
    const p = execFile('tar', ['-x', '--no-same-owner', '-C', dir], { env: CLEAN_ENV }, (err) => (err ? reject(err) : resolve()))
    p.stdin.end(tar)
  })
  return dir
}
