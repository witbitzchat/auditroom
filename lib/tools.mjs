// tools.mjs — THE AGENT'S TOOLS, read-only, over the PROVEN history (lib/history.mjs): everything is read from the release commit (or
// its ancestry) inside the bare repository with git itself — no checkout, no write, no shell, no network. Results go to the MODEL, which
// runs on a confidential route; what reaches the AUDITOR is only the agent's answer, after the quote limit (quota.mjs) and the vendor's
// filter. `seen` records every source line the model was shown, so the quote limit can recognise a quote.
//
// ★ Every list git prints is read NUL-separated (`-z`): a path may hold ':' or a newline, and a parser that splits on them lets a vendor
//   hide a file from every search (the review, 2026-11-23). ★ BUDGETS per run: tool calls, lines read, search output — so neither the
//   model nor a question can walk the whole tree out through many small reads.
import { createHash } from 'node:crypto'
import { runGit } from './history.mjs'

export const DEFAULT_BUDGET = Object.freeze({ toolCalls: 800, linesRead: 40_000 })
const MAX_READ_LINES = 400
const MAX_RESULT_CHARS = 40_000
const MAX_FILES = 500
const MAX_GREP_BYTES = 64 << 20
const PATH_OK = /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[^\0]{1,400}$/
const HEX40 = /^[0-9a-f]{40}$/
export const norm = (l) => String(l).replace(/\s+/g, ' ').trim()

export const TOOL_SCHEMAS = [
  { name: 'list_files', description: 'List files in the release (path, size). Optional directory prefix and glob.', parameters: { type: 'object', properties: { prefix: { type: 'string' }, glob: { type: 'string', description: 'e.g. *.mjs' } } } },
  { name: 'search', description: 'Search the release\'s files with an extended regular expression. Returns locations (path and line numbers) and counts, not text.', parameters: { type: 'object', properties: { pattern: { type: 'string' }, glob: { type: 'string' }, ignore_case: { type: 'boolean' } }, required: ['pattern'] } },
  { name: 'read_file', description: `Read lines of a file in the release (at most ${MAX_READ_LINES} lines per call), numbered. Reading is budgeted per run.`, parameters: { type: 'object', properties: { path: { type: 'string' }, from: { type: 'integer' }, to: { type: 'integer' } }, required: ['path'] } },
  { name: 'file_info', description: 'A file\'s sha256, size and line count, and whether it is in the release\'s built source.', parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
  { name: 'history', description: 'Commits in the release\'s ancestry, newest first, optionally only those touching a path. Dates, authors and messages are ASSERTED by whoever committed; hashes and diffs are proven.', parameters: { type: 'object', properties: { path: { type: 'string' }, limit: { type: 'integer' } } } },
  { name: 'show_commit', description: 'One commit of the release\'s ancestry: its changed files with line counts, and optionally the diff of one path.', parameters: { type: 'object', properties: { commit: { type: 'string' }, path: { type: 'string' } }, required: ['commit'] } },
]

const clip = (s) => (s.length > MAX_RESULT_CHARS ? s.slice(0, MAX_RESULT_CHARS) + `\n… (cut at ${MAX_RESULT_CHARS} characters)` : s)
const bad = (why) => ({ error: why })

/** `git ls-tree -r -l -z` → [{ path, mode, type, blob, bytes }] */
export function parseLsTree (out) {
  return String(out).split('\0').filter(Boolean).map((rec) => {
    const tab = rec.indexOf('\t')
    const [mode, type, blob, size] = rec.slice(0, tab).trim().split(/\s+/)
    return { path: rec.slice(tab + 1), mode, type, blob, bytes: Number(size) || 0 }
  })
}

/** `git grep -z -n <pattern> <commit>` → [{ path, line }]. A record is `<commit>:<path>\0<line>\0<text>\n`; the path may hold any byte
 *  but NUL, the text none of NUL or newline. */
export function parseGrepZ (buf, commit) {
  const s = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf)
  const out = []
  const prefix = commit + ':'
  let i = 0
  while (i < s.length) {
    const a = s.indexOf('\0', i); if (a < 0) break
    const b = s.indexOf('\0', a + 1); if (b < 0) break
    const c = s.indexOf('\n', b + 1)
    const name = s.slice(i, a)
    const line = Number(s.slice(a + 1, b))
    if (name.startsWith(prefix) && Number.isInteger(line)) out.push({ path: name.slice(prefix.length), line })
    i = c < 0 ? s.length : c + 1
  }
  return out
}

/** The tools over `gitDir` at `commit` → { call(name, args), grep(opts), seen, files(), blobText(), budget }
 *  releaseFiles: the paths of the release's BUILT source (history.mjs archiveFiles) — a file in the tree but not in it (export-ignore)
 *  is answered as "in the repository only". */
export function makeTools ({ gitDir, commit, releaseFiles = null, budget = DEFAULT_BUDGET }) {
  if (!HEX40.test(String(commit))) throw new Error('tools: commit must be a full sha1')
  const seen = new Set()
  const used = { toolCalls: 0, linesRead: 0 }
  const g = (args, opts) => runGit(['--git-dir', gitDir, ...args], opts)
  let filesCache = null
  async function files () {
    if (filesCache) return filesCache
    filesCache = parseLsTree(await g(['ls-tree', '-r', '-l', '-z', '--full-tree', commit])).filter((f) => f.type === 'blob')
    return filesCache
  }
  const inTree = async (path) => (await files()).find((f) => f.path === path) || null
  const built = (path) => (releaseFiles ? releaseFiles.has(path) : true)
  const globRe = (glob) => (glob ? new RegExp('^' + String(glob).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\u0000/g, '.*').replace(/\?/g, '[^/]') + '$') : null)
  const matchesGlob = (re, path) => !re || re.test(path) || re.test(path.split('/').pop())
  async function blobText (path) {
    const f = await inTree(path)
    if (!f) return null
    const buf = await g(['cat-file', 'blob', f.blob], { raw: true })
    return { f, buf, text: buf.toString('utf8'), binary: buf.subarray(0, 8000).includes(0) }
  }

  /** git grep → { count, files: [{ path, lines }] } or { error }. `all`: binary files searched as text (the checks and the planted
   *  scan — a NUL byte must not hide a file from them). */
  async function grep ({ pattern, glob = '', ignore_case = false, all = false }) {
    if (!pattern || String(pattern).length > 500) return bad('a pattern of 1–500 characters')
    const args = ['grep', '-z', '-n', '-E', '--no-color', all ? '-a' : '-I', ...(ignore_case ? ['-i'] : []), '-e', String(pattern), commit]
    let out
    try { out = await g(args, { raw: true, timeoutMs: 60_000, maxBuffer: MAX_GREP_BYTES }) } catch (e) {
      if (e.code === 1 && !String(e.stderr).trim()) out = Buffer.alloc(0)
      else if (/maxBuffer/i.test(String(e.message))) return bad('too many matches — narrow the pattern or the glob')
      else return bad('the search failed: ' + String(e.stderr || e.message).trim().slice(0, 200))
    }
    const re = globRe(glob)
    const hits = new Map()
    let total = 0
    for (const h of parseGrepZ(out, commit)) {
      if (!matchesGlob(re, h.path)) continue
      total++
      if (!hits.has(h.path)) hits.set(h.path, [])
      hits.get(h.path).push(h.line)
    }
    return { count: total, files: [...hits].map(([path, lines]) => ({ path, lines })) }
  }

  const impl = {
    async list_files ({ prefix = '', glob = '' } = {}) {
      const re = globRe(glob)
      const all = (await files()).filter((f) => f.path.startsWith(String(prefix)) && matchesGlob(re, f.path))
      return { count: all.length, files: all.slice(0, MAX_FILES).map((f) => ({ path: f.path, bytes: f.bytes, ...(built(f.path) ? {} : { inBuiltSource: false }) })), ...(all.length > MAX_FILES ? { more: all.length - MAX_FILES } : {}) }
    },
    async search ({ pattern, glob = '', ignore_case = false } = {}) {
      const r = await grep({ pattern, glob, ignore_case })
      if (r.error) return r
      return { count: r.count, files: r.files.slice(0, MAX_FILES).map((f) => ({ path: f.path, lines: f.lines.slice(0, 200), ...(f.lines.length > 200 ? { more: f.lines.length - 200 } : {}) })) }
    },
    async read_file ({ path, from = 1, to } = {}) {
      if (!PATH_OK.test(String(path))) return bad('a path inside the release')
      const b = await blobText(String(path))
      if (!b) return bad('not a file in the release: ' + path)
      if (b.binary) return bad('a binary file (' + b.f.bytes + ' bytes)')
      const lines = b.text.split('\n')
      const a = Math.max(1, Number(from) || 1)
      let z = Math.min(lines.length, Number(to) || a + MAX_READ_LINES - 1, a + MAX_READ_LINES - 1)
      const left = budget.linesRead - used.linesRead
      if (left <= 0) return bad(`the run's reading budget (${budget.linesRead} lines) is spent — answer from what you have read`)
      z = Math.min(z, a + left - 1)
      used.linesRead += Math.max(0, z - a + 1)
      const out = []
      for (let i = a; i <= z; i++) { out.push(`${i}\t${lines[i - 1]}`); const n = norm(lines[i - 1]); if (n) seen.add(n) }
      return { path, from: a, to: z, total: lines.length, ...(built(path) ? {} : { inBuiltSource: false }), text: clip(out.join('\n')) }
    },
    async file_info ({ path } = {}) {
      if (!PATH_OK.test(String(path))) return bad('a path inside the release')
      const b = await blobText(String(path))
      if (!b) return { path, inRelease: false }
      return { path, inRelease: built(path), inTree: true, sha256: createHash('sha256').update(b.buf).digest('hex'), bytes: b.f.bytes, lines: b.binary ? null : b.text.split('\n').length, binary: b.binary }
    },
    async history ({ path = '', limit = 30 } = {}) {
      const n = Math.min(200, Math.max(1, Number(limit) || 30))
      if (path && !PATH_OK.test(String(path))) return bad('a path inside the release')
      const out = await g(['log', `-n${n}`, '-z', '--format=%H%x09%aI%x09%an%x09%s', commit, ...(path ? ['--', ':(literal)' + String(path)] : [])])
      return { asserted: 'dates, authors and messages are the committer\'s word', commits: out.split('\0').filter(Boolean).map((l) => { const [c, date, author, subject] = l.split('\t'); return { commit: c, date, author, subject } }) }
    },
    async show_commit ({ commit: c, path = '' } = {}) {
      if (!HEX40.test(String(c))) return bad('a full 40-character commit')
      const under = await g(['merge-base', '--is-ancestor', c, commit]).then(() => true, () => false)
      if (!under) return bad('not in the release\'s ancestry')
      if (path && !PATH_OK.test(String(path))) return bad('a path inside the release')
      const stat = await g(['show', '-z', '--numstat', '--format=%H', c])
      const recs = stat.split('\0').slice(1).filter(Boolean)
      const res = { commit: c, files: recs.map((l) => { const [add, del, ...p] = l.replace(/^\n/, '').split('\t'); return { path: p.join('\t'), added: Number(add) || 0, removed: Number(del) || 0 } }).filter((f) => f.path) }
      if (path) {
        const diff = await g(['show', '--format=', '--no-color', c, '--', ':(literal)' + String(path)])
        const lines = diff.split('\n')
        const left = budget.linesRead - used.linesRead
        if (left <= 0) return { ...res, diff: null, note: 'the run\'s reading budget is spent' }
        used.linesRead += Math.min(lines.length, left)
        for (const l of lines.slice(0, left)) if (/^[+-]/.test(l) && !/^(\+\+\+|---) /.test(l)) { const n = norm(l.slice(1)); if (n) seen.add(n) }
        res.diff = clip(lines.slice(0, left).join('\n'))
      }
      return res
    },
  }

  async function call (name, args) {
    if (!Object.hasOwn(impl, name)) return bad('no such tool: ' + name)
    if (++used.toolCalls > budget.toolCalls) return bad(`the run's tool budget (${budget.toolCalls} calls) is spent — answer from what you have`)
    try { return await impl[name](args && typeof args === 'object' ? args : {}) } catch (e) { return bad(String(e && e.message || e).slice(0, 300)) }
  }
  return { call, grep, seen, files, blobText, used, budget }
}
