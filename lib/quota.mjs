// quota.mjs — THE QUOTE LIMIT (README § Decisions 1): how much of the vendor's code an answer may carry out of the enclave. Applied to
// every answer BEFORE the vendor sees it and before the auditor does. A line of an answer COUNTS AS QUOTED when:
//   - it is inside a fenced code block, or
//   - it contains a run of ≥ 40 characters (whitespace-normalised) of any source line the model was shown (tools.mjs `seen`) — so a
//     quote stays a quote with line numbers in front, in backticks, two lines joined, in a table cell; or
//   - it IS a whole source line the model was shown (short lines too).
// Over the per-answer cap or the per-run cap (distinct lines), the line is withheld. Separately, a long run of encoded-looking data
// (base64 / hex, ≥ 100 characters without a space) is withheld as encoded — a dump in another alphabet is not an answer — and an answer
// is cut at MAX_ANSWER_CHARS. The input side is budgeted in tools.mjs (lines read per run). Neither is a proof against a determined
// paraphrase: the vendor's review of every answer is the backstop, and the citations (file, line, hash) are what claims are checked by.
export const DEFAULT_LIMITS = Object.freeze({ perAnswer: 20, perRun: 200 })
export const MAX_ANSWER_CHARS = 12_000
export const SHINGLE = 32
const STRIDE = 8 // source windows are kept every 8 characters (memory /8); any run of SHINGLE + STRIDE characters contains one
const norm = (l) => String(l).replace(/\s+/g, ' ').trim()
const WITHHELD = '[… withheld: quote limit]'
const ENCODED = /[A-Za-z0-9+/=_-]{100,}/

export function makeQuota ({ perAnswer = DEFAULT_LIMITS.perAnswer, perRun = DEFAULT_LIMITS.perRun } = {}) {
  const runQuoted = new Set()
  const shingles = new Set()
  const indexed = new Set()
  function index (seen) { // every SHINGLE-char window of every seen line, once
    for (const line of seen) {
      if (indexed.has(line)) continue
      indexed.add(line)
      for (let i = 0; i + SHINGLE <= line.length; i += STRIDE) shingles.add(line.slice(i, i + SHINGLE))
    }
  }
  const containsSeen = (n) => { for (let i = 0; i + SHINGLE <= n.length; i++) if (shingles.has(n.slice(i, i + SHINGLE))) return true; return false }

  /** → { text, quoted, withheld, encoded, cut, runTotal } */
  function apply (answer, seen = new Set()) {
    index(seen)
    let src = String(answer || '')
    const cut = src.length > MAX_ANSWER_CHARS
    if (cut) src = src.slice(0, MAX_ANSWER_CHARS)
    const out = []
    let inFence = false, quoted = 0, withheld = 0, encoded = 0
    const push = (marker) => { if (out[out.length - 1] !== marker) out.push(marker) }
    for (const line of src.split('\n')) {
      if (/^\s*```/.test(line)) { inFence = !inFence; out.push(line); continue }
      if (ENCODED.test(line)) { encoded++; push('[… withheld: encoded data]'); continue }
      const n = norm(line)
      const bare = n.replace(/^(\d+[:\t |.)]\s*|[-+>*|]\s*)+/, '').replace(/^`+|`+$/g, '').trim()
      const isQuote = n.length > 0 && (inFence || seen.has(n) || seen.has(bare) || containsSeen(n))
      if (!isQuote) { out.push(line); continue }
      const already = runQuoted.has(n)
      if (quoted < perAnswer && (already || runQuoted.size < perRun)) { quoted++; runQuoted.add(n); out.push(line); continue }
      withheld++
      push(WITHHELD)
    }
    if (cut) out.push(`[… the answer was cut at ${MAX_ANSWER_CHARS} characters]`)
    return { text: out.join('\n'), quoted, withheld, encoded, cut, runTotal: runQuoted.size }
  }
  return { apply, limits: { perAnswer, perRun }, runTotal: () => runQuoted.size }
}
