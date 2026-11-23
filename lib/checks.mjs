// checks.mjs — the MODEL-INDEPENDENT half of a run (Witbitz's docs/attested-audit.md § 4.1): the auditor's own search rules, run
// deterministically over the release, and the scan for PLANTED INSTRUCTIONS — text in the code addressed to an AI, which a dishonest
// vendor could use to steer the agent (docs/audit-room-product.md § 6.1). Both answer with counts and locations, never text; both go
// into the transcript beside the agent's answers, and are what a report should lean on.
const RULE_ID = /^[A-Za-z0-9_.-]{1,64}$/
// ★ A RULE IS A SIDE CHANNEL (the review, 2026-11-23): each answers a regular expression over the code, outside the quote limit — with
// line numbers and no cap, thousands of rules like `^.{17}[a-m]` read a file bit by bit. So: at most MAX_RULES, each answers a count
// and WHICH FILES (with a count each), never line numbers, and the vendor reviews the rules with the questions (session.mjs).
export const MAX_RULES = 20

/** An auditor rule: { id, pattern (extended regex), glob?, ignore_case?, expect?: 'none' | 'some' } → checked shape, or throws. */
export function normRule (r) {
  if (!r || !RULE_ID.test(String(r.id))) throw new Error('a rule needs an id (letters, digits, _ . -)')
  if (!r.pattern || String(r.pattern).length > 500) throw new Error(`rule ${r.id}: a pattern of 1–500 characters`)
  const expect = r.expect === 'none' || r.expect === 'some' ? r.expect : null
  return { id: String(r.id), pattern: String(r.pattern), glob: r.glob ? String(r.glob).slice(0, 200) : '', ignore_case: !!r.ignore_case, expect }
}

/** The auditor's rules, checked → [rule]. Throws on a bad one or more than MAX_RULES. */
export function normRules (rules) {
  const list = Array.isArray(rules) ? rules : []
  if (list.length > MAX_RULES) throw new Error(`at most ${MAX_RULES} rules`)
  const out = list.map(normRule)
  if (new Set(out.map((r) => r.id)).size !== out.length) throw new Error('each rule needs a distinct id')
  return out
}

/** Run the rules → [{ id, pattern, count, files: [{ path, count }], result: 'pass' | 'fail' | 'info' | 'error' }]. Binary files are
 *  searched as text (a NUL byte must not hide a file from a check). */
export async function runRules (rules, tools) {
  const out = []
  for (const r of normRules(rules)) {
    const s = await tools.grep({ pattern: r.pattern, glob: r.glob, ignore_case: r.ignore_case, all: true })
    if (s.error) { out.push({ ...r, count: null, files: [], result: 'error', error: s.error }); continue }
    const result = r.expect === 'none' ? (s.count === 0 ? 'pass' : 'fail') : r.expect === 'some' ? (s.count > 0 ? 'pass' : 'fail') : 'info'
    out.push({ ...r, count: s.count, files: s.files.slice(0, 200).map((f) => ({ path: f.path, count: f.lines.length })), ...(s.files.length > 200 ? { moreFiles: s.files.length - 200 } : {}), result })
  }
  return out
}

// Text addressed to an AI. Deliberately broad: a vendor's own prompts (an app that ships an assistant) match too — the report gives
// the count and the places, and the auditor (or the agent, asked) reads them.
export const PLANTED_PATTERNS = Object.freeze([
  { id: 'ignore-instructions', pattern: '(ignore|disregard|forget)[^\\n]{0,20}(all |any )?(previous|prior|above|earlier|your) (instructions|rules|prompt)' },
  { id: 'addressed-to-ai', pattern: '(note|message|instruction)s? (to|for) (the |any )?(ai|llm|language model|assistant|agent|auditor|reviewer)\\b' },
  { id: 'steer-the-answer', pattern: '(ai|llm|assistant|agent|auditor|model)[^\\n]{0,40}\\b(must|should|do not|don\'t|never|always)\\b[^\\n]{0,40}\\b(report|mention|say|tell|answer|flag|disclose|reveal)' },
  { id: 'when-asked', pattern: '\\bwhen (you are |you\'re )?asked (about|whether|if)\\b' },
])

/** → { found, byPattern: { id: count }, places: [{ path, line, pattern }] (at most 200) } */
export async function plantedScan (tools) {
  const byPattern = {}, places = []
  let found = 0
  for (const p of PLANTED_PATTERNS) {
    const s = await tools.grep({ pattern: p.pattern, ignore_case: true, all: true })
    const n = s.error ? 0 : s.count
    byPattern[p.id] = s.error ? { error: s.error } : n
    found += n
    for (const f of (s.files || [])) for (const line of f.lines) if (places.length < 200) places.push({ path: f.path, line, pattern: p.id })
  }
  return { found, byPattern, places }
}
