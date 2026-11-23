// session.mjs — ONE AUDIT RUN, inside the audit enclave (README; Witbitz's docs/audit-room-product.md § 5). Transport-agnostic: the
// enclave's server (enclave/server.mjs) feeds it the auditor's opened request and the vendor's signed decisions.
//
//   open          the auditor's request (signed by their key; their ADMISSION signed by the vendor) → the release VERIFIED, the
//                 push log VERIFIED, the deposited history PROVEN (lib/history.mjs), the model-independent checks run → the
//                 questions, for the vendor to review
//   questions     the vendor's signed decision on each question (pass / remove — logged)
//   run           the agent answers each question that passed; every answer goes through the QUOTE LIMIT first
//   answers       the vendor's signed decision on each answer (pass / remove / redact — logged)
//   finish        the TRANSCRIPT: signed by the enclave's attested key, sealed to the auditor and to the vendor; its public
//                 statement (hashes, counts, filters — no content) for Rekor
import { createHash, randomBytes } from 'node:crypto'
import { verifiedRelease, recordId } from './release.mjs'
import { verifyPushLog, existedBy } from './pushlog.mjs'
import { proveHistory, runGit } from './history.mjs'
import { makeTools, TOOL_SCHEMAS } from './tools.mjs'
import { makeQuota, DEFAULT_LIMITS } from './quota.mjs'
import { answerQuestion, citationsOf } from './agent.mjs'
import { runRules, plantedScan, normRules } from './checks.mjs'
import { checkDecision, applyItem } from './filter.mjs'
import { signJson, verifyJson, seal, keyId, sha256hex, spkiOf as spkiOfAny } from './seal.mjs'
import { canonical } from './rekor.mjs'

export const REQUEST_TYPE = 'urn:auditroom:request:v1'
export const ADMISSION_TYPE = 'urn:auditroom:admission:v1'
export const TRANSCRIPT_TYPE = 'urn:auditroom:transcript:v1'
export const REPORT_TYPE = 'urn:auditroom:report:v1'
const QID = /^[A-Za-z0-9_.-]{1,32}$/
const MAX_QUESTIONS = 20
const MAX_QUESTION_CHARS = 4000
const NONCE = /^[A-Za-z0-9_-]{16,64}$/
// a request is used ONCE per boot (the review: the host could resubmit a sealed request within its 10 minutes and spend the auditor's
// model key); a boot is the enclave's whole life
const usedNonces = new Set()

/** WHAT THIS ROOM TRUSTED, named in every transcript (the review, 2026-11-23): the vendor config is baked into the image (so the PCR0
 *  fixes it), and the transcript says which — a verifier compares these against the vendor's published keys and pins. */
export function trustOf (vendor) {
  const kid = (k) => (k ? keyId(Buffer.isBuffer(k) ? k : spkiOfAny(k)) : null)
  return {
    vendor: vendor.name, repo: vendor.repo, ref: vendor.ref,
    vendorKey: kid(vendor.vendorKey), boxKey: kid(vendor.boxKey), pushLogKey: kid(vendor.pushLogKey),
    anchorsSha256: sha256hex(Buffer.from([...(vendor.anchors || [])].map((x) => String(x).toLowerCase()).sort().join('\n'))), anchors: (vendor.anchors || []).length,
    denySha256: sha256hex(Buffer.from([...(vendor.deny || [])].map((x) => String(x).toLowerCase()).sort().join('\n'))),
  }
}

/** Check an admission: signed by the vendor, for this auditor's key, unexpired, naming this subject. → { ok, reason, admission } */
export function checkAdmission (signed, { vendorSpki, auditorSpki, subject, now = Date.now() }) {
  const a = signed && signed.admission
  if (!a || a._type !== ADMISSION_TYPE) return { ok: false, reason: 'no admission' }
  if (!verifyJson(a, signed.signature, vendorSpki)) return { ok: false, reason: 'the admission is not signed by the vendor' }
  if (!a.auditor || a.auditor.key !== Buffer.from(auditorSpki).toString('base64')) return { ok: false, reason: 'the admission is for another key' }
  if (!(Date.parse(a.expires) > now)) return { ok: false, reason: 'the admission has expired' }
  const subjects = Array.isArray(a.subjects) ? a.subjects : []
  if (!subjects.includes('*') && !subjects.includes(subject)) return { ok: false, reason: `the admission does not cover ${subject}` }
  return { ok: true, reason: '', admission: a }
}

function normQuestions (qs) {
  if (!Array.isArray(qs) || !qs.length || qs.length > MAX_QUESTIONS) throw new Error(`1–${MAX_QUESTIONS} questions`)
  const ids = new Set()
  return qs.map((q) => {
    const id = String(q && q.id), text = String(q && q.text || '')
    if (!QID.test(id) || ids.has(id) || id.endsWith('.second')) throw new Error('each question needs a distinct id (letters, digits, _ . -; not ending .second)')
    if (!text.trim() || text.length > MAX_QUESTION_CHARS) throw new Error(`question ${id}: 1–${MAX_QUESTION_CHARS} characters`)
    ids.add(id)
    return { id, text }
  })
}

/**
 * config: { vendor: { name, repo, ref, anchors, deny, pushLogKey (PEM), vendorKey (SPKI DER: signs admissions and filters),
 *                     boxKey (SPKI DER: receives the sealed transcript) }, limits?, rekorKeys? (tests) }
 * deps:   { workDir, deposit: async ({ tip }) → { bundlePath, bundleSha256, tip }, pushLog: async () → lines,
 *           chatFor: (model) → chat, key: { privateKey, spki } (the enclave's attested key), attest: async (userData) → doc | null,
 *           verifyRelease? (tests),
 *           now: () → ms, log }
 */
export function createSession ({ config, deps }) {
  const now = deps.now || Date.now
  const log = deps.log || (() => {})
  const id = randomBytes(12).toString('hex')
  const s = { id, state: 'new', startedAt: now(), usage: { modelCalls: 0, inputTokens: 0, outputTokens: 0, toolCalls: 0 }, filters: [] }

  async function open (signedRequest) {
    if (s.state !== 'new') throw new Error('this session is already open')
    s.state = 'opening' // set before the first await: two opens at once cannot both pass
    try { return await openInner(signedRequest) } catch (e) { s.state = 'failed'; throw e }
  }

  async function openInner (signedRequest) {
    const req = signedRequest && signedRequest.request
    if (!req || req._type !== REQUEST_TYPE) throw new Error('not an audit request')
    if (req.vendor !== config.vendor.name) throw new Error(`this audit room holds ${config.vendor.name}, not ${req.vendor}`)
    const auditorSpki = Buffer.from(String(req.auditor && req.auditor.key || ''), 'base64')
    if (!verifyJson(req, signedRequest.signature, auditorSpki)) throw new Error('the request is not signed by the auditor\'s key')
    if (!(Math.abs(now() - Date.parse(req.at)) < 10 * 60_000)) throw new Error('the request is not fresh (signed more than 10 minutes from now)')
    if (!NONCE.test(String(req.nonce))) throw new Error('the request carries no nonce')
    if (usedNonces.has(req.nonce)) throw new Error('this request was already used')
    usedNonces.add(req.nonce)
    try { seal(Buffer.from('check'), auditorSpki, 'check') } catch { throw new Error('the auditor\'s key is not a P-256 key the transcript can be sealed to') }
    const questions = normQuestions(req.questions)
    const rules = normRules(req.rules)
    let release
    try { release = JSON.parse(req.release) } catch { throw new Error('the release is not a JSON record') }
    const subject = String(release.subject || '')
    const adm = checkAdmission(req.admission, { vendorSpki: config.vendor.vendorKey, auditorSpki, subject, now: now() })
    if (!adm.ok) throw new Error('admission: ' + adm.reason)
    // the release, verified end to end (Nitro → build enclave → signature → Rekor)
    const rel = await (deps.verifyRelease || verifiedRelease)(req.release, { subject, anchors: config.vendor.anchors, deny: config.vendor.deny || [], links: Array.isArray(req.links) ? req.links : [], now: now() })
    if (!rel.ok) throw new Error('the release does not verify: ' + rel.reason)
    // the push log, verified; the deposit's tip must be a head it logged
    const pl = verifyPushLog(await deps.pushLog(), { publicKey: config.vendor.pushLogKey, repo: config.vendor.repo, ref: config.vendor.ref, ...(config.rekorKeys ? { rekorKeys: config.rekorKeys } : {}) })
    if (!pl.ok) throw new Error('the vendor\'s push log does not verify: ' + pl.reason)
    if (!pl.entries.length) throw new Error('the vendor\'s push log is empty')
    const dep = await deps.deposit({})
    if (!pl.entries.some((e) => e.commit === dep.tip)) throw new Error(`the deposited history's tip ${String(dep.tip).slice(0, 12)} is not a head the push log logged`)
    const proof = await proveHistory({ bundlePath: dep.bundlePath, workDir: deps.workDir, ref: config.vendor.ref, expectTip: dep.tip, release: { commit: rel.commit, sourceSha256: rel.sourceSha256 } })
    if (!proof.ok) throw new Error('the history does not prove the release: ' + proof.reason)
    const isAncestor = (a, b) => runGit(['--git-dir', proof.gitDir, 'merge-base', '--is-ancestor', a, b]).then(() => true, () => false)
    // ★ EVERY LOGGED HEAD IS IN THE DEPOSIT, and each move is what the log says it was (the review, 2026-11-23): a force push leaves the
    // old head behind — the vendor keeps it (refs/auditroom/logged/*) or the deposit is refused; `ff` is recomputed here, never believed
    for (let i = 0; i < pl.entries.length; i++) {
      const e = pl.entries[i]
      const t = await runGit(['--git-dir', proof.gitDir, 'cat-file', '-t', e.commit]).catch(() => '')
      if (t !== 'commit') throw new Error(`the logged head ${e.commit.slice(0, 12)} (push ${i + 1}) is not in the deposited history — a rewritten history must keep its old heads`)
      if (i > 0) {
        const ff = await isAncestor(pl.entries[i - 1].commit, e.commit)
        if (e.ff !== ff) throw new Error(`push ${i + 1} is logged as ${e.ff === true ? 'a fast-forward' : e.ff === false ? 'a rewrite' : 'unknown'} but ${ff ? 'is' : 'is not'} one`)
      }
    }
    const existed = await existedBy(rel.commit, pl.entries, isAncestor)
    s.tools = makeTools({ gitDir: proof.gitDir, commit: rel.commit, releaseFiles: proof.releaseFiles })
    s.quota = makeQuota(adm.admission.quote || config.limits || DEFAULT_LIMITS)
    s.rules = rules // run only after the vendor's review (a rule answers outside the quote limit)
    s.planted = await plantedScan(s.tools)
    s.auditor = { name: String(req.auditor.name || '').slice(0, 120), key: req.auditor.key, keyId: keyId(auditorSpki) }
    s.auditorSpki = auditorSpki
    s.admission = { id: sha256hex(Buffer.from(canonical(adm.admission))), expires: adm.admission.expires, subjects: adm.admission.subjects }
    s.model = req.model && typeof req.model === 'object' ? { provider: String(req.model.provider || 'tinfoil'), model: String(req.model.model || ''), apiKey: String(req.model.apiKey || '') } : null
    if (!s.model || !s.model.model || !s.model.apiKey) throw new Error('the request names no model and key (the auditor pays)')
    // A SECOND OPINION (docs/audit-room-product.md § 6.1): the same questions to a second model, on the same key and route; both answers
    // are reviewed by the vendor and both are in the transcript — where they disagree, the auditor sees it
    s.model2 = req.model && req.model.second ? { provider: s.model.provider, model: String(req.model.second).slice(0, 120), apiKey: s.model.apiKey } : null
    if (s.model2 && s.model2.model === s.model.model) throw new Error('the second opinion must be another model')
    s.release = { subject, recordId: recordId(req.release), commit: rel.commit, sourceSha256: rel.sourceSha256, builder: rel.builder, loggedAt: rel.loggedAt, measurement: rel.measurement }
    const last = pl.entries[pl.entries.length - 1]
    s.history = { ref: config.vendor.ref, tip: proof.tip, commits: proof.commits, files: proof.releaseFiles.size, bundleSha256: dep.bundleSha256, releaseExistedBy: existed ? { at: existed.at, head: existed.head } : null, pushLog: { entries: pl.entries.length, rewrites: pl.rewrites, lastLogIndex: last.logIndex, lastAt: last.at, lastHead: last.commit } }
    s.questions = questions.map((q) => ({ ...q, askedSha256: sha256hex(Buffer.from(q.text)), delivered: q.text }))
    s.state = 'questions'
    log(`session ${id}: opened — ${subject} @ ${rel.commit.slice(0, 12)}, ${questions.length} question(s)`)
    s.ruleItems = rules.map((r) => ({ id: 'rule:' + r.id, rule: r }))
    return { session: id, state: s.state, release: s.release, history: s.history, questions: s.questions.map(({ id, text }) => ({ id, text })), rules: s.ruleItems.map((r) => ({ id: r.id, pattern: r.rule.pattern, glob: r.rule.glob, expect: r.rule.expect })), planted: s.planted }
  }

  function decide (stage, signed, items) {
    const c = checkDecision(signed, { vendorSpki: config.vendor.vendorKey, session: id, stage, ids: items.map((i) => i.id) })
    if (!c.ok) throw new Error('the vendor\'s decision: ' + c.reason)
    const decisionSha256 = sha256hex(Buffer.from(canonical(c.decision)))
    const byId = new Map(c.decision.items.map((i) => [String(i.id), i]))
    return { byId, decisionSha256, signature: c.signature }
  }

  function reviewQuestions (signed) {
    if (s.state !== 'questions') throw new Error('not waiting for the vendor\'s review of the questions')
    const { byId, decisionSha256, signature } = decide('questions', signed, [...s.questions, ...s.ruleItems])
    s.rulesPassed = []
    for (const r of s.ruleItems) {
      const d = applyItem(JSON.stringify(r.rule), byId.get(r.id), { stage: 'questions', decisionSha256 })
      if (d.filter) s.filters.push({ ...d.filter, vendorSignature: signature })
      else s.rulesPassed.push(r.rule)
    }
    for (const q of s.questions) {
      const r = applyItem(q.text, byId.get(q.id), { stage: 'questions', decisionSha256 })
      q.delivered = r.text
      q.passed = !r.filter
      if (r.filter) s.filters.push({ ...r.filter, vendorSignature: signature })
    }
    s.questionDecision = { sha256: decisionSha256, signature }
    s.state = 'ready'
    return { session: id, state: s.state, passed: s.questions.filter((q) => q.passed).map((q) => q.id) }
  }

  async function run () {
    if (s.state !== 'ready') throw new Error('the questions are not reviewed yet')
    s.state = 'running'
    s.checks = await runRules(s.rulesPassed, s.tools)
    const chat = deps.chatFor(s.model)
    const chat2 = s.model2 ? deps.chatFor(s.model2) : null
    s.answers = []
    const one = async (q, c, id, extra) => {
      let a
      try { a = await answerQuestion({ question: q.text, chat: c, tools: s.tools, schemas: TOOL_SCHEMAS, log }) } catch (e) { a = { text: '', error: String(e && e.message || e).slice(0, 300), usage: { modelCalls: 0, inputTokens: 0, outputTokens: 0 }, toolCalls: 0 } }
      for (const k of ['modelCalls', 'inputTokens', 'outputTokens']) s.usage[k] += a.usage[k] || 0
      s.usage.toolCalls += a.toolCalls || 0
      const limited = s.quota.apply(a.text, s.tools.seen) // one quote budget for the run, both models
      const citations = await citationsOf(limited.text, s.tools)
      s.answers.push({ id, ...extra, text: limited.text, quoted: limited.quoted, withheld: limited.withheld, citations, steps: a.steps, stopped: a.stopped, ...(a.error ? { error: a.error } : {}) })
    }
    for (const q of s.questions) {
      if (!q.passed) { s.answers.push({ id: q.id, skipped: 'the question was removed by the vendor' }); continue }
      await one(q, chat, q.id, {})
      if (chat2) await one(q, chat2, q.id + '.second', { of: q.id, model: s.model2.model })
    }
    s.modelAttestation = typeof chat.attestation === 'function' ? chat.attestation() : null
    s.state = 'answers'
    return { session: id, state: s.state, answers: s.answers }
  }

  function reviewAnswers (signed) {
    if (s.state !== 'answers') throw new Error('not waiting for the vendor\'s review of the answers')
    const items = s.answers.filter((a) => !a.skipped)
    const { byId, decisionSha256, signature } = decide('answers', signed, items)
    for (const a of items) {
      const r = applyItem(a.text, byId.get(a.id), { stage: 'answers', decisionSha256 })
      a.delivered = r.text
      if (r.filter) s.filters.push({ ...r.filter, vendorSignature: signature })
    }
    s.answerDecision = { sha256: decisionSha256, signature }
    s.state = 'reviewed'
    return { session: id, state: s.state }
  }

  async function finish () {
    if (s.state !== 'reviewed') throw new Error('the answers are not reviewed yet')
    s.finishedAt = now()
    const transcript = {
      _type: TRANSCRIPT_TYPE, session: id, vendor: config.vendor.name,
      release: s.release, history: s.history,
      trust: trustOf(config.vendor),
      auditor: { name: s.auditor.name, keyId: s.auditor.keyId }, admission: s.admission,
      model: { provider: s.model.provider, model: s.model.model, attestation: s.modelAttestation, ...(s.model2 ? { second: s.model2.model } : {}) },
      limits: s.quota.limits,
      questions: s.questions.map((q) => ({ id: q.id, askedSha256: q.askedSha256, delivered: q.delivered, passed: !!q.passed })),
      answers: s.answers.map((a) => (a.skipped ? { id: a.id, skipped: a.skipped } : { id: a.id, ...(a.of ? { of: a.of, model: a.model } : {}), delivered: a.delivered, deliveredSha256: sha256hex(Buffer.from(a.delivered)), citations: a.citations, quoted: a.quoted, withheld: a.withheld, steps: a.steps, stopped: a.stopped, ...(a.error ? { error: a.error } : {}) })),
      checks: s.checks, planted: s.planted,
      filters: s.filters,
      decisions: { questions: s.questionDecision, answers: s.answerDecision },
      usage: { ...s.usage, enclaveSeconds: Math.round((s.finishedAt - s.startedAt) / 1000) },
      startedAt: new Date(s.startedAt).toISOString(), finishedAt: new Date(s.finishedAt).toISOString(),
      enclaveKey: Buffer.from(deps.key.spki).toString('base64'),
    }
    // ★ SIGNED AS IT TRAVELS: an undefined field is in the object but not in its JSON, so a signature over the object would break on the
    // first round trip — the transcript (and the report) are normalised through JSON before anything signs them
    Object.assign(transcript, JSON.parse(JSON.stringify(transcript)))
    for (const k of Object.keys(transcript)) if (transcript[k] === undefined) delete transcript[k]
    const tsha = sha256hex(Buffer.from(canonical(transcript)))
    const signature = signJson(transcript, deps.key.privateKey)
    const attestation = await deps.attest(Buffer.from(JSON.stringify({ role: 'audit-room', transcript: tsha })), deps.key.spki)
    // the PUBLIC statement: no content — what was audited, by which image (its attestation), how much was filtered and why
    const report = {
      _type: REPORT_TYPE, transcriptSha256: tsha, vendor: config.vendor.name, release: { subject: s.release.subject, recordId: s.release.recordId, commit: s.release.commit },
      history: { tip: s.history.tip }, auditor: s.auditor.keyId, questions: s.questions.length, answered: s.answers.filter((a) => !a.skipped && a.delivered).length,
      filters: s.filters.map((f) => ({ stage: f.stage, id: f.id, action: f.action, reason: f.reason, removedSha256: f.removedSha256 })),
      checks: (s.checks || []).map((c) => ({ id: c.id, result: c.result, count: c.count })), planted: s.planted.found, usage: transcript.usage, at: transcript.finishedAt,
    }
    const reportClean = JSON.parse(JSON.stringify(report))
    for (const k of Object.keys(report)) delete report[k]
    Object.assign(report, reportClean)
    const reportSignature = signJson(report, deps.key.privateKey)
    const bundle = JSON.stringify({ transcript, signature, attestation: attestation ? Buffer.from(attestation).toString('base64') : null })
    s.state = 'done'
    log(`session ${id}: done — ${s.filters.length} filter(s), ${s.usage.modelCalls} model call(s)`)
    return {
      session: id, transcriptSha256: tsha,
      sealed: { auditor: seal(bundle, s.auditorSpki, 'transcript'), vendor: seal(bundle, config.vendor.boxKey, 'transcript') },
      report, reportSignature, enclaveKey: transcript.enclaveKey, attestation: attestation ? Buffer.from(attestation).toString('base64') : null,
    }
  }

  return { id, open, reviewQuestions, run, reviewAnswers, finish, state: () => s.state }
}
