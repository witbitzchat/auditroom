// pushlog.test.mjs — the push log (lib/pushlog.mjs): signed, chained, in Rekor; a rewritten branch shows; any change to a line fails.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { nextStatement, logStatement, verifyPushLog, existedBy, parseLog, lineHash } from '../lib/pushlog.mjs'
import { fakeRekor, ecSigner } from './helpers.mjs'

const C = (n) => String(n).repeat(40).slice(0, 40)
async function build (heads, { ff = () => true } = {}) {
  const rekor = fakeRekor(), signer = ecSigner(), lines = []
  for (const h of heads) {
    const last = lines[lines.length - 1] || null
    const s = nextStatement({ repo: 'witbitz', ref: 'refs/heads/master', commit: h, lastLine: last, ff: last ? ff(last.statement.commit, h) : null, now: 1_800_000_000_000 })
    if (!s) continue
    lines.push(await logStatement(s, { ...signer, submit: rekor.submit, rekorKeys: rekor.keys }))
  }
  return { rekor, signer, lines }
}

test('★ a log of three pushes verifies: signed, chained, each in Rekor, times in order', async () => {
  const { rekor, signer, lines } = await build([C(1), C(2), C(3)])
  const v = verifyPushLog(parseLog(lines.map((l) => JSON.stringify(l)).join('\n')), { publicKey: signer.publicPem, repo: 'witbitz', ref: 'refs/heads/master', rekorKeys: rekor.keys })
  assert.equal(v.ok, true, v.reason)
  assert.deepEqual(v.entries.map((e) => e.commit), [C(1), C(2), C(3)])
  assert.deepEqual([lines[0].statement.previous, lines[0].statement.prevLine, lines[0].statement.ff], [null, null, null])
  assert.equal(lines[1].statement.prevLine, lineHash(lines[0]))
})

test('nothing moved → no statement', () => {
  const last = { statement: { commit: C(1) } }
  assert.equal(nextStatement({ repo: 'r', ref: 'refs/heads/master', commit: C(1), lastLine: last }), null)
  assert.throws(() => nextStatement({ repo: 'r', ref: 'refs/heads/master', commit: 'abc' }))
})

test('★ a rewritten branch is logged as ff:false and counted, never hidden', async () => {
  const { rekor, signer, lines } = await build([C(1), C(2)], { ff: () => false })
  const v = verifyPushLog(lines, { publicKey: signer.publicPem, rekorKeys: rekor.keys })
  assert.equal(v.ok, true, v.reason)
  assert.equal(v.rewrites, 1)
})

test('★ every tampering fails: a changed commit, a dropped line, a re-signed line with the wrong key, another log\'s Rekor entry', async () => {
  const { rekor, signer, lines } = await build([C(1), C(2), C(3)])
  const opts = { publicKey: signer.publicPem, rekorKeys: rekor.keys }
  const copy = () => JSON.parse(JSON.stringify(lines))
  let t = copy(); t[1].statement.commit = C(9)
  assert.match(verifyPushLog(t, opts).reason, /chain|signature|previous/)
  t = copy(); t.splice(1, 1)
  assert.match(verifyPushLog(t, opts).reason, /chain/)
  const other = ecSigner()
  t = copy(); t[2].signature = Buffer.from(await other.sign(Buffer.from('x'))).toString('base64')
  assert.match(verifyPushLog(t, opts).reason, /signature/)
  t = copy(); t[2].rekor = t[1].rekor
  assert.match(verifyPushLog(t, opts).reason, /not this verdict|logged entry/)
  assert.match(verifyPushLog(lines, { ...opts, repo: 'other' }).reason, /another repository/)
  assert.match(verifyPushLog(lines, { publicKey: other.publicPem, rekorKeys: rekor.keys }).reason, /signature/)
  assert.equal(verifyPushLog(lines, { publicKey: signer.publicPem }).ok, false, 'a log we do not accept')
})

test('a signer whose signature does not verify under its own key is refused before anything is logged', async () => {
  const rekor = fakeRekor(), a = ecSigner(), b = ecSigner()
  const s = nextStatement({ repo: 'r', ref: 'refs/heads/master', commit: C(1) })
  await assert.rejects(logStatement(s, { sign: a.sign, spkiDer: b.spkiDer, submit: rekor.submit, rekorKeys: rekor.keys }), /does not verify/)
  assert.equal(rekor.entries.length, 0)
})

test('existedBy: the first logged head that is the commit or descends from it', async () => {
  const { rekor, signer, lines } = await build([C(1), C(2), C(3)])
  const { entries } = verifyPushLog(lines, { publicKey: signer.publicPem, rekorKeys: rekor.keys })
  const anc = { [C(5)]: [C(2), C(3)] } // C(5) was made between push 1 and push 2
  const isAncestor = async (a, b) => (anc[a] || []).includes(b)
  assert.deepEqual(await existedBy(C(5), entries, isAncestor), { at: entries[1].at, head: C(2) })
  assert.deepEqual(await existedBy(C(1), entries, isAncestor), { at: entries[0].at, head: C(1) })
  assert.equal(await existedBy(C(7), entries, isAncestor), null)
})

test('★ completeness from Rekor: a head the vendor signed but left out of the log shows', async () => {
  const { rekor, lines } = await build([C(1), C(2), C(3)])
  const all = rekor.entries.map((e) => e.uuid)
  const { checkComplete } = await import('../lib/pushlog.mjs')
  assert.equal((await checkComplete(lines, 'pem', { retrieve: async () => all })).ok, true)
  const hidden = await checkComplete(lines.slice(0, 2), 'pem', { retrieve: async () => all })
  assert.equal(hidden.ok, false)
  assert.equal(hidden.missing.length, 1)
})
