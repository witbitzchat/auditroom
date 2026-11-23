// egress.test.mjs — the enclave's way out is named in THREE places that must agree: the supervisor's forwarders (main.go), the server's
// name map (lib/model.mjs ENCLAVE_HOSTS) and the host's forwarder (host/parent.py, held by host/test_parent.py). Tinfoil's two hosts only.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { ENCLAVE_HOSTS } from '../lib/model.mjs'

test('★ the server maps exactly the names the supervisor forwards, to the addresses it listens on', () => {
  const go = readFileSync(new URL('../enclave/supervisor/main.go', import.meta.url), 'utf8')
  const table = Object.fromEntries([...go.matchAll(/\{"(127\.0\.0\.\d+):443", \d+, "([a-z0-9.-]+)"\}/g)].map((m) => [m[2], m[1]]))
  assert.deepEqual(ENCLAVE_HOSTS, table)
  assert.deepEqual(Object.keys(table).sort(), ['atc.tinfoil.sh', 'inference.tinfoil.sh'])
})
