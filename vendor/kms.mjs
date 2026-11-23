// kms.mjs — the vendor's keys in AWS KMS, through the aws CLI (no SDK in the audit room): the SIGNING key (admissions and filter
// decisions; ECC_NIST_P256, SIGN_VERIFY) and the BOX key (the transcript sealed to the vendor; ECC_NIST_P256, KEY_AGREEMENT). Neither
// private key ever leaves KMS. Witbitz's: alias/witbitz-audit-vendor and alias/witbitz-audit-box (tools/audit-room/kms-keys.sh).
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { canonical } from '../lib/rekor.mjs'

const REGION = process.env.AWS_REGION || 'eu-central-1'
const aws = (...a) => execFileSync('aws', [...a, '--region', REGION, '--output', 'text'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
function withFile (bytes, fn) { const d = mkdtempSync(join(tmpdir(), 'ar-kms-')); try { writeFileSync(join(d, 'b'), bytes); return fn('fileb://' + join(d, 'b')) } finally { rmSync(d, { recursive: true, force: true }) } }

/** The key's public half (SPKI DER). */
export const kmsPublicKey = (keyIdOrAlias) => Buffer.from(aws('kms', 'get-public-key', '--key-id', keyIdOrAlias, '--query', 'PublicKey'), 'base64')

/** ECDSA P-256 / SHA-256 over canonical(obj) → base64 DER — the form lib/seal.mjs verifyJson checks. */
export const kmsSignJson = (keyIdOrAlias, obj) => withFile(Buffer.from(canonical(obj)), (f) => aws('kms', 'sign', '--key-id', keyIdOrAlias, '--message', f, '--message-type', 'RAW', '--signing-algorithm', 'ECDSA_SHA_256', '--query', 'Signature'))

/** ECDH with a peer's public key (SPKI DER) → the raw shared secret, for lib/seal.mjs openWithShared. */
export const kmsShared = (keyIdOrAlias) => (peerSpki) => withFile(Buffer.from(peerSpki), (f) => Buffer.from(aws('kms', 'derive-shared-secret', '--key-id', keyIdOrAlias, '--key-agreement-algorithm', 'ECDH', '--public-key', f, '--query', 'SharedSecret'), 'base64'))
