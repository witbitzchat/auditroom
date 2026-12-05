# Audit Room

An auditor asks questions of an attested enclave that holds a vendor's source and git history, and gets answers bound to the exact
release they are auditing — instead of the vendor publishing its code. Witbitz is its first and, today, only vendor. This README is
the whole description; the code is the reference.

## Separable

It began as a directory of Witbitz's own repository and imports nothing from it (`test/noImports.test.mjs` holds that): shared
pieces — the Rekor client, attestation and provenance checks — are COPIED in, each with a line naming where from. Witbitz uses it
like any vendor would, through `vendor/`.

## Pieces

| piece | where | status |
|---|---|---|
| the push log — every move of the vendor's main branch, signed and in Rekor | `lib/pushlog.mjs`, `vendor/pushlog.mjs`, `verify/pushlog.mjs` | live for Witbitz (2026-11-23) |
| custody — a complete git bundle of the vendor's branch (every logged head kept), sealed to the room's attested key | `vendor/cli.mjs deposit` | built |
| the session — verify the release (Nitro → build enclave → Rekor), prove the history (every object re-hashed; the release commit's archive = the built bytes), the auditor's rules, the planted-instruction scan, the vendor's signed filter, the quote limit, the agent, a signed transcript | `lib/` | built, tested |
| the model route — Tinfoil, its attestation verified and TLS pinned to the attested key | `lib/model.mjs` | built, verified live |
| the enclave runtime — attestation, egress (Tinfoil only), the auditor's and vendor's channels | `enclave/`, `host/` | live: first attested run 2026-11-23 |
| the verifier — a transcript, a report, the reports log, the push log's completeness | `auditor/cli.mjs open`, `verify/` | built |

## The push log

A git commit's hash fixes its whole ancestry, so a logged head proves every commit under it existed by the time Rekor gives. One
JSONL line per move:

```
{ "statement": { "_type": "urn:auditroom:push:v1", "repo", "ref", "commit", "previous", "ff", "seenAt", "prevLine" },
  "signature": "<base64 DER ECDSA P-256 over canonical(statement)>",
  "rekor": { "uuid", "logIndex", "logID", "integratedTime", "body", "set", "inclusionProof" } }
```

`prevLine` chains the lines; `ff: false` marks a rewritten branch (logged, never hidden). Check one:

```
node verify/pushlog.mjs --log <log.jsonl | https URL> --key <vendor public key PEM> [--commit <sha> --git-dir <clone>]
```

Witbitz's log is written every five minutes (a head signed by a KMS key whose private half never leaves KMS); its public key is
`vendors/witbitz.json` → `pushLogKey`. Rekor itself indexes every entry under that key, so `--complete` checks a copy of the log
against Rekor alone, and an auditor checks that the room saw the whole log (`auditor/cli.mjs open --vendor`).

## Rebuild the published image yourself

Every image in `images.json` is rebuilt from this tree before it is listed. To check one, on an arm64 machine with Docker and
`nitro-cli` 1.4.4 (Amazon Linux 2023):

```
SOURCE_DATE_EPOCH=<epoch from images.json> bash enclave/build-context.sh out witbitz   # → out/auditroom.tgz, its sha256 = contextSha256
bash host/make-eif.sh out/auditroom.tgz <epoch>                                        # two fresh builds → the PCR0
```

The context needs Go (`GOTOOLCHAIN=go1.25.11`), Node and npm; everything it bundles is pinned by `package-lock.json`, the base image
by digest, the Debian packages by a dated snapshot. Tests: `npm test`.

## An audit, step by step

Three parties: the **auditor**, the **vendor** (whose code it is), and the **operator** of the host (today the vendor itself). The host
is trusted with nothing: every message that matters is sealed to the room's attested key or signed by it.

1. **Auditor:** `node auditor/cli.mjs keygen --out me` → give the vendor `me/auditor.pub.pem`.
2. **Vendor:** `node vendor/cli.mjs admit --auditor-key auditor.pub.pem --name "…" --subjects '*' --kms <signing key> --out admission.json`
   → give it to the auditor. (Admission is outside the system: an agreement, then this signature.)
3. **Operator:** boot a room; publish its `hello.json` (its attested key).
4. **Vendor:** `node vendor/cli.mjs deposit …` — the history (every logged head kept), sealed to that room's key after checking its image.
5. **Auditor:** pick a release record (the vendor's public release log) and write questions (and up to 20 search rules), then
   `node auditor/cli.mjs request --hello hello.json --images images.json … --model <a Tinfoil model> --api-key-file <your key>` — your
   request, and your model key (you pay the model), sealed to the room. Send `request.box.json` to the operator within 10 minutes.
6. **Room:** verifies the release (Nitro → build enclave → Rekor), the push log (Rekor), the history (every object re-hashed; the release
   commit's archive is the built bytes; every logged head present) → shows the questions and rules to the vendor.
7. **Vendor:** `vendor/cli.mjs decide --stage questions` — pass, or remove with a reason; every removal is in the transcript.
8. **Room:** runs your rules and the agent (read-only tools, the quote limit) → shows the answers to the vendor.
9. **Vendor:** `decide --stage answers` — pass, remove or redact lines, each with a reason.
10. **Room:** signs the transcript with its attested key and seals it to you and to the vendor; its public report (no content) is logged.
11. **Auditor:** `node auditor/cli.mjs open --box … --key me/auditor.key.pem --images images.json --vendor vendors/<vendor>.json` — the
    attestation, the signature, the trusted keys, and that the room saw the whole push log, all checked.

## Decisions (2026-11-23)

The questions the design left open, each answered with a conservative default that is easy to change:

1. **The leak policy (Witbitz's setting).** Tools answer with locations, counts and hashes — never code — by default. Quoted code is
   capped at **20 lines per answer and 200 distinct lines per run**; every quoted line is counted in the signed transcript. Witbitz's
   filter is the backstop, not the main control.
2. **Admission.** An auditor is admitted when Witbitz signs their public key into an admissions log (chained, and in Rekor), naming
   the auditor, the subjects they may audit, an expiry (at most one year) and their quote budget. The agreement behind it is made
   outside the system. No auditor is admitted yet.
3. **The operator.** Witbitz operates it while Witbitz is its only vendor, on its OWN keys (the push-log key, the audit-escrow key,
   the audit enclave's signing key — never a key of Witbitz's other systems), its own IAM role and host, in Witbitz's AWS account.
   It moves to its own account when a second vendor joins.
4. **The name.** "Audit Room" (working name); type identifiers `urn:auditroom:…`.
5. **The model route: Tinfoil, directly** (2026-11-24). The model is the one party outside the room that sees
   code, so it is reached only on a route whose hardware evidence the room verifies itself (lib/model.mjs). Not TrustedRouter: its
   confidential route ends at Tinfoil too, so it would add a second party (its TDX gateway) in front of the same model.
