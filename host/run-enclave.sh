#!/usr/bin/env bash
# run-enclave.sh — (re)start the audit-room enclave: a new boot = a new key, no deposit, no session (one audit per boot). NEVER in debug
# mode: a debug enclave's PCRs read as zeros, so nothing could ever accept it — and its console would show what it holds.
set -euo pipefail
EIF="$HOME/auditroom/auditroom.eif"
[ -f "$EIF" ] || { echo "no $EIF — make-eif.sh <tgz> <epoch> --install" >&2; exit 1; }
for id in $(nitro-cli describe-enclaves | python3 -c 'import json,sys; print(" ".join(e["EnclaveID"] for e in json.load(sys.stdin)))'); do nitro-cli terminate-enclave --enclave-id "$id" >/dev/null; done
nitro-cli run-enclave --eif-path "$EIF" --memory "${AR_MEMORY_MIB:-4096}" --cpu-count "${AR_CPUS:-2}" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("enclave", d["EnclaveID"], "cid", d["EnclaveCID"])'
