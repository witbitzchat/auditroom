#!/usr/bin/env bash
# make-eif.sh — ON THE arm64 HOST: build the audit-room image from build-context.sh's tarball and print its measurement (PCR0). Built
# TWICE, each with a fresh BuildKit builder and no cache; a number the second build does not repeat is refused — one run proves a number
# exists, two prove it is a MEASUREMENT. (Copied from Witbitz's infra/enclave/sentinel-host/make-eif.sh; not imported.)
#
#   bash make-eif.sh <auditroom.tgz> <epoch> [--install]     --install: put it at ~/auditroom/auditroom.eif for run-enclave.sh
set -euo pipefail
TGZ="${1:?auditroom.tgz}"; EPOCH="${2:?epoch}"; INSTALL=0; [ "${3:-}" = --install ] && INSTALL=1
[ "$(uname -m)" = aarch64 ] || { echo "builds arm64 images: run it on an arm64 host" >&2; exit 1; }
[ "$(nitro-cli --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)" = 1.4.4 ] || { echo "nitro-cli must be 1.4.4 (the build enclave's: its kernel blobs are in PCR0)" >&2; exit 1; }
D="$(mktemp -d)"; mkdir -p "$D/ctx" "$HOME/auditroom"
tar -xzf "$TGZ" -C "$D/ctx"; chmod -R u=rwX,go=rX "$D/ctx"; find "$D/ctx" -exec touch -h -d "@$EPOCH" {} +
BUILDKIT="moby/buildkit:v0.32.2@sha256:28a898719c18a33f4e8000685287fa36fd0dd9560c6440227d3a732d79bb41d8"
measure() {
  sg docker -c "docker buildx rm -f ar-repro" >/dev/null 2>&1 || true
  sg docker -c "docker buildx create --name ar-repro --driver docker-container --driver-opt image=$BUILDKIT --bootstrap" >/dev/null
  sg docker -c "SOURCE_DATE_EPOCH=$EPOCH docker buildx build --builder ar-repro --no-cache --platform linux/arm64 --output type=docker,rewrite-timestamp=true,name=auditroom:$1,dest=$D/img.$1.tar $D/ctx" >/dev/null
  sg docker -c "docker load -i $D/img.$1.tar" >/dev/null; rm -f "$D/img.$1.tar"
  sg docker -c "nitro-cli build-enclave --docker-uri auditroom:$1 --output-file $D/auditroom.$1.eif" > "$D/$1.json"
  python3 -c "import json; print(json.load(open('$D/$1.json'))['Measurements']['PCR0'])"
}
first="$(measure a)"; second="$(measure b)"
if [ "$first" != "$second" ]; then echo "REFUSING: the build does not reproduce (a $first, b $second)" >&2; exit 1; fi
sg docker -c "docker rmi -f auditroom:a auditroom:b; docker buildx rm -f ar-repro" >/dev/null 2>&1 || true
echo "reproduced across two fresh --no-cache builds"
if [ "$INSTALL" = 1 ]; then cp "$D/auditroom.a.eif" "$HOME/auditroom/auditroom.eif"; printf '%s\n' "$first" > "$HOME/auditroom/auditroom.pcr0"; fi
rm -rf "$D"
echo "AUDIT ROOM PCR0 $first$([ "$INSTALL" = 1 ] && echo '  (installed — now: bash run-enclave.sh)')"
