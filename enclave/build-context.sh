#!/usr/bin/env bash
# build-context.sh — the AUDIT ROOM image's inputs, built here; the arm64 host builds the image from them (make-eif.sh beside this file):
#   arsupervisor  the supervisor, linux/arm64, the pinned Go toolchain, -trimpath
#   node          Node 22.19.0 linux-arm64, by sha256
#   app/          server.mjs (enclave/server.mjs and lib/, bundled with @tinfoilsh/verifier by esbuild — both pinned by auditroom's OWN
#                 package-lock.json), vendor.json (vendors/<name>.json: the keys and anchors this image trusts), package.json
#   Dockerfile
# One epoch (the inputs' last commit) on every member, modes normalised, gzip -n. EVERY input is inside auditroom/: it builds the same
# from this directory alone, in its own repository or in Witbitz's.
#
#   bash auditroom/enclave/build-context.sh <out dir> <vendor name>      (vendors/<name>.json)
#   SOURCE_DATE_EPOCH=<n> …   the build enclave names the epoch (an archive has no history)
set -euo pipefail
OUT="${1:?out dir}"; VNAME="${2:?vendor name}"
HERE="$(cd "$(dirname "$0")" && pwd)"; AR="$(cd "$HERE/.." && pwd)"
[[ "$VNAME" =~ ^[a-z0-9-]+$ ]] && [ -f "$AR/vendors/$VNAME.json" ] || { echo "no vendors/$VNAME.json" >&2; exit 1; }
GO="${GO:-go}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.25.11}"
NODE_VERSION=22.19.0
NODE_SHA256_ARM64="0b2d9f564b6594222a62c82e1df2efe119dd4a4aff29644f4dd325bf360b6bcc"
# the work happens INSIDE the output folder: a build enclave's sandbox mounts its temp folder noexec, and esbuild runs a binary
# (2026-11-23: "node_modules/.bin/esbuild: Permission denied" — the first reproduction failed on it)
mkdir -p "$OUT"; W="$(mktemp -d "$OUT/.work.XXXXXX")"; trap 'rm -rf "$W"' EXIT
S="$W/ctx"; mkdir -p "$S/app"

echo "== arsupervisor (linux/arm64, $GOTOOLCHAIN) =="
(cd "$HERE/supervisor" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$GO" build -trimpath -buildvcs=false -ldflags="-s -w" -o "$S/arsupervisor" .)
case "$("$GO" version -m "$S/arsupervisor" 2>/dev/null || true)" in *"$GOTOOLCHAIN"*) : ;; *) echo "arsupervisor was not built by $GOTOOLCHAIN" >&2; exit 1 ;; esac

echo "== server.mjs (esbuild bundle; auditroom's own lockfile) =="
B="$W/src"; mkdir -p "$B"
(cd "$AR" && tar --exclude=node_modules --exclude='*.test.mjs' -cf - enclave lib package.json package-lock.json) | tar -xf - -C "$B"
(cd "$B" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error)
(cd "$B" && node_modules/.bin/esbuild enclave/server.mjs --bundle --platform=node --format=esm --target=node22 --legal-comments=none \
  --banner:js="import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" --outfile="$S/app/server.mjs" --log-level=warning)
cp "$AR/vendors/$VNAME.json" "$S/app/vendor.json"
node -e 'const v=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); for (const k of ["name","repo","ref","vendorKey","boxKey","pushLogKey"]) if(!v[k]) { console.error("vendor.json: no "+k); process.exit(1) }' "$S/app/vendor.json"
printf '{"type":"module","private":true}\n' > "$S/app/package.json"

echo "== node $NODE_VERSION linux-arm64 (pinned) =="
CACHE="$HOME/.cache/auditroom"; mkdir -p "$CACHE"
NT="$CACHE/node-v$NODE_VERSION-linux-arm64.tar.xz"
if ! echo "$NODE_SHA256_ARM64  $NT" | sha256sum -c --status - 2>/dev/null; then
  curl -fsSL --max-time 300 -o "$NT.tmp" "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-arm64.tar.xz"
  echo "$NODE_SHA256_ARM64  $NT.tmp" | sha256sum -c --status - || { echo "the node tarball does not match its pin" >&2; exit 1; }
  mv "$NT.tmp" "$NT"
fi
tar -xJf "$NT" -C "$W" "node-v$NODE_VERSION-linux-arm64/bin/node"
mv "$W/node-v$NODE_VERSION-linux-arm64/bin/node" "$S/node"
cp "$HERE/Dockerfile" "$S/Dockerfile"

# the epoch of what is IN the image (not the host's scripts, not the tests): a change elsewhere must not move the PCR0
INPUTS=(enclave lib vendors package.json package-lock.json)
EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$AR" log -1 --format=%ct -- "${INPUTS[@]}" ':(exclude)*.test.mjs' ':(exclude)enclave/host' 2>/dev/null || echo 1)}"
chmod -R u=rwX,go=rX "$S"
find "$S" -exec touch -h -d "@$EPOCH" {} +
tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' --format=gnu -cf - -C "$S" arsupervisor node app Dockerfile | gzip -n > "$OUT/auditroom.tgz"
printf '%s\n' "$EPOCH" > "$OUT/epoch"
{ git -C "$AR" rev-parse HEAD 2>/dev/null || echo "${BUILD_COMMIT:-unknown}"; { git -C "$AR" status --porcelain -- "${INPUTS[@]}" 2>/dev/null || true; } | head -5; } > "$OUT/commit"
[ "$(wc -l < "$OUT/commit")" -eq 1 ] || echo "⚠ BUILT FROM A DIRTY TREE — the commit line is followed by what differs" >&2
echo "context: $(sha256sum "$OUT/auditroom.tgz" | cut -c1-16) · epoch $EPOCH · commit $(head -1 "$OUT/commit" | cut -c1-8)"
