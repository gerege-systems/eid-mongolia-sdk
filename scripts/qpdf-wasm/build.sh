#!/usr/bin/env bash
# qpdf → WebAssembly for `/repair` (bin/repair/, not committed). Runs in CI and in the Release workflow.
# Pinned: the sources (sources.txt, sha256), the toolchain (image digest) and the result (SHA256SUMS): a build that does
# not reproduce the recorded bytes fails. To upgrade: change the pins, run CI, review, and record the printed sums.
set -euo pipefail

# emscripten/emsdk:7.0.5 (linux/amd64)
IMAGE='emscripten/emsdk@sha256:a6f0feee5de8397aeec44ca9c01010e04b51dab9e78ac913db5f7a58750e99da'

here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/../.." && pwd)/bin/repair
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src" "$work/out" "$out"

while read -r sum file url; do
  [[ -z "$sum" || "$sum" == \#* ]] && continue
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-all-errors --retry-delay 5 -o "$work/src/$file" "$url"
  echo "$sum  $work/src/$file" | sha256sum -c -
done < "$here/sources.txt"

# No network inside: everything the build reads is pinned above.
docker run --rm --platform linux/amd64 --network none \
  -v "$work/src:/src:ro" -v "$here:/recipe:ro" -v "$work/out:/out" \
  -e "OWNER=$(id -u):$(id -g)" "$IMAGE" bash /recipe/build-in-container.sh

cp "$work/out/qpdf.js" "$work/out/qpdf.wasm" "$work/out/LICENSES.txt" "$out/"
(cd "$out" && sha256sum qpdf.js qpdf.wasm LICENSES.txt && ls -l)
if ! (cd "$out" && sha256sum -c "$here/SHA256SUMS"); then
  echo "qpdf-wasm: the build does not match scripts/qpdf-wasm/SHA256SUMS" >&2
  exit 1
fi
