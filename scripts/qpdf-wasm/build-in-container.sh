#!/usr/bin/env bash
# Runs inside the pinned emscripten image (build.sh). /src — verified archives, /recipe — this folder, /out — result.
set -euo pipefail
export SOURCE_DATE_EPOCH=0 LC_ALL=C TZ=UTC

W=/work
P=$W/prefix
mkdir -p "$W" "$P/include" "$P/lib"
cd "$W"
for a in /src/*.tar.gz; do tar xzf "$a" --no-same-owner; done
QPDF=$(echo "$W"/qpdf-*) ZLIB=$(echo "$W"/zlib-*) JPEG=$(echo "$W"/libjpeg-turbo-*)

# Native WebAssembly exceptions, legacy encoding: Chrome 95+, Firefox 100+, Safari 15.2+.
EH='-fwasm-exceptions -sSUPPORT_LONGJMP=wasm -sWASM_LEGACY_EXCEPTIONS=1'
FLAGS="-Os $EH -ffile-prefix-map=$W=."
J=$(nproc)

echo '== zlib (in-memory part only, no gz* files)'
(
  cd "$ZLIB"
  # shellcheck disable=SC2086
  emcc $FLAGS -c adler32.c compress.c crc32.c deflate.c infback.c inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c
  emar rcs "$P/lib/libz.a" adler32.o compress.o crc32.o deflate.o infback.o inffast.o inflate.o inftrees.o trees.o uncompr.o zutil.o
  cp zlib.h zconf.h "$P/include/"
)

echo '== libjpeg-turbo'
emcmake cmake -S "$JPEG" -B b-jpeg -DCMAKE_BUILD_TYPE=None -DCMAKE_C_FLAGS="$FLAGS -DNDEBUG" -DCMAKE_INSTALL_PREFIX="$P" \
  -DCMAKE_INSTALL_LIBDIR=lib -DENABLE_SHARED=0 -DWITH_SIMD=0 -DWITH_TURBOJPEG=0 -DWITH_TOOLS=0 -DWITH_TESTS=0 -DBUILD=0
cmake --build b-jpeg -j "$J"
cmake --install b-jpeg

echo '== libqpdf (native crypto only)'
emcmake cmake -S "$QPDF" -B b-qpdf -DCMAKE_BUILD_TYPE=None -DCMAKE_C_FLAGS="$FLAGS -DNDEBUG" -DCMAKE_CXX_FLAGS="$FLAGS -DNDEBUG" \
  -DBUILD_SHARED_LIBS=OFF -DUSE_IMPLICIT_CRYPTO=OFF -DREQUIRE_CRYPTO_NATIVE=ON -DBUILD_DOC=OFF \
  -DZLIB_H_PATH="$P/include" -DZLIB_LIB_PATH="$P/lib/libz.a" -DLIBJPEG_H_PATH="$P/include" -DLIBJPEG_LIB_PATH="$P/lib/libjpeg.a"
cmake --build b-qpdf -j "$J" --target libqpdf
LIBQPDF=$(find b-qpdf/libqpdf -name 'libqpdf*.a' | head -1)

echo '== link'
# No filesystem, no eval, one worker, no threads (so no COOP/COEP). Memory: 32 MiB growing to at most 256 MiB.
# shellcheck disable=SC2086
em++ -std=c++20 $FLAGS -DNDEBUG -Wall -I"$QPDF/include" -I"$P/include" /recipe/repair.cc "$LIBQPDF" "$P/lib/libjpeg.a" "$P/lib/libz.a" -o qpdf.js \
  -sMODULARIZE=1 -sEXPORT_NAME=createEidRepair -sENVIRONMENT=worker -sFILESYSTEM=0 -sDYNAMIC_EXECUTION=0 \
  -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=33554432 -sMAXIMUM_MEMORY=268435456 -sSTACK_SIZE=4194304 \
  -sMIN_CHROME_VERSION=95 -sMIN_FIREFOX_VERSION=100 -sMIN_SAFARI_VERSION=150400 \
  -sINCOMING_MODULE_JS_API=wasmBinary,print,printErr -sEXPORTED_RUNTIME_METHODS=HEAPU8,UTF8ToString \
  -sEXPORTED_FUNCTIONS=_malloc,_free,_eid_repair,_eid_repair_output,_eid_repair_output_size,_eid_repair_pages,_eid_repair_warnings,_eid_repair_message \
  --no-entry

echo '== licences'
EM=/emsdk/upstream/emscripten
section() { printf '\n\n======== %s ========\n\n' "$1"; cat "$2"; }
{
  echo 'Licences of the software compiled into qpdf.wasm / qpdf.js.'
  section 'qpdf NOTICE' "$QPDF/NOTICE.md"
  section 'qpdf (Apache-2.0)' "$QPDF/LICENSE.txt"
  section 'zlib' "$ZLIB/LICENSE"
  section 'libjpeg-turbo' "$JPEG/LICENSE.md"
  section 'libjpeg-turbo — IJG' "$JPEG/README.ijg"
  section 'emscripten' "$EM/LICENSE"
  find "$EM/system/lib" -maxdepth 3 \( -iname 'LICENSE*' -o -name COPYRIGHT \) -type f | sort | while read -r f; do
    section "emscripten ${f#"$EM/"}" "$f"
  done
} > LICENSES.txt
grep -q 'system/lib/libc/musl/COPYRIGHT' LICENSES.txt
grep -q 'system/lib/libcxx/LICENSE' LICENSES.txt

cp qpdf.js qpdf.wasm LICENSES.txt /out/
chown "$OWNER" /out/*
