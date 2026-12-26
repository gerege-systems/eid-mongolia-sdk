#!/usr/bin/env node
// eid-mongolia-repair-assets <гаралтын хавтас> — `@gerege-systems/eid-mongolia-sdk/repair`-ийн хөтчийн asset-уудыг
// SDK-ийн багцаас хуулна (build үед; git-д commit хийхгүй).
//
//   <хавтас>/manifest.json                    — богино кэш (no-cache): хувилбар, файл бүрийн хэмжээ, sha256
//   <хавтас>/qpdf-<хувилбар>-<hash>/          — урт кэш (immutable); <hash> = бүх файлын агуулга
//       eid-repair.worker.js, scan.js, qpdf.js, qpdf.wasm (+ .br, .gz), NOTICE.txt, LICENSES.txt
//
// `repairPdf(pdf, { assetsBase: "<URL>/" })` нь <хавтас>-ын URL-ийг авна. Хуучин хувилбарын дэд хавтсыг устгана.
// qpdf.wasm нь албан ёсны эх кодоос CI-д угсрагдсан (scripts/qpdf-wasm/).
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants as Z, gzipSync } from "node:zlib";

const QPDF_VERSION = "12.4.4"; // scripts/qpdf-wasm/sources.txt

const out = process.argv[2];
if (!out || process.argv.length > 3) {
  console.error("хэрэглээ: eid-mongolia-repair-assets <гаралтын хавтас>");
  process.exit(2);
}
const bin = fileURLToPath(new URL(".", import.meta.url));
const FILES = { "eid-repair.worker.js": "eid-repair.worker.js", "scan.js": "../dist/repair/scan.global.js", "qpdf.js": "repair/qpdf.js", "qpdf.wasm": "repair/qpdf.wasm" };
const LICENSES = join(bin, "repair/LICENSES.txt");
for (const f of [...Object.values(FILES).map((x) => join(bin, x)), LICENSES]) {
  if (!existsSync(f)) {
    console.error(`${f} алга — npm багцад байх ёстой; репо дотор бол npm run build, scripts/qpdf-wasm/build.sh`);
    process.exit(1);
  }
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const data = Object.fromEntries(Object.entries(FILES).map(([name, rel]) => [name, readFileSync(join(bin, rel))]));
const all = createHash("sha256");
for (const [name, b] of Object.entries(data)) all.update(`${name}\0${sha256(b)}\n`);
const dir = `qpdf-${QPDF_VERSION}-${all.digest("hex").slice(0, 12)}/`;

mkdirSync(join(out, dir), { recursive: true });
for (const e of readdirSync(out, { withFileTypes: true })) {
  if (e.isDirectory() && /^qpdf-\d+\.\d+\.\d+-[0-9a-f]{12}$/.test(e.name) && e.name + "/" !== dir) rmSync(join(out, e.name), { recursive: true });
}
const files = {};
for (const [name, b] of Object.entries(data)) {
  const br = brotliCompressSync(b, { params: { [Z.BROTLI_PARAM_QUALITY]: 11, [Z.BROTLI_PARAM_SIZE_HINT]: b.length } });
  const gz = gzipSync(b, { level: 9 });
  writeFileSync(join(out, dir, name), b);
  writeFileSync(join(out, dir, name + ".br"), br);
  writeFileSync(join(out, dir, name + ".gz"), gz);
  files[name] = { bytes: b.length, gzip: gz.length, br: br.length, sha256: sha256(b) };
}
copyFileSync(LICENSES, join(out, dir, "LICENSES.txt"));
writeFileSync(join(out, dir, "NOTICE.txt"),
  `qpdf ${QPDF_VERSION} (Apache-2.0) compiled to WebAssembly, with zlib and libjpeg-turbo. Built by @gerege-systems/eid-mongolia-sdk\n` +
  `from the unmodified upstream sources with a small wrapper (scripts/qpdf-wasm/).\n` +
  `Source: https://github.com/qpdf/qpdf/releases/tag/v${QPDF_VERSION}\nLicence texts: LICENSES.txt\n`);
writeFileSync(join(out, "manifest.json"), JSON.stringify({ format: 1, engine: "qpdf", version: QPDF_VERSION, dir, files }, null, 2) + "\n");
const sum = (k) => Object.values(files).reduce((s, f) => s + f[k], 0);
console.log(`qpdf ${QPDF_VERSION} → ${join(out, dir)} (${sum("bytes")} байт, gzip ${sum("gzip")}, br ${sum("br")})`);
