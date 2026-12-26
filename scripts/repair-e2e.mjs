#!/usr/bin/env node
// /repair-ийн жинхэнэ шалгалт хөтчид: eid-mongolia-repair-assets-ийн гаралт (bin/repair — scripts/qpdf-wasm/build.sh), хатуу
// CSP (хуудсанд wasm зөвшөөрөлгүй, worker-т default-src 'none' + 'wasm-unsafe-eval'), COOP/COEP-гүй → синтетик эвдэрсэн PDF
// (test/fixtures/repair/make.mjs) → /pades suggestPlacement, prepare (Node). Мөн татгалзах бүх тохиолдол, worker-ийн
// (native) шалгалт тусад нь, цуцлалт, хугацаа, сүлжээний хүсэлт, npm багцын бүрэн бүтэн байдал.
// Урьдчилан `npm run build`; Playwright; BROWSER=webkit — WebKit.
//
//   node scripts/repair-e2e.mjs
import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliDecompressSync, gunzipSync } from "node:zlib";
import { chromium, webkit } from "playwright";

import * as pades from "../dist/pades.js";
import * as fx from "../test/fixtures/repair/make.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), "eid-repair-e2e-"));
const NONCE = "ZTJlLXRlc3Q=";
// README §3j-ийн утгууд.
const PAGE_CSP = `default-src 'none'; script-src 'self' 'nonce-${NONCE}'; connect-src 'self'; worker-src 'self'; base-uri 'none'`;
const WORKER_CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'";

let failed = 0;
setTimeout(() => { console.error("FAIL 5 минутад дууссангүй"); process.exit(1); }, 5 * 60_000).unref();
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed++;
};
const RECT = { x: 72, y: 72, width: 180, height: 60 };
const placement = (pdf) => pades.suggestPlacement(pdf, RECT).then(() => "ok", (e) => e.code ?? String(e));

const files = {
  ...Object.fromEntries(Object.entries(fx.damaged).map(([k, f]) => [k, f()])),
  ...Object.fromEntries(Object.entries(fx.lost).map(([k, f]) => [k, f.make()])),
  ...Object.fromEntries(Object.entries(fx.ambiguous).map(([k, f]) => [k, f()])),
  noEndstream: fx.hostile("1 0 obj<</Type/ObjStm>>stream\n"),
  "object stream + буруу startxref": fx.makeObjStmPdf({ extra: ["<< /A 1 >>"], startxref: 7 }),
  "хоосон гарын үсгийн талбар": fx.emptyField(),
  "эвдрээгүй": fx.makePdf(),
  "эвдрээгүй, DecodeParms дахь null": fx.directNull(),
  truncated: fx.truncated(),
  "not a pdf": new TextEncoder().encode("PK\u0003\u0004 энэ PDF биш ".repeat(50)),
  signed: fx.signed(),
  hidden: fx.signedInObjStm(),
  encrypted: fx.encryptedPdf(),
  appendOnly: fx.makePdf({ catalog: "/AcroForm << /Fields [] /SigFlags 3 >>", startxref: 7 }),
  oversize: new Uint8Array(10_223_617).fill(0x20),
  heavy: fx.heavy(),
};
const REPAIRED = [...Object.keys(fx.damaged), "object stream + буруу startxref", "хоосон гарын үсгийн талбар", "эвдрээгүй", "эвдрээгүй, DecodeParms дахь null"];

const PAGE = `<!doctype html><meta charset="utf-8"><title>repair e2e</title><body><script type="module" nonce="${NONCE}">
import * as r from "/app.js";
const Native = window.Worker;
window.live = 0;
window.Worker = class extends Native {
  constructor(u) { super(u); window.live++; }
  postMessage(...a) { super.postMessage(...a); window.onJob?.(); }
  terminate() { super.terminate(); window.live--; }
};
const get = async (n) => new Uint8Array(await (await fetch("/pdf/" + encodeURIComponent(n))).arrayBuffer());
const b64 = (u) => { let b = ""; for (let i = 0; i < u.length; i += 0x8000) b += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(b); };
window.run = async (name, { abort, timeoutMs, assetsBase = "/eid-repair/" } = {}) => {
  const input = await get(name);
  const ctl = new AbortController();
  window.onJob = abort ? () => setTimeout(() => ctl.abort(), 0) : undefined;
  const t = performance.now();
  try {
    const x = await r.repairPdf(input, { assetsBase, signal: ctl.signal, timeoutMs });
    return { ok: true, ms: Math.round(performance.now() - t), pages: x.pages, warnings: x.warnings, pdf: b64(x.pdf), live: window.live };
  } catch (e) { return { ok: false, name: e.name, code: e.code, retryable: e.retryable, message: e.message + " ← " + String(e.cause?.message ?? e.cause), live: window.live }; }
};
// Түүхий шалгалтгүй (/no-scan/ — scan.js нь юу ч олдоггүй) worker-т шууд: native тал өөрөө татгалзах ёстой.
window.native = async (name, dir, maxOutput = 10223616) => {
  const pdf = (await get(name)).buffer;
  const wasm = await (await fetch("/no-scan/" + dir + "qpdf.wasm")).arrayBuffer();
  const w = new Native("/no-scan/" + dir + "eid-repair.worker.js");
  const res = await new Promise((ok) => { w.onmessage = (e) => ok(e.data); w.onerror = (e) => ok({ type: "error", message: e.message }); w.postMessage({ wasm, pdf, maxOutput }); });
  w.terminate();
  return { type: res.type, code: res.code, message: res.message };
};
window.ready = true;
</script>`;

try {
  const out = join(tmp, "eid-repair");
  const a = spawnSync(process.execPath, [join(root, "bin/repair-assets.mjs"), out], { cwd: tmp, stdio: "inherit" });
  if (a.status !== 0) throw new Error("repair-assets унав");
  const m = JSON.parse(readFileSync(join(out, "manifest.json"), "utf8"));
  for (const [name, f] of Object.entries(m.files)) {
    const p = join(out, m.dir, name);
    const raw = readFileSync(p);
    check(raw.length === f.bytes && brotliDecompressSync(readFileSync(p + ".br")).equals(raw) && gunzipSync(readFileSync(p + ".gz")).equals(raw), `${name}: ${f.bytes} байт, gzip ${f.gzip}, br ${f.br}`);
  }
  const licenses = readFileSync(join(out, m.dir, "LICENSES.txt"), "utf8");
  check(existsSync(join(out, m.dir, "NOTICE.txt")) && ["qpdf (Apache-2.0)", "zlib", "libjpeg-turbo", "emscripten"].every((x) => licenses.includes(x)), "NOTICE.txt, LICENSES.txt");
  const glue = readFileSync(join(out, m.dir, "qpdf.js"), "utf8");
  check(!/\beval\(|new Function\(/.test(glue), "qpdf.js: eval / new Function үгүй");
  const pack = spawnSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: root, encoding: "utf8" });
  const packed = new Set(JSON.parse(pack.stdout)[0].files.map((f) => f.path));
  const want = ["bin/repair/qpdf.js", "bin/repair/qpdf.wasm", "bin/repair/LICENSES.txt", "bin/repair-assets.mjs", "bin/eid-repair.worker.js", "dist/repair.js", "dist/repair/scan.global.js", "dist/repair.d.ts"];
  check(want.every((f) => packed.has(f)), `npm багцад ${want.filter((f) => !packed.has(f)).join(", ") || "бүгд бий"}`);

  await build({ entryPoints: [join(root, "dist/repair.js")], outfile: join(tmp, "app.js"), bundle: true, minify: true, format: "esm", platform: "browser", target: "es2022", logLevel: "error" });
  console.log(`     /repair хөтчийн bundle ${statSync(join(tmp, "app.js")).size} байт`);

  const types = { ".js": "text/javascript", ".wasm": "application/wasm", ".json": "application/json" };
  let requests = [];
  const server = createServer((req, res) => {
    const u = decodeURIComponent(new URL(req.url, "http://x").pathname);
    requests.push(u);
    if (u === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": PAGE_CSP });
      return res.end(PAGE);
    }
    if (u.startsWith("/pdf/")) return files[u.slice(5)] ? res.end(files[u.slice(5)]) : res.writeHead(404).end();
    // /no-wasm/ — worker-ийн CSP-д 'wasm-unsafe-eval' мартсан тохиолдол.
    const f = join(tmp, normalize(u.replace(/^\/no-(?:wasm|scan)\//, "/eid-repair/")));
    if (!existsSync(f) || statSync(f).isDirectory()) return res.writeHead(404).end();
    const csp = f.endsWith(".js") ? { "Content-Security-Policy": u.startsWith("/no-wasm/") ? "default-src 'none'; script-src 'self'" : WORKER_CSP } : {};
    res.writeHead(200, { ...csp, "Content-Type": types[extname(f)] ?? "application/octet-stream" });
    res.end(u.startsWith("/no-scan/") && u.endsWith("/scan.js") ? "var eidRepairScan = { findSignature: function () { return null; } };" : readFileSync(f));
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const browser = await (process.env.BROWSER === "webkit" ? webkit : chromium).launch();
  try {
    const p = await (await browser.newContext()).newPage();
    const errors = [];
    p.on("console", (x) => { if (x.type() === "error") errors.push(x.text().slice(0, 300)); });
    p.on("pageerror", (e) => errors.push(String(e).slice(0, 300)));
    await p.goto(`http://127.0.0.1:${server.address().port}/`);
    await p.waitForFunction(() => window.ready);
    check(await p.evaluate(() => crossOriginIsolated !== true), "COOP/COEP-гүй хуудас");
    const run = (name, o) => p.evaluate(([n, x]) => window.run(n, x), [name, o]);

    const G = join(root, "test/fixtures/pades/golden/pki/");
    const pem = (n) => new Uint8Array(new X509Certificate(readFileSync(G + n + ".pem")).raw);
    for (const name of REPAIRED) {
      const intact = name.startsWith("эвдрээгүй");
      const before = await placement(files[name]);
      check(intact ? before === "ok" : before === "PDF_INVALID", `${name}: засахаас өмнө suggestPlacement ${before}`);
      requests = [];
      const r = await run(name);
      check(r.ok && r.live === 0, `${name}: repairPdf ${r.ok ? `${r.ms} ms, ${r.pages} хуудас, ${JSON.stringify(r.warnings.map((w) => w.code))}` : `${r.code ?? r.name}: ${r.message}`}`);
      if (!r.ok) continue;
      check(requests.every((u) => u.startsWith("/pdf/") || u === "/eid-repair/manifest.json" || u.startsWith("/eid-repair/" + m.dir)), `${name}: зөвхөн asset татсан (${requests.length})`);
      const pdf = new Uint8Array(Buffer.from(r.pdf, "base64"));
      const text = fx.latin1(pdf);
      check(r.pages === 2 && text.includes(fx.content(1)) && text.includes(fx.content(2)), `${name}: 2 хуудас, агуулгын байт хэвээр`);
      if (name.startsWith("олон хувилбар")) check(text.includes(fx.UPDATED), `${name}: сүүлийн хувилбарын агуулга`);
      if (name.includes("DecodeParms")) check(/\/DecodeParms \[ null \d+ 0 R \]/.test(text) && text.includes("/ColorTransform 1"), `${name}: массив хэвээр`);
      if (name.startsWith("hybrid")) check(text.includes("/HideToolbar true"), `${name}: object stream дахь объект хэвээр`);
      // Толгойн өмнөх илүү байтыг qpdf анхааруулгагүй алгасдаг — тэнд зөвхөн REPAIRED_COPY.
      const silent = intact || name === "толгойн өмнөх илүү байт";
      const damage = r.warnings.find((w) => w.code === "DAMAGE_REPAIRED");
      check(r.warnings[0].code === "REPAIRED_COPY" && (silent ? !damage : damage?.count > 0 && damage.details.length > 0), `${name}: warnings ${JSON.stringify(r.warnings.map((w) => w.code))}`);
      check((await placement(pdf)) === "ok", `${name}: засварын дараа suggestPlacement ok`);
      const prep = await pades.prepare(pdf, { signerCert: pem("citizen"), chain: ["04", "03", "02"].map(pem), verifyPage: true, fileName: "Гэрээ.pdf", lang: "mn" }).then(() => "ok", (e) => `${e.code}: ${e.message}`);
      check(prep === "ok", `${name}: pades.prepare ${prep}`);
      const again = await run(name);
      check(again.pdf === r.pdf, `${name}: дахин ажиллуулахад байт-ижил`);
    }

    for (const [name, want] of [["truncated", "REPAIR_FAILED"], ["not a pdf", "REPAIR_FAILED"], ["signed", "SIGNED"], ["hidden", "SIGNED"], ["encrypted", "ENCRYPTED"], ["appendOnly", "SIGNATURE_UNDECIDED"], ["oversize", "INPUT_TOO_LARGE"], ["noEndstream", "SIGNATURE_UNDECIDED"],
      ...Object.keys(fx.lost).map((k) => [k, "CONTENT_LOST"]), ...Object.keys(fx.ambiguous).map((k) => [k, "REVISION_UNDECIDED"])]) {
      const r = await run(name);
      const why = fx.lost[name]?.why;
      check(!r.ok && r.code === want && r.live === 0 && (!why || why.test(r.message.split(" ← ")[1])), `${name}: ${r.ok ? "ЗАССАН" : `${r.code} (${r.message})`}`);
    }
    // Native тал бие даан: түүхий шалгалтгүй ч гарын үсэг, шифрлэлтийг танина; гаралтын хязгаар.
    for (const [name, want, max] of [["signed", "SIGNED"], ["hidden", "SIGNED"], ["encrypted", "ENCRYPTED"], ["appendOnly", "SIGNATURE_UNDECIDED"], ["буруу startxref", "OUTPUT_TOO_LARGE", 500]]) {
      const r = await p.evaluate(([n, d, x]) => window.native(n, d, x), [name, m.dir, max]);
      check(r.type === "refused" && r.code === want, `native ${name}: ${r.code ?? r.type} (${r.message ?? ""})`);
    }

    const ab = await run("heavy", { abort: true });
    check(!ab.ok && ab.name === "AbortError" && ab.live === 0, `цуцлалт: ${ab.name ?? "ЗАССАН"}, worker ${ab.live}`);
    const to = await run("heavy", { timeoutMs: 1 });
    check(!to.ok && to.code === "TIMEOUT" && to.live === 0, `хугацаа: ${to.code ?? to.name ?? "ЗАССАН"}, worker ${to.live}`);
    const hv = await run("heavy");
    check(hv.ok, `120 000 объекттой файл: ${hv.ok ? hv.ms + " ms" : hv.code + " " + hv.message}`);
    check(errors.length === 0, `консолын алдаа, CSP зөрчилгүй${errors.length ? ": " + errors.join(" | ") : ""}`);

    const no = await run("буруу startxref", { assetsBase: "/no-wasm/" });
    check(!no.ok && no.code === "ASSETS_UNAVAILABLE" && no.retryable && no.live === 0, `'wasm-unsafe-eval'-гүй worker: ${no.code}`);
    const nf = await run("буруу startxref", { assetsBase: "/nowhere/" });
    check(!nf.ok && nf.code === "ASSETS_UNAVAILABLE", `asset байхгүй: ${nf.code}`);
  } finally {
    await browser.close();
    server.close();
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
if (failed) {
  console.error(`${failed} шалгалт унав`);
  process.exit(1);
}
