// /repair — гарын үсэг/шифрлэлтийн хайлт, орчин/оролт/asset-ийн алдаа, worker-ийн протокол (хуурамч Worker): цуцлалт,
// хугацаа, гаралтын шалгалт. Жинхэнэ qpdf WASM-ийг scripts/repair-e2e.mjs (Chromium, WebKit) шалгана.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import * as repair from "../dist/repair.js";
import { suggestPlacement } from "../dist/pades.js";
import * as fx from "./fixtures/repair/make.mjs";

const code = (c: repair.RepairErrorCode) => (e: unknown) => e instanceof repair.RepairError && e.code === c;
const isAbort = (e: unknown) => e instanceof Error && e.name === "AbortError";
const GOOD = fx.makePdf();
const BAD = fx.damaged["буруу startxref"]();
const find = (o: Parameters<typeof fx.makePdf>[0]) => repair.findSignature(fx.makePdf(o));

test("findSignature: гарын үсэггүй баримт, хоосон гарын үсгийн талбар → null", () => {
  assert.equal(repair.findSignature(GOOD), null);
  for (const f of Object.values(fx.damaged)) assert.equal(repair.findSignature(f()), null);
  assert.equal(repair.findSignature(fx.emptyField()), null);
  assert.equal(repair.findSignature(fx.makeObjStmPdf({ extra: ["<< /A 1 >>"] })), null);
  assert.equal(find({ extra: ["<< /FT /Sig /T (a \\) endobj) /V null /Kids [<< /V 1 >>] >>"] }), "SIGNATURE_UNDECIDED"); // мөр доторх endobj
  assert.equal(find({ extra: ["<< /FT /Sig /T (a \\) b) /V null /Kids [<< /V 1 >>] >>"] }), null);
  assert.equal(find({ extra: ["<< /Type /SigFieldLock /EncryptMetadata true /ByteRanges 1 >>"] }), null);
});

test("findSignature: гарын үсгийн шинж бүр, #xx-тэй нэр", () => {
  assert.equal(repair.findSignature(fx.signed()), "SIGNED");
  for (const extra of [
    "<< /ByteRange [0 1 2 3] >>",
    "<< /Byte#52ange [0 1 2 3] >>",
    "<< /#42#79teRange[0 1 2 3]>>",
    "<</Type/Sig>>",
    "<< /T#79pe % тайлбар\n /S#69g >>",
    "<< /Type /DocTimeStamp >>",
    "<< /Perms << /DocMDP 9 0 R >> >>",
    "<< /FT /Sig /V 99 0 R >>",
    "<< /V << /A 1 >> /FT/Sig >>",
  ]) assert.equal(find({ extra: [extra] }), "SIGNED", extra);
});

test("findSignature: object stream дотор; задрахгүй бол SIGNATURE_UNDECIDED", () => {
  const hidden = fx.signedInObjStm();
  assert.ok(!fx.latin1(hidden).includes("ByteRange"));
  assert.equal(repair.findSignature(hidden), "SIGNED");
  assert.equal(repair.findSignature(fx.makeObjStmPdf({ extra: ["<< /FT /Sig /V 9 0 R >>"] })), "SIGNED");
  assert.equal(repair.findSignature(fx.makeObjStmPdf({ extra: ["<< /FT /Sig >>", "<< /V 1 >>"] })), null);
  assert.equal(repair.findSignature(fx.makeObjStmPdf({ extra: ["<< /A 1 >>"], corrupt: true })), "SIGNATURE_UNDECIDED");
  const text = fx.latin1(fx.makeObjStmPdf({ extra: ["<< /A 1 >>"] }));
  for (const [a, b] of [
    ["/Filter /FlateDecode", "/Filter /LZWDecode"],
    ["/Filter /FlateDecode", "/Filter [/FlateDecode /FlateDecode]"],
    ["/Filter /FlateDecode", "/Filter /FlateDecode /DecodeParms << /Predictor 12 >>"],
    ["/Type /ObjStm /N 1", "/Type 9 0 R /N 1 /Filter 8 0 R"],
  ] as const) {
    let s = text.replace(a, b);
    if (b.includes("8 0 R")) s = s.replace(" /Filter /FlateDecode", "");
    assert.equal(repair.findSignature(new Uint8Array(Buffer.from(s, "latin1"))), "SIGNATURE_UNDECIDED", b);
  }
});

test("findSignature: object stream-ийн толин дахь мөр төөрөгдүүлэхгүй; таараагүй /ObjStm → SIGNATURE_UNDECIDED", () => {
  const extra = ["<< /FT /Sig /V 9 0 R >>"];
  for (const dict of ["/X (stream)", "/X (>>\nstream\n)", "/X <</Y (\\) >> stream)>> % >> stream\n", "/X (1 0 obj << /Type /ObjStm >>\nstream\nendstream)", "/X (1 0 obj <<)"]) {
    assert.equal(repair.findSignature(fx.makeObjStmPdf({ extra, dict })), "SIGNED", dict);
    assert.equal(repair.findSignature(fx.makeObjStmPdf({ extra: ["<< /A 1 >>"], dict })), null, dict);
  }
  assert.equal(repair.findSignature(fx.makeObjStmPdf({ extra, dict: "/X ]" })), "SIGNATURE_UNDECIDED");
  assert.equal(find({ extra: ["<< /A /ObjStm >>"] }), "SIGNATURE_UNDECIDED");
});

test("findSignature: ~10 MB дайсагнасан файл хурдан дуусна (үндсэн thread)", () => {
  for (const unit of ["<</Type/ObjStm>>stream\n", "1 0 obj<</Type/ObjStm>>stream\n", "1 0 obj<</Type/ObjStm/First 1/N 1", "1 0 obj<<(", "/Type%", "/First "]) {
    const pdf = fx.hostile(unit);
    const t = performance.now();
    const f = repair.findSignature(pdf);
    const ms = performance.now() - t;
    assert.ok(unit === "/First " ? f === null : f === "SIGNATURE_UNDECIDED", `${unit}: ${f}`);
    assert.ok(ms < 5000, `${unit}: ${ms} мс`);
  }
});

test("findSignature: SigFlags AppendOnly / лавлагаа → SIGNATURE_UNDECIDED; /Encrypt → ENCRYPTED", () => {
  const form = (v: string) => find({ catalog: `/AcroForm << /Fields [] /SigFlags ${v} >>` });
  assert.equal(form("0"), null);
  assert.equal(form("1"), null);
  assert.equal(form("2"), "SIGNATURE_UNDECIDED");
  assert.equal(form("3"), "SIGNATURE_UNDECIDED");
  assert.equal(form("5 0 R"), "SIGNATURE_UNDECIDED");
  assert.equal(repair.findSignature(fx.encryptedPdf()), "ENCRYPTED");
  assert.equal(find({ trailer: "/Encr#79pt << /Filter /Standard >>" }), "ENCRYPTED");
});

// ── repairPdf (хуурамч Worker, fetch) ─────────────────────────────────────────────────────────

const g = globalThis as Record<string, unknown>;
const BASE = "https://rp.example/eid-repair/";
const DIR = "qpdf-12.4.4-0123456789ab/";
const WASM = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const file = (b: Uint8Array) => ({ bytes: b.length, sha256: sha(b) });
const manifest = (): Record<string, unknown> => ({
  format: 1, engine: "qpdf", version: "12.4.4", dir: DIR,
  files: { "eid-repair.worker.js": file(WASM), "qpdf.js": file(WASM), "qpdf.wasm": file(WASM) },
});
const done = (pdf: Uint8Array, pages = 2, message = "") => ({ type: "done", pdf: pdf.slice().buffer, pages, warnings: message ? message.split("\n").length : 0, message });

let fetched: string[] = [];
let workers: FakeWorker[] = [];
let reply: unknown = null;
class FakeWorker {
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: unknown) => void) | null = null;
  terminated = false;
  job: { wasm: ArrayBuffer; pdf: ArrayBuffer; maxOutput: number } | null = null;
  readonly url: string;
  constructor(url: string) {
    this.url = url;
    workers.push(this);
  }
  postMessage(job: FakeWorker["job"]) {
    this.job = job;
    setTimeout(() => {
      if (this.terminated || reply === null) return;
      if (reply === "error") this.onerror?.({ message: "404" });
      else this.onmessage?.({ data: reply });
    }, 1);
  }
  terminate() { this.terminated = true; }
}

const saved: Record<string, unknown> = {};
beforeEach(() => {
  for (const k of ["fetch", "Worker", "window"]) saved[k] = g[k];
  g.window = g;
  g.Worker = FakeWorker;
  g.fetch = (u: string) => {
    fetched.push(u);
    return Promise.resolve(u === BASE + "manifest.json" ? new Response(JSON.stringify(manifest())) : u === BASE + DIR + "qpdf.wasm" ? new Response(WASM) : new Response("", { status: 404 }));
  };
  fetched = [];
  workers = [];
  reply = done(GOOD, 2, "pdf: file is damaged\npdf: reconstructing");
});
afterEach(() => {
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete g[k];
    else g[k] = v;
  }
});

test("бүтэн урсгал: хуулбар, REPAIRED_COPY үргэлж, worker terminate, оролт хөндөгдөхгүй", async () => {
  await assert.rejects(suggestPlacement(BAD, { x: 72, y: 72, width: 180, height: 60 }));
  const before = BAD.slice();
  const r = await repair.repairPdf(BAD, { assetsBase: "https://rp.example/eid-repair" });
  assert.deepEqual(BAD, before);
  assert.deepEqual(r.pdf, GOOD);
  assert.equal(r.pages, 2);
  assert.deepEqual(r.warnings.map((w) => w.code), ["REPAIRED_COPY", "DAMAGE_REPAIRED"]);
  assert.deepEqual((r.warnings[1] as { count: number; details: string[] }).details, ["pdf: file is damaged", "pdf: reconstructing"]);
  assert.deepEqual(fetched, [BASE + "manifest.json", BASE + DIR + "qpdf.wasm"]);
  assert.equal(workers.length, 1);
  assert.equal(workers[0]!.url, BASE + DIR + "eid-repair.worker.js");
  assert.equal(workers[0]!.job!.maxOutput, 10_223_616);
  assert.deepEqual(new Uint8Array(workers[0]!.job!.pdf), BAD);
  assert.equal(workers[0]!.terminated, true);
  reply = done(GOOD);
  const r2 = await repair.repairPdf(new Blob([BAD as BlobPart]), { assetsBase: BASE });
  assert.deepEqual(r2.warnings.map((w) => w.code), ["REPAIRED_COPY"]);
  assert.equal(workers.length, 2); // файл бүрд шинэ worker
});

test("орчин, оролт, гарын үсэг: сүлжээнд гарахаас өмнө татгалзана", async () => {
  const o = { assetsBase: BASE };
  await assert.rejects(repair.repairPdf(new Uint8Array(0), o), code("INPUT_TOO_LARGE"));
  await assert.rejects(repair.repairPdf(new Uint8Array(repair.MAX_REPAIR_BYTES + 1), o), code("INPUT_TOO_LARGE"));
  await assert.rejects(repair.repairPdf(fx.signed(), o), code("SIGNED"));
  await assert.rejects(repair.repairPdf(fx.signedInObjStm(), o), code("SIGNED"));
  await assert.rejects(repair.repairPdf(fx.encryptedPdf(), o), code("ENCRYPTED"));
  await assert.rejects(repair.repairPdf(BAD, { ...o, timeoutMs: 0 }), RangeError);
  await assert.rejects(repair.repairPdf(BAD, { assetsBase: "" }), TypeError);
  delete g.Worker;
  await assert.rejects(repair.repairPdf(BAD, o), code("UNSUPPORTED_ENVIRONMENT"));
  assert.deepEqual(fetched, []);
  assert.equal(workers.length, 0);
});

test("assets: manifest/wasm/worker-ийн алдаа → ASSETS_UNAVAILABLE (retryable)", async () => {
  const o = { assetsBase: BASE };
  const good = g.fetch as (u: string) => Promise<Response>;
  const unavailable = (e: unknown) => code("ASSETS_UNAVAILABLE")(e) && (e as repair.RepairError).retryable;
  g.fetch = () => Promise.resolve(new Response("", { status: 404 }));
  await assert.rejects(repair.repairPdf(BAD, o), unavailable);
  g.fetch = () => Promise.reject(new TypeError("offline"));
  await assert.rejects(repair.repairPdf(BAD, o), unavailable);
  for (const m of [{ ...manifest(), dir: "../" }, { ...manifest(), engine: "x" }, { ...manifest(), files: {} }, null]) {
    g.fetch = () => Promise.resolve(new Response(JSON.stringify(m)));
    await assert.rejects(repair.repairPdf(BAD, o), unavailable);
  }
  g.fetch = (u: string) => (u.endsWith(".wasm") ? Promise.resolve(new Response(WASM.slice(1))) : good(u));
  await assert.rejects(repair.repairPdf(BAD, o), unavailable);
  if (globalThis.crypto?.subtle) {
    g.fetch = (u: string) => (u.endsWith(".wasm") ? Promise.resolve(new Response(WASM.map((x) => x ^ 1))) : good(u));
    await assert.rejects(repair.repairPdf(BAD, o), unavailable);
  }
  g.fetch = good;
  assert.equal(workers.length, 0);
  for (const r of ["error", { type: "load-error", message: "CSP" }]) {
    reply = r;
    await assert.rejects(repair.repairPdf(BAD, o), unavailable);
    assert.equal(workers.at(-1)!.terminated, true);
  }
});

test("worker татгалзвал код нь дамжина; гаралтыг SDK өөрөө дахин шалгана", async () => {
  const o = { assetsBase: BASE };
  for (const c of ["SIGNED", "ENCRYPTED", "SIGNATURE_UNDECIDED", "OUTPUT_TOO_LARGE", "REPAIR_FAILED", "CONTENT_LOST", "REVISION_UNDECIDED"] as const) {
    reply = { type: "refused", code: c, message: "x" };
    await assert.rejects(repair.repairPdf(BAD, o), (e: unknown) => code(c)(e) && !(e as repair.RepairError).retryable);
    assert.equal(workers.at(-1)!.terminated, true);
  }
  for (const [r, c] of [
    [done(fx.signed()), "SIGNED"],
    [done(fx.encryptedPdf()), "ENCRYPTED"],
    [done(BAD), "REPAIR_FAILED"],
    [done(GOOD, 3), "REPAIR_FAILED"],
    [done(fx.makePdf({ pages: 0 }), 0), "REPAIR_FAILED"],
    [done(new Uint8Array(repair.MAX_REPAIR_BYTES + 1)), "OUTPUT_TOO_LARGE"],
  ] as const) {
    reply = r;
    await assert.rejects(repair.repairPdf(BAD, o), code(c));
  }
});

test("цуцлалт ба хугацаа: worker terminate хийгдэнэ", async () => {
  const early = new AbortController();
  early.abort();
  await assert.rejects(repair.repairPdf(BAD, { assetsBase: BASE, signal: early.signal }), isAbort);
  assert.deepEqual(fetched, []);
  reply = null; // хариулахгүй
  const ctl = new AbortController();
  const p = repair.repairPdf(BAD, { assetsBase: BASE, signal: ctl.signal });
  setTimeout(() => ctl.abort(), 30);
  await assert.rejects(p, isAbort);
  assert.equal(workers[0]!.terminated, true);
  await assert.rejects(repair.repairPdf(BAD, { assetsBase: BASE, timeoutMs: 20 }), code("TIMEOUT"));
  assert.equal(workers[1]!.terminated, true);
});

test("/pades, /validate-ийн dist нь /repair-ийг агуулахгүй; bin-ийн qpdf хувилбар = sources.txt", () => {
  const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");
  for (const f of ["pades", "validate"]) assert.ok(!read(`../dist/${f}.js`).includes("eid-repair"), f);
  const v = /QPDF_VERSION = "([\d.]+)"/.exec(read("../bin/repair-assets.mjs"))![1]!;
  assert.ok(read("../scripts/qpdf-wasm/sources.txt").includes(`qpdf-${v}.tar.gz`));
});
