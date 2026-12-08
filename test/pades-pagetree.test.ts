// PDF reader hardening (Go eid-mongolia-sdk-go PRs 80/81; Swift/Kotlin ParserHardening): /Pages tree walk bound
// (APPEARANCE_SPEC §1, 1 + 33 × 65 537 nodes), inline page-tree kids, the verify-page scan bound (PLACEMENT_SPEC §1a),
// object-stream header ids (PRECHECKS #2b), a newer free xref-stream entry hiding an older one, and the occupancy scan
// inflating a repeated stream once. Same inputs as Go pagetree_test.go / objstm_ids_test.go and the native tests.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tmpdir } from "node:os";
import { build } from "esbuild";

import * as pades from "../dist/pades.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

interface V {
  key(k: string): V;
  isNull(): boolean;
  rawString(): Uint8Array;
}
interface Internals {
  walkPages(root: V, page: (v: V) => boolean, w?: { visits: number }): void;
  MAX_PAGE_TREE_NODES: number;
  MAX_VERIFY_ANNOTS: number;
  MAX_VERIFY_SCAN_ANNOTS: number;
  pageCount(doc: Uint8Array): number;
  nthPage(root: V, n: number): V | undefined;
  defaultStampPage(doc: Uint8Array, verifyUri: string): { page: number; n: number };
  suggestVisible(doc: Uint8Array, verifyUri: string, page: number, x: number, y: number, w: number, h: number, exact: boolean): unknown;
  prepareSignature(base: Uint8Array, now: Date, name: string, reason: string, vis?: unknown): Promise<unknown>;
  occupancy(page: V, box: number[]): number[][];
  checkStructure(doc: Uint8Array): void;
  StructureError: new () => Error;
  PdfError: new (m: string) => Error;
  AppearanceError: new (m: string) => Error;
  Incremental: new (b: Uint8Array) => { root(): V };
  Reader: new (b: Uint8Array) => { resolve(parent: unknown, x: unknown): V };
  PRef: new (id: number, gen: number) => unknown;
  NO_PTR: unknown;
}

/** src bundled into one ESM — the walkers are internal, not part of the /pades API. */
async function internals(): Promise<Internals> {
  const r = await build({
    stdin: {
      contents: [
        `export { walkPages, MAX_PAGE_TREE_NODES } from "./src/pades/pdf/pagetree.ts";`,
        `export { pageCount, nthPage, defaultStampPage, AppearanceError, MAX_VERIFY_ANNOTS, MAX_VERIFY_SCAN_ANNOTS } from "./src/pades/page/appearance.ts";`,
        `export { suggestVisible } from "./src/pades/page/suggest.ts";`,
        `export { occupancy } from "./src/pades/page/occupancy.ts";`,
        `export { prepareSignature } from "./src/pades/pdf/signature.ts";`,
        `export { checkStructure, StructureError } from "./src/pades/pdf/nesting.ts";`,
        `export { Incremental } from "./src/pades/pdf/incremental.ts";`,
        `export { Reader, PRef, PdfError, NO_PTR } from "./src/pades/pdf/reader.ts";`,
      ].join("\n"),
      resolveDir: root,
      loader: "ts",
    },
    bundle: true,
    format: "esm",
    platform: "neutral",
    write: false,
    logLevel: "error",
  });
  const out = join(mkdtempSync(join(tmpdir(), "eid-pagetree-")), "pagetree.mjs");
  writeFileSync(out, r.outputFiles[0]!.contents);
  return (await import(pathToFileURL(out).href)) as Internals;
}

const I = await internals();

const LETTER = "/MediaBox [0 0 612 792]";

/** Go fxPDF: objects 1… in order, classic xref. */
function fxPDF(objs: string[]): Uint8Array {
  let out = "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n";
  const offs: number[] = [];
  objs.forEach((o, i) => {
    offs.push(out.length);
    out += `${i + 1} 0 obj\n${o}\nendobj\n`;
  });
  const x = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (const o of offs) out += `${String(o).padStart(10, "0")} 00000 n \n`;
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(out, "latin1"));
}

/** Go pageTreePDF — Catalog (1) + the given objects from 2 on (2 = the /Pages root). */
const pageTree = (objs: string[]): Uint8Array => fxPDF(["<< /Type /Catalog /Pages 2 0 R >>", ...objs]);

/** Go chainPDF — /Pages nodes 2…levels+1, node k listing node k+1 twice; the last lists leaf twice. */
function chainPDF(levels: number, leaf: string): Uint8Array {
  const objs: string[] = [];
  for (let k = 2; k <= levels + 1; k++) objs.push(`<< /Type /Pages /Kids [${k + 1} 0 R ${k + 1} 0 R] /Count 2 >>`);
  return pageTree([...objs, leaf]);
}

const refs = (id: number, n: number): string => Array.from({ length: n }, () => `${id} 0 R`).join(" ");

const pagesRoot = (doc: Uint8Array): V => new I.Incremental(doc).root().key("Pages");

/** The walk bound's error: a PdfError (PDF_INVALID), not an AppearanceError (REQUEST_INVALID). */
function treeBound(e: unknown): boolean {
  return e instanceof I.PdfError && !(e instanceof I.AppearanceError) && /\/Pages tree has more than 2162722 nodes/.test(e.message);
}
function inline(e: unknown): boolean {
  return e instanceof I.PdfError && !(e instanceof I.AppearanceError) && /inline/.test(e.message);
}

const NOW = new Date(Date.UTC(2026, 11, 1, 12));
const VIS = { page: 1, x: 1000, y: 1000, w: 22000, h: 6400, name: "A B", role: "", lang: "mn", date: "2026-12-01 20:00 (+08)", url: "" };

const selfKid = pageTree(["<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"]);

test("page tree: self-kid, two-node cycle and a 2^40-path DAG end at 2 162 722 nodes (PDF_INVALID)", { timeout: 300_000 }, () => {
  assert.equal(I.MAX_PAGE_TREE_NODES, 1 + 33 * 65_537);
  const cycle = pageTree(["<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", "<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"]);
  const wideDAG = chainPDF(40, "<< /Type /Pages /Kids [] /Count 0 >>");
  for (const [name, doc] of [["self-kid", selfKid], ["cycle", cycle], ["wide-dag", wideDAG]] as const) {
    assert.throws(() => I.pageCount(doc), treeBound, name);
    const w = { visits: 0 };
    assert.throws(() => I.walkPages(pagesRoot(doc), () => true, w), treeBound, name);
    assert.equal(w.visits, I.MAX_PAGE_TREE_NODES + 1, `${name}: nodes entered`);
  }
});

test("page tree: every walker shares the bound (page list, n-th page, first page)", { timeout: 300_000 }, async () => {
  assert.throws(() => I.defaultStampPage(selfKid, ""), treeBound);
  assert.throws(() => I.suggestVisible(selfKid, "", 1, 1000, 1000, 10000, 5000, false), treeBound);
  assert.throws(() => I.nthPage(pagesRoot(selfKid), 1), treeBound);
  await assert.rejects(I.prepareSignature(selfKid, NOW, "A B", ""), treeBound);
  await assert.rejects(I.prepareSignature(selfKid, NOW, "A B", "", VIS), treeBound);
  await assert.rejects(
    pades.suggestPlacement(selfKid, { page: 0, x: 10, y: 10, width: 220, height: 64 }),
    (e: unknown) => e instanceof pades.PadesError && e.code === "PDF_INVALID",
  );
});

test("page tree: trees within the bound give what the unbounded walk gave", { timeout: 300_000 }, () => {
  const page = `<< /Type /Page /Parent 2 0 R ${LETTER} >>`;
  // The same /Page listed twice is two pages (counted twice, not deduplicated).
  assert.equal(I.pageCount(pageTree(["<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", page])), 2);
  // A cycle that does not branch stops at depth 32: the page is counted once per depth 1…32.
  assert.equal(I.pageCount(pageTree(["<< /Type /Pages /Kids [3 0 R 2 0 R] /Count 2 >>", page])), 32);
  // 2^17 listings of one page: the walk stops at the page limit (65 537) inside the bound.
  assert.equal(I.pageCount(chainPDF(17, page)), (1 << 16) + 1);
  // /Kids given as an indirect reference to an array.
  assert.equal(I.pageCount(pageTree(["<< /Type /Pages /Kids 4 0 R /Count 1 >>", page, "[3 0 R]"])), 1);
});

test("page tree: exactly 2 162 722 nodes pass, one more fails", { timeout: 300_000 }, () => {
  // Root → 33 × node 3 → 65 536 × empty node 4: 1 + 33 + 33 × 65 536 = MAX_PAGE_TREE_NODES.
  const mid = `<< /Type /Pages /Kids [${refs(4, 1 << 16)}] >>`;
  const empty = "<< /Type /Pages /Kids [] >>";
  const exact = pageTree([`<< /Type /Pages /Kids [${refs(3, 33)}] >>`, mid, empty]);
  const w = { visits: 0 };
  I.walkPages(pagesRoot(exact), () => true, w);
  assert.equal(w.visits, I.MAX_PAGE_TREE_NODES);
  assert.equal(I.pageCount(exact), 0);
  assert.throws(() => I.pageCount(pageTree([`<< /Type /Pages /Kids [${refs(3, 33)} 4 0 R] >>`, mid, empty])), treeBound);
});

test("verify-page scan: at most 131 072 /Annots entries per operation", { timeout: 300_000 }, () => {
  const uri = "https://ca.eidmongolia.mn/verify/8c9d0e1f-2a3b-4c4d-8e5f-6a7b8c9d0e1f";
  const doc = (firstAnnots: number): Uint8Array => {
    // 2 Pages, 3 page 1, 4…16 pages 2…14, 17 = 10 000 entries, 18 = page 1's entries, 19 text, 20 link.
    const objs = ["<< /Type /Pages /Kids [" + Array.from({ length: 14 }, (_, i) => `${3 + i} 0 R`).join(" ") + "] /Count 14 >>"];
    objs.push(`<< /Type /Page /Parent 2 0 R ${LETTER} /Annots 18 0 R >>`);
    for (let i = 4; i <= 16; i++) objs.push(`<< /Type /Page /Parent 2 0 R ${LETTER} /Annots 17 0 R >>`);
    objs.push(`[${refs(19, I.MAX_VERIFY_ANNOTS - 1)} 20 0 R]`);
    objs.push(`[${refs(19, firstAnnots - 1)} 20 0 R]`);
    objs.push("<< /Type /Annot /Subtype /Text >>");
    objs.push(`<< /Type /Annot /Subtype /Link /A << /S /URI /URI (${uri}) >> >>`);
    return pageTree(objs);
  };
  const first = I.MAX_VERIFY_SCAN_ANNOTS - 13 * I.MAX_VERIFY_ANNOTS;
  assert.deepEqual(I.defaultStampPage(doc(first), uri), { page: 14, n: 14 });
  assert.throws(
    () => I.defaultStampPage(doc(first + 1), uri),
    (e: unknown) => e instanceof I.PdfError && !(e instanceof I.AppearanceError) && /annotations/.test(e.message),
  );
});

test("page tree: a direct (inline) /Page or /Pages kid is PDF_INVALID in every walker; other direct kids are skipped", async () => {
  const cases: [string, Uint8Array][] = [
    ["inline /Pages kid", pageTree(["<< /Type /Pages /Kids [<< /Type /Pages /Kids [3 0 R] >>] /Count 1 >>", `<< /Type /Page /Parent 2 0 R ${LETTER} >>`])],
    ["inline /Page kid", pageTree([`<< /Type /Pages /Kids [<< /Type /Page ${LETTER} >> 3 0 R] /Count 2 >>`, `<< /Type /Page /Parent 2 0 R ${LETTER} >>`])],
  ];
  for (const [name, doc] of cases) {
    assert.throws(() => I.pageCount(doc), inline, `${name}: pageCount`);
    assert.throws(() => I.defaultStampPage(doc, ""), inline, `${name}: defaultStampPage`);
    assert.throws(() => I.suggestVisible(doc, "", 1, 1000, 1000, 10000, 5000, false), inline, `${name}: suggestVisible`);
    assert.throws(() => I.nthPage(pagesRoot(doc), 1), inline, `${name}: nthPage`);
    await assert.rejects(I.prepareSignature(doc, NOW, "A B", ""), inline, `${name}: prepareSignature`);
    await assert.rejects(I.prepareSignature(doc, NOW, "A B", "", VIS), inline, `${name}: prepareSignature visible`);
  }
  const other = pageTree(["<< /Type /Pages /Kids [null 7 << /Foo 1 >> 3 0 R] /Count 1 >>", `<< /Type /Page /Parent 2 0 R ${LETTER} >>`]);
  assert.equal(I.pageCount(other), 1);
  // The root itself may be a direct dictionary walk-wise (it is never a /Kids element).
  assert.equal(I.pageCount(fxPDF([`<< /Type /Catalog /Pages << /Type /Pages /Kids [2 0 R] /Count 1 >> >>`, `<< /Type /Page ${LETTER} >>`])), 1);
});

/**
 * Go objStmIDsPDF: obj 1 Catalog, obj 4 an unfiltered ObjStm (/N n, data = header + bodies, /First = header length),
 * obj 2 the xref stream (objects 0…5); members maps an object number (3 or 5) to its index in ObjStm 4.
 */
function objStmIdsPdf(n: number, header: string, members: Record<number, number>): Uint8Array {
  const parts: Buffer[] = [Buffer.from("%PDF-1.5\n%" + "x".repeat(300) + "\n", "latin1")];
  const len = () => parts.reduce((a, b) => a + b.length, 0);
  const off1 = len();
  parts.push(Buffer.from("1 0 obj\n<< /Type /Catalog >>\nendobj\n", "latin1"));
  const off4 = len();
  const data = header + "<<>> <<>>";
  parts.push(Buffer.from(`4 0 obj\n<< /Type /ObjStm /N ${n} /First ${header.length} /Length ${data.length} >>\nstream\n${data}\nendstream\nendobj\n`, "latin1"));
  const off2 = len();
  const row = (t: number, f2: number, f3: number) => [t, (f2 >> 8) & 0xff, f2 & 0xff, f3];
  const rows = [row(0, 0, 0xff), row(1, off1, 0), row(1, off2, 0), row(0, 0, 0), row(1, off4, 0), row(0, 0, 0)];
  for (const [num, idx] of Object.entries(members)) rows[Number(num)] = row(2, 4, idx);
  parts.push(Buffer.from(`2 0 obj\n<< /Type /XRef /Size 6 /W [1 2 1] /Index [0 6] /Root 1 0 R /Length 24 >>\nstream\n`, "latin1"), Buffer.from(rows.flat()));
  parts.push(Buffer.from(`\nendstream\nendobj\nstartxref\n${off2}\n%%EOF\n`, "latin1"));
  return new Uint8Array(Buffer.concat(parts));
}

test("object-stream header ids: the first-id-match reader and the index readers must agree (Go TestCheckStructureObjStmIDs)", async () => {
  const both = { 3: 0, 5: 1 };
  const cases: [string, number, string, Record<number, number>, boolean][] = [
    ["consistent", 2, "3 0 5 5 ", both, false],
    ["non-integer id (reads as 0) not referenced", 2, "[ 0 5 5 ", { 5: 1 }, false],
    ["string, hex string and name tokens read as 0", 3, "(a) <0A> /N 0 5 5 ", { 5: 2 }, false],
    ["malformed hex string ends the header", 2, "<0G> 0 5 5 ", { 5: 1 }, true],
    ["/N 1: only the first pair is read", 1, "3 0 3 5 ", { 3: 0 }, false],
    ["duplicate id", 2, "3 0 3 5 ", { 3: 1 }, true],
    ["duplicate id after the member", 3, "3 0 5 5 3 0 ", both, true],
    ["id disagrees with the xref index", 2, "5 0 3 5 ", both, true],
    ["id 2^32 + 3 (uint32 → 3)", 2, "4294967299 0 5 5 ", both, true],
    ["id ≥ 2^21", 2, "2097152 0 5 5 ", { 5: 1 }, true],
    ["negative id", 2, "-3 0 5 5 ", { 5: 1 }, true],
    ["id beyond int64", 2, "99999999999999999999 0 5 5 ", { 5: 1 }, true],
    ["xref index beyond the header", 1, "3 0 5 5 ", both, true],
    ["xref index beyond /N", 1, "3 0 ", { 3: 0, 5: 1 }, true],
    ["pair ended by a token the library rejects", 2, "3 0 5 ) ", both, true],
  ];
  for (const [name, n, header, members, bad] of cases) {
    const doc = objStmIdsPdf(n, header, members);
    if (bad) assert.throws(() => I.checkStructure(doc), (e: unknown) => e instanceof I.StructureError, name);
    else assert.doesNotThrow(() => I.checkStructure(doc), name);
  }
  // Public API: the check runs before any read (PDF_INVALID).
  await assert.rejects(
    pades.suggestPlacement(objStmIdsPdf(2, "5 0 3 5 ", both), { page: 0, x: 10, y: 10, width: 220, height: 64 }),
    (e: unknown) => e instanceof pades.PadesError && e.code === "PDF_INVALID",
  );
});

/** Two xref streams: the older (6) registers object 5 = (old); the newer (7, /Prev → 6) has one row (type, f2) for 5. */
function xrefStreamsDoc(type: number, f2: number): Uint8Array {
  const row = (t: number, o: number, g: number) => [t, (o >> 8) & 0xff, o & 0xff, g];
  let s = "%PDF-1.5\n";
  const o1 = s.length;
  s += "1 0 obj\n<< /Type /Catalog >>\nendobj\n";
  const o5 = s.length;
  s += "5 0 obj\n(old)\nendobj\n";
  const oA = s.length;
  const rowsA = [row(0, 0, 255), row(1, o1, 0), row(0, 0, 0), row(0, 0, 0), row(0, 0, 0), row(1, o5, 0), row(1, oA, 0)];
  s += `6 0 obj\n<< /Type /XRef /Size 7 /W [1 2 1] /Index [0 7] /Root 1 0 R /Length ${rowsA.length * 4} >>\nstream\n`;
  s += String.fromCharCode(...rowsA.flat()) + "\nendstream\nendobj\n";
  const oB = s.length;
  s += `7 0 obj\n<< /Type /XRef /Size 8 /W [1 2 1] /Index [5 1 7 1] /Root 1 0 R /Prev ${oA} /Length 8 >>\nstream\n`;
  s += String.fromCharCode(...row(type, f2, 0), ...row(1, oB, 0)) + `\nendstream\nendobj\nstartxref\n${oB}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(s, "latin1"));
}

// Уншигчийн xref = validator-ийн openView (ca-eidmongolia-mn docs/specs/hybrid-xref.md): шинэ free мөр (xref stream ба classic
// хүснэгт хоёулаа) хуучин объектыг нууна; xref stream-ийн үл мэдэх мөрийн төрөл → татгалзана (өмнө нь digitorus хуучин мөрийг үлдээдэг байв).
test("xref: a newer free entry (xref stream or classic table) hides the older one; an unknown row type is rejected", () => {
  const object5 = (doc: Uint8Array): V => new I.Reader(doc).resolve(I.NO_PTR, new I.PRef(5, 0));
  assert.ok(object5(xrefStreamsDoc(0, 0)).isNull(), "type 0 (free)");
  assert.ok(object5(xrefStreamsDoc(1, 0)).isNull(), "type 1 at offset 0");
  assert.throws(() => new I.Reader(xrefStreamsDoc(3, 0)), (e: unknown) => e instanceof I.PdfError, "unknown type");
  let s = "%PDF-1.4\n";
  const o1 = s.length;
  s += "1 0 obj\n<< /Type /Catalog >>\nendobj\n";
  const o2 = s.length;
  s += "2 0 obj\n(old)\nendobj\n";
  const xa = s.length;
  s += `xref\n0 3\n0000000000 65535 f \n${String(o1).padStart(10, "0")} 00000 n \n${String(o2).padStart(10, "0")} 00000 n \n`;
  s += "trailer\n<< /Size 3 /Root 1 0 R >>\n";
  const xb = s.length;
  s += `xref\n2 1\n0000000000 00001 f \ntrailer\n<< /Size 3 /Root 1 0 R /Prev ${xa} >>\nstartxref\n${xb}\n%%EOF\n`;
  const v = new I.Reader(new Uint8Array(Buffer.from(s, "latin1"))).resolve(I.NO_PTR, new I.PRef(2, 0));
  assert.ok(v.isNull(), "classic free hides the older object");
});

test("occupancy: a stream listed many times in /Contents is inflated once per scan", { timeout: 120_000 }, () => {
  // zlib: 200 000 empty stored blocks + a final empty one, adler32(empty) = 1 — 1 MB of input, 0 bytes of output.
  const blocks = 200_000;
  const z = Buffer.alloc(2 + 5 * (blocks + 1) + 4);
  z[0] = 0x78;
  z[1] = 0x01;
  for (let i = 0; i <= blocks; i++) z.set([i === blocks ? 1 : 0, 0, 0, 0xff, 0xff], 2 + 5 * i);
  z.writeUInt32BE(1, 2 + 5 * (blocks + 1));
  const head = "%PDF-1.4\n";
  const objs = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    `<< /Type /Page /Parent 2 0 R ${LETTER} /Contents [${refs(4, 100_000)}] >>`,
  ];
  let s = head;
  const offs: number[] = [];
  for (const [i, o] of objs.entries()) {
    offs.push(s.length);
    s += `${i + 1} 0 obj\n${o}\nendobj\n`;
  }
  offs.push(s.length);
  s += `4 0 obj\n<< /Filter /FlateDecode /Length ${z.length} >>\nstream\n` + z.toString("latin1") + "\nendstream\nendobj\n";
  const x = s.length;
  s += "xref\n0 5\n0000000000 65535 f \n" + offs.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("");
  s += `trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;
  const doc = new Uint8Array(Buffer.from(s, "latin1"));
  const page = I.nthPage(pagesRoot(doc), 1)!;
  // Without the cache: 100 000 × 1 MB of inflate input (≈ 100 GB) — the test would time out.
  assert.deepEqual(I.occupancy(page, [0, 0, 61200, 79200]), []);
});
