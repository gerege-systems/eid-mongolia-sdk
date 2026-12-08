// Hybrid-reference PDF (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4) ба xref-ийн R1–R8 — ca-eidmongolia-mn
// docs/specs/hybrid-xref.md, CA server/internal/validate/hybrid_xref_test.go-ийн порт. Fixture-ууд
// test/fixtures/pades/hybrid-xref/ — CA server/internal/validate/testdata/hybrid-xref/-ээс байт-ижлээр хуулсан; хүлээгдэх
// дүн README.md-д. Signer-ийн уншигч (src/pades/pdf/reader.ts — prepare/precheck/extract) xref-ээ validator-ийн openView-оос
// авдаг: validator татгалзсаныг нээхгүй, нээсэн баримтад ижил объект харна.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { X509Certificate } from "node:crypto";
import { build } from "esbuild";

import * as pades from "../dist/pades.js";

const F = new URL("./fixtures/pades/hybrid-xref/", import.meta.url);
const fixture = (name: string) => new Uint8Array(readFileSync(new URL(name, F)));
const root = fileURLToPath(new URL("..", import.meta.url));

// src-ийн дотоод модулиудыг нэг ESM болгон багцлана (NodeNext .js импорт).
const out = join(mkdtempSync(join(tmpdir(), "eid-hybrid-")), "internal.mjs");
const r = await build({
  stdin: {
    contents: [
      `export { openView, newPDFBudget, errPDFSyntax, PRef, PName, isDict, isArr, isInt, inUse, ENT_COMP } from "./src/pades/validate/pdfobj.ts";`,
      `export { Revisions } from "./src/pades/validate/revisions.ts";`,
      `export { extract, ExtractError } from "./src/pades/validate/extract.ts";`,
      `export { Reader, PdfError, NO_PTR, PRef as RPRef } from "./src/pades/pdf/reader.ts";`,
      `export { prepareSignature } from "./src/pades/pdf/signature.ts";`,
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
writeFileSync(out, r.outputFiles[0]!.contents);
type PdfObj = typeof import("../src/pades/validate/pdfobj.ts");
type Rev = typeof import("../src/pades/validate/revisions.ts");
type Ext = typeof import("../src/pades/validate/extract.ts");
type Rdr = typeof import("../src/pades/pdf/reader.ts");
type Sig = typeof import("../src/pades/pdf/signature.ts");
const m = (await import(pathToFileURL(out).href)) as Pick<
  PdfObj,
  "openView" | "newPDFBudget" | "errPDFSyntax" | "PRef" | "PName" | "isDict" | "isArr" | "isInt" | "inUse" | "ENT_COMP"
> &
  Pick<Rev, "Revisions"> &
  Pick<Ext, "extract" | "ExtractError"> &
  Pick<Rdr, "Reader" | "PdfError" | "NO_PTR"> & { RPRef: Rdr["PRef"] } &
  Pick<Sig, "prepareSignature">;

const HYBRID_BASE_END = 1256; // 01-hybrid-base.pdf-ийн урт = 02-ийн гарын үсгийн revision-ий суурь
const HYBRID_SIGNED_END = 2140; // 02-hybrid-signed-mobile.pdf-ийн урт = ByteRange-ийн төгсгөл
const HYBRID_BASE_STARTXREF = 1081; // 01-ийн startxref = гарын үсгийн хэсгийн /Prev
const NOTHING = { signaturesOnly: false, signatures: 0, visible: false };

// README.md: validator-ийн дүн.
const OPENS = ["01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf", "07-hybrid-later-modifies.pdf", "24-plain-valid.pdf", "28-hybrid-objstm-gen1.pdf"];
const REJECTS = [
  "03-hybrid-conflict.pdf",
  "05-hybrid-xrefstm-out-of-range.pdf",
  "06-hybrid-xrefstm-not-xref.pdf",
  "08-hybrid-later-xrefstm-into-signed.pdf",
  "09-hybrid-stream-free-hides-older.pdf",
  "10-hybrid-stm-beyond-size.pdf",
  "11-hybrid-stm-prev.pdf",
  "12-hybrid-stm-root.pdf",
  "13-hybrid-xrefstm-alias.pdf",
  "14-hybrid-stm-container-beyond-size.pdf",
  "15-hybrid-stm-gen-overflow.pdf",
  "16-hybrid-stm-duplicate-row.pdf",
  "17-hybrid-table-duplicate-row.pdf",
  "18-plain-inuse-beyond-size.pdf",
  "19-hybrid-same-section-free.pdf",
  "20-hybrid-stm-size-above-trailer.pdf",
  "21-plain-encrypt-older-section.pdf",
  "22-plain-startxref-outside-1024.pdf",
  "23-plain-junk-after-eof.pdf",
  "25-plain-obj0-in-use.pdf",
  "26-hybrid-stm-obj0-type1.pdf",
  "27-plain-subsection-1-free.pdf",
  "29-hybrid-stm-indirect-length.pdf",
  "30-plain-size-real.pdf",
  "31-hybrid-stm-predictor-colors2-bpc16.pdf",
];
// Объект 5 = ObjStm 6 доторх Helvetica (Word хэлбэр); 24 — hybrid биш хяналт, 28 — ObjStm 6-ийн үе 1 (5-ыг уншихгүй).
const HELVETICA = ["01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf", "07-hybrid-later-modifies.pdf"];

test("hybrid-xref: README-ийн бүх fixture тестлэгдсэн", () => {
  const names = readFileSync(new URL("README.md", F), "latin1").match(/`\d\d-[\w-]+\.pdf`/g)!.map((s) => s.slice(1, -1));
  assert.deepEqual([...new Set(names)].sort(), [...OPENS, ...REJECTS].sort());
});

/** Go knownSignatures: ашиглагдаж буй объектуудаас /Contents + /ByteRange-тэй (/Type байхгүй эсвэл /Sig) толь. */
function knownSignatures(doc: Uint8Array): Map<number, number[]> {
  const known = new Map<number, number[]>();
  let v;
  try {
    v = m.openView(doc, m.newPDFBudget());
  } catch {
    return known;
  }
  for (const [num, e] of v.xref) {
    if (!m.inUse(e)) continue;
    let o;
    try {
      o = v.get(num);
    } catch {
      continue;
    }
    if (!m.isDict(o)) continue;
    const br = o.get("ByteRange");
    const t = o.get("Type");
    if (!o.has("Contents") || !m.isArr(br) || (t !== undefined && !(t instanceof m.PName && t.v === "Sig"))) continue;
    known.set(
      num,
      br.map((x) => (m.isInt(x) ? Number(x) : 0)),
    );
  }
  return known;
}

/** Go testRevisions(doc): өргөн (broad) ба prod (own) профайлын дүн; own өргөнөөс илүү зөвшөөрөхгүйг давхар батална. */
async function later(doc: Uint8Array, end: number) {
  const known = knownSignatures(doc);
  const broad = await new m.Revisions(doc, known, "broad").later(end);
  const own = await new m.Revisions(doc, known, "own").later(end);
  if (own.signaturesOnly) {
    assert.ok(broad.signaturesOnly && own.signatures === broad.signatures && !own.visible, `own ${JSON.stringify(own)} зөвшөөрсөн боловч broad ${JSON.stringify(broad)}`);
  }
  return { broad, own };
}

const isSyntax = (e: Error) => e.message === m.errPDFSyntax().message;

// ── Validator (openView / revisions) ──

for (const name of OPENS) {
  test(`hybrid-xref validator: ${name} нээгдэнэ`, () => {
    const v = m.openView(fixture(name), m.newPDFBudget());
    if (HELVETICA.includes(name)) {
      // 5 нь зөвхөн /XRefStm-д (ObjStm 6 дотор): хуучин хүснэгтийн free мөрийг шинэ hybrid хэсгийн stream-ийнх орлоно.
      const e = v.xref.get(5);
      assert.ok(e && e.kind === m.ENT_COMP && e.off === 6, `5-ын мөр: ${JSON.stringify(e)}`);
      const o = v.deref(new m.PRef(5, 0));
      assert.ok(m.isDict(o));
      const bf = o.get("BaseFont");
      assert.ok(bf instanceof m.PName && bf.v === "Helvetica", "5: BaseFont");
    }
    // 28: ObjStm 6 нь үе 1 — 5-ыг уншихгүй (R8).
    if (name === "28-hybrid-objstm-gen1.pdf") assert.throws(() => v.deref(new m.PRef(5, 0)), isSyntax);
  });
}

for (const name of REJECTS) {
  test(`hybrid-xref validator: ${name} errPDFSyntax-аар татгалзана`, () => {
    assert.throws(() => m.openView(fixture(name), m.newPDFBudget()), isSyntax);
  });
}

// Mobile signer (PadesSignature.prepare + PdfIncremental.finish) Word хэлбэрийн суурин дээр: classic хүснэгт + /Prev.
test("hybrid-xref validator: 02 mobile гарын үсэг — broad ба own профайлд зөвхөн 1 гарын үсэг", async () => {
  const doc = fixture("02-hybrid-signed-mobile.pdf");
  assert.equal(doc.length, HYBRID_SIGNED_END, "fixture-ийн урт өөрчлөгдсөн: README ба тогтмолыг шинэчил");
  assert.equal(fixture("01-hybrid-base.pdf").length, HYBRID_BASE_END, "fixture-ийн урт өөрчлөгдсөн: README ба тогтмолыг шинэчил");
  assert.deepEqual(knownSignatures(doc).get(10), [0, 1399, 1465, 675]);
  const { broad, own } = await later(doc, HYBRID_BASE_END);
  assert.ok(broad.signaturesOnly && broad.signatures === 1, `broad ${JSON.stringify(broad)}`);
  assert.ok(own.signaturesOnly && own.signatures === 1, `own ${JSON.stringify(own)}`);
});

// Гарын үсгийн дараах hybrid хэсэг аль ч профайлд өөрчлөлт (R5): 07 — зөвхөн stream-ээр 4-ийг солино, 08 — /XRefStm мужийн
// доторх хуучин stream руу.
for (const name of ["07-hybrid-later-modifies.pdf", "08-hybrid-later-xrefstm-into-signed.pdf"]) {
  test(`hybrid-xref validator: ${name} — ${HYBRID_SIGNED_END}-оос хойш өөрчлөлт (бүх профайл)`, async () => {
    const { broad, own } = await later(fixture(name), HYBRID_SIGNED_END);
    assert.deepEqual(broad, NOTHING);
    assert.deepEqual(own, NOTHING);
  });
}

// ── Signer-ийн уншигч (digitorus порт; xref = validator openView) ──

const G = new URL("./fixtures/pades/golden/", import.meta.url);
const pem = (n: string) => new Uint8Array(new X509Certificate(readFileSync(new URL(`pki/${n}.pem`, G))).raw);
const latin1 = (b: Uint8Array) => Buffer.from(b).toString("latin1");
const prepareOpts = () => ({ signerCert: pem("citizen"), chain: ["04", "03", "02"].map(pem), signingTime: new Date("2026-10-14T12:00:00+08:00") });

for (const name of OPENS) {
  test(`hybrid-xref reader: ${name} нээгдэнэ`, () => {
    const rdr = new m.Reader(fixture(name));
    if (HELVETICA.includes(name)) {
      const x = rdr.xref[5];
      assert.ok(x && x.inStream && x.stream.id === 6, `5-ын мөр: ${JSON.stringify(x)}`);
      assert.equal(rdr.resolve(m.NO_PTR, new m.RPRef(5, 0)).key("BaseFont").name(), "Helvetica");
    }
    if (name === "28-hybrid-objstm-gen1.pdf") assert.throws(() => rdr.resolve(m.NO_PTR, new m.RPRef(5, 0)));
  });
}

for (const name of REJECTS) {
  test(`hybrid-xref reader: ${name} уншихаас татгалзана, prepare зурахгүй`, async () => {
    assert.throws(() => new m.Reader(fixture(name)), (e: Error) => e instanceof m.PdfError);
    const want = name === "21-plain-encrypt-older-section.pdf" ? "PDF_ENCRYPTED" : "PDF_INVALID";
    await assert.rejects(pades.prepare(fixture(name), prepareOpts()), (e: Error) => e instanceof pades.PadesError && e.code === want);
  });
}

test("hybrid-xref prepare: 28 (ObjStm-ийн үе 1) зурахгүй", async () => {
  await assert.rejects(pades.prepare(fixture("28-hybrid-objstm-gen1.pdf"), prepareOpts()), (e: Error) => e instanceof pades.PadesError && e.code === "PDF_INVALID");
});

for (const name of ["01-hybrid-base.pdf", "24-plain-valid.pdf"]) {
  test(`hybrid-xref prepare: ${name} (public API) бэлтгэгдэнэ`, async () => {
    const p = await pades.prepare(fixture(name), prepareOpts());
    assert.equal(p.dtbs.length, 32);
  });
}

/** "trailer …>>" мөр (сүүлийн хэсгийн). */
const lastTrailer = (s: string) => s.slice(s.lastIndexOf("\ntrailer\n"), s.lastIndexOf("\nstartxref\n"));

test("hybrid-xref signer: 01-д гарын үсэг — classic хүснэгт + /Prev (02-ийн хэлбэр), validator (broad, own) зөвшөөрнө", async () => {
  const base = fixture("01-hybrid-base.pdf");
  const prep = await m.prepareSignature(base, new Date("2026-10-14T12:00:00+08:00"), "A B", "");
  const doc = prep.pdf;
  assert.deepEqual(doc.subarray(0, HYBRID_BASE_END), base);
  const tail = latin1(doc.subarray(HYBRID_BASE_END));
  assert.ok(!tail.includes("XRefStm"), "/XRefStm дамжуулахгүй");
  for (const o of ["\n10 0 obj\n", "\n11 0 obj\n", "\n3 0 obj\n", "\n12 0 obj\n", "\nxref\n"]) assert.ok(tail.includes(o), JSON.stringify(o));
  // 02-ийн trailer-тэй яг ижил: шинэ дугаар (10–12) stream-ийн объекттой давхцахгүй, /Prev = hybrid хэсэг, /Info /ID дамжина.
  const mobile = lastTrailer(latin1(fixture("02-hybrid-signed-mobile.pdf")));
  assert.ok(mobile.includes(`/Prev ${HYBRID_BASE_STARTXREF} >>`), mobile);
  assert.equal(lastTrailer(tail), mobile);
  assert.deepEqual(knownSignatures(doc).get(10), prep.byteRange);
  const { broad, own } = await later(doc, HYBRID_BASE_END);
  assert.ok(broad.signaturesOnly && broad.signatures === 1, `broad ${JSON.stringify(broad)}`);
  assert.ok(own.signaturesOnly && own.signatures === 1, `own ${JSON.stringify(own)}`);
  // Signer-ийн уншигч гаралтаа дахин уншина (дараагийн гарын үсэг).
  assert.equal(new m.Reader(doc).resolve(m.NO_PTR, new m.RPRef(5, 0)).key("BaseFont").name(), "Helvetica");
});

// ── Extract (validatePdf-ийн гарын үсэг олборлолт; ижил уншигч) ──

test("hybrid-xref extract: 02-ийн гарын үсгийг олно, дараах өөрчлөлтгүй", async () => {
  const ex = await m.extract(fixture("02-hybrid-signed-mobile.pdf"), "broad");
  assert.equal(ex.sigs.length, 1);
  assert.equal(ex.sigs[0]!.objNum, 10);
  assert.deepEqual(ex.sigs[0]!.byteRange, [0, 1399, 1465, 675]);
  assert.equal(ex.sigs[0]!.signedEnd, HYBRID_SIGNED_END);
});

test("hybrid-xref extract: 07-ийн гарын үсэг — дараа нь hybrid хэсгээр өөрчлөгдсөн", async () => {
  for (const profile of ["broad", "own"] as const) {
    const ex = await m.extract(fixture("07-hybrid-later-modifies.pdf"), profile);
    assert.equal(ex.sigs.length, 1);
    assert.equal(ex.sigs[0]!.objNum, 10);
    assert.equal(ex.sigs[0]!.laterSignaturesOnly, false, profile);
  }
});

for (const name of ["01-hybrid-base.pdf", "04-hybrid-same-entry.pdf", "24-plain-valid.pdf"]) {
  test(`hybrid-xref extract: ${name} нээгдэнэ (гарын үсэггүй)`, async () => {
    await assert.rejects(m.extract(fixture(name)), (e: Error) => e instanceof m.ExtractError && e.code === "no_signature");
  });
}

for (const name of [...REJECTS, "28-hybrid-objstm-gen1.pdf"]) {
  test(`hybrid-xref extract: ${name} уншихаас татгалзана`, async () => {
    const want = name === "21-plain-encrypt-older-section.pdf" ? ["encrypted"] : ["not_pdf", "structure"];
    await assert.rejects(m.extract(fixture(name)), (e: Error) => e instanceof m.ExtractError && want.includes(e.code));
  });
}
