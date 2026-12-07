// Hybrid-reference PDF (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4) — ca-eidmongolia-mn docs/specs/hybrid-xref.md,
// CA server/internal/validate/hybrid_xref_test.go-ийн порт. Fixture-ууд test/fixtures/pades/hybrid-xref/ — CA
// server/internal/validate/testdata/hybrid-xref/-ээс байт-ижлээр хуулсан; хүлээгдэх дүн README.md-д.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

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
const m = (await import(pathToFileURL(out).href)) as Pick<
  PdfObj,
  "openView" | "newPDFBudget" | "errPDFSyntax" | "PRef" | "PName" | "isDict" | "isArr" | "isInt" | "inUse" | "ENT_COMP"
> &
  Pick<Rev, "Revisions">;

const HYBRID_BASE_END = 805; // 01-hybrid-base.pdf-ийн урт = 02-ийн гарын үсгийн revision-ий суурь
const HYBRID_SIGNED_END = 1537; // 02-hybrid-signed-mobile.pdf-ийн урт = ByteRange-ийн төгсгөл
const NOTHING = { signaturesOnly: false, signatures: 0, visible: false };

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

/** Go testRevisions(doc).later(end): өргөн жагсаалтын дүн; own профайл өргөнөөс илүү зөвшөөрөхгүйг давхар батална. */
async function later(doc: Uint8Array, end: number) {
  const known = knownSignatures(doc);
  const got = await new m.Revisions(doc, known, "broad").later(end);
  const own = await new m.Revisions(doc, known, "own").later(end);
  if (own.signaturesOnly) {
    assert.ok(got.signaturesOnly && own.signatures === got.signatures && !own.visible, `own ${JSON.stringify(own)} зөвшөөрсөн боловч broad ${JSON.stringify(got)}`);
  }
  return got;
}

for (const name of ["01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf"]) {
  test(`hybrid-xref: ${name} нээгдэнэ, 5 = ObjStm 6 доторх Helvetica`, () => {
    const v = m.openView(fixture(name), m.newPDFBudget());
    // 5 нь зөвхөн /XRefStm-д (ObjStm 6 дотор): хүснэгтийн free мөрийг stream-ийнх орлоно.
    const e = v.xref.get(5);
    assert.ok(e && e.kind === m.ENT_COMP && e.off === 6, `5-ын мөр: ${JSON.stringify(e)}`);
    const o = v.deref(new m.PRef(5, 0));
    assert.ok(m.isDict(o));
    const bf = o.get("BaseFont");
    assert.ok(bf instanceof m.PName && bf.v === "Helvetica", "5: BaseFont");
  });
}

for (const name of [
  "03-hybrid-conflict.pdf",
  "05-hybrid-xrefstm-out-of-range.pdf",
  "06-hybrid-xrefstm-not-xref.pdf",
  "09-hybrid-stream-free-hides-older.pdf",
]) {
  test(`hybrid-xref: ${name} errPDFSyntax-аар татгалзана`, () => {
    assert.throws(() => m.openView(fixture(name), m.newPDFBudget()), (e: Error) => e.message === m.errPDFSyntax().message);
  });
}

// Mobile signer (PdfIncremental.finish) hybrid суурин дээр classic хүснэгт + /Prev бичнэ, /XRefStm-ийг дамжуулахгүй.
test("hybrid-xref: 02 mobile гарын үсэг — суурийн дараа зөвхөн 1 гарын үсэг", async () => {
  const doc = fixture("02-hybrid-signed-mobile.pdf");
  assert.equal(doc.length, HYBRID_SIGNED_END, "fixture-ийн урт өөрчлөгдсөн: README ба тогтмолыг шинэчил");
  assert.equal(fixture("01-hybrid-base.pdf").length, HYBRID_BASE_END, "fixture-ийн урт өөрчлөгдсөн: README ба тогтмолыг шинэчил");
  assert.deepEqual(knownSignatures(doc).get(8), [0, 942, 1008, 529]);
  const got = await later(doc, HYBRID_BASE_END);
  assert.ok(got.signaturesOnly && got.signatures === 1, JSON.stringify(got));
});

for (const name of ["07-hybrid-later-modifies.pdf", "08-hybrid-later-xrefstm-into-signed.pdf"]) {
  test(`hybrid-xref: ${name} — 1537-оос хойш өөрчлөлт`, async () => {
    assert.deepEqual(await later(fixture(name), HYBRID_SIGNED_END), NOTHING);
  });
}
