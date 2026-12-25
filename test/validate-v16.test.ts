// validate corpus v16 (Go eid-mongolia-sdk-go v0.33.0): unit tests of the rules behind the 112-case corpus run in
// validate-golden.test.ts — CRL scope (RFC 5280 §6.3.3), delegated OCSP responders, TSA revocation reasons and merging,
// the DSS / stamp stream-header guard, predictor /Columns caps and the object-stream bounds. Inputs are the corpus PDFs
// (real signed CRLs / OCSP responses) and small hand-built PDFs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { deflateSync } from "node:zlib";
import { build } from "esbuild";

const F = new URL("./fixtures/pades/", import.meta.url);
const read = (p: string) => new Uint8Array(readFileSync(new URL(p, F)));
const pemDER = (p: string) => new Uint8Array(new X509Certificate(readFileSync(new URL(p, F))).raw);
const root = fileURLToPath(new URL("..", import.meta.url));

interface GoTime {
  sec?: number;
  nanos: number;
}
interface Cert {
  raw: Uint8Array;
  serial: Uint8Array;
}
interface Val {
  key(k: string): Val;
  index(i: number): Val;
  len(): number;
  kind(): string;
  streamData(): Uint8Array;
  rawString(): Uint8Array;
}
interface CertStatus {
  issued: boolean;
  revoked: boolean;
  revokedAt?: GoTime;
  reason?: number;
}
interface Internals {
  parseCRL(der: Uint8Array): unknown;
  crlScopeOf(crl: unknown, cert: Cert, issuer: Cert): Promise<"out" | "complete" | "partial">;
  crlRevokedIn(crl: unknown, cert: Cert, scope: string): { time: GoTime; reason: number } | undefined;
  benignTSARevocation(revokedAt: GoTime, reason: number, genTime: GoTime): boolean;
  ocspResponderOK(resp: unknown, issuer: Cert): Promise<boolean>;
  parseOCSPFrom(der: Uint8Array, serial: bigint, issuer: Cert): Promise<{ status: string; certificate?: Cert }>;
  addRevocation(s: CertStatus, at: GoTime, reason: number): void;
  extract(doc: Uint8Array): Promise<{ sigs: { leaf?: Uint8Array; dss?: { certs: Uint8Array[]; ocsps: Uint8Array[]; crls: Uint8Array[] } }[] }>;
  parseCertificate(der: Uint8Array): Cert;
  intValue(v: Uint8Array): bigint;
  Reader: new (b: Uint8Array) => { resolve(parent: unknown, x: unknown): Val; trailerValue(): Val; xref: unknown[] };
  PRef: new (id: number, gen: number) => unknown;
  NO_PTR: unknown;
  PdfError: new (m: string) => Error;
  StreamGuard: new (r: unknown) => { unsafe(v: Val): boolean };
  checkStructure(doc: Uint8Array): void;
  StructureError: new () => Error;
  appendDSS(signed: Uint8Array, d: { certs: Uint8Array[]; ocsps: Uint8Array[]; crls: Uint8Array[]; contents: Uint8Array }): Promise<Uint8Array>;
  docIdFromStamps(doc: Uint8Array, verified: Map<number, { end: number; seal: boolean }>): string;
  derEnum(v: Uint8Array, bits: 32 | 64): number;
  parseOCSP(der: Uint8Array, serial: bigint | undefined, issuer: undefined): Promise<{ status: string; revocationReason: number }>;
  OnlineStatus: new (f: unknown, fallback: unknown, now: GoTime) => { certStatus(c: Cert, i: Cert, at: GoTime): Promise<CertStatus> };
  DSSStatus: new (dss: unknown, now: GoTime) => { certStatus(c: Cert, i: Cert, at: GoTime): Promise<CertStatus> };
  Fetcher: new (fetchFn: unknown, upgrade: boolean) => unknown;
  seq(...c: Uint8Array[]): Uint8Array;
  tlv(tag: number, ...c: Uint8Array[]): Uint8Array;
  oid(s: string): Uint8Array;
  octet(b: Uint8Array): Uint8Array;
  intFromBig(v: bigint): Uint8Array;
  nullDer(): Uint8Array;
  parseOne(b: Uint8Array): unknown;
}

const r = await build({
  stdin: {
    contents: [
      `export { parseCRL, crlScopeOf, crlRevokedIn, benignTSARevocation, ocspResponderOK, derEnum } from "./src/pades/revocation.ts";`,
      `export { parseOCSPFrom, parseOCSP } from "./src/pades/ltv.ts";`,
      `export { addRevocation, OnlineStatus, DSSStatus } from "./src/pades/validate/evaluate.ts";`,
      `export { Fetcher } from "./src/pades/fetch.ts";`,
      `export { seq, tlv, oid, octet, intFromBig, nullDer, parseOne } from "./src/pades/asn1.ts";`,
      `export { extract } from "./src/pades/validate/extract.ts";`,
      `export { parseCertificate } from "./src/pades/x509.ts";`,
      `export { intValue } from "./src/pades/asn1.ts";`,
      `export { Reader, PRef, NO_PTR, PdfError } from "./src/pades/pdf/reader.ts";`,
      `export { StreamGuard } from "./src/pades/pdf/streamguard.ts";`,
      `export { checkStructure, StructureError } from "./src/pades/pdf/nesting.ts";`,
      `export { appendDSS } from "./src/pades/pdf/dss.ts";`,
      `export { docIdFromStamps } from "./src/pades/precheck.ts";`,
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
const out = join(mkdtempSync(join(tmpdir(), "eid-v16-")), "internal.mjs");
writeFileSync(out, r.outputFiles[0]!.contents);
const I = (await import(pathToFileURL(out).href)) as Internals;

const issuer04 = I.parseCertificate(pemDER("golden/pki/04.pem"));
const at = (iso: string): GoTime => {
  const ms = Date.parse(iso);
  return { sec: Math.floor(ms / 1000), nanos: (ms % 1000) * 1e6 };
};

/** The corpus case's signer certificate and DSS (the citizen is issued by 04). */
async function caseDSS(name: string): Promise<{ leaf: Cert; dss: { ocsps: Uint8Array[]; crls: Uint8Array[] } }> {
  const ex = await I.extract(read(`validate/input/${name}.pdf`));
  const s = ex.sigs[0]!;
  assert.ok(s.leaf && s.dss, `${name}: signer / DSS`);
  return { leaf: I.parseCertificate(s.leaf), dss: s.dss };
}

/** Scopes of every DSS CRL for (citizen, 04), "out" left out. */
async function citizenScopes(name: string): Promise<{ scopes: string[]; leaf: Cert; crls: unknown[] }> {
  const { leaf, dss } = await caseDSS(name);
  const scopes: string[] = [];
  const crls: unknown[] = [];
  for (const der of dss.crls) {
    const crl = I.parseCRL(der);
    if (!crl) continue;
    const sc = await I.crlScopeOf(crl, leaf, issuer04);
    if (sc !== "out") {
      scopes.push(sc);
      crls.push(crl);
    }
  }
  return { scopes: scopes.sort(), leaf, crls };
}

test("CRL scope (RFC 5280 §6.3.3): the corpus CRLs cover the citizen exactly as Go CRLScopeOf", async () => {
  const want: Record<string, string[]> = {
    "dss-crl-idp-user-certs": ["complete"],
    "dss-crl-noncritical-ext": ["complete"],
    "dss-crl-national-shape": ["complete"],
    "dss-crl-idp-ca-certs": [],
    "dss-crl-idp-other-dp": [],
    "dss-crl-idp-indirect": [],
    "dss-crl-unknown-critical": [],
    "dss-crl-idp-some-reasons": ["partial"],
    "dss-crl-delta": ["partial"],
    "dss-crl-delta-revoked": ["complete", "partial"],
  };
  for (const [name, scopes] of Object.entries(want)) {
    assert.deepEqual((await citizenScopes(name)).scopes, scopes, name);
  }
});

test("CRL scope: a partial (delta) CRL is revocation evidence with its reason, never removeFromCRL; a complete one lists", async () => {
  const { leaf, crls } = await citizenScopes("dss-crl-delta-revoked");
  let revoked = 0;
  for (const crl of crls) {
    for (const scope of ["complete", "partial"]) {
      const rv = I.crlRevokedIn(crl, leaf, scope);
      if (rv) {
        revoked++;
        assert.equal(rv.reason, 1, "keyCompromise");
      }
    }
    assert.equal(I.crlRevokedIn(crl, leaf, "out"), undefined);
  }
  assert.ok(revoked > 0, "the delta CRL lists the citizen");
});

test("delegated OCSP responder: issued by the issuer, OCSPSigning, nocheck, valid at producedAt (Go OCSPResponderOK)", async () => {
  const want: Record<string, boolean> = {
    "dss-ocsp-delegated": true,
    "dss-ocsp-delegated-nocheck": false,
    "dss-ocsp-delegated-no-eku": false,
    "dss-ocsp-delegated-expired": false,
    "dss-ocsp-delegated-other-ca": false,
  };
  for (const [name, ok] of Object.entries(want)) {
    const { leaf, dss } = await caseDSS(name);
    let accepted = 0;
    let delegated = 0;
    for (const der of dss.ocsps) {
      let resp: Awaited<ReturnType<Internals["parseOCSPFrom"]>>;
      try {
        resp = await I.parseOCSPFrom(der, I.intValue(leaf.serial), issuer04);
      } catch {
        continue; // another certificate's response, or (other-ca) not signed under 04
      }
      if (resp.certificate) delegated++;
      if (await I.ocspResponderOK(resp, issuer04)) accepted++;
    }
    assert.equal(accepted > 0, ok, name);
    if (name !== "dss-ocsp-delegated-other-ca") assert.ok(delegated > 0, `${name}: a delegated response is present`);
  }
});

test("TSA revocation: benign only strictly after genTime with reason 3, 4 or 5 (Go BenignTSARevocation)", () => {
  const gen = at("2026-10-14T04:00:01Z");
  const later = at("2026-10-14T04:00:03Z");
  for (const reason of [3, 4, 5]) {
    assert.equal(I.benignTSARevocation(later, reason, gen), true, `reason ${reason}`);
    assert.equal(I.benignTSARevocation(gen, reason, gen), false, `reason ${reason} at genTime`);
    assert.equal(I.benignTSARevocation(at("2026-10-14T04:00:00Z"), reason, gen), false, `reason ${reason} before genTime`);
  }
  for (const reason of [0, 1, 2, 6, 8, 9, 10]) assert.equal(I.benignTSARevocation(later, reason, gen), false, `reason ${reason}`);
  // Zero genTime (Go time.Time{}): only the reason decides (onlineStatus merges DSS evidence when the online one is benign).
  assert.equal(I.benignTSARevocation(later, 4, { nanos: 0 }), true);
  assert.equal(I.benignTSARevocation(later, 1, { nanos: 0 }), false);
});

test("AddRevocation: earliest time; a compromise-type reason from any source wins", () => {
  const t1 = at("2026-10-14T04:00:03Z");
  const t0 = at("2026-10-14T04:00:02Z");
  const merged = (a: [GoTime, number], b: [GoTime, number]): CertStatus => {
    const s: CertStatus = { issued: false, revoked: false };
    I.addRevocation(s, ...a);
    I.addRevocation(s, ...b);
    return s;
  };
  let s = merged([t1, 0], [t1, 5]);
  assert.deepEqual([s.issued, s.revoked, s.reason], [true, true, 0], "OCSP unspecified + CRL cessation");
  s = merged([t1, 5], [t1, 0]);
  assert.equal(s.reason, 0, "OCSP cessation + CRL without reasonCode");
  s = merged([t1, 4], [t0, 5]);
  assert.deepEqual([s.revokedAt, s.reason], [t0, 4], "both benign: earliest time, the first reason");
  s = merged([t1, 1], [t0, 3]);
  assert.deepEqual([s.revokedAt, s.reason], [t0, 1], "keyCompromise stays");
});

// ── hand-built PDFs ──

const latin1 = (s: string) => new Uint8Array(Buffer.from(s, "latin1"));

/** The reader finds %%EOF / startxref in the last 200 bytes (Go library): every hand-built document is at least that long. */
const PAD = "%" + "-".repeat(240) + "\n";

/** Objects 1… in order, classic xref (Go fxPDF). */
function fxPDF(objs: string[], extraXref = ""): Uint8Array {
  let out = "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n" + PAD;
  const offs: number[] = [];
  objs.forEach((o, i) => {
    offs.push(out.length);
    out += `${i + 1} 0 obj\n${o}\nendobj\n`;
  });
  const x = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (const o of offs) out += `${String(o).padStart(10, "0")} 00000 n \n`;
  out += extraXref;
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;
  return latin1(out);
}

/**
 * xref-stream PDF: 1 Catalog; 2 an uncompressed /Type /ObjStm holding object 3 (the integer 10); 4 a stream whose header
 * is `stream4`; 5 the xref stream (`xrefExtra` added to its dictionary). `objstmExtra` goes into object 2's dictionary.
 */
function objstmPDF(stream4: string, objstmExtra = "", xrefExtra = "", stm = { data: "3 0 10", first: "4" }): Uint8Array {
  let out = "%PDF-1.7\n" + PAD;
  const off: number[] = [];
  const obj = (n: number, body: string) => {
    off[n] = out.length;
    out += `${n} 0 obj\n${body}\nendobj\n`;
  };
  obj(1, "<< /Type /Catalog >>");
  const data = stm.data;
  obj(2, `<< /Type /ObjStm /N 1 /First ${stm.first} /Length ${data.length}${objstmExtra} >>\nstream\n${data}\nendstream`);
  obj(4, `${stream4}\nstream\n0123456789\nendstream`);
  off[5] = out.length;
  const row = (t: number, f2: number, f3: number) => String.fromCharCode(t, (f2 >>> 24) & 255, (f2 >>> 16) & 255, (f2 >>> 8) & 255, f2 & 255, (f3 >> 8) & 255, f3 & 255);
  const rows = row(0, 0, 65535) + row(1, off[1]!, 0) + row(1, off[2]!, 0) + row(2, 2, 0) + row(1, off[4]!, 0) + row(1, off[5]!, 0);
  out += `5 0 obj\n<< /Type /XRef /Size 6 /W [1 4 2] /Root 1 0 R /Length ${rows.length}${xrefExtra} >>\nstream\n${rows}\nendstream\nendobj\n`;
  out += `startxref\n${off[5]}\n%%EOF\n`;
  return latin1(out);
}

function streamOf(doc: Uint8Array, id: number): { r: InstanceType<Internals["Reader"]>; v: Val } {
  const r = new I.Reader(doc);
  return { r, v: r.resolve(I.NO_PTR, new I.PRef(id, 0)) };
}

test("StreamGuard: predictor, references in /Filter /DecodeParms, /Length into an object stream, padded /Length (Go pdfwork.StreamGuard)", () => {
  const plain = (hdr: string, extra: string[] = []) => fxPDF([`${hdr}\nstream\n0123456789\nendstream`, ...extra]);
  const cases: [string, Uint8Array, boolean][] = [
    ["direct /Length", plain("<< /Length 10 >>"), false],
    ["/Predictor 12", plain("<< /Length 10 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >> >>"), true],
    ["/Predictor 1", plain("<< /Length 10 /DecodeParms << /Predictor 1 >> >>"), false],
    ["/Predictor 1.0", plain("<< /Length 10 /DecodeParms << /Predictor 1.0 >> >>"), true],
    ["/Predictor null", plain("<< /Length 10 /DecodeParms << /Predictor null >> >>"), true],
    ["array of parameters, one with a predictor", plain("<< /Length 10 /DecodeParms [null << /Predictor 2 >>] >>"), true],
    ["/JBIG2Globals reference", plain("<< /Length 10 /DecodeParms << /JBIG2Globals 2 0 R >> >>", ["<< >>"]), true],
    ["/Filter reference", plain("<< /Length 10 /Filter 2 0 R >>", ["/FlateDecode"]), true],
    ["/Filter [reference]", plain("<< /Length 10 /Filter [2 0 R] >>", ["/FlateDecode"]), true],
    ["indirect /Length", plain("<< /Length 2 0 R >>", ["10"]), false],
    ["indirect /Length padded past 4 KiB", plain("<< /Length 2 0 R >>", [" ".repeat(5000) + "10"]), true],
    ["indirect /Length not an integer", plain("<< /Length 2 0 R >>", ["(10)"]), true],
    ["indirect /Length to a missing object", plain("<< /Length 9 0 R >>"), true],
  ];
  for (const [name, doc, unsafe] of cases) {
    const { r, v } = streamOf(doc, 1);
    assert.equal(v.kind(), "stream", name);
    assert.equal(new I.StreamGuard(r).unsafe(v), unsafe, name);
  }
  // /Length, /Filter, /DecodeParms pointing at object 3, stored in object stream 2.
  for (const [hdr, unsafe] of [
    ["<< /Length 10 >>", false],
    ["<< /Length 3 0 R >>", true],
    ["<< /Length 10 /Filter [3 0 R] >>", true],
    ["<< /Length 10 /DecodeParms << /Foo [3 0 R] >> >>", true],
    ["<< /Length 10 /Resources 3 0 R >>", false],
  ] as const) {
    const { r, v } = streamOf(objstmPDF(hdr), 4);
    assert.equal(new I.StreamGuard(r).unsafe(v), unsafe, hdr);
  }
});

test("seal stamp: an unsafe stamp stream header is a read failure (prepare → PDF_INVALID), a safe one is read", () => {
  const doc = (length: string) =>
    fxPDF([
      "<< /Type /Catalog >>",
      "<< /Type /Sig >>",
      "<< /FT /Sig /V 2 0 R /AP << /N 4 0 R >> >>",
      "<< /Length 5 0 R >>\nstream\n0123456789\nendstream",
      length,
    ]);
  const verified = new Map([[2, { end: 100, seal: true }]]);
  assert.equal(I.docIdFromStamps(doc("10"), verified), "");
  assert.throws(() => I.docIdFromStamps(doc(" ".repeat(5000) + "10"), verified), (e: unknown) => e instanceof I.PdfError);
});

test("complete's DSS revision: an unsafe old DSS stream is not read, so equal content is written again (Go AppendDSS)", async () => {
  const doc = read("validate/input/dss-ocsp-stream-predictor.pdf");
  const r = new I.Reader(doc);
  const ocsps = r.trailerValue().key("Root").key("DSS").key("OCSPs");
  const guard = new I.StreamGuard(r);
  let der: Uint8Array | undefined;
  for (let i = 0; i < ocsps.len(); i++) {
    const e = ocsps.index(i);
    if (e.kind() === "stream" && guard.unsafe(e)) der = e.streamData(); // the reader itself decodes PNG Up
  }
  assert.ok(der && der.length > 0, "the predictor OCSP stream");
  const outDoc = await I.appendDSS(doc, { certs: [], ocsps: [der], crls: [], contents: new Uint8Array() });
  const after = new I.Reader(outDoc).trailerValue().key("Root").key("DSS").key("OCSPs");
  assert.equal(after.len(), ocsps.len() + 1, "written as a new stream, not matched by content");
});

const structureRejects = (doc: Uint8Array): boolean => {
  try {
    I.checkStructure(doc);
    return false;
  } catch (e) {
    if (e instanceof I.StructureError) return true;
    throw e;
  }
};

test("structure pre-check: predictor /Columns caps and references (Go maxStreamColumns / maxPredictorColumns)", () => {
  const s = (parms: string) => fxPDF([`<< /Length 10 /DecodeParms ${parms} >>\nstream\n0123456789\nendstream`]);
  const cases: [string, Uint8Array, boolean][] = [
    ["/Columns 2^20", s("<< /Predictor 12 /Columns 1048576 >>"), false],
    ["/Columns 2^20 + 1", s("<< /Predictor 12 /Columns 1048577 >>"), true],
    ["/Columns 10^11", s("<< /Predictor 12 /Columns 100000000000 >>"), true],
    ["/Columns 0", s("<< /Predictor 12 /Columns 0 >>"), true],
    ["/Columns -1", s("<< /Predictor 12 /Columns -1 >>"), true],
    ["/Columns 1.5", s("<< /Predictor 12 /Columns 1.5 >>"), true],
    ["/Columns /Name", s("<< /Predictor 12 /Columns /X >>"), true],
    ["/Columns in an array element", s("[null << /Predictor 12 /Columns 2000000 >>]"), true],
    ["/Columns reference", fxPDF([`<< /Length 10 /DecodeParms << /Predictor 12 /Columns 2 0 R >> >>\nstream\n0123456789\nendstream`, "5"]), true],
    ["/Predictor reference", fxPDF([`<< /Length 10 /DecodeParms << /Predictor 2 0 R >> >>\nstream\n0123456789\nendstream`, "12"]), true],
    ["/DecodeParms [reference]", fxPDF([`<< /Length 10 /DecodeParms [2 0 R] >>\nstream\n0123456789\nendstream`, "<< >>"]), true],
    ["/JBIG2Globals reference (not read by the reader)", fxPDF([`<< /Length 10 /DecodeParms << /JBIG2Globals 2 0 R >> >>\nstream\n0123456789\nendstream`, "<< >>"]), false],
    ["a plain dictionary too", fxPDF(["<< /DecodeParms << /Columns 2000000 >> >>"]), true],
  ];
  for (const [name, doc, rejected] of cases) assert.equal(structureRejects(doc), rejected, name);
  // xref streams: /Columns ≤ 64 and no reference anywhere in /DecodeParms.
  const plain4 = "<< /Length 10 >>";
  assert.equal(structureRejects(objstmPDF(plain4)), false, "xref stream");
  assert.equal(structureRejects(objstmPDF(plain4, "", " /DecodeParms << /Columns 64 >>")), false, "xref /Columns 64");
  assert.equal(structureRejects(objstmPDF(plain4, "", " /DecodeParms << /Columns 65 >>")), true, "xref /Columns 65");
  assert.equal(structureRejects(objstmPDF(plain4, "", " /DecodeParms << /Foo 1 0 R >>")), true, "xref /DecodeParms reference");
});

test("structure pre-check: a /DecodeParms array reference is accepted only for an image codec (Go TestCheckStructureImageParmsRef)", () => {
  const cases: [string, string, boolean][] = [
    ["scanner image: Flate + DCT, [null ref]", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 2 0 R]", false],
    ["/DecodeParms before /Filter", "/DecodeParms [null 2 0 R] /Filter [/FlateDecode /DCTDecode]", false],
    ["single image codec", "/Filter [/JBIG2Decode] /DecodeParms [2 0 R]", false],
    ["CCITT and JPX", "/Filter [/CCITTFaxDecode /JPXDecode] /DecodeParms [2 0 R 2 0 R]", false],
    ["a direct parameter dictionary before the reference", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [<< /Predictor 12 /Columns 8 >> 2 0 R]", false],
    ["the reference belongs to FlateDecode", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [2 0 R null]", true],
    ["both elements, one FlateDecode", "/Filter [/DCTDecode /FlateDecode] /DecodeParms [2 0 R 2 0 R]", true],
    ["other filter name", "/Filter [/LZWDecode] /DecodeParms [2 0 R]", true],
    ["abbreviated filter name", "/Filter [/DCT] /DecodeParms [2 0 R]", true],
    ["no /Filter", "/DecodeParms [2 0 R]", true],
    ["/Filter is a name", "/Filter /DCTDecode /DecodeParms [2 0 R]", true],
    ["/Filter is a reference", "/Filter 2 0 R /DecodeParms [2 0 R]", true],
    ["/Filter holds a reference", "/Filter [2 0 R /DCTDecode] /DecodeParms [null 2 0 R]", true],
    ["/Filter holds a null", "/Filter [null /DCTDecode] /DecodeParms [null 2 0 R]", true],
    ["/Filter holds an array", "/Filter [[/FlateDecode] /DCTDecode] /DecodeParms [null 2 0 R]", true],
    ["more parameters than filters", "/Filter [/DCTDecode] /DecodeParms [null 2 0 R]", true],
    ["the last duplicate /Filter counts", "/Filter [/DCTDecode] /Filter [/FlateDecode] /DecodeParms [2 0 R]", true],
    ["a duplicate /Filter null", "/Filter [/DCTDecode] /Filter null /DecodeParms [2 0 R]", true],
    ["a scalar parameter element", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [5 2 0 R]", true],
    ["/Columns reference beside an image codec", "/Filter [/DCTDecode] /DecodeParms [<< /Columns 2 0 R >>]", true],
    ["/Columns over the limit beside an image codec", "/Filter [/DCTDecode] /DecodeParms [<< /Columns 1048577 >>]", true],
    ["/Type /ObjStm", "/Type /ObjStm /N 1 /First 4 /Filter [/DCTDecode] /DecodeParms [2 0 R]", true],
    ["/Type /XRef", "/Type /XRef /Size 1 /W [1 1 1] /Filter [/DCTDecode] /DecodeParms [2 0 R]", true],
  ];
  for (const [name, dict, rejected] of cases)
    assert.equal(structureRejects(fxPDF([`<< ${dict} /Length 4 >>\nstream\nabcd\nendstream`, "<< >>"])), rejected, name);
});

test("structure pre-check: a /Type /ObjStm container named by the xref with /Extends → PDF_INVALID", () => {
  assert.equal(structureRejects(objstmPDF("<< /Length 10 >>")), false);
  assert.equal(structureRejects(objstmPDF("<< /Length 10 >>", " /Extends 9 0 R")), true);
  assert.equal(structureRejects(objstmPDF("<< /Length 10 >>", " /Extends null")), true);
});

/** One uncompressed /Type /ObjStm with n header pairs (every offset 0 → the same `null`), classic xref. */
function manyMembers(n: number): Uint8Array {
  let head = "";
  for (let i = 0; i < n; i++) head += `${i + 10} 0 `;
  const data = head + "null";
  return fxPDF(["<< /Type /Catalog >>", `<< /Type /ObjStm /N ${n} /First ${head.length} /Length ${data.length} >>\nstream\n${data}\nendstream`]);
}

test("structure pre-check: Σ header pairs² ≤ 2^25 — one object stream holds at most 5 792 members", () => {
  assert.equal(structureRejects(manyMembers(5792)), false);
  assert.equal(structureRejects(manyMembers(5793)), true);
});

test("reader: predictor /Columns out of range is a PdfError, not a RangeError", () => {
  for (const cols of ["-1", "-5", "2097152"]) {
    const z = Buffer.from(deflateSync(Buffer.from([2, 1, 2, 1]))).toString("latin1");
    const doc = fxPDF([`<< /Length ${z.length} /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns ${cols} >> >>\nstream\n${z}\nendstream`]);
    const { v } = streamOf(doc, 1);
    assert.throws(() => v.streamData(), (e: unknown) => e instanceof I.PdfError && /Columns/.test((e as Error).message), cols);
  }
});

test("object-stream member positions beyond 2^53: the reader reads what the structure check checked (int64, as Go)", () => {
  for (const [first, off] of [
    ["4611686018427388904", "-4611686018427387894"],
    ["-4611686018427387894", "4611686018427388904"],
  ]) {
    // First + offset = 1010 in int64; in doubles the sum is 1024.
    const data = `3 ${off}`.padEnd(1010, " ") + "(A)".padEnd(14, " ") + "(B)";
    const doc = objstmPDF("<< /Length 10 >>", "", "", { data, first });
    assert.equal(structureRejects(doc), false, first);
    const v = new I.Reader(doc).resolve(I.NO_PTR, new I.PRef(3, 0));
    assert.equal(v.kind(), "string", first);
    assert.equal(Buffer.from(v.rawString()).toString("latin1"), "A", first);
  }
});

test("structure pre-check: an object stream's first member is scanned once, however many offsets are not integers (Go firstDone)", () => {
  const n = 200;
  const head = "1 x ".repeat(n);
  const big = "[" + "0 ".repeat(50_000) + "]";
  const data = head + big;
  const doc = fxPDF(["<< /Type /Catalog >>", `<< /Type /ObjStm /N ${n} /First ${head.length} /Length ${data.length} >>\nstream\n${data}\nendstream`]);
  assert.equal(structureRejects(doc), false);
});

// ca-eidmongolia-mn docs/specs/hybrid-xref.md R1 «нэг /Size дүрэм»: уншигч /Size-аас дээших ашиглагдаж буй объектыг чимээгүй
// таслахгүй — validator-тай ижил татгалзана (2^24 мөрийн хүснэгт үүсгэхгүй).
test("reader: an in-use xref entry far beyond /Size is rejected (one /Size rule, no 2^24-row table)", () => {
  const doc = fxPDF(["<< /Type /Catalog >>"], "16777215 1\n0000000009 00000 n \n");
  assert.throws(() => new I.Reader(doc), (e: unknown) => e instanceof I.PdfError);
});

test("ENUMERATED reasons decode as Go: minimal DER, int32 (OCSP) / int64 (CRL)", () => {
  const b = (...x: number[]) => Uint8Array.from(x);
  assert.equal(I.derEnum(b(4), 32), 4);
  assert.equal(I.derEnum(b(0x80), 32), -128);
  assert.throws(() => I.derEnum(b(0x00, 0x04), 32));
  assert.throws(() => I.derEnum(b(0xff, 0x80), 64));
  assert.throws(() => I.derEnum(b(), 64));
  assert.throws(() => I.derEnum(b(0x00, 0x80, 0, 0, 0), 32));
  assert.equal(I.derEnum(b(0x00, 0x80, 0, 0, 0), 64), 2 ** 31);
});

const gt = (s: string) => I.tlv(0x18, latin1(s));
const ut = (s: string) => I.tlv(0x17, latin1(s));

/** An unsigned BasicOCSPResponse (parseOCSP without an issuer checks no signature) with the given RevokedInfo content. */
function ocspRevoked(info: Uint8Array[]): Uint8Array {
  const certID = I.seq(I.seq(I.oid("1.3.14.3.2.26"), I.nullDer()), I.octet(new Uint8Array(20)), I.octet(new Uint8Array(20)), I.intFromBig(7n));
  const single = I.seq(certID, I.tlv(0xa1, ...info), gt("20261014040000Z"));
  const tbs = I.seq(I.tlv(0xa1, I.seq()), gt("20261014040000Z"), I.seq(single));
  const basic = I.seq(tbs, I.seq(I.oid("1.2.840.113549.1.1.11"), I.nullDer()), I.tlv(0x03, Uint8Array.of(0, 0)));
  return I.seq(I.tlv(0x0a, Uint8Array.of(0)), I.tlv(0xa0, I.seq(I.oid("1.3.6.1.5.5.7.48.1.1"), I.octet(basic))));
}

test("OCSP revoked status: an extra element is ignored (Go encoding/asn1), a non-minimal reason rejects the response", async () => {
  const t = gt("20261014030000Z");
  const extra = await I.parseOCSP(ocspRevoked([t, I.intFromBig(5n)]), 7n, undefined);
  assert.deepEqual([extra.status, extra.revocationReason], ["revoked", 0]);
  const reason = await I.parseOCSP(ocspRevoked([t, I.tlv(0xa0, I.tlv(0x0a, Uint8Array.of(4)))]), 7n, undefined);
  assert.deepEqual([reason.status, reason.revocationReason], ["revoked", 4]);
  const withExtra = await I.parseOCSP(ocspRevoked([t, I.tlv(0xa0, I.tlv(0x0a, Uint8Array.of(5))), I.intFromBig(1n)]), 7n, undefined);
  assert.equal(withExtra.revocationReason, 5);
  await assert.rejects(I.parseOCSP(ocspRevoked([t, I.tlv(0xa0, I.tlv(0x0a, Uint8Array.of(0, 4)))]), 7n, undefined));
});

test("OCSP revoked status: the element after revocationTime is read as Go's Reason field (go1.25 asn1.go:776-811)", async () => {
  const t = gt("20261014030000Z");
  const none = new Uint8Array();
  // A zero-length [0] (primitive or constructed) is "zero length explicit tag was not an asn1.Flag".
  await assert.rejects(I.parseOCSP(ocspRevoked([t, I.tlv(0x80, none), I.intFromBig(1n)]), 7n, undefined));
  await assert.rejects(I.parseOCSP(ocspRevoked([t, I.tlv(0xa0, none), I.intFromBig(1n)]), 7n, undefined));
  // A header that ends the RevokedInfo is "explicit tag has no child", whatever its tag.
  await assert.rejects(I.parseOCSP(ocspRevoked([t, I.tlv(0x04, none)]), 7n, undefined));
  // A primitive [0] with content is not the explicit Reason: absent (0), the rest ignored.
  const prim = await I.parseOCSP(ocspRevoked([t, I.tlv(0x80, Uint8Array.of(4))]), 7n, undefined);
  assert.deepEqual([prim.status, prim.revocationReason], ["revoked", 0]);
  // Inside a matched [0], Go reads the inner element against the whole RevokedInfo (asn1.go:793, :880-891).
  const raw = (...x: number[]) => Uint8Array.from(x);
  const inner = await I.parseOCSP(ocspRevoked([t, raw(0xa0, 0x03, 0x02, 0x01, 0x04)]), 7n, undefined); // INTEGER: absent
  assert.deepEqual([inner.status, inner.revocationReason], ["revoked", 0]);
  const past = await I.parseOCSP(ocspRevoked([t, raw(0xa0, 0x05, 0x0a, 0x01, 0x04)]), 7n, undefined); // wrapper past data
  assert.equal(past.revocationReason, 4);
  const over = await I.parseOCSP(ocspRevoked([t, raw(0xa0, 0x01, 0x0a, 0x01, 0x04)]), 7n, undefined); // overruns wrapper
  assert.equal(over.revocationReason, 4);
});

/** An unsigned CRL (parseCRL checks no signature) with one entry: serial 7, then the given extra elements. */
function crlWith(entryExtra: Uint8Array[]): Uint8Array {
  const entry = I.seq(I.intFromBig(7n), ut("261014030000Z"), ...entryExtra);
  const tbs = I.seq(I.intFromBig(1n), I.seq(I.oid("1.2.840.113549.1.1.11")), I.seq(), ut("261014030000Z"), I.seq(entry));
  return I.seq(tbs, I.seq(I.oid("1.2.840.113549.1.1.11")), I.tlv(0x03, Uint8Array.of(0, 0)));
}
const reasonExt = (enc: number[]) => I.seq(I.seq(I.oid("2.5.29.21"), I.octet(I.tlv(0x0a, Uint8Array.from(enc)))));

test("CRL entries: a non-SEQUENCE third element is ignored (Go crypto/x509), a non-minimal reasonCode rejects the CRL", () => {
  const extra = I.parseCRL(crlWith([I.intFromBig(9n)])) as { revoked: { serial: bigint; reason: number }[] } | undefined;
  assert.ok(extra);
  assert.deepEqual(extra.revoked.map((e) => [e.serial, e.reason]), [[7n, 0]]);
  const r = I.parseCRL(crlWith([reasonExt([4])])) as { revoked: { reason: number }[] } | undefined;
  assert.equal(r?.revoked[0]?.reason, 4);
  assert.equal(I.parseCRL(crlWith([reasonExt([0, 4])])), undefined);
});

test("delegated responder: SHA-1 signed, or issued by a CA without keyCertSign → not used", async () => {
  const { leaf, dss } = await caseDSS("dss-ocsp-delegated");
  let checked = 0;
  for (const der of dss.ocsps) {
    let resp: Awaited<ReturnType<Internals["parseOCSPFrom"]>>;
    try {
      resp = await I.parseOCSPFrom(der, I.intValue(leaf.serial), issuer04);
    } catch {
      continue;
    }
    if (!resp.certificate) continue;
    assert.equal(await I.ocspResponderOK(resp, issuer04), true);
    const sha1 = I.parseOne(I.seq(I.oid("1.2.840.113549.1.1.5"), I.nullDer()));
    assert.equal(await I.ocspResponderOK({ ...resp, certificate: { ...resp.certificate, sigAlg: sha1 } }, issuer04), false, "SHA-1");
    assert.equal(await I.ocspResponderOK(resp, { ...issuer04, keyUsage: 1 << 6 } as Cert), false, "no keyCertSign");
    checked++;
  }
  assert.ok(checked > 0);
});

test("StreamGuard: the indirect /Length object's 4 KiB boundary (64-byte reads)", () => {
  // `2 0 obj\n` + pad + `10\nendobj` + the byte that ends the keyword = 18 + pad bytes read.
  for (const [pad, unsafe] of [[4078, false], [4079, true]] as const) {
    const doc = fxPDF(["<< /Length 2 0 R >>\nstream\n0123456789\nendstream", " ".repeat(pad) + "10"]);
    const { r, v } = streamOf(doc, 1);
    assert.equal(new I.StreamGuard(r).unsafe(v), unsafe, String(pad));
  }
});

test("online TSA status: a benign online revocation merges with DSS keyCompromise; a keyCompromise online one stands", async () => {
  const tsa = I.parseCertificate(pemDER("golden/pki/tsa.pem")) as Cert & { rawIssuer: Uint8Array; rawSubject: Uint8Array };
  const tsaIssuer = ["root", "02", "03", "04"]
    .map((n) => I.parseCertificate(pemDER(`golden/pki/${n}.pem`)) as Cert & { rawSubject: Uint8Array })
    .find((c) => Buffer.compare(Buffer.from(c.rawSubject), Buffer.from(tsa.rawIssuer)) === 0)!;
  assert.ok(tsaIssuer, "TSA issuer");
  const docDSS = async (name: string) => (await I.extract(read(`validate/input/${name}.pdf`))).sigs[0]!.dss!;
  const tsaOCSP = async (name: string): Promise<Uint8Array> => {
    for (const der of (await docDSS(name)).ocsps) {
      try {
        if ((await I.parseOCSPFrom(der, I.intValue(tsa.serial), tsaIssuer)).status === "revoked") return der;
      } catch {
        // another certificate's response
      }
    }
    throw new Error(`${name}: no revoked TSA OCSP`);
  };
  const now = at("2026-10-14T04:00:30Z");
  const gen = at("2026-10-14T04:00:01Z");
  const status = async (onlineDER: Uint8Array, dssCase: string): Promise<CertStatus> => {
    const fetchFn = async (_url: string, init: { method: string }) => ({
      status: init.method === "POST" ? 200 : 404,
      arrayBuffer: async () => (init.method === "POST" ? onlineDER : new Uint8Array()).slice().buffer,
    });
    const online = new I.OnlineStatus(new I.Fetcher(fetchFn, false), new I.DSSStatus(await docDSS(dssCase), now), now);
    return online.certStatus(tsa, tsaIssuer, gen);
  };
  const benign = await tsaOCSP("dss-tsa-revoked-after-signing-cessation");
  const compromise = await tsaOCSP("dss-tsa-revoked");
  let s = await status(benign, "dss-tsa-revoked");
  assert.deepEqual([s.revoked, s.reason, s.revokedAt?.sec], [true, 1, at("2026-10-14T03:00:00Z").sec], "benign online + keyCompromise DSS");
  s = await status(compromise, "dss-tsa-revoked-after-signing-cessation");
  assert.deepEqual([s.revoked, s.reason, s.revokedAt?.sec], [true, 1, at("2026-10-14T03:00:00Z").sec], "keyCompromise online + benign DSS");
  s = await status(benign, "dss-tsa-revoked-after-signing-cessation");
  assert.deepEqual([s.revoked, s.reason], [true, 5], "benign online + benign DSS");
});
