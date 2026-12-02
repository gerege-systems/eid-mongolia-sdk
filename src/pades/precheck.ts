// PRECHECKS.md («хөнгөн» шалгуур, validator-гүй) — Go reference pades/precheck.go-ийн порт. Дараалал, кодууд ижил.

import { TAG, children, oidString, readNode } from "./asn1.js";
import { fromLatin1 } from "./bytes.js";
import { parseSignedData, verifySignedData } from "./cms.js";
import { PdfError, PRef, Reader, Value, type PDict, type PStream } from "./pdf/reader.js";
import { StreamGuard } from "./pdf/streamguard.js";
import { checkSignatureFrom, sealCertificate, type Certificate } from "./x509.js";

export const MAX_SIGNATURES = 16;
export const VERIFY_URL_PREFIX = "https://ca.eidmongolia.mn/verify/";
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class PrecheckError extends Error {
  constructor(
    readonly code: "PDF_ENCRYPTED" | "PDF_INVALID" | "PDF_TOO_MANY_SIGNATURES" | "PDF_PRIOR_SIGNATURE_INVALID" | "PDF_LOCKED" | "PDF_FOREIGN_SIGNATURE",
    message: string,
  ) {
    super(message);
  }
}

// /Encrypt n g R лавлагаа эсвэл шууд толь (`/Encrypt <<`, `/Encrypt<<`) — `/EncryptMetadata` биш (CA !382).
const ENCRYPT_KEY = /\/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)/;

function openReader(doc: Uint8Array): Reader | undefined {
  try {
    return new Reader(doc);
  } catch {
    return undefined;
  }
}

/**
 * #4: trailer (xref stream толь)-д /Encrypt түлхүүр бий эсэх; задрахгүй бол файлын байтаас regex. keys() — /Encrypt-ийг
 * resolve хийхгүй (Go SDK v0.21.1 `Trailer().Keys()`): унжсан лавлагаа / null ч шифрлэгдсэн гэж ангилна.
 */
export function encrypted(doc: Uint8Array): boolean {
  const r = openReader(doc);
  if (!r) return ENCRYPT_KEY.test(fromLatin1(doc));
  return r.trailerValue().keys().includes("Encrypt");
}

interface SigDict {
  obj: number;
  byteRange: number[] | undefined;
  subFilter: string;
}

function docMDPP1(sig: Value): boolean {
  const ref = sig.key("Reference");
  for (let i = 0; i < ref.len(); i++) {
    const e = ref.index(i);
    const m = e.key("TransformMethod");
    const p = e.key("TransformParams").key("P");
    if ((m.isNull() || m.name() === "DocMDP") && p.kind() === "int" && p.int64() === 1) return true;
  }
  return false;
}

/** Сүүлийн revision-ий xref-ийн объект бүрээс /ByteRange ба /Contents-тэй толь + DocMDP P=1. */
export function scanSignatures(doc: Uint8Array): { sigs: SigDict[]; locked: boolean; hasDSS: boolean } {
  const r = new Reader(doc);
  const root = r.trailerValue().key("Root");
  if (root.kind() !== "dict") throw new PdfError("Catalog алга");
  const hasDSS = root.key("DSS").kind() === "dict";
  let locked = docMDPP1(root.key("Perms").key("DocMDP"));
  const sigs: SigDict[] = [];
  for (const x of r.xref) {
    const v = r.resolve(x.ptr, new PRef(x.ptr.id, x.ptr.gen));
    if (v.kind() !== "dict" || v.key("ByteRange").isNull() || v.key("Contents").isNull()) continue;
    const s: SigDict = { obj: x.ptr.id, byteRange: [], subFilter: v.key("SubFilter").name() };
    const br = v.key("ByteRange");
    for (let i = 0; i < br.len(); i++) {
      const e = br.index(i);
      if (e.kind() !== "int") {
        s.byteRange = undefined;
        break;
      }
      s.byteRange!.push(e.int64());
    }
    if (docMDPP1(v)) locked = true;
    sigs.push(s);
  }
  sigs.sort((a, b) => a.obj - b.obj);
  return { sigs, locked, hasDSS };
}

/** #8: ByteRange, /Contents-ийн эхний SEQUENCE = CMS SignedData (signer ганц), гарын үсэг ByteRange-ийн байт дээр. */
async function checkPriorSignature(doc: Uint8Array, s: SigDict): Promise<{ leaf: Certificate; stamped: boolean }> {
  const br = s.byteRange;
  if (!br || br.length !== 4 || br[0] !== 0 || br[1]! <= 0 || br[2]! <= br[1]! + 1 || br[3]! < 0 || br[2]! + br[3]! > doc.length) {
    throw new Error("ByteRange буруу");
  }
  const [, a, b, c] = br as [number, number, number, number];
  if (doc[a] !== 0x3c || doc[b - 1] !== 0x3e) throw new Error("ByteRange нь /Contents-ийг заахгүй");
  // Гарын үсгийн revision-ий төгсгөл: doc[:b+c]-ийн төгсгөлийн CR/LF-ийг хассаны дараа "%%EOF".
  let end = b + c;
  while (end > 0 && (doc[end - 1] === 10 || doc[end - 1] === 13)) end--;
  if (end < 5 || fromLatin1(doc, end - 5, end) !== "%%EOF") throw new Error("ByteRange нь revision-ий төгсгөл (%%EOF) хүртэл биш");
  if ((b - a - 2) % 2 !== 0) throw new Error("/Contents hex сондгой");
  const hex = fromLatin1(doc, a + 1, b - 1);
  if (/[^0-9a-fA-F]/.test(hex)) throw new Error("/Contents hex");
  const raw = new Uint8Array(hex.length / 2);
  for (let i = 0; i < raw.length; i++) raw[i] = parseInt(hex.substr(i * 2, 2), 16);
  const der = readNode(raw, 0);
  if (der.tag !== TAG.SEQUENCE) throw new Error("CMS DER биш");
  const sd = parseSignedData(der.raw);
  if (sd.signerInfos.length !== 1) throw new Error("signer ганц биш");
  const sid = children(sd.signerInfos[0]!)[1]!;
  if (sid.tag !== TAG.SEQUENCE) throw new Error("signer cert алга");
  const [iss, ser] = children(sid);
  const leaf = sd.certificates.find((x) => eq(x.rawIssuer, iss!.raw) && eq(x.serial, ser!.value));
  if (!leaf) throw new Error("signer cert алга");
  const signed = new Uint8Array(a + c);
  signed.set(doc.subarray(0, a), 0);
  signed.set(doc.subarray(b, b + c), a);
  if (!(await verifySignedData({ ...sd, content: signed }))) throw new Error("гарын үсэг");
  let stamped = false;
  for (const f of children(sd.signerInfos[0]!)) {
    if (f.tag !== 0xa1) continue;
    for (const at of children(f)) {
      const t = children(at)[0];
      if (t?.tag === TAG.OID && oidString(t.value) === OID_TST) stamped = true;
    }
  }
  return { leaf, stamped };
}

const OID_TST = "1.2.840.113549.1.9.16.2.14";

const eq = (x: Uint8Array, y: Uint8Array): boolean => x.length === y.length && x.every((v, i) => v === y[i]);

async function issuedByAny(leaf: Certificate, issuers: Certificate[]): Promise<boolean> {
  for (const is of issuers) if (eq(leaf.rawIssuer, is.rawSubject) && (await checkSignatureFrom(leaf, is))) return true;
  return false;
}

/**
 * A signature #6 found and #8–#10 accepted (APPEARANCE_SPEC.md §6.6 «verified signatures»): its revision end
 * (ByteRange[2] + ByteRange[3], checked by #8) and whether its signer certificate is an e-Seal certificate (§6.1).
 */
export interface PrecheckedSignature {
  end: number;
  seal: boolean;
}

/**
 * precheck — {newDoc, revIndex, verified}. verified: signature dictionary object number → {@link PrecheckedSignature}
 * (empty on an unsigned document). PDF_ENCRYPTED шалгалтыг дуудагч өмнө нь хийнэ (#4 → #5 дараалал).
 */
export async function precheck(doc: Uint8Array, issuers: Certificate[]): Promise<{ newDoc: boolean; revIndex: number; verified: Map<number, PrecheckedSignature> }> {
  if (encrypted(doc)) throw new PrecheckError("PDF_ENCRYPTED", "шифрлэгдсэн PDF дэмжигдэхгүй");
  let scan: ReturnType<typeof scanSignatures>;
  try {
    scan = scanSignatures(doc);
  } catch (e) {
    throw new PrecheckError("PDF_INVALID", `PDF биш эсвэл эвдэрсэн: ${e instanceof Error ? e.message : String(e)}`);
  }
  const { sigs, locked, hasDSS } = scan;
  if (sigs.length === 0) return { newDoc: true, revIndex: 1, verified: new Map() };
  if (sigs.length >= MAX_SIGNATURES) throw new PrecheckError("PDF_TOO_MANY_SIGNATURES", "баримтад хэт олон гарын үсэг байна");
  const leaves: { leaf: Certificate; stamped: boolean }[] = [];
  for (const s of sigs) {
    try {
      leaves.push(await checkPriorSignature(doc, s));
    } catch (e) {
      throw new PrecheckError("PDF_PRIOR_SIGNATURE_INVALID", `өмнөх гарын үсэг хүчингүй: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (locked) throw new PrecheckError("PDF_LOCKED", "баримт certification (DocMDP P=1) гарын үсгээр түгжигдсэн");
  const verified = new Map<number, PrecheckedSignature>();
  for (let i = 0; i < sigs.length; i++) {
    const l = leaves[i]!;
    if (sigs[i]!.subFilter !== "ETSI.CAdES.detached" || !(await issuedByAny(l.leaf, issuers)) || !l.stamped || !hasDSS) {
      throw new PrecheckError("PDF_FOREIGN_SIGNATURE", "баримтад eID-ийн биш гарын үсэг байна");
    }
    const br = sigs[i]!.byteRange!; // #8 checked: 4 integers, b + c ≤ len
    verified.set(sigs[i]!.obj, { end: br[2]! + br[3]!, seal: sealCertificate(l.leaf) });
  }
  return { newDoc: false, revIndex: sigs.length + 1, verified };
}

/** Эхний eID гарын үсгийн хуудасны /Link annotation-ийн URI-аас docId. */
export function docIdFromPage(doc: Uint8Array): string {
  try {
    const r = new Reader(doc);
    for (const x of r.xref) {
      const v = r.resolve(x.ptr, new PRef(x.ptr.id, x.ptr.gen));
      if (v.kind() !== "dict" || v.key("Subtype").name() !== "Link") continue;
      const u = fromLatin1(v.key("A").key("URI").rawString());
      if (u.startsWith(VERIFY_URL_PREFIX) && UUID_RE.test(u.slice(VERIFY_URL_PREFIX.length))) return u.slice(VERIFY_URL_PREFIX.length);
    }
  } catch {
    /* Go: recover → "" */
  }
  return "";
}

/** A marked stamp's first line (APPEARANCE_SPEC.md §5 step 6): docId = group 1, rev = group 2. */
const STAMP_MARKER_RE = /^\/EIDVerify <<\/URL \(https:\/\/ca\.eidmongolia\.mn\/verify\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/([1-9][0-9]?)\)>> BDC\n/;
/** Bytes of a form stream read for the marker (the line is ≤ 99 bytes). */
const STAMP_MARKER_MAX = 128;

/**
 * Prepare's docId rule step 2.2 (APPEARANCE_SPEC.md §6.6, Go `docIDFromStamps`): the docId of the earliest-signed marked
 * stamp of a verified e-Seal signature. Sources are only the `verified` signatures whose signer certificate is an e-Seal
 * certificate (a citizen stamp's marker is never a source). A widget is a dictionary of the last revision's xref
 * (object-number order, each read with its xref generation) whose OWN `/FT` is `/Sig` and whose OWN `/V` is an indirect
 * reference to such a signature dictionary (a direct `/V`, an inherited entry, or a reference to anything else is
 * ignored); a signature with more than one widget is ignored. For a signature with exactly one widget: `/AP` → dictionary,
 * `/N` → stream whose `/Filter` is absent or a direct `null` (an indirect reference — even to null —, `[]` or a name → no
 * candidate); the first ≤ 128 of its `/Length` bytes as stored must match the marker regex at offset 0, and the marker's
 * rev must equal the signature's position (1 + the verified signatures with a smaller ByteRange end). The candidate with
 * the smallest ByteRange end wins, ties → the lower signature object number. "" when there is none.
 *
 * Order (as Go): count widgets per verified e-Seal signature first — each `/V` is matched by its raw reference (object
 * number and generation equal to that signature's xref entry) and never resolved; only the count and the first widget
 * are kept, O(n) — then read only single-widget candidates. Only a single-widget candidate's own `/AP`, `/N`,
 * `/Filter`, `/DecodeParms`, `/Length` and stream reads throw (prepare → PDF_INVALID; a candidate found before it is
 * never used); unreadable objects elsewhere in this walk are skipped — an unloadable widget or indirect `/FT`, a `/V`
 * to anything but a verified e-Seal signature, any read on a signature with two or more widgets.
 */
export function docIdFromStamps(doc: Uint8Array, verified: Map<number, PrecheckedSignature>): string {
  if (![...verified.values()].some((s) => s.seal)) return "";
  const r = new Reader(doc);
  const widgets = new Map<number, { count: number; first: Value }>();
  for (const x of r.xref) {
    let w: { sig: number; v: Value } | undefined;
    try {
      const v = r.resolve(x.ptr, new PRef(x.ptr.id, x.ptr.gen));
      if (v.kind() !== "dict") continue;
      // The own /V as stored: an indirect reference whose object number AND generation equal a verified e-Seal
      // signature's xref entry. Never resolved; a /V naming the widget itself is not special (Go docIDFromStamps).
      const raw = (v.data as PDict).get("V");
      if (!(raw instanceof PRef) || verified.get(raw.id)?.seal !== true) continue;
      const xe = r.xref[raw.id];
      if (xe === undefined || xe.ptr.id !== raw.id || xe.ptr.gen !== raw.gen) continue;
      if (v.key("FT").name() !== "Sig") continue;
      w = { sig: raw.id, v };
    } catch {
      continue; // an unreadable object is not a candidate's own read — skipped
    }
    if (w === undefined) continue;
    const seen = widgets.get(w.sig);
    if (seen === undefined) widgets.set(w.sig, { count: 1, first: w.v });
    else seen.count++;
  }
  let best: { end: number; obj: number; docId: string } | undefined;
  let guard: StreamGuard | undefined; // one per document (it indexes the xref's object-stream members once)
  for (const [obj, s] of verified) {
    const ws = widgets.get(obj);
    if (!s.seal || ws === undefined || ws.count !== 1) continue;
    guard ??= new StreamGuard(r);
    const m = stampMarker(r, guard, ws.first);
    if (m === undefined) continue;
    let pos = 1;
    for (const o of verified.values()) if (o.end < s.end) pos++;
    if (m.rev !== String(pos)) continue;
    if (best === undefined || s.end < best.end || (s.end === best.end && obj < best.obj)) best = { end: s.end, obj, docId: m.docId };
  }
  return best?.docId ?? "";
}

/** The widget's /AP /N marker (docIdFromStamps); undefined = no marker. Read errors propagate. */
function stampMarker(r: Reader, guard: StreamGuard, w: Value): { docId: string; rev: string } | undefined {
  const ap = w.key("AP");
  if (ap.kind() !== "dict") return undefined;
  const n = ap.key("N");
  if (n.kind() !== "stream") return undefined;
  const st = n.data as PStream;
  // Go resolves /Filter before deciding (an unloadable indirect /Filter is a read failure of the candidate); only an
  // absent entry or a direct null counts as no filter — an indirect reference, even to null, is not a candidate.
  n.key("Filter");
  if (st.hdr.has("Filter") && st.hdr.get("Filter") !== null) return undefined;
  // /Filter is null, so the reader reads only /Length and /DecodeParms: when they point into an object stream, /DecodeParms
  // holds a reference or a predictor, or /Length is an oversized plain object (StreamGuard, Go pdfwork.StreamGuard), the
  // stream is not read — the same failure as an unreadable single-widget candidate (prepare → PDF_INVALID, Go readStamp).
  if (guard.unsafe(n)) throw new PdfError("seal stamp stream header cannot be read safely");
  // Reading the stream resolves its /DecodeParms (Go Value.Reader) — an unloadable one is a read failure of the candidate.
  n.key("DecodeParms");
  // Go io.NewSectionReader(f, offset, /Length): a negative or over-long /Length reads what the file holds.
  const len = n.key("Length").int64();
  const end = Math.min(r.bytes.length, st.offset + Math.min(Math.max(len, 0), STAMP_MARKER_MAX));
  const head = st.offset < end ? fromLatin1(r.bytes, st.offset, end) : "";
  const m = STAMP_MARKER_RE.exec(head);
  return m ? { docId: m[1]!, rev: m[2]! } : undefined;
}

/** Баримтын нэг гарын үсэг — {@link signatureCMSList}. */
export interface SignatureEntry {
  /** CMS DER (тэг дүүргэлтгүй, ASN.1 уртаар); задрахгүй бол undefined (Go: CMSSHA256 хоосон). */
  cms: Uint8Array | undefined;
  /**
   * ByteRange[2] + ByteRange[3] — гарын үсгийн revision-ий төгсгөл (Go validate SignedEnd); ByteRange буруу/файлаас
   * хэтэрсэн бол undefined. `sha256(doc[0:end])` = CA горим A-ийн `sig_rev_sha256` (`priorRevisionSha256`).
   */
  end: number | undefined;
}

/**
 * Баримтын гарын үсгүүд (CMS + revision-ий төгсгөл) — Go validate.Extract-ийн дараалал (xref/объектын дугаараар,
 * /Type нь алга эсвэл /Sig).
 */
export function signatureCMSList(doc: Uint8Array): SignatureEntry[] {
  const r = new Reader(doc);
  const out: SignatureEntry[] = [];
  for (const x of r.xref) {
    const v = r.resolve(x.ptr, new PRef(x.ptr.id, x.ptr.gen));
    if (v.kind() !== "dict" || v.key("Contents").isNull() || v.key("ByteRange").isNull()) continue;
    const t = v.key("Type").name();
    if (t !== "" && t !== "Sig") continue;
    let cms: Uint8Array | undefined;
    try {
      const n = readNode(v.key("Contents").rawString(), 0);
      cms = n.tag === TAG.SEQUENCE ? n.raw : undefined;
    } catch {
      cms = undefined;
    }
    let end: number | undefined;
    const br = v.key("ByteRange");
    if (br.len() === 4 && br.index(2).kind() === "int" && br.index(3).kind() === "int") {
      const e = br.index(2).int64() + br.index(3).int64();
      if (e > 0 && e <= doc.length) end = e;
    }
    out.push({ cms, end });
  }
  return out;
}
