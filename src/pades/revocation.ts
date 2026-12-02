// Цуцлалтын нотолгооны (OCSP/CRL) шинэлэг байдал ба тохирлын нэг дүрэм — Go SDK pades/internal/validate/revocation.go-ийн
// порт. DSS (offline), онлайн OCSP/CRL, LTV хамралт, complete-ийн DSS цуглуулалт бүгд үүгээр шийднэ (golden validate/v4).

import { TAG, children, expect, intValue, oidString, parseOne, parsePreciseTime, readNode, type Node } from "./asn1.js";
import { equal } from "./bytes.js";
import { digest } from "./crypto.js";
import type { OCSPResp } from "./ltv.js";
import { OID, verifySignature, type Certificate } from "./x509.js";
import { addMs, after, before, fromDate, fromPrecise, isZero, type GoTime } from "./validate/gofmt.js";

/** nextUpdate-гүй (эсвэл шалгах цагийг хамраагүй) хариуны thisUpdate нь шалгах цагаас хамгийн ихдээ ийм хугацаагаар өмнө. */
export const REVOCATION_MAX_AGE_MS = 24 * 3600_000;
/** Responder ба шалгагчийн цагийн зөрүүний хүлцэл. */
export const REVOCATION_CLOCK_SKEW_MS = 5 * 60_000;

/**
 * Go validate.FreshAt — thisUpdate/nextUpdate-тэй хариу (OCSP SingleResponse эсвэл CRL) at агшны «good» нотолгоо болох эсэх:
 * thisUpdate тэг биш, now+skew-ээс хожуу биш; nextUpdate (байвал) at−skew-ээс өмнө биш; thisUpdate ≥ at − 24ц, эсвэл
 * [thisUpdate, nextUpdate] нь at-ийг хамарна. at — шалгах цаг (итгэмжлэгдсэн цагийн тэмдгийн цаг, эс бөгөөс now).
 * «Revoked» нотолгоонд хамаарахгүй — цуцлалт буцахгүй.
 */
export function freshAt(thisUpdate: GoTime, nextUpdate: GoTime, at: GoTime, now: GoTime): boolean {
  if (isZero(thisUpdate) || after(thisUpdate, addMs(now, REVOCATION_CLOCK_SKEW_MS))) return false;
  if (!isZero(nextUpdate) && before(nextUpdate, addMs(at, -REVOCATION_CLOCK_SKEW_MS))) return false;
  if (!before(thisUpdate, addMs(at, -REVOCATION_MAX_AGE_MS))) return true;
  return !isZero(nextUpdate) && !after(thisUpdate, at);
}

const OCSP_HASHES: Record<string, "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512"> = {
  "1.3.14.3.2.26": "SHA-1",
  "2.16.840.1.101.3.4.2.1": "SHA-256",
  "2.16.840.1.101.3.4.2.2": "SHA-384",
  "2.16.840.1.101.3.4.2.3": "SHA-512",
};

/**
 * Go validate.OCSPCertIDMatches — OCSP хариуны (DER) cert-ийн serial-тэй SingleResponse БҮР нь issuer-ийн CertID-тэй
 * (issuerNameHash = H(issuer subject), issuerKeyHash = H(issuer subjectPublicKey)) бөгөөд дор хаяж нэг нь байна. Зөвхөн
 * serial-аар сонговол өөр олгогчийн ижил serial-ийн хариу энэ гэрчилгээнд тооцогдоно.
 */
export async function ocspCertIDMatches(der: Uint8Array, cert: Certificate, issuer: Certificate): Promise<boolean> {
  try {
    const top = children(expect(readNode(der), TAG.SEQUENCE, "OCSPResponse"));
    const st = expect(top[0], TAG.ENUMERATED, "status");
    if (st.value.length !== 1 || st.value[0] !== 0) return false;
    const rb = children(expect(children(expect(top[1], 0xa0, "responseBytes"))[0], TAG.SEQUENCE, "ResponseBytes"));
    expect(rb[0], TAG.OID, "responseType");
    const basic = children(expect(readNode(expect(rb[1], TAG.OCTET_STRING, "response").value), TAG.SEQUENCE, "BasicOCSPResponse"));
    const tf = children(expect(basic[0], TAG.SEQUENCE, "tbsResponseData"));
    let i = 0;
    if (tf[i]?.tag === 0xa0) i++;
    if (!tf[i++]) return false; // responderID
    expect(tf[i++], TAG.GeneralizedTime, "producedAt");
    const singles = children(expect(tf[i], TAG.SEQUENCE, "responses"));
    const serial = intValue(cert.serial);
    let found = false;
    for (const single of singles) {
      const cid = children(expect(children(expect(single, TAG.SEQUENCE, "SingleResponse"))[0], TAG.SEQUENCE, "CertID"));
      const alg = oidString(expect(children(expect(cid[0], TAG.SEQUENCE, "hashAlgorithm"))[0], TAG.OID, "hash").value);
      const nameHash = expect(cid[1], TAG.OCTET_STRING, "issuerNameHash").value;
      const keyHash = expect(cid[2], TAG.OCTET_STRING, "issuerKeyHash").value;
      if (intValue(expect(cid[3], TAG.INTEGER, "serial").value) !== serial) continue;
      const h = OCSP_HASHES[alg];
      if (!h) return false;
      if (!equal(nameHash, await digest(h, issuer.rawSubject)) || !equal(keyHash, await digest(h, issuer.publicKey))) return false;
      found = true;
    }
    return found;
  } catch {
    return false;
  }
}

// ── CRL ──

export interface ParsedCRL {
  rawIssuer: Uint8Array;
  tbs: Uint8Array;
  sigAlg: Node;
  sig: Uint8Array;
  thisUpdate: GoTime;
  /** Тэг — байхгүй. */
  nextUpdate: GoTime;
  /** authorityKeyIdentifier-ийн keyIdentifier (хоосон — байхгүй). */
  authorityKeyId: Uint8Array;
  /** crlExtensions (Go RevocationList.Extensions): бүгд, дарааллаар. */
  extensions: CRLExtension[];
  /** reason — reasonCode (CRLReason; алга бол 0 = unspecified); extensions — мөрийн бүх өргөтгөл (Go RevocationListEntry). */
  revoked: { serial: bigint; time: GoTime; reason: number; extensions: CRLExtension[] }[];
}

/** Go pkix.Extension (CRL / CRL мөрийн): critical — DER BOOLEAN (зөвхөн 0x00 / 0xff). */
export interface CRLExtension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

/** Extensions SEQUENCE-ийн агуулга → өргөтгөлүүд (Go parseExtension: critical BOOLEAN 0x00 / 0xff, extnValue OCTET STRING). */
function parseExtensions(n: Node): CRLExtension[] {
  const out: CRLExtension[] = [];
  for (const ext of children(expect(n, TAG.SEQUENCE, "extensions"))) {
    // cryptobyte-ийн дарааллаар: OID, (BOOLEAN), OCTET STRING; араас нь юу байсан ч уншихгүй (Go parseExtension).
    const v = expect(ext, TAG.SEQUENCE, "extension").value;
    const idn = expect(readNode(v, 0), TAG.OID, "extnID");
    let p = idn.raw.length;
    let critical = false;
    if (v[p] === TAG.BOOLEAN) {
      const bn = readNode(v, p);
      const b = bn.value;
      if (b.length !== 1 || (b[0] !== 0x00 && b[0] !== 0xff)) throw new Error("CRL extension: critical BOOLEAN буруу");
      critical = b[0] === 0xff;
      p += bn.raw.length;
    }
    const value = expect(readNode(v, p), TAG.OCTET_STRING, "extnValue").value;
    out.push({ oid: oidString(idn.value), critical, value });
  }
  return out;
}

/**
 * DER INTEGER / ENUMERATED-ийн агуулга → тоо, Go шиг: хоосон биш, minimal кодчилолтой, bits ≤ 32 бол int32-д (encoding/asn1
 * Enumerated — OCSP revocationReason), 64 бол int64-д (cryptobyte ReadASN1Enum — CRL reasonCode) багтана; эс бөгөөс алдаа.
 */
export function derEnum(v: Uint8Array, bits: 32 | 64): number {
  if (v.length === 0 || v.length > 8) throw new Error("ENUMERATED буруу");
  if (v.length > 1 && ((v[0] === 0x00 && !(v[1]! & 0x80)) || (v[0] === 0xff && v[1]! & 0x80))) throw new Error("ENUMERATED minimal биш");
  const x = intValue(v);
  if (bits === 32 && (x < -(2n ** 31n) || x >= 2n ** 31n)) throw new Error("ENUMERATED хэт их");
  return Number(x);
}

/** CRL мөрийн reasonCode (ENUMERATED); буруу кодчилол → алдаа (Go ParseRevocationList, ReadASN1Enum). */
function reasonCodeOf(exts: CRLExtension[]): number {
  let r = 0;
  for (const e of exts) if (e.oid === OID_ENTRY_REASON_CODE) r = derEnum(expect(readNode(e.value, 0), TAG.ENUMERATED, "reasonCode").value, 64);
  return r;
}

const OID_AKI = "2.5.29.35";
const isTime = (n: Node | undefined): n is Node => n !== undefined && (n.tag === TAG.UTCTime || n.tag === TAG.GeneralizedTime);

/** x509.ParseRevocationList-ийн хэрэгтэй хэсэг. */
export function parseCRL(der: Uint8Array): ParsedCRL | undefined {
  try {
    const top = children(expect(parseOne(der), TAG.SEQUENCE, "CertificateList"));
    const tbs = expect(top[0], TAG.SEQUENCE, "TBSCertList");
    const sigAlg = expect(top[1], TAG.SEQUENCE, "sigAlg");
    const sigBits = expect(top[2], TAG.BIT_STRING, "sig");
    const f = children(tbs);
    let i = 0;
    if (f[i]?.tag === TAG.INTEGER) i++;
    expect(f[i++], TAG.SEQUENCE, "signature");
    const issuer = expect(f[i++], TAG.SEQUENCE, "issuer");
    const tu = f[i++];
    if (!isTime(tu)) return undefined;
    const thisUpdate = fromPrecise(parsePreciseTime(tu));
    let nextUpdate: GoTime = { nanos: 0 };
    if (isTime(f[i])) nextUpdate = fromPrecise(parsePreciseTime(f[i++]!));
    const revoked: ParsedCRL["revoked"] = [];
    if (f[i]?.tag === TAG.SEQUENCE) {
      for (const e of children(f[i++]!)) {
        // cryptobyte-ийн дарааллаар (Go ParseRevocationList): serial, цаг, SEQUENCE бол өргөтгөлүүд; өөр / илүү элементийг
        // уншихгүй — CRL-ийг хаяхгүй.
        const v = expect(e, TAG.SEQUENCE, "entry").value;
        const sn = expect(readNode(v, 0), TAG.INTEGER, "serial");
        const tn = readNode(v, sn.raw.length);
        if (!isTime(tn)) return undefined;
        const p = sn.raw.length + tn.raw.length;
        const extensions = v[p] === TAG.SEQUENCE ? parseExtensions(readNode(v, p)) : [];
        revoked.push({ serial: intValue(sn.value), time: fromPrecise(parsePreciseTime(tn)), reason: reasonCodeOf(extensions), extensions });
      }
    }
    let authorityKeyId: Uint8Array = new Uint8Array();
    let extensions: CRLExtension[] = [];
    if (f[i]?.tag === 0xa0) {
      extensions = parseExtensions(children(f[i]!)[0]!);
      for (const e of extensions) {
        if (e.oid !== OID_AKI) continue;
        const k = children(parseOne(e.value)).find((x) => x.tag === 0x80);
        if (k) authorityKeyId = k.value;
      }
    }
    return { rawIssuer: issuer.raw, tbs: tbs.raw, sigAlg, sig: sigBits.value.subarray(1), thisUpdate, nextUpdate, authorityKeyId, extensions, revoked };
  } catch {
    return undefined;
  }
}

/** SHA-1/MD5 гарын үсгийн алгоритм (Go CheckSignature татгалзана). */
export const SHA1_SIG = new Set(["1.2.840.113549.1.1.5", "1.2.840.10045.4.1", "1.2.840.10040.4.3", "1.2.840.113549.1.1.4"]);

/** Go RevocationList.CheckSignatureFrom (SHA-1 татгалзана). */
export async function crlSignedBy(crl: ParsedCRL, issuer: Certificate): Promise<boolean> {
  if ((issuer.version === 3 && !issuer.basicConstraintsValid) || (issuer.basicConstraintsValid && !issuer.isCA)) return false;
  if (issuer.keyUsage !== 0 && !(issuer.keyUsage & (1 << 6))) return false;
  if (SHA1_SIG.has(oidString(children(crl.sigAlg)[0]!.value))) return false;
  try {
    return await verifySignature(issuer, crl.sigAlg, crl.tbs, crl.sig);
  } catch {
    return false;
  }
}

function subjectKeyId(c: Certificate): Uint8Array {
  const v = c.extensions.find((e) => e.oid === "2.5.29.14")?.value;
  if (!v) return new Uint8Array();
  try {
    const n = parseOne(v);
    return n.tag === TAG.OCTET_STRING ? n.value : new Uint8Array();
  } catch {
    return new Uint8Array();
  }
}

/**
 * Go validate.CRLScope — CRL нь тухайн гэрчилгээний цуцлалтыг хэр хамрах (RFC 5280 §5.2, §6.3.3; crlScopeOf):
 * - "out" — хамаарахгүй (өөр олгогч/түлхүүр, гарын үсэг, cRLSign-гүй олгогч, IDP-ийн хүрээнд ороогүй, indirect CRL, үл
 *   мэдэх critical өргөтгөл): ямар ч нотолгоо (good ч, revoked ч) биш;
 * - "complete" — олгогчийн бүрэн CRL, хүрээ нь энэ гэрчилгээг агуулна: жагсаалтад байвал revoked, үгүй бол (шинэлэг бол) good;
 * - "partial" — хүрээ нь агуулах боловч бүх шалтгааныг биш (delta CRL, onlySomeReasons): зөвхөн revoked, хэзээ ч good биш.
 */
export type CRLScope = "out" | "complete" | "partial";

const OID_CRL_NUMBER = "2.5.29.20";
const OID_DELTA_CRL_INDICATOR = "2.5.29.27";
const OID_ISSUING_DIST_POINT = "2.5.29.28";
const OID_FRESHEST_CRL = "2.5.29.46";
const OID_AUTHORITY_INFO = "1.3.6.1.5.5.7.1.1";
const OID_CRL_DIST_POINTS = "2.5.29.31";
const OID_ENTRY_REASON_CODE = "2.5.29.21";
const OID_ENTRY_INVALIDITY_DATE = "2.5.29.24";
const OID_ENTRY_CERT_ISSUER = "2.5.29.29";
/** CRLReason removeFromCRL (8): зөвхөн delta CRL-д, «цуцлалтаас гарсан». */
const REASON_REMOVE_FROM_CRL = 8;

/** Go validate.CRLFor — crl нь cert-ийн бүрэн CRL бөгөөд хүрээ нь cert-ийг агуулна (crlScopeOf === "complete"). */
export async function crlFor(crl: ParsedCRL, cert: Certificate, issuer: Certificate): Promise<boolean> {
  return (await crlScopeOf(crl, cert, issuer)) === "complete";
}

/**
 * Go validate.CRLScopeOf — RFC 5280 §6.3.3-ийн манай PKI-д (шууд CRL, олгогч өөрөө зурдаг) хамаарах шалгалтууд:
 * - олгогч: crl.issuer = cert.issuer = issuer.subject, AKI (хоёуланд байвал) = issuer-ийн SKI, гарын үсэг issuer-ийн
 *   түлхүүрээр, issuer-ийн KeyUsage (байвал) cRLSign-тэй;
 * - CRL-ийн өргөтгөл: AKI, CRL Number, Freshest CRL, AIA — мэдэгдэх; Delta CRL Indicator → "partial"; IDP — idpCovers;
 *   бусад critical → "out";
 * - мөрийн өргөтгөл: reasonCode, invalidityDate — мэдэгдэх; certificateIssuer эсвэл бусад critical → "out";
 * - IDP-гүй CRL-д cert-ийн CDP-ийн бүх (cRLIssuer-гүй) DP reasons-аар хязгаарлагдсан бол "partial" (§6.3.3 d).
 */
export async function crlScopeOf(crl: ParsedCRL, cert: Certificate, issuer: Certificate): Promise<CRLScope> {
  if (!equal(crl.rawIssuer, cert.rawIssuer) || !equal(crl.rawIssuer, issuer.rawSubject)) return "out";
  const ski = subjectKeyId(issuer);
  if (crl.authorityKeyId.length > 0 && ski.length > 0 && !equal(crl.authorityKeyId, ski)) return "out";
  if (issuer.keyUsage !== 0 && !(issuer.keyUsage & (1 << 6))) return "out";
  let scope: CRLScope = "complete";
  let hasIDP = false;
  for (const e of crl.extensions) {
    switch (e.oid) {
      case OID_AKI:
      case OID_CRL_NUMBER:
      case OID_FRESHEST_CRL:
      case OID_AUTHORITY_INFO:
        break;
      case OID_DELTA_CRL_INDICATOR:
        scope = "partial";
        break;
      case OID_ISSUING_DIST_POINT: {
        hasIDP = true;
        const idp = parseIDP(e.value);
        if (!idp) return "out";
        const c = idpCovers(idp, cert);
        if (c === "out") return "out";
        if (c === "partial") scope = "partial";
        break;
      }
      default:
        if (e.critical) return "out";
    }
  }
  for (const rc of crl.revoked) {
    for (const e of rc.extensions) {
      if (e.oid === OID_ENTRY_REASON_CODE || e.oid === OID_ENTRY_INVALIDITY_DATE) continue;
      if (e.oid === OID_ENTRY_CERT_ISSUER || e.critical) return "out";
    }
  }
  if (!hasIDP && allDPsReasonLimited(cert)) scope = "partial";
  if (!(await crlSignedBy(crl, issuer))) return "out";
  return scope;
}

/** Go validate.CRLListed — cert-ийн serial crl-д байвал цуцалсан цаг. */
export function crlListed(crl: ParsedCRL, cert: Certificate): GoTime | undefined {
  const serial = intValue(cert.serial);
  return crl.revoked.find((e) => e.serial === serial)?.time;
}

/**
 * Go validate.CRLRevokedIn — scope-той crl-ээс cert-ийн цуцлалт (цаг, CRLReason): "complete" — жагсаалтын мөр; "partial" —
 * removeFromCRL-ээс бусад шалтгаантай мөр; "out" — хэзээ ч.
 */
export function crlRevokedIn(crl: ParsedCRL, cert: Certificate, scope: CRLScope): { time: GoTime; reason: number } | undefined {
  if (scope === "out") return undefined;
  const serial = intValue(cert.serial);
  for (const e of crl.revoked) {
    if (e.serial !== serial || (scope === "partial" && e.reason === REASON_REMOVE_FROM_CRL)) continue;
    return { time: e.time, reason: e.reason };
  }
  return undefined;
}

/** CRLReason-ууд (RFC 5280 §5.3.1): TSA-ийн гэрчилгээ эдгээрээр genTime-аас ХОЙШ цуцлагдвал цагийн тэмдэг хүчинтэй хэвээр. */
export const REASON_AFFILIATION_CHANGED = 3;
export const REASON_SUPERSEDED = 4;
export const REASON_CESSATION_OF_OPERATION = 5;

/** Go benignReason — түлхүүр алдагдсаныг илэрхийлэхгүй шалтгаан (3, 4, 5); unspecified (0, мөн алга), keyCompromise г.м. — үгүй. */
export function benignReason(r: number): boolean {
  return r === REASON_AFFILIATION_CHANGED || r === REASON_SUPERSEDED || r === REASON_CESSATION_OF_OPERATION;
}

/**
 * Go validate.BenignTSARevocation — цуцлагдсан TSA-ийн гэрчилгээтэй цагийн тэмдэг итгэмжлэгдсэн хэвээр эсэх (RFC 3161 §4,
 * ETSI EN 319 102-1): цуцлалт genTime-аас ХОЙШ (тэнцүү биш) БА шалтгаан affiliationChanged / superseded /
 * cessationOfOperation. Тэг genTime (ZERO_TIME) — зөвхөн шалтгааныг шалгана (тэг биш цаг бүр түүнээс хойш; Go onlineStatus).
 */
export function benignTSARevocation(revokedAt: GoTime, reason: number, genTime: GoTime): boolean {
  return after(revokedAt, genTime) && benignReason(reason);
}

/** Задалсан IDP (RFC 5280 §5.2.5). dpName — distributionPoint [0]-ийн доторх DistributionPointName элемент бүхэлдээ (DER). */
interface IssuingDistPoint {
  dpName?: Uint8Array;
  userOnly: boolean;
  caOnly: boolean;
  attrOnly: boolean;
  someReasons: boolean;
  indirect: boolean;
}

/** DER элементүүдийн дараалал (cryptobyte-ийн уншилт) — задрахгүй бол undefined. */
function elements(b: Uint8Array): Node[] | undefined {
  try {
    return children(b);
  } catch {
    return undefined;
  }
}

/** Go parseIDP: SEQUENCE { [0] DistributionPointName, [1] BOOLEAN, [2] BOOLEAN, [3] ReasonFlags, [4] BOOLEAN, [5] BOOLEAN } (дарааллаар, бүгд optional). */
function parseIDP(der: Uint8Array): IssuingDistPoint | undefined {
  let top: Node;
  try {
    top = parseOne(der);
  } catch {
    return undefined;
  }
  if (top.tag !== TAG.SEQUENCE) return undefined;
  const f = elements(top.value);
  if (!f) return undefined;
  const idp: IssuingDistPoint = { userOnly: false, caOnly: false, attrOnly: false, someReasons: false, indirect: false };
  let i = 0;
  if (f[i]?.tag === 0xa0) {
    const inner = elements(f[i]!.value);
    if (!inner || inner.length !== 1 || (inner[0]!.tag !== 0xa0 && inner[0]!.tag !== 0xa1)) return undefined;
    idp.dpName = inner[0]!.raw;
    i++;
  }
  const bool = (tag: number): boolean | undefined | null => {
    if (f[i]?.tag !== tag) return undefined;
    const v = f[i++]!.value;
    if (v.length !== 1 || (v[0] !== 0x00 && v[0] !== 0xff)) return null;
    return v[0] === 0xff;
  };
  const user = bool(0x81);
  const ca = bool(0x82);
  if (user === null || ca === null) return undefined;
  if (f[i]?.tag === 0x83) {
    idp.someReasons = true;
    i++;
  }
  const indirect = bool(0x84);
  const attr = bool(0x85);
  if (indirect === null || attr === null || i !== f.length) return undefined;
  idp.userOnly = user === true;
  idp.caOnly = ca === true;
  idp.indirect = indirect === true;
  idp.attrOnly = attr === true;
  if (idp.userOnly && idp.caOnly) return undefined;
  return idp;
}

/** Go issuingDistPoint.covers (§6.3.3 b.2, d). */
function idpCovers(idp: IssuingDistPoint, cert: Certificate): CRLScope {
  const isCA = cert.basicConstraintsValid && cert.isCA;
  if (idp.indirect || idp.attrOnly || (idp.userOnly && isCA) || (idp.caOnly && !isCA)) return "out";
  const partial: CRLScope = idp.someReasons ? "partial" : "complete";
  if (!idp.dpName) return allDPsReasonLimited(cert) ? "partial" : partial;
  const dps = certDPs(cert);
  if (!dps) return "out";
  const want = generalNames(idp.dpName);
  let best: CRLScope = "out";
  for (const dp of dps) {
    let match = equal(dp.name, idp.dpName);
    for (const g of generalNames(dp.name)) match ||= want.some((w) => equal(w, g));
    if (!match) continue;
    if (dp.reasons) {
      if (best !== "complete") best = "partial";
    } else best = "complete";
  }
  return best === "complete" ? partial : best;
}

/**
 * Go certDPs — cert-ийн CRL Distribution Points-ийн нэртэй, cRLIssuer-гүй DP бүр: name — DistributionPointName элемент (DER),
 * reasons — DP нь reasons [1]-ээр хязгаарлагдсан. Өргөтгөл алга эсвэл задрахгүй бол undefined.
 */
function certDPs(cert: Certificate): { name: Uint8Array; reasons: boolean }[] | undefined {
  const ext = cert.extensions.find((e) => e.oid === OID_CRL_DIST_POINTS);
  if (!ext) return undefined;
  let top: Node;
  try {
    top = readNode(ext.value, 0);
  } catch {
    return undefined;
  }
  if (top.tag !== TAG.SEQUENCE) return undefined;
  const dps = elements(top.value);
  if (!dps) return undefined;
  const out: { name: Uint8Array; reasons: boolean }[] = [];
  try {
    for (const dp of dps) {
      if (dp.tag !== TAG.SEQUENCE) return undefined;
      // cryptobyte-ийн дарааллаар: [0]-ийг уншина, [1]-ийг шагайж алгасна, [2]-ыг шагайна — бусдыг задлахгүй.
      const v = dp.value;
      let p = 0;
      let dpName: Node | undefined;
      if (v[p] === 0xa0) {
        dpName = readNode(v, p);
        p += dpName.raw.length;
      }
      const reasons = v[p] === 0x81;
      if (reasons) p += readNode(v, p).raw.length;
      // cRLIssuer [2] — өөр CRL олгогч (indirect): энэ DP-ийг тулгахгүй.
      if (!dpName || v[p] === 0xa2) continue;
      out.push({ name: readNode(dpName.value, 0).raw, reasons });
    }
  } catch {
    return undefined;
  }
  return out;
}

/** Go allDPsReasonLimited — cert-ийн CDP-д нэртэй, cRLIssuer-гүй DP байгаа бөгөөд бүгд reasons-аар хязгаарлагдсан. */
function allDPsReasonLimited(cert: Certificate): boolean {
  const dps = certDPs(cert);
  return dps !== undefined && dps.length > 0 && dps.every((d) => d.reasons);
}

/** Go generalNames — DistributionPointName fullName [0] бол GeneralName элемент бүр (DER); nameRelativeToCRLIssuer бол []. */
function generalNames(dpName: Uint8Array): Uint8Array[] {
  let n: Node;
  try {
    n = readNode(dpName, 0);
  } catch {
    return [];
  }
  if (n.tag !== 0xa0) return [];
  const g = elements(n.value);
  return g ? g.map((x) => x.raw) : [];
}

/**
 * Go validate.OCSPResponderOK — RFC 6960 §4.2.2.2: хариуг (гарын үсгийг нь parseOCSP шалгасан) олгогч өөрөө зурсан —
 * шигтгэсэн гэрчилгээ алга, эсвэл олгогч / ижил subject + түлхүүртэй дахин олгосон хувь — эсвэл олгогчийн delegated
 * responder зурсан: олгогчийнх (rawIssuer = issuer.rawSubject, гарын үсэг issuer-ийн түлхүүрээр), id-kp-OCSPSigning,
 * id-pkix-ocsp-nocheck-тэй (fail-closed: nocheck-гүй responder-ийн хариуг ашиглахгүй), хариуны producedAt нь түүний
 * NotBefore…NotAfter дотор.
 */
export async function ocspResponderOK(resp: OCSPResp, issuer: Certificate): Promise<boolean> {
  const rc = resp.certificate;
  if (!rc || equal(rc.raw, issuer.raw) || (equal(rc.rawSubject, issuer.rawSubject) && equal(rc.spki, issuer.spki))) return true;
  if (!equal(rc.rawIssuer, issuer.rawSubject) || !rc.extKeyUsage.includes(OID.kpOCSPSigning) || !rc.extensions.some((e) => e.oid === OID_OCSP_NOCHECK)) {
    return false;
  }
  if (!(await checkSigFrom(rc, issuer))) return false;
  const p = resp.producedAt;
  return !isZero(p) && !before(p, fromDate(rc.notBefore)) && !after(p, fromDate(rc.notAfter));
}

/** id-pkix-ocsp-nocheck (RFC 6960 §4.2.2.2.1). */
export const OID_OCSP_NOCHECK = "1.3.6.1.5.5.7.48.1.5";

/** Go Certificate.CheckSignatureFrom: parent нь CA (v3 + basicConstraints), keyUsage байвал certSign, SHA-1/MD5 татгалзана. */
export async function checkSigFrom(c: Certificate, parent: Certificate): Promise<boolean> {
  if ((parent.version === 3 && !parent.basicConstraintsValid) || (parent.basicConstraintsValid && !parent.isCA)) return false;
  if (parent.keyUsage !== 0 && !(parent.keyUsage & (1 << 5))) return false;
  if (SHA1_SIG.has(oidString(children(c.sigAlg)[0]!.value))) return false;
  try {
    return await verifySignature(parent, c.sigAlg, c.tbs, c.signature);
  } catch {
    return false;
  }
}

/** Олгогчийн гарын үсэгтэй «revoked» хариу (OCSP эсвэл CRL) — complete-д дахин оролдохгүй хатуу алдаа (Go ErrCertificateRevoked). */
export class CertificateRevokedError extends Error {
  constructor() {
    super("гэрчилгээ цуцлагдсан");
    this.name = "CertificateRevokedError";
  }
}
