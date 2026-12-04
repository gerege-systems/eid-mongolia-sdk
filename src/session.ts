// Session poll — long-poll давталт. RP-API нь serverPollMs хүртэл хүлээгээд (эсвэл иргэн
// хариу өгмөгц) буцдаг тул хэдхэн дуудлагаар үр дүн авна. waitForResult нь COMPLETE
// болтол давтаж, эцсийн SessionResult-ыг буцаана.

import { RP_ROUTES, routePath } from "./contract.js";
import { ApiError, NetworkError } from "./errors.js";
import type { Http } from "./http.js";
import type {
  OrgResult,
  PersonBlock,
  SessionPresentation,
  SessionResult,
  SignatureAlgorithmParameters,
  TokenCertSessionBlock,
} from "./types.js";

/** Серверийн нэг long-poll-ийн дээд хугацаа (мс). */
const SERVER_POLL_MS = 30_000;
/**
 * Нийт хүлээх хугацааны нөөц утга (мс): `maxWaitMs`, `expiresAt` өгөөгүй, discovery-ийн `sessionTtl` ч мэдэгдэхгүй үед
 * (CA-ийн гарын үсгийн session-ий анхдагч 600 с).
 */
export const DEFAULT_MAX_WAIT_MS = 600_000;
/**
 * `expiresAt` / discovery `sessionTtl`-ээс хойш нэмж хүлээх хугацаа (мс): CA хугацаа дууссан session-ийг дараагийн poll-д
 * COMPLETE/TIMEOUT болгодог тул сүүлчийн poll дуусах мөчөөс хойш явагдаж, цагийн бага зөрүүг даана.
 */
export const WAIT_GRACE_MS = 15_000;
/** Discovery-г татах хугацааны дээд хязгаар (мс) — унавал нөөц утга. */
const DISCOVERY_TIMEOUT_MS = 5_000;
/**
 * waitForResult-ийн түр алдааны (сүлжээ, timeout, HTTP 5xx) дараах хүлээлт (мс): min(POLL_RETRY_MAX_MS,
 * POLL_RETRY_BASE_MS·2^(n−1)), jitter-тэй [½, 1]·d (Go / .NET / Java SDK-тэй ижил).
 */
const POLL_RETRY_BASE_MS = 500;
const POLL_RETRY_MAX_MS = 5_000;

/** Long-poll-ийн түр алдаа: сүлжээ / timeout эсвэл HTTP 5xx (502/503/504 — CA HA-ийн instance солигдох). */
function retryablePollError(e: unknown): boolean {
  return e instanceof NetworkError || (e instanceof ApiError && e.status >= 500);
}

/** n дахь дараалсан алдааны дараах хүлээлт (мс): d = min(5 с, 0.5 с·2^(n−1)), [d/2, d]-д jitter. */
function pollBackoffMs(n: number): number {
  const d = Math.min(POLL_RETRY_MAX_MS, POLL_RETRY_BASE_MS * 2 ** Math.min(n - 1, 16));
  return d / 2 + Math.random() * (d / 2);
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" ? (v as Record<string, unknown>) : {};
}

function str(v: unknown): string | null {
  return v != null ? String(v) : null;
}

/** RP-API-ийн session JSON-ийг SessionResult болгон задална (rpclient.ts-тэй ижил mapping). */
export function parseSessionResult(raw: unknown): SessionResult {
  const r = asRecord(raw);
  const result = asRecord(r.result);
  const sig = asRecord(r.signature);
  const cert = asRecord(r.cert);
  return {
    state: String(r.state ?? ""),
    endResult: str(result.endResult),
    documentNumber: str(result.documentNumber),
    certificateDerB64: str(cert.value),
    certificateLevel: str(cert.certificateLevel),
    signatureValueB64: str(sig.value),
    signatureAlgorithm: str(sig.signatureAlgorithm),
    signatureProtocol: str(r.signatureProtocol ?? sig.signatureProtocol),
    serverRandom: str(sig.serverRandom),
    userChallenge: str(sig.userChallenge),
    flowType: str(sig.flowType),
    // CA-ийн eID нэмэлт (f59d14ee-оос): гарын үсэг зурагдсан ACSP_V2 initialCallbackUrl. "" нь утга —
    // null/undefined-аас ялгана (талбар алга = хуучин CA).
    initialCallbackUrl: typeof sig.initialCallbackUrl === "string" ? sig.initialCallbackUrl : null,
    signatureAlgorithmParameters: parseSigParams(sig.signatureAlgorithmParameters),
    interactionTypeUsed: str(r.interactionTypeUsed),
    onBehalfOf: parseOrg(r.onBehalfOf),
    person: parsePerson(r.person),
    tokenCertificate: parseTokenCert(r.tokenCertificate),
    presentation: parsePresentation(r.presentation),
    raw,
  };
}

const PERSON_STRINGS = [
  "firstName", "lastName", "familyName", "firstNameEn", "lastNameEn", "civilId", "regNo", "birthDate", "gender", "nationality",
] as const;

/** `person` блок. Байхгүй / хоосон бол null. */
function parsePerson(raw: unknown): PersonBlock | null {
  const p = asRecord(raw);
  const out: PersonBlock = {};
  for (const k of PERSON_STRINGS) if (typeof p[k] === "string" && p[k]) out[k] = p[k] as string;
  if (typeof p.geID === "number" && p.geID !== 0) out.geID = p.geID;
  return Object.keys(out).length ? out : null;
}

/** `presentation` блок («Миний QR»). jws алга бол null. */
function parsePresentation(raw: unknown): SessionPresentation | null {
  const p = asRecord(raw);
  if (typeof p.jws !== "string" || !p.jws) return null;
  return { jws: p.jws };
}

/** `tokenCertificate` блок. status алга бол null. */
function parseTokenCert(raw: unknown): TokenCertSessionBlock | null {
  const t = asRecord(raw);
  const status = str(t.status);
  if (!status) return null;
  const out: TokenCertSessionBlock = { status };
  if (t.errorCode) out.errorCode = String(t.errorCode);
  if (t.authSerialHex) out.authSerialHex = String(t.authSerialHex);
  if (t.signSerialHex) out.signSerialHex = String(t.signSerialHex);
  return out;
}

/**
 * Person блокийн `civilId` нь баталгаажсан гэрчилгээний SERIALNUMBER-тэй (`PNOMN-<civilId>`) таарах эсэх — хоёулаа
 * хоосон биш байх ёстой. Person блок гарын үсэгт ордоггүй тул RP үүнийг validateAuth-ийн дараа шалгаж байж нэр /
 * төрсөн огноонд итгэнэ. `subject` — validateAuth-ийн `parsedSubject` (эсвэл түүний `serialNumber`).
 */
export function personMatchesCertificate(
  person: PersonBlock | null | undefined,
  subject: { serialNumber?: string } | string | null | undefined,
): boolean {
  const serial = typeof subject === "string" ? subject : subject?.serialNumber;
  return !!person?.civilId && !!serial && serial === `PNOMN-${person.civilId}`;
}

/** rsassa-pss параметр — hashAlgorithm л заавал; бусад нь мэдээлэл. */
function parseSigParams(raw: unknown): SignatureAlgorithmParameters | null {
  const p = asRecord(raw);
  const hash = str(p.hashAlgorithm);
  if (!hash) return null;
  const mgf = asRecord(p.maskGenAlgorithm);
  return {
    hashAlgorithm: hash,
    maskGenAlgorithm: mgf.algorithm
      ? { algorithm: String(mgf.algorithm), parameters: { hashAlgorithm: String(asRecord(mgf.parameters).hashAlgorithm ?? hash) } }
      : undefined,
    saltLength: p.saltLength != null ? Number(p.saltLength) : undefined,
    trailerField: str(p.trailerField) ?? undefined,
  };
}

/** onBehalfOf блок (байгууллагаар нэвтрэх/зурах). Байхгүй бол null. */
function parseOrg(raw: unknown): OrgResult | null {
  const o = asRecord(raw);
  const etsi = str(o.orgEtsi);
  if (!etsi) return null;
  const roleLabel = str(o.roleLabel);
  const rightTypeLabel = str(o.rightTypeLabel);
  return {
    orgEtsi: etsi,
    orgName: str(o.orgName),
    role: str(o.role),
    ...(roleLabel ? { roleLabel } : {}),
    rightType: str(o.rightType),
    ...(rightTypeLabel ? { rightTypeLabel } : {}),
  };
}

export class SessionApi {
  constructor(private readonly http: Http) {}

  /** Нэг удаагийн long-poll. serverPollMs хүртэл хүлээнэ. */
  async poll(sessionId: string, serverPollMs: number = SERVER_POLL_MS): Promise<SessionResult> {
    const raw = await this.http.get(
      `${routePath(RP_ROUTES.session, sessionId)}?timeoutMs=${serverPollMs}`,
      serverPollMs + 10_000, // HTTP timeout нь серверийн poll-оос урт
    );
    return parseSessionResult(raw);
  }

  /**
   * COMPLETE болтол давтаж poll хийнэ. Анхдагчаар session-ий амьдрах хугацаа дуустал хүлээнэ: `expiresAt` (start
   * хариуны `expiresAt`, мс epoch) + {@link WAIT_GRACE_MS}; алга бол discovery `sessionTtl` (max(auth, sign)) + grace;
   * тэр нь ч мэдэгдэхгүй бол {@link DEFAULT_MAX_WAIT_MS}. `maxWaitMs` өгвөл түүнийг л дагана. CA хугацаа дууссан
   * session-ийг COMPLETE/TIMEOUT болгодог тул ердийн үед тэр үр дүн ирнэ; хугацаа дуустал COMPLETE болоогүй бол сүүлчийн
   * (RUNNING) үр дүнг буцаана — дуудагч endResult==null-ийг TIMEOUT мэт боловсруулна.
   *
   * Long-poll тасарвал (CA-ийн HA: холболтын ард instance солигдох) — {@link NetworkError} (сүлжээ, timeout) эсвэл HTTP
   * 5xx {@link ApiError} — poll-ийг exponential backoff + jitter-тэйгээр (0.5 с-ээс 5 с хүртэл) дахин хийнэ; хүлээлт
   * дуусах мөчөөс хэтрэх бол сүүлчийн алдааг шиднэ. 4xx (404 session алга, 401/403, 400) болон бусад алдааг давтахгүй.
   */
  async waitForResult(
    sessionId: string,
    opts?: { maxWaitMs?: number; serverPollMs?: number; expiresAt?: number },
  ): Promise<SessionResult> {
    const deadline = await this.waitDeadline(opts);
    const pollMs = opts?.serverPollMs ?? SERVER_POLL_MS;
    let last: SessionResult = { state: "RUNNING" } as SessionResult;
    let failures = 0;
    while (Date.now() < deadline) {
      const remaining = deadline - Date.now();
      try {
        last = await this.poll(sessionId, Math.max(1_000, Math.min(pollMs, remaining)));
      } catch (e) {
        if (!retryablePollError(e)) throw e;
        const wait = pollBackoffMs(++failures);
        if (deadline - Date.now() <= wait) throw e;
        await new Promise((resolve) => setTimeout(resolve, wait));
        continue;
      }
      failures = 0;
      if (last.state === "COMPLETE") return last;
    }
    return last;
  }

  /** waitForResult-ийн дуусах мөч (мс epoch): maxWaitMs > expiresAt > discovery sessionTtl > DEFAULT_MAX_WAIT_MS. */
  private async waitDeadline(opts?: { maxWaitMs?: number; expiresAt?: number }): Promise<number> {
    const now = Date.now();
    if (opts?.maxWaitMs !== undefined) return now + opts.maxWaitMs;
    if (opts?.expiresAt !== undefined && Number.isFinite(opts.expiresAt)) {
      // Хугацаа аль хэдийн өнгөрсөн ч нэг poll хийнэ — CA-ийн COMPLETE/TIMEOUT-ийг авна.
      return Math.max(opts.expiresAt + WAIT_GRACE_MS, now + 1_000);
    }
    // Session-ий төрөл (auth / sign) энд мэдэгдэхгүй — урт нь аюулгүй (CA хугацаа дууссан session-ийг өөрөө TIMEOUT
    // болгоно). Discovery унавал нөөц утга (алдаа биш).
    try {
      const t = asRecord(asRecord(await this.http.get("/.well-known/eid", DISCOVERY_TIMEOUT_MS)).sessionTtl);
      const sec = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);
      const ttl = Math.max(sec(t.auth), sec(t.sign)) * 1000;
      if (ttl > 0) return now + ttl + WAIT_GRACE_MS;
    } catch {
      // нөөц утга
    }
    return now + DEFAULT_MAX_WAIT_MS;
  }
}
