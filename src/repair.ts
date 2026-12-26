// @gerege-systems/eid-mongolia-sdk/repair — файлын бүтэц нь эвдэрсэн PDF-ийг ХӨТӨЧ ДОТОР засна (qpdf WASM).
//
// Баримт сервер рүү ОЧИХГҮЙ (/pades, /convert-тэй ижил зарчим). Засдаг зүйл: буруу xref байрлал, trailer-ийн буруу /Size,
// %PDF толгойн өмнөх илүү байт. Харагдах зүйл алдагдаагүй, солигдоогүй гэдэг нь батлагдвал л засна, үгүй бол татгалзана. qpdf файлыг ДАХИН бичдэг: гаралт нь эх файл биш, шинэ байтууд — гарын үсэг ЗАССАН ХУУЛБАР
// дээр зурагдана. Тиймээс гарын үсэгтэй, шифрлэгдсэн эсвэл аль нь болохыг батлах боломжгүй файлаас татгалзана.
//
// /pades энэ entry-г import хийхгүй: checkStructure ба бүх precheck хэвээр, засах эсэхийг апп өөрөө шийднэ.

import { toHex } from "./pades/bytes.js";
import { MAX_INPUT_BYTES } from "./pades/limits.js";
import { Incremental } from "./pades/pdf/incremental.js";
import { checkStructure } from "./pades/pdf/nesting.js";
import { walkPages } from "./pades/pdf/pagetree.js";
export { findSignature, type SignatureFinding } from "./repair/scan.js";

/** Оролт ба гаралтын дээд хэмжээ — `/pades` `prepare`-ийнхтэй ижил (10 223 616 байт). */
export const MAX_REPAIR_BYTES = MAX_INPUT_BYTES;

/** `timeoutMs`-ийн анхдагч утга. */
export const DEFAULT_REPAIR_TIMEOUT_MS = 30_000;

/** Гаралт хязгаарын энэ хэсгээс хэтэрвэл `PDF_NEAR_LIMIT` (/convert-тэй ижил). */
const NEAR_LIMIT = 0.9;

export type RepairErrorCode =
  /** `window`/`Worker`/`WebAssembly` алга (Node, хуучин хөтөч). */
  | "UNSUPPORTED_ENVIRONMENT"
  /** Оролт `MAX_REPAIR_BYTES`-аас их эсвэл хоосон. */
  | "INPUT_TOO_LARGE"
  /** Засварласан хуулбар `MAX_REPAIR_BYTES`-аас их. */
  | "OUTPUT_TOO_LARGE"
  /** `assetsBase`-ийн manifest/asset татагдсангүй, таарсангүй, worker эсвэл wasm ачаалагдсангүй (CSP). */
  | "ASSETS_UNAVAILABLE"
  /** Гарын үсэгтэй (эсвэл certification/usage-rights-тэй) баримт — засвар нь гарын үсгийг эвдэнэ. */
  | "SIGNED"
  /** Шифрлэгдсэн баримт. */
  | "ENCRYPTED"
  /** Гарын үсэггүй гэдгийг батлах боломжгүй — засахгүй. */
  | "SIGNATURE_UNDECIDED"
  /** Хуудас, эсвэл баримтаас (Root, Info) лавласан объект файлд алга, агуулга гэмтсэн (тасарсан файл), эсвэл qpdf үл мэдэгдэх гэмтэл мэдээлсэн. */
  | "CONTENT_LOST"
  /** Xref сэргээх үед аль хувилбар хүчинтэй нь тодорхойгүй: объект давхардсан, олон хувилбартай, эсвэл задгай хавсаргасан PDF-тэй. */
  | "REVISION_UNDECIDED"
  /** `timeoutMs`-д дууссангүй. */
  | "TIMEOUT"
  /** qpdf засаж чадсангүй (PDF биш, хуудасны мод алга), эсвэл гаралт SDK-ийн бүтцийн шалгалтад тэнцсэнгүй. */
  | "REPAIR_FAILED";

/** /repair-ийн алдаа. Цуцлалт (`signal`) нь `DOMException` `AbortError` — энэ биш. */
export class RepairError extends Error {
  constructor(
    readonly code: RepairErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(`${code}: ${message}`);
    this.name = "RepairError";
    if (options?.cause !== undefined) (this as { cause?: unknown }).cause = options.cause;
  }

  /** Сүлжээ/asset-ийн түр алдаа — дахин оролдох утгатай. */
  get retryable(): boolean {
    return this.code === "ASSETS_UNAVAILABLE";
  }
}

export type RepairWarning =
  /** ҮРГЭЛЖ байна: `pdf` нь эх файл биш, дахин бичсэн хуулбар — гарын үсэг энэ хуулбарын байт дээр зурагдана. */
  | { code: "REPAIRED_COPY"; message: string }
  /**
   * qpdf-ийн мэдээлсэн гэмтэл: `count` — нийт, `details` — эхний 20 (англи; баримтын хэсэг агуулж болно — логлохгүй).
   * `%PDF`-ийн өмнөх илүү байтыг qpdf мэдээлдэггүй: энэ анхааруулга байхгүй нь файл эвдрээгүй гэсэн үг биш.
   */
  | { code: "DAMAGE_REPAIRED"; count: number; details: string[]; message: string }
  /** Хуулбар гарын үсгийн хязгаарт (`/pades` `prepare`) ойрхон. */
  | { code: "PDF_NEAR_LIMIT"; bytes: number; limit: number; message: string };

export interface RepairPdfOptions {
  /** `eid-mongolia-repair-assets`-ийн гаралтын хавтасны URL (`manifest.json`-той), хуудастай нэг origin, ж: "/eid-repair/". */
  assetsBase: string;
  /** Цуцлах: таталт зогсож, worker устана. */
  signal?: AbortSignal;
  /** Worker-ийн ажиллах дээд хугацаа, гарын үсгийн хайлт орно (анхдагч 30 000 мс; asset татах хугацаа орохгүй). Хэтэрвэл worker устаж `TIMEOUT`. */
  timeoutMs?: number;
}

export interface RepairPdfResult {
  /** Засварласан ХУУЛБАР — иргэнд үүнийг харуулж, `/pades`-д үүнийг өгнө. */
  pdf: Uint8Array;
  pages: number;
  warnings: RepairWarning[];
}

// ── asset ────────────────────────────────────────────────────────────────────────────────────

const ASSETS = ["eid-repair.worker.js", "scan.js", "qpdf.js", "qpdf.wasm"] as const;

interface Manifest {
  dir: string;
  files: Record<(typeof ASSETS)[number], { bytes: number; sha256: string }>;
}

function parseManifest(v: unknown): Manifest {
  const m = v as (Partial<Manifest> & { format?: unknown; engine?: unknown }) | null;
  const ok =
    m !== null && typeof m === "object" && m.format === 1 && m.engine === "qpdf" &&
    typeof m.dir === "string" && /^qpdf-[0-9A-Za-z.-]+\/$/.test(m.dir) &&
    ASSETS.every((a) => {
      const f = m.files?.[a];
      return f && Number.isSafeInteger(f.bytes) && f.bytes > 0 && /^[0-9a-f]{64}$/.test(f.sha256);
    });
  if (!ok) throw new RepairError("ASSETS_UNAVAILABLE", "manifest.json буруу — `eid-mongolia-repair-assets`-ээр дахин үүсгэ");
  return m as Manifest;
}

function base(assetsBase: string): string {
  if (typeof assetsBase !== "string" || assetsBase === "") throw new TypeError("assetsBase заавал");
  return new URL(assetsBase.endsWith("/") ? assetsBase : assetsBase + "/", globalThis.location?.href).href;
}

function abortError(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("Цуцлагдсан", "AbortError");
}

async function download<T>(url: string, name: string, init: RequestInit, read: (r: Response) => Promise<T>): Promise<T> {
  try {
    const res = await fetch(url, init);
    if (!res.ok) throw new RepairError("ASSETS_UNAVAILABLE", `${name} HTTP ${res.status}`);
    return await read(res);
  } catch (e) {
    if (init.signal?.aborted) throw abortError(init.signal);
    if (e instanceof RepairError) throw e;
    throw new RepairError("ASSETS_UNAVAILABLE", `${name} татагдсангүй`, { cause: e });
  }
}

async function loadAssets(root: string, signal?: AbortSignal): Promise<{ worker: string; wasm: ArrayBuffer }> {
  const m = parseManifest(await download(root + "manifest.json", "manifest.json", { cache: "no-cache", signal }, (r) => r.json()));
  const want = m.files["qpdf.wasm"];
  const wasm = await download(root + m.dir + "qpdf.wasm", "qpdf.wasm", { signal }, (r) => r.arrayBuffer());
  // crypto.subtle зөвхөн secure context-д; үгүй бол хэмжээгээр.
  const subtle = globalThis.crypto?.subtle;
  if (wasm.byteLength !== want.bytes || (subtle && toHex(new Uint8Array(await subtle.digest("SHA-256", wasm))) !== want.sha256)) {
    throw new RepairError("ASSETS_UNAVAILABLE", "qpdf.wasm manifest-тэй таарсангүй");
  }
  return { worker: root + m.dir + "eid-repair.worker.js", wasm };
}

// ── worker (файл бүрд шинэ) ───────────────────────────────────────────────────────────────────

interface Done {
  type: "done";
  /** Worker оролт, гаралтыг `findSignature`-аар шалгаж, цэвэр гарсан. */
  scanned: true;
  pdf: ArrayBuffer;
  pages: number;
  warnings: number;
  message: string;
}
type Reply = Done | { type: "refused"; code: RepairErrorCode; message: string } | { type: "load-error"; message: string };

const REFUSED: Partial<Record<RepairErrorCode, string>> = {
  SIGNED: "баримт гарын үсэгтэй — засвар гарын үсгийг эвдэнэ",
  ENCRYPTED: "баримт шифрлэгдсэн",
  SIGNATURE_UNDECIDED: "баримт гарын үсэггүй гэдгийг батлах боломжгүй",
  CONTENT_LOST: "баримтын хуудас эсвэл агуулгын хэсэг алга, гэмтсэн — засвал дутуу баримт гарна",
  REVISION_UNDECIDED: "баримтын аль хувилбар хүчинтэйг тодорхойлох боломжгүй",
  OUTPUT_TOO_LARGE: `засварласан хуулбар ${MAX_REPAIR_BYTES} байтаас их`,
  REPAIR_FAILED: "qpdf засаж чадсангүй",
};

const refused = (code: RepairErrorCode, cause?: unknown): RepairError => new RepairError(code, REFUSED[code] ?? code, { cause });

function runWorker(url: string, wasm: ArrayBuffer, pdf: Uint8Array, signal: AbortSignal | undefined, timeoutMs: number): Promise<Done> {
  return new Promise((resolve, reject) => {
    let w: Worker;
    try {
      w = new Worker(url);
    } catch (e) {
      // Өөр origin эсвэл worker-src.
      return reject(new RepairError("ASSETS_UNAVAILABLE", "worker ачаалагдсангүй", { cause: e }));
    }
    const stop = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      w.onmessage = w.onerror = null;
      w.terminate();
    };
    const fail = (e: unknown): void => {
      stop();
      reject(e);
    };
    const onAbort = (): void => fail(abortError(signal!));
    const timer = setTimeout(() => fail(new RepairError("TIMEOUT", `${timeoutMs} мс-д дууссангүй`)), timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    // Worker өөрийн алдааг мессежээр мэдээлдэг; энд зөвхөн скрипт нь ачаалагдаагүй тохиолдол ирнэ.
    w.onerror = (e) => fail(new RepairError("ASSETS_UNAVAILABLE", "worker ачаалагдсангүй", { cause: e.message }));
    w.onmessage = (e: MessageEvent<Reply>) => {
      const r = e.data;
      if (r.type === "done") {
        stop();
        resolve(r);
      } else if (r.type === "refused") fail(refused(r.code, r.message));
      else fail(new RepairError("ASSETS_UNAVAILABLE", "qpdf ачаалагдсангүй (worker-ийн CSP: script-src 'self' 'wasm-unsafe-eval')", { cause: r.message }));
    };
    const input = pdf.slice().buffer;
    w.postMessage({ wasm, pdf: input, maxOutput: MAX_REPAIR_BYTES }, [wasm, input]);
  });
}

// ── гаралт ───────────────────────────────────────────────────────────────────────────────────

/** wasm-ийн гаралтад итгэхгүй: `/pades`-ийн ижил бүтцийн шалгалт ба уншигчаар дахин шалгана (гарын үсгийн хайлт — worker-т). */
function checkOutput(pdf: Uint8Array, pages: number): void {
  if (pdf.length > MAX_REPAIR_BYTES) throw refused("OUTPUT_TOO_LARGE");
  let n = 0;
  try {
    checkStructure(pdf);
    walkPages(new Incremental(pdf).root().key("Pages"), () => {
      n++;
      return n <= 1 << 16;
    });
  } catch (e) {
    throw new RepairError("REPAIR_FAILED", "засварласан PDF бүтцийн шалгалтад тэнцсэнгүй", { cause: e });
  }
  if (n === 0 || n !== pages) throw new RepairError("REPAIR_FAILED", `засварласан PDF-ийн хуудасны тоо таарсангүй (${n}, qpdf ${pages})`);
}

function warningsOf(r: Done, bytes: number): RepairWarning[] {
  const out: RepairWarning[] = [
    { code: "REPAIRED_COPY", message: "Энэ нь эх файлын засварласан хуулбар — гарын үсэг эх файлд биш, энэ хуулбарт зурагдана" },
  ];
  if (r.warnings > 0) {
    const details = r.message.split("\n").filter((l) => l !== "");
    out.push({ code: "DAMAGE_REPAIRED", count: r.warnings, details, message: `Файлын бүтцийн ${r.warnings} гэмтэл илэрсэн` });
  }
  const limit = MAX_REPAIR_BYTES;
  if (bytes > limit * NEAR_LIMIT) out.push({ code: "PDF_NEAR_LIMIT", bytes, limit, message: `PDF ${bytes} байт — гарын үсгийн хязгаарт (${limit}) ойрхон` });
  return out;
}

// ── үндсэн функц ─────────────────────────────────────────────────────────────────────────────

/**
 * Бүтэц нь эвдэрсэн PDF-ийн засварласан ХУУЛБАРЫГ хөтөч дотор гаргана. Файл хаашаа ч илгээгдэхгүй.
 *
 * Гарын үсэг эх файлд биш, буцаасан `pdf`-ийн байт дээр зурагдана: иргэнд засварласан гэдгийг хэлж, хуулбарыг ХАРУУЛЖ,
 * зөвшөөрүүлсний дараа л `/pades`-д өг. `/pades` эх файлыг `PDF_INVALID` гэсэн үед л дууд. Алдагдсан хуудас, тодорхойгүй
 * хувилбартай файлаас татгалзана, гэвч хуудсыг ЗУРЖ харьцуулдаггүй: апп эх файл, хуулбар хоёрын хуудсыг харьцуулах, эсвэл
 * иргэнээр хуулбарыг хянуулах ЗААВАЛ.
 *
 * Хоосон (утгагүй) гарын үсгийн талбар саад болохгүй, хуулбарт хэвээр үлдэнэ.
 *
 * @throws {RepairError} {@link RepairErrorCode}
 * @throws {DOMException} `AbortError` — `signal` цуцлагдвал.
 */
export async function repairPdf(file: Blob | Uint8Array, opts: RepairPdfOptions): Promise<RepairPdfResult> {
  const { signal, timeoutMs = DEFAULT_REPAIR_TIMEOUT_MS } = opts;
  if (signal?.aborted) throw abortError(signal);
  if (!(timeoutMs > 0 && timeoutMs <= 0x7fffffff)) throw new RangeError("timeoutMs буруу");
  if (typeof Worker === "undefined" || typeof WebAssembly === "undefined" || typeof window === "undefined") {
    throw new RepairError("UNSUPPORTED_ENVIRONMENT", "зөвхөн хөтөч (Worker + WebAssembly)");
  }
  const root = base(opts.assetsBase);
  const size = file instanceof Blob ? file.size : file.byteLength;
  if (size === 0 || size > MAX_REPAIR_BYTES) throw new RepairError("INPUT_TOO_LARGE", `PDF 1 – ${MAX_REPAIR_BYTES} байт байх ёстой`);
  const input = file instanceof Blob ? new Uint8Array(await file.arrayBuffer()) : file;
  const { worker, wasm } = await loadAssets(root, signal);
  if (signal?.aborted) throw abortError(signal);
  const done = await runWorker(worker, wasm, input, signal, timeoutMs);
  if (done.scanned !== true) throw refused("REPAIR_FAILED", "worker гарын үсгийн шалгалт хийгээгүй");
  const pdf = new Uint8Array(done.pdf);
  checkOutput(pdf, done.pages);
  return { pdf, pages: done.pages, warnings: warningsOf(done, pdf.length) };
}
