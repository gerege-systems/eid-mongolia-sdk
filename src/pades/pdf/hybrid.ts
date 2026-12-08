// Hybrid-reference PDF (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4) ба xref мөрийн хязгаар — R-дүрмүүдийн НЭГ эх
// (ca-eidmongolia-mn docs/specs/hybrid-xref.md, CA validator server/internal/validate/pdfobj.go-ийн порт). Validator
// (validate/pdfobj.ts) эдгээрийг дуудна; signer-ийн уншигч (pdf/reader.ts) ба extract xref-ээ validator-ийн openView-оос
// авдаг тул ижил дүрмээр нээнэ/татгалзана. Мөрийн дүрслэл дуудагчийнх тул callback-аар өгнө.

/** Объектын дугаарын хязгаар (Go maxObjectNumber). */
export const MAX_OBJECT_NUMBER = 1 << 23;

/**
 * xref stream-ийн мөрийн хязгаар (R1, бүх xref stream): төрөл 1 — үе ≤ 65535; төрөл 2 — ObjStm-ийн дугаар ба доторх
 * дараалал < MAX_OBJECT_NUMBER (өөр уншигч 16/32 битээр тайрч өөр объект руу хүрэхгүй). Төрөл 0 үргэлж зөв.
 */
export function xrefRowOK(kind: number, f2: number, f3: number): boolean {
  if (kind === 1) return f3 <= 65535;
  if (kind === 2) return f2 < MAX_OBJECT_NUMBER && f3 < MAX_OBJECT_NUMBER;
  return kind === 0;
}

/**
 * /XRefStm-ийн заасан stream-ийн толинд зөвшөөрөгдөх түлхүүрүүд. /Prev /Root /Info /ID нь тухайн хэсгийн trailer-ийнхтэй
 * яг ижил байх ёстой (Word хуулдаг; /Prev-ийг pdf.js дагадаг); /Size ≤ trailer-ийн /Size-ийг дуудагч шалгана (Word нэгээр
 * бага бичдэг). /Encrypt, /XRefStm г.м. бусад түлхүүр үгүй.
 */
export const HYBRID_STM_KEYS: readonly string[] = ["Type", "Size", "W", "Index", "Length", "Filter", "DecodeParms", "Prev", "Root", "Info", "ID"];
const HYBRID_STM_TRAILER_KEYS: readonly string[] = ["Prev", "Root", "Info", "ID"];

/** R1 — stream-ийн толь: зөвхөн HYBRID_STM_KEYS; same(k) — k байхгүй эсвэл trailer-ийнхтэй ижил. */
export function hybridStmDictOK(keys: Iterable<string>, same: (k: string) => boolean): boolean {
  for (const k of keys) if (!HYBRID_STM_KEYS.includes(k)) return false;
  return HYBRID_STM_TRAILER_KEYS.every(same);
}

/** Нэг classic хэсгийн хүснэгтийн мөрүүд (дуудагчийн дүрслэлээр). */
export interface HybridTable<T> {
  /** Хүснэгтийн мөр (байхгүй бол undefined). */
  get(num: number): T | undefined;
  /** Хүснэгтэд (free ч) бичигдсэн эсэх. */
  has(num: number): boolean;
  set(num: number, e: T): void;
  inUse(e: T): boolean;
  /** Хоёр ашиглагдаж буй мөр яг ижил (байрлал, үе, ObjStm/доторх дараалал). */
  same(a: T, b: T): boolean;
}

/**
 * R2/R3 — нэг хэсгийн /XRefStm-ийн мөрүүдийг хүснэгтэд нийлүүлнэ:
 *   - хүснэгтэд ашиглагдаж буй → хүснэгтийнх; stream-д өөр ашиглагдаж буй мөр бол зөрчил (shadow);
 *   - хүснэгтэд free (f / n байрлал 0), stream-д ашиглагдаж буй → зөрчил (spec stream-ийг, pdf.js free-г сонгоно);
 *   - хүснэгтэд байхгүй, stream-д ашиглагдаж буй → stream-ийнх;
 *   - хүснэгтэд байхгүй, stream-д free → stmFree-д (R4; дуудагч мөрийг хэсэгт нэмнэ).
 * Зөрчилгүй бол true.
 */
export function mergeHybrid<T>(stm: Iterable<[number, T]>, table: HybridTable<T>, stmFree: Set<number>): boolean {
  for (const [num, e] of stm) {
    const t = table.get(num);
    const inTable = table.has(num);
    if (t !== undefined && table.inUse(t)) {
      if (table.inUse(e) && !table.same(e, t)) return false;
    } else if (inTable && table.inUse(e)) {
      return false;
    } else if (table.inUse(e)) {
      table.set(num, e);
    } else if (!inTable) {
      stmFree.add(num);
    }
  }
  return true;
}

/** /Prev гинжийн нэг хэсэг (шинээс хуучин руу) — R4-ийн шалгалтад. */
export interface HybridSection {
  stmFree: Set<number>;
  /** Нийлүүлсэн xref-ийн мөрийг энэ хэсэг өгсөн (шинэ хэсэг дурдаагүй). */
  winner(num: number): boolean;
  /** Энэ хэсэгт ашиглагдаж буй дугаарууд. */
  inUseNums(): Iterable<number>;
}

/**
 * R4 — нийлүүлсэн xref-ийн мөрийг өгсөн хэсгийн /XRefStm-д л free гэж бичигдсэн дугаар хуучин хэсэгт ашиглагдаж байвал true
 * (татгалзана): spec-ээр null, stream-ийн free мөрийг алгасдаг уншигч (mobile, Java) хуучин объектыг уншина. Шугаман:
 * хуучнаас шинэ рүү ашиглагдаж буй дугаарын олонлог.
 */
export function streamFreeHidesOlder(secs: HybridSection[]): boolean {
  const older = new Set<number>();
  for (let i = secs.length - 1; i >= 0; i--) {
    const sec = secs[i]!;
    for (const num of sec.stmFree) if (sec.winner(num) && older.has(num)) return true;
    for (const num of sec.inUseNums()) older.add(num);
  }
  return false;
}
