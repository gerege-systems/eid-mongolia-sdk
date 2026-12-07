// Hybrid-reference PDF (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4) — R-дүрмүүдийн НЭГ эх (ca-eidmongolia-mn
// docs/specs/hybrid-xref.md). Validator (validate/pdfobj.ts) ба signer-ийн уншигч (pdf/reader.ts) хоёулаа энэ функцуудыг
// дуудна: мөрийн дүрслэл нь өөр тул тэдгээрийг callback-аар өгнө. Spec өөрчлөгдвөл зөвхөн энд (ба дуудагчийн R1 задлалт)
// дахин тааруулна.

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
 * R2/R3 — /XRefStm-ийн мөрүүдийг тэр хэсгийн хүснэгтэд нийлүүлнэ: хүснэгтэд ашиглагдаж буй → хүснэгтийнх (stream-д өөр
 * ашиглагдаж буй мөр бол зөрчил → false); эс бөгөөс stream-д ашиглагдаж буй → stream-ийнх. Хүснэгтэд байхгүй, stream-д
 * free дугааруудыг stmFree-д нэмнэ (R4-т). Зөрчилгүй бол true.
 */
export function mergeHybrid<T>(stm: Iterable<[number, T]>, table: HybridTable<T>, stmFree: Set<number>): boolean {
  for (const [num, e] of stm) {
    const t = table.get(num);
    if (t !== undefined && table.inUse(t)) {
      if (table.inUse(e) && !table.same(e, t)) return false;
    } else if (table.inUse(e)) {
      table.set(num, e);
    } else if (!table.has(num)) {
      stmFree.add(num);
    }
  }
  return true;
}

/** /Prev гинжийн нэг хэсэг (шинээс хуучин руу) — R4-ийн шалгалтад. */
export interface HybridSection {
  stmFree: Set<number>;
  /** Энэ хэсэг (хүснэгт эсвэл /XRefStm) дугаарыг дурдсан эсэх (free ч). */
  mentions(num: number): boolean;
  /** Нийлүүлсний дараа ашиглагдаж буй эсэх. */
  inUse(num: number): boolean;
}

/**
 * R4 — шинэ хэсгүүдийн дурдаагүй, /XRefStm-д л free гэж бичигдсэн дугаар хуучин хэсэгт ашиглагдаж байвал true (татгалзана):
 * spec-ээр устгасан, stream-ийн free мөрийг алгасдаг уншигч (mobile, Java, digitorus) хуучин объектыг уншина.
 */
export function streamFreeHidesOlder(secs: HybridSection[]): boolean {
  for (let i = 0; i < secs.length; i++) {
    for (const num of secs[i]!.stmFree) {
      if (secs.slice(0, i).some((s) => s.mentions(num))) continue;
      if (secs.slice(i + 1).some((s) => s.inUse(num))) return true;
    }
  }
  return false;
}

/**
 * /XRefStm-ийн заасан stream-ийн толинд зөвшөөрөгдөх түлхүүрүүд (signer-ийн уншигч, хатуу): /Prev, /XRefStm г.м. нь spec-ээр
 * тооцогдохгүй боловч зарим уншигч (pdf.js) /Prev-ийг дагадаг тул уншигчид зөрөх эх үүсвэр — татгалзана.
 */
export const XREFSTM_KEYS: readonly string[] = ["Type", "Size", "W", "Index", "Length", "Filter", "DecodeParms"];

export function xrefStmKeysOK(keys: Iterable<string>): boolean {
  for (const k of keys) if (!XREFSTM_KEYS.includes(k)) return false;
  return true;
}
