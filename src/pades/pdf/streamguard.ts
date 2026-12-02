// StreamGuard — Go SDK pades/internal/pdfwork StreamGuard-ийн порт (v0.33.0, corpus v16): уншигч stream-ийг (Value.Reader /
// streamData) уншихаас өмнө толгойн /Length /Filter /DecodeParms-ийг шалгана. Энэ SDK-ийн уншигч лавлагааг кэшлэж,
// ObjStm-ийг нэг удаа задалдаг тул Go-ийн ажлын асуудал энд байхгүй ч ДҮГНЭЛТ ба бичсэн байт Go-той ижил байх ёстой:
// аюултай гэж тооцсон stream-ийг дуудагч Go шиг алгасна (DSS — нотолгоо алга; complete-ийн хуучин DSS — агуулгаар
// давхардлыг танихгүй; дардас — уншигдахгүй, PDF_INVALID).
//
// Stream аюултай:
//   - /Length, /Filter эсвэл /DecodeParms (гүн ≤ 32) object stream доторх объект руу заасан (xref-ийн inStream мөрийн дугаар);
//   - /Filter эсвэл /DecodeParms дотор ямар ч шууд бус лавлагаа (гүн > 32 — мөн);
//   - /DecodeParms-ийн параметрийн толь /Predictor-тэй бөгөөд энэ нь шууд бүхэл 1 биш (массивын гүн > 4 — мөн);
//   - /Length нь энгийн объект руу заасан лавлагаа бөгөөд түүнийг уншихад 4 KiB-аас их байт (Go-ийн 64 байтын уншилтын
//     хэсгээр тоолсон) зарцуулна эсвэл утга нь бүхэл биш.
// Бусад түлхүүр (/Resources, /Type …) хамаагүй.

import { PInt, PRef, PStream, isOOM, type PObj, type Reader, type Value } from "./reader.js";

/** Шууд бус /Length-ийн объектыг уншихад зарцуулах дээд байт (Go maxLengthObjBytes). */
const MAX_LENGTH_OBJ_BYTES = 4 << 10;
/** Go pdfwork readQuantum: уншигч нэг удаад 64 байт уншдаг тул зардал 64-ийн үржвэрт дээшээ бүхэлдэнэ. */
const READ_QUANTUM = 64;

export class StreamGuard {
  /** object stream доторх объектын дугаарууд (xref-ийн inStream мөр, ptr.id). */
  private readonly inStream = new Set<number>();
  /** шууд бус /Length-ийн объект (дугаар) → зөвшөөрөгдөх эсэх (нэг удаа хэмжинэ). */
  private readonly length = new Map<number, boolean>();

  constructor(private readonly r: Reader) {
    for (const e of r.xref) if (e.inStream) this.inStream.add(e.ptr.id);
  }

  /** v нь уншигч уншиж болохгүй stream (дээрх дүрэм). Stream биш бол false. */
  unsafe(v: Value): boolean {
    if (!(v.data instanceof PStream)) return false;
    const hdr = v.data.hdr;
    for (const k of ["Length", "Filter", "DecodeParms"]) if (hdr.has(k) && this.refsInto(hdr.get(k)!, 0)) return true;
    for (const k of ["Filter", "DecodeParms"]) if (hdr.has(k) && hasRef(hdr.get(k)!, 0)) return true;
    if (hdr.has("DecodeParms") && predictor(hdr.get("DecodeParms")!, 0)) return true;
    const l = hdr.get("Length");
    if (l instanceof PRef) {
      let ok = this.length.get(l.id);
      if (ok === undefined) {
        ok = this.measureLength(v, l);
        this.length.set(l.id, ok);
      }
      if (!ok) return true;
    }
    return false;
  }

  /** Go measureLength: шууд бус /Length-ийг уншихад ≤ 4 KiB, утга нь бүхэл. */
  private measureLength(v: Value, ref: PRef): boolean {
    let len: Value;
    try {
      len = v.key("Length");
    } catch (e) {
      if (isOOM(e)) throw e;
      return false;
    }
    if (len.kind() !== "int") return false;
    const n = this.r.objectBytes(ref);
    return n !== undefined && Math.ceil(n / READ_QUANTUM) * READ_QUANTUM <= MAX_LENGTH_OBJ_BYTES;
  }

  /** Go refsInto: x (толь, массив, гүн ≤ 32) дотор object stream доторх объект руу заасан лавлагаа. */
  private refsInto(x: PObj, depth: number): boolean {
    if (depth > 32) return false;
    if (x instanceof PRef) return this.inStream.has(x.id);
    if (x instanceof Map) {
      for (const e of x.values()) if (this.refsInto(e, depth + 1)) return true;
    } else if (Array.isArray(x)) {
      for (const e of x) if (this.refsInto(e, depth + 1)) return true;
    }
    return false;
  }
}

/** Go hasRef: x нь лавлагаа эсвэл (толь, массив) дотроо лавлагаатай; гүн > 32 — true. */
function hasRef(x: PObj, depth: number): boolean {
  if (depth > 32) return true;
  if (x instanceof PRef) return true;
  if (x instanceof Map) {
    for (const e of x.values()) if (hasRef(e, depth + 1)) return true;
  } else if (Array.isArray(x)) {
    for (const e of x) if (hasRef(e, depth + 1)) return true;
  }
  return false;
}

/** Go predictor: x дахь параметрийн толь (өөрөө эсвэл массивын элемент, гүн ≤ 4) /Predictor-тэй, утга нь бүхэл 1 биш. */
function predictor(x: PObj, depth: number): boolean {
  if (depth > 4) return true;
  if (x instanceof Map) {
    if (!x.has("Predictor")) return false;
    const p = x.get("Predictor");
    return !(p instanceof PInt && p.v === 1n);
  }
  if (Array.isArray(x)) {
    for (const e of x) if (predictor(e, depth + 1)) return true;
  }
  return false;
}
