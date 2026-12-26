// Засварын өмнөх/дараах шалгалт: PDF-д гарын үсэг эсвэл шифрлэлтийн ул мөр байгаа эсэх. Эвдэрсэн файлыг parser-аар
// уншиж болохгүй тул байтаар хайна: нэр бүрийг (`#xx` тайлж) бүх байрлалаас, object stream бүрийг задалж. Шийдэж чадахгүй
// бол SIGNATURE_UNDECIDED (fail-closed): засвар нь файлыг дахин бичдэг тул өмнөх гарын үсгийг эвдэнэ.
// Worker дотор ажиллана (dist/repair/scan.global.js → asset-ийн scan.js): timeoutMs, signal энд ч үйлчилнэ.

import { fromLatin1 } from "../pades/bytes.js";
import { zlibInflateStrict } from "../pades/pdf/inflate.js";

export type SignatureFinding =
  /** /Encrypt. */
  | "ENCRYPTED"
  /** Гарын үсгийн толь, /ByteRange, /Perms (DocMDP, UR3) эсвэл утгатай (/V) гарын үсгийн талбар. */
  | "SIGNED"
  /** Гарын үсэггүй гэдгийг батлах боломжгүй: задрахгүй object stream, эвдэрсэн талбар, /SigFlags AppendOnly. */
  | "SIGNATURE_UNDECIDED";

/** Бүх object stream-ийн задалсан нийт хэмжээний хязгаар; хэтэрвэл SIGNATURE_UNDECIDED. */
const MAX_INFLATE = 64 << 20;
/** Нэр ба утгынх нь хоорондох зай, тайлбарын дээд урт; хэтэрвэл SIGNATURE_UNDECIDED (нэр бүрээс EOF хүртэл гүйхгүй). */
const MAX_GAP = 256;
/** Хайдаг нэрс богино; үүнээс урт нэр таарахгүй. */
const MAX_NAME = 32;

const isSpace = (c: number): boolean => c === 0 || c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d || c === 0x20;
// ()<>[]{}/%
const isDelim = (c: number): boolean =>
  c === 0x28 || c === 0x29 || c === 0x3c || c === 0x3e || c === 0x5b || c === 0x5d || c === 0x7b || c === 0x7d || c === 0x2f || c === 0x25;

/** `at` дахь `/`-ээс эхлэх нэр (`#xx` тайлсан) ба түүний төгсгөл. */
function readName(b: Uint8Array, at: number): { name: string; end: number } {
  let name = "";
  let i = at + 1;
  while (i < b.length && name.length <= MAX_NAME && !isDelim(b[i]!) && !isSpace(b[i]!)) {
    if (b[i] === 0x23 && i + 2 < b.length) {
      const hex = String.fromCharCode(b[i + 1]!, b[i + 2]!);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        name += String.fromCharCode(parseInt(hex, 16));
        i += 3;
        continue;
      }
    }
    name += String.fromCharCode(b[i]!);
    i++;
  }
  return { name, end: i };
}

/** Зай ба тайлбарыг алгасна (`end` хүртэл). */
function skip(b: Uint8Array, i: number, end = b.length): number {
  for (;;) {
    while (i < end && isSpace(b[i]!)) i++;
    if (i >= end || b[i] !== 0x25) return i;
    while (i < end && b[i] !== 0x0a && b[i] !== 0x0d) i++;
  }
}

const stronger = (a: SignatureFinding | null, b: SignatureFinding | null): SignatureFinding | null =>
  a === null || (a === "SIGNATURE_UNDECIDED" && b !== null) ? b : a;

/** Гарын үсэг/шифрлэлтийн ул мөр (хамгийн хүчтэй нь), байхгүй бол null. */
export function findSignature(pdf: Uint8Array): SignatureFinding | null {
  const text = fromLatin1(pdf);
  const objStms: number[] = [];
  const names = scanNames(pdf, text, objStms);
  return names === null || names === "SIGNATURE_UNDECIDED" ? stronger(names, scanObjectStreams(pdf, text, objStms)) : names;
}

/** Нэр бүрээр. Мөр, тайлбар, stream доторх нэр ч тооцогдоно — буруу татгалзаж болох ч алдахгүй. `objStms` — /ObjStm-ийн байрлалууд. */
function scanNames(b: Uint8Array, text: string, objStms?: number[]): SignatureFinding | null {
  let found: SignatureFinding | null = null;
  let checkedTo = 0;
  for (let i = b.indexOf(0x2f); i >= 0; i = b.indexOf(0x2f, i + 1)) {
    const { name, end } = readName(b, i);
    if (name === "Encrypt") return "ENCRYPTED";
    if (name === "ByteRange" || name === "Perms") return "SIGNED";
    if (name === "ObjStm") objStms?.push(i);
    if (name !== "Type" && name !== "SigFlags" && name !== "FT") continue;
    const at = skip(b, end, Math.min(b.length, end + MAX_GAP));
    if (at === end + MAX_GAP) return "SIGNATURE_UNDECIDED";
    const value = b[at] === 0x2f ? readName(b, at).name : undefined;
    if (name === "Type") {
      if (value === "Sig" || value === "DocTimeStamp") return "SIGNED";
    } else if (name === "SigFlags") {
      // Бит 2 (AppendOnly) — «дахин бичвэл гарын үсэг хүчингүй болж болно» гэж файл өөрөө хэлсэн; лавлагаа — мэдэхгүй.
      const v = /^(\d+)(?![\d.])(\s+\d+\s+R)?/.exec(text.substr(at, 64));
      if (!v || v[2] !== undefined || Number(v[1]) & 2) found = "SIGNATURE_UNDECIDED";
    } else if (value === "Sig") {
      if (i < checkedTo) continue; // энэ объектыг аль хэдийн шалгасан
      const start = objectStart(text, i, checkedTo);
      checkedTo = objectEnd(text, i);
      const f = signatureFields(b, start, checkedTo);
      if (f === "value") return "SIGNED";
      if (f === "unknown") found = "SIGNATURE_UNDECIDED";
    }
  }
  return found;
}

/** `at`-ыг агуулсан объектын эхлэл (`N G obj` / `endobj`-ийн араас); `floor`-оос (өмнөх мужийн төгсгөл) цааш ухрахгүй. */
function objectStart(text: string, at: number, floor: number): number {
  const part = text.slice(floor, at);
  for (let k = part.lastIndexOf("obj"); k >= 0; k = k > 0 ? part.lastIndexOf("obj", k - 1) : -1) {
    if (/(?:\d\s*|end)$/.test(text.slice(Math.max(0, floor + k - 8), floor + k))) return floor + k + 3;
  }
  return floor;
}

function objectEnd(text: string, at: number): number {
  const re = /endobj|\d\s+obj/g;
  re.lastIndex = at;
  return re.exec(text)?.index ?? text.length;
}

interface Frame {
  dict: boolean;
  /** Сүүлийн түлхүүр; утга нь эхэлсэн бол undefined. */
  key: string | undefined;
  signature: boolean;
  value: boolean;
}

/**
 * Мужийн толинуудаас `/FT /Sig` талбар: value — нэг нь `/V`-тэй (null биш), empty — бүгд утгагүй, unknown — толь бүтэн
 * уншигдсангүй. Утга ба төрөл нь эцэг/хүү талбарт хуваагдсан бол энд харагдахгүй — тэр үед гарын үсгийн толь өөрөө олдоно.
 */
function signatureFields(b: Uint8Array, start: number, end: number): "value" | "empty" | "unknown" {
  const stack: Frame[] = [];
  let seen = false;
  /** Дээд толийн түлхүүрийн утга эхэллээ; түлхүүрийг буцаана. */
  const value = (isNull = false): string | undefined => {
    const top = stack[stack.length - 1];
    if (!top?.dict || top.key === undefined) return undefined;
    const key = top.key;
    top.key = undefined;
    if (key === "V" && !isNull) top.value = true;
    return key;
  };
  let i = start;
  for (;;) {
    i = skip(b, i, end);
    if (i >= end) break;
    const c = b[i]!;
    if (c === 0x2f) {
      const n = readName(b, i);
      i = n.end;
      const top = stack[stack.length - 1];
      if (top?.dict && top.key === undefined) top.key = n.name;
      else if (value() === "FT" && n.name === "Sig") top!.signature = true;
    } else if (c === 0x28) {
      value();
      let depth = 1;
      for (i++; i < end && depth > 0; i++) {
        if (b[i] === 0x5c) i++;
        else if (b[i] === 0x28) depth++;
        else if (b[i] === 0x29) depth--;
      }
      if (depth > 0) return "unknown";
    } else if ((c === 0x3c && b[i + 1] === 0x3c) || c === 0x5b) {
      value();
      stack.push({ dict: c === 0x3c, key: undefined, signature: false, value: false });
      i += c === 0x3c ? 2 : 1;
    } else if ((c === 0x3e && b[i + 1] === 0x3e) || c === 0x5d) {
      const f = stack.pop();
      if (!f || f.dict !== (c === 0x3e)) return "unknown";
      if (f.signature) {
        if (f.value) return "value";
        seen = true;
      }
      i += c === 0x3e ? 2 : 1;
    } else if (c === 0x3c) {
      value();
      while (i < end && b[i] !== 0x3e) i++;
      if (i >= end) return "unknown";
      i++;
    } else if (isDelim(c)) {
      return "unknown";
    } else {
      const s = i;
      while (i < end && !isDelim(b[i]!) && !isSpace(b[i]!)) i++;
      value(i - s === 4 && fromLatin1(b, s, i) === "null");
    }
  }
  return seen && stack.length === 0 ? "empty" : "unknown";
}

/**
 * Object stream бүрийг задалж доторх нэрсийг шалгана. Объект бүрийн толийг токеноор уншина: мөр, тайлбар доторх `stream`, `>>`
 * төөрөгдүүлэхгүй. Уншсан толинд хамаарахгүй `/ObjStm` нэр үлдвэл, эсвэл `endstream` алга бол шийдэгдээгүй. Байт бүр нэг л
 * удаа уншигдана (муж давхцахгүй).
 */
function scanObjectStreams(b: Uint8Array, text: string, objStms: number[]): SignatureFinding | null {
  /** `objStms`-ийн хэд нь шалгагдсан; дарааллаар таарах ёстой. */
  let read = 0;
  let left = MAX_INFLATE;
  let next = 0;
  for (const m of text.matchAll(/obj/g)) {
    const at = m.index;
    if (at < next || !/\d\s*$/.test(text.slice(Math.max(0, at - 8), at))) continue;
    const start = at + 3;
    const dict = dictEnd(b, start);
    next = dict.end;
    if (!dict.ok) {
      if (next >= b.length) return "SIGNATURE_UNDECIDED";
      continue;
    }
    let s = skip(b, next);
    next = s; // тайлбарыг дахин уншихгүй
    if (!text.startsWith("stream", s)) continue;
    const keys = names(b, start, dict.end);
    if (!keys.has("ObjStm") && !(keys.has("First") && keys.has("N"))) continue;
    if (objStms[read]! < start) return "SIGNATURE_UNDECIDED";
    while (objStms[read]! < dict.end) read++;
    s += 6;
    if (b[s] === 0x0d) s++;
    if (b[s] === 0x0a) s++;
    const e = text.indexOf("endstream", s);
    const filter = filterName(b, keys);
    if (e < 0 || filter === undefined) return "SIGNATURE_UNDECIDED";
    next = e;
    let data = b.subarray(s, e);
    if (filter !== "") {
      try {
        data = zlibInflateStrict(data, left);
      } catch {
        return "SIGNATURE_UNDECIDED";
      }
      left -= data.length;
    }
    // Гишүүд `obj` түлхүүр үггүй дараалсан — бүхэлд нь нэг муж.
    const found = scanNames(data, fromLatin1(data));
    if (found !== null) return found;
  }
  return read === objStms.length ? null : "SIGNATURE_UNDECIDED";
}

/** `at`-аас эхлэх толийн төгсгөл; `ok: false` — толь биш эсвэл эвдэрсэн, `end` нь хүрсэн байрлал. */
function dictEnd(b: Uint8Array, at: number): { ok: boolean; end: number } {
  /** Нээлттэй толь (true) ба массив (false). */
  const open: boolean[] = [];
  let i = skip(b, at);
  if (b[i] !== 0x3c || b[i + 1] !== 0x3c) return { ok: false, end: i };
  while (i < b.length) {
    const c = b[i]!;
    const twice = b[i + 1] === c;
    if (c === 0x28) {
      let depth = 1;
      for (i++; i < b.length && depth > 0; i++) {
        if (b[i] === 0x5c) i++;
        else if (b[i] === 0x28) depth++;
        else if (b[i] === 0x29) depth--;
      }
      if (depth > 0) break;
    } else if ((c === 0x3c && twice) || c === 0x5b) {
      open.push(c === 0x3c);
      i += c === 0x3c ? 2 : 1;
    } else if ((c === 0x3e && twice) || c === 0x5d) {
      if (open.pop() !== (c === 0x3e)) return { ok: false, end: i };
      i += c === 0x3e ? 2 : 1;
      if (open.length === 0) return { ok: true, end: i };
    } else if (c === 0x3c) {
      i = b.indexOf(0x3e, i) + 1;
      if (i === 0) break;
    } else if (c === 0x2f) {
      i = readName(b, i).end;
    } else if (isDelim(c)) {
      return { ok: false, end: i };
    } else {
      const s = i;
      while (i < b.length && !isDelim(b[i]!) && !isSpace(b[i]!)) i++;
      if (i - s === 6 && /^(?:endobj|stream)$/.test(fromLatin1(b, s, i))) return { ok: false, end: s };
    }
    i = skip(b, i);
  }
  return { ok: false, end: b.length };
}

/** Мужийн нэрс → нэрийн төгсгөлийн байрлал (сүүлийнх). */
function names(b: Uint8Array, start: number, end: number): Map<string, number> {
  const out = new Map<string, number>();
  const part = b.subarray(start, end);
  for (let i = part.indexOf(0x2f); i >= 0; i = part.indexOf(0x2f, i + 1)) {
    const n = readName(part, i);
    out.set(n.name, start + n.end);
  }
  return out;
}

/** "" — шүүлтүүргүй, "FlateDecode", эсвэл undefined — задлахгүй (өөр/олон шүүлтүүр, параметр, лавлагаа). */
function filterName(b: Uint8Array, dict: Map<string, number>): "" | "FlateDecode" | undefined {
  if (dict.has("DecodeParms")) return undefined;
  const at = dict.get("Filter");
  if (at === undefined) return "";
  let i = skip(b, at);
  const array = b[i] === 0x5b;
  if (array) i = skip(b, i + 1);
  if (b[i] !== 0x2f) return undefined;
  const n = readName(b, i);
  if (n.name !== "FlateDecode" || (array && b[skip(b, n.end)] !== 0x5d)) return undefined;
  return "FlateDecode";
}
