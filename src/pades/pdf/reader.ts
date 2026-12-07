// PDF уншигч — Go reference-ийн ашигладаг github.com/digitorus/pdf v0.1.2-ийн (read.go, lex.go) зан төлөвийн 1:1 порт.
// Байт-ижил гаралтын тулд түүний онцлогуудыг хадгална: dict-ийн null утгатай түлхүүр Keys()-д үлдэнэ, Keys() байтын
// эрэмбээр, Value нь «эх объектын заагч»-тай (ptr) — serialize шууд утгыг дахин бичиж, өөр объектынхыг "N G R"
// заалтаар үлдээнэ; xref table (Prev гинж, /Size-аар таслах), xref stream (Prev гинж, /W, /Index, PNG Up predictor),
// object stream (/Extends). Шифрлэлтийг уншихгүй (Prepare өмнө нь PDF_ENCRYPTED буцаана).
// Hybrid-reference (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4): digitorus /XRefStm-ийг уншдаггүй — энд
// validator-ийн дүрмээр (pdf/hybrid.ts — R-дүрмийн нэг эх) нийлүүлж, validator татгалзах файлыг уншихаас татгалзана
// (ca-eidmongolia-mn docs/specs/hybrid-xref.md R1–R4): signer validator-ийн хүчингүй гэх файлд хэзээ ч гарын үсэг зурахгүй.

import { fromLatin1 } from "../bytes.js";
import { mergeHybrid, streamFreeHidesOlder, xrefStmKeysOK, type HybridSection } from "./hybrid.js";
import { InflateLimitError, zlibInflate } from "./inflate.js";

export class PdfError extends Error {}

/**
 * Нэг Reader-ийн ажлын төсөв (MAX_DOC_INFLATE) дууссан — «задрахгүй stream» биш: урьдчилсан шалгалт (nesting.ts
 * checkObjStmGraph / checkObjStmIds) үүнийг алгасахгүй, StructureError болгоно (Go pdfwork.LimitError, fail-closed).
 */
export class WorkLimitError extends PdfError {}

/** PNG predictor-ийн /Columns-ийн дээд утга (Go validate maxStreamColumns = 2^20; checkStructure мөн хязгаарлана). */
export const MAX_PREDICTOR_COLUMNS = 1 << 20;

/**
 * Санах ой дууссан (V8 RangeError: «Invalid array length», «Array buffer allocation failed» …) эсэх — дуудлагын стек
 * хэтэрсэнээс (бас RangeError) бусад. Ийм алдааг «задрахгүй баримт» / «алгасах» гэж залгихгүй, дамжуулна.
 */
export function isOOM(e: unknown): boolean {
  return e instanceof RangeError && !/call stack/i.test(e.message);
}

/** Нэг Reader-ийн (нэг баримт) нийт FlateDecode тайлалтын төсөв (xref stream, ObjStm, DSS …; .NET MaxDocInflate). */
export const MAX_DOC_INFLATE = 256 << 20;
/** Нэг stream-ийн тайлсан хэмжээний дээд хязгаар. */
const MAX_STREAM_INFLATE = 64 << 20;
/** xref /Prev гинжийн дээд урт — хэсгийн тоо (Go validate maxXrefSections). */
export const MAX_XREF_SECTIONS = 128;
/** xref stream-ийн мөрийн нийт тоо: max(/Size, 2^21) (Go maxXrefSize). */
const MAX_XREF_ROWS = 1 << 21;
/** /XRefStm stream-ийн объектын дугаарын хязгаар (validate MAX_OBJECT_NUMBER). */
const MAX_HYBRID_OBJECT = 1 << 23;

/** Хүснэгтийн дэд хэсгүүд [эхлэл, тоо] → «дугаар хүснэгтэд бичигдсэн эсэх» (нийлүүлсэн муж дээр хоёртын хайлт). */
function inRanges(ranges: [number, number][]): (num: number) => boolean {
  const iv = ranges.filter(([, n]) => n > 0).map(([s, n]): [number, number] => [s, s + n]).sort((a, b) => a[0] - b[0]);
  const m: [number, number][] = [];
  for (const r of iv) {
    const last = m[m.length - 1];
    if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
    else m.push(r);
  }
  return (num) => {
    let lo = 0;
    let hi = m.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const [s, e] = m[mid]!;
      if (num < s) hi = mid - 1;
      else if (num >= e) lo = mid + 1;
      else return true;
    }
    return false;
  };
}

/** Мөр ашиглагдаж буй эсэх (хүснэгтийн «n» байрлал 0 = free, validator useEnt). */
const xrefInUse = (e: Xref | null): boolean => e !== null && (e.inStream || e.offset !== 0);
const xrefSame = (a: Xref | null, b: Xref | null): boolean =>
  a !== null && b !== null && a.inStream === b.inStream && a.offset === b.offset && a.ptr.gen === b.ptr.gen && a.stream.id === b.stream.id;

export interface ObjPtr {
  id: number;
  gen: number;
}

export const NO_PTR: ObjPtr = { id: 0, gen: 0 };

/** PDF integer (Go int64). */
export class PInt {
  constructor(readonly v: bigint) {}
}
/** PDF real (Go float64). */
export class PReal {
  constructor(readonly v: number) {}
}
/** PDF string — байт (literal escape тайлсан / hex тайлсан). */
export class PStr {
  constructor(readonly b: Uint8Array) {}
}
/** PDF name — байт бүр нэг тэмдэгт (latin1), #xx тайлсан. */
export class PName {
  constructor(readonly n: string) {}
}
export class PRef {
  constructor(
    readonly id: number,
    readonly gen: number,
  ) {}
}
export class PKeyword {
  constructor(readonly k: string) {}
}
export type PDict = Map<string, PObj>;
export class PStream {
  constructor(
    readonly hdr: PDict,
    readonly ptr: ObjPtr,
    readonly offset: number,
  ) {}
}
export type PObj = null | boolean | PInt | PReal | PStr | PName | PDict | PObj[] | PRef | PStream;

class ObjDef {
  constructor(
    readonly ptr: ObjPtr,
    readonly obj: PObj,
  ) {}
}

const EOF_TOKEN = Symbol("eof");
type Token = PObj | PKeyword | ObjDef | typeof EOF_TOKEN;

/** NUL-гүй хоосон зай (validate isGapSpace): /XRefStm-ийн заасан объектын эхлэлийг олоход. */
const isGapSpace = (c: number): boolean => c === 9 || c === 10 || c === 12 || c === 13 || c === 32;
const isSpace = (c: number): boolean => c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32;
const isDelim = (c: number): boolean =>
  c === 0x3c || c === 0x3e || c === 0x28 || c === 0x29 || c === 0x5b || c === 0x5d || c === 0x7b || c === 0x7d || c === 0x2f || c === 0x25;

function unhex(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  return -1;
}

const isKw = (t: Token, k: string): boolean => t instanceof PKeyword && t.k === k;

/** digitorus lex.go buffer — `data[start:]` дээр. */
class Lexer {
  pos: number;
  eof = false;
  private unread: Token[] = [];
  objptr: ObjPtr = NO_PTR;

  constructor(
    private readonly data: Uint8Array,
    start: number,
    private readonly allowEOF = false,
  ) {
    this.pos = this.checkPos(start);
  }

  /**
   * Байрлал нь 0…len (allowEOF-д len-ээс цааш ч — EOF) бүхэл тоо. Сөрөг байрлалд байт `undefined` болж, −2^54-аас бага үед
   * pos++ ахихгүй — readKeyword санах ой дуустал мөр уртасгадаг байв (xref-ийн сөрөг offset; Go энгийн алдаа өгнө).
   */
  private checkPos(p: number): number {
    if (!Number.isSafeInteger(p) || p < 0 || (p > this.data.length && !this.allowEOF)) throw new PdfError(`malformed PDF: invalid offset ${p}`);
    return p;
  }

  readByte(): number {
    if (this.pos >= this.data.length) {
      if (!this.allowEOF) throw new PdfError(`malformed PDF: reading at offset ${this.pos}: EOF`);
      this.eof = true;
      this.pos = this.data.length + 1; // unreadByte-д тэнцвэр
      return 10;
    }
    return this.data[this.pos++]!;
  }

  unreadByte(): void {
    if (this.pos > 0) this.pos--;
  }

  unreadToken(t: Token): void {
    this.unread.push(t);
  }

  /** Stream-ийн өгөгдлийн эхлэл (readOffset). */
  offset(): number {
    return this.pos;
  }

  seek(p: number): void {
    this.pos = this.checkPos(p);
  }

  readToken(): Token {
    const u = this.unread.pop();
    if (u !== undefined) return u;
    let c = this.readByte();
    for (;;) {
      if (isSpace(c)) {
        if (this.eof) return EOF_TOKEN;
        c = this.readByte();
      } else if (c === 0x25) {
        while (c !== 13 && c !== 10) c = this.readByte();
      } else break;
    }
    switch (c) {
      case 0x3c:
        if (this.readByte() === 0x3c) return new PKeyword("<<");
        this.unreadByte();
        return this.readHexString();
      case 0x28:
        return this.readLiteralString();
      case 0x5b:
      case 0x5d:
      case 0x7b:
      case 0x7d:
        return new PKeyword(String.fromCharCode(c));
      case 0x2f:
        return this.readName();
      case 0x3e:
        if (this.readByte() === 0x3e) return new PKeyword(">>");
        this.unreadByte();
      // fallthrough
      default:
        if (isDelim(c)) throw new PdfError(`unexpected delimiter ${String.fromCharCode(c)}`);
        this.unreadByte();
        return this.readKeyword();
    }
  }

  private readHexString(): PStr {
    const out: number[] = [];
    for (;;) {
      let c = this.readByte();
      while (isSpace(c) && !this.eof) c = this.readByte();
      if (this.eof) throw new PdfError("unterminated hex string");
      if (c === 0x3e) break;
      let c2 = this.readByte();
      while (isSpace(c2) && !this.eof) c2 = this.readByte();
      if (this.eof) throw new PdfError("unterminated hex string");
      const x = (unhex(c) << 4) | unhex(c2);
      if (unhex(c) < 0 || unhex(c2) < 0 || x < 0) throw new PdfError("malformed hex string");
      out.push(x);
    }
    return new PStr(Uint8Array.from(out));
  }

  private readLiteralString(): PStr {
    const out: number[] = [];
    let depth = 1;
    for (;;) {
      let c = this.readByte();
      // allowEOF: readByte нь төгсгөлд \n-ийг мөнхөд буцаана — хаагдаагүй мөр давталтыг зогсоохгүй.
      if (this.eof) throw new PdfError("unterminated literal string");
      if (c === 0x28) {
        depth++;
        out.push(c);
      } else if (c === 0x29) {
        if (--depth === 0) break;
        out.push(c);
      } else if (c === 0x5c) {
        c = this.readByte();
        switch (c) {
          case 0x6e:
            out.push(10);
            break;
          case 0x72:
            out.push(13);
            break;
          case 0x62:
            out.push(8);
            break;
          case 0x74:
            out.push(9);
            break;
          case 0x66:
            out.push(12);
            break;
          case 0x28:
          case 0x29:
          case 0x5c:
            out.push(c);
            break;
          case 13:
            if (this.readByte() !== 10) this.unreadByte();
            break;
          case 10:
            break;
          default:
            if (c >= 0x30 && c <= 0x37) {
              let x = c - 0x30;
              for (let i = 0; i < 2; i++) {
                c = this.readByte();
                if (c < 0x30 || c > 0x37) {
                  this.unreadByte();
                  break;
                }
                x = x * 8 + (c - 0x30);
              }
              if (x > 255) throw new PdfError("invalid octal escape");
              out.push(x);
            } else {
              throw new PdfError(`invalid escape sequence \\${String.fromCharCode(c)}`);
            }
        }
      } else {
        out.push(c);
      }
    }
    return new PStr(Uint8Array.from(out));
  }

  private readName(): PName {
    let s = "";
    for (;;) {
      const c = this.readByte();
      if (isDelim(c) || isSpace(c)) {
        this.unreadByte();
        break;
      }
      if (c === 0x23) {
        const h = unhex(this.readByte());
        const l = unhex(this.readByte());
        if (h < 0 || l < 0) throw new PdfError("malformed name");
        s += String.fromCharCode((h << 4) | l);
        continue;
      }
      s += String.fromCharCode(c);
    }
    return new PName(s);
  }

  private readKeyword(): Token {
    let s = "";
    for (;;) {
      const c = this.readByte();
      if (isDelim(c) || isSpace(c)) {
        this.unreadByte();
        break;
      }
      s += String.fromCharCode(c);
    }
    if (s === "true") return true;
    if (s === "false") return false;
    if (/^[+-]?[0-9]+$/.test(s)) {
      const v = BigInt(s);
      if (v > 0x7fffffffffffffffn || v < -0x8000000000000000n) throw new PdfError(`invalid integer ${s}`);
      return new PInt(v);
    }
    if (/^[+-]?[0-9.]+$/.test(s) && /^[+-]?[^.]*\.[^.]*$/.test(s) && /[0-9]/.test(s)) {
      return new PReal(parseFloat(s.startsWith("+") ? s.slice(1) : s));
    }
    if (/^[+-]?\.$/.test(s)) throw new PdfError(`invalid real ${s}`);
    return new PKeyword(s);
  }

  readObject(): PObj | ObjDef | typeof EOF_TOKEN | PKeyword {
    const tok = this.readToken();
    if (tok instanceof PKeyword) {
      switch (tok.k) {
        case "null":
          return null;
        case "endobj":
          this.unreadToken(tok);
          return null;
        case "<<":
          return this.readDict();
        case "[":
          return this.readArray();
      }
      throw new PdfError(`unexpected keyword ${tok.k} parsing object`);
    }
    if (tok instanceof PInt && tok.v >= 0n && tok.v <= 0xffffffffn) {
      const tok2 = this.readToken();
      if (tok2 instanceof PInt && tok2.v >= 0n && tok2.v <= 0xffffn) {
        const tok3 = this.readToken();
        if (isKw(tok3, "R")) return new PRef(Number(tok.v), Number(tok2.v));
        if (isKw(tok3, "obj")) {
          const old = this.objptr;
          const ptr = { id: Number(tok.v), gen: Number(tok2.v) };
          this.objptr = ptr;
          const obj = this.readObject();
          if (!(obj instanceof PStream)) {
            const tok4 = this.readToken();
            if (!isKw(tok4, "endobj")) throw new PdfError("missing endobj after indirect object definition");
          }
          this.objptr = old;
          return new ObjDef(ptr, asObj(obj));
        }
        this.unreadToken(tok3);
      }
      this.unreadToken(tok2);
    }
    return tok;
  }

  private readArray(): PObj[] {
    const x: PObj[] = [];
    for (;;) {
      const tok = this.readToken();
      if (isKw(tok, "]")) break;
      if (tok === EOF_TOKEN) throw new PdfError("unterminated array");
      // readObject нь endobj-ийг буцааж (unread) null өгдөг — массив дотор бол ахихгүй мөнхийн давталт.
      if (isKw(tok, "endobj")) throw new PdfError("unterminated array");
      this.unreadToken(tok);
      x.push(asObj(this.readObject()));
    }
    return x;
  }

  private readDict(): PDict | PStream {
    const x: PDict = new Map();
    for (;;) {
      const tok = this.readToken();
      if (isKw(tok, ">>")) break;
      if (tok === EOF_TOKEN) throw new PdfError("unterminated dictionary");
      if (!(tok instanceof PName)) throw new PdfError("unexpected non-name key parsing dictionary");
      x.set(tok.n, asObj(this.readObject()));
    }
    const tok = this.readToken();
    if (!isKw(tok, "stream")) {
      this.unreadToken(tok);
      return x;
    }
    const c = this.readByte();
    if (c === 13) {
      if (this.readByte() !== 10) this.unreadByte();
    } else if (c !== 10) {
      throw new PdfError("stream keyword not followed by newline");
    }
    return new PStream(x, this.objptr, this.offset());
  }
}

function asObj(o: PObj | ObjDef | typeof EOF_TOKEN | PKeyword): PObj {
  if (o instanceof ObjDef || o === EOF_TOKEN || o instanceof PKeyword) throw new PdfError("unexpected token in object");
  return o;
}

interface Xref {
  ptr: ObjPtr;
  inStream: boolean;
  stream: ObjPtr;
  offset: number;
}

// Хоосон мөр: бүх хоосон мөр нэг хөлдөөсөн объектыг хуваалцана (мөрийг газар дээр нь өөрчилдөггүй, солино) — xref
// table-ийн «16777000 1» хэсгийн эхлэл шиг ганц мөрөөр 2^24 хоосон мөр үүсэхэд объект бүрийн санах ой (~0.7 GB) гарахгүй.
const ZERO_XREF_ENTRY: Xref = Object.freeze({ ptr: NO_PTR, inStream: false, stream: NO_PTR, offset: 0 });
const ZERO_XREF = (): Xref => ZERO_XREF_ENTRY;
const ptrEq = (a: ObjPtr, b: ObjPtr): boolean => a.id === b.id && a.gen === b.gen;

/** digitorus Value: data + түүнийг агуулсан объектын заагч. */
export class Value {
  constructor(
    readonly r: Reader,
    readonly ptr: ObjPtr,
    readonly data: PObj | undefined,
  ) {}

  isNull(): boolean {
    return this.data === null || this.data === undefined;
  }

  kind(): "null" | "bool" | "int" | "real" | "string" | "name" | "dict" | "array" | "stream" {
    const d = this.data;
    if (d === null || d === undefined || d instanceof PRef) return "null";
    if (typeof d === "boolean") return "bool";
    if (d instanceof PInt) return "int";
    if (d instanceof PReal) return "real";
    if (d instanceof PStr) return "string";
    if (d instanceof PName) return "name";
    if (d instanceof Map) return "dict";
    if (Array.isArray(d)) return "array";
    return "stream";
  }

  private dict(): PDict | undefined {
    const d = this.data;
    if (d instanceof Map) return d;
    if (d instanceof PStream) return d.hdr;
    return undefined;
  }

  key(k: string): Value {
    const d = this.dict();
    if (!d) return new Value(this.r, NO_PTR, undefined);
    return this.r.resolve(this.ptr, d.has(k) ? d.get(k)! : undefined);
  }

  /** Байтын эрэмбээр (Go sort.Strings). */
  keys(): string[] {
    const d = this.dict();
    if (!d) return [];
    return [...d.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }

  index(i: number): Value {
    const d = this.data;
    if (!Array.isArray(d) || i < 0 || i >= d.length) return new Value(this.r, NO_PTR, undefined);
    return this.r.resolve(this.ptr, d[i]);
  }

  len(): number {
    return Array.isArray(this.data) ? this.data.length : 0;
  }

  name(): string {
    return this.data instanceof PName ? this.data.n : "";
  }

  int64(): number {
    return this.data instanceof PInt ? Number(this.data.v) : 0;
  }

  bool(): boolean {
    return this.data === true;
  }

  float64(): number {
    if (this.data instanceof PReal) return this.data.v;
    if (this.data instanceof PInt) return Number(this.data.v);
    return 0;
  }

  rawString(): Uint8Array {
    return this.data instanceof PStr ? this.data.b : new Uint8Array();
  }

  /** digitorus Text(): UTF-16BE (BOM) эсвэл PDFDocEncoding (ASCII хэсэгт ижил). */
  text(): string {
    if (!(this.data instanceof PStr)) return "";
    const b = this.data.b;
    if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) {
      let s = "";
      for (let i = 2; i + 1 < b.length; i += 2) s += String.fromCharCode((b[i]! << 8) | b[i + 1]!);
      return s;
    }
    return fromLatin1(b);
  }

  /**
   * Stream-ийн тайлсан өгөгдөл (Value.Reader). structural — xref stream / ObjStm: олон шүүлтүүрийн гинжийг татгалзана
   * (FlateDecode-ийг давхарлаж тайлалтыг өсгөхгүй). Тайлалт бүр Reader-ийн нийт төсвөөс (MAX_DOC_INFLATE) хасагдана.
   */
  streamData(structural = false): Uint8Array {
    const x = this.data;
    if (!(x instanceof PStream)) throw new PdfError("stream not present");
    const n = this.key("Length").int64();
    if (n < 0 || x.offset + n > this.r.bytes.length) throw new PdfError("stream урт файлаас хэтэрсэн");
    let data: Uint8Array = this.r.bytes.subarray(x.offset, x.offset + n);
    const filter = this.key("Filter");
    const param = this.key("DecodeParms");
    switch (filter.kind()) {
      case "null":
        break;
      case "name":
        data = applyFilter(this.r, data, filter.name(), param);
        break;
      case "array":
        if (structural && filter.len() > 1) throw new PdfError("multiple filters on a structural stream");
        for (let i = 0; i < filter.len(); i++) data = applyFilter(this.r, data, filter.index(i).name(), param.index(i));
        break;
      default:
        throw new PdfError("unsupported filter");
    }
    return data;
  }
}

function applyFilter(r: Reader, data: Uint8Array, name: string, param: Value): Uint8Array {
  if (name !== "FlateDecode") throw new PdfError(`unknown filter ${name}`);
  if (r.inflateLeft <= 0) throw new WorkLimitError("zlib: баримтын тайлалтын төсөв дууссан");
  const limit = Math.min(MAX_STREAM_INFLATE, r.inflateLeft);
  let out: Uint8Array;
  try {
    out = zlibInflate(data, limit);
  } catch (e) {
    if (e instanceof InflateLimitError && limit < MAX_STREAM_INFLATE) throw new WorkLimitError("zlib: баримтын тайлалтын төсөв дууссан");
    throw e;
  }
  r.inflateLeft -= out.length;
  const pred = param.key("Predictor");
  if (pred.kind() === "null") return out;
  if (pred.int64() !== 12) throw new PdfError("unknown predictor");
  // pngUpReader: мөр бүр [2, columns байт]; hist-д нэмнэ (hist[0] ч мөн нэмэгддэг, гаралтад орохгүй).
  const columns = param.key("Columns").int64();
  // hist нь 1+Columns байт: халдагчийн /Columns-аар хэмжээ тогтоохгүй. Сөрөг утгад Go makeslice panic (→ PDF_INVALID),
  // энд RangeError (санах ой дууссан мэт дамжих) биш PdfError; 2^20-оос их утгыг checkStructure өмнө нь татгалзсан.
  if (columns < 0 || columns > MAX_PREDICTOR_COLUMNS) throw new PdfError("predictor /Columns хязгаараас гадуур");
  const row = 1 + columns;
  const hist = new Uint8Array(row);
  const rows = Math.floor(out.length / row);
  const res = new Uint8Array(rows * columns);
  for (let r = 0; r < rows; r++) {
    if (out[r * row] !== 2) {
      // Go: тэр мөрөөс өмнөх байтыг өгөөд алдаа буцаана.
      return res.slice(0, r * columns);
    }
    for (let i = 0; i < row; i++) hist[i] = (hist[i]! + out[r * row + i]!) & 0xff;
    res.set(hist.subarray(1), r * columns);
  }
  return res;
}

/**
 * Нэг ObjStm-ийн задалсан өгөгдөл ба толгойн «дугаар offset» хосын индекс — хэрэгтэй хүртлээ л уншина (lazy). Толгойн
 * лексерийн алдаа (PdfError) нь тэр байрлалаас хойшхи хосыг хайсан lookup бүрд дахин шидэгдэнэ (өмнөх давталттай ижил).
 */
class ObjStmIndex {
  private readonly lx: Lexer;
  private readonly offs = new Map<number, bigint>();
  private read = 0;
  private done = false;
  private err: unknown;

  constructor(
    readonly data: Uint8Array,
    private readonly n: number,
  ) {
    this.lx = new Lexer(data, 0, true);
  }

  /** Гишүүний offset (Go int64, bigint — /First-тэй int64-ийн wrap-тай нэмнэ). */
  lookup(id: number): bigint | undefined {
    const hit = this.offs.get(id);
    if (hit !== undefined) return hit;
    if (this.err !== undefined) throw this.err;
    while (!this.done && this.read < this.n) {
      let idt: Token;
      let offt: Token;
      try {
        idt = this.lx.readToken();
        offt = this.lx.readToken();
      } catch (e) {
        this.err = e;
        throw e;
      }
      this.read++;
      if (idt === EOF_TOKEN || offt === EOF_TOKEN) {
        this.done = true; // /N нь stream-ээс урт — үлдсэн мөр байхгүй
        break;
      }
      const idn = idt instanceof PInt ? Number(BigInt.asUintN(32, idt.v)) : 0;
      const o = offt instanceof PInt ? offt.v : 0n;
      if (!this.offs.has(idn)) this.offs.set(idn, o);
      if (idn === id) return o;
    }
    return undefined;
  }
}

/** digitorus pdf.Reader. */
export class Reader {
  xref: Xref[] = [];
  trailer: PDict = new Map();
  trailerPtr: ObjPtr = NO_PTR;
  /** "table" | "stream" */
  xrefType = "";
  /** Сүүлийн startxref (шинэ revision-ий /Prev). */
  startXref = 0;
  /** Header-ийн "1.x". */
  pdfVersion = "";
  private readonly cache = new Map<string, Value>();
  /** Үлдсэн FlateDecode тайлалтын төсөв (applyFilter). */
  inflateLeft = MAX_DOC_INFLATE;
  /** Уншсан xref stream-ийн мөрийн нийт тоо (MAX_XREF_ROWS). */
  private xrefRows = 0;
  /** ObjStm бүрийн задалсан өгөгдөл ба толгойн индекс (гишүүн бүрд дахин задалж толгойг эхнээс нь уншихгүй). */
  private readonly objStms = new Map<string, ObjStmIndex>();

  constructor(readonly bytes: Uint8Array) {
    const b = bytes;
    const ok17 = b.length >= 8 && fromLatin1(b, 0, 7) === "%PDF-1." && b[7]! >= 0x30 && b[7]! <= 0x37;
    const ok20 = b.length >= 8 && fromLatin1(b, 0, 7) === "%PDF-2." && b[7] === 0x30;
    if (!ok17 && !ok20) throw new PdfError("not a PDF file: invalid header");
    this.pdfVersion = fromLatin1(b, 5, 8);
    const startxrefPos = findStartXref(b);
    const lx = new Lexer(b, startxrefPos);
    if (!isKw(lx.readToken(), "startxref")) throw new PdfError("malformed PDF file: missing startxref");
    const sx = lx.readToken();
    if (!(sx instanceof PInt)) throw new PdfError("malformed PDF file: startxref not followed by integer");
    this.startXref = Number(sx.v);
    if (this.startXref < 0 || this.startXref >= b.length) throw new PdfError("startxref буруу");
    const x = new Lexer(b, this.startXref);
    const tok = x.readToken();
    if (isKw(tok, "xref")) this.readXrefTable(x);
    else if (tok instanceof PInt) {
      x.unreadToken(tok);
      this.readXrefStream(x);
    } else throw new PdfError("malformed PDF: cross-reference table not found");
  }

  trailerValue(): Value {
    return new Value(this, this.trailerPtr, this.trailer);
  }

  private readXrefStream(b: Lexer): void {
    const def = b.readObject();
    if (!(def instanceof ObjDef) || !(def.obj instanceof PStream)) throw new PdfError("malformed PDF: cross-reference table not found");
    const strm = def.obj;
    const type = strm.hdr.get("Type");
    if (!(type instanceof PName) || type.n !== "XRef") throw new PdfError("malformed PDF: xref stream does not have type XRef");
    const sizeObj = strm.hdr.get("Size");
    if (!(sizeObj instanceof PInt)) throw new PdfError("malformed PDF: xref stream missing Size");
    const size = Number(sizeObj.v);
    if (size < 0 || size > 1 << 24) throw new PdfError("xref Size буруу");
    const table: Xref[] = Array.from({ length: size }, ZERO_XREF);
    this.readXrefStreamData(strm, table, size);
    const seen = new Set<number>();
    let prevoff = strm.hdr.get("Prev");
    while (prevoff !== undefined && prevoff !== null) {
      if (!(prevoff instanceof PInt)) throw new PdfError("malformed PDF: xref Prev is not integer");
      const off = Number(prevoff.v);
      if (seen.has(off)) throw new PdfError("malformed PDF: xref Prev loop detected");
      if (seen.size + 1 >= MAX_XREF_SECTIONS) throw new PdfError("malformed PDF: xref Prev chain too long");
      seen.add(off);
      if (off < 0 || off >= this.bytes.length) throw new PdfError("xref Prev буруу");
      const pd = new Lexer(this.bytes, off).readObject();
      if (!(pd instanceof ObjDef) || !(pd.obj instanceof PStream)) throw new PdfError("malformed PDF: xref prev stream not found");
      const ps = pd.obj;
      prevoff = ps.hdr.get("Prev");
      const prev = new Value(this, NO_PTR, ps);
      if (prev.key("Type").name() !== "XRef") throw new PdfError("malformed PDF: xref prev stream does not have type XRef");
      const psize = prev.key("Size").int64();
      if (psize > size) throw new PdfError("malformed PDF: xref prev stream larger than last stream");
      this.readXrefStreamData(ps, table, psize);
    }
    this.xrefType = "stream";
    this.xref = table;
    this.trailerPtr = def.ptr;
    this.trailer = strm.hdr;
  }

  private readXrefStreamData(strm: PStream, table: Xref[], size: number): void {
    let index = strm.hdr.get("Index");
    if (!Array.isArray(index)) index = [new PInt(0n), new PInt(BigInt(size))];
    if (index.length % 2 !== 0) throw new PdfError("invalid Index array");
    const ww = strm.hdr.get("W");
    if (!Array.isArray(ww)) throw new PdfError("xref stream missing W array");
    const w = ww.map((x) => {
      if (!(x instanceof PInt) || x.v < 0n || x.v > 8n) throw new PdfError("invalid W array");
      return Number(x.v);
    });
    if (w.length < 3) throw new PdfError("invalid W array");
    const wtotal = w.reduce((a, c) => a + c, 0);
    // /W [0 0 0] — мөр бүр 0 байт: том /Index-ээр хязгааргүй давталт / хүснэгтийн өсөлт (Go precheck xrefStm-тэй ижил).
    if (wtotal <= 0) throw new PdfError("xref stream: zero row width");
    const maxRows = Math.max(size, MAX_XREF_ROWS);
    for (let k = 0; k + 1 < index.length; k += 2) {
      const n = index[k + 1];
      if (n instanceof PInt && n.v > 0n) {
        this.xrefRows += Number(n.v > BigInt(maxRows) ? BigInt(maxRows) + 1n : n.v);
        if (this.xrefRows > maxRows) throw new PdfError("xref stream: too many entries");
      }
    }
    const data = new Value(this, NO_PTR, strm).streamData(true);
    let p = 0;
    const dec = (n: number): number => {
      let x = 0;
      for (let i = 0; i < n; i++) x = x * 256 + data[p + i]!;
      p += n;
      return x;
    };
    for (let k = 0; k + 1 < index.length; k += 2) {
      const s = index[k];
      const n = index[k + 1];
      if (!(s instanceof PInt) || !(n instanceof PInt)) throw new PdfError("malformed Index pair");
      const start = Number(s.v);
      for (let i = 0; i < Number(n.v); i++) {
        if (p + wtotal > data.length) throw new PdfError("error reading xref stream: EOF");
        const base = p;
        let v1 = dec(w[0]!);
        if (w[0] === 0) v1 = 1;
        const v2 = dec(w[1]!);
        const v3 = dec(w[2]!);
        p = base + wtotal;
        const x = start + i;
        if (x >= table.length) {
          // Go: append(table[:cap], …) — зөвхөн дараагийн нэг мөрийг ургуулна; цаашхи нь index out of range.
          if (x !== table.length) throw new PdfError("xref stream: index out of range");
          table.push(ZERO_XREF());
        }
        if (!ptrEq(table[x]!.ptr, NO_PTR)) continue;
        if (v1 === 0) table[x] = { ptr: { id: 0, gen: 65535 }, inStream: false, stream: NO_PTR, offset: 0 };
        else if (v1 === 1) table[x] = { ptr: { id: x, gen: v3 & 0xffff }, inStream: false, stream: NO_PTR, offset: v2 };
        else if (v1 === 2) table[x] = { ptr: { id: x, gen: 0 }, inStream: true, stream: { id: v2, gen: 0 }, offset: v3 };
      }
    }
  }

  private readXrefTable(b: Lexer): void {
    // Мөрүүдийг сийрэг (дугаар → мөр) цуглуулна: «16777215 1» шиг хэсгийн эхлэл /Size-аар таслахаас өмнө 2^24 мөрийн
    // массив үүсгэхгүй. Үр дүн нь Go-ийн (digitorus) хүснэгттэй ижил: урт = max(дугаар)+1, /Size-аас их бол /Size.
    // Хэсэг бүрийг тусад нь уншиж (hybrid бол /XRefStm-ийг нийлүүлээд) шинээс хуучин руу нийлүүлнэ.
    const table = new Map<number, Xref>();
    const len = { n: 0 };
    const secs: HybridSection[] = [];
    const targets = new Set<number>(); // /XRefStm-ийн заасан stream-ийн эхлэлүүд (R1: давхцахгүй)
    const trailer = this.tableSection(b, this.startXref, table, len, secs, targets, "malformed PDF: xref table not followed by trailer dictionary");
    const seen = new Set<number>();
    let prevoff = trailer.get("Prev");
    while (prevoff !== undefined && prevoff !== null) {
      if (!(prevoff instanceof PInt)) throw new PdfError("malformed PDF: xref Prev is not integer");
      const off = Number(prevoff.v);
      if (seen.has(off)) throw new PdfError("malformed PDF: xref Prev loop detected");
      if (seen.size + 1 >= MAX_XREF_SECTIONS) throw new PdfError("malformed PDF: xref Prev chain too long");
      seen.add(off);
      if (off < 0 || off >= this.bytes.length) throw new PdfError("xref Prev буруу");
      const pb = new Lexer(this.bytes, off);
      if (!isKw(pb.readToken(), "xref")) throw new PdfError("malformed PDF: xref Prev does not point to xref");
      const t2 = this.tableSection(pb, off, table, len, secs, targets, "malformed PDF: xref Prev table not followed by trailer dictionary");
      prevoff = t2.get("Prev");
    }
    if (streamFreeHidesOlder(secs)) throw new PdfError("hybrid: /XRefStm-ийн free мөр хуучин объектыг нууна"); // R4
    const size = trailer.get("Size");
    if (!(size instanceof PInt)) throw new PdfError("malformed PDF: trailer missing /Size entry");
    const n = Number(size.v) < len.n ? Math.max(0, Number(size.v)) : len.n;
    const dense: Xref[] = Array.from({ length: n }, ZERO_XREF);
    for (const [x, e] of table) if (x < n) dense[x] = e;
    this.xrefType = "table";
    this.xref = dense;
    this.trailer = trailer;
    this.trailerPtr = NO_PTR;
  }

  /**
   * Нэг classic хэсэг ("xref"-ийн дараах мөрүүд + trailer): /XRefStm байвал нийлүүлээд (hybrid) table-д шинэ хэсэг
   * давуу байдлаар нэмнэ. Хэсэг доторх ба хэсэг хоорондын давуу байдал нь өмнөх (нэг толь) уншилттай ижил.
   */
  private tableSection(b: Lexer, off: number, table: Map<number, Xref>, len: { n: number }, secs: HybridSection[], targets: Set<number>, noTrailer: string): PDict {
    const sec = new Map<number, Xref>();
    const ranges: [number, number][] = [];
    this.readXrefTableData(b, sec, len, ranges);
    const trailer = b.readObject();
    if (!(trailer instanceof Map)) throw new PdfError(noTrailer);
    const stm = this.hybridStream(trailer, off, targets);
    let lookup: ((num: number) => boolean) | undefined; // R2/R4-т хэрэгтэй үед л (нэг удаа) байгуулна
    const inTable = (num: number): boolean => (lookup ??= inRanges(ranges))(num);
    const stmFree = new Set<number>();
    for (const num of stm.keys()) if (len.n <= num) len.n = num + 1;
    const ok = mergeHybrid(stm, { get: (n) => sec.get(n), has: inTable, set: (n, e) => sec.set(n, e!), inUse: xrefInUse, same: xrefSame }, stmFree);
    if (!ok) throw new PdfError("hybrid: хүснэгт ба /XRefStm зөрчилтэй"); // R2
    for (const [x, e] of sec) {
      const cur = table.get(x);
      if (cur === undefined || (!cur.inStream && cur.offset === 0)) table.set(x, e);
    }
    secs.push({ stmFree, mentions: (n) => inTable(n) || stm.has(n), inUse: (n) => xrefInUse(sec.get(n) ?? null) });
    return trailer;
  }

  /**
   * R1 — classic хэсгийн trailer-ийн /XRefStm-ийн заасан xref stream-ийн мөрүүд (hybrid биш бол хоосон): эерэг бүхэл,
   * файлын дотор, өөр хэсгийн /XRefStm-тэй давхцахгүй, цифрээр эхэлсэн /Type /XRef stream; толинд зөвхөн XREFSTM_KEYS
   * (хатуу: /Prev, /XRefStm г.м. → татгалзана). Нийлүүлэх дүрэм — pdf/hybrid.ts.
   */
  private hybridStream(trailer: PDict, off: number, targets: Set<number>): Map<number, Xref | null> {
    const x = trailer.get("XRefStm");
    if (x === undefined || x === null) return new Map();
    if (!(x instanceof PInt) || x.v <= 0n || x.v >= BigInt(this.bytes.length) || Number(x.v) === off) throw new PdfError("hybrid: /XRefStm буруу");
    let start = Number(x.v);
    while (start < this.bytes.length && isGapSpace(this.bytes[start]!)) start++;
    const c = this.bytes[start];
    if (c === undefined || c < 0x30 || c > 0x39 || targets.has(start)) throw new PdfError("hybrid: /XRefStm буруу");
    targets.add(start);
    const def = new Lexer(this.bytes, start).readObject();
    if (!(def instanceof ObjDef) || !(def.obj instanceof PStream)) throw new PdfError("hybrid: /XRefStm xref stream биш");
    const type = def.obj.hdr.get("Type");
    if (!(type instanceof PName) || type.n !== "XRef") throw new PdfError("hybrid: /XRefStm xref stream биш");
    if (!xrefStmKeysOK(def.obj.hdr.keys())) throw new PdfError("hybrid: /XRefStm stream-ийн толинд зөвшөөрөгдөөгүй түлхүүр");
    return this.hybridRows(def.obj);
  }

  /** /XRefStm stream-ийн мөрүүд: дугаар → мөр (free бол null). validate/pdfobj.ts xrefStream-ийн шалгалт. */
  private hybridRows(strm: PStream): Map<number, Xref | null> {
    const ww = strm.hdr.get("W");
    if (!Array.isArray(ww) || ww.length !== 3) throw new PdfError("hybrid: /W буруу");
    const w = ww.map((v) => {
      if (!(v instanceof PInt) || v.v < 0n || v.v > 7n) throw new PdfError("hybrid: /W буруу");
      return Number(v.v);
    });
    const row = w[0]! + w[1]! + w[2]!;
    if (row === 0) throw new PdfError("hybrid: /W буруу");
    const size = strm.hdr.get("Size");
    if (!(size instanceof PInt) || size.v < 0n) throw new PdfError("hybrid: /Size буруу");
    let index = strm.hdr.get("Index");
    if (index === undefined || index === null) index = [new PInt(0n), size];
    if (!Array.isArray(index) || index.length % 2 !== 0) throw new PdfError("hybrid: /Index буруу");
    const data = new Value(this, NO_PTR, strm).streamData(true);
    let p = 0;
    const dec = (n: number): number => {
      let v = 0;
      for (let i = 0; i < n; i++) v = v * 256 + data[p + i]!;
      p += n;
      return v;
    };
    const out = new Map<number, Xref | null>();
    for (let k = 0; k < index.length; k += 2) {
      const s = index[k];
      const n = index[k + 1];
      if (!(s instanceof PInt) || !(n instanceof PInt) || s.v < 0n || s.v >= BigInt(MAX_HYBRID_OBJECT) || n.v < 0n || n.v > BigInt(Math.floor((data.length - p) / row))) {
        throw new PdfError("hybrid: /Index буруу");
      }
      const first = Number(s.v);
      for (let j = 0; j < Number(n.v); j++) {
        const num = first + j;
        if (num >= MAX_HYBRID_OBJECT || out.has(num)) throw new PdfError("hybrid: /XRefStm-ийн мөр буруу");
        if (++this.xrefRows > MAX_XREF_ROWS) throw new PdfError("xref stream: too many entries");
        const kind = w[0]! > 0 ? dec(w[0]!) : 1;
        const f2 = dec(w[1]!);
        const f3 = dec(w[2]!);
        if (kind === 0) out.set(num, null);
        else if (kind === 1) out.set(num, f2 === 0 ? null : { ptr: { id: num, gen: f3 & 0xffff }, inStream: false, stream: NO_PTR, offset: f2 });
        else if (kind === 2) out.set(num, { ptr: { id: num, gen: 0 }, inStream: true, stream: { id: f2, gen: 0 }, offset: f3 });
        else throw new PdfError("hybrid: /XRefStm-ийн мөрийн төрөл буруу");
      }
    }
    if (p !== data.length) throw new PdfError("hybrid: /XRefStm-ийн өгөгдөл илүү");
    return out;
  }

  private readXrefTableData(b: Lexer, table: Map<number, Xref>, len: { n: number }, ranges: [number, number][]): void {
    for (;;) {
      const tok = b.readToken();
      if (isKw(tok, "trailer")) break;
      const n = b.readToken();
      if (!(tok instanceof PInt) || !(n instanceof PInt)) throw new PdfError("malformed xref table");
      const start = Number(tok.v);
      const count = Number(n.v);
      if (start < 0 || count < 0 || start + count > 1 << 24) throw new PdfError("malformed xref table");
      ranges.push([start, count]);
      for (let i = 0; i < count; i++) {
        const off = b.readToken();
        const gen = b.readToken();
        const alloc = b.readToken();
        if (!(off instanceof PInt) || !(gen instanceof PInt) || !(alloc instanceof PKeyword) || (alloc.k !== "f" && alloc.k !== "n")) {
          throw new PdfError("malformed xref table");
        }
        const x = start + i;
        if (len.n <= x) len.n = x + 1;
        if (alloc.k === "n" && (table.get(x)?.offset ?? 0) === 0) {
          table.set(x, { ptr: { id: x, gen: Number(gen.v) & 0xffff }, inStream: false, stream: NO_PTR, offset: Number(off.v) });
        }
      }
    }
  }

  /** digitorus resolve(parent, x). */
  resolve(parent: ObjPtr, x: PObj | undefined): Value {
    if (x instanceof PRef) {
      const key = `${x.id} ${x.gen}`;
      const hit = this.cache.get(key);
      if (hit) return hit;
      const v = this.load(x);
      this.cache.set(key, v);
      return v;
    }
    return new Value(this, parent, x);
  }

  /**
   * Энгийн (ObjStm-д биш) xref мөрийн объектыг уншихад лексерийн хэрэглэх байт (`N G obj … endobj`-ийн төгсгөл + түүнийг
   * таних нэг байт); уншигдахгүй / бүртгэлгүй бол undefined. StreamGuard-ийн шууд бус /Length-ийн хэмжээнд (Go
   * pdfwork measureLength — уншигчийн уншилт).
   */
  objectBytes(ref: PRef): number | undefined {
    if (ref.id >= this.xref.length) return undefined;
    const xr = this.xref[ref.id]!;
    if (xr.ptr.id !== ref.id || xr.ptr.gen !== ref.gen || xr.inStream || xr.offset === 0) return undefined;
    try {
      const b = new Lexer(this.bytes, xr.offset);
      if (!(b.readObject() instanceof ObjDef)) return undefined;
      return Math.min(b.pos, this.bytes.length) - xr.offset + 1;
    } catch (e) {
      if (isOOM(e)) throw e;
      return undefined;
    }
  }

  private objStmIndex(strm: Value, n: number): ObjStmIndex {
    const key = `${strm.ptr.id} ${strm.ptr.gen}`;
    let ix = this.objStms.get(key);
    if (!ix) {
      ix = new ObjStmIndex(strm.streamData(true), n);
      if (strm.ptr.id !== 0) this.objStms.set(key, ix);
    }
    return ix;
  }

  private load(ptr: PRef): Value {
    if (ptr.id >= this.xref.length) return new Value(this, NO_PTR, undefined);
    const xr = this.xref[ptr.id]!;
    if (xr.ptr.id !== ptr.id || xr.ptr.gen !== ptr.gen || (!xr.inStream && xr.offset === 0)) return new Value(this, NO_PTR, undefined);
    const p: ObjPtr = { id: ptr.id, gen: ptr.gen };
    let x: PObj;
    if (xr.inStream) {
      let strm = this.resolve(p, new PRef(xr.stream.id, xr.stream.gen));
      for (let guard = 0; ; guard++) {
        if (guard > 64) throw new PdfError("object stream /Extends гинж хэт урт");
        if (strm.kind() !== "stream") throw new PdfError("not a stream");
        if (strm.key("Type").name() !== "ObjStm") throw new PdfError("not an object stream");
        const n = strm.key("N").int64();
        // /First + offset нь Go-ийн уншигч шиг int64 (wrap-тай) — 2^53-аас их утгад ч checkStructure-ийн шалгасан байрлал
        // (nesting.ts objStmData) уншигдана.
        const fv = strm.key("First").data;
        const first = fv instanceof PInt ? fv.v : 0n;
        if (first === 0n) throw new PdfError("missing First");
        // Толгойг нэг л удаа (хэрэгтэй хүртлээ) уншиж индекслэнэ — гишүүн бүрд stream-ийг дахин задалж толгойг эхнээс нь
        // уншвал n гишүүнтэй ObjStm-д O(n × өгөгдөл). Утга нь өмнөх давталттай ижил: эхний таарсан хос, бүхэл биш id/off
        // → 0, /N эсвэл EOF хүртэл; толгойн алдаа зөвхөн тэр хүртэл олдоогүй гишүүнд. First-id-match (uint32) is the Go
        // library's rule; checkStructure (nesting.ts checkObjStmIds, run before every prepare / suggestPlacement /
        // complete / validatePdf read) rejects any header where it could pick another pair than the xref index.
        const ix = this.objStmIndex(strm, n);
        const o = ix.lookup(ptr.id);
        if (o !== undefined) {
          const b = new Lexer(ix.data, 0, true);
          // Өгөгдлөөс цааш — EOF (өмнөхтэй ижил); сөрөг — PdfError (checkStructure өмнө нь татгалзана).
          const at = BigInt.asIntN(64, first + o);
          b.seek(at > BigInt(ix.data.length) ? ix.data.length : Number(at));
          x = asObj(b.readObject()) ?? null;
          break;
        }
        const ext = strm.key("Extends");
        if (ext.kind() !== "stream") throw new PdfError("cannot find object in stream");
        strm = ext;
      }
    } else {
      const b = new Lexer(this.bytes, xr.offset);
      const def = b.readObject();
      if (!(def instanceof ObjDef)) throw new PdfError(`loading ${ptr.id} ${ptr.gen}: not an objdef`);
      if (!ptrEq(def.ptr, p)) throw new PdfError(`loading ${ptr.id} ${ptr.gen}: found ${def.ptr.id} ${def.ptr.gen}`);
      x = def.obj;
    }
    return new Value(this, p, x!);
  }
}

/**
 * digitorus NewReader-ийн %%EOF/startxref хайлт: төгсгөлөөс 200, 400, … байтын цонхонд сүүлийн "%%EOF"-ийг олж, түүний
 * өмнөх 200 байтад мөрийн эхэнд байгаа сүүлийн "startxref"-ийг авна.
 */
function findStartXref(b: Uint8Array): number {
  const end = b.length;
  // Go-ийн давталт (цонх 200, 400, …; цонх бүрд төгсгөлийн \r\n\t зайг хасаад доош "%%EOF" хайна) нь O(n²/200) —
  // %%EOF-гүй 10 MiB баримтад хөтчийг цагаар гацаана. Ижил үр дүнг нэг удаагийн хайлтаар: хассан төгсгөлөөс доош сүүлийн
  // "%%EOF" (idx), түүнийг олох цонх = 200m > end − idx (цонхны яг эхэнд таарвал Go дараагийн цонхонд олдог), 200m ≤ end.
  let hi = end;
  while (hi > 0 && (b[hi - 1] === 10 || b[hi - 1] === 13 || b[hi - 1] === 9 || b[hi - 1] === 32)) hi--;
  let idx = -1;
  for (let i = hi - 5; i >= 0; i--) {
    if (b[i] === 0x25 && b[i + 1] === 0x25 && b[i + 2] === 0x45 && b[i + 3] === 0x4f && b[i + 4] === 0x46) {
      idx = i;
      break;
    }
  }
  if (idx < 0 || 200 * (Math.floor((end - idx) / 200) + 1) > end) throw new PdfError("not a PDF file: missing %%EOF");
  const eofEnd = idx + 5;
  const winStart = eofEnd - 200;
  // Go: buf 200 байт, ReadAt(winStart) — сөрөг бол уншихгүй (бүх тэг) → startxref олдохгүй.
  if (winStart < 0) throw new PdfError("malformed PDF file: missing final startxref");
  const buf = b.subarray(winStart, eofEnd);
  const i = findLastLine(buf, "startxref");
  if (i < 0) throw new PdfError("malformed PDF file: missing final startxref");
  return winStart + i;
}

function findLastLine(buf: Uint8Array, s: string): number {
  const str = fromLatin1(buf);
  let max = buf.length;
  for (;;) {
    const i = str.lastIndexOf(s, max - s.length);
    if (i <= 0 || i + s.length >= buf.length) return -1;
    const before = buf[i - 1];
    const after = buf[i + s.length];
    if ((before === 10 || before === 13) && (after === 10 || after === 13)) return i;
    max = i;
  }
}
