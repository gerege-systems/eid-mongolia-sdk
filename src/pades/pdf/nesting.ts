// checkStructure — Go SDK pades/internal/validate/nesting.go (CheckStructure)-ийн порт: PDF-ийг рекурсив parser-т
// (pdf/reader.ts — digitorus/pdf-ийн порт) өгөхөөс ӨМНӨХ хямд урьдчилсан шалгалт. Массив/толийн давхарлалт > 256,
// хэт их уншилт, задалсан ObjStm-ийн хэмжээ эсвэл давтаагүй ObjStm (/DecodeParms, олон шүүлтүүр) → StructureError
// (fail-closed). Шифрлэгдсэн баримтын ObjStm-ийг ч мөн адил шалгана (алгасахгүй): ciphertext нь zlib болж задрахгүй тул
// хууль ёсны баримтыг татгалзахгүй, харин /Encrypt-ийг түүхий байтаар (тайлбар, мөр, stream дотор) таних нь бүх ObjStm
// шалгалтыг унтраах тойруу зам байсан (Go SDK v0.21.1, 2026-11-04).
// Go-той ижил дүрэм (golden validate/v4 deep-nesting*) — нэг баримтад бүх SDK ижил хариу өгнө.

import { fromLatin1 } from "../bytes.js";
import { InflateLimitError, zlibInflatePrefix } from "./inflate.js";
import { NO_PTR, PRef, PStream, Reader, Value, WorkLimitError, isOOM, type ObjPtr, type PObj } from "./reader.js";

/** PDF объектын массив/толийн давхарлалтын дээд гүн (Go validate.MaxNesting). */
export const MAX_NESTING = 256;
const NEST_SCAN_FACTOR = 16; // нийт уншилтын төсөв = 16×len(doc) + 1 MiB
const MAX_OBJSTM_BYTES = 32 << 20; // бүх ObjStm-ийн задалсан нийт хэмжээ (zip bomb)
/** trailer / xref stream-ийн /Size дээд хязгаар (Go maxXrefSize; хууль ёсны 10 MiB баримтад хэдэн арван мянга). */
export const MAX_XREF_SIZE = 1 << 21;
/** /Extends гинжийн дээд урт (Go maxObjStmChain). */
const MAX_OBJSTM_CHAIN = 64;
/** xref хэсгийн дээд тоо (Go maxXrefSections). */
const MAX_XREF_SECTIONS = 128;
/**
 * ObjStm-ийн гишүүн хайлтын ажил (Go chargeObjStm, corpus v16). Go-ийн уншигч (digitorus) гишүүн бүрд stream-ийг дахин
 * задалж толгойг эхнээс нь токенчилдог тул хязгаарыг тэр уншигчаар хэмжсэн; энэ SDK-ийн уншигч ObjStm-ийг нэг удаа
 * задалж индекслэдэг ч дүгнэлт Go-той ижил байх ёстой:
 * - Σ хос² ≤ 2^25 (толгойн токенчлол; ганц ObjStm-д хамгийн ихдээ 5 792 гишүүн);
 * - Σ (posSum + 32 × ⌊posSum / n⌋ × c) ≤ 2^33 (задлалт; posSum = Σ min(First + offset, n), n — задалсан, c — шахсан урт);
 * - Σ хос × max(n, c) ≤ 2^30 (нэг дамжлага; v14/v15-ийн «хос × урт ≤ 2^30»).
 */
const MAX_OBJSTM_WORK = 2 ** 33;
const MAX_OBJSTM_PAIR_READS = 2 ** 25;
const OBJSTM_COMPRESSED_WEIGHT = 32;
const MAX_OBJSTM_PASS = 2 ** 30;
/** xref stream-ийн /DecodeParms /Columns-ийн дээд утга (Go maxPredictorColumns: мөр нь Σ /W ≤ 24 байт). */
const MAX_XREF_PREDICTOR_COLUMNS = 64;
/** Бусад stream-ийн predictor-ийн /Columns-ийн дээд утга (Go maxStreamColumns = 2^20; уншигчийн буфер 1+Columns байт). */
const MAX_STREAM_COLUMNS = 1 << 20;

export class StructureError extends Error {
  constructor() {
    super("PDF-ийн бүтэц хэт гүн давхарласан эсвэл хэт төвөгтэй");
    this.name = "StructureError";
  }
}

const isSpace = (c: number): boolean => c === 0 || c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d || c === 0x20;
// ()<>[]{}/%
const isDelim = (c: number): boolean =>
  c === 0x28 || c === 0x29 || c === 0x3c || c === 0x3e || c === 0x5b || c === 0x5d || c === 0x7b || c === 0x7d || c === 0x2f || c === 0x25;

const INT_RE = /^[+-]?\d+$/;
const INT64_MAX = 9223372036854775807n;

/** Go strconv.ParseInt(s, 10, 64)-ийн алдаагүй эсэх. */
const isInt = (s: string): boolean => INT_RE.test(s) && BigInt(s) <= INT64_MAX && BigInt(s) >= -INT64_MAX - 1n;

/** Go `v, _ := strconv.ParseInt(s, 10, 64)`: синтакс алдаа → 0, хэтрэлт → ±MaxInt64. */
function parseInt64(s: string): number {
  return Number(parseInt64Big(s));
}

/** parseInt64-ийн нарийн (bigint) хувилбар — int64-ийн wrap-тай тооцоонд. */
function parseInt64Big(s: string): bigint {
  if (!INT_RE.test(s)) return 0n;
  const v = BigInt(s);
  if (v > INT64_MAX) return INT64_MAX;
  if (v < -INT64_MAX - 1n) return -INT64_MAX - 1n;
  return v;
}

const enum Tok {
  EOF,
  Err,
  Arr,
  ArrEnd,
  Dict,
  DictEnd,
  Name,
  Word,
  Str,
}

class Lex {
  val = "";
  constructor(
    readonly b: Uint8Array,
    public pos: number,
  ) {}

  next(): Tok {
    const b = this.b;
    for (;;) {
      while (this.pos < b.length && isSpace(b[this.pos]!)) this.pos++;
      if (this.pos < b.length && b[this.pos] === 0x25) {
        while (this.pos < b.length && b[this.pos] !== 0x0d && b[this.pos] !== 0x0a) this.pos++;
        continue;
      }
      break;
    }
    if (this.pos >= b.length) return Tok.EOF;
    const c = b[this.pos++]!;
    switch (c) {
      case 0x3c: // <
        if (this.pos < b.length && b[this.pos] === 0x3c) {
          this.pos++;
          return Tok.Dict;
        }
        while (this.pos < b.length && b[this.pos] !== 0x3e) this.pos++;
        this.pos++;
        return Tok.Str;
      case 0x28: // (
        for (let depth = 1; this.pos < b.length && depth > 0; this.pos++) {
          const x = b[this.pos];
          if (x === 0x28) depth++;
          else if (x === 0x29) depth--;
          else if (x === 0x5c) this.pos++;
        }
        return Tok.Str;
      case 0x5b:
        return Tok.Arr;
      case 0x5d:
        return Tok.ArrEnd;
      case 0x7b:
      case 0x7d:
        this.val = String.fromCharCode(c);
        return Tok.Word;
      case 0x2f: {
        // /нэр (#xx)
        let name = "";
        while (this.pos < b.length && !isDelim(b[this.pos]!) && !isSpace(b[this.pos]!)) {
          if (b[this.pos] === 0x23 && this.pos + 2 < b.length) {
            const hx = String.fromCharCode(b[this.pos + 1]!, b[this.pos + 2]!);
            if (/^[0-9a-fA-F]{2}$/.test(hx)) {
              name += String.fromCharCode(parseInt(hx, 16));
              this.pos += 3;
              continue;
            }
          }
          name += String.fromCharCode(b[this.pos]!);
          this.pos++;
        }
        this.val = name;
        return Tok.Name;
      }
      case 0x3e: // >
        if (this.pos < b.length && b[this.pos] === 0x3e) {
          this.pos++;
          return Tok.DictEnd;
        }
        return Tok.Err;
      case 0x29:
        return Tok.Err;
    }
    const start = this.pos - 1;
    while (this.pos < b.length && !isDelim(b[this.pos]!) && !isSpace(b[this.pos]!)) this.pos++;
    this.val = fromLatin1(b, start, this.pos);
    return Tok.Word;
  }
}

interface Frame {
  dict: boolean;
  expectKey: boolean;
  key: string;
  /** Массивын дууссан элементийн тоо. */
  n: number;
}

interface ObjStmInfo {
  typ: string;
  filter: string;
  filters: number;
  parms: boolean;
  indirect: boolean;
  /**
   * /DecodeParms-ийн predictor-ийн мөр (Go objStmInfo): уншигч /Predictor 12 үед 1+Columns байтын буфер хуваарилна.
   * parmsRef — /DecodeParms-ийн дотор ямар ч лавлагаа (xref stream-д хориотой); parmsLibRef — уншигчийн resolve хийдэг
   * лавлагаа (параметрийн /Predictor /Columns); parmsElemRefs — лавлагаа болсон /DecodeParms массивын элементүүдийн индекс:
   * зөвхөн /Filter массивын ижил индекст зургийн кодек (IMAGE_FILTERS) шууд нэрээр байвал зөвшөөрнө; columnsBad — параметрийн /Columns шууд
   * бүхэл биш эсвэл < 1; columnsMax — хамгийн их бүхэл /Columns.
   */
  parmsRef: boolean;
  parmsLibRef: boolean;
  parmsElemRefs: number[];
  /** /Filter массивын нэрс (давхар түлхүүрийн сүүлийнх). */
  filterNames: string[];
  /** /Filter, /DecodeParms-ийн элементийн индекс найдваргүй (fail-closed). */
  pairOdd: boolean;
  columnsBad: boolean;
  columnsMax: number;
  /** /First (Go int64; offset-тэй нэмэхэд wrap — bigint). */
  first: bigint;
  nCount: number;
  /** xref stream: /W, /Index-ийн бүхэл утгууд (давхар түлхүүрийн сүүлийнх); бүхэл биш элемент → *Bad. */
  w: number[];
  index: number[];
  wBad: boolean;
  indexBad: boolean;
  wSet: boolean;
  indexSet: boolean;
  size: number;
  sizeSet: boolean;
  /** Шууд бүхэл /Length (-1 — байхгүй). */
  length: number;
}

/**
 * Уншигч (reader.ts applyFilter, Go applyFilter) огт задалдаггүй зургийн кодек: параметрийг нь уншихаас өмнө «unknown
 * filter» гэж зогсдог тул /Predictor /Columns-ийн буфер хуваарилагдахгүй.
 */
const IMAGE_FILTERS: ReadonlySet<string> = new Set(["DCTDecode", "JBIG2Decode", "CCITTFaxDecode", "JPXDecode"]);

/** Лавлагаа элемент бүр зургийн кодекийнх (сканнер: /Filter [/FlateDecode /DCTDecode] /DecodeParms [null 7 0 R]). */
const parmsElemsOK = (info: ObjStmInfo): boolean =>
  info.parmsElemRefs.every((i) => !info.pairOdd && i < info.filterNames.length && IMAGE_FILTERS.has(info.filterNames[i]!));

class Scan {
  /** Дээд түвшний /Size > MAX_XREF_SIZE. */
  bigSize = false;
  /** Одоогийн дээд түвшний объект `trailer` түлхүүр үгийн араас (checkStructure тавина). */
  fromTrailer = false;
  /** xref хэсгийн тоо, xref stream-ийн мөрийн нийлбэр, ObjStm-ийн гишүүн хайлтын ажил (Go nestScan; MAX_OBJSTM_*). */
  sections = 0;
  xrefEntries = 0;
  objStmWork = 0;
  objStmPairReads = 0;
  objStmPass = 0;

  constructor(
    public budget: number,
    public inflateLeft: number,
  ) {}

  /** b[start:]-аас reader-ийн нэг объектыг (давхар `N G obj`-ийг оруулаад) гүнээр шалгана. */
  object(b: Uint8Array, start: number, allowStream: boolean): void {
    const l = new Lex(b, start);
    try {
      this.objectBody(l, start, allowStream);
    } finally {
      this.budget -= l.pos - start;
    }
  }

  private objectBody(l: Lex, start: number, allowStream: boolean): void {
    const stack: Frame[] = [];
    const info: ObjStmInfo = {
      typ: "",
      filter: "",
      filters: 0,
      parms: false,
      indirect: false,
      parmsRef: false,
      parmsLibRef: false,
      parmsElemRefs: [],
      filterNames: [],
      pairOdd: false,
      columnsBad: false,
      columnsMax: 0,
      first: 0n,
      nCount: 0,
      w: [],
      index: [],
      wBad: false,
      indexBad: false,
      wSet: false,
      indexSet: false,
      size: 0,
      sizeSet: false,
      length: -1,
    };
    const trailer = this.fromTrailer && allowStream;
    this.fromTrailer = false;
    for (;;) {
      if (this.budget - (l.pos - start) < 0) throw new StructureError();
      const tok = l.next();
      const top = stack.length - 1;
      if (top >= 0 && stack[top]!.dict && stack[top]!.expectKey) {
        if (tok === Tok.DictEnd) {
          stack.pop();
          if (stack.length === 0) {
            if (trailer) this.sections++;
            // Ямар ч stream-ийн (ба толийн) /DecodeParms: /Columns шууд бүхэл 1…2^20, уншигчийн resolve хийдэг лавлагаагүй
            // (Go: уншигч /Type-ийг шалгахаас өмнө stream-ийг нээж болно).
            if (info.parmsLibRef || !parmsElemsOK(info) || info.columnsBad || info.columnsMax > MAX_STREAM_COLUMNS) throw new StructureError();
            if (allowStream && !trailer && info.typ === "XRef") this.xrefStm(info);
            if (allowStream && (info.typ === "ObjStm" || info.typ === "XRef" || info.indirect)) this.objStm(l, info);
            return;
          }
          const p = stack[stack.length - 1]!;
          p.expectKey = p.dict;
          p.n++;
          continue;
        }
        if (tok === Tok.Name) {
          stack[top]!.key = l.val;
          stack[top]!.expectKey = false;
          continue;
        }
        return; // non-name key — reader энд унана
      }
      // Утга уншина.
      let done = false;
      switch (tok) {
        case Tok.EOF:
        case Tok.Err:
        case Tok.DictEnd:
          return;
        case Tok.Arr:
        case Tok.Dict:
          if (stack.length >= MAX_NESTING) throw new StructureError();
          if (stack.length === 1 && stack[0]!.dict && stack[0]!.key === "DecodeParms") info.parms = true;
          if (stack.length === 1 && stack[0]!.dict && stack[0]!.key === "Filter") {
            // reader: давхар түлхүүрийн сүүлийнх (Map.set); массивын нэрсийг noteScalar тоолно
            info.filter = "";
            info.filters = 0;
            info.filterNames = [];
          }
          if (stack.length === 2 && stack[0]!.dict && stack[0]!.key === "Filter") info.pairOdd = true;
          if (stack.length === 1 && stack[0]!.dict && stack[0]!.key === "W") {
            info.w = [];
            info.wSet = true;
            info.wBad = tok !== Tok.Arr;
          }
          if (stack.length === 1 && stack[0]!.dict && stack[0]!.key === "Index") {
            info.index = [];
            info.indexSet = true;
            info.indexBad = tok !== Tok.Arr;
          }
          if (stack.length === 2 && stack[0]!.dict && stack[0]!.key === "W") info.wBad = true; // массив доторх массив/толь
          if (stack.length === 2 && stack[0]!.dict && stack[0]!.key === "Index") info.indexBad = true;
          stack.push({ dict: tok === Tok.Dict, expectKey: tok === Tok.Dict, key: "", n: 0 });
          continue;
        case Tok.ArrEnd:
          if (top < 0 || stack[top]!.dict) return;
          stack.pop();
          break;
        case Tok.Word:
          if (isInt(l.val)) {
            const save = l.pos;
            const saveVal = l.val;
            if (l.next() === Tok.Word && isInt(l.val)) {
              const t3 = l.next();
              if (t3 === Tok.Word && l.val === "R") {
                if (stack.length === 1 && stack[0]!.dict && ["Type", "Filter", "DecodeParms", "N", "First"].includes(stack[0]!.key)) info.indirect = true;
                const n = stack.length;
                if (n >= 2 && stack[0]!.dict && stack[0]!.key === "DecodeParms") {
                  info.parmsRef = true;
                  const top1 = stack[n - 1]!;
                  if (n === 2 && !stack[1]!.dict) info.parmsElemRefs.push(stack[1]!.n);
                  else if (top1.dict && (top1.key === "Predictor" || top1.key === "Columns")) info.parmsLibRef = true;
                }
                // /Filter [6 0 R] — reader index()-ээр resolve хийж задална (DecodeParms-ийн гүн дэх лавлагаа, жишээ нь
                // /JBIG2Globals, хууль ёсны тул зөвхөн Filter).
                if (stack.length === 2 && stack[0]!.dict && stack[0]!.key === "Filter") {
                  info.indirect = true;
                  info.pairOdd = true;
                }
                // /W, /Index-ийн лавлагаа (массив эсвэл элемент) — уншигч resolve хийхгүй, алдаа өгнө.
                if ((stack.length === 1 || stack.length === 2) && stack[0]!.dict) {
                  if (stack[0]!.key === "W") {
                    info.wSet = true;
                    info.wBad = true;
                  } else if (stack[0]!.key === "Index") {
                    info.indexSet = true;
                    info.indexBad = true;
                  }
                }
                done = true; // лавлагаа = нэг утга
              } else if (t3 === Tok.Word && l.val === "obj") {
                if (stack.length > 0 && stack[0]!.dict && (stack[0]!.key === "Filter" || stack[0]!.key === "DecodeParms")) info.pairOdd = true;
                continue; // давхар `N G obj` — дараагийн утга нь энэ объектын үргэлжлэл
              }
            }
            if (!done) {
              l.pos = save;
              l.val = saveVal;
            }
          }
          if (!done) this.noteScalar(stack, info, tok, l.val);
          break;
        case Tok.Name:
        case Tok.Str:
          this.noteScalar(stack, info, tok, l.val);
          break;
      }
      // Нэг утга дууслаа.
      if (stack.length === 0) return;
      const f = stack[stack.length - 1]!;
      if (f.dict) f.expectKey = true;
      else f.n++;
    }
  }

  /** Дээд түвшний толийн (ба /Filter массивын) энгийн утгыг тэмдэглэнэ. */
  noteScalar(stack: Frame[], info: ObjStmInfo, tok: Tok, val: string): void {
    const n = stack.length;
    if (n >= 2 && stack[0]!.dict && stack[0]!.key === "DecodeParms" && stack[n - 1]!.dict && stack[n - 1]!.key === "Columns") {
      if (tok !== Tok.Word || !isInt(val) || BigInt(val) < 1n) info.columnsBad = true;
      else info.columnsMax = Math.max(info.columnsMax, parseInt64(val));
    }
    if (stack.length === 1 && stack[0]!.dict) {
      switch (stack[0]!.key) {
        case "Type":
          if (tok === Tok.Name) info.typ = val;
          break;
        case "Filter":
          info.filterNames = [];
          if (tok === Tok.Name) {
            info.filter = val;
            info.filters = 1;
          } else {
            // null → reader шүүлтүүргүй (түүхийгээр) уншина; давхар түлхүүрийн сүүлийнх
            info.filter = "";
            info.filters = 0;
          }
          break;
        case "DecodeParms":
          if (!(tok === Tok.Word && val === "null")) info.parms = true;
          break;
        case "N":
          info.nCount = parseInt64(val);
          break;
        case "Size":
          if (tok === Tok.Word && isInt(val) && BigInt(val) > BigInt(MAX_XREF_SIZE)) this.bigSize = true;
          info.size = parseInt64(val);
          info.sizeSet = tok === Tok.Word && isInt(val);
          break;
        case "First":
          info.first = parseInt64Big(val);
          break;
        case "Length":
          info.length = tok === Tok.Word && isInt(val) && parseInt64(val) >= 0 ? parseInt64(val) : -1;
          break;
        case "W":
          info.w = [];
          info.wSet = true;
          info.wBad = true;
          break;
        case "Index":
          info.index = [];
          info.indexSet = true;
          info.indexBad = true;
          break;
      }
    } else if (stack.length === 2 && stack[0]!.dict && stack[0]!.key === "Filter" && !stack[1]!.dict && tok === Tok.Name) {
      info.filter = val;
      info.filters++;
      info.filterNames.push(val);
    } else if (stack.length === 2 && stack[0]!.dict && stack[0]!.key === "Filter") {
      info.pairOdd = true;
    } else if (stack.length === 2 && stack[0]!.dict && stack[0]!.key === "DecodeParms" && !stack[1]!.dict && !(tok === Tok.Word && val === "null")) {
      info.pairOdd = true;
    } else if (stack.length === 2 && stack[0]!.dict && !stack[1]!.dict && (stack[0]!.key === "W" || stack[0]!.key === "Index")) {
      const ok = tok === Tok.Word && isInt(val);
      if (stack[0]!.key === "W") {
        info.w.push(parseInt64(val));
        info.wBad ||= !ok;
      } else {
        info.index.push(parseInt64(val));
        info.indexBad ||= !ok;
      }
    }
  }

  /** Go xrefStm: хэсгийн тоо; /W-ийн элемент 0…8, мөрийн урт > 0; /Index-ийн хос ≥ 0, start+count ≤ 2^21; нийлбэр ≤ 2^21. */
  private xrefStm(info: ObjStmInfo): void {
    this.sections++;
    if (info.wSet && !info.wBad && info.w.length >= 3) {
      let row = 0;
      for (const w of info.w) {
        if (w < 0 || w > 8) throw new StructureError();
        row += w;
      }
      if (row === 0) throw new StructureError();
    }
    if (info.indexSet && !info.indexBad && info.index.length % 2 === 0) {
      for (let i = 0; i < info.index.length; i += 2) {
        const start = info.index[i]!;
        const n = info.index[i + 1]!;
        if (start < 0 || n < 0 || start > MAX_XREF_SIZE || n > MAX_XREF_SIZE - start) throw new StructureError();
        this.xrefEntries += n;
      }
    } else if (!info.indexSet && info.sizeSet && info.size >= 0) {
      this.xrefEntries += Math.min(info.size, MAX_XREF_SIZE + 1);
    }
    if (this.xrefEntries > MAX_XREF_SIZE) throw new StructureError();
  }

  /**
   * Go chargeObjStm — нэг ObjStm-ийн гишүүн хайлтын ажил (n — задалсан урт, c — шахсан урт; FlateDecode биш бол 0):
   * хос² → MAX_OBJSTM_PAIR_READS; хос × max(n, c) → MAX_OBJSTM_PASS; posSum + 32 × ⌊posSum / n⌋ × c → MAX_OBJSTM_WORK
   * (нийлбэрүүд). Go-ийн бүхэл хуваалттай ижил.
   */
  private chargeObjStm(pairs: number, n: number, posSum: number, c: number): void {
    if (pairs > 0 && pairs > Math.floor((MAX_OBJSTM_PAIR_READS - this.objStmPairReads) / pairs)) throw new StructureError();
    this.objStmPairReads += pairs * pairs;
    const m = Math.max(n, c);
    if (pairs > 0 && m > 0 && pairs > Math.floor((MAX_OBJSTM_PASS - this.objStmPass) / m)) throw new StructureError();
    this.objStmPass += pairs * m;
    const w = n > 0 ? posSum + OBJSTM_COMPRESSED_WEIGHT * Math.floor(posSum / n) * c : 0;
    if (w > MAX_OBJSTM_WORK - this.objStmWork) throw new StructureError();
    this.objStmWork += w;
  }

  /** `stream`-ийн араас FlateDecode өгөгдлийг (zlib өөрөө төгсөнө) задалж, толгойн offset бүрээс объектыг шалгана. */
  private objStm(l: Lex, info: ObjStmInfo): void {
    if (l.next() !== Tok.Word || l.val !== "stream") return;
    if (info.indirect) throw new StructureError(); // /Type /Filter /N /First лавлагаагаар — хууль ёсны баримтад гардаггүй
    if (info.typ !== "ObjStm" && info.typ !== "XRef") return;
    const b = l.b;
    let p = l.pos;
    if (p < b.length && b[p] === 0x0d) p++;
    if (p < b.length && b[p] === 0x0a) p++;
    if (info.typ === "XRef") {
      // xref stream: /DecodeParms-д лавлагаагүй, /Columns ≤ 64 (Go maxPredictorColumns).
      if (info.parmsRef || info.columnsMax > MAX_XREF_PREDICTOR_COLUMNS) throw new StructureError();
      this.xrefData(b.subarray(p), info);
      return;
    }
    // ObjStm зургийн кодектой байдаггүй; reader лавлагааг кодекийн нэрээс өмнө resolve хийнэ (мөчлөг) — fail-closed.
    if (info.parmsElemRefs.length > 0) throw new StructureError();
    if (info.filters === 0) {
      // шахаагүй ObjStm — өгөгдөл нь файлын үлдсэн хэсэг; ажлын тооцоонд шууд /Length (байвал)
      const data = b.subarray(p);
      const n = info.length >= 0 ? Math.min(data.length, info.length) : data.length;
      const { pairs, posSum } = this.objStmData(data, info, n);
      this.chargeObjStm(pairs, n, posSum, 0);
      return;
    }
    if (info.filters > 1) throw new StructureError(); // reader [/FlateDecode /FlateDecode …]-г гинжлэн задалдаг — давтахгүй, fail-closed
    if (info.filter !== "FlateDecode") return; // reader дэмжихгүй шүүлтүүр
    if (info.parms) throw new StructureError(); // predictor-тэй ObjStm-ийг давтахгүй — fail-closed
    // c — шахсан өгөгдлийн урт: шууд /Length (уншигч зөвхөн тэр мужаас задална), байхгүй бол файлын үлдэгдэл.
    const c = info.length >= 0 ? Math.min(b.length - p, info.length) : b.length - p;
    let data: Uint8Array;
    try {
      // Файлын үлдсэн хэсгийг (уншигч /Length хүртэл) — /Length-ийн араах эвдэрсэн байтын алдаанд тайлсан хэсгийг шалгана.
      data = zlibInflatePrefix(b.subarray(p), this.inflateLeft, 64 << 10);
    } catch (e) {
      if (e instanceof InflateLimitError) throw new StructureError();
      if (isOOM(e)) throw e;
      return; // reader мөн задалж чадахгүй
    }
    this.inflateLeft -= data.length;
    this.budget -= data.length;
    const { pairs, posSum } = this.objStmData(data, info, data.length);
    this.chargeObjStm(pairs, data.length, posSum, c);
  }

  /**
   * Go xrefData: xref stream-ийн олон шүүлтүүр → StructureError; FlateDecode бол задалж (predictor-ийг тооцохгүй — хэмжээ
   * л) ObjStm-тэй хуваалцсан задлалтын төсвөөс хасна.
   */
  private xrefData(b: Uint8Array, info: ObjStmInfo): void {
    if (info.filters === 0) return;
    if (info.filters > 1) throw new StructureError();
    if (info.filter !== "FlateDecode") return;
    let data: Uint8Array;
    try {
      data = zlibInflatePrefix(b, this.inflateLeft, 64 << 10);
    } catch (e) {
      if (e instanceof InflateLimitError) throw new StructureError();
      if (isOOM(e)) throw e;
      return;
    }
    this.inflateLeft -= data.length;
  }

  /**
   * Go objStmData — толгойн хос бүрийн объектыг шалгана. pairs — уншсан хосын тоо (эхний токен нь EOF биш давталт),
   * posSum — Σ min(First + offset, n) (offset ≥ 0; уншигч гишүүнийг олохын тулд задлах байт). Offset-ийг Go-ийн уншигчтай
   * ижлээр: бүхэл биш токен (мөн EOF, int64-аас хэтэрсэн) = 0, First + offset нь int64-ийн wrap-тай; сөрөг байрлал →
   * StructureError (шалгаж чадахгүй байрлал, хууль ёсны баримтад гардаггүй).
   */
  private objStmData(data: Uint8Array, info: ObjStmInfo, n: number): { pairs: number; posSum: number } {
    const l = new Lex(data, 0);
    let pairs = 0;
    let posSum = 0;
    let firstDone = false; // бүхэл бус offset олон байж болно — `first`-ийг нэг л удаа шалгана (Go)
    for (let i = 0; i < info.nCount; i++) {
      if (l.next() === Tok.EOF) break;
      pairs++;
      const off = l.next() === Tok.Word && isInt(l.val) ? BigInt(l.val) : 0n;
      const at = BigInt.asIntN(64, info.first + off);
      if (at < 0n) throw new StructureError();
      posSum += at < BigInt(n) ? Number(at) : n;
      if (at >= BigInt(data.length) || (at === info.first && firstDone)) continue;
      firstDone ||= at === info.first;
      if (this.budget < 0) throw new StructureError();
      this.object(data, Number(at), false);
    }
    if (this.budget < 0) throw new StructureError();
    return { pairs, posSum };
  }
}

/**
 * Go validate.CheckStructure: reader объектыг задалж эхэлдэг байж болох бүх цэгээс (`obj` ба `trailer` түлхүүр үгийн
 * дараа, /Type /ObjStm stream-ийн толгойн offset бүрээс) эхний объект дуусах хүртэл давхарлалтын гүнийг тоолно.
 * Хамгаалалтын нэг давхарга — итгэлгүй PDF задлалыг бүхэлд нь аюулгүй болгохгүй.
 * @throws {StructureError}
 */
export function checkStructure(doc: Uint8Array): void {
  const text = fromLatin1(doc);
  const s = new Scan(NEST_SCAN_FACTOR * doc.length + (1 << 20), MAX_OBJSTM_BYTES);
  for (const kw of ["obj", "trailer"]) {
    for (let i = 0; ; ) {
      const k = text.indexOf(kw, i);
      if (k < 0) break;
      const at = k + kw.length;
      i = at;
      // Токен нь хоёр талдаа зай/хязгаарлагчтай (`endobj`, `objx` — өөр түлхүүр үг).
      if ((k > 0 && !isSpace(doc[k - 1]!) && !isDelim(doc[k - 1]!)) || (at < doc.length && !isSpace(doc[at]!) && !isDelim(doc[at]!))) continue;
      s.fromTrailer = kw === "trailer";
      s.object(doc, at, true);
    }
  }
  if (s.bigSize || s.sections > MAX_XREF_SECTIONS || s.xrefEntries > MAX_XREF_SIZE) throw new StructureError();
  checkObjStmGraph(doc);
  checkObjStmIds(doc);
}

/**
 * Go checkObjStmGraph (PRECHECKS #2b): уншигч ObjStm доторх объектыг уншихдаа агуулагч stream-ийг (мөн толгойн
 * /Length /Filter /DecodeParms /N /First /Extends лавлагааг) рекурсээр resolve хийдэг — мөчлөг нь хязгааргүй рекурс.
 * ISO 32000-1 §7.5.7-оор хууль ёсны баримтад гардаггүй тул fail-closed: агуулагч нь өөрөө ObjStm доторх объект;
 * агуулагч (ба /Extends-ээр холбогдсон) stream-ийн толгойн лавлагаа ObjStm доторх объект руу; /Extends мөчлөг / > 64;
 * xref-ийн заасан /Type /ObjStm агуулагч /Extends-тэй (corpus v16: Go-ийн уншигч хайлт бүрд бүх гинжийг уншдаг; хууль
 * ёсны бичигчид /Extends ашигладаггүй). Уншигч нээгдэхгүй эсвэл задрахгүй бол энд шийдэхгүй (дуудагч өөрөө PDF_INVALID
 * болгоно); уншигчийн ажлын төсөв дууссан бол StructureError (Go graphRecovered).
 */
function checkObjStmGraph(doc: Uint8Array): void {
  let r: Reader;
  try {
    r = new Reader(doc);
  } catch (e) {
    if (e instanceof WorkLimitError) throw new StructureError();
    if (isOOM(e)) throw e;
    return;
  }
  const xr = r.xref;
  const registered = (p: ObjPtr): boolean => p.id < xr.length && xr[p.id]!.ptr.id === p.id && xr[p.id]!.ptr.gen === p.gen;
  const inStream = (p: ObjPtr): boolean => registered(p) && xr[p.id]!.inStream;
  const containers = new Map<string, ObjPtr>();
  for (const e of xr) {
    if (!e.inStream) continue;
    if (inStream(e.stream)) throw new StructureError();
    containers.set(`${e.stream.id} ${e.stream.gen}`, e.stream);
  }
  for (const c of containers.values()) {
    const seen = new Set<string>();
    for (let p = c; registered(p); ) {
      const k = `${p.id} ${p.gen}`;
      if (seen.has(k) || seen.size > MAX_OBJSTM_CHAIN) throw new StructureError();
      seen.add(k);
      let val: Value;
      try {
        const e = xr[p.id]!.ptr;
        val = r.resolve(e, new PRef(e.id, e.gen));
      } catch (err) {
        if (err instanceof WorkLimitError) throw new StructureError();
        if (isOOM(err)) throw err;
        return; // уншигч энд унадаг баримт — дуудагч PDF_INVALID
      }
      const v = val.data;
      if (!(v instanceof PStream)) break;
      let bad = false;
      walkRefs(v.hdr, 0, (x) => (bad ||= inStream(x)));
      if (bad) throw new StructureError();
      // xref-ийн заасан /Type /ObjStm агуулагч /Extends-тэй → fail-closed (Go: /Type-ийг толгойн лавлагааг шалгасны дараа).
      if (p === c && v.hdr.has("Extends")) {
        let typ: string;
        try {
          typ = val.key("Type").name();
        } catch (err) {
          if (err instanceof WorkLimitError) throw new StructureError();
          if (isOOM(err)) throw err;
          return;
        }
        if (typ === "ObjStm") throw new StructureError();
      }
      const ext = v.hdr.get("Extends");
      if (!(ext instanceof PRef)) break;
      p = { id: ext.id, gen: ext.gen };
    }
  }
}

/** Go walkRefs — задалсан утга (dict / array) доторх бүх лавлагаа. */
function walkRefs(v: PObj | undefined, depth: number, fn: (p: ObjPtr) => void): void {
  if (depth > MAX_NESTING) return;
  if (v instanceof PRef) fn({ id: v.id, gen: v.gen });
  else if (v instanceof Map) for (const x of v.values()) walkRefs(x, depth + 1, fn);
  else if (Array.isArray(v)) for (const x of v) walkRefs(x, depth + 1, fn);
}

/**
 * Go checkObjStmIDs (PRECHECKS #2b): every reader must find the same object-stream member. The reader here (pdf/reader.ts,
 * a port of the Go library) takes the FIRST header pair whose uint32 id equals the object number; the validator
 * (validate/pdfobj.ts) and the native SDKs take the pair at the xref entry's index. Fail-closed (StructureError) for every
 * object stream named by an entry of the effective xref, when an integer header id is negative, ≥ 2^21 or not an int64,
 * appears twice, or an xref entry (object n, this container, index k) has no header pair k or pair k's id ≠ n. Members
 * no xref entry names are tolerated unless they break the id rules. The header is read like the Go library (HeaderLex);
 * a container the reader cannot read (not a /Type /ObjStm stream, undecodable, > 32 MiB decoded) fails every lookup in
 * every reader and is skipped. After this check, the reader's first-id-match lookup and the index lookup agree for every
 * object the xref places in an object stream: pair k is the only pair with id n and ids < 2^21 survive uint32 unchanged.
 */
function checkObjStmIds(doc: Uint8Array): void {
  let r: Reader;
  try {
    r = new Reader(doc);
  } catch (e) {
    if (e instanceof WorkLimitError) throw new StructureError();
    if (isOOM(e)) throw e;
    return;
  }
  // An encrypted document's object streams are ciphertext to this reader (it does not decrypt; the Go library does and
  // checks the plaintext header). Every operation rejects such a document as PDF_ENCRYPTED by the same trailer key
  // (precheck encrypted()), so its headers are not read here.
  if (r.trailerValue().keys().includes("Encrypt")) return;
  const xr = r.xref;
  const members = new Map<string, { c: ObjPtr; m: [number, number][] }>();
  for (const e of xr) {
    if (!e.inStream) continue;
    const k = `${e.stream.id} ${e.stream.gen}`;
    let g = members.get(k);
    if (g === undefined) members.set(k, (g = { c: e.stream, m: [] }));
    g.m.push([e.ptr.id, e.offset]);
  }
  for (const { c, m } of members.values()) {
    if (c.id >= xr.length || xr[c.id]!.ptr.id !== c.id || xr[c.id]!.ptr.gen !== c.gen) continue;
    const ids = objStmHeaderIds(r, c);
    if (ids === undefined) continue;
    for (const [n, k] of m) if (k < 0 || k >= ids.length || ids[k] !== n) throw new StructureError();
  }
}

/** Go objStmHeaderIDs: the ids of container c's header pairs as the library reads them (non-integer → 0); undefined = unreadable. */
function objStmHeaderIds(r: Reader, c: ObjPtr): number[] | undefined {
  let data: Uint8Array;
  let n: number;
  try {
    const v = r.resolve(NO_PTR, new PRef(c.id, c.gen));
    if (v.kind() !== "stream" || v.key("Type").name() !== "ObjStm") return undefined;
    n = v.key("N").int64();
    data = v.streamData(true);
  } catch (e) {
    // The reader's work budget is not "unreadable": fail closed (Go checkObjStmIDsWith, corpus v16; it was accepted).
    if (e instanceof WorkLimitError) throw new StructureError();
    if (isOOM(e)) throw e;
    return undefined;
  }
  if (data.length > MAX_OBJSTM_BYTES) return undefined;
  const h = new HeaderLex(data);
  const ids: number[] = [];
  const seen = new Set<number>();
  for (let i = 0; i < n; i++) {
    const tok = h.token();
    if (tok === undefined) break;
    let id = 0;
    if (INT_RE.test(tok)) {
      const v = BigInt(tok);
      if (v < 0n || v >= BigInt(MAX_XREF_SIZE) || seen.has(Number(v))) throw new StructureError();
      id = Number(v);
      seen.add(id);
    }
    if (h.token() === undefined) break; // end of data or a token the library rejects: this pair is never matched
    ids.push(id);
  }
  return ids;
}

const isHex = (c: number): boolean => (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);

/**
 * Go headerLex — the library's readToken as an object-stream header reads it: a keyword / number is returned as its text;
 * a delimiter token ([ ] { } << >>), a string or a name is consumed and returned as "" (not an integer → 0). undefined at
 * the end of data or at a token the library rejects (a lone ")" or ">", an unterminated or malformed string, a malformed
 * # escape in a name).
 */
class HeaderLex {
  private pos = 0;

  constructor(private readonly b: Uint8Array) {}

  token(): string | undefined {
    const b = this.b;
    while (this.pos < b.length) {
      if (isSpace(b[this.pos]!)) this.pos++;
      else if (b[this.pos] === 0x25) {
        while (this.pos < b.length && b[this.pos] !== 0x0d && b[this.pos] !== 0x0a) this.pos++;
      } else break;
    }
    if (this.pos >= b.length) return undefined;
    const c = b[this.pos]!;
    const next = this.pos + 1 < b.length ? b[this.pos + 1]! : 0;
    if (c === 0x5b || c === 0x5d || c === 0x7b || c === 0x7d) {
      this.pos++;
      return "";
    }
    if ((c === 0x3c || c === 0x3e) && next === c) {
      this.pos += 2;
      return "";
    }
    if (c === 0x3c) {
      this.pos++;
      return this.hexString() ? "" : undefined;
    }
    if (c === 0x28) {
      this.pos++;
      return this.literalString() ? "" : undefined;
    }
    if (c === 0x2f) {
      this.pos++;
      return this.name() ? "" : undefined;
    }
    if (c === 0x29 || c === 0x3e) return undefined;
    const s = this.pos;
    while (this.pos < b.length && !isSpace(b[this.pos]!) && !isDelim(b[this.pos]!)) this.pos++;
    return fromLatin1(b, s, this.pos);
  }

  /** After "<": digit pairs (whitespace anywhere) up to ">"; a non-hex byte or the end of data fails. */
  private hexString(): boolean {
    const next = (): number | undefined => {
      while (this.pos < this.b.length && isSpace(this.b[this.pos]!)) this.pos++;
      if (this.pos >= this.b.length) return undefined;
      return this.b[this.pos++]!;
    };
    for (;;) {
      const c = next();
      if (c === undefined) return false;
      if (c === 0x3e) return true;
      const c2 = next();
      if (c2 === undefined || !isHex(c) || !isHex(c2)) return false;
    }
  }

  /** After "(": balanced parentheses; escapes n r b t f ( ) \\ EOL and octal ≤ 255 (any other escape fails); the end of data fails. */
  private literalString(): boolean {
    const b = this.b;
    for (let depth = 1; this.pos < b.length; ) {
      const c = b[this.pos++]!;
      if (c === 0x28) depth++;
      else if (c === 0x29) {
        if (--depth === 0) return true;
      } else if (c === 0x5c) {
        if (this.pos >= b.length) return false;
        const e = b[this.pos++]!;
        if (e === 0x6e || e === 0x72 || e === 0x62 || e === 0x74 || e === 0x66 || e === 0x28 || e === 0x29 || e === 0x5c || e === 0x0a) continue;
        if (e === 0x0d) {
          if (this.pos < b.length && b[this.pos] === 0x0a) this.pos++;
        } else if (e >= 0x30 && e <= 0x37) {
          let x = e - 0x30;
          for (let k = 0; k < 2 && this.pos < b.length && b[this.pos]! >= 0x30 && b[this.pos]! <= 0x37; k++) x = x * 8 + (b[this.pos++]! - 0x30);
          if (x > 255) return false;
        } else return false;
      }
    }
    return false;
  }

  /** After "/": regular bytes up to a delimiter or whitespace; "#" must be followed by two hex digits. */
  private name(): boolean {
    const b = this.b;
    while (this.pos < b.length && !isSpace(b[this.pos]!) && !isDelim(b[this.pos]!)) {
      if (b[this.pos] === 0x23) {
        if (this.pos + 2 >= b.length || !isHex(b[this.pos + 1]!) || !isHex(b[this.pos + 2]!)) return false;
        this.pos += 3;
      } else this.pos++;
    }
    return true;
  }
}
