// /repair-ийн тест PDF-ууд — бүгд кодоор үүсгэсэн (жинхэнэ баримт үгүй). test/repair.test.ts ба scripts/repair-e2e.mjs.
import { deflateSync } from "node:zlib";

const bytes = (s) => new Uint8Array(Buffer.from(s, "latin1"));
export const latin1 = (b) => Buffer.from(b).toString("latin1");

/** Хуудас бүрийн агуулга — засварын дараа байт-ижил үлдэх ёстой. */
export const content = (i) => `BT /F1 24 Tf 72 700 Td (Repair test page ${i}) Tj ET\n72 600 200 40 re S`;

/** 1 — Catalog, 2 — Pages, 3 — фонт, дараа нь хуудас бүрд 2 объект; `extra` — нэмэлт объектын бие, `set` — { дугаар: бие } солих. */
function objects({ pages = 2, catalog = "", extra = [], set = {} } = {}) {
  const kids = Array.from({ length: pages }, (_, i) => `${4 + 2 * i} 0 R`).join(" ");
  const out = [
    `<< /Type /Catalog /Pages 2 0 R ${catalog} >>`,
    `<< /Type /Pages /Kids [${kids}] /Count ${pages} >>`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];
  for (let i = 0; i < pages; i++) {
    const c = content(i + 1);
    out.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents ${5 + 2 * i} 0 R >>`);
    out.push(`<< /Length ${c.length} >>\nstream\n${c}\nendstream`);
  }
  for (const [n, body] of Object.entries(set)) out[n - 1] = body;
  return out.concat(extra);
}
/** `objects`-ийн нэмэлт объектын эхний дугаар. */
const firstExtra = (pages = 2) => 4 + 2 * pages;

const entry = (n) => `${String(n).padStart(10, "0")} 00000 n \n`;

/** Энгийн xref table-тай PDF. `startxref` — байрлалын алдаа, `size` — trailer-ийн /Size, `far` — [дугаар, бие] хол дугаартай объект. */
export function makePdf({ trailer = "", startxref = 0, size, prefix = "", far, ...o } = {}) {
  const objs = objects(o);
  let s = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";
  const off = objs.map((body, i) => {
    const at = s.length;
    s += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return at;
  });
  const last = far ? s.length : 0;
  if (far) s += `${far[0]} 0 obj\n${far[1]}\nendobj\n`;
  const x = s.length;
  s += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + off.map(entry).join("");
  if (far) s += `${far[0]} 1\n${entry(last)}`;
  s += `trailer\n<< /Size ${size ?? (far ? far[0] : objs.length) + 1} /Root 1 0 R ${trailer} >>\nstartxref\n${x + startxref}\n%%EOF\n`;
  return bytes(prefix + s);
}

/** Нэмэлт объектууд нь object stream-д, xref stream-тэй PDF. `dict` — object stream-ийн толийн эхэнд, `id` — эхний гишүүний дугаар. */
export function makeObjStmPdf({ startxref = 0, extra = [], corrupt = false, dict = "", id, ...o } = {}) {
  const plain = objects(o);
  const next = plain.length + 1;
  const first = id ?? next;
  let at = 0;
  const header = extra.map((b, i) => {
    const h = `${first + i} ${at}`;
    at += b.length + 1;
    return h;
  }).join(" ") + "\n";
  const packed = deflateSync(Buffer.from(header + extra.join("\n") + "\n", "latin1"));
  if (corrupt) packed.fill(0xff, 2, 12);
  const stm = next + extra.length;
  const xref = stm + 1;
  let s = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";
  const rows = [[0, 0, 65535]];
  const put = (n, body) => {
    rows[n] = [1, s.length, 0];
    s += `${n} 0 obj\n${body}\nendobj\n`;
  };
  plain.forEach((b, i) => put(i + 1, b));
  extra.forEach((_, i) => { rows[first + i] = [2, stm, i]; });
  put(stm, `<< ${dict} /Type /ObjStm /N ${extra.length} /First ${header.length} /Filter /FlateDecode /Length ${packed.length} >>\nstream\n${latin1(packed)}\nendstream`);
  const x = s.length;
  rows[xref] = [1, x, 0];
  for (let i = 0; i < rows.length; i++) rows[i] ??= [0, 0, 0];
  const data = Buffer.alloc(rows.length * 7);
  rows.forEach(([t, a, b], i) => { data[i * 7] = t; data.writeUInt32BE(a, i * 7 + 1); data.writeUInt16BE(b, i * 7 + 5); });
  s += `${xref} 0 obj\n<< /Type /XRef /Size ${rows.length} /W [1 4 2] /Root 1 0 R /Length ${data.length} >>\nstream\n${latin1(data)}\nendstream\nendobj\nstartxref\n${x + startxref}\n%%EOF\n`;
  return bytes(s);
}

const N = firstExtra();
const FORM = (flags) => `/AcroForm << /Fields [${N} 0 R] /SigFlags ${flags} >>`;
const FIELD = `<< /FT /Sig /Type /Annot /Subtype /Widget /T (Signature1) /Rect [0 0 0 0] /P 4 0 R /V ${N + 1} 0 R >>`;
const SIGNATURE = `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange [0 10 20 10] /Contents <${"00".repeat(64)}> >>`;

/** Гарын үсэгтэй, эвдэрсэн. */
export const signed = () => makePdf({ catalog: FORM(3), extra: [FIELD, SIGNATURE], startxref: 7 });
/** Гарын үсэг нь object stream-д нуугдсан (түүхий байтад харагдахгүй). */
export const signedInObjStm = () => makeObjStmPdf({ catalog: FORM(1), extra: [FIELD, SIGNATURE], startxref: 7 });
/** Хоосон (утгагүй) гарын үсгийн талбар. */
export const emptyField = () => makePdf({ catalog: FORM(1), extra: [FIELD.replace(/\/V \d+ 0 R /, "")], startxref: 7 });
export const encryptedPdf = () => makePdf({
  trailer: `/Encrypt ${N} 0 R /ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>]`,
  extra: [`<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <${"11".repeat(32)}> /U <${"22".repeat(32)}> >>`],
  startxref: 7,
});
/** Хуудасны мод файлын төгсгөлд байсан — тасарснаар алга болсон. */
export function truncated() {
  const s = latin1(makePdf()).replace("/Pages 2 0 R", "/Pages 9 0 R").replace(/2 0 obj\n<<.*?>>/, "2 0 obj\n<< /Unused 1 >>");
  return bytes(s.slice(0, s.indexOf("7 0 obj") + 30));
}
/** `endstream`-гүй object stream давтагдсан ~10 MB: өмнө нь байт бүрээс EOF хүртэл дахин уншдаг байсан. */
export const hostile = (unit) => bytes("%PDF-1.7\n" + unit.repeat(Math.floor(10_000_000 / unit.length)));
/** Том, олон объекттой эвдэрсэн PDF (цуцлалт, хугацаа). */
export const heavy = () => makePdf({ extra: Array.from({ length: 120_000 }, (_, i) => `<< /A [${i} ${i} ${i}] >>`), startxref: 7 });

const stream = (dict, data) => `<< ${dict} /Length ${data.length} >>\nstream\n${data}\nendstream`;
/** `pdf`-ийн араас 5-р объектыг (1-р хуудасны агуулга) солисон хувилбар залгана; өмнөх xref нь /Prev-ээр холбогдсон. */
export const UPDATED = "% v2";
function update({ startxref = 0, size = 8 } = {}) {
  const base = latin1(makePdf());
  const prev = Number(/startxref\n(\d+)/.exec(base)[1]);
  const body = `5 0 obj\n${stream("", `${content(1)}\n${UPDATED}`)}\nendobj\n`;
  const x = base.length + body.length;
  return base + body + `xref\n5 1\n${String(base.length).padStart(10, "0")} 00000 n \ntrailer\n<< /Size ${size} /Root 1 0 R /Prev ${prev} >>\nstartxref\n${x + startxref}\n%%EOF\n`;
}
const packedContent = (damage) => {
  const z = deflateSync(Buffer.from(content(1).repeat(20), "latin1"));
  damage(z);
  return stream("/Filter /FlateDecode", latin1(z));
};

/** Linearized бүтэц: эхний хуудасны xref эхэнд, бусад нь төгсгөлд (/Prev) — нэг хувилбар ч хоёр trailer, хоёр startxref-тэй. */
function linearized({ startxref = 0, size = 9 } = {}) {
  const objs = objects();
  const off = [];
  let s = "", first = 0, main = 0;
  const put = (n, body) => { off[n] = s.length; s += `${n} 0 obj\n${body}\nendobj\n`; };
  // Хоёр удаа: эхнийх нь дараагийн объектуудын байрлалыг олно (өргөн нь тогтмол).
  for (let pass = 0; pass < 2; pass++) {
    s = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";
    put(8, "<< /Linearized 1 /L 0 /H [0 0] /O 4 /E 0 /N 2 /T 0 >>");
    first = s.length;
    s += `xref\n4 5\n${[4, 5, 6, 7, 8].map((n) => entry(off[n] ?? 0)).join("")}trailer\n<< /Size ${size} /Root 1 0 R /Prev ${String(main).padStart(10, "0")} >>\nstartxref\n0\n%%EOF\n`;
    for (const n of [4, 5, 6, 7, 1, 2, 3]) put(n, objs[n - 1]);
    main = s.length;
    s += `xref\n0 4\n0000000000 65535 f \n${[1, 2, 3].map((n) => entry(off[n])).join("")}trailer\n<< /Size 4 >>\nstartxref\n${first + startxref}\n%%EOF\n`;
  }
  return bytes(s);
}

/** Hybrid: xref table + /XRefStm; 8-р объект нь object stream-д. `free` — table-д 8-ыг чөлөөт гэж бичсэн (стандартын хэлбэр). */
function hybrid({ startxref = 0, size = 11, free = false } = {}) {
  const objs = objects({ catalog: "/ViewerPreferences 8 0 R" });
  const off = [];
  let s = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";
  const put = (n, body) => { off[n] = s.length; s += `${n} 0 obj\n${body}\nendobj\n`; };
  objs.forEach((b, i) => put(i + 1, b));
  put(9, stream("/Type /ObjStm /N 1 /First 4", "8 0 << /HideToolbar true >>"));
  put(10, stream("/Type /XRef /Size 11 /Index [8 1] /W [1 2 1]", "\x02\x00\x09\x00"));
  const x = s.length;
  const rows = [1, 2, 3, 4, 5, 6, 7].map((n) => entry(off[n])).join("");
  s += `xref\n0 ${free ? 11 : 8}\n0000000000 65535 f \n${rows}${free ? "0000000000 65535 f \n" : "9 2\n"}${entry(off[9])}${entry(off[10])}`;
  return bytes(s + `trailer\n<< /Size ${size} /Root 1 0 R /XRefStm ${off[10]} >>\nstartxref\n${x + startxref}\n%%EOF\n`);
}

/** Сканнерын PDF-ийн хэлбэр: /DecodeParms массивт шууд `null` — зөв PDF, гэмтэл биш. */
export const directNull = (o) => makePdf({
  extra: [
    stream("/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter [/FlateDecode /DCTDecode] /DecodeParms [null 9 0 R]", latin1(deflateSync(Buffer.from("jpeg")))),
    "<< /ColorTransform 1 >>",
  ],
  set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> /XObject << /X 8 0 R >> >> /Contents 5 0 R /Thumb null /Annots [<< /Type /Annot /Subtype /Link /Rect [0 0 9 9] /Border [0 0 0 null] /Dest [6 0 R /XYZ null null null] >>] >>" },
  ...o,
});
const edit = (pdf, from, to) => {
  const s = latin1(pdf);
  if (!s.includes(from)) throw new Error(`fixture: ${from}`);
  return bytes(s.replace(from, to));
};
const withoutNumber = (s) => s.replace(/startxref\n\d+\n%%EOF\n$/, "startxref\n%%EOF\n");

/** Хуудас, агуулга алдагдсан → CONTENT_LOST; `why` — qpdf.wasm-ийн шалтгаан (аль шалгалт барьсан). */
export const lost = {
  "хуудас алга": { why: /^qpdf: .*non-dictionary object/, make: () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R 20 0 R] /Count 3 >>" }, startxref: 7 }) },
  "хуудас алга (xref бүтэн)": { why: /^page tree: /, make: () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R 20 0 R] /Count 3 >>" }, size: 3 }) },
  "хуудасны оронд null": { why: /^page tree: /, make: () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R null 6 0 R] /Count 3 >>" }, startxref: 7 }) },
  "хуудас алга (хэт том дугаар)": { why: /^page tree: /, make: () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R 99999 0 R] /Count 3 >>" }, startxref: 7 }) },
  "/Count зөрсөн": { why: /^page tree: /, make: () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R] /Count 3 >>" }, size: 3 }) },
  "хуудасны объект гэмтсэн": { why: /^qpdf: .*object 6 0.*array close token/, make: () => makePdf({ set: { 6: "<< /Type /Page ] ] ] ) >> >>" }, startxref: 7 }) },
  "хуудасны объект хоосон": { why: /^qpdf: .*object 6 0.*empty object/, make: () => makePdf({ set: { 6: "" }, startxref: 7 }) },
  "агуулгын объект алга": { why: /^missing: object 20 0, needed by object 4 0$/, make: () => makePdf({ set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents 20 0 R >>" }, size: 3 }) },
  "фонт алга": { why: /^missing: object 20 0, needed by object 4 0$/, make: () => makePdf({ set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 20 0 R >> >> /Contents 5 0 R >>" }, size: 3 }) },
  "агуулга задрахгүй": { why: /^(?:stream: the contents of object 4 0 |qpdf: .*inflate)/, make: () => makePdf({ set: { 5: packedContent((z) => z.fill(0xff, 2, 12)) }, size: 3 }) },
  "агуулгын төгсгөл гэмтсэн": { why: /^stream: the contents of object 4 0 /, make: () => makePdf({ set: { 5: packedContent((z) => z.fill(0xff, z.length - 12)) }, size: 3 }) },
  "stream-ийн төгсгөл алга": { why: /^qpdf: .*object 5 0.*expected endstream/, make: () => makePdf({ set: { 5: `<< /Length 9999 >>\nstream\n${content(1)}` }, startxref: 7 }) },
  // Catalog, хуудасны мод файлын эхэнд бүтэн, 2-р хуудаснаас хойш тасарсан.
  "тасарсан, мод бүтэн": { why: /^qpdf: .*EOF after endobj/, make: () => bytes(latin1(makePdf()).split("6 0 obj")[0]) },
  // qpdf файлын хэмжээ/3-аас их дугаартай объектыг xref-ээс чимээгүй хаядаг.
  "каталогийн объект алга (хэт том дугаар)": { why: /^missing: object 5000 0, needed by object 1 0$/, make: () => makePdf({ catalog: "/Names 5000 0 R", far: [5000, "<< /Dests << >> >>"] }) },
  // qpdf ийм бичлэгийг лавлагаа гэж уншаад, хаясан объектыг нь чимээгүй null болгодог.
  "лавлагааны дугаар олон тэгтэй": { why: /^missing: object 4 0 was not read completely$/, make: () => makePdf({ set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> /XObject << /X 0000005000 0 R >> >> /Contents 5 0 R >>" }, far: [5000, stream("/Type /XObject /Subtype /Form /BBox [0 0 9 9]", "0 0 9 9 re f")], size: 3 }) },
  "лавлагааны дугаар тэмдэгтэй": { why: /^missing: object 4 0 was not read completely$/, make: () => makePdf({ set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> /XObject << /X +5000 0 R >> >> /Contents 5 0 R >>" }, far: [5000, stream("/Type /XObject /Subtype /Form /BBox [0 0 9 9]", "0 0 9 9 re f")], size: 3 }) },
  "Info алга": { why: /^missing: object 20 0, needed by the trailer$/, make: () => makePdf({ trailer: "/Info 20 0 R", size: 3 }) },
  "null-тай массив доторх алга болсон лавлагаа": { why: /^missing: object 20 0, needed by object 8 0$/, make: () => edit(directNull({ size: 3 }), "[null 9 0 R]", "[null 20 0 R]") },
  "hybrid, далд объект нь чөлөөт": { why: /^missing: object 8 0, needed by object 1 0$/, make: () => hybrid({ free: true }) },
};
/** Xref сэргээхэд аль объект хүчинтэй нь тодорхойгүй → REVISION_UNDECIDED. */
export const ambiguous = {
  "олон хувилбар + буруу startxref": () => bytes(update({ startxref: 7 })),
  "сүүлийн хувилбар нь тасарсан": () => { const s = update(); return bytes(s.slice(0, s.lastIndexOf("xref\n5 1"))); },
  // qpdf дугааргүй startxref-ийг алгасаж өмнөх хувилбарыг анхааруулгагүй уншдаг.
  "сүүлийн startxref дугааргүй": () => bytes(withoutNumber(update())),
  "startxref түлхүүрийн араас тасарсан": () => { const s = update(); return bytes(s.slice(0, s.lastIndexOf("startxref") + 9)); },
  "linearized + буруу startxref": () => linearized({ startxref: 7 }),
  "hybrid + буруу startxref": () => hybrid({ startxref: 7 }),
  "object stream дахь шинэ хувилбар": () => makeObjStmPdf({ id: 3, extra: ["<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"], startxref: 7 }),
  "хавсаргасан PDF": () => makePdf({ extra: [stream("/Type /EmbeddedFile", latin1(makePdf()))], startxref: 7 }),
  "хавсаргасан PDF, толгойгүй, дугаар нь давхцаагүй": () => makePdf({ extra: [stream("/Type /EmbeddedFile", "x\n30 0 obj\n<< /A 1 >>\nendobj\n")], startxref: 7 }),
};
/** Засагдах ёстой эвдрэлүүд. */
export const damaged = {
  "DecodeParms дахь null + буруу startxref": () => directNull({ startxref: 7 }),
  "startxref дугааргүй": () => bytes(withoutNumber(latin1(makePdf()))),
  "xref мөр уншигдахгүй": () => edit(makePdf(), "65535 f \n00000000", "65535 f \nxxxxxxxx"),
  "xref мөрийн хэлбэр буруу": () => edit(makePdf({ size: 3 }), "65535 f \n0", "65535 f \n "),
  "linearized, буруу /Size": () => linearized({ size: 3 }),
  "hybrid, буруу /Size": () => hybrid({ size: 3 }),
  "лавлагаагүй объект алга": () => makePdf({ far: [5000, "<< /A 1 >>"], size: 3 }),
  // Жинхэнэ тохиолдлын хэлбэр: /Size 68, хамгийн их дугаар 221, xref бүтэн.
  "/Size 68, 221 объект": () => makePdf({ size: 68, extra: Array.from({ length: 214 }, (_, i) => `<< /A ${i} >>`) }),
  "олон хувилбар, xref бүтэн, буруу /Size": () => bytes(update({ size: 3 })),
  "шахсан агуулга, Dest дахь null": () => makePdf({
    startxref: 7,
    extra: [stream("/Type /XObject /Subtype /Form /BBox [0 0 9 9] /Filter /FlateDecode", latin1(deflateSync(Buffer.from("0 0 9 9 re f"))))],
    set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> /XObject << /X 8 0 R >> >> /Contents [5 0 R] /Annots [<< /Type /Annot /Subtype /Link /Rect [0 0 9 9] /Dest [6 0 R /XYZ null null null] >>] >>" },
  }),
  "буруу startxref": () => makePdf({ startxref: 7 }),
  "буруу /Size": () => makePdf({ size: 3 }),
  "толгойн өмнөх илүү байт": () => makePdf({ prefix: "HTTP/1.1 200 OK\r\nX: y\r\n\r\n" }),
};
