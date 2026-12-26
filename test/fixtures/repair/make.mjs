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

/** Энгийн xref table-тай PDF. `startxref` — байрлалын алдаа, `size` — trailer-ийн /Size. */
export function makePdf({ trailer = "", startxref = 0, size, prefix = "", ...o } = {}) {
  const objs = objects(o);
  let s = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";
  const off = objs.map((body, i) => {
    const at = s.length;
    s += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return at;
  });
  const x = s.length;
  s += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + off.map((n) => `${String(n).padStart(10, "0")} 00000 n \n`).join("");
  s += `trailer\n<< /Size ${size ?? objs.length + 1} /Root 1 0 R ${trailer} >>\nstartxref\n${x + startxref}\n%%EOF\n`;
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

/** Хуудас, агуулга алдагдсан → CONTENT_LOST. */
export const lost = {
  "хуудас алга": () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R 20 0 R] /Count 3 >>" }, startxref: 7 }),
  "хуудас алга (xref бүтэн)": () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R 20 0 R] /Count 3 >>" }, size: 3 }),
  "хуудасны оронд null": () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R null 6 0 R] /Count 3 >>" }, startxref: 7 }),
  "хуудас алга (хэт том дугаар)": () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R 99999 0 R] /Count 3 >>" }, startxref: 7 }),
  "/Count зөрсөн": () => makePdf({ set: { 2: "<< /Type /Pages /Kids [4 0 R 6 0 R] /Count 3 >>" }, size: 3 }),
  "хуудасны объект гэмтсэн": () => makePdf({ set: { 6: "<< /Type /Page ] ] ] ) >> >>" }, startxref: 7 }),
  "хуудасны объект хоосон": () => makePdf({ set: { 6: "" }, startxref: 7 }),
  "агуулгын объект алга": () => makePdf({ set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents 20 0 R >>" }, size: 3 }),
  "фонт алга": () => makePdf({ set: { 4: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 20 0 R >> >> /Contents 5 0 R >>" }, size: 3 }),
  "агуулга задрахгүй": () => makePdf({ set: { 5: packedContent((z) => z.fill(0xff, 2, 12)) }, size: 3 }),
  "агуулгын төгсгөл гэмтсэн": () => makePdf({ set: { 5: packedContent((z) => z.fill(0xff, z.length - 12)) }, size: 3 }),
  "stream-ийн төгсгөл алга": () => makePdf({ set: { 5: `<< /Length 9999 >>\nstream\n${content(1)}` }, startxref: 7 }),
  // Catalog, хуудасны мод файлын эхэнд бүтэн, 2-р хуудаснаас хойш тасарсан.
  "тасарсан, мод бүтэн": () => bytes(latin1(makePdf()).split("6 0 obj")[0]),
};
/** Xref сэргээхэд аль объект хүчинтэй нь тодорхойгүй → REVISION_UNDECIDED. */
export const ambiguous = {
  "олон хувилбар + буруу startxref": () => bytes(update({ startxref: 7 })),
  "сүүлийн хувилбар нь тасарсан": () => { const s = update(); return bytes(s.slice(0, s.lastIndexOf("xref\n5 1"))); },
  "object stream дахь шинэ хувилбар": () => makeObjStmPdf({ id: 3, extra: ["<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"], startxref: 7 }),
  "хавсаргасан PDF": () => makePdf({ extra: [stream("/Type /EmbeddedFile", latin1(makePdf()))], startxref: 7 }),
  "хавсаргасан PDF, толгойгүй, дугаар нь давхцаагүй": () => makePdf({ extra: [stream("/Type /EmbeddedFile", "x\n30 0 obj\n<< /A 1 >>\nendobj\n")], startxref: 7 }),
};
/** Засагдах ёстой эвдрэлүүд. */
export const damaged = {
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
