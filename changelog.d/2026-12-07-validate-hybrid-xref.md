### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг, xref-ийн R1–R8

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг revision шинжилгээ (`openView`) бүхэлд нь
  `errPDFSyntax`-аар татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь хүчингүй».
  Signer-ийн уншигч (`src/pades/pdf/reader.ts`, digitorus порт) `/XRefStm`-ийг уншдаггүй (ObjStm доторх объект
  харагдахгүй), `/Size`-аас дээш объектыг чимээгүй алгасдаг, шинэ хүснэгтийн free мөрийн ард хуучин объектыг харуулдаг,
  validator татгалзах xref-тэй (давхар мөр, объект 0, `/Encrypt` хуучин хэсэгт, `%%EOF`-ийн ард хог г.м.) файлд ч зурдаг байв.
- **Одоо:** validator нь CA reference-ийн (ca-eidmongolia-mn PR #133, `docs/specs/hybrid-xref.md` R1–R8) порт: Word-ийн
  hybrid хэлбэр нээгдэнэ (шинэ хэсгийн хоосон хүснэгт + stream, хуучин хүснэгтэд free); stream-ийн толь зөвхөн
  Type/Size/W/Index/Length/Filter/DecodeParms + trailer-тэй ижил /Prev /Root /Info /ID, stream `/Size` ≤ trailer;
  хүснэгт ба stream-д зөрчилтэй мөр, нэг хэсэгт хүснэгт free + stream ашиглагдаж буй, stream-ийн free мөр хуучин объект
  нуух, зай алгассан эхлэл давтагдах, ашиглагдаж буй дугаар ба ObjStm агуулагч ≥ `/Size`, xref stream-ийн үе > 65535 /
  агуулагч ≥ 2^23, объект 0 ашиглагдах, `1 N` subsection-ий эхний мөр free, ObjStm агуулагчийн үе ≠ 0 → татгалзана.
  Гарын үсгийн дараах хэсэгт `/XRefStm` бүх профайлд өөрчлөлт; prod (own) профайлд гарын үсгийн дараа шахсан Catalog үгүй.
  `/Encrypt` татгалзалт хэвээр. Signer-ийн уншигч (prepare / precheck / extract) xref-ээ validator-ийн `openView`-оос авна:
  validator татгалзсан баримтыг нээхгүй (prepare → `PDF_INVALID`, шифрлэлттэй бол `PDF_ENCRYPTED`), нээсэн баримтад
  validator-ийн харах яг тэр объектуудыг харна. Hybrid-ийн нийлүүлэх, толины, мөрийн хязгаарын дүрэм нэг эх `src/pades/pdf/hybrid.ts`-д.
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (уншигч бүр өөр объект харах) зам нээхгүй байх; signer
  validator-ийн хүчингүй гэх файлд хэзээ ч гарын үсэг зурахгүй байх.
- **Хаана:** `src/pades/pdf/hybrid.ts` (шинэ), `src/pades/pdf/reader.ts` (`validatorXref`), `src/pades/validate/pdfobj.ts`
  (`section`, `hybrid`, `xrefStream`, `objStm`, `openView`), `src/pades/validate/revisions.ts` (`structure`, `catalog`),
  `test/validate-hybrid-xref.test.ts` (`npm test`-д нэмсэн); digitorus-ийн хуучин зан төлөвийг баталдаг тестүүд шинэ дүрэмд
  нийцсэн (`validate-v16` /Size-аас дээш → татгалзана, `pades-pagetree` шинэ free мөр нууна / үл мэдэх төрөл татгалзана,
  `pades-objstm` fuzz seed уншигчийн xref-ээр татгалзагдана), `test/fixtures/pades/hybrid-xref/` (01–31 — 31: R9 predictor, validator ба prepare татгалзана; CA-ийн
  `server/internal/validate/testdata/hybrid-xref/`-ээс байт-ижил хуулбар + README).
- **Шалгасан:** PR-ийн CI (`npm test`, `lint`, compat); fixture-уудын sha256-г эх хувьтай тулгасан. Локалд тест/build
  ажиллуулаагүй.
