### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг revision шинжилгээ (`openView`) бүхэлд нь
  `errPDFSyntax`-аар татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь хүчингүй».
  Signer-ийн уншигч (`src/pades/pdf/reader.ts`, digitorus порт) `/XRefStm`-ийг огт уншдаггүй: ObjStm доторх объект
  харагдахгүй, зөрчилтэй hybrid файлд ч зурдаг байв.
- **Одоо:** ISO 32000-1 §7.5.8.4-ийн дагуу хүснэгт эхэлж, хүснэгтэд байхгүй/free дугаарыг xref stream-ээс нийлүүлнэ.
  Хүснэгт ба stream-д ижил дугаар өөр мөрөөр ашиглагдвал, `/XRefStm` файлын гадна/xref stream биш/давхцсан, эсвэл
  stream-ийн free мөр хуучин объект нуувал татгалзана. Гарын үсгийн дараах hybrid хэсгийн мөрүүд хүснэгтийн мөртэй
  ижил шалгагдана; own профайл нэмэгдсэн хэсэгт `/XRefStm`-ийг зөвшөөрөхгүй. `/Encrypt` татгалзалт хэвээр. CA
  validator-ийн reference хэрэгжүүлэлт (ca-eidmongolia-mn `docs/specs/hybrid-xref.md`, R1–R5)-ийн 1:1 порт.
  Signer-ийн уншигч (prepare / precheck / extract) ижил дүрмээр нийлүүлж (ObjStm-ийн объект харагдана), R1/R2/R4-ийг
  зөрчсөн файлыг уншихаас татгалзана (prepare → `PDF_INVALID`) — validator хүчингүй гэх файлд зурахгүй. Уншигч илүү хатуу:
  `/XRefStm` stream-ийн толинд Type/Size/W/Index/Length/Filter/DecodeParms-аас өөр түлхүүр (жишээ нь pdf.js-ийн дагадаг
  `/Prev`) → татгалзана. R2–R4-ийн нийлүүлэх дүрэм нэг эх `src/pades/pdf/hybrid.ts`-д (validator ба уншигч хоёулаа).
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (хуучин/шинэ уншигч өөр объект харах) халдлагыг
  нээхгүй байх.
- **Хаана:** `src/pades/pdf/hybrid.ts` (шинэ), `src/pades/pdf/reader.ts` (`readXrefTable`, `tableSection`,
  `hybridStream`, `hybridRows`), `src/pades/validate/pdfobj.ts` (`hybrid`, `xrefStream`, `openView`),
  `src/pades/validate/revisions.ts` (`structure`), `test/validate-hybrid-xref.test.ts` (`npm test`-д нэмсэн), `test/fixtures/pades/hybrid-xref/` (CA-ийн
  `server/internal/validate/testdata/hybrid-xref/`-ээс байт-ижил хуулбар + README).
- **Шалгасан:** PR-ийн CI (`npm test`, `lint`, compat); fixture-уудын sha256-г эх хувьтай тулгасан. Локалд тест/build
  ажиллуулаагүй.
