### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг revision шинжилгээ (`openView`) бүхэлд нь
  `errPDFSyntax`-аар татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь хүчингүй».
- **Одоо:** ISO 32000-1 §7.5.8.4-ийн дагуу хүснэгт эхэлж, хүснэгтэд байхгүй/free дугаарыг xref stream-ээс нийлүүлнэ.
  Хүснэгт ба stream-д ижил дугаар өөр мөрөөр ашиглагдвал, `/XRefStm` файлын гадна/xref stream биш/давхцсан, эсвэл
  stream-ийн free мөр хуучин объект нуувал татгалзана. Гарын үсгийн дараах hybrid хэсгийн мөрүүд хүснэгтийн мөртэй
  ижил шалгагдана; own профайл нэмэгдсэн хэсэгт `/XRefStm`-ийг зөвшөөрөхгүй. `/Encrypt` татгалзалт хэвээр. CA
  validator-ийн reference хэрэгжүүлэлт (ca-eidmongolia-mn `docs/specs/hybrid-xref.md`, R1–R5)-ийн 1:1 порт.
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (хуучин/шинэ уншигч өөр объект харах) халдлагыг
  нээхгүй байх.
- **Хаана:** `src/pades/validate/pdfobj.ts` (`hybrid`, `xrefStream`, `openView`), `src/pades/validate/revisions.ts`
  (`structure`), `test/validate-hybrid-xref.test.ts` (`npm test`-д нэмсэн), `test/fixtures/pades/hybrid-xref/` (CA-ийн
  `server/internal/validate/testdata/hybrid-xref/`-ээс байт-ижил хуулбар + README).
- **Шалгасан:** PR-ийн CI (`npm test`, `lint`, compat); fixture-уудын sha256-г эх хувьтай тулгасан. Локалд тест/build
  ажиллуулаагүй.
