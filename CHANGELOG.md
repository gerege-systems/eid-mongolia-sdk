# Changelog
## 0.55.0 — 2026-12-26

### Added: `/repair` — бүтэц нь эвдэрсэн PDF-ийг хөтөч дотор засах (`repairPdf`)

- **Өмнө:** xref-ийн байрлал, trailer-ийн `/Size` буруу эсвэл `%PDF`-ийн өмнө илүү байттай PDF-ийг `/pades` `PDF_INVALID` гэж
  татгалздаг, иргэнд өөр зам байгаагүй.
- **Одоо:** `@gerege-systems/eid-mongolia-sdk/repair`-ийн `repairPdf(file, { assetsBase, signal?, timeoutMs? })` →
  `{ pdf, pages, warnings }`: qpdf 12.4.4 (WebAssembly) Web Worker дотор цэвэр хуулбар бичнэ, файл сервер рүү очихгүй. Гарын үсэг эх
  файлд биш, **засварласан хуулбарт** зурагдана — `warnings`-д `REPAIRED_COPY` үргэлж байна, апп иргэнд хэлж зөвшөөрүүлнэ.
  Гарын үсэгтэй (`SIGNED`), шифрлэгдсэн (`ENCRYPTED`), аль нь болохыг батлах боломжгүй (`SIGNATURE_UNDECIDED`) файлыг засахгүй.
  Түүхий файлын хайлт worker дотор (`scan.js`), qpdf-ээс өмнө ажиллана: `timeoutMs`, `signal` түүнд ч үйлчилнэ.
  Харагдах зүйл алдагдаагүй нь батлагдахгүй бол мөн татгалзана: хуудас, лавласан объект алга, агуулга гэмтсэн, файл тасарсан (`CONTENT_LOST`); xref
  сэргээхэд аль хувилбар хүчинтэй нь тодорхойгүй (`REVISION_UNDECIDED`). Апп гарын үсгийн өмнө зурсан хуудсыг харьцуулах эсвэл
  иргэнээр хуулбарыг хянуулах заавал.
  Asset-ийг `npx eid-mongolia-repair-assets <хавтас>` хуулна. `/pades`, `/validate`-ийн шалгалт, хязгаар өөрчлөгдөөгүй,
  `/repair`-ийг автоматаар дуудахгүй.
- **Яагаад:** жинхэнэ баримтууд ийм эвдрэлтэй ирдэг; qpdf засаж чаддаг ч гарын үсэгтэй файлыг мөн чимээгүй дахин бичиж гарын
  үсгийг эвддэг тул энэ модуль түүхий файл, qpdf-ийн объектууд, гаралт гурвыг шалгаж fail-closed татгалзана.
- **WASM:** албан ёсны эх кодоос CI-д угсарна (эх архив sha256, emscripten image digest, гаралт `SHA256SUMS`-аар бэхлэгдсэн);
  Release workflow publish-ийн өмнө дахин угсарч тулгана. Лиценз: `NOTICE.txt`, `LICENSES.txt`.
- **Хаана:** `src/repair.ts`, `src/repair/scan.ts`, `bin/{repair-assets.mjs,eid-repair.worker.js}`, `scripts/qpdf-wasm/`,
  `scripts/repair-e2e.mjs`, `test/repair.test.ts`, `.github/workflows/{ci,release}.yml`, README ×3 (§3j).
- **Шалгасан:** CI — `test/repair.test.ts`; `repair-e2e` (Chromium, WebKit): синтетик эвдэрсэн PDF → засвар → `suggestPlacement`,
  `prepare`; татгалзах тохиолдлууд, цуцлалт, хугацаа, CSP (локал test/build ажиллуулаагүй).

## 0.54.2 — 2026-12-26

### pades: сканнерын PDF-ийн `/DecodeParms [null 7 0 R]` хэлбэрийг хүлээн авна

- **Өмнө:** `/DecodeParms` массивын аль ч элемент лавлагаа байвал баримтыг `PDF_INVALID` гэж татгалздаг байв. Зарим сканнер
  (Xerox) зургийн толинд `/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 7 0 R]` гэж бичдэг.
- **Одоо:** `/Filter` массивын ижил индекст зургийн кодек (`DCTDecode`, `JBIG2Decode`, `CCITTFaxDecode`, `JPXDecode`) шууд
  нэрээр байвал зөвшөөрнө. `FlateDecode`-ийн элемент, `/Filter` байхгүй эсвэл лавлагаатай, `/Predictor` `/Columns`-ийн
  лавлагаа, xref/object stream хэвээр татгалзагдана. API өөрчлөгдөөгүй.
- **Яагаад:** стандартад зөвшөөрөгдсөн хэлбэр; уншигч эдгээр кодекийг задалдаггүй тул predictor-ийн буфер хуваарилагдахгүй.
- **Хаана:** `src/pades/pdf/nesting.ts`.
- **Шалгасан:** `test/validate-v16.test.ts` (23 тохиолдол, 4 SDK-д ижил жагсаалт), CI.

## 0.54.1 — 2026-12-10

### Docs: `sealForDocument` — QR тамганы нөөц 24 цаг (7 хоног биш)

- **Өмнө:** `eid.seal.sealForDocument`-ийн JSDoc бүртгэгдээгүй docId/revIndex нөөц бусдыг 7 хоног хаана гэж бичсэн байв.
- **Одоо:** нөөц бусдыг 24 цаг (`DOC_ID_CONFLICT` / `DOC_ID_RESERVED`) хаана; бүртгэх эрх 7 хоног хэвээр, 24 цагаас хойш
  бүртгэвэл байрлалаа алдсан байж болно. Зөвхөн бичвэр — API, кодын үйлдэл өөрчлөгдөөгүй.
- **Яагаад:** CA 2026-12-10-нд `SealReserveWindow`-ыг 24 цаг болгосон (`SealRegisterWindow` 7 хоног хэвээр;
  ca-eidmongolia-mn `docs/PADES_CLIENT_SIDE.md` §4.3/§4.5).
- **Хаана:** `src/seal.ts` (`sealForDocument`).
- **Шалгасан:** CI (локал test/build ажиллуулаагүй).

## 0.54.0 — 2026-12-10

### Added: `eid.seal.sealBatch()` — багц тамга (`POST /seal/{orgEtsi}/batch`)

- **Өмнө:** олон digest тамгалахад `eid.seal.seal()`-ийг digest бүрээр дуудаж, тус бүр нэг HTTP хүсэлт, нэг rate-limit тоолуур зарцуулдаг байв.
- **Одоо:** `sealBatch(orgEtsi, items)` — 1…100 `{digest, hashAlgorithm?, docId?, revIndex?}` нэг хүсэлтээр; `signatures[i]` нь
  `items[i]`-ийнх, гэрчилгээ нэг удаа. Item бүрийн digest урт / нөөц (`docId` + `revIndex`, SHA-256) сүлжээнд гарахаас өмнө
  шалгагдана (0 эсвэл >100 → `ValidationError`); гарын үсэг бүрийг хариуны e-Seal гэрчилгээгээр digest бүр дээр шалгана. 400
  `REQUEST_INVALID` (`items[i]: …`) → `RequestInvalidError`, 503 `SEAL_BATCH_TIMEOUT` → `ApiError` (бүгд эсвэл юу ч биш).
  `RP_ROUTES.sealBatch`, `SEAL_BATCH_ITEM_FIELDS`, `SEAL_BATCH_MAX_ITEMS`, `SealBatchItem`, `SealBatchResult` экспорт.
- **Яагаад:** CA 2026-12-10-нд `POST /seal/{orgEtsi}/batch`-ийг прод-д гаргасан (ca-eidmongolia-mn PR #167); discovery-ийн
  `seal.seal_batch`. RP-д минутад 300 digest (digest тутамд тоологдоно).
- **Хаана:** `src/{seal.ts,contract.ts,index.ts}`, `test/{seal,contract}.test.ts`, README ×3 (§3i).
- **Шалгасан:** CI (локал test/build ажиллуулаагүй).

## 0.53.0 — 2026-12-08

### Removed: `eid.share()` / `eid.shareInfo()` — гарын үсэгтэй файлыг имэйлээр

- **Өмнө:** `eid.share()` (`POST /share`), `eid.shareInfo()` (discovery-ийн `share` блок), `ShareError`, `SHARE_ERROR_CODES`,
  `DEFAULT_SHARE_TIMEOUT_MS`, `SHARE_FORM_FIELDS`, `Share*` төрлүүд.
- **Одоо:** бүгд хасагдсан (breaking, 0.x minor). CA `POST /share` үйлчилгээг 2026-12-08-нд бүрэн устгасан (ca-eidmongolia-mn
  PR #152) — дуудвал 404. README §3f-д тэмдэглэл үлдсэн.
- **Хаана:** `src/{share.ts (устсан),client.ts,contract.ts,index.ts,http.ts}`, `test/contract.test.ts`, `test/share.test.ts` →
  `test/person-certificates.test.ts` (certificates-ийн тестүүд хэвээр), README ×3.
- **Яагаад:** хэрэглэгчийн шийдвэр 2026-12-08 («байлгахгүй, шууд хас»).
- **Шалгасан:** CI (локал test/build ажиллуулаагүй).

## 0.52.0 — 2026-12-08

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

## 0.51.1 — 2026-12-04

### Docs — no reference to the CA's `/v3/validate/pdf`

The CA's public `POST /v3/validate/pdf` endpoint was removed (2026-12-03). The READMEs (mn, en, zh-CN) and the JSDoc of
`validatePdf` / `sealPdf` / `SignatureReport.key_medium` no longer point RPs to it; `validatePdf` is described on its own
(same rules and JSON report as Go `pades.ValidatePDF`). Docs only — no code, API or version change. Checked by reading
the diff and `git grep validate/pdf` (remaining hits: internal port notes and historical CHANGELOG entries).
### Tests — validate conformance corpus v17 (124 cases)

- **What:** the vendored Go `pades/testdata/validate` corpus moves to v17 (Go eid-mongolia-sdk-go PR #90): 12 new
  unsigned cases — object-stream containers whose `/Length`, `/Filter` or `/DecodeParms` points into themselves, a
  container listed inside itself, two containers pointing into each other, an xref stream whose PNG predictor data is
  cut short or has a bad row tag, `/Columns 0` on a zlib bomb, xref `/W [0 0 0]`, a row total of 2^21 + 1, object
  number 2^23 (all `PDF_INVALID`), and 20 000 dictionaries referencing one 4 MiB member (`PDF_NO_SIGNATURE`). Every
  earlier case is unchanged.
- **Why:** pins the PDF reader hardening (gerege-systems/pdf v0.1.5) across the Go, TS, Java and .NET SDKs and the CA.
- **Scope:** test fixtures and the corpus pin only.
- **Checked:** CI (the validate corpus test, the fixture sync check).
### Fixed — `session.waitForResult` survives a cut long-poll (CA HA)

- **What:** when a `GET /session/{id}` long-poll fails with a `NetworkError` (connection cut, timeout) or an HTTP 5xx
  `ApiError` (502/503/504 especially), `waitForResult` now polls again after an exponential backoff with jitter —
  d = min(5 s, 0.5 s·2^(n−1)) for the n-th consecutive failure, waiting a random [d/2, d] — instead of throwing at once.
  The retries stay inside the wait's deadline (`maxWaitMs` / `expiresAt` + grace / discovery `sessionTtl`): when the next
  wait would reach it, the last error is thrown. 4xx (404 session not found, 400, 401, 403) and every other error are
  thrown without a retry; a COMPLETE result returns as before. `qr.result` waits through `waitForResult` and gets the same
  behaviour. `poll` (one call) is unchanged. No API change (`waitForResult` takes no AbortSignal, as before).
- **Why:** the CA runs two app instances behind the proxy since 2026-12-03; when the instance behind a connection changes,
  the long-poll is cut and the RP saw a hard error in the middle of a session the citizen was still answering.
- **Where:** `src/session.ts`, `test/session-retry.test.ts` (added to `npm test`).
- **Checked:** CI (`npm test`: cut connection then COMPLETE, 503/502 then COMPLETE, 404/400/401/403 not retried, deadline
  reached → the 503 error within the deadline). Same rule as Go eid-mongolia-sdk-go, .NET and Java.

## 0.51.0 — 2026-12-02

**Upgrade from 0.50.2:** 0.50.2 can crash the process (out of memory) on a PDF with a crafted negative xref offset (see "Reader hardening" below). Integrators should upgrade to 0.51.0.

### Security — stricter PDF signature validation and PDF structure checks (Go v0.33.0, validate corpus v16)

Same rules as the Go reference `eid-mongolia-sdk-go` v0.33.0; no API change. Documents produced by the CA and the eID
clients validate as before. Some other documents are now rejected with `PDF_INVALID`, or reported differently. The
validate conformance corpus is version 16 (`test/fixtures/pades/validate`, 112 cases, synced from Go `571b39d51b7e`; all
earlier reports unchanged) and `validate-golden.test.ts` checks every case against Go's report.

Changed verdicts (`validatePdf`, `complete`'s OCSP/CRL collection):

- **CRL scope:** a CRL counts only when it covers the certificate (RFC 5280 §6.3.3): the issuer has `cRLSign`; Issuing
  Distribution Point user-only / CA-only / attribute-only scopes are respected, a distributionPoint name must match the
  certificate's CRL distribution points, indirect CRLs are not used; a CRL or entry with an unknown critical extension
  is not used; delta CRLs, `onlySomeReasons` and distribution points limited to some reasons can show `revoked`, never
  `good`.
- **Delegated OCSP responders:** a response signed by a delegated responder counts only when the responder is issued by
  the certificate's issuer, carries `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, and is valid at the response's
  producedAt. Otherwise it is ignored, and the result may be `revocation_unavailable`.
- **TSA revocation:** the timestamp authority's certificate is checked like the signer's (online OCSP/CRL, then the
  DSS), at the timestamp time, for any issuer. Revoked after the timestamp with reason affiliationChanged, superseded or
  cessationOfOperation: the timestamp stays valid (and such evidence counts for LTV). Revoked at or before the
  timestamp, or with any other reason or none: the timestamp is not trusted (`timestamp_invalid`, the signature is
  checked at the current time). Status unknown: `revocation_unavailable`. Revocation evidence from several sources
  merges to the earliest time and to a compromise-type reason if any has one.
- **OCSP `unknown`:** an online OCSP answer `unknown` is no answer — the next responder, the CRL and then the DSS are used
  (signer, CA and TSA certificates alike); `revoked` from any source still wins.
- **DSS streams the reader must not read are skipped** (absent evidence; may give `revocation_unavailable` or LTV
  incomplete) when the stream dictionary has `/Length`, `/Filter` or `/DecodeParms` pointing into an object stream, a
  reference inside `/Filter` or `/DecodeParms`, a decode predictor, or an indirect `/Length` object larger than 4 KiB.
  Deliberately stricter than ISO 32000. `complete` does not match such an old DSS stream by content (it writes the new
  one), and `prepare` treats such a seal stamp stream as unreadable (`PDF_INVALID`).

Newly rejected documents (`PDF_INVALID`; `prepare`, `suggestPlacement`, `complete`, `sealPdf`, `validatePdf`):

- **Object streams:** Σ (header pairs)² over all object streams above 2^25 (one object stream may hold at most 5 792
  members), decode work above 2^33 (bytes decoded to reach each member + 32 × compressed bytes), Σ pairs × max(decoded,
  compressed length) above 2^30, a negative member position, and a `/Type /ObjStm` stream referenced by the xref that
  has `/Extends`. The object-stream header-id check fails closed when the reader's work budget runs out.
- **Predictor parameters:** a `/DecodeParms` `/Columns` that is not a direct integer in 1…2^20 (1…64 for xref streams),
  or a reference in `/Predictor`, `/Columns` or a `/DecodeParms` array element, in any stream (any reference in an xref
  stream's `/DecodeParms`).

Known limit (same as Go, by the same corpus-pinned bounds): a single very large document is rejected until the PDF layer
indexes object streams in every SDK — a tagged document whose more than about 55 000 elements are in object streams of
200 members (as some PDF libraries write it) now gets `PDF_INVALID`. This SDK's reader already decodes each object stream
once, but the bounds are shared so that every SDK gives the same verdict.

Reader hardening found while porting:

- A predictor `/Columns` outside 0…2^20 that reaches the reader is a `PdfError` (was a `RangeError` treated as
  out-of-memory, or a buffer sized by the attacker's value).
- Object-stream member positions are computed as Go does (`/First` + offset in int64 with wrap-around); before, values
  beyond 2^53 lost precision, so the reader could read an object the structure check had not checked and resolve a
  member differently from Go.
- An xref table is collected sparsely and cut to `/Size` before the table is built, so a subsection such as `16777215 1`
  no longer allocates a 2^24-row table; empty rows share one object.
- OCSP `revocationReason` and CRL `reasonCode` are decoded as Go does (minimal DER; int32 / int64); an extra element in an
  OCSP `revoked` status or a CRL entry is ignored as in Go, instead of discarding the whole response or CRL.
- An xref row with a negative offset (such as `-9223372036854775808`) made the reader read at a negative position and
  loop until the process ran out of memory (Node aborted; a browser tab crashed); shipped in 0.50.2. A read position
  that is negative, not a safe integer or beyond the file is now a `PdfError` (`PDF_INVALID`; Go fails to load such an
  object). The validate parser and the structure / content scanners only read within bounds and were not affected.
- OCSP `revoked` status: the element after `revocationTime` is read as Go's `encoding/asn1` reads the reason field — a
  zero-length `[0]`, or an element header that ends the `RevokedInfo`, rejects the response; inside `[0]` a value that is not
  an ENUMERATED is an absent reason and the wrapper's length is not used, as in Go. OCSP responses with more
  than one certificate are still accepted (the first is used, as in Go).
- The structure check no longer re-scans an object stream's first member once per non-integer offset (Go `firstDone`), so
  such a document is not rejected for running out of scan budget where Go accepts it.

CA operators: retire a timestamp-authority certificate by revoking it with reason superseded (4) or
cessationOfOperation (5); revoking with keyCompromise, unspecified or no reason makes every timestamp it issued
untrusted.

Where: `src/pades/revocation.ts` (CRL scope, `ocspResponderOK`, `benignTSARevocation`), `src/pades/ltv.ts` (OCSP
revocationReason / producedAt, `complete`'s responder and CRL rules), `src/pades/validate/evaluate.ts` (TSA revocation,
`addRevocation`, LTV coverage, DSS / online status), `src/pades/pdf/streamguard.ts` (new), `src/pades/validate/extract.ts`,
`src/pades/pdf/dss.ts`, `src/pades/precheck.ts`, `src/pades/pdf/nesting.ts`, `src/pades/pdf/reader.ts`. Tests:
`test/validate-v16.test.ts` (CRL scopes of the corpus CRLs, delegated responders, reason merging, the stream guard,
the stamp and DSS-revision guard, `/Columns` caps, `/Extends`, the 5 792-member boundary, reader `/Columns`, the OCSP
reason field), `test/pades-lexer-loop.test.ts` (negative / out-of-file xref offsets) and the 112 corpus cases. Verified by PR CI.

## 0.50.2 — 2026-12-01

### Security — bounded /Pages tree walks; inline page-tree kids; object-stream header ids (Go reference parity)

Same rules and error codes as the Go reference (`eid-mongolia-sdk-go` PRs 80 / 81) and the Swift / Kotlin SDKs:

- **Unbounded work on a malformed page tree:** the `/Pages` walks (`prepare`'s first / n-th page, `suggestPlacement`'s
  page list, the default stamp page, the converter's page count) were bounded only by depth (32) and the page limit, so
  a tree that lists a node as its own kid, a cycle, or a subtree many times expanded to 2^32+ nodes and the call never
  returned. One walk now enters at most 1 + 33 × 65 537 = 2 162 722 nodes (the root and every `/Kids` element, also
  past the depth limit); one more → `PDF_INVALID`. Nodes are not deduplicated, so every tree within the bound gives the
  same pages as before (a page listed twice is still two pages). The verify-page scan of one call reads at most 131 072
  `/Annots` entries; one more → `PDF_INVALID`.
- **Inline page-tree kids:** a `/Kids` element that is a direct `/Page` or `/Pages` dictionary is `PDF_INVALID`
  (ISO 32000-1 §7.7.3.2: kids are indirect references; a widget's page revision could not be written for a page without
  an object number of its own). `/Kids` itself given as an indirect array still works; other direct kids are skipped.
- **Object-stream header / xref disagreement (PRECHECKS #2b):** the signing reader takes the first header pair whose id
  matches, the validator and an index-based viewer take the pair at the xref index — a crafted header could make them
  read different objects. The structure check now rejects (`PDF_INVALID`) an object stream named by the effective xref
  whose header has an integer id < 0, ≥ 2^21 or outside int64, a duplicated id, or an xref entry whose header pair is
  missing or carries another number. Applies to `prepare`, `suggestPlacement`, `complete`, `sealPdf` and `validatePdf`;
  an encrypted document (trailer `/Encrypt`) is not read here — it stays `PDF_ENCRYPTED`.
- **Stamp placement scan:** a content or form stream listed many times (`/Contents` array, repeated `Do`) is inflated
  once per page scan instead of once per use; the result is unchanged.

Where: `src/pades/pdf/pagetree.ts` (new), `src/pades/page/appearance.ts`, `src/pades/pdf/signature.ts`, `src/convert.ts`,
`src/pades/pdf/nesting.ts`, `src/pades/page/occupancy.ts`. Tests: `test/pades-pagetree.test.ts` (self-kid, cycle,
2^40-path DAG, exact node boundary and +1, page listed twice, inline kids, indirect `/Kids`, verify-scan boundary, the 15
Go header-id cases, free xref-stream entries, repeated stream). Golden vectors unchanged. Verified by PR CI.

## 0.50.1 — 2026-12-01

### Security — «My QR»: strict JSON and Go-identical claim rules (`verifyQrPresentation`)

The My QR token is a JWS signed with the citizen's own qualified SIGN key (the CA only builds the payload). `JSON.parse`
was weaker than the Go reference and the Swift / Kotlin / Java / .NET SDKs, so the same signed bytes could get a
different decision here. Now the header, payload, `data` and `fields` are read by a strict member parser
(`src/myqr.ts`), with the same rules and error codes as Go (`eid-mongolia-sdk-go` PR 82) and the other SDKs:

- **Duplicate members** at the header / payload / `data` / `fields` level are rejected (`JSON.parse` kept the last one,
  so a second `iss` or `alg` overrode the first); duplicates inside an unknown claim value stay allowed.
- **Unpaired surrogate escapes** (`\ud800`, `\udc00`) are never accepted: in a read string the code of that place
  (`fields` / `data` / `source` → `QR_DATA_INVALID`, claim → `QR_CLAIMS_INVALID`, header → `QR_HEADER_INVALID`), in an
  unknown claim → `QR_JWS_MALFORMED` (was accepted).
- **Depth** ≤ 64 nested arrays / objects, the outer object included (was unlimited); the parser is iterative.
- **`fields` keys** follow the CA's `checkMyQRKey`: U+FFFD is rejected too.
- **`iat` / `exp`** must be integer literals within int64 (`1.0`, `1e3` were accepted as integers); the time checks use
  Go's int64 arithmetic, so extreme values give the same code as Go.
- **`aud`** is compared like Go `strings.EqualFold` (was `toLowerCase`): U+017F (ſ) now compares equal to `s`, as in
  Go (KELVIN SIGN already matched `k`).

Unchanged: canonical base64url and strict UTF-8 were already enforced; the regexes use `$` without the `m` flag (no
trailing-newline match in JavaScript). Valid presentations produced by the CA still verify (`test/myqr.test.ts`, CA
vectors). The public API is unchanged. Verified by PR CI (`npm run lint`, `npm test`, Node 18 / 20 / 22).

## 0.50.0 — 2026-11-27

### Security

- **validatePdf shadow attack fixed:** an object of the signed revision whose stream ran past the signed bytes and was
  completed by a later revision kept the signature `valid`; it is now `modified_after_signing`.
- **Later-signature trust:** only later signatures that pass integrity count as signature-only extensions — a forged
  later revision with a visible stamp no longer keeps earlier signatures `valid` (Go validate corpus v15). `platform_attested` is never reported together with
  `modified_after_signing`; SHA-1/MD5 SignerInfo signature algorithms are `weak_algorithm`; RSA-PSS parameters are
  checked strictly.
- **Reader DoS limits** in `validatePdf`, `prepare` and `sealPdf` (no signature needed to trigger them; a 5 MB OID or a
  1.2 MB object-stream file took hours) — see «New limits».
- **`ResponseValidator` / My QR / OCSP hardening** (corpus `rp-conformance/2`): weak RSA citizen keys rejected;
  duplicate SERIALNUMBER/CN rejected; the issuer allowlist is bound to the issuer actually found in the trust pool (a
  leaf under an SKI-less CA could name the allowed CA in its own AKI); SHA-1/MD5 chain signatures no longer verify; the
  OCSP issuer must have issued the certificate and the response CertID must match it; empty, `.` or `..` RP-API path
  parameters throw before any request.
- **`createEidLogin`:** `__Host-` login cookie, rate-limit keys no longer contain the citizen's id (`push:<hmac>`), a
  request without a client IP is rate-limited, IPv6 clients are keyed by /64, the in-memory limiter table cannot be
  exhausted.

### Upgrade notes

- **Login cookie name:** with a secure, host-only, `path: "/"` cookie the default name is now `__Host-eid_login` (was
  `eid_login`; an explicit `cookie.name` is kept). **Logins in progress during the upgrade restart once.**
- **Custom rate-limit functions** (`rateLimit`) now receive `push:<hmac>` instead of `push:<idCode>` — update any
  limiter that parsed the citizen id from the key.
- **PDF limits:** documents with more than 128 incremental updates (xref sections) or object streams with very many
  members are `PDF_INVALID` in `validatePdf` and are also refused by `prepare` / `sealPdf`.
- **Later revisions:** a later revision whose signature fails integrity now makes the earlier signatures
  `modified_after_signing`.
- **RSA-PSS:** certificate/CRL/OCSP signatures with non-standard RSA-PSS parameters (hash other than SHA-256/384/512, a
  different MGF1 hash, salt ≠ hash length, or absent parameters that used to default to SHA-1) no longer verify.
- **Validator behaviour changes:** weak RSA citizen keys, duplicate SERIALNUMBER/CN, SHA-1/MD5 chain signatures and an
  unknown `requiredLevel` now throw (the production eID chain is unaffected). Every `validatePdf` extraction/evaluation
  error is `PDF_INVALID`; an out-of-memory `RangeError` is rethrown.
- **New limits:** > 128 xref sections (`/Prev` chain); xref stream rows of width 0 or `/W` entries outside 0…8; xref
  stream rows > max(`/Size`, 2^21); multi-filter xref/object streams; inflation ≤ 256 MiB per document and a 32 MiB
  structural inflate budget (xref + object streams); object-stream lookup work ≤ 1 GiB; OID ≤ 128 bytes / arcs ≤ 63
  bits (all `PDF_INVALID`); per signature ≤ 32 CMS certificates, RSA modulus ≤ 8192 bits / exponent ≤ 2^32−1, serial ≤
  160 bits; DSS ≤ 8 MiB decoded in total; in-memory rate limiter rule option `maxKeys` default 10 000.
- **New API:** seal registration `eid.seal.registerSealedPdf` (`POST /seal/{orgEtsi}/registrations`),
  `eid.seal.sealForDocument`, `sealPdf({ qr: true })` (QR seal stamp, APPEARANCE_SPEC §6.5). Default `sealPdf` output is
  unchanged (golden v12 byte-identical); `prepare` stays QR-less.

### README: кодын жишээний коммент орчуулсан

- Юу: `README.en.md`, `README.zh-CN.md` дахь кодын жишээнүүдийн монгол коммент ба дэлгэцэнд харагдах жишээ мөр (reason, fileName, displayText г.м.)-ийг тус тусын хэл рүү орчуулсан. Танигч, API нэр, протоколын утга (`"mn"`, URL, хувилбар), бүтэц хэвээр; `README.md` өөрчлөгдөөгүй.
- Яагаад: орчуулсан хуудсуудын код нь монгол коммент үлдээсэн тул хагас орчуулагдсан байсан.
- Шалгасан: кодын мөр бүрийн комментоос өмнөх хэсэг (мөр утгаас бусад) `README.md`-тэй ижил эсэхийг скриптээр тулгасан; CI-ийн PR pipeline-аар батална.
### Docs

- README гурван хэлтэй боллоо: `README.en.md` (English), `README.zh-CN.md` (简体中文) — `README.md`-ийн бүрэн орчуулга (код блок, тушаал, нэр, URL, хувилбар хэвээр). Гурван файлын дээр хэлний сонголтын мөр нэмсэн. Зөвхөн баримт — код өөрчлөгдөөгүй. Шалгалт: код блокуудыг эх README-тэй `diff`-ээр харьцуулсан; CI-ийн PR pipeline-аар батална.
### Security — cross-SDK hardening (behaviour changes; conformance corpus `rp-conformance/2`)

Independent reviews of the .NET (0.17.0) and Java (0.2.0) ports found gaps that were identical in every SDK. They are
closed here together with the Go reference SDK (PR gerege-systems/eid-mongolia-sdk-go 75); the vendored corpus is
`rp-conformance/2` (`test/fixtures/conformance/README.md` §Changes).

- **`ResponseValidator`** (`validateAuth`, `validateSign`, `validateCertificateChoice`, token auth, My QR):
  - a citizen certificate with a weak RSA key — modulus < 2048 bits, or public exponent even or < 3 — throws
    `ValidationError` («Гэрчилгээний RSA түлхүүр сул…», corpus key `cert.weak_key`); the constructor throws when a trust
    anchor or intermediate has such a key;
  - a subject with more than one SERIALNUMBER or more than one CN is rejected (`subject.duplicate_identity`; My QR:
    `QR_CHAIN_INVALID`) — the TS parser took the first value, Go the last;
  - issuer allowlist (`allowedIssuerSkis`, default `CITIZEN_ISSUING_CA_SKI`): when the issuer is found in the trust
    pool only ITS key identifier counts — the SKI, or the RFC 5280 method-1 identifier when the CA has no SKI extension.
    A leaf under an SKI-less CA could previously name the allowed CA in its own AKI and pass. The leaf AKI is used only
    when no issuer is found (`allowUntrusted`);
  - chain signatures with SHA-1 or MD5 (and any algorithm outside SHA-256/384/512 RSA / RSA-PSS / ECDSA, Ed25519) no
    longer verify (`chain.untrusted`) — Go already behaved this way;
  - an unknown `requiredLevel` throws in the constructor (it was treated as QUALIFIED).
- **`ocspRevocationChecker`**: the given issuer must have issued the certificate (name, AKI/SKI, signature, CA, RSA
  ≥ 2048) before any cache lookup or network call — else `"unknown"`; a response whose CertID
  (issuerNameHash/issuerKeyHash, SHA-1/256/384/512) belongs to another issuer, or whose delegated responder has a weak
  RSA key, is not accepted.
- **RP-API paths** (`routePath`, every service incl. seal registration): an empty, `.` or `..` path parameter throws
  before any request.
- **`createEidLogin`**:
  - the default login cookie name is `__Host-eid_login` when the cookie is secure, has no domain and path is `/`
    (otherwise `eid_login`; an explicit `cookie.name` is kept). **Logins in flight during the upgrade restart once.**
    A request with more than one cookie of that name is treated as unbound (status `EXPIRED`, callback
    `eid_error=expired`). The browser component (`button`) is unaffected — the cookie is HttpOnly;
  - rate-limit keys never contain the citizen's id: `push:<pushKey>` (the audit HMAC) in the built-in limiter and in
    `rateLimit` functions — **a custom limiter that parsed `push:<idCode>` must be updated**;
  - with `trustProxy` or `getClientIp` configured, a request without a client IP shares the `start:unknown` bucket
    instead of skipping the limit; IPv6 clients are keyed by their /64 prefix; with no IP source at all the start limit
    is off and `onError` warns once (also for `handleRequest`);
  - the in-memory limiter, when its table is full, counts new keys in one shared overflow bucket instead of refusing
    them (existing counters are never evicted); new rule option `maxKeys` (default 10 000).
- Where: `src/validator.ts`, `src/myqr.ts`, `src/ocsp.ts`, `src/contract.ts`, `src/login.ts`; tests
  `test/conformance.test.ts` (v2 harness: reason keys, cookie/IP/limiter config), `test/hardening.test.ts`; corpus pin
  `scripts/sync-rp-conformance.mjs`.
### Fixed

- `ResponseValidator.validateAuth` / `validateSign` / `validateCertificateChoice` (and token auth verification): a
  session result whose `cert.value` is not an X.509 certificate now throws `ValidationError` («Гэрчилгээ
  задарсангүй») instead of the raw `node:crypto` error. Effect: `createEidLogin` answers such a COMPLETE/OK result with
  `FAILED` / `VALIDATION` (event `unverified`) instead of HTTP 500 `internal` — the same as the Go SDK. Found by the
  shared conformance corpus (`rp-validate` case `auth-certificate-garbage`, `eidlogin` scenario
  `qr-complete-ok-unverifiable`).

### Added (tests)

- RP SDK conformance corpus `rp-conformance/1` vendored from the Go reference (`test/fixtures/conformance/`, pinned
  commit in `scripts/sync-rp-conformance.mjs`; `npm run conformance:check` / CI step «rp conformance ↔ Go reference»
  fails when the copy differs). `test/conformance.test.ts` runs the whole corpus against the TS SDK: response
  validator (auth / sign / certificate-choice, fail-closed chain rule), RP-API request/response vectors,
  interactions encoding, ACSP_V2, OCSP checker scenarios, `createEidLogin` protocol scenarios, manifest hashes and the
  devicelink/myqr pins. Verified: `npm ci && npm test` on the macmini; CI on the PR.
### Added — organisation e-Seal registration (CA V158, PR #78) and the QR seal stamp writer

- **What:** `eid.seal.registerSealedPdf(orgEtsi, input)` → `POST /seal/{orgEtsi}/registrations` (201 `created` / 200
  replay; result = `RegisterSignatureResult`, alias `SealRegisterResult`). Body `SealRegisterInput` / `buildSealRegisterBody`
  = CA `dto.SealRegisterRequest` (`SEAL_REGISTER_FIELDS`: `docID, revIndex, cms, fileName?, inSha256, sigRevSha256,
  outSha256, priorCmsSha256?, priorRevisionSha256?`), validated offline with the CA's `normalizeSealRegister` rules
  (`ValidationError`); 409 `PRIOR_MISMATCH` retry via `priorSignatures` (same combinations as `registerSignature`).
  `SEAL_REGISTER_ERROR_CODES` / `SealRegisterErrorCode` = discovery `seal.registerErrorCodes` (new: `SEAL_NOT_FOUND`,
  `SEAL_DOC_MISMATCH`, `DOC_ID_RESERVED`; errors stay `ApiError` / `ForbiddenError`). `eid.seal.sealForDocument(orgEtsi,
  digest, docId, revIndex)` — `POST /seal/{orgEtsi}` with the V158 reservation (`SEAL_RESERVATION_FIELDS`, SHA-256 only);
  `seal()` sends the old body unchanged.
- **pades:** `sealPdf` options `qr` (QR seal stamp, APPEARANCE_SPEC §6.5 — needs `PadesSealer.sealForDocument`, reserves
  docId/revIndex at seal time; `qr` + `invisible`, or a signed input without a resolvable docId → `REQUEST_INVALID` before
  any request; only an own `qr` property counts), `docId`, `fileName`; result `sealRegistration`
  (`PadesSealRegistration`) and `sealRegistration(done, { fileName })`. Default `sealPdf` output unchanged (QR-less, golden
  v12 byte-identical); `prepare` stays QR-less.
- **Why:** the CA registers seals since 2026-11-25; the CA and TS validators and the `/verify` bundle (0.49.0) already
  implement §6.5, the gate for a QR writer.
- **Golden:** no new bytes — `sealPdf({qr: true})` reproduces golden v13 `seal-qr-visible`, `citizen-then-seal-qr`,
  `seal-qr-then-seal-qr` byte for byte; fixtures stay at `pades-golden-v13`.
- **Where:** `src/seal.ts`, `src/contract.ts`, `src/errors.ts`, `src/index.ts`, `src/client.ts`, `src/sign.ts`
  (`priorSplits` shared, not exported from the entry), `src/pades.ts`, `src/pades/sealqr.ts`; tests
  `test/seal-register.test.ts`, `test/pades-seal-register.test.ts`, `test/contract.test.ts`; README (mn/en/zh-CN) §3i.
- **Verified:** `npm ci` + `npm test` on the macmini; PR CI.
### Security — validatePdf hardening (Go validate corpus v15)

Two independent reviews of the .NET and Java ports of `validatePdf` found weaknesses that were already in this
implementation and in Go `pades.ValidatePDF`. Fixed in both; the validate corpus and the RP conformance corpus are
vendored from Go main `9f6839060115` (`scripts/sync-pades-golden.mjs`, `scripts/sync-rp-conformance.mjs`). The 67
earlier reports are unchanged; 13 new cases (README «v14», «v15» in `test/fixtures/pades/validate`).

- **Shadow attack** (`src/pades/validate/revisions.ts`): an unchanged object of the signed revision must parse completely
  inside it — a stream whose `/Length` was completed by a later (e.g. DSS-only) revision kept the signature `valid`.
- **Later-signature trust** (`extract.ts`): only integrity-passing later signatures count as signature-only extensions.
  The stamp's `/Name` is deliberately not compared with the certificate name (corpus v15, `later-stamp-name-mismatch`
  stays `valid`): the released eID desktop client writes the Cyrillic portal name there while the certificate name is
  Latin, `signerName` may set any name, and an untrusted signer chooses its own certificate name anyway; `signer_name`
  always comes from the certificate.
- **`platform_attested`** (`evaluate.ts`) only for documents covered or extended only by signatures.
- **Weak algorithms**: a SHA-1/MD5 SignerInfo signature algorithm → `weak_algorithm`; RSA-PSS certificate/CRL/OCSP
  signatures need SHA-256/384/512 with the same MGF1 hash and salt = hash length (`x509.ts`; absent parameters no longer
  default to SHA-1).
- **DoS** (no signature needed): OID ≤ 128 bytes / arcs ≤ 63 bits (`asn1.ts`, a 5 MB OID took hours); long INTEGERs
  convert in linear time; the reader (`pdf/reader.ts`) rejects xref stream rows of width 0, caps xref stream rows at
  max(`/Size`, 2^21), `/Prev` chains at 128 sections, inflation at 256 MiB per document, rejects multi-filter
  xref/object streams and indexes an object stream's header once (was: re-inflated per member); the structure pre-check
  (`pdf/nesting.ts`) applies Go's new rules (sections, `/W`, `/Index`, 32 MiB structural inflate budget incl. xref
  streams, object-stream lookup work ≤ 1 GiB); ≤ 32 CMS certificates, RSA ≤ 8192 bits / e ≤ 2^32−1, serial ≤ 160 bits;
  hash-deduplicated certificate pool; DSS ≤ 8 MiB decoded, duplicate references read once, each OCSP/CRL parsed and
  verified once per validation.
- **Errors**: every extraction/evaluation error is `PDF_INVALID`; an out-of-memory `RangeError` is rethrown instead of
  being turned into "not a PDF", "modified" or a skipped check.
- Behaviour visible to integrators: documents with more than 128 incremental updates or object streams with very many
  members are `PDF_INVALID`; a later revision whose signature fails integrity makes earlier signatures
  `modified_after_signing`; RSA-PSS with non-standard parameters no longer verifies.
- Checked: `npm ci && npm test` on the macmini (new `test/validate-hardening.test.ts` with time bounds and the v15
  `/Name` ≠ certificate name case; `validate-golden.test.ts` deep-equal with Go for all 80 cases).

## 0.49.0 — 2026-11-25

### Feat — `validatePdf` accepts the seal stamp with QR; prepare's docId rule (APPEARANCE_SPEC.md §6.5/§6.6, golden v13)

- **In short:** the validator (`validatePdf`) now also accepts the organisation seal stamp **with a QR** (matches Go SDK
  v0.31.0, APPEARANCE_SPEC.md §6.5); the QR-less seal stamp stays valid. **`sealPdf` still draws the QR-less stamp**
  (output byte-identical to 0.48.1) — no public API emits the QR seal stamp in this release. `prepare` on a signed
  document takes the docId from a verified e-Seal stamp's QR marker when the document has no verify page.
  **Validators ≤ 0.48.x report earlier signatures as modified on a PDF that later receives a QR seal stamp — upgrade
  before QR seal stamps start to be issued.**

- **Юу:** Validator (own-signer, §6.3): e-Seal гэрчилгээний form stream-ийн хадгалсан байт (`/Length`, тайлахгүй)
  `/EIDVerify`-ээр эхэлбэл **QR-тэй тамганы дардас** (§6.5: иргэний дардас §3 байт-ижил, label «eID Mongolia-аар
  тамгалсан» / "Sealed with eID Mongolia", үүргийн мөр хэзээ ч үгүй — CMS claimedRole үл тооно) гэж §5-ийн 6-р алхмыг
  бүтнээр (regex offset 0, rev = энэ гарын үсгийн дараалал, verify хуудастай бол docId тэнцүү) хийж дахин үүсгэнэ;
  эхлэхгүй бол QR-гүй дардас (v12) өмнөх шигээ. Тэмдэг шийднэ, нөгөө хувилбараар дахин оролдохгүй, аливаа зөрүү → өмнөх
  гарын үсгүүд `modified_after_signing`. Renderer (`appearanceContent`) seal + URL → QR-тэй тамга (зөвхөн дотоод
  golden/тестийн hook ашиглана). `prepare`-ийн docId (§6.6): гарын үсэгтэй баримтад verify хуудасны холбоос алга бол
  шалгасан **e-Seal** гарын үсгийн хамгийн эрт зурсан тэмдэгтэй дардасны docId (маркерын rev = дараалал, өөрийн `/FT
  /Sig` ба шууд бус `/V`, гарын үсэг бүрт ганц widget, `/Filter` байхгүй эсвэл шууд `null`; иргэний дардас хэзээ ч эх
  биш); олдсон docId ≠ `opts.docId` → `REQUEST_INVALID` (үл харагдах гарын үсэгт ч); зөвхөн ганц widget-тэй нэр
  дэвшигчийн өөрийн `/AP`, `/N`, `/Length` (`/DecodeParms`) ба stream-ийн уншилт эвдэрсэн бол `PDF_INVALID`, бусад
  уншигдахгүй объектыг алгасна; юу ч олдохгүй бол `opts.docId`, эс бөгөөс "" (гарын үсэгтэй баримтад санамсаргүй docId
  хэзээ ч үгүй). Эхлээд widget-ийг e-Seal гарын үсэг бүрт тоолно (`/V`-г түүхий лавлагаагаар — объектын дугаар ба
  үе нь xref-ийнхтэй тэнцүү, resolve хийхгүй; тоо + эхнийх л — олон мянган хуурамч widget-тэй PDF-д O(n)), дараа нь
  зөвхөн ганц widget-тэйг уншина (Go #69-тэй ижил).
- **Зан төлөвийн өөрчлөлт:** QR-тэй тамгатай, verify хуудасгүй баримтад үл харагдах гарын үсэг одоо тамганы docId-г
  авна (өмнө нь `opts.docId` эсвэл ""); зөрүүтэй `opts.docId` → `REQUEST_INVALID`. `sealPdf`-ийн буцаах `docId` (байт
  биш) ийм баримтад одоо өмнөх QR-тэй тамганы docId болно. Зөвхөн иргэний гарын үсэгтэй баримт 0.48.x-тэй яг ижил.
- **Нийтийн API QR-тэй тамга ГАРГАХГҮЙ:** `sealPdf` ба `prepare` QR-гүй дардсаа хэвээр (`sealPdf`-ийн гаралт 0.48.1-тэй
  байт-ижил — golden v12 `seal-visible` / `seal-visible-en` DTBS). Шилжүүлэгч нь `src/pades/sealqr.ts`-ийн
  module-private `WeakSet` — options объектын identity (`has(opts)`), шинж чанар биш: prepare дуудагчийн объект ба
  түүний prototype-оос энэ шийдвэрт юу ч уншихгүй (Proxy, symbol, `Object.prototype` бохирдуулалт нөлөөлөхгүй).
  Бүртгэх `withSealQr`-ийг ямар ч entry point экспортлохгүй; `sealPdf`, `complete`, `state` задлалт дууддаггүй; зөвхөн
  src bundle-аар тест/golden (`"sealQr": true`) асаана (Go-ийн экспортлогдоогүй `sealQR`-тэй ижил). QR-гүй дардас
  үүрд хүчинтэй.
- **Writers must not emit the QR seal stamp until the CA validator and /verify bundle ship §6.5.**
- **Яагаад:** Rollout-ийн 1-р алхам — дардас дахин үүсгэдэг шалгагч бүр шинэ хувилбарыг бичигч гаргахаас ӨМНӨ
  production-д хүлээн авна. Go SDK #68 (golden v13)-тай байт-ижил.
- **Хаана:** `src/pades/page/appearance.ts`, `src/pades/validate/appearance.ts`, `src/pades/precheck.ts`
  (`PrecheckedSignature`, `docIdFromStamps`), `src/pades.ts` (`resolveDocId`, `visibleSpec`), `src/pades/sealqr.ts`,
  `scripts/sync-pades-golden.mjs` (Go **v0.31.0** = `67e05f1` — #68 + #69 docIDFromStamps-ийн Go/TS нийцэл),
  `src/pades/assets/{fonts,chain}.ts` (зөвхөн толгойн мөр), `test/fixtures/pades/{golden,validate}` (v13),
  `test/pades-golden.test.ts`, `test/validate-golden.test.ts`, `test/pades-seal-qr.test.ts`, `README.md` (§3i).
- **Шалгасан:** GitHub Actions CI (локалд ажиллуулаагүй) — golden v13-ийн 7 бичигчийн тохиолдол байт-ижил, validate v13
  (2 эерэг хяналт, 11 сөрөг) Go-ийн тайлантай ижил, `golden:check`, §6.6-ийн салаа бүрийн unit тест.

## 0.48.1 — 2026-11-24

### Fixed — `<eid-login-button>`: намхан laptop дэлгэцэд QR цонх дотоод scroll-гүй

- **Юу:** Desktop QR цонх (push хэсэг хаалттай) байгалийн өндөр нь ~682px тул ~700px өндөр viewport-д (`max-height: calc(100dvh - 32px)` ≈ 670) ~12px хэтэрч дотоод scrollbar гарч, доод хэсэг тасардаг байв. Өндрөөр нягтруулах хоёр шат (зөвхөн `min-width: 640px`): `max-height: 760px` — цонхны дээд/доод padding 24→20, гарчгийн доорх зай 16→12, кодын дээрх 12→8, алхмуудын дээрх 16→12 ба хоорондох 8→4, «эсвэл» 24→12 (≈630px); `max-height: 680px` — нэмж padding 16, гарчгийн доорх 8, QR 256→220px (≈582px, 620px-ийн viewport-д багтана). Үсгийн хэмжээ, товчны өндөр (44/36px) хэвээр. 760px-ээс өндөр дэлгэцэд ба утсан (<640px өргөн) харагдац өөрчлөгдөөгүй. API өөрчлөлтгүй.
- **Яагаад:** eidmongolia.mn-ийн нэвтрэх цонх 1283×702 laptop дээр scrollbar-тай, доод товч ирмэг дээр тасарч харагдсан.
- **Хаана:** `src/button.ts` (CSS_REST), `scripts/button-e2e.mjs`.
- **Шалгасан:** GitHub Actions CI `button-e2e` (chromium, webkit; локалд ажиллуулаагүй) — 1280×700, 1366×650: `scrollHeight <= clientHeight`, цонх viewport дотор ≥8px; 1920×1080: QR 256px; 1366×650-д push хэсэг дэлгэгдэхэд төгсгөлд доод padding харагдана.

## 0.48.0 — 2026-11-24

### Feat — харагдах байгууллагын тамганы дардас (APPEARANCE_SPEC.md §6, golden v12)

- **Юу:** `prepare`-д `appearance` өгч `signerCert` нь e-Seal гэрчилгээ (§6.1: CA биш, KeyUsage-д nonRepudiation байгаа ба digitalSignature үгүй, EKU зорилго үгүй — extendedKeyUsage байхгүй эсвэл хоосон) бол иргэний дардасны оронд **тамганы дардас** зурна: ижил widget / 11 объект / F1, F2 фонт / байршил, гэхдээ `/EIDVerify` BDC, QR, URL, үүргийн мөр үгүй; бичвэр x = 4 pt-ээс, мөрүүд — нэр (F2), «eID Mongolia-аар тамгалсан» / "Sealed with eID Mongolia", огноо. `docId` шаардахгүй, 45 pt-ийн доод өндөр үгүй. Бусад бүх гэрчилгээнд иргэний дардас байт-ижил (golden v3–v11 хэвээр). `validatePdf` (own-signer): e-Seal гэрчилгээний revision-д URL шалгалтыг алгасаж тамганы дардсыг mn/en-ээр дахин үүсгэж тулгана; гэрчилгээ ба дардас аль ч чиглэлд зөрвөл өмнөх гарын үсгүүд `modified_after_signing`. **Зан төлөвийн өөрчлөлт — `sealPdf` анхдагчаар ХАРАГДАХ тамга гаргана** (Go `SealPDF`, APPEARANCE_SPEC.md §6.4): шинэ `PadesSealOptions.appearance` (дуудагчийн байршил, `prepare`-д дамжина) ба `invisible`; аль нь ч өгөгдөөгүй бол сүүлийн (eID verify биш) хуудсыг НЭГ удаа шийдэж (`suggestPlacement`) тодорхой дамжуулна, баруун доод буланд 220 × 64 pt (`x = pw − 256`, `y = 36`; жижиг хуудсанд `min(220, pw − 8)` × `min(64, ph − 8)`), exact биш → PLACEMENT_SPEC (requested / moved / overlap). Автомат дардас багтахгүй (`REQUEST_INVALID`) эсвэл гаралт хэтэрхий том (`PDF_TOO_LARGE`) бол үл харагдах тамга; дуудагчийн `appearance` бол алдаа хэвээр. **`invisible: true` = өмнөх `sealPdf`-тэй байт-ижил гаралт.** `PadesCompleted.placement` (зөвхөн `sealPdf` бөглөнө).
- **Засвар (review):** §6.1-ийн EKU нөхцөл = «EKU зорилго (мэдэгдэх/үл мэдэгдэх) нэг ч алга» — Go, CA-тай ижил (хоосон SEQUENCE-тэй EKU extension = тамга); `sealPdf`-ийн шалгалт ч мөн энэ функцийг ашиглана. KeyUsage-ийн зөвхөн 0–8 битийг уншина (Go шиг; өмнө нь 32/33-р бит digitalSignature/nonRepudiation дээр давхцдаг байв). Validator дардсыг дахин үүсгэхээс өмнө 256 байтаас урт /Name-ийг шууд татгалзана (дараагийн Sig толины шалгалт аль хэдийн татгалздаг — дүгнэлт өөрчлөгдөхгүй). `sealPdf`-д `appearance: null` = байхгүй. Нийтийн `isSealCertificate` ч мөн хоосон EKU SEQUENCE-ийг тамга гэж үзнэ (өмнө нь ямар ч EKU extension-ийг татгалздаг байсан тул CA тамгалсны дараа хариуг буруу татгалзаж болох байв). Pades-ийн гэрчилгээ задлагч EKU-г `SEQUENCE OF OID` гэж шалгана — эвдэрсэн EKU-тэй гэрчилгээ Go шиг задрахгүй.
- **Яагаад:** Портал байгууллагын тамгыг `prepare`-ээр харагдах байдлаар тавина; өмнө нь TS validator зөвхөн иргэний дардсыг дахин үүсгэдэг тул тамганы дардастай PDF-ийн өмнөх гарын үсгүүд «modified» болдог байв. Go SDK #65 (golden v12)-тай байт-ижил.
- **Хаана:** `src/pades/page/appearance.ts` (`sealContent`, `SEAL_LABELS`), `src/pades/pdf/signature.ts`, `src/pades.ts` (`visibleSpec`), `src/pades/x509.ts` (`sealCertificate` — §6.1), `src/pades/validate/{appearance,extract,revisions}.ts`, `scripts/sync-pades-golden.mjs` (Go main `692dffa` — PR #65-ийн merge commit; tag гармагц шаардлагатай бол дахин бэхэлнэ), `test/fixtures/pades/{golden,validate}` (v12), `test/pades-golden.test.ts`, `test/pades-seal-stamp.test.ts`, `test/seal.test.ts`, `README.md` (§3i).
- **Шалгасан:** GitHub Actions CI (локалд ажиллуулаагүй) — golden `seal-visible`, `seal-visible-en`, `seal-visible-third` байт-ижил; validate `seal-visible`, `seal-visible-en`, `seal-after-two-citizens`, `seal-stamp-citizen-cert`, `citizen-stamp-seal-cert`; `golden:check`.
- **Анхаар / release-ийн нөхцөл:** §6.3-ийг хэрэгжүүлээгүй шалгагч (CA `/v3/validate/pdf` шинэчлэгдэх хүртэл, энэ SDK-ийн өмнөх хувилбарууд) тамганы дардастай revision-ийг өмнөх гарын үсгийн өөрчлөлт гэж үзнэ (APPEARANCE_SPEC.md §6.3 Compatibility). `sealPdf`-ийн анхдагч одоо харагдах тул энэ өөрчлөлтийг CA validator (`/v3/validate/pdf`) §6.3-ийг гаргахаас өмнө npm-д БҮҮ нийтэл; тэр хүртэл `sealPdf`-д `invisible: true`.

## 0.47.0 — 2026-11-20

### Added — RP-ийн санаачилсан тамганы эрх: `seal.requestGrant` / `grantStatus` / `waitForGrant`, `organization.sealGrants`

- **Юу:** `eid.seal.requestGrant(orgEtsi, sessionId)` (`POST /seal/grants` → 202 PENDING), `eid.seal.grantStatus(grantId)`
  (`GET /seal/grants/{grantId}`), `eid.seal.waitForGrant(grantId, {timeoutMs, intervalMs, signal})` (APPROVED хүртэл;
  REJECTED / EXPIRED / FAILED / REVOKED / TIMEOUT → `SealGrantRequestError`), `eid.organization.sealGrants(personEtsi)`
  (`GET /organization/seal-grants/etsi/{personEtsi}`, PKI_READ). Typed алдаа: `AuthSessionNotFoundError`,
  `AuthSessionWrongFlowError`, `AuthSessionNotCompletedError`, `AuthSessionTooOldError`, `AuthSessionAlreadyUsedError`,
  `SealGrantAlreadyApprovedError`, `SealGrantNotFoundError`, `RpNotActiveError`, `RpPermissionsFullError`;
  403 `RP_NOT_REGISTERED` | `NOT_ORG_CEO` нь `ForbiddenError.code`. `SEAL_GRANT_ERROR_CODES`, `SEAL_GRANT_REQUEST_FIELDS`,
  төрлүүд `SealGrantRequest`, `PersonSealGrantsResponse`. `RP_ROUTES`-д гурван зам нэмэгдсэн. Нэр Go SDK-тэй ижил
  (`Seal.RequestGrant` / `GrantStatus`, `Organization.SealGrants`).
- **Яагаад:** CA V156 (PR #62) — RP эрхийг операторгүйгээр өөрөө хүсч болно: захирлыг нэвтрүүлсэн session (≤5 мин, нэг
  session — нэг хүсэлт) → push зөвхөн байгууллагын улсын бүртгэлийн Гүйцэтгэх захирал руу, PIN2-оор зөвшөөрнө. Эрх
  цуцлагдтал хүчинтэй; биллинг тооцохгүй.
- **Хаана:** `src/seal.ts`, `src/organization.ts`, `src/errors.ts`, `src/http.ts`, `src/contract.ts`, `src/types.ts`;
  тест `test/seal-grant.test.ts`, `test/contract.test.ts` (live discovery `grant_request` / `grant_status`); README §3i.
- **Шалгасан:** GitHub Actions CI — локалд ажиллуулаагүй.

## 0.46.1 — 2026-11-16

### Fixed — `complete`: CA гэрчилгээний OCSP responder-ийг хүчинтэй CRL байхад асуухгүй (хариугүй responder ~20 с саатуулахаа больсон)

- **Юу:** PAdES LTV (DSS) цуглуулалт гэрчилгээний үүргээр: гинжийн эхний (навч: иргэн, TSA) гэрчилгээ — эхлээд OCSP
  (энгийн timeout, «timestamp-аас хожуу» дүрэм, retry хэвээр), дараа нь CRL (хоёулаа хүчинтэй бол хоёулаа DSS-д — өмнөхтэй
  ижил); CA гэрчилгээ (бусад бүх) — эхлээд CRL (ижил шалгалт, ижил толин хуулбар), хүчинтэй CRL авсан бол OCSP хүсэлт
  илгээхгүй, алга бол л OCSP (энгийн timeout). Хост нэр кодлоогүй — зөвхөн гинжийн байрлал. Fail-closed, OCSP/CRL-ийн
  «revoked» хатуу алдаа, шалгалтын код, `signal`-ын цуцлалт хэвээр. **DSS өөрчлөгдөнө:** CA гэрчилгээнд зөвхөн CRL (өмнө нь
  OCSP + CRL) — conformance fixture-ийг Go reference `pades-golden-v11` (d5a68ae)-тай синк хийсэн (`GO_SDK_COMMIT`;
  DSS-ийн /OCSPs 3 → 2, хоёр дахь гарын үсгийн 14 тохиолдол шинэ TSA fixture-тэй, validate-ийн 4 тохиолдолд TSA serial;
  `PROFILE_VERSION` хэвээр `pades-client/1`); тамганы fixture-ийг Go `SealPDF`-ээр дахин бичсэн.
- **Яагаад:** eID гинжийн үндэсний CA-ийн хоёр гэрчилгээний AIA OCSP responder холболт хүлээж аваад хариулдаггүй —
  гарын үсэг зурах бүр CRL руу шилжихээс өмнө 2 × 10 с хүлээдэг байв (2026-11-16-нд продакшнд оношилсон). Шаардлагагүй
  үед CA-ийн OCSP руу огт хандахгүй (бүх SDK-д ижил дүрэм).
- **Хаана:** `src/pades/ltv.ts` (`collectLTV`); тест `test/pades-ltv-order.test.ts`; README §LTV retry. `validatePdf`
  (`evaluate.ts`) өөрчлөгдөөгүй: онлайн цуцлалтыг зөвхөн eID-ийн 04/05-ийн гэрчилгээнд асуудаг.
- **Шалгасан:** GitHub Actions CI — локалд ажиллуулаагүй.

## 0.46.0 — 2026-11-16

### Added — `person.nationality` (session) ба `PersonSummary.nationality`

- **Юу:** `PersonBlock.nationality?: string` (`parseSessionResult` / `session.poll`-ийн `person`) ба
  `PersonSummary.nationality?: string` (`person.summary`). Иргэний харьяалал — гурван том латин үсэг (ISO 3166-1
  alpha-3, ICAO 9303; `MNG`, `USA`, `DEU`; `XXA` мэт тусгай код тохиолдож болно). Гэрчилгээний `country`-той ӨӨР.
  Мэдэгдэхгүй бол талбар алга. SDK утгыг шалгахгүй, хувиргахгүй — бусад string талбартай адил (хоосон / string биш
  утгыг `person` блок орхино).
- **Яагаад:** CA `GET /v3/session/{sessionID}` (`person.nationality`) ба `GET /v3/person/summary/etsi/{personEtsi}`
  (`nationality`)-ийн хариунд нэмэлт, заавал биш талбар нэмсэн; өмнө нь `PERSON_STRINGS`-ийн жагсаалтаас болж session-ий
  typed үр дүнд орохгүй, `PersonSummary`-д төрөлгүй (зөвхөн `raw`-аар) байсан. Нэмэлт өөрчлөлт — эвдэрхий өөрчлөлтгүй.
- **Хаана:** `src/session.ts` (`PERSON_STRINGS`), `src/types.ts` (`PersonBlock`), `src/person.ts` (`PersonSummary`);
  тест `test/portal-gaps.test.ts` (байвал / алга / string биш); README §person блок.
- **Шалгасан:** GitHub Actions CI — локалд ажиллуулаагүй.

## 0.45.0 — 2026-11-12

### Added — тамганы 409-ийн typed алдаанууд, `SEAL_ERROR_CODES`; `key_medium`-д `server_software` / `server_hsm`

- **Юу:** `ApiError`-ийн шинэ дэд ангиуд (серверийн `code`-оор, `src/http.ts`): `OrgNotActiveError` (409
  `ORG_NOT_ACTIVE`), `SealNotIssuedError` (`SEAL_NOT_ISSUED`), `SealCertRevokedError` (`SEAL_CERT_REVOKED`),
  `SealKeyUnavailableError` (`SEAL_KEY_UNAVAILABLE`), `SealCertExpiredError` (`SEAL_CERT_EXPIRED`),
  `SealCertNotYetValidError` (`SEAL_CERT_NOT_YET_VALID`); `SEAL_ERROR_CODES` / `SealErrorCode` (тамганы замуудын есөн
  код). `status`, `code`, `body` хэвээр — өмнөх `instanceof ApiError` / `e.code` салаалалт эвдрэхгүй; `error.name` нь
  дэд ангийн нэр болно. 403 `ORG_NOT_ACTIVE` (`onBehalfOf`) хэвээр `ForbiddenError`. `SignatureReport["key_medium"]`
  төрөлд `"server_software" | "server_hsm"` нэмэгдсэн (CA `POST /v3/validate/pdf`-ийн хариунд; локал `validatePdf`
  `phone` | `unknown` хэвээр — golden өөрчлөгдөөгүй). `code` → анги буулгалт нэг хүснэгт (`TYPED_API_ERRORS`) болсон.
- **Яагаад:** CA (2026-11-12, прод) тамганы 409 бүрд тогтвортой `code` нэмсэн (HTTP статус хэвээр), `GET
  /seal/certificate/{orgEtsi}` цуцлагдсан / хугацааны гадна / олгогдоогүй гэрчилгээнд 200 биш 409 буцаадаг болсон,
  `key_medium` нь eID-ийн тамганд `unknown` биш `server_software` / `server_hsm`. RP-ийн `SEAL:<orgEtsi>` эрхийг одоо
  байгууллагын улсын бүртгэлээр баталгаажсан ADMIN PIN2-оор зөвшөөрнө (зөвшөөрөх хүртэл 403) — README-д тусгасан.
- **Хаана:** `src/errors.ts`, `src/http.ts`, `src/index.ts`, `src/seal.ts` / `src/pades.ts` / `src/validate.ts` (тайлбар),
  `src/pades/validate/evaluate.ts` (төрөл); тест `test/seal.test.ts` (код бүр `seal` / `getCertificate` /
  `requestCertificate` / `sealPdf`-д, 403 хэвээр, танигдаагүй code), `test/contract.test.ts` (discovery-ийн
  `endpoints.seal.*`-д нэрлэсэн code бүр `SEAL_ERROR_CODES`-д; шинэ code-ууд тайлбарт бий); README §3i («Тамганы эрх,
  түлхүүр, хүчинтэй хугацаа», кодын хүснэгт), §3g (`key_medium`).
- **Шалгасан:** GitHub Actions CI (`test`, `node-compat`, `contract`, e2e) — локалд ажиллуулаагүй. Амьд discovery
  (`/.well-known/eid`)-ийн `endpoints.seal.*` тайлбарыг гараар тулгасан.

## 0.44.1 — 2026-11-12

### Fixed — `/convert`: эхний Word→PDF хувиргалт ~1 минут удааширдаг байсан (LibreOffice-ийн `main()`-ийг эхлүүлэхгүй)

- **Юу (хэрэглэгчид нөлөөлөх засвар):** `eid-mongolia-convert-assets` нь `@matbee/libreoffice-converter@2.7.2`-ийн
  `soffice.js`-д `var shouldRunNow=true;…`-ийг `false` болгоно (`MAIN_PATCH` — `Module.noInitialRun = true`-тай ижил:
  Emscripten LibreOffice-ийн C `main()`-ийг дуудахгүй). `POOL_PATCH` (pool 8)-тай нэг файл, нэг sha256; солилт тус бүр яг
  нэг удаа таарахгүй бол хуулалт exit 1-ээр унана. `manifest.json`-д `"noInitialRun": true`; хавтасны нэр
  (`2.7.2-<soffice.js hash>/`) ба `rev` солигдоно. Зөвхөн JS — `soffice.wasm` / `.data`-ийн агуулга хэвээр (шинэ хавтсаас
  хэрэглэгч нэг удаа дахин татна).
- **Яагаад:** upstream glue `main()`-ийг pthread дээр эхлүүлж, тэр нь LibreOfficeKit-ийн init-тэй нэг түгжээний төлөө
  уралддаг. 0.21.0-ийн pool 8 гацалтыг (deadlock) арилгасан ч удаашрал үлдсэн: хүйтэн асаалтын ихэнхэд эхний хувиргалт
  (CPU хомс үед init) ~65–80 с болдог. `main()` (splash, AutoRecovery, event loop) толгойгүй хувиргалтад хэрэггүй — LOK
  өөрөө бүрэн init хийдэг. Pool 8 хэвээр: `main()`-гүй ч pool 4 нь ≤ 2 цөмд хадгалах үед гацдаг (хэмжсэн). Upstream:
  https://github.com/matbeedotcom/libreoffice-document-converter/issues/19 (PR #20 pool, PR #21 noInitialRun) — хоёулаа
  орсон release гармагц `POOL_PATCH`, `MAIN_PATCH` хоёрыг хасаж sha256-уудыг дахин бэхэлнэ.
- **Хаана:** `bin/convert-assets.mjs` (`MAIN_PATCH`, `patchGlue`), `test/convert.test.ts`, README §3e.
- **Шалгасан:** 8 vCPU Xeon Gold 6138 VM, headless Chromium (Playwright 1.63), хүйтэн асаалт бүрд шинэ хөтөч,
  `test/fixtures/convert/sample.docx`, энэ скриптийн гаралт + `wordToPdf`, өмнөх (main) ба шинэ asset ээлжлэн, 150 с
  watchdog. Хязгааргүй: өмнө 5-аас 4 нь удааширсан (init + хувиргалт ~65 с, documentLoad ~63 с), шинэ 5/5 хэвийн
  (3.4–3.9 с). 1 CPU (cgroup quota): өмнө 5/5 удааширсан (~75 с, init ~68 с), шинэ 5/5 хэвийн (~13 с). Гацалт 0.
  Гарсан 21 PDF: хуудас, хэмжээ, фонт, текст + байрлал, растер (pdf.js) бүгд ижил. Мөн upstream asset дээр
  (`WorkerBrowserConverter`, 10 асаалт): pool 8 + `main()` — 7 нь ~80 с, pool 8 + `main()`-гүй — 10/10 ~4 с.
  `npm run lint`, `npm test` (343 тест, 0 унасан), CI `convert-e2e` (Chromium, WebKit). Нэгтгэсний дараа main (`d56d27a`)
  дээр дахин: хязгааргүй 5/5 хэвийн (3.3–3.4 с), 1 CPU 5/5 хэвийн (~13 с).
- **Хувилбар:** 0.44.0 (tag `v0.44.0`) энэ засвараас өмнө гарсан — засвар дараагийн release-д (≥ 0.44.1) орно.
- **Шинэчлэх:** RP-үүд SDK шинэчилсний дараа `eid-mongolia-convert-assets <хавтас>`-ийг дахин ажиллуулна (build-д аль
  хэдийн байгаа бол дахин build хийхэд хангалттай).

## 0.44.0 — 2026-11-12

### Added — тамганы үйлчилгээ унтраалттай: `SealServiceDisabledError` (503 `SEAL_SERVICE_DISABLED`)

- **Юу:** `SealServiceDisabledError` (`ApiError`-ийн дэд анги) + `SealService` төрөл (`"issuance" | "sealing"`): `eid.seal.requestCertificate` (`service: "issuance"`), `eid.seal.seal` / `sealPdf` (`service: "sealing"`) нь CA-ийн `503 {"error","code":"SEAL_SERVICE_DISABLED","service"}` хариуг энэ алдаагаар шиднэ; `service` хариуны биеэс (алга / танигдаагүй бол `undefined`), `retryable` үргэлж `false` — `waitForCertificate`, `sealPdf` давтахгүй, шууд шиднэ. Бусад 503 (`STATE_UNAVAILABLE` + Retry-After г.м.) хэвээр `ApiError`. Хүсэлтийн `failure`-д `SEAL_SERVICE_DISABLED` (ADMIN баталсан ч олголт унтраалттай → `FAILED`) баримтжсан. `sealCertificateRequestStatus` зам `RP_ROUTES_UNDISCOVERED`-оос `RP_ROUTES` руу шилжсэн (`RP_ROUTES_UNDISCOVERED` одоо хоосон). `certificateLevel`-ийн тайлбар: гэрчилгээнээс өөрөөс нь (QcSSCD → `QSCD`, үгүй бол `QUALIFIED`).
- **Яагаад:** CA 2026-11-12 — оператор тамганы гэрчилгээ олголт ба тамгалалтыг платформ даяар тус тусад нь унтраах унтраалгатай болсон (Retry-After-гүй 503); discovery-д `seal: {issuanceEnabled, sealingEnabled, disabledCode}` блок нэмэгдсэн. Live discovery `endpoints.seal.certificate_request`-ийг 2026-11-09-өөс зарладаг.
- **Хаана:** `src/errors.ts`, `src/http.ts`, `src/index.ts`, `src/contract.ts`, `src/seal.ts`, `src/pades.ts` (зөвхөн JSDoc); тест `test/seal.test.ts` (бичлэгт хариу: хоёр зам, `service`, давтахгүй, бусад 503, `FAILED` + `failure`, `sealPdf`), `test/sdk.test.ts` (замын жагсаалт), `test/contract.test.ts` (discovery `seal` блок + `endpoints.seal.*`); README §3i.
- **Шалгасан:** GitHub Actions CI (`npm run lint`, `npm test`, `npm run test:contract` — live discovery-ийн `seal` блок, CA прод-д 2026-11-12); локалд ажиллуулаагүй.

## 0.43.0 — 2026-11-09

### Added — тамганы гэрчилгээ олгуулах: `requestCertificate` / `getCertificateRequest` / `waitForCertificate`

- **Юу:** `eid.seal.requestCertificate(orgEtsi)` — `POST /seal/certificate/{orgEtsi}` → 202 `SealCertificateRequest` (`requestId`, `status: "PENDING"`, `expiresAt`, `approvers`); `eid.seal.getCertificateRequest(orgEtsi, requestId)` — `GET /seal/certificate/{orgEtsi}/requests/{requestId}` (`PENDING` | `APPROVED` | `ISSUED` + `certificate` | `REJECTED` | `EXPIRED` | `FAILED` + `failure`); `eid.seal.waitForCertificate(orgEtsi, requestId, { timeoutMs = 15 мин, intervalMs = 3 с, signal })` — ISSUED болтол асууж `SealCertificate` буцаана, 429/503 Retry-After-ийг дагана. Typed алдаа: `SealApproverUnavailableError` (409 `SEAL_APPROVER_UNAVAILABLE`), `SealRequestNotFoundError` (404 `SEAL_REQUEST_NOT_FOUND`), `SealCertificateRequestError` (`outcome`: REJECTED / EXPIRED / FAILED / TIMEOUT). `getCertificate`-ийн тайлбар: одоогийн олгогдсон гэрчилгээг буцаана, шинээр олгохгүй.
- **Яагаад:** CA !483 (`6ae854ab`, 2026-11-09) тамганы гэрчилгээний олголтыг байгууллагын ADMIN-ий PIN2 батлалттай болгосон — `POST /seal/certificate/{orgEtsi}` нь 200 + cert-ийн оронд 202 + хүсэлт буцаана (ORG_ONBOARDING §4.3).
- **Хаана:** `src/seal.ts`, `src/errors.ts`, `src/http.ts`, `src/contract.ts` (`sealCertificateRequest`; төлөвийн зам discovery-д хараахан алга тул `RP_ROUTES_UNDISCOVERED`), `src/index.ts`; тест `test/seal.test.ts` (бичлэгт хариу: бүх төгсгөлийн төлөв, 409/404/403/429, Retry-After, timeout, abort); README §3i.
- **Шалгасан:** GitHub Actions CI (`npm run lint`, `npm test`); локалд ажиллуулаагүй.

## 0.42.0 — 2026-11-09

### Added — байгууллагын цахим тамга (e-Seal): `eid.seal` ба `sealPdf`

- **Юу:** `SealApi` (`EidClient.seal`): `getCertificate(orgEtsi)` — `GET /seal/certificate/{orgEtsi}`; `seal(orgEtsi, digest, hashAlgorithm = "SHA-256")` — `POST /seal/{orgEtsi}` (`{digest, hashType}`), хариуны ECDSA гарын үсгийг хариуны гэрчилгээгээр digest дээр шалгаж, гэрчилгээ e-Seal профайл (`isSealCertificate`: KeyUsage = зөвхөн nonRepudiation, EKU-гүй) эсэхийг тулгана. `/pades`: `sealPdf(sealer, orgEtsi, pdf, opts)` — тамганы cert → `prepare` (verify хуудасгүй, үл харагдах) → DTBS-ийг SHA-256-аар тамгалуулна → `complete` (RFC 3161 timestamp ЗААВАЛ, OCSP/CRL, DSS) → PAdES-BASELINE-LT; тамгалах хооронд cert солигдвол `SIGNER_INVALID`. `PadesSealer`, `PadesSealOptions`, `SEAL_REQUEST_FIELDS`. `maskPath` нь `/seal/…` замын байгууллагын таних тэмдгийг нууна.
- **Яагаад:** RP тамгын RP-API-г түүхий HTTP-ээр дуудаж CMS/PAdES-ээ өөрөө угсардаг байсан, TSA заавал биш байсан (E-SEAL судалгааны G10). Иргэний PDF урсгалтай ижил fail-closed.
- **Хаана:** `src/seal.ts`, `src/pades.ts`, `src/client.ts`, `src/contract.ts`, `src/errors.ts`, `src/index.ts`; тест `test/seal.test.ts` + `test/fixtures/pades/seal/` (Go reference v0.24.0 `pades.SealPDF`-ийн бичлэг — гаралт Go-тэй байт-ижил); README §3i.
- **Шалгасан:** CI (`npm run lint`, `npm test`, golden, bundle size).
- **Үлдсэн:** тамганы гэрчилгээ олгох (`POST /seal/certificate/{orgEtsi}`) — CA-д байгууллагын баталгаажуулалттай (PIN2) олголтын урсгал нэвтэрмэгц.

## 0.41.0 — 2026-11-09

### Docs — 0.40.3 тэмдэглэлийн засвар

- **Юу:** 0.40.3-ын «Яагаад» хэсэг session-ий хариу токены AUTH-ийг `QUALIFIED` гэж зарладаг гэсэн нь буруу тайлбар байсан. Бодит өөрчлөлт: `certificateLevelOf(cert, "ACSP_V2")` токены AUTH гэрчилгээг (EC, `keyEncipherment`-гүй) EKU clientAuth + emailProtection ба үндэсний policy OID `2.16.496.1.101.1.2.8`-ээр таньж `ADVANCED`-ийн оронд `QUALIFIED` буцаана.
- **Хаана:** `CHANGELOG.md` 0.40.3 хэсэг (энэ фрагмент дараагийн release-д орно); код өөрчлөгдөөгүй, шинэ npm хувилбар гаргахгүй.
- **Шалгасан:** `src/validator.ts`, `test/chain.test.ts`-тэй тулгасан.
### Feat — certificate-choice device-link: linked signing буцах URL

- **Юу:** `CertChoiceOptions.callbackUrl` — `certificateChoiceDeviceLink()` нь `initialCallbackUrl` илгээнэ (trim, хоосон бол илгээхгүй), түүхий утгыг `DeviceLinkSession.initialCallbackUrl`-д хадгалж `deviceLinkInput` cert session-д дамжуулна → Web2App/App2App холбоос угсарна (QR authCode өөрчлөгдөхгүй). Шинэ `sessionSecretDigest(sessionSecret)` ба `verifySessionSecretDigest(digest, sessionSecret)` (timing-safe, буруу оролтод `false`). `certificateChoiceByEtsi` callback илгээхгүй.
- **Яагаад:** Smart-ID v3 linked signing — утсан дээр нэг session-оор cert-choice → linked SIGN → callback урсгал. CA (`POST /signature/certificate-choice/device-link/anonymous`) `initialCallbackUrl`-ийг RP-ийн callback_hosts жагсаалтаар шалгана; жагсаалтад байхгүй бол QR-only.
- **Хаана:** `src/sign.ts`, `src/devicelinkv3.ts`, `src/types.ts`, `src/crypto.ts`, `src/index.ts`, `README.md` (§3.1), `test/sign-gaps.test.ts`.
- **Шалгасан:** GitHub Actions CI (локалд ажиллуулаагүй); `sessionSecretDigest` тест вектор.

## 0.40.3 — 2026-11-06

### Fixed — USB токены AUTH гэрчилгээ QUALIFIED (CA !472-тэй нийцэл)

- **Юу:** `certificateLevelOf(cert, "ACSP_V2")` qcStatements-гүй нэвтрэлтийн гэрчилгээнд KeyUsage `keyEncipherment`
  (утасны P-CITIZEN-AUTH)-аас гадна **EKU clientAuth + emailProtection ба certificatePolicies-д үндэсний OID
  `2.16.496.1.101.1.2.8`** (токены P-CITIZEN-AUTH-TOKEN — EC тул KE үгүй) байвал `QUALIFIED` буцаана; өмнө нь `ADVANCED`.
  Бусад (policy-гүй, emailProtection-гүй) нэвтрэлтийн гэрчилгээ `ADVANCED` хэвээр; гарын үсгийн дүрэм (qcStatements)
  өөрчлөгдөөгүй.
- **Яагаад:** CA !472 (2026-11-06) токены AUTH/SIGN мөрийг `QUALIFIED` болгосон тул session-ий хариу токены AUTH-д
  `certificateLevel: QUALIFIED` зарлана — хуучин дүрмээр `validateAuth` «гэрчилгээнээс (ADVANCED) өндөр» гэж татгалздаг
  байв. Өмнө олгосон токены AUTH гэрчилгээ ижил агуулгатай; CA тэдгээрийг `ADVANCED` гэж зарласаар байгаа бөгөөд хариуны
  бага түвшин хүчинтэй тул RP-д `ADVANCED` хэвээр.
- **Хаана:** `src/validator.ts` (`certificateLevelOf`, `isCitizenAuthToken`, `certPolicyIds`), README §Validator 3; тест
  `test/chain.test.ts` («certificateLevel — гэрчилгээнээс» — токены AUTH fixture: KU DS, EKU clientAuth+emailProtection,
  үндэсний policy, EC P-256 → QUALIFIED; policy-гүй / emailProtection-гүй → ADVANCED). Go SDK v0.22.2-той ижил дүрэм.
- **Шалгасан:** GitHub CI (`npm run lint`, `npm test`).

## 0.40.2 — 2026-11-04

### Security — `/pades`, `/validate`: ObjStm-ийн zip bomb / гүний хамгаалалтыг тойрох замууд хаагдав

- **Юу:** `src/pades/pdf/nesting.ts` (`checkStructure`; `prepare`, `suggestPlacement`, `complete`, `validatePdf` дууддаг) —
  санах ойн DoS: уншигч (`pdf/reader.ts`) ObjStm-ийг хязгааргүй задалдаг тул RP-ийн процесс / хөтчийн tab OOM эсвэл
  `RangeError: Maximum call stack size exceeded` болох боломжтой. Go SDK v0.21.1 / CA !466-тай ижил алдаа.
  1. `checkStructure` шифрлэлтийг файлын БҮХ түүхий байтаас regex-ээр (`ENCRYPT_REF`, `/Encrypt <<` / `/Encrypt N G R`)
     тодорхойлж, таарвал ObjStm-ийн бүх шалгалтыг (32 MiB zip bomb, `/DecodeParms`, лавлагаатай толгой, гүн) алгасдаг
     байв — `% /Encrypt <<` тайлбар, мөр эсвэл stream өгөгдөл хангалттай (~33 KB → 33 MiB+).
  2. Scanner ба уншигч `/Filter`-ийг өөрөөр уншдаг байв: `[/FlateDecode /FlateDecode]` (уншигч гинжлэн задална),
     давхар түлхүүр `/Filter /FlateDecode /Filter null` эсвэл `[]` (уншигч сүүлийнхийг түүхийгээр уншина), массив
     доторх лавлагаа `/Filter [6 0 R]` (уншигч resolve хийж задална).
  3. (TS-д л, review олсон) Уншигч ObjStm-ийг `/Length` хүртэл задалж таслагдсан хэсгийг авдаг бол шалгалт файлын үлдсэн
     хэсгийг задалж `/Length`-ийн араах буруу deflate block-д алдаа өгөөд ObjStm-ийг алгасдаг байв; бүхэл биш offset-ийг
     (`3 x`) уншигч 0 гэж уншдаг бол шалгалт алгасдаг байв.
- **Засвар:** (1) алгасалтыг бүрэн хасав — ObjStm-ийг шифрлэлтээс үл хамааран шалгана; жинхэнэ шифрлэгдсэн баримтын
  ciphertext zlib болж задрахгүй тул хуурамч татгалзалт үүсэхгүй (`PDF_ENCRYPTED` хэвээр). (2) `/Filter`-ийг уншигч шиг
  (давхар түлхүүрийн сүүлийнх, null / `[]` = түүхий) уншиж, 2+ шүүлтүүр / массив доторх лавлагааг `PDF_INVALID` болгоно.
  `encrypted()` (`precheck.ts`) trailer-ийн түлхүүрээр (`keys()`, resolve хийхгүй — Go v0.21.1-тэй ижил): `/Encrypt null`
  эсвэл унжсан лавлагаатай баримт одоо `PDF_ENCRYPTED` (өмнө нь цааш үргэлжилдэг байв). TS уншигч шифр тайлдаггүй тул Go-ийн
  AES-128 `encrypted()` алдаа (тайлсан ObjStm) энд байгаагүй. (3) шалгалт deflate-ийн дундах алдаанд тайлсан хэсгийг шалгана (`zlibInflatePrefix`, Go `io.ReadAll`-тэй ижил), бүхэл биш
  offset-ийг уншигч шиг 0 гэж үзнэ. API, golden гаралт өөрчлөгдөөгүй.
- **Хаана:** `src/pades/pdf/nesting.ts`, `src/pades/pdf/inflate.ts`, `src/pades/precheck.ts`; тест `test/pades-objstm-encrypt.test.ts` (Go
  `objstm_encrypt_test.go` / `encrypt_test.go`-ийн оролтууд), `test/validate-fuzz.test.ts` seed; fixture
  `test/fixtures/pades/encrypted-objstm/` (Go `pades/testdata/encrypted-objstm/`-тэй байт-ижил: qpdf 12.4.2 AES-256,
  AES-128, RC4-128, шахаагүй RC4 ObjStm).
- **Шалгасан:** CI (`npm run lint`, `golden:check`, `npm test`, Node 18/20/22 compat, e2e); бие даасан review (opus) — blocking алга; TS-ийн хоёр нэмэлт зөрөөг (3) засав.

## 0.40.1 — 2026-11-02

### Fixed — `<eid-login-button>`: dark горимд «Дахин оролдох» (disabled) ба outline хүрээний контраст (WCAG AA)

- **Юу:** dark-д `.btn:disabled` (Retry-After countdown-ийн үед идэвхгүй «Дахин оролдох») `opacity: 0.6`-аар бүдгэрч
  текст 1.49:1, товч/цонх 2.76:1 болж байв → одоо `opacity: 1`, `bg-muted` дэвсгэр, `fg-subtle` текст (6.47:1), `border-strong`
  хүрээ. Dark `--eid-border-strong` `hsl(215 25% 27%)` (#344256) → `hsl(215 20% 45%)` (#5c6f8a): outline товч, input хүрээ
  цонхны дэвсгэрээс 1.93:1 → 3.83:1 (≥3:1). Идэвхтэй «Дахин оролдох» (accent) өмнөөс AA: текст/дэвсгэр 5.79:1, hover 4.61:1.
  Бусад бүх dark текст ≥4.5:1 (fg 18.78, fg-muted 13.26, fg-subtle 7.65, danger 7.16, warning 10.62, алхмын тоо 9.38).
  Light өөрчлөгдөөгүй; `--eid-border-strong(-dark)` override өмнөх шигээ ажиллана.
- **Яагаад:** dark горимд «Дахин оролдох» товч дэвсгэрээсээ бүдэг харагдаж байсан.
- **Хаана:** `src/button.ts` (`EID_COLOR_TOKENS`, `DARK_CSS`), `test/button.test.ts`, README (токен хүснэгт).
- **Шалгасан:** `npm run lint`, `npm test`; контрастыг WCAG 2.x харьцаагаар тооцсон.

## 0.40.0 — 2026-11-02

### Changed — `<eid-login-button>`: цонхны толгой ба товчинд «e-ID» wordmark (emblem-ийн оронд); «e-ID Mongolia»

- **Юу:** QR цонхны толгой («e-ID-ээр нэвтрэх») ба товчны лого (`icon="eid"`, анхдагч) 0.38.0-ийн дугуй emblem-ийн
  оронд одоогийн «e-ID» wordmark — eidmongolia.mn (`landing/brand/eid-wordmark-*.svg`) ба eID админ консолын
  `eid-wordmark.tsx`-тэй ижил path, нэг өнгө `fill: currentColor` (товч / гарчгийн текстийн өнгө → light / dark-ийг
  дагана). Лого «e-ID» гэж бичигддэг тул анхдагч текстэй үед «e-ID»-г давтахгүй: [e-ID] нэвтрэх / "Log in with [e-ID]"
  (7 хэлэнд `withLogo`), бүтэн нэр `aria-label`-д (товч ба гарчиг). Өндөр: товч 16px, зөвхөн-лого 12px, толгой 20px.
  QR алхам ба `qrAlt` 7 хэлэнд «eID Mongolia» → «e-ID Mongolia». `icon="none"`, `variant="icon"`, `label`,
  `aria-label`, `part=icon/label` өмнөх шигээ; `--eid-logo` deprecated хэвээр (үл хэрэгжинэ). Public API өөрчлөгдөөгүй.
- **Яагаад:** эзэмшигчийн шийдвэр (2026-11-02) — нэвтрэх цонх хуучин emblem харуулж байв; брэнд нь «e-ID» wordmark ба
  «e-ID Mongolia».
- **Хаана:** `src/logo.ts`, `src/button.ts`, `test/button.test.ts`, README.
- **Шалгасан:** `npm run lint`, `npm test`; Chromium-д цонх light / dark screenshot (wordmark текстийн өнгөөр, console алдаагүй).
- **Үлдсэн:** PAdES-ийн бичвэр («eID Mongolia-аар зурсан», TSA нэр) golden вектортай тул хөндөөгүй.

## 0.39.0 — 2026-10-27

### Changed — `<eid-login-button>`: нэвтрэх цонх top layer-д (`<dialog>` + `showModal()`)

- **Юу:** цонх нь shadow root доторх нативи `<dialog part="dialog">`, `showModal()`-оор нээгдэнэ; dim давхарга `::backdrop`
  (өнгө хэвээр `hsl(222 47% 11% / 0.5)`). Хэмжээ, padding, радиус, төвлөрөл, `max-height` + scroll, ≤639px padding, `dir`/`lang`,
  theme хувьсагч хэвээр. Esc (`cancel` event) өмнөх хаалтын замаар (poll, status хүсэлт зогсоно), backdrop дарахад хаагдана,
  элемент устахад хаагдана. `showModal` байхгүй хөтөчид өмнөх `div` fixed overlay (`part="backdrop"` + `part="dialog"`).
- **Яагаад:** RP хуудасны өвөг элементэд `transform`/`filter`/`backdrop-filter`/`contain`/`will-change` байвал `position: fixed`
  тэр элементийн дотор хавчигдаж цонх 56px header-д clip-логддог байв (eidmongolia.mn). Top layer нь өвөг containing block,
  z-index, overflow-д автахгүй.
- **Public API:** `::part(dialog)` хэвээр. `::part(backdrop)` одоо зөвхөн fallback замд байна (`<dialog>` горимд тусдаа элемент
  үгүй; `::part(dialog)::backdrop` хөтчүүдэд найдвартай дэмжигдэхгүй). CSS хувьсагч өөрчлөгдөөгүй.
- **Хаана:** `src/button.ts`, `test/button.test.ts`, `scripts/button-e2e.mjs`, `.github/workflows/ci.yml`, README.
- **Шалгасан:** `npm run lint`, `npm test` (jsdom: showModal нээлт, cancel → хаалт/poll зогсоно, устгал, fallback);
  `scripts/button-e2e.mjs` Chromium-д (backdrop-filter + transform + contain: paint header дотор dialog төвд, 416px өргөн, Esc).

## 0.38.1 — 2026-10-27

### Changed — `<eid-login-button>`: хэрэглэгчид харагдах «eID» → «e-ID»

- **Юу:** товч ба цонхны гарчиг (`button`, `title` — анхдагч `aria-label`/харагдах нэр), холболтын алдаа (`unavailable`)
  7 хэлэнд «e-ID»: «e-ID-ээр нэвтрэх», "Log in with e-ID", «Войти через e-ID», «使用 e-ID 登录», «Se connecter avec
  e-ID», «Iniciar sesión con e-ID», «تسجيل الدخول عبر e-ID». Аппын нэр «eID Mongolia» (утсан дээрх аппын нэр —
  iOS `CFBundleDisplayName`) QR алхам / `qrAlt`-д хэвээр. Код, идентификатор, API, PAdES-ийн бичвэр (golden) хөндөөгүй.
- **Яагаад:** 2026-10-26-нд eidmongolia.mn брэндийн нэрийг «e-ID» болгосон (портал !219); товч «eID» гэж хэвээр байв.
- **Хаана:** `src/button.ts`, `test/button.test.ts`, README.
- **Шалгасан:** `npm run lint`, `npm test`.

## 0.38.0 — 2026-10-27

### Changed — `<eid-login-button>`: «e-ID» wordmark → eID emblem

- **Юу:** товч ба QR цонхны толгойн лого нь шинэ eID emblem (дөрвөлжин; developer-eidmongolia-mn
  `site/brand/eid-mark.svg` / `eid-mark-dark.svg`) — inline SVG, гадны файл/сүлжээ/inline style үгүй. Light theme-д
  light хувилбар (зүүн тал #0A1631, цагираг цагаан), dark-д dark хувилбар (зүүн тал цагаан, цагираг #0A1631) — theme-ийн
  сонголтыг (auto/light/dark) өмнөх шигээ дагана. Хэмжээ: товчинд 20px, `variant="icon"` (44×44)-д 24px, цонхны толгойд
  24px. Emblem-д үсэг алга тул текст үргэлж бүтэн харагдана («eID-ээр нэвтрэх» / "Log in with eID"; өмнө нь
  «[лого] нэвтрэх»); иймд анхдагч тексттэй товчинд `aria-label` тавихаа больсон (харагдах текст = нэр), зөвхөн-лого үед
  хэвээр. `part="icon"`, `icon="eid|none"`, `variant` API өөрчлөгдөөгүй.
- **Deprecated:** `--eid-logo` / `--eid-logo-dark` — emblem-ийн өнгө брэндээр тогтмол; утга өгсөн ч алдаа үгүй,
  үл хэрэгжинэ (дараагийн major-т README-ээс хасна).
- **Яагаад:** 2026-10-26-нд eidmongolia.mn ба developer.eidmongolia.mn брэндийг emblem болгосон; портал
  `::part(icon)` дээр PNG дэвсгэрээр нөхөж байсан ч QR цонхны толгойд хуучин wordmark үлдсэн.
- **Хаана:** `src/logo.ts` (emblem shape), `src/button.ts` (`logo()`, `.logo` CSS, DARK_CSS, i18n `withLogo` хасагдсан),
  `test/button.test.ts`, README (`icon`, `--eid-logo` мөр).
- **Шалгасан:** `npm run lint`, `npm test`, `golden:check`, `scripts/test-compat.mjs`; Playwright (chromium) дээр товч
  (default / icon / en) ба цонхны толгой light + dark дэлгэцийн зураг.

## 0.37.0 — 2026-10-26

### Changed (BREAKING) — «Миний QR»: иргэний PIN2 гарын үсэгтэй «Миний мэдээлэл» (CA гэрээ myqr-2026-10-26)

- **Юу:** `eid.qr` бүрэн солигдсон (хуучин API хэрэглэгчгүй байсан тул нийцлийн давхарга үгүй). `qr.start({ qr, nonce?,
  relyingPartyName? })` → `POST /authentication/qr` `{qr, relyingPartyUUID, relyingPartyName, nonce}` → `{ sessionId, nonce }`
  (nonce өгөөгүй бол base64url(16 байт); VC алга). `qr.result` / `qr.check` (`{ complete: false } | { complete: true, result }`)
  presentation-ийг `verifyQrPresentation(jws, expect, trust)`-аар шалгана: иргэний PS256 JWS (`typ` `eidmn-myqr+jwt`, `x5c`
  [SIGN гэрчилгээ, олгогч CA]) — гинж (`TrustConfig`, анхдагч National Root + 04 issuer allowlist), QUALIFIED + contentCommitment,
  цуцлалт (`trust.revocation`, алга бол SDK-ийн OCSP, hard-fail), гарын үсэг, claim, өгөгдлийн хязгаар (гэрээний §6.1, 13
  алхам). Үр дүн `QrPresentation`: `data` (апп дээр хадгалсан түлхүүр/утга verbatim), `source`, `photo` (JPEG), `signer`
  (гэрчилгээнээс ETSI, нэр), `signedAt`, `sha256` (= CA аудитын `qrsha`). Алдаа `QrError` (`QR_JWS_MALFORMED` …
  `QR_DATA_INVALID`, `QR_PRESENTATION_GONE` — `GET /session` 410, `QR_PENDING`); CA-ийн код `ApiError.code`-оор дамжина.
  `parseQr` → `{ token, qr }`, зөвхөн `EIDMN-QR1:<token>`. Хасагдсан: аттрибутын каталог (`QR_ATTRIBUTES`), CA-ийн ES256 /
  JWKS шалгалт (`QrConfig.jwksUrl` г.м.), `SessionPresentation.claims`. RP-д зөвхөн `QR_PRESENT` эрх.
- **Яагаад:** эзэмшигчийн шийдвэр (2026-10-26) — RP иргэний «Миний мэдээлэл»-ийг иргэний өөрийн QUALIFIED гарын үсэгтэйгээр
  авна; CA өгөгдөл хадгалахгүй, хувилбар (v1/v2) салгахгүй.
- **Хаана:** `src/myqr.ts` (дахин бичсэн), `src/validator.ts` (`verifyQrSigner` @internal; цагийг дамжуулдаг болсон),
  `src/client.ts`, `src/session.ts`, `src/types.ts`, `test/myqr.test.ts`, README §3h.
- **Шалгасан:** `npm run lint`, `npm test` (300; openssl тест PKI-аар гэрээний §7-ийн 39 verify кейс + нэмэлт, mock RP-API:
  start body/nonce 22 тэмдэгт, 400/403/404/409 код, USER_REFUSED, RUNNING/QR_PENDING, 410 → QR_PRESENTATION_GONE),
  `scripts/test-compat.mjs`, `golden:check`. CA-ийн `myqr_vectors.json` (902e0b4e) `test/fixtures`-д,
  SHA-256 `MYQR_VECTORS_SHA256`-д бэхлэгдсэн — бүх кейс давсан.

## 0.36.0 — 2026-10-24

### Added
- `<eid-login-button>` / `mountEidLoginButton`: `lang` нь eID аппын 7 хэлийг дэмжинэ — `mn`, `en`, `ru`, `zh`, `fr`, `es`,
  `ar` (өмнө нь зөвхөн mn/en, бусад нь mn). Цонхны бүх мөр (QR алхам, регистрийн дугаарын алхам, алдаа, товч) орчуулагдсан,
  нэр томьёо нь аппын (eid-mongolia-mobile `Strings*`) орчуулгыг дагана. `ar` → товч ба цонх `dir="rtl"` (регистрийн
  дугаарын оролт `ltr`); бусад хэлэнд `dir="ltr"`. `zh-CN`, `en_GB` г.м. үндсэн хэлээр; үл мэдэгдэх утга → `mn`.
  Start хүсэлт / Web2App URL-д хэвийн болгосон хэл (`lang=ru` г.м.) очно — backend (`createEidLogin`, Go `eidlogin`)
  өмнөх шигээ `en` → `eng`, бусад → `mon`. Шинэ export: `EID_LOGIN_LANGS`, `resolveEidLang`.
- Товчны CSS (shadow `<style>`) өөрчлөгдөөгүй; mn/en текст өөрчлөгдөөгүй.
- PAdES-ийн `lang` (харагдах тамга / баталгаажуулах хуудас) mn/en хэвээр — golden вектор, фонтын дэд олонлогт хамаарна.
- Шалгасан: `npm run lint`, `npm test` (7 хэл, rtl, хэл хэвийн болголт, start/Web2App-ийн lang).

## 0.35.0 — 2026-10-24

### Removed (BREAKING) — гарын үсгийн зураг / байгууллагын тамганы зураг

- **Юу:** 0.31.0–0.32.0-д нэмэгдсэн зургийн функц бүрэн хасагдав: `/pades`-ийн `appearance.signatureImage` /
  `stampImage`, `PdfImage`, `Completed.images` (бүртгэлийн `images`, 409 `IMAGE_MISMATCH` код), alpha/zlib FDICT
  шалгалт, зурагтай байрлал (220×110 / 240×147.5); RP-API-ийн `person.signatureImage()`, `Representation.stampImage` /
  `stampImageSet`. Харагдах тамга өмнөх QR тамга руу буцна — `prepare` / `complete`-ийн гаралт 0.30.1-тэй байт-ижил.
  Эдгээр талбар/функц ашиглаж буй код TypeScript-ээр compile хийгдэхгүй — устгана уу. «Миний QR» (`qr.*`) хэвээр.
- **Яагаад:** зургийн функцийг бүх системээс (CA, портал, апп, SDK) бүрэн хасах шийдвэр (2026-10-24).
- **Хаана:** #61, #63-ийг revert; golden v10 → `pades-golden-v9` (зурагтай 5 кейс хасагдсан).
- **Шалгасан:** `src/pades*`, `test/fixtures/pades` нь 0.30.1 (golden v9)-тэй `git diff` хоосон; `npm run golden:check`
  (Go reference v9 commit-тэй байт-ижил), `npm test`, lint.

## 0.34.0 — 2026-10-23

### Added — «Миний QR»: нэг удаагийн шалгалт `check`; `result`-ийн хүлээлт дуусахад `QR_PENDING`

- **Юу:** `eid.qr.check(session, { serverPollMs? })` → `{ state: "RUNNING" } | { state: "COMPLETE", presentation }` — нэг `GET /session/{id}` (анхдагч 1 с), COMPLETE+OK бол JWS/JWKS-ээр шалгасан presentation;
  татгалзсан / CA-ийн TIMEOUT бол SessionFailed. **Зан төлөвийн өөрчлөлт:** `result`-ийн өөрийн хүлээх хугацаа дуусахад
  (CA-ийн session идэвхтэй хэвээр) өмнө нь SessionFailed `TIMEOUT` байсан бол одоо `QrError` `QR_PENDING` — CA-ийн жинхэнэ `TIMEOUT`-оос
  ялгагдана.
- **Яагаад:** demo-ийн кассын хуудас polling хийхэд «иргэн хараахан зөвшөөрөөгүй» ба CA-ийн TIMEOUT ялгагдахгүй байсан
  (demo `session.poll` + `qr.verify`-ээр тойрсон) — SDK gap.
- **Хаана:** QR модуль, тест, README. Release 0.34.0.
- **Шалгасан:** stub CA: RUNNING → `check` RUNNING; COMPLETE → presentation; endResult TIMEOUT → SessionFailed (`result`, `check`);
  RUNNING + хүлээлт дууссан → `QR_PENDING`. Бүх тест, lint/format.

## 0.33.0 — 2026-10-23

### Added — «Миний QR» (биечлэн шалгах): `eid.qr.parse / start / result`

- **Юу:** `parseQr` (`EIDMN-QR1:<token>` эсвэл токен), `eid.qr.start` → `POST /authentication/qr` (`qr`, `attributes`,
  ACSP_V2 rpChallenge 32 байт, `nonce`?) → `QrSession{sessionId, vc, nonce, attributes, expiresAt?}` (JSON-оор хадгална),
  `eid.qr.result` → long-poll + CA-ийн presentation JWS (ES256) шалгалт: JWKS (`qr.jwksUrl`, анхдагч
  `https://ca.eidmongolia.mn/.well-known/eid-jwks.json`, 1 ц кэш, танихгүй kid → ≥30 с-ийн зайтай дахин татна, RP secret
  илгээхгүй), iss / aud (RP UUID) / sid / nonce / iat (+60 с, −10 мин) / exp, attrs ∪ unavailable = хүссэн яг, аттрибут
  бүрийн төрөл → `QrPresentation{sub, attrs (typed), unavailable}`. `verifyQrPresentation` (сүлжээгүй), `eid.qr.verify`.
  Алдаа: `QrError` (`QR_FORMAT_INVALID`, `QR_ATTRIBUTES_INVALID`, `QR_PRESENTATION_INVALID`, `QR_JWKS_UNAVAILABLE`),
  404 → `QrTokenInvalidError` (`ApiError`, `code === "QR_TOKEN_INVALID"`), татгалзал `SessionFailedError`.
  `SessionResult.presentation`. `RP_ROUTES.authQr` (live discovery-д бий, CA !419).
- **Яагаад:** CA гэрээ «Миний QR» v1 (2026-10-23) — RP SDK тал.
- **Хаана:** `src/myqr.ts`, `src/client.ts`, `src/session.ts`, `src/types.ts`, `src/errors.ts`, `src/http.ts`,
  `src/contract.ts`, `src/index.ts`, `test/myqr.test.ts`, `test/fixtures/qr_vectors.json` (Go / .NET-д ижил), README §3h.
- **Шалгасан:** `npm test` (296 pass), `npm run lint`; vector 11 parse + 30 verify Go/TS/.NET гурвуулаа давсан; stub CA:
  body, nonce=rpChallenge, JWKS кэш + kid rotation, 404, USER_REFUSED, aud/attr/nonce зөрөх, TIMEOUT, JWKS алга/http.

## 0.32.0 — 2026-10-23

### Added — `person.signatureImage()`, `Representation.stampImage` (RP-API зураг)

- **Юу:** `eid.person.signatureImage(personEtsi)` → `GET /person/etsi/{personEtsi}/signature-image` →
  `EidImage { png, sha256, width, height, updatedAt?, pdfImage? }`; 404 → `null`, 403 → `ForbiddenError`.
  `Representation.stampImageSet?`, `Representation.stampImage?: EidImage` (SIGN эрхтэй RP-д). `PdfImage` төрөл
  `types.ts`-д шилжиж үндсэн экспортоос ч гарна (`/pades`-ийн `PdfImage` ижил төрөл) — `pdfImage`-ийг
  `appearance.signatureImage` / `stampImage`-д хэвээр өгнө. `RP_ROUTES.personSignatureImage` (contract).
- **Яагаад:** demo/портал зургийг SDK-гүйгээр гараар татаж байсан (SDK gap); Go v0.17.0-тэй ижил.
- **Хаана:** `src/person.ts`, `src/types.ts`, `src/contract.ts`, `src/pades.ts`, `src/index.ts`,
  `test/portal-gaps.test.ts`, README.
- **Шалгасан:** `npm test` (289/289; stub 200/404/403/500, representations stampImage), `npm run lint`,
  `test:contract` (live discovery-д зам бий), `golden:check`, `size:pades` (gzip 138.2 KB).

## 0.31.0 — 2026-10-23

### Added — pades: signature / organization-stamp images in the visible stamp (APPEARANCE_SPEC §6, golden v10)

- **Юу:** `PadesAppearance.signatureImage`, `stampImage` (`PdfImage { width, height, color, alpha (base64 zlib), sha256 }` —
  CA-ийн «PDF зураг»; zlib-ийг SDK байтаар нь /SMask болгон бичнэ, runtime шахалт үгүй). Зураг widget-ийн `/AP /N` form
  дотор (A2: гарын үсэг дээд зурваст голлуулсан; B1: гарын үсэг зүүн тийш, тамга баруун дээд буланд хайрцгаас дээш гарна).
  `width = height = 0` → анхдагч хэмжээ 220×64 / 220×110 / 240×147.5 (`prepare` ба `suggestPlacement`;
  `DEFAULT_STAMP_SIZE`, `DEFAULT_SIGNATURE_STAMP_SIZE`, `DEFAULT_ORG_STAMP_SIZE`). `stampImage` зөвхөн `claimedRole`-той.
  Оролтын шалгалт Go-той ижил `REQUEST_INVALID` (хэмжээ, өнгө, alpha ≤ 300 KiB, хатуу zlib — Adler-32, ард байтгүй, яг
  w·h байт; sha256 жижиг hex). `validatePdf` зургийн объектуудыг PDF-ээс уншсан өнгө/хэмжээ/alpha-аар дахин үүсгэж
  байт-түвшинд тулгана. `complete().images` → `registrationFromCompleted` → `POST /pdf/signatures` `images: [{kind, sha256}]`.
- **Яагаад:** Go SDK v0.16.0 (#44)-ийн порт — бүх SDK байт-ижил гаралт.
- **Хаана:** `src/pades/page/appearance.ts`, `src/pades/pdf/signature.ts`, `src/pades/pdf/inflate.ts`
  (`zlibInflateStrict(…, exact)`), `src/pades/validate/appearance.ts`, `src/pades/state.ts`, `src/pades.ts`, `src/sign.ts`,
  `src/contract.ts` (`images`), `scripts/sync-pades-golden.mjs` → Go v0.16.0 `81402d6` (`pades-golden-v10`),
  `test/fixtures/pades/golden/`, README.
- **Шалгасан:** `npm test` — golden v10-ийн 7 `img-*` кейс (5 гаралт + 2 `REQUEST_INVALID`) Go-той байт-ижил, v9-ийн бүх
  кейс хэвээр; `validatePdf` 5 `img-*` гаралт дээр Go `ValidatePDF`-тэй ижил тайлан; оролтын 14 алдааны тохиолдол;
  `npm run lint`, `golden:check`, `size:pades` (gzip 138.1 KB ≤ 300).
- **`IMAGE_MISMATCH`** (409) `PdfRegisterErrorCode` / `PDF_REGISTER_ERROR_CODES`-д — CA `images`-ийг одоогийн хадгалсан
  зурагтай тулгана (CA прод f604ed2b; discovery `registerErrorCodes`).
- **alpha FDICT** — FLG-ийн FDICT бит тавигдсан alpha (DICTID = 1 ч) `REQUEST_INVALID` (Go v0.16.0-тэй ижил; тест
  `alpha FDICT 1`).
- **Үлдсэн:** Adobe гар шалгалт.

## 0.30.1 — 2026-10-21

### Security — pades/validate: PDF lexer-ийн хаагдаагүй массив/мөр дээрх ахихгүй давталт

- **Юу:** `src/pades/pdf/reader.ts` (digitorus lex.go-ийн порт): массив дотор `endobj`, ObjStm-ийн төгсгөлд хаагдаагүй hex
  ба literal мөр → `PdfError` (`prepare`/`validatePdf`-д `PDF_INVALID`). ObjStm-ийн толгой `/N`-ээс богино бол мөр
  дууссан даруй зогсоно. Өмнө нь hex мөр мөнхийн давталтад орж, бусад нь санах ой дүүртэл (секунд) ажилладаг байв.
- **Яагаад:** хортой PDF нь хөтөч / Node процессыг гацааж болох байв (Go: `craftzbay/pdf v0.1.3-eid.1`).
- **Хаана:** `src/pades/pdf/reader.ts`; тест `test/pades-lexer-loop.test.ts` (worker thread + 750 мс хязгаар).
- **Шалгасан:** шинэ тест засваргүй кодонд hex кейс гацаж унасан (бусад 0.9–3 с), засвартай бүгд ~20 мс `PDF_INVALID`;
  `npm run lint`, `npm test` (288, fail 0), `npm run golden:check` (162 файл Go-той ижил).

## 0.30.0 — 2026-10-21

### Tests — pades golden v8 (verify page chain with non-zero object generations)

- **Юу:** golden-ийг Go #40 (`21f8434`, `pades-golden-v8`) руу бэхэлсэн: `input/verify-gen1.pdf` (verify хуудас `6 1 obj`,
  docId Link `7 1 obj`, URI action `8 2 obj`) ба кейс `verify-gen1`, `page0-verify-gen1`, `page-explicit-verify-gen1`.
- **Яагаад:** PLACEMENT_SPEC §1a «Object generations» — docId-ийг xref-ийн бодит generation-оор уншина (Swift port 0 гэж
  таамагладаг байсныг CA репод зассан). TS аль хэдийн зөв — кодын өөрчлөлтгүй.
- **Хаана:** `scripts/sync-pades-golden.mjs` (`GO_SDK_COMMIT`), `test/fixtures/pades/golden/`, `src/pades/assets/*.ts`
  (зөвхөн үүсгэсэн толгойн commit).
- **Шалгасан:** `npm run golden:check`; `test/pades-golden.test.ts` + `test/pades-placement.test.ts` — 36 кейс байт-ижил.
### Added — pades `prepare` `verifyPagePosition: "last" | "first"` (golden v9)

- **Юу:** `verifyPagePosition: "first"` — баталгаажуулах (QR) хуудас үндсэн `/Pages /Kids`-ийн эхэнд орж баримтын 1-р хуудас
  болно; анхдагч `"last"` өмнөхтэй байт-ижил; бусад утга `REQUEST_INVALID`. `appearance.page`, `suggestPlacement`,
  `placement.page` оролтын PDF-ийн хуудсаар (нэмэгдсэн хуудсыг тоолохгүй — SDK дотроо +1 болгож зурна).
- **Яагаад:** портал/desktop-д «Баталгаажуулалтын хуудсыг эхэнд» сонголт (Go v0.15.0, PAGE_SPEC §8a, PLACEMENT_SPEC §1b).
- **Хаана:** `src/pades.ts` (`PadesPrepareOptions.verifyPagePosition`), `src/pades/page/page.ts` (`appendVerifyPage(…, first)`),
  `test/pades-golden.test.ts` (manifest-ийн түлхүүр), `scripts/sync-pades-golden.mjs` → Go `9e76888` (`pades-golden-v9`),
  `test/fixtures/pades/golden/`, README.
- **Шалгасан:** `npm run lint`; `npm test` — golden (v9-ийн 8 `vpfirst-*` кейс багтсан) Go-той байт-ижил.

## 0.29.2 — 2026-10-21

### Changed
- `<eid-login-button>`: лого «e-ID» өөрөө зураастай тул ард нь «-ээр» гэж дахин зураас тавихаа больсон — товч
  болон цонхны гарчиг `[лого] нэвтрэх`. Уншигчийн нэр хэвээр («eID-ээр нэвтрэх», aria-label); en хэвээр
  (`Log in with [лого]`). Хаана: `src/button.ts`. Шалгасан: `npm test`, Chromium screenshot + ariaSnapshot.

## 0.29.1 — 2026-10-21

### Fixed
- `<eid-login-button>` 0.28.1-ийн регресс: лого + богино текст flex item болсон тул Chrome accessible name-д зай
  оруулж «eID -ээр нэвтрэх» гэж уншдаг байв (портал e2e `getByRole('button', {name: 'eID-ээр нэвтрэх'})` унасан).
  Одоо логотой анхдагч үед товч болон цонхны `h2`-д бүтэн `aria-label` («eID-ээр нэвтрэх» / «Log in with eID»),
  sr-only span хасагдсан. Харагдах байдал өөрчлөгдөөгүй. Хаана: `src/button.ts`. Шалгасан: `npm test`, Chromium
  Playwright `ariaSnapshot`.

## 0.29.0 — 2026-10-21

### Added — `appearance.exact` ба `suggestPlacement` (golden v7)

- **Юу:** `PadesAppearance.exact?: boolean` (анхдагч false) — тэмдэг яг `page/x/y/width/height` дээр зурагдана, хэзээ ч
  шилжихгүй (хуудаснаас гарвал `REQUEST_INVALID`); хуудсыг уншсаар байгаа тул `placement.status` = `requested` /
  `overlap` / `unscanned`, `moved` хэзээ ч биш (PLACEMENT_SPEC §6a). Шинэ `suggestPlacement(pdf, appearance)` —
  prepare-ийн байршлыг гарын үсэггүй, сүлжээгүй ажиллуулж `{ page, x, y, width, height, status, pageWidth, pageHeight,
  pageCount, pages }` буцаана (§6b). `exact` false/байхгүй бол өмнөхтэй байт-ижил. Go v0.14.0-ийн
  (`Appearance.Exact`, `SuggestPlacement`) 1:1 порт.
- **Яагаад:** портал (eidmongolia.mn) ба eid-desktop иргэнд PDF-ийг урьдчилан харуулж тэмдгийн байршлыг сонгуулна.
- **Хаана:** `src/pades.ts` (`suggestPlacement`, `PlacementSuggestion`, `PadesAppearance.exact`),
  `src/pades/page/suggest.ts` (`suggestVisible`), `src/pades/page/occupancy.ts` (`placeOnPage` — prepare ба suggest
  нэг зам), `src/pades/page/appearance.ts` (`pageList`), README; golden pin Go `247c964` (#39, `pades-golden-v7`: +5
  `exact-*` кейс, `expect.suggestion` / `suggestionError`).
- **Шалгасан:** `npm run lint`, `npm test` (golden 33 кейс байт-ижил + suggestion талбар бүрээр), `npm run golden:check`,
  `npm run test:contract`, `npm run size:pades`.

## 0.28.1 — 2026-10-21

### Changed
- `<eid-login-button>`: лого «e-ID» гэж бичигддэг тул анхдагч текст лого + «eID» гэж давхардахгүй — товч болон
  цонхны гарчиг `[лого]-ээр нэвтрэх` (en: `Log in with [лого]`). Уншигчид sr-only «eID»-ээр нэр бүтэн хэвээр
  («eID-ээр нэвтрэх»), `textContent`/`getByRole` нэр өөрчлөгдөөгүй. `label` атрибут өгсөн эсвэл `icon="none"` үед
  хуучнаараа. Хаана: `src/button.ts`. Шалгасан: `npm test` (274 pass), Chromium screenshot (mn/en товч, цонх).

## 0.28.0 — 2026-10-20

### Changed — `<eid-login-button>`: шинэ «e-ID» wordmark лого (inline SVG), `--eid-logo` токен

- **Юу:** товч болон QR цонхны толгойн хуучин 96×96 PNG лого (data URI) → шинэ «e-ID» wordmark, inline SVG (нэг path,
  гадны файл/сүлжээ үгүй). Өнгө — шинэ токен `--eid-logo` / `--eid-logo-dark` (анхдагч light `#1430FD`, dark `#fff`):
  outline товч (light цагаан / dark хар хөх дэвсгэр) хоёр theme-д тод. Хэмжээ: товчинд өндөр 16 px, `variant="icon"`-д
  12 px (44×44 дотор), цонхны толгойд 20 px. `part="icon"` хэвээр (одоо `<svg>`, өмнө нь `<img>`). API өөрчлөгдөөгүй.
- **Яагаад:** eID-ийн шинэ брэнд (developer.eidmongolia.mn лого, 2026-10-20). `dist/button.js` 61.2 → 51.2 KB.
- **Хаана:** `src/logo.ts`, `src/button.ts`, README (`icon`, токены хүснэгт), `test/button.test.ts`.
- **Шалгасан:** `npm run lint`, `npm test`, `size:pades`/`size:validate`; Playwright зураг (light/dark × default/en/icon/
  icon=none, цонхны толгой).
### Docs — CA !403 (b040b463) нийцэл

- **Юу:** токен олголт / dryRun — RP-д зөвхөн `TOKEN_ISSUE` эрх (SIGN биш); `ACCOUNT_DELETE_PENDING` эхлэл ба preview-д
  push-ээс өмнө 409 (өмнө зөвхөн үр дүнгийн шатанд) — token start/preview-ийн алдааны жагсаалтад нэмэв; `claimedRole`
  mn ба en хоёуланг CA хүлээн авна; RP нэр ≤ 120 **тэмдэгт** (байт биш, CA тэмдэгтээр таслана).
- **Яагаад:** CA !403 прод дээр (`ca.eidmongolia.mn`) — бодлого өөрчлөгдсөн. Кодын зан өөрчлөгдөөгүй (SDK-д discovery
  `registration` блокийн төрөл байхгүй тул `registration.paused` нэмэх зүйлгүй).
- **Шалгасан:** CA `origin/main` b040b463-ийн `tokencert.go`, `store.go` (`displayNameMaxRunes`), `pades_register.go`.

## 0.27.0 — 2026-10-20

### Fixed — SDK аудитын кодын алдаанууд (Go / .NET / Swift / Kotlin-той нийцүүлэв)

**Юу ба яагаад.**
- `session.waitForResult` 150 с-т таслахаа болив (CA auth 300 с, sign 600 с — иргэн 150 с-ээс хойш баталбал RUNNING
  буцаж validator унадаг байв). `maxWaitMs` өгөөгүй бол: `expiresAt` (шинэ опц; start хариуны `expiresAt`) +
  `WAIT_GRACE_MS` (15 с) → discovery `sessionTtl` (max(auth, sign)) + 15 с → `DEFAULT_MAX_WAIT_MS` (600 с). `maxWaitMs`
  өгвөл түүнийг л дагана; long-poll хэвээр. Хугацаа өнгөрсөн `expiresAt`-д ч нэг poll хийнэ (CA-ийн TIMEOUT-ийг авна).
- Токены кодууд: тусдаа тогтмол `TOKEN_ISSUANCE_PENDING`, `KYC_INCOMPLETE`, `NO_ACTIVE_DEVICE`, `CSR_KEY_REUSED` ба шинэ
  `TokenErrorCode` / `TOKEN_ERROR_CODES` (CA `tokencert.go`, `token_auth.go`-ийн бүх код). `TokenConflictCode` өөрчлөгдөөгүй —
  exhaustive `switch` эвдрэхгүй (`APP_ATTESTATION_INVALID`-ийн загвар).
- `registrationFromCompleted`: `medium` алга бол `sessionID`-аас (phone ⇔ sessionID) тодорхойлж биед тавина; phone +
  sessionID алга, token + sessionID, үл мэдэгдэх medium → `ValidationError` (`buildRegisterBody` ч token + sessionID-ийг
  татгалзана). `PadesCompleted.claimedRole` (шинэ); claimedRole-той гарын үсэгт `onBehalfOf` алга бол `ValidationError`
  (өмнө CA дараа нь татгалздаг байв).
- `ocspRevocationChecker`: «good» кэш min(5 мин, хариуны `nextUpdate`) — Go-той ижил (өмнө nextUpdate-ийг үл тоодог).
- `pades.complete`: `fetch` алга (тохиргоо) → `REQUEST_INVALID`, `retryable` false (өмнө `TSA_UNAVAILABLE` + retryable).
  `UNSUPPORTED_ENVIRONMENT`-ийг сонгоогүй: `PadesErrorCode` бүх платформд ижил union — шинэ код exhaustive switch-ийг эвдэнэ.
- RSASSA-PSS гарын үсэг `complete`-д `SIGNATURE_INVALID` хэвээр — Go v0.13.0 ч үүнд шилжсэн (5 SDK ижил).
- `TokenApi` тайлбар: олголтод зөвхөн `TOKEN_ISSUE` эрх.

**Хаана.** `src/session.ts`, `src/token.ts`, `src/sign.ts`, `src/pades.ts`, `src/ocsp.ts`, `src/index.ts`, README.

**Хэрхэн шалгасан.** Шинэ тест: `waitForResult` хугацаа (discovery / expiresAt / өнгөрсөн / maxWaitMs / хуучин CA / 500),
`registrationFromCompleted` medium + claimedRole, OCSP nextUpdate кэш, `fetch` алга → REQUEST_INVALID; `npm run lint`,
`npm test` (274 pass).
### Docs — README/JSDoc ↔ код ↔ CA аудит (зөвхөн баримт)

**Юу.** README-ийн жишээ, хязгаар, алдааны код болон JSDoc-ийг 0.26.0-ийн код, CA (`origin/main`) ба амьд
`/.well-known/eid`, `/mobile/app-config`-той тулгаж зөрүүг засав. Кодын зан өөрчлөгдөөгүй.

- Share квот: цагт 300 / өдөрт 3000 (өмнө 30/200 гэж буруу); 415 нь задрахгүй/шифрлэгдсэн PDF-д ч; `SHARE_DISABLED`
  туг CA-д байхгүй — `enabled=false` → 503 `MAIL_UNAVAILABLE`/`VALIDATOR_UNAVAILABLE` (`share.ts`, `client.ts`).
- Жишээнүүд strict TS-д хөрвөнө: дутуу import (`NATIONAL_ROOT_CA_PEM`, `registrationFromCompleted`, `prepare`,
  `writeFileSync`), `s.acsp!`, `Map.groupBy` (Node ≥ 21) → Node 18-д ажиллах хэлбэр, `import { Redis } from "ioredis"`,
  §3d браузер/backend блокийг салгаж `signerCert`-ийг DER болгон задлав, байхгүй `buildDtbs`-ийг placeholder болгов.
- `waitForResult` анхдагч 150 с (CA auth TTL 300 с) гэж жишээнд тэмдэглэв; `rpName` ≤ 120 **байт** (CA байтаар таслана).
- superseded гэрчилгээнд `revokedAt` ирнэ; аппын доод хувилбар iOS ≥ 2.2.8 / Android ≥ 91 (10-20); QR ~1–2 с.
- `/pades` bundle ~136 KB gzip; шалгагч `/validate`-д байгаа (README «Go-д л» гэсэн нь хуучирсан); `INTERNAL` зөвхөн TS;
  `pdfTimeoutMs` 0.19.0-д буцаж нэмэгдсэн; `ValidatePdfError` `REQUEST_INVALID`; `INPUT_TOO_LARGE` хоосон файлд ч.
- JSDoc: `DeviceLinkError`, `CertChoiceInvalidError` (өөр RP → 404), `TokenConflictCode` (бусад 409), `signSessionTtlMs`
  (`expiresAt` ирдэг), `DeviceLinkSession.vc`, `pushFloorMs`, validator trust anchor, `EID_ACSP_SCHEME_NAME`, OCSP кэшийн Go ялгаа.
- golden одоо v6; `npm run lint` хоёр tsconfig.

**Хэрхэн шалгасан.** README-ийн ```ts блок бүрийг dist-ийн эсрэг `tsc --strict` (NodeNext) — үлдсэн алдаа нь зөвхөн
хэрэглэгчийн stub (`api`, `store`, `@/lib/eid` г.м.); `npm run lint`, `npm test`.

**Үлдсэн (код — энэ PR-д биш).** `waitForResult` 150 с < CA sign TTL 600 с; `TokenConflictCode`-д `TOKEN_ISSUANCE_PENDING`
алга; OCSP «good» кэш `nextUpdate`-ийг үл тоодог; `fetch`-гүй орчинд `TSA_UNAVAILABLE` retryable. CHANGELOG.md-ийн
хуучин «`test-compat`» (→ `npm run test:compat`) нэрийг нэгтгэлийн үед засна.

## 0.26.0 — 2026-10-19

### Changed — `appearance.page` 0 = eID verify хуудас БИШ сүүлийн хуудас (golden v6)

- **Юу:** `prepare`-ийн `appearance.page` 0 / байхгүй үед оролтын хуудсуудыг сүүлээс нь шалгаж, өмнөх гарын үсгүүдийн
  нэмсэн eID verify хуудсуудыг алгасна. Verify хуудас = `/Annots`-д `/Subtype /Link`,
  `/A << /S /URI /URI (https://ca.eidmongolia.mn/verify/<docId>) >>` (энэ баримтын docId-тай байт-ижил) annotation-тай
  хуудас; эргэлзээтэй бол агуулгын хуудас. Тодорхой дугаар (1…N) хэвээр. Go `core.DefaultStampPage`-ийн 1:1 порт
  (`defaultStampPage`).
- **Яагаад:** портал хоёр дахь гарын үсэгт `page: 0` дамжуулдаг — тэмдэг эхний гарын үсгийн verify хуудсан дээр бууж
  байв (0.25.0).
- **Хаана:** `src/pades/page/appearance.ts`, `src/pades.ts` (`visibleSpec`, `PadesAppearance.page` JSDoc), README;
  golden pin Go `874ae48` (#35, golden v6: +5 кейс); `test/pades-placement.test.ts` (`defaultStampPage`).
- **Шалгасан:** `npm run lint`, `npm test`, `node scripts/sync-pades-golden.mjs --check`; golden 28 кейс байт-ижил.

## 0.25.0 — 2026-10-19

### /pades: харагдах дүрслэл хуудасны агуулгаас зайлна (PLACEMENT_SPEC.md, golden v5)

- **Юу.** `appearance.x/y` нь хүссэн байрлал болов: widget бичихээс өмнө хуудсыг (content stream-ийн бичвэр, зураас,
  зураг, form XObject, inline зураг, annotation `/Rect`; рендергүй, фонт файлгүй) уншиж, хүссэн тэгш өнцөгт (+4 pt)
  ямар нэг зүйлтэй давхцвал эхний чөлөөт байрлал руу шилжүүлнэ: толин тусгал багана ижил өндөрт (баруун доод → зүүн доод),
  дараа нь хүссэн багана 12 pt-ээр дээш, дараа нь толин багана дээш. Чөлөөт зай алга → хүссэн газраа. Шинэ
  `PadesPrepared.placement` (`page, x, y, width, height, status`: `requested | moved | overlap | unscanned`) — Go
  `Prepared.Placement`-тэй ижил.
- **Яагаад.** Прод 2026-10-19 — LibreOffice-оор хөрвүүлсэн Word гэрээний сүүлийн хуудасны footer-ийг дүрслэл дарсан.
- **Хаана.** `src/pades/page/occupancy.ts` (scanner + candidate, Go `occupancy.go`/`placement.go`-ийн 1:1 порт),
  `src/pades/pdf/signature.ts`, `src/pades.ts` (`PadesPlacement`), `src/pades/pdf/inflate.ts`
  (`zlibInflateStrict` — Go compress/zlib шиг header (FDICT нь зөвхөн DICTID 1) + Huffman бүрэн байдал + Adler-32; `adler32`-ийг validate-тэй
  хуваалцана). Golden pin Go `4e87dc1` (#34: #33 + PLACEMENT_SPEC port traps, 29 vector), sync-д `placement/` нэмэгдсэн.
- **Шалгасан.** `placement/vectors.json`-ийн 21 оролт хайрцаг бүрээр ижил; golden v5-ийн 6 шинэ тохиолдол
  (`libreoffice-contract-visible`, `…-second`, `table-bottom-visible`, `rotated90-footer-visible`,
  `quartz-pdf13-visible-third`, `full-page-visible`) prepare + complete байт-ижил (`output/*.pdf`-тэй тулгасан), хуучин
  бүх golden өөрчлөгдөөгүй, харагдах тохиолдол бүрд `expect.placement`. Fuzz маягийн тест
  (`test/pades-placement.test.ts`): санамсаргүй/эвдэрсэн content 4500 удаа — «unscanned»-аас өөр алдаа гарахгүй, §5-ын
  хязгаар бүр хил дээрээ шалгагдсан; Go reference-ээр гаргасан cross-check: тасархай/буруу Adler-32, FDICT, нэг объект доторх
  шууд фонтуудын cache, хэт том /FirstChar · /W (saturating int). `npm run lint`, `npm test`, `test:contract`, `golden:check`, `test-compat`.

## 0.24.0 — 2026-10-19

### /convert: soffice.data 99.7 → 43.2 MB, урьдчилж шахсан .br/.gz (эхний татал 77 → 41 MB)

- **Юу.** `eid-mongolia-convert-assets` нь `soffice.data`-аас Writer → PDF-д хэрэггүй файлуудыг хасна (ер бусын бичгийн
  фонт, Libertine/Biolinum, Calc/Impress/Draw/Math-ийн UI тохиргоо, `images_colibre.zip`, gallery, нүүр зураг):
  1904 → 961 файл, 99 735 918 → 43 164 000 байт. `soffice.js`-ийн file_packager хүснэгтийг (`loadPackage({files:[…]`,
  `remote_package_size`) POOL_PATCH-тай нэг файлд дахин бичнэ. NotoSans/NotoSerif (Ө Ү-ийн орлуулагч) ба бүх
  `registry/*.xcd` (math.xcd — OMML томьёо) үлдэнэ. Upstream 2.7.2-ийн `soffice.data` ба `soffice.js`-ийн sha256-аар
  хамгаалсан — таарахгүй бол build унана.
- Файл бүрийн хажууд `.br` (brotli 11) ба `.gz` (gzip 9) — nginx `brotli_static` / `gzip_static`. `manifest.json`-д
  `br` хэмжээ; `converterStatus().downloadBytes` нь brotli хэмжээ. `EID_CONVERT_BROTLI_QUALITY` (анхдагч 11; wasm-д
  ~4 мин M4 Pro).
- Asset-ийн хавтас `<хувилбар>/` → `<хувилбар>-<soffice.js hash>/`, Cache Storage-ийн нэр түүнээс: хуучин data + шинэ
  хүснэгт холилдохгүй (immutable кэш), хуучин кэш/хавтас устна.
- **Хэмжээ.** wasm 147.4 MB (gzip 48.5, br 33.8), data 43.2 MB (gzip 11.9, br 7.1); нийт br 41.0 MB, gzip 60.6 MB
  (өмнө нь gzip 77 MB).
- **Шалгасан.** sample.docx, sample.doc, бодит гэрээ, стресс docx — хасаагүй asset-тай PDF-ийн растер (150 dpi) байт-ижил,
  фонт ижил. `scripts/convert-e2e.mjs` (Chromium + WebKit): хүснэгт тасралтгүй / нийлбэр = remote_package_size / хассан
  нэр үлдээгүй / үлдсэн нь upstream-тэй байт-ижил, .br/.gz задлахад ижил, `test/fixtures/convert/rich.docx` → 2 хуудас,
  Ө ө Ү ү + Noto, томьёо (√, OpenSymbol); серверийг brotli_static/gzip_static шиг.

## 0.23.0 — 2026-10-19

### Changed — `createEidLogin`: хугацаа CA-ийн session-оос урт байхгүй; `auth.sessionTtl()` (discovery `sessionTtl`)

- **Юу:** `client.auth.sessionTtl()` — discovery `/.well-known/eid`-ийн `sessionTtl` (`{ authMs, signMs }`; хуучин CA-д 0).
  `createEidLogin`: start-ийн `expiresIn`, cookie `Max-Age`, store-ийн хугацаа = QR/Web2App-д min(`ttlMs`, CA-ийн
  `expiresAt` − одоо); push-д (бодит ба decoy ижил) min(`ttlMs`, discovery `sessionTtl.auth`, 10 мин кэш). Хуучин CA-д
  бодит push-ийн `expiresAt`-аас ажигласан утгыг decoy авна. `ttlMs` анхдагч (120 000) хэвээр.
- **Яагаад:** RP `ttlMs`-ийг CA-ийнхаас урт тохируулбал иргэн CA дууссан session-ийг хүлээж үлддэг; decoy-д CA хариу
  байхгүй тул CA-ийн `expiresAt`-аар таслах нь бодит/decoy push-ийн хугацааг ялгаж (бүртгэлтэй эсэхийн oracle) болох байв.
  Go `eidlogin`-тэй ижил.
- **Хаана:** `src/auth.ts` (`sessionTtl`, `SessionTtl`), `src/login.ts`, `src/index.ts`, README (eid-login §хугацаа,
  `expiresAt`), `test/login.test.ts` (3 шинэ тест; fake discovery).
- **Шалгасан:** `npm run lint`, `npm test` (261 pass).
- **Үлдсэн:** CA discovery-д `sessionTtl` (CA MR) deploy болтол push нь ажигласан утгаар (±1 с) ажиллана.
### Added — `TokenCertInput.appTransaction?`, `APP_ATTESTATION_INVALID`

- **Юу:** `token.issueCertificate`-д заавал биш `appTransaction` (StoreKit 2 AppTransaction JWS, ≤ 16 KiB; хоосон бол
  илгээхгүй). `MAX_APP_TRANSACTION_BYTES`-аас их бол илгээхгүй — `AppTransactionTooLargeError`. 400
  `APP_ATTESTATION_INVALID` тогтмол. Discovery `TokenCertInfo.appTransaction` (`"optional"`; хуучин CA-д `""`).
- **Яагаад:** CA (MR !390) macOS App Store build-ийн апп баталгааг токены олголтод нэмсэн; SDK-ийн хүсэлт талбаргүй
  байсан тул RP дамжуулж чадахгүй байв.
- **Хаана:** `src/token.ts`, `src/errors.ts`, `src/index.ts`, README §3c, `test/portal-gaps.test.ts`,
  `test/contract.test.ts` (live discovery-д `appTransaction: "optional"`).
- **Шалгасан:** `npm run lint`, `npm test` (259 pass), `npm run test:contract`.
### Added — `token.previewCertificate()` (dryRun), `TokenCertInfo.dryRun`

- **Юу:** `eid.token.previewCertificate(input)` — `POST /token/certificate` ижил бие + `"dryRun": true` →
  `TokenCertPreview { supersedes? }`; алдаа `issueCertificate`-тэй ижил (`ApiError`, `tokenLimitOf` …); хариунд
  `dryRun: true` алга бол `ValidationError`. Оролтын шалгалт/бие угсралт нэг `certBody`-д. Discovery `TokenCertInfo.dryRun`.
- **Яагаад:** `supersedes` бодит эхлэлийн хариунд ирэх үед PIN2 push явсан байдаг; RP push-ээс өмнө иргэнд анхааруулах
  хэрэгтэй (CA MR feat/token-cert-dryrun). Go `Token.PreviewCertificate`-тэй ижил.
- **Хаана:** `src/token.ts`, `src/index.ts`, README §3c, `test/portal-gaps.test.ts`, `test/contract.test.ts` (live
  discovery-д `dryRun: true` — CA d3e071f7 прод).
- **Шалгасан:** `npm run lint`, `npm test` (260 pass), `npm run test:contract`.
### Added — `TokenCertStart.supersedes?`, `TokenCertInfo.personalAutoSupersede`

- **Юу:** `token.issueCertificate`-ийн хариунд `supersedes?: { tokenSerial }[]` — хувийн хязгаар хүрсэн үед олголт
  амжилттай болоход superseded (4)-оор цуцлагдах өмнөх хувийн токенууд. Discovery `personalAutoSupersede` (хуучин CA-д
  false). 409 `TOKEN_LIMIT_REACHED` `kind: "PERSONAL"` одоо зөвхөн `limit: 0`.
- **Яагаад:** CA !392 (прод b09b755e) хувийн токены автомат солилт; RP PIN2-оос өмнө иргэнд анхааруулах ёстой.
- **Хаана:** `src/token.ts`, README §3c, `test/portal-gaps.test.ts`, `test/contract.test.ts`.
- **Шалгасан:** `npm run lint`, `npm test`, `npm run test:contract` (live discovery).

## 0.22.0 — 2026-10-19

### Tests — `convert-e2e`: Linux WebKit-д цуцалсны дараах дахин хувиргалтыг алгасахаа болив

- **Юу:** `scripts/convert-e2e.mjs`-ийн Linux WebKit-ийн алгасалт (2026-10-15-наас — terminate хийсэн worker-ийн дараа шинэ
  worker-ийн LibreOffice init дуусдаггүй гэж) хасагдсан; цуцлалт → дахин хувиргалт (кэшээс) + verbose лог бүх хөтөчид шалгагдана.
- **Яагаад:** шалтгаан нь 0.21.0-ийн `pthreadPoolSize` 4 → 8 засвартай ижил deadlock байсан.
- **Шалгасан:** PR #43-ийн CI `convert-e2e (webkit)` — «цуцалсны дараа: download үе шатгүй (кэш), 2507 ms», wasm/data дахин татаагүй.
### Added — `PersonCertificate.tokenSerial?`

- **Юу:** `eid.person.certificates()`-ийн `keyMedium: "TOKEN"` мөрөнд гэрчилгээ олгогдсон USB токены серийн дугаар
  (CA `GET /v3/certificates/etsi/{personEtsi}`, 2026-10-19). MOBILE/HSM мөрөнд болон хуучин CA-д `undefined`.
- **Яагаад:** нэг токены AUTH + SIGN-ийг байгууллага + олгосон цагаар таамаглахгүй, токеноор нь бүлэглэх.
- **Хаана:** `src/person.ts`, README §3b, `test/share.test.ts`.
- **Шалгасан:** `npm run lint`, `npm test`.

## 0.21.0 — 2026-10-19

### Fixed — `/convert`: удаан CPU-тай компьютер дээр Word→PDF хөрвүүлэлт гацаж болзошгүй байсан (0.21.0)

- **Юу (хэрэглэгчид нөлөөлөх засвар):** `eid-mongolia-convert-assets` нь `@matbee/libreoffice-converter@2.7.2`-ийн
  `soffice.js`-д хатуу заасан `var pthreadPoolSize=4;`-ийг `8` болгоно (upstream файлын sha256-ийг тулгана; таарахгүй бол
  хуулалт exit 1-ээр унана — patch-гүй asset гацаж болзошгүй). `manifest.json`-д `"pthreadPoolSize": 8`; `rev` солигдож
  worker/JS-ийн immutable кэш шинэчлэгдэнэ. Зөвхөн JS — `soffice.wasm`/`.data` хөндөгдөхгүй, дахин татагдахгүй.
- **Яагаад:** 4 thread-ийн pool-д удаан CPU дээр (CI runner — ~4.5× удаан) documentLoad 9/9 удаа гацдаг: LibreOffice-ийн
  pthread-ийн MEMFS syscall LO worker руу sync proxy хийдэг, worker нь documentLoad-д pthread хүлээж хаагдсан (бүх thread
  futex_wait). Туршилт: pool 4 гацна, 5/6/8 ажиллана. CI-ийн `convert-e2e` санамсаргүй 10 минутын timeout-ийн шалтгаан. Upstream: https://github.com/matbeedotcom/libreoffice-document-converter/issues/19
- **Хаана:** `bin/convert-assets.mjs` (`POOL_PATCH`), `test/convert.test.ts`, README §3e.
- **Шалгасан:** `test/convert.test.ts` (patch хэрэглэгдсэн — хуулсан `soffice.js`-д `=8`, upstream-аас зөвхөн тэр солилт;
  manifest хэмжээ/`pthreadPoolSize`; hash таарахгүй → exit 1), `convert-e2e` Chromium + WebKit (локал).
- **Шинэчлэх:** RP-үүд SDK шинэчилсний дараа `eid-mongolia-convert-assets <хавтас>`-ийг дахин ажиллуулна.
### Fixed — `/Encrypt << … >>` шууд толь → `PDF_ENCRYPTED` (0.21.0)

- **Юу:** trailer-ийн `/Encrypt`-ийг зөвхөн `n g R` лавлагаагаар биш, шууд толиор (`/Encrypt <<`, `/Encrypt<<`) ч
  шифрлэгдсэн гэж танина — уншигч баримтыг нээж чадахгүй үеийн байтын шалгалтад (`prepare` precheck #4, `validatePdf`,
  гүн давхарлалтын шалгалтын ObjStm алгасалт). `/EncryptMetadata` encrypted биш хэвээр.
- **Яагаад:** CA !382-тэй ижил засвар (өмнө нь шууд тольтой эвдэрсэн баримт `PDF_INVALID` болдог байв).
- **Хаана:** `src/pades/precheck.ts`, `src/pades/validate/extract.ts`, `src/pades/pdf/nesting.ts`; `test/pades-encrypt.test.ts`.
- **Шалгасан:** `test/pades-encrypt.test.ts` (AES-256 / RC4 шууд толь, уншигч нээгдэх/нээгдэхгүй; `/EncryptMetadata`), `npm test`.
- **Үлдсэн:** Go SDK-д ижил засвар (өөр PR) орсны дараа golden-д тохиолдол нэмэх бол Go-той тулгана.
### Security — `validatePdf` / `complete`: цуцлалтын нотолгооны тохирол, шинэлэг байдал, revoked = хатуу алдаа, гүн давхарласан PDF (0.21.0)

- **Юу (зан төлөвийн өөрчлөлт — аюулгүй байдлын засвар, Go SDK v0.7.2 / #28-ийн порт):**
  - `validatePdf` (DSS ба онлайн): OCSP нь ЭНЭ гэрчилгээнийх байх ёстой — CertID = гинжийн олгогчийн нэр/түлхүүрийн hash +
    serial (өмнө нь зөвхөн serial, аль ч eID олгогчийн гарын үсэгтэй хариу тооцогддог байв). CRL нь гэрчилгээний олгогчийнх
    (нэр = олгогчийн subject, AKI = SKI, гарын үсэг). «good» нотолгоо шалгах цагт (цагийн тэмдгийн цаг, эс бөгөөс `time`/одоо)
    шинэлэг: thisUpdate ≤ одоо+5 мин, nextUpdate ≥ шалгах цаг−5 мин, thisUpdate ≥ шалгах цаг−24 ц эсвэл thisUpdate…nextUpdate
    нь шалгах цагийг хамарна (`freshAt`). Олгогчийн гарын үсэгтэй «revoked» (OCSP/CRL, онлайн/DSS) нь «good»-ийг үргэлж
    давна (өмнө нь DSS-д good OCSP + revoked CRL → `valid`; онлайн good нь DSS-ийн revoked-ийг дардаг байв).
    **Өмнө `valid` байсан зарим баримт одоо `indeterminate` (`revocation_unavailable`) эсвэл `invalid` (`revoked`).**
  - `complete`: OCSP «revoked» эсвэл гэрчилгээг агуулсан CRL → тэр дор нь `LTV_UNAVAILABLE`, `cause` =
    `CertificateRevokedError` (шинэ export, `/pades`), `retryable` false, дахин оролдохгүй (өмнө нь revoked OCSP-г
    алгасаад цэвэр CRL-ээр DSS угсарч амжилттай дуусдаг байв). OCSP/CRL-д мөн CertID/олгогч/шинэлэг байдлын дүрэм.
  - `prepare` / `validatePdf`: задлахын өмнө массив/толийн давхарлалт > 256 → `PDF_INVALID` (`complete` — `STATE_INVALID`);
    Go `CheckStructure`-ийн порт (`obj`/`trailer`-ийн дараах, FlateDecode ObjStm-ийн объект бүр; уншилт/inflate төсөв).
  - LTV/цуцлалтын алдааны мессежээс гэрчилгээний CN (иргэний нэр — PII) хасагдсан.
- **Яагаад:** 10-15 SDK аудитын олдвор 1–5 (fail-open цуцлалт, гүн рекурс) — `ca.eidmongolia.mn/verify` (хөтчийн
  `validatePdf`) ба порталын client-side PAdES (`complete`) энэ кодыг ашигладаг.
- **Хаана:** `src/pades/revocation.ts` (шинэ: `freshAt`, `ocspCertIDMatches`, `parseCRL`/`crlFor`/`crlListed`,
  `CertificateRevokedError`), `src/pades/pdf/nesting.ts` (шинэ: `checkStructure`), `src/pades/validate/evaluate.ts`
  (`StatusSource.certStatus(cert, issuer, at)`, `DSSStatus`, `OnlineStatus`, `ltvCoverage`), `src/pades/ltv.ts`
  (`fetchOCSP`, `crlCovers`, `collectLTV`), `src/pades/validate/extract.ts`, `src/pades.ts`, `src/validate.ts`,
  `src/pades/pdf/inflate.ts` (`InflateLimitError`); golden бэхэлгээ Go `083434a` (`scripts/sync-pades-golden.mjs`; validate v4
  +13 тохиолдол, `pki/05.pem`); `test/pades-revocation.test.ts`; README §3d/§3g.
- **Шалгасан:** `npm test` (243; validatePdf golden 42 тохиолдол Go-тэй deep-equal, v4-ийн 13 бүгд), `npm run lint`,
  `golden:check`, `test-compat`; засваргүй кодонд v4-ийн 8 тохиолдол унадгийг баталсан (Go-той ижил 8). Хөтөчид (Playwright
  Chromium + WebKit) validate golden-ийн offline 39 тохиолдол (v4 бүгд) ижил. `size:validate` 245.8 → 252.0 KB (gzip
  134.3 → 136.7 KB), `size:pades` 225.1 → 234.6 KB (gzip 126.2 → 129.6 KB).
- **Үлдсэн:** CA-ийн `validate` хуулбарт ижил дүрэм (Go #28-ийн «үлдсэн»); CA `vendor-sdk-validate`-ийг шинэ хувилбараар.
### Security — PRECHECKS #2b: ObjStm мөчлөг, `/Size`, `%%EOF`-гүй баримтын квадрат хайлт (0.21.0)

- **Юу:** задлахын өмнөх бүтцийн шалгалт (`prepare` / `validatePdf` — `PDF_INVALID`, `complete` — `STATE_INVALID`) нь Go SDK
  (chore/sdk-low-cleanup, `objstm.go`)-тэй ижил дүрмээр татгалзана: ObjStm доторх объектын агуулагч stream нь өөрөө
  ObjStm-д (өөрийгөө / харилцан агуулах); ObjStm-ийн толгойн лавлагаа (`/Length` г.м.) ObjStm доторх объект руу;
  `/Extends` мөчлөг / > 64; trailer эсвэл xref stream-ийн `/Size` > 2 097 152 (өмнө нь TS 2^24 хүртэл хүлээн авч
  хүснэгт хуваарилдаг байв). Уншигчийн `%%EOF` хайлт (digitorus-ийн 200 байтын өсөх цонх) O(n²) байсныг ижил үр дүнтэй
  шугаман болгосон — `%%EOF`-гүй 110 KB баримт 3 с, 10 MiB нь хөтчийг цагаар гацаадаг байв (одоо ~0.3 с).
- **Яагаад:** Go `FuzzValidatePDF`-ийн олсон DoS ангилал; TS-д ObjStm мөчлөг JS stack-ийн `RangeError`-оор санамсаргүй
  `PDF_INVALID` болдог байсныг тодорхой дүрэм болгож Go-той тааруулав. `%%EOF`-ийн квадрат хайлтыг TS mutation fuzz олсон.
- **Хаана:** `src/pades/pdf/nesting.ts` (`checkObjStmGraph`, `/Size`), `src/pades/pdf/reader.ts` (`findStartXref`);
  `test/pades-objstm.test.ts` (Go `TestCheckStructureObjStmGraph`-ийн оролтууд + fuzz crash seed
  `test/fixtures/pades/fuzz/objstm-cycle-c8b2f6dc9d5d37bf.pdf`), `test/validate-fuzz.test.ts` (детерминист mutation fuzz,
  `EID_FUZZ_ITER`).
- **Шалгасан:** `npm test` (258), fuzz 1500 давталт цэвэр; хуучин/шинэ `%%EOF` хайлтын differential (200 000 санамсаргүй
  оролт, зөрүү 0); validate golden 42/42 Go-той ижил (хөтөчид offline 39/39).
### Fixed — `maskPath` linked, `baseUrl` https, `documentNumber` тайлбар (0.21.0)

- **Юу:** (1) `NetworkError.op` / алдааны зам `/signature/notification/linked/{documentNumber}`-ийг `…` болгоно (өмнө нь
  төхөөрөмжийн дугаар логт гардаг байв). (2) `EidClient` `baseUrl` нь `https://` байх ёстой; `http://` зөвхөн `localhost`,
  `127.0.0.1`, `[::1]` (тест/mock) — бусад нь `Error` (RP secret ба иргэний мэдээлэл шифргүй явахаас сэргийлнэ).
  (3) `EidLoginIdentity.documentNumber` — «иргэний баримтын дугаар `PNOMN-…-MOBILE-Q`» биш, RP-API-ийн төхөөрөмжийн
  (тунгалаг) таних тэмдэг (Go `eidlogin.Identity.DocumentNumber`-тэй ижил тайлбар).
- **Яагаад:** 10-15 SDK аудитын Low олдворууд (TS хэсэг).
- **Хаана:** `src/errors.ts`, `src/client.ts`, `src/login.ts`; `test/portal-gaps.test.ts`, `test/sdk.test.ts`.
- **Шалгасан:** `npm test`, `npm run lint`.

## 0.20.1 — 2026-10-17

### Fixed — `validatePdf`: `PDF_ENCRYPTED`, `UNSUPPORTED_ENVIRONMENT` (0.20.1)

- **Юу:** (1) `crypto.subtle` алга (http хуудас — secure context биш, хуучин хөтөч) үед `PDF_INVALID`-ийн оронд
  `UNSUPPORTED_ENVIRONMENT` («Web Crypto (crypto.subtle) алга — https хуудас эсвэл шинэ хөтөч шаардлагатай»).
  (2) `/Encrypt`-тэй баримт (RC4, AES-128, AES-256; хоосон хэрэглэгчийн нууц үгтэй ч) `PDF_INVALID`-ийн оронд
  `PDF_ENCRYPTED` («шифрлэгдсэн PDF-ийг шалгах боломжгүй — нууцлалыг арилгаад дахин оролдоно уу»).
- **Яагаад:** (1) RP шалтгааныг мэдэхгүй байв. (2) TS `not_pdf`, Go/CA (digitorus) RC4-д зөв гарын үсгийг
  `malformed_signature` гэж буруу хүчингүйд, AES-д `PDF_INVALID` — гурав зөрж байв. Одоо TS = Go v0.7.1 = CA (`encrypted`).
- **Хаана:** `src/validate.ts`, `src/pades/validate/extract.ts` (trailer `keys()` — resolve хийхгүй; уншигч нээгдэхгүй бол
  `/Encrypt n g R`), golden бэхэлгээ Go v0.7.1 (`scripts/sync-pades-golden.mjs`; +4 шифрлэгдсэн тохиолдол),
  `test/validate-env.test.ts`, README §3g.
- **Шалгасан:** `npm test` (222; validatePdf golden 29 тохиолдол Go-тэй deep-equal), `npm run lint`, `golden:check`,
  `size:validate` (245.8 KB); орчны тест засваргүй кодонд унадгийг (PDF_INVALID) баталсан.

## 0.20.0 — 2026-10-17

### Нэмэгдсэн — `validatePdf` (`@gerege-systems/eid-mongolia-sdk/validate`, 0.20.0)

- **Юу:** гарын үсэгтэй PDF-ийг хөтөч/Node дотор (файл серверт очихгүй) CA-ийн нийтийн шалгагчийн (`/v3/validate/pdf`,
  Go SDK v0.7.0 `pades.ValidatePDF`) дүрмээр шалгаж ижил JSON тайлан гаргана: ByteRange/messageDigest, CMS, гинж, KU/EKU,
  TSA, гарын үсгийн дараах revision (Go classifier-ийн порт — own/broad/DSS-only, харагдах гарын үсгийг дахин үүсгэж тулгана),
  LTV, онлайн OCSP/CRL (DSS fallback, `offline`), `certificate_level`, `key_medium` (CA !377). Шинэ entry `./validate`,
  `npm run size:validate` (gzip ~134 KB / хязгаар 300 KB).
- **Засвар:** `ocspRevocationChecker` — олгогч өөрөө зурж ӨӨРИЙН гэрчилгээг шигтгэсэн OCSP хариуг (RFC 6960 §4.2.2.2) татгалздаг
  байсан (Go v0.6.0-д засагдсантай ижил асуудал) → хүлээн авна (`parseOCSPFrom`). ECDSA-SHA1 CMS гарын үсэг (Go-той ижил) шалгагдана.
- **Товч (`<eid-login-button>`):** `eid-login-error`-д `{status, code, retryAfter}` (bubbles, composed); 429/503 busy →
  «Систем завгүй — N сек…» countdown, товч түр идэвхгүй (mn/en).
- **Бусад (CA !377):** `TokenConflictCode` += `ACCOUNT_DELETE_PENDING`; contract тест `pdfSigning.registerErrorCodes` заавал;
  `PKICertificate.revokedAt` SUPERSEDED мөрд ч ирнэ (doc).
- **Хаана:** `src/validate.ts`, `src/pades/validate/{extract,evaluate,gofmt,pdfobj,revisions,appearance}.ts`, `src/pades/ltv.ts`
  (`parseOCSP`, `parseOCSPFrom`), `src/ocsp.ts`, `src/pades/x509.ts`, `src/button.ts`, `src/token.ts`, `src/person.ts`,
  `scripts/sync-pades-golden.mjs` (Go `pades/testdata/validate` + golden output), `test/validate-*.test.ts`.
- **Шалгасан:** `test/validate-golden.test.ts` — Go conformance багцын 25 тохиолдол deep-equal; differential corpus (Go
  тестийн 121 PDF, `EID_VALIDATE_CORPUS`) — extract 163/163, revisions 161/161, бүтэн тайлан 121/121; `npm test` (217),
  `npm run lint`, button тест 22/22, OCSP шигтгэсэн олгогчийн тест.

## 0.19.0 — 2026-10-16

### ⚠️ BREAKING — аюулгүй анхдагч (SDK Багц 2, Go v0.6.0-тэй 1:1)

- **`checkKeyUsage` анхдагч `true`** (өмнө `false`). Нэвтрэлтийн (PIN1, P-CITIZEN-AUTH) түлхүүрийн гарын үсэг
  `validateSign`-д тэнцдэг байсан (AUTH гэрчилгээнд EKU emailProtection бий тул гинжийн EKU-гаар өнгөрдөг байв) — одоо
  KU nonRepudiation алга гэж татгалзана. Хуучин зан: `trust: { checkKeyUsage: false }` (зөвлөхгүй).
- **`allowedIssuerSkis` анхдагч `[CITIZEN_ISSUING_CA_SKI]`** (trust anchor тохируулсан үед; өмнө хоосон = дурын CA).
  Ижил root-ийн доорх өөр CA (байгууллагын 05 г.м.)-ийн гэрчилгээ иргэнийх гэж тэнцэхгүй. Унтраах: `allowAnyIssuer: true`
  (шинэ); өөр жагсаалт өгвөл түүгээр шалгана. `allowUntrusted` (anchor-гүй dev) горимд анхдагч жагсаалт үйлчлэхгүй.
- **`certificateLevel` гэрчилгээнээс** (`certificateLevelOf`, шинэ экспорт): SIGN-д qcStatements QcCompliance →
  QUALIFIED (+ QcSSCD → QSCD), qcStatements-гүй → ADVANCED; AUTH-д (CA qcStatements бичдэггүй) KeyUsage keyEncipherment
  (утасны профайл) → QUALIFIED, үгүй (токен) → ADVANCED. Хариуны утга гэрчилгээнийхээс өндөр бол `ValidationError`, бага
  бол хариуных. `VerifiedIdentity` / `Signer` / `VerifiedSignature` (шинэ талбар)-ийн `certificateLevel` = энэ утга.
  Хариунд түвшин алга бол гэрчилгээнийх (өмнө татгалздаг байв).
- **`token.authVerify(challenge, certDer, signature)`** — эхний аргумент `TokenAuthChallenge` объект (өмнө
  `challengeId` мөр). SDK CA-ийн OK-д дангаар итгэхгүй: `challenge.rpUUID` = энэ RP, r||s нь
  `tokenAuthDigest(rpUUID, challenge)` дээр гэрчилгээний түлхүүрээр таарах, гэрчилгээ trust-аар (хугацаа, KU/EKU auth,
  гинж, issuer) хүчинтэйг CA руу илгээхээс өмнө шалгана. `trust`-д anchor заавал (эсвэл `allowUntrusted`).
- **`createEidLogin`: `start` анхдагч хязгаар** нэг IP-ээс 60 с-д 20 (`defaultRateLimit.start`; IP мэдэгдэж байвал).
  Унтраах: `rateLimit: { start: false }`.

### Засвар / нэмэлт

- Санах ойн хязгаарлагч: 10 000 түлхүүрээс хэтэрвэл бүгдийг цэвэрлэдэг байсныг (олон түлхүүрээр дүүргэж тухайн дугаарын
  push хязгаарыг тойрох боломжтой) — цонх нь өнгөрсөнийг цэвэрлээд, дүүрэн хэвээр бол шинэ түлхүүрийг татгалзана.
- `memoryLoginStore(max = 10_000)` — дүүрвэл `LoginStoreFullError`, start 503 `{ error: "busy" }`; эхэлсэн нэвтрэлтийг
  устгахгүй. Экспорт: `MEMORY_LOGIN_STORE_MAX`, `LoginStoreFullError`.
- `NATIONAL_ROOT_CA_PEM`, `CITIZEN_INTERMEDIATES_PEM` (02 → 03 → 04) экспорт; `intermediatesPem` өгөөгүй бол сүүлийнх
  нь анхдагч — README-ийн `trust: { trustAnchorsPem: [NATIONAL_ROOT_CA_PEM] }` жишээ шууд ажиллана (өмнө завсрын CA-гүй
  тул ValidationError).
- `registerSignature`-ийн хугацаа анхдагч 80 с (`pdfTimeoutMs`, `DEFAULT_PDF_TIMEOUT_MS`) — Go `DefaultPDFTimeout`-тэй
  ижил; өмнө ердийн 15 с.
- Contract тест: discovery-ийн `pdfSigning.registerErrorCodes` == `PDF_REGISTER_ERROR_CODES` (олонлогоор); CA-д талбар
  гарахаас өмнө skip + WARN.

Шилжих: `authVerify(ch.challengeId, …)` → `authVerify(ch, …)`; тест/dev-ийн өөр CA-тай орчин → `allowAnyIssuer: true`;
`checkKeyUsage: true`, `allowedIssuerSkis: [CITIZEN_ISSUING_CA_SKI]` гэж илэрхий бичсэн бол өөрчлөлт хэрэггүй.

Хаана: `src/validator.ts`, `src/token.ts`, `src/login.ts`, `src/client.ts`, `src/sign.ts`, `src/index.ts`, README.
Шалгасан: `npm run lint`, `npm test` (187/187; шинэ: PIN1 гарын үсэг validateSign-д унах, анхдагч issuer, гэрчилгээнээс
түвшин (SIGN qc/токен/QSCD, AUTH KE/токен), бодит 01–04 гинж + 04 SKI, token auth-ийн локал шалгалт (CA руу явахгүй),
start 20/мин, 10 000 түлхүүрээр тойрох оролдлого, store cap, PDF timeout), `npm run test:contract` (4 pass, 1 skip).
Прод DB (read-only, 2026-10-16): идэвхтэй утасны SIGN 66/66 qcStatements-тэй, AUTH 67 qc-гүй (KU KE), токен 3+3 —
бүгд «eID Mongolia Issuing CA»-аас; анхдагч солигдсоноор одоогийн иргэд унахгүй.

## 0.18.3 — 2026-10-16

### Нэмэгдсэн

- **`/pades` `complete`: LTV retry.** OCSP/CRL (DSS) цуглуулалт унавал ижил state, гарын үсэг, TSA timestamp-аар SDK
  өөрөө 2 удаа дахин оролдоно (нийт 3; хүлээлт ~1 с, ~3 с + 0–25% jitter) — PIN дахин асуухгүй. `ltvRetries` (анхдагч 2,
  `0` — унтраах, 0–10); бүгд унавал `LTV_UNAVAILABLE` (өмнөхтэй ижил). `signal` (`AbortSignal`) — TSA/OCSP/CRL таталт ба
  хүлээлтийг тасалж `signal.reason` (анхдагч `AbortError`) шиднэ.
  Яагаад: 2026-10-16 03:46Z-д үндэсний CRL толь түр 404 байхад иргэний гарын үсэг PIN2-ийн дараа унасан; портал өөрөө
  retry хийдэг (!161), SDK-ийн бусад хэрэглэгч ч хамгаалагдана. Хаана: `src/pades.ts`, `src/pades/fetch.ts`.
- **`PdfRegisterErrorCode` / `PDF_REGISTER_ERROR_CODES`** — `POST /pdf/signatures`-ийн CA кодууд (CA main
  `pades_register.go`, `handlers_pdf.go`, 2026-10-16): REQUEST_INVALID, REQUEST_TOO_LARGE, CMS_INVALID, SIGNATURE_INVALID,
  TIMESTAMP_INVALID, SIGNER_MISMATCH, SIGNER_CERT_INVALID, TOKEN_CERT_INVALID, TOKEN_ORG_MISMATCH, SESSION_MISMATCH,
  SESSION_NOT_COMPLETE, SESSION_FAILED, CLAIMED_ROLE_MISMATCH, REPRESENTATION_REVOKED, DOC_ID_CONFLICT, REGISTRY_CONFLICT,
  DOC_NOT_FOUND, PRIOR_MISMATCH, RATE_LIMITED, STATE_UNAVAILABLE. Go SDK v0.5.2-ийн `eid.PDFRegisterErrorCodes`-тэй ижил.

Шалгасан: `npm run lint`, `npm test` (180/180; шинэ: 2 унаад 3 дахь нь амжвал golden-той байт-ижил, 3-уулаа унавал
LTV_UNAVAILABLE, `ltvRetries: 0`, abort — хүлээлтэд ба урьдчилан).

## 0.18.2 — 2026-10-16

### /convert: LibreOffice-ийн консол лог анхдагчаар чимээгүй (`verbose`)

- **Юу/яагаад:** Word → PDF хувиргалт бүрд хөтчийн консолд ~28 улаан мөр («warn:vcl…», «[LOK C++] lok_documentLoad…»)
  ба ~1300 `[FS OPEN CALL]`/`[Worker]` мөр гардаг байв — алдаа биш ч хэрэглэгч алдаа гэж ойлгодог. Шалтгаан:
  `@matbee/libreoffice-converter@2.7.2` `dist/browser.worker.global.js` нь Emscripten `print`/`printErr`-ийг үргэлж
  `console.log`/`console.error` руу, `SAL_LOG="+ALL"`, олон `console.log`-тэй; worker замд verbose сонголтгүй. 2.7.2 нь
  npm-ийн хамгийн сүүлийн хувилбар (2026-10-16) тул upstream шинэчлэлээр засах боломжгүй.
- **Хаана:** `bin/convert-assets.mjs` — upstream worker-ийн sha256 мэдэгдэж буй утгатай таарвал л `print`/`printErr`-ийг
  `self.EID_CONVERT_VERBOSE`-ээр нөхцөлдүүлж, `"+ALL"`-ийг `"-WARN-INFO"` болгоно (таарахгүй бол patch-гүй хуулж
  анхааруулна, exit 0). `manifest.json`-д `rev` (worker скриптүүдийн hash) ба `patched`. `bin/eid-convert.worker.js` —
  `?verbose=1`-гүй бол `console.log/info/debug` no-op (error/warn үлдэнэ), `?v=<rev>`-ийг upstream worker-т дамжуулна.
  `src/convert.ts` — `WordToPdfOptions.verbose`; worker URL `?cache=…&v=<rev>[&verbose=1]`; verbose солигдвол worker дахин асна.
  `SAL_LOG`-ийг энд бичих нь LibreOffice-д хүрдэггүй (soffice.js preRun-ийн "+WARN" үйлчилнэ) — хэмжсэн; чимээгүй
  болгох нь `printErr`-ээр.
- **Шалгасан:** `npm test` (172 → 176: patch-тай файлд «+ALL» үгүй, manifest хэмжээ = patch-тай файл, hash таарахгүй
  → fallback + анхааруулга, worker wrapper verbose/quiet, URL-ийн rev/verbose); `npm run test:convert-e2e` (Chromium):
  verbose-гүй хувиргагчийн консол лог 0, `verbose: true` — 1354 мөр, .docx/.doc → PDF → `prepare` хэвээр.
- **RP-д:** SDK шинэчилсний дараа `npx eid-mongolia-convert-assets <хавтас>`-ийг дахин ажиллуул (build-д аль хэдийн бол
  автомат). Хуучин asset-тай шинэ SDK ажиллана — лог л гарсаар.
### README: share «туг унтраалттай» тэмдэглэл хасав

- **Юу/яагаад:** CA (ca-eidmongolia-mn !374) `rp./share`-ийн туг хасагдаж үргэлж асаалттай; README-ийн callout ба 503
  мөрийг шинэчлэв. Код өөрчлөгдөөгүй — `SHARE_DISABLED` код хуучин CA-д нийцүүлж хэвээр.
- **Шалгасан:** зөвхөн README; `grep -n "унтраалттай" README.md` — 0.

## 0.18.1 — 2026-10-16

### Нэмэгдсэн — токены сунгалтын scope түгжээ: TOKEN_SCOPE_CHANGE (CA !373)

- **Юу:** `TokenConflictCode` (`TOKEN_LIMIT_REACHED` · `TOKEN_IN_USE` · `TOKEN_SCOPE_CHANGE`) + `TOKEN_CONFLICT_CODES`;
  `eid.token.certificateInfo()` → discovery-ийн `tokenCertificate` блок (`TokenCertInfo`, `scopeLockedOnRenewal`);
  `issueCertificate` / `certificateResult`-ийн JSDoc, `TokenCertSessionBlock.errorCode`-ийн жагсаалт, README §3c-д дүрэм.
- **Яагаад:** CA main 0d1f3f63 (!373): ижил `tokenSerial` дээр ACTIVE бүртгэлтэй үед сунгалт scope-ийг (хувийн ↔
  байгууллага, өөр `onBehalfOf`) солих гэвэл `POST /token/certificate`, `GET /token/certificate/{id}` 409
  `TOKEN_SCOPE_CHANGE`, session-ий `tokenCertificate.errorCode` мөн; override үгүй — иргэн eID апп-аас токеноо
  цуцлаад шинээр олгуулна. Discovery: `tokenCertificate.scopeLockedOnRenewal: true`.
- **Хаана:** `src/token.ts`, `src/types.ts`, `src/index.ts`, `README.md`, `test/portal-gaps.test.ts`, `test/contract.test.ts`.
- **Шалгасан:** `npm run lint`, `npm test`, `npm run test:contract` (live discovery-д `scopeLockedOnRenewal: true`).

## 0.18.0 — 2026-10-16

### Нэмэгдсэн — `share()`: гарын үсэгтэй файлыг имэйлээр (CA `POST /share`)

- **Юу:** `EidClient.share({ file, filename?, to, subject?, message?, lang?, timeoutMs? })` — `POST /share`
  multipart (FormData/Blob — Node ≥ 18 ба хөтөч). `ShareResult { sent, sha256, signatures, docID?, raw }`.
  `EidClient.shareInfo()` — discovery-ийн `share` блок (`enabled`, формат, хязгаар, `quota`). Алдаа: `ShareError`
  (`ApiError`-ийн дэд анги; `code: ShareErrorCode`, 422-д `reason`, 502 MAIL_FAILED-д `sent`/`failed`/`recipients`);
  `SHARE_ERROR_CODES`, `SHARE_FORM_FIELDS`, `DEFAULT_SHARE_TIMEOUT_MS` (150 с). `Http.postForm`.
- **Нэмэгдсэн:** `PersonCertificate.issuedAt`, `revokedAt?`, `revocationReason?` (RFC 5280 нэр).
- **Яагаад:** CA main 0329ef95 (!371) — `rp./share` (туг `EID_SHARE_ENABLED`, одоогоор унтраалттай) ба
  `/certificates`-ийн шинэ талбарууд. Портал/RP-ууд SDK-аар дуудна.
- **Хаана:** `src/share.ts`, `src/contract.ts` (`RP_ROUTES.share`, `SHARE_FORM_FIELDS`), `src/http.ts`,
  `src/client.ts`, `src/person.ts`, `test/share.test.ts`, `test/contract.test.ts`, README §3b/§3f.
- **Шалгасан:** `npm run lint`, `npm test` (171), Node 18 `test-compat`, `npm run test:contract` live discovery-тэй
  (share зам, multipart талбар, `share` блок).

## 0.17.0 — 2026-10-15

- **Шинэ entry `@gerege-systems/eid-mongolia-sdk/convert` — Word (.docx / .doc) → PDF хөтөч дотор (0.17.0).**
  - Юу: `wordToPdf(file, { assetsBase, onProgress?, signal?, fileName? })` → `{ pdf, pages, warnings }`;
    `converterStatus({ assetsBase })` → `{ cached, downloadBytes }`; `isWordFile`, `disposeConverter`, `ConvertError`
    (`UNSUPPORTED_ENVIRONMENT`, `NOT_ISOLATED`, `UNSUPPORTED_FILE`, `INPUT_TOO_LARGE`, `ASSETS_UNAVAILABLE`, `CONVERT_FAILED`);
    `warnings[]` = `{ code, …, message }` (`FONT_SUBSTITUTED`, `FONT_FALLBACK`, `PDF_NEAR_LIMIT`, `PDF_TOO_LARGE` — `/pades`
    `prepare`-ийн хязгаартай). Bin `eid-mongolia-convert-assets <хавтас>` — asset-уудыг (manifest.json + `<хувилбар>/`,
    MPL NOTICE, SDK-ийн worker shim) RP-ийн build үед хуулна.
  - Яагаад: иргэн Word баримтад гарын үсэг зурах — файл сервер рүү очихгүй (/pades-ийн зарчим).
  - Хэрхэн: `@matbee/libreoffice-converter@2.7.2` (MPL-2.0, LibreOffice 24.8 WASM) — **optional peerDependency**, зөвхөн
    `/convert` dynamic import хийдэг (Node backend-ийн хэрэглэгчдэд 250 MB нэмэгдэхгүй; ESM-only, хөтчийн entry).
    Том asset (wasm 147 MB, data 100 MB) progress-той Cache Storage-д урьдчилж татагдана; worker (`eid-convert.worker.js`)
    тэднийг `fetch` shim-ээр кэшээс авна — blob URL биш (WebKit 147 MB blob-ийг worker-т уншдаггүй), HTTP кэш биш
    (Firefox 50 MB хязгаар). Нэг worker дахин ашиглагдана; `signal` → worker terminate (`AbortError`), дараагийнх нь кэшээс.
    crossOriginIsolated биш бол шууд `NOT_ISOLATED` (багцын 120 с timeout-ийг хүлээхгүй). Хуудас тоолох нь `/pades`-ийн PDF
    parser-аар (гаралт `prepare`-д уншигдахыг ч баталгаажуулна). Хуваалцсан хязгаар `src/pades/limits.ts` (код үйлдэл өөрчлөгдөөгүй).
  - Хаана: `src/convert.ts`, `bin/convert-assets.mjs`, `bin/eid-convert.worker.js`, `src/pades/limits.ts`, `package.json`
    (exports `./convert`, `bin`, peer), `tsconfig*.json`, `test/convert.test.ts` (хуурамч Worker + Cache Storage),
    `scripts/convert-e2e.mjs` + CI `convert-e2e` (Chromium, WebKit), `test/fixtures/convert/`, README §3e.
- Шалгасан: lint, test (162), test:compat, size:pades (126.8 KB), golden:check; `npm run test:convert-e2e` Chromium ба
  WebKit — хуудасны CSP nonce + `'strict-dynamic'`, worker CSP `script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval'`
  (`'unsafe-eval'`-гүй бол EvalError), sample.docx/.doc → 3 хуудас PDF → `pades.prepare` OK, дахин ажиллуулахад wasm/data
  сүлжээнээс авахгүй, цуцлалт, COEP-гүй хуудас `NOT_ISOLATED`. Firefox шалгаагүй. Linux WebKit (CI) — цуцалсны дараа шинэ worker-ийн init дуусдаггүй тул тэр алхмыг алгасна (macOS WebKit-д болно).

## 0.16.0 — 2026-10-15

- **Баримт/тайлбарын зөрүү (аудит 2026-10-15) + CHANGELOG нэгтгэл, guard.** Код үйлдэлгүй — зөвхөн `RETRYABLE_ERROR_CODES`
  ба `/token/auth/*`-ийн гэрээний байрлал өөрчлөгдсөн (доор).
  - README: upload туслахууд 0.15.0-д устсан (0.14.0 биш); `NO_SIGNING_CERTIFICATE` зөвхөн sign / certificate-choice start
    (`/pdf/sign/prepare` CA-д 2026-10-14-нөөс байхгүй); `/token/auth/*` live discovery-д
    (`endpoints.token.auth_challenge` / `auth_verify`) байгаа; зурагчийн гэрчилгээний үндсэн зам = certificate-choice
    (`CERT` эрх), `person.certificates` (`PKI_READ`) зөвхөн итгэмжлэгдсэн RP-д иргэн 24 цагт нэвтэрсэн үед; аппын доод
    хувилбар: v3 урсгал iOS 2.2.3 (59) / Android 60-аас, сервер албадах доод нь 2026-10-15-нд iOS 2.2.7 / Android 83
    (live `/mobile/app-config`).
  - `src/contract.ts`: `tokenAuthChallenge` / `tokenAuthVerify` → `RP_ROUTES` (гэрээний тест одоо fail-аар шалгана);
    `RP_ROUTES_UNDISCOVERED` хоосон.
  - `src/errors.ts`: `RetryableErrorCode` / `RETRYABLE_ERROR_CODES`-оос `PDF_PREPARE_BUSY`, `DOCUMENT_PENDING` (устсан
    горим A-ийн route), `TSA_UNAVAILABLE`, `LTV_UNAVAILABLE` (CA буцаадаггүй — зөвхөн клиент `PadesError.code`) хасагдсан;
    үлдсэн `RATE_LIMITED`, `STATE_UNAVAILABLE`, `ISSUANCE_PENDING` (CA `server/internal/service/memory`-д шалгасан).
    429/503 + Retry-After нь кодоос үл хамааран `retryable` хэвээр. `REPRESENTATION_REVOKED` = `POST /pdf/signatures`
    ба токены гэрчилгээ олголт; `pdfMaxBytes` дурдлага хасагдсан.
  - `src/sign.ts`: `registerSignature`-ийн алдааны жагсаалт CA `pades_register.go`-ийн бодит кодоор (`PDF_FOREIGN_SIGNATURE`
    CA-аас ирдэггүй — клиент `PadesError`); устсан `memory/pades.go`-ийн лавлагаа → `websign.go` `fileNameFromSession`.
    `src/types.ts` `SessionResult.expiresAt` = CA-ийн утга (0.14.2-оос, auth ч мөн); `src/button.ts` устсан
    `oidc_login.html` лавлагаа; `src/index.ts` багцын нэр.
  - `CHANGELOG.md`: 0.13.0 … 0.15.4 фрагментуудыг хувилбар бүрийн гарчгаар нэгтгэв (tag-ийн commit-оор тулгасан:
    sign-session-gaps → 0.14.1, pades-prior-revision-created → 0.15.2, button-push-disclosure → 0.15.3);
    sign-session-gaps-ийн «CA хугацаа буцаадаггүй» нь 0.14.2-оос (CA !357) хуучирсныг тэмдэглэв.
  - Guard: `scripts/changelog.mjs` (`assemble` / `check-release` / `check-pr`); CI `changelog` job PR-д фрагмент шаардана;
    Release workflow tag-д фрагмент үлдсэн эсвэл `## <version>` гарчиг алга бол publish хийхгүй.
  - Шалгасан: live `https://ca.eidmongolia.mn/.well-known/eid`, `/mobile/app-config` (2026-10-15), CA main `af939ab0`
    эх код; `npm run lint`, `npm test`, `npm run test:contract`.
- **PAdES: харагдах гарын үсэг (сонголттой) + golden v3.**
  - Юу: `PadesPrepareOptions.appearance` (`page`, `x`, `y`, `width`, `height`, `lang`) — сонгосон хуудсан дээр `/Rect`-тэй
    widget (`/F 4`, `/P`, `/Annots`-ийн төгсгөлд), `/AP /N` шахалтгүй form XObject (verify хуудасны Noto Sans фонт, өөрийн
    QR `https://ca.eidmongolia.mn/verify/<docID>/<revIndex>`, нэр/үүрэг/label/огноо, `/Rotate` 0/90/180/270-ийг content
    `cm`-ээр). Байхгүй бол үл харагдах — golden v2-тэй байт-ижил.
  - Яагаад: Go reference (`eid-mongolia-sdk-go` 55bcb0a, `pades/APPEARANCE_SPEC.md`)-тэй native SDK бүр байт-ижил.
  - Хаана: `src/pades/page/appearance.ts` (шинэ), `src/pades/pdf/signature.ts`, `src/pades/page/page.ts` (`fontBodies`,
    `wrapLimit`, `glyphHex` — verify хуудасны байт өөрчлөгдөөгүй), `src/pades.ts` (`PadesAppearance`, шалгалт, `visibleSpec`),
    `scripts/sync-pades-golden.mjs` → tag `pades-golden-v3`, README.
- Шалгасан: golden v3-ийн бүх 17 кейс (15 амжилттай + 2 алдааны) (харагдах 5: `quartz-pdf13-visible`, `-visible-en`, `-visible-second`,
  `-visible-twice`, `quartz-rotated90-visible`) — digest/DTBS/signedAttrs/prepared/output sha256 байт-ижил; appearance-ийн
  REQUEST_INVALID кейсүүд (Go `TestAppearanceRejects`-тэй ижил + docId-гүй гарын үсэгтэй баримт); lint, test, golden:check,
  size:pades (gzip 126.8 KB), test:compat.
- **0.16.0 (BREAKING): `@deprecated` legacy device-link туслахууд хасагдсан.**
  - Юу: `deviceLink`, `openOrShowQR` функц ба `DeviceLinkInput`, `OpenOrShowQROptions` төрлийг `.` болон `/browser`
    entry-ээс хассан. `isMobileUserAgent` / `NavigatorLike` (товч ашигладаг) хэвээр.
  - Яагаад: статик `{deviceLinkBase}?sessionId=…&vc=…` холбоосыг сервер 2026-10-07-нд хассан (`DEVICE_LINK_REQUIRED`) —
    эдгээр туслахаар нээгдсэн session ажиллахгүй. Шилжилтийн хугацаа үлдээхгүй; ямар ч RP хуучин API ашиглахгүй.
  - Шилжих: backend-д `buildDeviceLink` (v3, `deviceLinkInput` / `qrDeviceLinkTicker`), утсан дээр Web2App холбоосыг
    энгийн `<a href>`-ээр.
  - Хаана: `src/devicelink.ts`, `src/index.ts`, `src/browser.ts`, `test/sdk.test.ts`, README.
- Шалгасан: lint, test (browser entry-д `deviceLink`/`openOrShowQR` байхгүйг шалгах тест), test:contract.

## 0.15.4 — 2026-10-15

- **`<eid-login-button>`: `label`, `icon`, `variant="icon"` тохиргоо, `part="icon"` / `part="label"` (0.15.4).**
  - Юу: `label` атрибут — товчны текст (байхгүй бол i18n «eID-ээр нэвтрэх» / «Log in with eID»); `icon="eid|none"` —
    лого харуулах эсэх; `variant="icon"` (эсвэл `label=""`) — зөвхөн лого, 44×44 дөрвөлжин, `aria-label` = `label` /
    i18n текст, хост `aria-label` өгсөн бол түүнийг. Бүгд observed — өөрчлөгдөхөд шууд шинэчлэгдэнэ. Shadow part:
    `button` хэвээр, шинээр `icon` (img), `label` (span). `mountEidLoginButton`-д `label`, `icon`, `variant` сонголт.
  - Хамгаалалт: `icon="none"` + текстгүй хослол хоосон товч үүсгэхгүй — анхдагч текст харагдаж, `console.warn` нэг удаа.
  - Анхдагч харагдах байдал өөрчлөгдөөгүй; шинэ хамаарал үгүй.
- Яагаад: RP-ууд товчны текст, зөвхөн-лого хувилбар, part-аар загварчлах боломж хүссэн.
- Хаана: `src/button.ts`, `test/button.test.ts`, `README.md` §1a (атрибутын хүснэгт, `::part` жишээ).
- Шалгасан: `npm run lint`, `npm test` (151; шинэ 5: label шууд шинэчлэл/lang-аас давуу, icon=none, variant=icon +
  aria-label (i18n / label / хост), icon=none+текстгүй fallback + нэг warn, mount сонголт).

## 0.15.3 — 2026-10-14

- **`<eid-login-button>` цонх: регистрийн дугаарын хэсэг нэг товч болж, ижил цонхонд дэлгэгдэнэ; VC том/тод, countdown VC-ийн доор (0.15.3).**
  - Юу: QR цонхонд ил байсан регистрийн input + «Мэдэгдэл илгээх» маягтыг «Регистрийн дугаараар нэвтрэх» outlined товч
    (chevron) болгов. Дарахад ижил цонхонд доошоо дэлгэгдэнэ (`aria-expanded`/`aria-controls`, input руу focus), дахин
    дарахад хураагдана; хураасан үед `inert` + `visibility: hidden` (Tab очихгүй). Өндрийн анимэйшн `grid-template-rows`
    200ms, `prefers-reduced-motion` үед үгүй. QR, код, poll дэлгэгдсэн үед ч хэвээр. Push илгээсний дараах төлөв ижил цонхонд.
  - VC: «Баталгаажуулах код» шошгын доор 2rem, 700, monospace tabular цифр, `--eid-fg` (QR ба push төлөвт ижил).
  - Countdown: VC-ийн шууд доор «Хүсэлтийн хугацаа: m:ss» (en: «Request expires in:»), сүүлийн 30с `--eid-warning-fg`,
    0 → хугацаа дууссан төлөв (дахин оролдох). Дэлгэц уншигчид минут тутам л зарлана (`N минут үлдлээ`).
  - Дизайн, токен, лого, dark mode, trigger товч, мобайл Web2App — өөрчлөгдөөгүй. Шинэ токен үгүй, шинэ хамаарал үгүй.
- Яагаад: RP-ийн нэвтрэх цонх (Nexus) дээрх урсгалтай нийцүүлэх — нэг цонх, push сонголт нэг товч.
- Хаана: `src/button.ts`, `test/button.test.ts`, `README.md` §1a хүснэгт.
- Шалгасан: `npm run lint`, `npm test` (136; шинэ: disclosure aria/focus/inert/reduced-motion, countdown байрлал/формат/минутын
  зарлал/≤30с өнгө, en мөр); headless Chromium screenshot — desktop 1440 + mobile 390, light/dark, QR/дэлгэгдсэн/push төлөв,
  en ≤30с. `dist/button.js` gzip 22.7 → 23.4 KB (CI-д /button-ийн хязгаар байхгүй; /pades 300 KB хязгаарт хамааралгүй).

## 0.15.2 — 2026-10-14

- **0.15.2 — `createEidLogin`: регистрийн oracle хаалт (decoy + pushFloorMs), OCSP цуцлалт, аудитын hook (Go v0.3.2-тэй ижил).**
  - **G1 (Critical) — бүртгэлийн oracle.** Push start eID-ийн татгалзалд (танихгүй дугаар) 502, бүртгэлтэйд 200 өгдөг,
    хугацааны доод хязгааргүй байсан — нэвтрээгүй хэн ч регистр eID-д бүртгэлтэй эсэхийг шалгаж болох байв. Одоо eID-ийн
    өөрийн JSON 4xx (`ApiError`, 429-ээс бусад; 401/403 нь тусдаа алдаа) → decoy session: бодит хариутай ижил
    `{mode, vc (5 оронтой), expiresIn}`, ижил cookie, `status` нь eID-ээс асуулгүй `pollMs`-ийн хугацаанд барьж PENDING →
    TTL-ийн дараа EXPIRED. Push start-ийн хариу бүр (бодит, decoy, 502) ≥ `pushFloorMs` (анхдагч 1000; `signal` тасарвал
    зогсоно — `EidLoginRequest.signal`, `handle(Request)` автоматаар). 5xx / холболт / JSON бус 4xx (proxy) / 401 / 403 →
    502, 429 → 429 (eID порталын `HandleEIDStartByNationalID`-тэй ижил). Хязгаар decoy-д ч үйлчилнэ. Push-ийн CA `TIMEOUT` → `EXPIRED` (decoy-той ижил төгсгөл). Унтраах:
    `decoy: false`, `pushFloorMs: 0` (анхааруулгатай).
  - **G2 (High) — цуцлалт.** `finish` нь `validateAuth`-ийн дараа гэрчилгээг AIA OCSP-оор шалгана (`revocation`, анхдагч
    шинэ `ocspRevocationChecker()`). revoked / unknown → FAILED `VALIDATION` (500 биш); хариугүй → soft-fail (порталын
    `EID_OCSP=soft`: зөвшөөрч onError-оор анхааруулна, `identity.revocation = "unchecked"`), `revocationMode: "hard-fail"`
    → FAILED. `revocation: false` — унтраана. Шинэ: `ocspRevocationChecker` (pades/ltv-ийн OCSP задлагч; олгогч/
    OCSPSigning responder, serial, thisUpdate [−48ц, +5мин], nextUpdate, 2 с timeout, redirect-гүй, 16 KiB, good 5 мин
    кэш), `ResponseValidator.checkRevocationWith`, `EidLoginIdentity.revocation`.
  - **G3 (Medium) — аудит.** `onEvent({kind, sessionId, meta})`: `push_sent` (meta `decoy`), `push_limited`, `refused`,
    `expired`, `unverified` (`reason`), `flow_refused`, `success` (`flow`, `revocation`), `failed` (`endResult`).
    Регистрийн дугаар биш `pushKey` = HMAC-SHA256(`auditKey`, дугаар); токен/нууц орохгүй. Hook-ийн алдаа onError руу.
    Шинэ төрөл: `EidLoginEvent`, `EidLoginEventKind`.
- Хаана: `src/login.ts`, `src/ocsp.ts`, `src/validator.ts`, `src/index.ts`, `test/login.test.ts`,
  `test/fixtures/ocsp.json` (Go x/crypto/ocsp-оор үүсгэсэн CA/leaf/хариу, тогтмол цагтай), `README.md` §1a, §Аюулгүй байдал,
  `package.json` 0.15.2.
- Шалгасан: decoy хэлбэр/cookie/UUID v4/vc, status PENDING eID-ээс асуулгүй → EXPIRED, event-д decoy, meta-д регистр алга;
  floor 1000 мс `mock.timers`-ээр (999 мс-д хариугүй, 1000-д хариутай; бодит, decoy, 502); тасалдал → 502; `decoy: false`;
  хязгаар decoy-д; revoked / checker алдаа / hard-fail → FAILED VALIDATION; анхдагч → unchecked; good; false → skipped;
  `ocspRevocationChecker` good / revoked / unknown→revoked / хуучин ба ирээдүйн thisUpdate / 5xx / issuer алга / буруу
  issuer / кэш; refused / failed / expired / unverified / flow_refused; hook алдаа. `npm run lint`, `npm test` (141),
  `test:compat`, `test:contract`, `golden:check`, `size:pades`.
- **PAdES бүртгэл: горим A-ийн өмнөх гарын үсэгтэй баримт + `created` (0.15.2).**
  - Юу: горим A-аар (CA угсарсан) эхэлж зурагдсан баримтад хөтчөөр нэмж зурахад `registerSignature` 409
    `PRIOR_MISMATCH` авдаг байв — SDK `priorRevisionSha256`-ийг тооцдоггүй, бүх өмнөх мөрийг CMS-ээр илгээдэг. CA өмнөх мөр
    бүрийг өөрийнх нь түлхүүрээр таньдаг (клиент — `cms_sha256`, горим A — `sig_rev_sha256` = `sha256(doc[0 :
    ByteRange[2]+ByteRange[3]])`; CA `persistence/models.go` `PDFPrior.Covers`, `pades_finalize.go` `sha256(signed)`), файлаас
    аль нь болохыг ялгах боломжгүй (профайл 1:1).
  - Засвар: `pades.complete()` → `priorRevisionSha256[]` (`priorCmsSha256`-тай ижил дараалал); `registrationFromCompleted`
    → `priorSignatures` (SDK-д л, CA руу илгээхгүй); `registerSignature` эхлээд бүгдийг CMS-ээр, `PRIOR_MISMATCH` бол эхний k-г
    revision-оор (k = 1…n), n ≤ 4 бол бүх хослол. `priorRevisionSha256` гараар өгвөл хуучин зан.
  - `RegisterSignatureResult.created` — 201 → true, 200 (давталт) → false (`Http.postWithStatus`).
- Хаана: `src/pades.ts`, `src/pades/precheck.ts` (`signatureCMSList` → `{cms, end}`), `src/sign.ts`, `src/http.ts`,
  `src/index.ts` (`PriorSignature`), README.
- Шалгасан: golden `*-second` кейс — `priorRevisionSha256` = өмнөх кейсийн `sigRevSha256`; `pades-session.test.ts`
  (created true/false, PRIOR_MISMATCH → 2/4 оролдлого, өөр алдаа шууд, гараар ангилсан үед оролдохгүй); lint, test,
  test:contract, golden:check, size:pades.
- Үлдсэн: native SDK (Swift/Kotlin/.NET)-д ижил засвар тусдаа.

## 0.15.1 — 2026-10-14

- **0.15.1 — «eID-ээр нэвтрэх»: rateLimit анхдагч алдагддаг байсан, dark accent хатуу байсан (demo интеграцаас).**
  - **rateLimit:** өөрийн `rateLimit` өгөхөд анхдагч push хязгаар (нэг дугаарт 3/мин, MFA fatigue) чимээгүй унтардаг байв.
    Одоо объект `{ start?, push? }` анхдагчтай нэгтгэгдэнэ (өгсөн төрөл дарна, өгөөгүй нь анхдагчаараа; утга
    `{ limit, windowMs }` | функц | `false`); функц хэлбэр анхдагч ДЭЭР нэмэгдэнэ. `defaultRateLimit` export.
    Буруу түлхүүр/утга → `createEidLogin` throw. Go v0.3.1-тэй ижил утга.
  - **Dark токен:** `<eid-login-button>`-ий dark palette `:host`-д хатуу (`--eid-accent: oklch(0.64 0.15 259)` г.м.)
    тодорхойлогддог тул хуудасны `:root`/эцгийн `--eid-*` үйлчилдэггүй байв. Нийтийн `--eid-*` одоо зөвхөн оролт
    (дотоод `--_eid-*`): хоёр theme-д үйлчилнэ, `--eid-<нэр>-dark` dark-д давуу, анхдагч нь fallback. README-д light/dark
    бүрэн хүснэгт.
- Хаана: `src/login.ts`, `src/index.ts`, `src/button.ts`, `README.md` §1a, `package.json` 0.15.1.
- Шалгасан: `test/login.test.ts` (зөвхөн start өгөхөд push 3/мин идэвхтэй; функц хэлбэр анхдагчийг унтраахгүй; push
  дарах {limit}/функц/false; start window; defaultRateLimit frozen; буруу тохиргоо throw), `test/button.test.ts`
  (shadow-д нийтийн `--eid-*` тодорхойлолтгүй, 17 токен light/dark fallback гинж); `npm run lint`, `npm test` (132).

## 0.15.0 — 2026-10-14

- **BREAKING (0.15.0): клиент талын PAdES — PDF eID-ийн сервер рүү очихгүй.** Шийдвэр (2026-10-14): CA зөвхөн hash-д
  гарын үсэг зуруулна; PDF-ийг RP тал угсарна (Smart-ID / DigiDoc загвар). PDF upload туслахууд шилжилтгүйгээр
  **устсан** (тэдгээрийг ашигладаг RP алга, CA endpoint-ууд мөн устна): `EidClient.pdf` / `PdfApi` (`prepare`, `document`,
  `documentVerified`, `tokenPrepare`, `tokenFinalize`, `tokenDocument`), `DEFAULT_PDF_TIMEOUT_MS`, `DEFAULT_PDF_MAX_BYTES`,
  `ClientConfig.pdfTimeoutMs` / `pdfMaxBytes`, `Pdf*Input` / `Pdf*Session` / `PdfSignerRef` төрлүүд, `SessionResult.pdf` +
  `PdfSessionBlock` / `PdfSigner` / `PdfDocumentStatus`, `Http.postMultipart` / `Http.getBytes`, `RP_ROUTES.pdfPrepare` /
  `pdfDocument`, `RP_ROUTES_UNDISCOVERED.pdfToken*`.
- **Шинэ subpath `@gerege-systems/eid-mongolia-sdk/pades` — НАТИВ TypeScript (WASM-гүй).** Хэрэглэгчийн шийдвэр
  (2026-10-14 ~22:00): Go core-ийн WASM (8 MB) татгалзсан → платформ бүр жижиг натив SDK, хатуу conformance suite-ээр
  нэгтгэнэ. `prepare(pdf, opts) → {dtbs, digest, docId, state}`, `complete(state, signature, opts) → {pdf, cms, docId,
  outSha256, inSha256, hasPage, pageSha256, revIndex, sigRevSha256, priorCmsSha256, signerCert}`, `PadesError` (тогтвортой
  `code`, `retryable`), `PROFILE_VERSION` / `profileVersion()`. Хэрэгжүүлэлт `src/pades/`: digitorus/pdf-тэй ижил
  зан төлөвтэй PDF уншигч (xref table/stream, object stream, /Prev, жижиг inflate), incremental бичигч (шахалтгүй xref
  stream), гарын үсгийн revision, DSS revision, verify хуудас (PAGE_SPEC — mn/en, өөрийн QR, Noto Sans asset), DER
  бичигч/уншигч, signedAttrs (+claimedRole), CMS угсралт, RFC 3161 TSA, OCSP/CRL (WIRE.md), PRECHECKS.md-ийн хөнгөн
  шалгуур. Бүрэн validator ба `verify` энд **байхгүй** (Go backend SDK-д). Хөтөчид AIA/CDP `http://` → `https://` зөвхөн
  eID allowlist-д; үндэсний CRL `crl.eidmongolia.mn` толин хуулбараас. Node ≥ 18 (global crypto-гүйд `node:crypto`) ба
  хөтөч; хөтчийн bundle 123 KB gzip.
- **Backend:** `eid.signPdfDigest` / `sign.pdfDigest({dtbs, fileName, signer, flow, onBehalfOf})` — CA-ийн одоогийн
  `/signature/{notification|device-link}/{etsi|document}` session (`RAW_DIGEST_SIGNATURE`, `sha256WithRSAEncryption`,
  «Баримтад гарын үсэг зурах: <fileName>»). `eid.registerSignature` / `sign.registerSignature` → `POST /pdf/signatures`
  (бие нь CA `dto.PDFSignatureRegisterRequest`-тэй яг ижил — `changelog.d/2026-10-14-pades-register-dto-engines.md`).
  `Representation.claimedRole`. `RP_ROUTES.signDeviceLinkEtsi` / `signDeviceLinkDocument`.
- Conformance: `scripts/sync-pades-golden.mjs` Go reference-ийн golden-ийг (tag `pades-golden-v2`, `6437f14`) ба фонт/гинжийн
  asset-ийг хуулна; CI `npm run golden:check` (бэхэлсэн commit-тэй байт-ижил), `npm run size:pades` (≤ 300 KB gzip),
  Node 18 job (golden 2 тохиолдол ESM+CJS).
- Шалгасан: `test/pades-golden.test.ts` — golden-ийн 12 тохиолдол бүгд (хуудастай mn/en, хуудасгүй, xref table / object
  stream / linearized, хоёр дахь гарын үсэг + claimedRole, PDF_FOREIGN_SIGNATURE, PDF_ENCRYPTED): digest, DTBS,
  signedAttrs, prepared/page sha256, ByteRange, docId ба complete-ийн БҮТЭН гаралт (outSha256, CMS, sigRev, priorCms) Go-той
  байт-ижил; `test/pades-unit.test.ts` (алдааны кодууд, хөтчийн https upgrade, үндсэн entry pades-гүй);
  `test/pades-session.test.ts`; Node 18.20.8 smoke; Chrome headless-д golden 12/12 (гараар, CI-д биш); `npm run lint`,
  `npm test`.
- **`registerSignature` бие = CA `dto.PDFSignatureRegisterRequest`** (CA main `d948fdd4`, !355; docs/PADES_CLIENT_SIDE.md
  §4.3/§4.3.1). CA `DisallowUnknownFields` хэрэглэдэг тул `hasPage` хасагдсан; талбарууд яг `docID, revIndex, medium,
  sessionID?, cms, fileName, inSha256, pageSha256?, sigRevSha256, outSha256, priorCmsSha256?, priorRevisionSha256?,
  onBehalfOf?, signerEtsi?` (DTO-ийн дарааллаар). `RegisterSignatureInput` нь DTO-ийн нэртэй (`sessionID`, `signerEtsi`,
  `priorRevisionSha256` нэмэгдсэн; `inSha256` заавал, `pageSha256` revIndex 1-д заавал; `cms` — DER эсвэл base64, ≤ 28 672 байт;
  prior-уудын тоо = revIndex − 1). Шинэ: `registrationFromCompleted(done, {fileName, sessionID?, …})` (`pades.complete()`-ээс),
  `buildRegisterBody`, `PDF_SIGNATURE_REGISTER_FIELDS`; хариунд `registeredAt`. `/pdf/signatures` discovery-д орсон тул
  `RP_ROUTES.pdfSignatures`.
- **`engines.node` ≥ 18** — бүх entry (`.`, `/browser`, `/button`, `/pades`) Node 18 / 20 / 22-д ажиллана. CI `node-compat`
  матриц: `npm test`-ийн тестүүдийг type stripping-гүй хувилбараар (`scripts/test-compat.mjs`, `npm run test:compat`) ба
  `/pades` ESM/CJS smoke. README-д хамгийн бага хувилбар.
- Шалгасан: `test/pades-session.test.ts` (бие ↔ CA DTO-ийн JSON tag/omitempty, `registrationFromCompleted`, алдаа),
  `npm run test:contract` (live discovery: `pdfSigning.clientSide.register`, `endpoints.pdf.signatures`-ийн талбарын жагсаалт
  ↔ `PDF_SIGNATURE_REGISTER_FIELDS`), Node 18.20.8 / 20.20.2 / 22.23.3 дээр 127/127, `npm run lint`, `npm test`.

## 0.14.2 — 2026-10-14

- **0.14.2 — CA !357 (fd3acf14, прод 2026-10-14)-тэй нийцүүлэв.**
  - `expiresAt`: session start хариуны CA-ийн `expiresAt` (RFC 3339)-ийг авна — sign / certificate-choice (push,
    device-link, linked) ба auth (push, device-link). Талбаргүй (хуучин CA) үед sign/cert-choice-д өмнөх тооцоолол
    (`signSessionTtlMs`), auth-д undefined. `startExpiry`, `parseExpiresAt` export.
  - Typed алдаа (`ApiError`-ийн дэд анги — хуучин `instanceof ApiError` хэвээр): `NoSigningCertificateError` (409
    `NO_SIGNING_CERTIFICATE`), `CertChoiceInvalidError` (409 `CERT_CHOICE_INVALID`), `RequestInvalidError` (400
    `REQUEST_INVALID`).
- Хаана: `src/types.ts`, `src/sign.ts`, `src/auth.ts`, `src/errors.ts`, `src/http.ts`, `src/index.ts`, `README.md`.
- Шалгасан: `test/session-start.test.ts` (CA expiresAt / fallback / typed алдаа); `npm run lint`, `npm test`.

## 0.14.1 — 2026-10-14

- **0.14.1 — «eID-ээр нэвтрэх» товч/backend-ийн засвар (demo интеграцаас ирсэн 6 асуудал).**
  - **Фонт:** shadow CSS-ийн `font: 500 1rem/1.25 inherit` / `font: 1rem/1.5rem inherit` хүчингүй shorthand байсан тул
    мөр бүхэлдээ хаягдаж товч/input UA-ийн анхдагч фонтоор харагддаг байв → `font-family: inherit` + тодорхой
    `font-size`/`line-height`; `button, input { font-family: inherit }`.
  - **Theme:** `theme="auto|light|dark"` (`mountEidLoginButton({ theme })`); auto = `html[data-theme]` → `html.dark/.light`
    → `prefers-color-scheme`, MutationObserver + matchMedia-аар шууд дагана, салгахад зогсоно. `resolveEidTheme` export.
    `--eid-*` хувьсагчдыг README-д бүрэн жагсаав.
  - **Клиент IP:** `handle(Request)` IP авдаггүй тул `start:<ip>` хязгаар ажилладаггүй байв → `trustProxy` (true | hop тоо;
    XFF баруунаас n, эсвэл X-Real-IP) ба `getClientIp(req)`; аль нь ч үгүй бол `onError`-оор нэг удаа анхааруулна.
    `forwardedClientIp` export.
  - **onSuccess:** `EidLoginIdentity.sessionId` нэмэв (documentNumber, certificateDerB64 байсан) — RP дараагийн алхамд
    (гарын үсэг, гэрчилгээ холбох) ашиглана. Tx нь onSuccess-оос өмнө атомар устгагдах (нэг удаа) хэвээр — баримтжуулав.
  - **Docs:** eID аппын доод хувилбар (iOS 2.2.3 (59), Android 2.2.3 (60); сервер legacy-г 10-07-нд хассан, app-config
    min iOS 2.2.7 / Android 83 — 10-14 шалгасан), Redis store жишээ (`ioredis`, SDK хамааралгүй).
- Хаана: `src/login.ts`, `src/button.ts`, `src/index.ts`, `README.md` §1a, `package.json` 0.14.1.
- Шалгасан: `test/login.test.ts` (sessionId/documentNumber/cert, onSuccess үед store хоосон, forwardedClientIp,
  handle + trustProxy/getClientIp/анхааруулга), `test/button.test.ts` (фонтын дүрэм, theme атрибут/auto/observer,
  mount theme); `npm run lint`, `npm test`.
- **Sign session-ий дутуу хэсгүүд (client-side PAdES)** — 0.14.1-д гарсан (PR #22 version өсгөөгүй; 0.14.1
  release-д орсон). Портал HASH sign (RAW_DIGEST_SIGNATURE, digest = 32 байт DTBS)-д
  олсон дутуу — Go SDK `feat/sign-session-gaps`-тэй ижил:
  - **Device-link sign:** `sign.deviceLinkByEtsi` / `deviceLinkByDocument` (`POST /signature/device-link/{etsi|document}/…`)
    — `initialCallbackUrl`, `interactions`, `fileName`, `onBehalfOf`, RAW_DIGEST параметрүүд. `deviceLinkInput(s, type,
    lang)` — auth/sign/cert холбоосын `buildDeviceLink` оролтыг session-оос угсарна. `SignContext`
    (`NotificationSession.sign`, `DeviceLinkSession.sign`).
  - **Certificate-choice:** `sign.certificateChoiceByEtsi`, `sign.certificateChoiceDeviceLink` (зөвхөн QR — CA-ийн хүсэлт
    callback авдаггүй), `validator.validateCertificateChoice` → `Signer{certificate, documentNumber, certChoiceSessionId}`.
  - **Signer-ээр зурах:** `sign.digestForSigner` (`/signature/notification/linked/{documentNumber}` + `linkedSessionID`,
    cert choice-гүй бол `/notification/document/…`), `sign.deviceLinkForSigner` (`/signature/device-link/document/…`).
    Олон утастай иргэнд etsi-ээр эхлүүлбэл өөр утас зурж CMS эвдэрдэг тул documentNumber-аар л. Анхдагч
    `sha256WithRSAEncryption` + SHA-256; digest-ийн уртыг хүсэлтээс өмнө шалгана.
  - **`ValidateSignOptions.expectedAlgorithm`** — хүссэн RSA алгоритмаас өөр хариу (ж: PKCS#1 хүссэнд rsassa-pss) →
    `ValidationError`; хуучин threshold-ECDSA-ийн `ecdsa-with-SHA256` зөвхөн EC P-256 + SHA-256 үед.
    **`expectedCertificate`** — certificate-choice-ийн гэрчилгээнээс өөрөөр зурсан бол татгалзана.
  - **`expiresAt`** (ms epoch) — тухайн үед CA session start хариунд хугацаа буцаадаггүй байсан тул sign / cert-choice
    session-д хүсэлтээс өмнөх цаг + `signSessionTtlMs` (анхдагч `DEFAULT_SIGN_SESSION_TTL_MS` = 600000 = CA `EID_SIGN_SESSION_TTL_SECONDS`;
    CA админ 60–1800с болгож болно). `sessionExpiry` туслах. 0.14.2-оос CA (!357) `expiresAt` буцаадаг болсон тул
    SDK түүнийг авна; энэ тооцоолол зөвхөн талбаргүй (хуучин) CA-д.
  - 5 шинэ зам `RP_ROUTES`-д (live `/.well-known/eid`-д бүгд бий).
  - Хаана: `src/sign.ts`, `src/validator.ts` (precheck → `sessionDone` + `leafOf`), `src/devicelinkv3.ts`, `src/types.ts`,
    `src/contract.ts`, `src/client.ts`, `src/index.ts`, README §3.
- Шалгасан: `test/sign-gaps.test.ts` (device-link body/зам/deviceLinkInput байт-ижил, expiresAt, cert choice body
  түлхүүрүүд, validateCertificateChoice, digestForSigner linked/document/device-link + буруу оролтод хүсэлт явахгүй,
  expectedAlgorithm/expectedCertificate). `npm run lint`, `npm test` (104/104), `npm run test:contract` — RP-API зам
  ✔. OIDC шалгалт улаан: live `login.eidmongolia.mn/.well-known/openid-configuration` 2026-10-14 ~13:30 UTC-аас 404
  (CA талын төлөв — main-ийн 11:48 UTC-ийн run ногоон байсан; энэ PR OIDC-д хүрээгүй).

## 0.14.0 — 2026-10-14

- **BREAKING (0.14.0): OIDC client хасагдсан; «eID-ээр нэвтрэх» = нэг товч + backend урсгал RP-API дээр.** eID-ийн
  OIDC provider (`login.eidmongolia.mn`) хасагдсан (2026-10-14 шийдвэр) тул `EidOidcClient`, `EidOidcError`,
  `EID_OIDC_ISSUER`, `EID_ACR_*`, `pkceChallenge` ба OIDC төрлүүд, `src/oidc.ts`, `test/oidc.test.ts`, contract-ийн
  openid-configuration шалгалт (`OIDC_EXPECT`, `ID_TOKEN_CLAIMS`) хасагдсан — прод дээр 404 болж `contract` job улаан
  байсан. Оронд нь Smart-ID RP-үүдийн хэв маяг:
  - `createEidLogin({ client, onSuccess, callbackUrl, store?, rateLimit?, … })` — `POST /auth/eid/start` (qr | push),
    `GET /auth/eid/start?mode=web2app` (302 → eID апп, буцах хөтчийн `retScheme`/`retPkg` hint UA-аас), `GET
    /auth/eid/status` (PENDING + секунд тутмын QR / WAIT_CALLBACK / OK / FAILED / EXPIRED), `GET /auth/eid/callback`
    (Web2App, `userChallengeVerifier`). `handle(Request)` (Next.js/Web-standard) ба `handleRequest` (Express г.м.).
    Төлөв серверт (`EidLoginStore`, анхдагч санах ой), хөтчид HttpOnly cookie (`<sessionId>.<binding>`); callback зөвхөн
    эхлүүлсэн хөтчид (login CSRF); JSON-only POST + `Sec-Fetch-Site`; push-д анхдагч 3/мин нэг дугаарт; иргэн зөвхөн
    `validateAuth` (QR / Notification / Web2App+verifier)-ийн дараа `onSuccess`-д (`EidLoginIdentity`).
  - `@gerege-systems/eid-mongolia-sdk/button` — `<eid-login-button start-url status-url lang mode success-url>` ба
    `mountEidLoginButton`: desktop → цонх (QR + регистрээр push, хугацаа, сүлжээ тасрах/QR хуучрах), утас → Web2App
    навигаци; `eid-login-success` / `eid-login-error`; mn/en; focus trap, Esc, aria-live. eID нэвтрэх хуудасны
    дизайн (лого, токен, light/dark). Гадны хамааралгүй — `src/qr.ts` (byte, ECC M, v1–40).
  - `EidClient.rpName` (нэмэлт). `tsconfig.button.json` (DOM lib зөвхөн товчинд).
- Хаана: `src/login.ts`, `src/button.ts`, `src/qr.ts`, `src/logo.ts`, `src/index.ts`, `src/contract.ts`, `README.md` §1a.
- Шалгасан: `test/login.test.ts` (eID-г fetchImpl-ээр дуурайж: QR/push/Web2App, cookie binding, CSRF, rate limit,
  FAILED/VALIDATION, нэг удаагийн onSuccess), `test/button.test.ts` (jsdom: төлөв бүр, event, Esc/Tab, утасны навигаци),
  `test/qr.test.ts` (jsQR-аар буцааж уншина). `npm run lint`, `npm test` (106/106), `npm run test:contract` (live) ногоон.

## 0.13.0 — 2026-10-14

- **OIDC: `mtls_endpoint_aliases` (RFC 8705 §5)** — 0.13.0. `login.` хост mTLS хийдэггүй тул `require_mtls`-тэй RP
  code солиход `login.eidmongolia.mn/oauth2/token` дээр `401 invalid_client` авдаг байв. CA !347 discovery-д
  `mtls_endpoint_aliases.token_endpoint` (`https://rp.eidmongolia.mn/oauth2/token`, RP client cert шаардана) нэмсэн.
  `EidOidcDiscovery.mtls_endpoint_aliases?: Record<string, string>`; `EidOidcClientConfig.useMtlsEndpointAliases`
  (анхдагч `false`) — `true` + alias байвал token хүсэлт alias руу; alias алга бол `token_endpoint` руу буцна; alias
  https биш бол `discovery_failed`. `EidOidcClientConfig.dispatcher` (undici `Agent`, RP-API client-ийнхтэй ижил) —
  OIDC-ийн бүх fetch-д. README: «mTLS-тэй RP». Хаана: `src/oidc.ts`, `test/oidc.test.ts`.
- Шалгасан: `test/oidc.test.ts` — флагтай → alias, флаггүй → `token_endpoint`, alias алга → fallback, `http://` alias →
  `discovery_failed` (token хүсэлт явахгүй), `dispatcher` fetch-д дамжина. `npm run lint`, `npm test`.

## 0.12.1 — 2026-10-14

Эрхийн төрөл ба эх үүсвэрийн нэр (`rightTypeLabel`, `sourceLabel`, CA !344) — Go SDK 0.1.5-тай ижил, additive:

- **`rightTypeLabel` / `sourceLabel`** (CA !344, additive) — `Representation.rightTypeLabel?: string`,
  `Representation.sourceLabel?: string` (`getRepresentations`) ба session-ий `OrgResult.rightTypeLabel?: string`
  (`onBehalfOf`; тэнд `source` байхгүй). Эрхийн төрөл (ADMIN → «Админ» / Administrator, MANAGER → «Гарын үсэг зурагч» /
  Signatory) ба эх үүсвэрийн (REGISTRY → «Улсын бүртгэл» / State registry, MANUAL → «Захирал нэмсэн» / Added by the
  director) хүнд харуулах нэр, CA нэг газраас (`orgrole.RightTypeLabel` / `SourceLabel`, CA `docs/ORG_LOGIN.md` §4а);
  хэл нь `roleLabel`-тэй ижил (`language` → `Accept-Language`). Клиент `rightType`/`source` кодыг өөрөө орчуулахгүй.
  Хуучин CA-д талбар байхгүй (`undefined`). README: «roleLabel / rightTypeLabel / sourceLabel». Go SDK 0.1.5-тай ижил.
- Шалгасан: `test/portal-gaps.test.ts` — representations / session `onBehalfOf` decode, хуучин хариунд байхгүй.
  `npm run lint`, `npm test`.
- **Тест:** `qrDeviceLinkTicker` тест тогтмол 30 мс хүлээгээд ≥ 3 tick шаарддаг байсан тул GitHub runner дээр 2 tick-ээр
  тогтвортой унаж байв (PR #16-ийн CI 3 удаа, кодын өөрчлөлттэй холбоогүй). Одоо 3 tick хүртэл (≤ 2 с) хүлээнэ;
  SDK-ийн код өөрчлөгдөөгүй. Шалгасан: `npm run lint`, `npm test`.

## 0.12.0 — 2026-10-14

Албан тушаалын нэр (`roleLabel`, CA !339) — Go SDK 0.1.4-тэй ижил, additive:

- **`roleLabel`** (CA !339, additive) — `Representation.roleLabel?: string` (`getRepresentations`) ба session-ий
  `OrgResult.roleLabel?: string` (`onBehalfOf`): албан тушаалын хүнд харуулах нэр, CA нэг газраас (`server/internal/orgrole`,
  CA `docs/ORG_LOGIN.md` §4а) өгнө. `role` нь машин утга (`ceo` / `founder` / `stakeholder` эсвэл MANUAL текст) —
  клиент өөрөө орчуулахгүй, `roleLabel`-ийг харуулна. Хуучин CA-д талбар байхгүй (`undefined`).
- **`ClientConfig.language`** — дуудлага бүрд `Accept-Language` (`"mn"` | `"en"`); анхдагч илгээхгүй (сервер mn).
- Шалгасан: `test/portal-gaps.test.ts` — representations / session `onBehalfOf`-ийн `roleLabel` decode, хуучин хариунд
  байхгүй; `language` → `Accept-Language`, анхдагч/хоосон үед header алга. `npm run lint`, `npm test`, `npm run test:contract` (live).

## 0.11.0 — 2026-10-14

Порталын (eid-mongolia-mn !140) SDK шилжилтийн үлдэгдэл — Go SDK 0.1.3-тэй ижил:

- **Validator гинж — RFC 5280 замын шалгалт** (аюулгүй байдал, High; Go SDK 0.1.3-ийн `x509.Certificate.Verify`-тэй
  ижил дүрэм). Өмнө нь гинж зөвхөн нэр + гарын үсэг + `CA:TRUE`-г шалгадаг байсан: pathLenConstraint, CA-ийн
  keyCertSign, CA-ийн хугацаа, EKU (завсрын CA-ийн EKU), үл таних critical extension шалгагддаггүй байв. Одоо замыг
  backtracking-тай угсарч issuer нэр + AKI/SKI + гарын үсэг, `CA:TRUE`, KeyUsage тавьсан бол keyCertSign, pathLen,
  хугацаа (leaf-ийн хугацаанд хавчсан мөч, `clockSkewMs`), EKU (auth → clientAuth, sign → emailProtection — CA
  `ca_profile.go`; CA-д EKU байвал түүнд багтах), critical extension шалгана. **Name constraints**-ийг Node-оор
  найдвартай үнэлэх боломжгүй тул гинжинд байвал fail-closed (CA-ийн бодит 01–04-т алга). `allowedIssuerSkis`,
  `checkKeyUsage`, revocation hook — хэвээр, гинжийн дараа. **Зан төлөвийн өөрчлөлт:** EKU-г `checkKeyUsage`-ээс үл
  хамааран шалгана — гарын үсгийн (emailProtection-only) гэрчилгээ `validateAuth`-д татгалзагдана.
  Шинэ хамааралгүй (`node:crypto` + DER задлагч).
- **`ClientConfig.pdfMaxBytes`** (`DEFAULT_PDF_MAX_BYTES` = 64 MiB) — `pdf.document` / `pdf.tokenDocument` (өмнө нь
  хязгааргүй); хэтэрвэл **`ResponseTooLargeError`** (`op`, `limit`). JSON хариу 4 MiB-ээс хэтэрвэл мөн
  `ResponseTooLargeError` (өмнө нь хязгааргүй). `Http.getBytes(path, timeoutMs?, maxBytes?)` — нэмэлт параметр.
- **`RepresentationsResponse.raw`** — `getRepresentations`-ийн түүхий JSON.
- **USB токены PAdES:** `pdf.tokenPrepare` (multipart, токены SIGN гэрчилгээ + `onBehalfOf`), `pdf.tokenFinalize`
  (түүхий r||s 64 байт), `pdf.tokenDocument` — CA `docs/PADES_SIGNING.md` §16.5, `TOKEN_CERT.md`. Замууд CA-д бий ч
  `/.well-known/eid`-д алга тул `RP_ROUTES_UNDISCOVERED` (гэрээний тест WARN).
- Шалгасан: CA-ийн бодит гинж (01→02→03→04) ба бодит иргэний AUTH/SIGN (RSA + токены EC) гэрчилгээнүүд энэ гинжийн
  логикоор амжив, serverAuth-аар татгалзав (репод оруулаагүй — хувийн мэдээлэлтэй); `test/chain.test.ts`: бодит профайлын
  хуулбар гинж амжина; pathLen / завсрын EKU / CA:false / keyCertSign-гүй / хугацаа дууссан завсрын / буруу root / MDDC
  дутуу / name constraints / үл таних critical extension → татгалзана; бодит нийтийн 04 ← 03. `npm run lint`,
  `npm test`, `npm run test:contract` (live).

## 0.10.0 — 2026-10-14

Порталыг (eid-mongolia-mn) Go SDK руу шилжүүлэхэд илэрсэн дутагдлууд — бүгд additive (Go SDK 0.1.2-той ижил):

- **`SessionResult.person`** (CA `person` блок: `firstName` / `lastName` (эцгийн) / `familyName` (ургийн овог), `…En`,
  `civilId`, `regNo`, `birthDate`, `gender`, `geID`), **`.tokenCertificate`**, **`.raw`** (түүхий JSON);
  `personMatchesCertificate(person, subject)` — person блок гарын үсэгт ордоггүй тул `PNOMN-<civilId>` тулгалт.
- **`ApiError` / `ForbiddenError`: `retryAfterMs`** (Retry-After секунд эсвэл HTTP-огноо) **+ `headers`**;
  `ApiError.retryable`, `RETRYABLE_ERROR_CODES` (`PDF_PREPARE_BUSY`, `DOCUMENT_PENDING`, `TSA_UNAVAILABLE`,
  `LTV_UNAVAILABLE`, `RATE_LIMITED`, `STATE_UNAVAILABLE`, `ISSUANCE_PENDING`), `parseRetryAfter`.
  **`ClientConfig.pdfTimeoutMs`** (анхдагч `DEFAULT_PDF_TIMEOUT_MS` = 80000; өмнө нь тогтмол 60000).
- **`SignOptions.fileName`** → хүсэлтийн `fileName` (CA `NotificationSignRequest.FileName`).
- **`client.person`** (PKI_READ): `certificates`, `devices`, `activity({ flow, limit, offset })`, `summary`, `children`.
  **`client.token`**: `issueCertificate` (CA-ийн CSR hash тулгалттай), `certificateResult`, `authChallenge`,
  `authVerify` (endResult + identity.etsi = гэрчилгээний SERIALNUMBER); `verifyTokenCertificates`, `tokenAuthDigest`
  (TOKEN_AUTH тест вектор), `tokenLimitOf`.
- **ResponseValidator**: `trust.allowedIssuerSkis` (+ `CITIZEN_ISSUING_CA_SKI`), `checkKeyUsage` (auth → clientAuth,
  sign → nonRepudiation), `schemeName`; `checkRevocationStatus` → `"good"` / `"unchecked"` / `"skipped"`.
- **PII**: `NetworkError`-ийн мессеж ба шинэ `.op`-д замын `/etsi/…`, `/document/…` (PNOMN / РД / documentNumber)
  орохгүй; `.timeout`.
- **`AuthenticationError`**: `.serverMessage` (CA-ийн `{"error"}`), `.code`, `.body`, `.headers` (CA-ийн 401 vs proxy-ийн 401).
- Гэрээ: `src/contract.ts`-д person ×5, token/certificate ×2; `/token/auth/*` CA-д (код + docs/TOKEN_AUTH.md) байгаа ч
  `/.well-known/eid`-д алга тул `RP_ROUTES_UNDISCOVERED` (гэрээний тест WARN).
- **Гэрээний шалгалт** (`npm run test:contract`, `.github/workflows/contract.yml` — PR / main / өдөр бүр): SDK-ийн RP-API
  зам бүр live `/.well-known/eid`-д, OIDC утгууд `openid-configuration`-д таарахыг шалгана; SDK хамраагүй discovery
  замууд WARN. RP-API замууд ба OIDC хүлээлт `src/contract.ts`-д төвлөрсөн (зан төлөв өөрчлөгдөөгүй).
- Шалгасан: `npm run lint`, `npm test` (87 тест; шинэ 17), `npm run test:contract` (live ногоон).

## 0.9.1 — 2026-10-14

demo PDF device-link/push урсгалаас илэрсэн дутагдал — additive:

- **`validateSign(result, digest, opts?)` — `expectedFlowType`** (`ValidateSignOptions { hashAlgorithm?, expectedFlowType? }`).
  Гуравдах параметр нь `hashAlgorithm` мөр (хуучин хэлбэр, хэвээр) эсвэл объект. Өгвөл хариуны `flowType` ЯГ таарах ёстой,
  эс бөгөөс `validateAuth`-тай ижил `ValidationError` (`flowType X ≠ эхлүүлсэн урсгал Y (relay байж болзошгүй)`).
  Сонголтгүй бол одоогийн зан. Яагаад: demo PDF device-link/push урсгалд flowType-ийг гараар тулгаж байсан.
  RAW_DIGEST_SIGNATURE-д `flowType` гарын үсэгт ордоггүй — хариуны тулгалт, криптограф баталгаа биш.
- Шалгасан: `npm run lint`, `npm test` (69 тест; шинэ 1).

## 0.9.0 — 2026-10-14

demo-г SDK руу бүрэн шилжүүлэхэд (rp-eidmongolia-demo MR !41) илэрсэн дутагдлууд — бүгд additive:

- **`parseSubject(cert)`** (`X509Certificate` / DER / base64) → `CertSubject` `{ givenName, surname, commonName,
  serialNumber, country, organization, organizationIdentifier, name, attributes }` — OID 2.5.4.42/4/3/5/6/10/97;
  UTF8String / PrintableString / IA5String / BMPString; хил шалгасан DER уншигч, гэмтсэн DER → `ValidationError`.
  `validateAuth` / `validateSign`-ийн хариунд `parsedSubject` нэмэгдэв. Шинэ хамааралгүй.
- **ResponseValidator — алгоритм нь түлхүүртэй уягдана** (alg confusion хаалт): `ecdsa-with-SHA256` зөвхөн EC P-256
  гэрчилгээнд, `rsassa-pss` / `shaNNNWithRSAEncryption` зөвхөн RSA-д. Өмнө нь RSA гэрчилгээтэй хариуг
  `ecdsa-with-SHA256` гэж мэдүүлбэл node `verify` түүнийг PKCS#1 v1.5 SHA-256-аар шалгаж зөвшөөрдөг байсан (хүссэн
  `rsassa-pss`-ийн downgrade). `rsassa-pss`-ийн `hashAlgorithm` SHA-256/384/512-оор хязгаарлагдсан.
  Hash тулгалт хатуу хэвээр: CA-ийн legacy threshold ECDSA credential зөвхөн SHA-256 digest зурдаг
  (`service/memory/crypto_wired.go` `messageHash`) тул SHA-384/512 хүссэн session-д `ecdsa-with-SHA256` хариу
  серверээс гарахгүй — ирвэл тодорхой мессежтэй `ValidationError`.
- **`PdfPrepareSession.digest`** — DTBS (base64), push ба device-link хоёуланд (CA `fix/pades-signer-resolver`-ийн
  дээд түвшний `digest`, эс бөгөөс `deviceLink.digest`); талбаргүй хуучин CA → `undefined`.
- **`pdf.documentVerified(sessionId, pdfBlock | sha256Hex)`** — `document()` + `READY` ба `outSha256` тулгалт;
  зөрвөл `ValidationError`.
- README: `parsedSubject`, ижил утсан дээр push биш device-link Web2App (CA `docs/DEVICE_LINK_V3.md` §3 — Notification
  төрлийн device link байхгүй, SDK-д push-ийн «аппыг нээх» туслах нэмэхгүй), PDF `digest` / `documentVerified`,
  алгоритм-түлхүүрийн уялт.
- Шалгасан: `npm run lint`, `npm test` (68 тест; шинэ 9 — openssl-ээр кирилл subject-тэй RSA/EC cert).

## 0.8.1 — 2026-10-14

README / JSDoc шинэчлэл (кодын зан өөрчлөгдөөгүй; #9):

- §1 RP бүртгэл: нийтийн `POST /v3/rp-applications` засвартай (503) — оператор (eIDsupport@gerege.com, 7777-3773).
- §1a OIDC: товч = браузерт энгийн холбоос, `code` → `id_token` = backend; eID одоогоор зөвхөн confidential client
  (`client_secret_basic`). Товчны жишээ: «eID Mongolia-аар нэвтрэх» + лого, саармаг (цагаан, хүрээтэй) загвар.
- §4: legacy device-link 2026-10-07-нд серверээс хасагдсан (`DEVICE_LINK_REQUIRED`) — шилжилтийн хуучирсан тэмдэглэл
  солигдсон; `callbackUrl` жишээний зам `/auth/eid/callback` (сервер нормчилдог). Үсгийн алдаа «таьна».
- JSDoc: `deviceLink`, `openOrShowQR` (`@deprecated`), `ValidateAuthOptions.expectedFlowType`, `initialCallbackUrl`-ийн
  legacy шилжилтийн тайлбар.
- Шалгасан: `npm run lint`, `npm test`.

## 0.8.0 — 2026-10-14

- **«eID-ээр нэвтрэх» — OpenID Connect client** (ca-eidmongolia-mn `docs/OIDC.md`; issuer `https://login.eidmongolia.mn`):
  `new EidOidcClient({ clientId, clientSecret, redirectUri, issuer?, scope?, timeoutMs?, fetchImpl? })`.
  - `discover()` — discovery (1 цаг cache, `issuer` яг тулгалт, endpoint-ууд https).
  - `createAuthorization({ scope?, display? })` → `{ url, state, nonce, codeVerifier }` (crypto-random base64url,
    PKCE `S256`).
  - `handleCallback(url | URLSearchParams, { state, nonce, codeVerifier })` → `{ claims, idToken }`: state timing-safe
    тулгалт (таарахгүй бол code солихгүй), RFC 9207 `iss` (байвал), `error` → `EidOidcError`, token солих
    (`client_secret_basic`, RFC 6749 §2.3.1 form-urlencode), id_token шалгах.
  - `verifyIdToken(idToken, { nonce })` — JWKS (`kid`, 1 цаг cache, танихгүй `kid` → нэг удаа дахин татна), ES256
    WebCrypto (JOSE r||s), `iss`, `aud` (олон aud → `azp`), `exp`/`iat` ±60 сек, `nonce`, `sub`.
  - `EidOidcError.code` (`EidOidcErrorCode`): authorize/token-ий стандарт кодууд + `state_mismatch`,
    `invalid_callback`, `invalid_id_token`, `discovery_failed`; `.description` = `error_description`.
  - `EidIdTokenClaims`, `pkceChallenge`, `EID_OIDC_ISSUER`, `EID_ACR_QUALIFIED`, `EID_ACR_ADVANCED`.
  - Шинэ хамааралгүй (global `fetch` + `globalThis.crypto.subtle`).
- README: «eID-ээр нэвтрэх (OpenID Connect)» — бүртгэл, Express login/callback жишээ, `<a href>` товч, аюулгүй
  байдал (state ↔ session, native апп RFC 8252); developer сайтын зангуу `#burtgel` → `#registration`.
- Тест: PKCE RFC 7636 вектор, authorize URL, discovery issuer, state буруу, `access_denied`/`invalid_grant`, Basic
  urlencode, id_token зөв / aud / azp / exp / iat / nonce / iss / буруу гарын үсэг / alg none / танихгүй kid → refetch.

## 0.7.0 — 2026-10-09

- **Байгууллагын нэрийн өмнөөс PDF гарын үсэг (onBehalfOf)** (ca-eidmongolia-mn !283 / 0a997bf9; `docs/RP_INTEGRATION.md`
  §4.1–4.2): шинэ `eid.pdf.prepare({ pdf, fileName, signer, flow?, certificateLevel?, initialCallbackUrl?, docID?,
  onBehalfOf? })` — `POST /pdf/sign/prepare` multipart (`request` JSON + `pdf`) → `PdfPrepareSession`
  (`sessionId`, `docId`, `vc`, `deviceLink`, `receivedAt`); `eid.pdf.document(sessionId)` → гарын үсэгтэй PDF байт.
- `eid.organization.getRepresentations(personEtsi)` → `RepresentationsResponse` (иргэний төлөөлж чадах байгууллагууд).
- `SessionResult.pdf?: PdfSessionBlock | null` — `documentStatus`, `errorCode`, `outSha256`, `signer.onBehalfOf`,
  `signer.claimedRole`, `validation`.
- Алдаа: `ForbiddenError.code` ба `ApiError.code` — серверийн `{"error","code"}`-ийн код (өмнө нь 403-ийн мессеж
  тогтмол байв; JSON биш бол хуучин мессеж). `OnBehalfErrorCode` төрөл + `ON_BEHALF_ERROR_CODES`:
  `REPRESENTATION_DENIED`, `REPRESENTATION_PENDING`, `REPRESENTATION_EXPIRED`, `ORG_NOT_ACTIVE`, `SIGNER_UNIDENTIFIED`,
  `ORG_NOT_FOUND`, `REPRESENTATION_REVOKED`.
- `Http.postMultipart`, `Http.getBytes`. Raw digest/auth-ийн `SignOptions.onBehalfOf`/`AuthOptions.onBehalfOf` (0.1.0-ээс) хэвээр.
- Тест: multipart request (onBehalfOf), document татах + REVOKED, representations, error code, pdf блок задлах.

## 0.6.1 — 2026-09-30

- **ACSP_V2 `initialCallbackUrl` урсгалаар** (ca-eidmongolia-mn !191 / f59d14ee; `docs/RP_INTEGRATION.md` §2/§5,
  `docs/DEVICE_LINK_V3.md` §8): CA одоо payload-ийн `initialCallbackUrl`-ийг Smart-ID-ийн дагуу урсгалаар шийднэ —
  v3 QR → `""`, Web2App/App2App → RP-ийн callback, push → `""` (`EID_DEVICE_LINK_LEGACY=false` үед; legacy үед RP-ийн
  callback), legacy `/dl?sessionId` → RP-ийн callback. 0.6.0 хүртэл `validateAuth` урсгалаас үл хамааран RP-ийн
  callback-аар сэргээдэг байсан тул callback-тай session-ийг QR-аар нээх, эсвэл legacy унтарсны дараах push →
  «гарын үсэг таарсангүй».
- `validateAuth` хариуны `signature.initialCallbackUrl`-аар payload-оо сэргээнэ, гэхдээ зөвхөн `""` эсвэл session
  start-д илгээсэн callback-тай байт-ижил үед; `Web2App`/`App2App` үед заавал илгээсэн callback. Өөр утга →
  `ValidationError`. Талбар алга (хуучин CA) → өмнөх зан (RP-ийн callback).
- `SessionResult.initialCallbackUrl?: string | null` (`parseSessionResult` бөглөнө; `""` ба алга хоёрыг ялгана).
- Тест: v3 QR `""`, Web2App/App2App callback, push legacy callback, push шинэ `""`, солигдсон утга татгалзах,
  Web2App-д `""` татгалзах, талбар алга → fallback.

## 0.6.0 — 2026-09-30

- **Device link v3** (Smart-ID RP-API v3 dynamic link; ca-eidmongolia-mn `docs/DEVICE_LINK_V3.md`):
  `buildDeviceLink({ deviceLinkBase, deviceLinkType, sessionToken, sessionSecret, sessionType, lang, receivedAt, now?,
  rpChallenge | digest, relyingPartyName, interactions, initialCallbackUrl })` — QR / Web2App / App2App холбоос
  `authCode = BASE64URL(HMAC-SHA256(sessionSecret, payload))`-тэй. QR-д `elapsedSeconds = floor(now − receivedAt)`;
  Web2App/App2App нь callback-тай session-д л. Зөвхөн backend entry-д (`/browser`-д ОРОХГҮЙ — sessionSecret).
- `qrDeviceLinkTicker(input, onLink, { intervalMs? })` — Node сервер (SSE/WebSocket)-т QR-ийг секунд тутам гаргаж,
  буцаасан функцээр зогсооно.
- `DeviceLinkSession.receivedAt` — SDK хариу хүлээн авсан мөч (ms epoch), QR-ийн `receivedAt`.
- `validateAuth` баримт: `expectedFlowType` = RP-ийн ХАРУУЛСАН холбоосын төрөл (QR хуудас → `QR`, товч → `Web2App`/
  `App2App`, push → `Notification`); QR+товч хуудасны дүрэм.
- Legacy `deviceLink()` / `openOrShowQR()` (`/dl?sessionId&vc`) **deprecated** — eID апп build 59 гармагц сервер
  унтраана. Build 59-өөс өмнөх апп v3 холбоосыг танихгүй тул RP шилжилтийг унтраалгаар (анхдагч legacy) хий.
- Тест: ca-eidmongolia-mn golden векторууд (`test/fixtures/devicelink_golden.json`, эх commit 88834efa; SK баримтын 9 +
  eID 6) байт-ижил; invalid холбоос гарахгүй; floor/сөрөг elapsed; буруу оролт; ticker.

## 0.5.0 — 2026-09-30

- Device-link relay хаалт: `validateAuth(result, acsp, { expectedFlowType, userChallengeVerifier })`.
  `expectedFlowType` (`"QR" | "Web2App" | "App2App" | "Notification"`) өгвөл гарын үсэг зурагдсан ACSP_V2 `flowType`
  ЯГ таарах ёстой; `"Web2App"`/`"App2App"` үед callback-ийн `userChallengeVerifier` ЗААВАЛ бөгөөд
  `BASE64URL(SHA-256(verifier)) === userChallenge` шалгана. Өгөөгүй бол хуучин зан хэвээр (opt-in, breaking биш).
- `userChallengeOf(verifier)` export; `ValidateAuthOptions` төрөл.
- ⚠️ Апп нь бодит сувгийг 2.2.3 (build 58)-аас мэдээлнэ; түүнээс өмнөх build серверийн хүлээлтийг хуулдаг тул
  серверт min_version тавигдтал энэ нь relay-ээс бүрэн хамгаалалт биш.
- Тест: гарын үсэггүй OK татгалзагдахыг (өмнө нь кодод байсан, тестгүй байв) ба flowType/verifier тохиолдлуудыг бодит
  RSA-PSS гарын үсгээр шалгана.

## 0.4.1 — 2026-09-29

- Баримтын холбоос: README ба `package.json` `homepage` → `https://developer.eidmongolia.mn/` (`#burtgel` хэвээр).
  `https://eidmongolia.mn/developers` хаагдана (404 болно). Кодын өөрчлөлтгүй.

## 0.4.0 — 2026-09-29

- Ижил төхөөрөмж (App2App / Web2App): `deviceLink(session)` → `${deviceLinkBase}?sessionId=<uuid>&vc=<5 орон>`
  (CA-ийн `/dl` гэрээ); `deviceLinkBase` байхгүй эсвэл sessionId/vc буруу бол `DeviceLinkError` (холбоос таахгүй).
- Браузерт: `openOrShowQR(session, { showQR, isMobile? })` — гар утсанд `location.assign(link)`, бусад үед `showQR(link)`;
  `isMobileUserAgent()` (Android/iOS, desktop UA-тай iPadOS, UA-CH). Шинэ `@gerege-systems/eid-mongolia-sdk/browser`
  entry — `node:*` импортгүй.
- `DeviceLinkSession.vc` — device-link хариуны 5 оронтой код (өмнө нь задлагддаггүй байв).

## 0.3.0 — 2026-09-28

- **Breaking:** RP-API нь `https://rp.eidmongolia.mn`-д `/v3`-гүй (CA ca !102). `baseUrl` одоо бүтэн суурь бөгөөд SDK `/v3`
  залгахаа больсон; заавал биш — анхдагч `DEFAULT_BASE_URL` = `https://rp.eidmongolia.mn`. Хуучин `https://ca.eidmongolia.mn`
  (эсвэл `e-id.mn`) өгвөл тодорхой алдаа шиднэ (ca. дээр RP-API /v3-гүй байхгүй — чимээгүй 404-өөс сэргийлнэ).
  Шилжилт: `baseUrl`-ийг хасах эсвэл `https://rp.eidmongolia.mn` болгох. Шилжилтийн хугацаанд `https://rp.eidmongolia.mn/v3` ч ажиллана.
- `resolveBaseUrl`, `DEFAULT_BASE_URL` export.

## 0.2.0 — 2026-09-28

- `RpCredentials.rpName` — ≤120 тэмдэгт (CA сервер таслана; өмнө «≤32 байт» гэж бичсэн нь Smart-ID-ийн хуучин хязгаар).
  Дэд системийн нэр гэдгийг тайлбарлав; README жишээ. Код өөрчлөгдөөгүй.

## 0.1.0 — 2026-09-27

- Анхны нийтийн хувилбар: `@gerege-systems/eid-mongolia-sdk` (өмнө нь ca-eidmongolia-mn репогийн `sdk/typescript`, нийтлэгдээгүй `@eid-mongolia/sdk`).
- `CertificateLevel`-д `QSCD` нэмэгдсэн; `requiredLevel: "QUALIFIED"` үед QSCD гэрчилгээг хүлээн авна.
- README: `validateAuth(result, session.acsp)` (rpChallenge биш), ACSP_V2-ийн бодит payload, trust anchor = Mongolian National Root CA, бүртгэл `POST /v3/rp-applications`.
- Node.js ≥ 22 (`node --test --experimental-strip-types`).
