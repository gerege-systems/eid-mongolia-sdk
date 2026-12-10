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
