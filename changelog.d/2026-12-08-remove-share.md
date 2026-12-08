### Removed: `eid.share()` / `eid.shareInfo()` — гарын үсэгтэй файлыг имэйлээр

- **Өмнө:** `eid.share()` (`POST /share`), `eid.shareInfo()` (discovery-ийн `share` блок), `ShareError`, `SHARE_ERROR_CODES`,
  `DEFAULT_SHARE_TIMEOUT_MS`, `SHARE_FORM_FIELDS`, `Share*` төрлүүд.
- **Одоо:** бүгд хасагдсан (breaking, 0.x minor). CA `POST /share` үйлчилгээг 2026-12-08-нд бүрэн устгасан (ca-eidmongolia-mn
  PR #152) — дуудвал 404. README §3f-д тэмдэглэл үлдсэн.
- **Хаана:** `src/{share.ts (устсан),client.ts,contract.ts,index.ts,http.ts}`, `test/contract.test.ts`, `test/share.test.ts` →
  `test/person-certificates.test.ts` (certificates-ийн тестүүд хэвээр), README ×3.
- **Яагаад:** хэрэглэгчийн шийдвэр 2026-12-08 («байлгахгүй, шууд хас»).
- **Шалгасан:** CI (локал test/build ажиллуулаагүй).
