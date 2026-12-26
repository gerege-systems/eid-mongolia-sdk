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
