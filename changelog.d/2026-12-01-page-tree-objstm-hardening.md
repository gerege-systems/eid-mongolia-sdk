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
