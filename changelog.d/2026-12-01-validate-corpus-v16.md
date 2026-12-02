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
