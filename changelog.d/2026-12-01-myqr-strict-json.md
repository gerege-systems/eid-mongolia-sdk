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
- **`aud`** is compared like Go `strings.EqualFold` (was `toLowerCase`, which e.g. equated U+0130 with `i`).

Unchanged: canonical base64url and strict UTF-8 were already enforced; the regexes use `$` without the `m` flag (no
trailing-newline match in JavaScript). Valid presentations produced by the CA still verify (`test/myqr.test.ts`, CA
vectors). The public API is unchanged. Verified by PR CI (`npm run lint`, `npm test`, Node 18 / 20 / 22).
