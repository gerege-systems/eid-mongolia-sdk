### Docs — no reference to the CA's `/v3/validate/pdf`

The CA's public `POST /v3/validate/pdf` endpoint was removed (2026-12-03). The READMEs (mn, en, zh-CN) and the JSDoc of
`validatePdf` / `sealPdf` / `SignatureReport.key_medium` no longer point RPs to it; `validatePdf` is described on its own
(same rules and JSON report as Go `pades.ValidatePDF`). Docs only — no code, API or version change. Checked by reading
the diff and `git grep validate/pdf` (remaining hits: internal port notes and historical CHANGELOG entries).
