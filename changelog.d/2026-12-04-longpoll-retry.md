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
