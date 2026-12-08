// /certificates-ийн issuedAt/revokedAt/revocationReason, tokenSerial.
import { test } from "node:test";
import assert from "node:assert/strict";

import { EidClient } from "../dist/index.js";

const CREDS = { rpUUID: "rp-uuid", rpName: "Гэрээний систем", apiSecret: "rp_sk_secret" };

type Reply = { status?: number; body?: unknown; headers?: Record<string, string> };
type Call = { url: string; method: string; headers: Record<string, string>; form?: FormData };

function client(reply: Reply) {
  const calls: Call[] = [];
  const eid = new EidClient({
    credentials: CREDS,
    trust: { allowUntrusted: true },
    fetchImpl: async (url, init) => {
      calls.push({
        url: String(url),
        method: String(init?.method),
        headers: (init?.headers ?? {}) as Record<string, string>,
        form: init?.body instanceof FormData ? init.body : undefined,
      });
      const body = typeof reply.body === "string" ? reply.body : JSON.stringify(reply.body ?? {});
      return new Response(body, { status: reply.status ?? 200, headers: reply.headers });
    },
  });
  return { eid, calls };
}

test("person.certificates: issuedAt, revokedAt, revocationReason", async () => {
  const { eid } = client({
    body: {
      personEtsi: "PNOMN-1",
      counts: { valid: 0, revoked: 1, suspended: 1, expired: 0, total: 2 },
      certificates: [
        { type: "SIGN", status: "REVOKED", issuedAt: "2026-01-02T03:04:05+08:00", revokedAt: "2026-02-01T00:00:00+08:00", revocationReason: "keyCompromise" },
        { type: "SIGN", status: "SUSPENDED", issuedAt: "2025-01-02T03:04:05+08:00", revocationReason: "superseded" },
      ],
    },
  });
  const c = await eid.person.certificates("PNOMN-1");
  assert.equal(c.certificates[0]!.issuedAt, "2026-01-02T03:04:05+08:00");
  assert.equal(c.certificates[0]!.revokedAt, "2026-02-01T00:00:00+08:00");
  assert.equal(c.certificates[0]!.revocationReason, "keyCompromise");
  assert.equal(c.certificates[1]!.revokedAt, undefined);
  assert.equal(c.certificates[1]!.revocationReason, "superseded");
});

test("person.certificates: TOKEN мөрөнд tokenSerial, MOBILE-д алга", async () => {
  const { eid } = client({
    body: {
      personEtsi: "PNOMN-1",
      counts: { valid: 2, revoked: 0, suspended: 0, expired: 0, total: 2 },
      certificates: [
        { type: "AUTH", keyMedium: "TOKEN", status: "VALID", tokenSerial: "EP2003-0042A1", organization: { etsi: "NTRMN-1", name: "Тест ХХК" } },
        { type: "SIGN", keyMedium: "MOBILE", status: "VALID" },
      ],
    },
  });
  const c = await eid.person.certificates("PNOMN-1");
  assert.equal(c.certificates[0]!.tokenSerial, "EP2003-0042A1");
  assert.equal(c.certificates[1]!.tokenSerial, undefined);
});
