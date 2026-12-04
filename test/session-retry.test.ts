// CA HA (хоёр instance, 2026-12-03-аас): long-poll тасрах / 5xx → waitForResult давтана; 4xx, хугацаа дуусалт → алдаа.
import { test } from "node:test";
import assert from "node:assert/strict";

import { ApiError, EidClient, NetworkError } from "../dist/index.js";

const CREDS = { rpUUID: "rp-uuid", rpName: "Банк", apiSecret: "rp_sk_secret" };
const COMPLETE = { state: "COMPLETE", result: { endResult: "OK" } };

type Step = "cut" | { status: number; body: unknown };

/** session poll бүрд дараагийн алхам (сүүлийнх нь давтагдана); "cut" = холболт тасарсан (fetch шидэнэ). */
function client(steps: Step[]) {
  const calls: string[] = [];
  const eid = new EidClient({
    credentials: CREDS,
    trust: { allowUntrusted: true },
    fetchImpl: async (url) => {
      calls.push(String(url));
      const s = steps[Math.min(calls.length - 1, steps.length - 1)];
      if (s === "cut") throw new TypeError("fetch failed", { cause: new Error("other side closed") });
      return new Response(JSON.stringify(s.body), { status: s.status, headers: { "Content-Type": "application/json" } });
    },
  });
  return { eid, calls };
}

const OPTS = { maxWaitMs: 20_000, serverPollMs: 1_000 };

test("waitForResult: тасарсан холболтын дараа дахин poll хийж COMPLETE авна", async () => {
  const { eid, calls } = client(["cut", { status: 200, body: COMPLETE }]);
  const r = await eid.session.waitForResult("s-1", OPTS);
  assert.equal(r.state, "COMPLETE");
  assert.equal(calls.length, 2);
  assert.ok(calls.every((u) => u.includes("/session/s-1?timeoutMs=")));
});

test("waitForResult: 503 / 502-ийн дараа дахин poll хийнэ", async () => {
  const { eid, calls } = client([{ status: 503, body: { error: "unavailable" } }, { status: 502, body: {} }, { status: 200, body: COMPLETE }]);
  const r = await eid.session.waitForResult("s-1", OPTS);
  assert.equal(r.state, "COMPLETE");
  assert.equal(calls.length, 3);
});

test("waitForResult: 404 / 400 / 401 / 403-ийг давтахгүй", async () => {
  for (const status of [404, 400, 401, 403]) {
    const { eid, calls } = client([{ status, body: { error: "x" } }, { status: 200, body: COMPLETE }]);
    await assert.rejects(eid.session.waitForResult("s-1", OPTS), (e: unknown) => !(e instanceof NetworkError) && !(e instanceof ApiError && e.status >= 500));
    assert.equal(calls.length, 1, String(status));
  }
  const { eid } = client([{ status: 404, body: { error: "session not found" } }]);
  await assert.rejects(eid.session.waitForResult("s-1", OPTS), (e: unknown) => e instanceof ApiError && e.status === 404);
});

test("waitForResult: хугацаа дуустал 503 бол алдаа (хугацаанаас хэтрэхгүй)", async () => {
  const { eid, calls } = client([{ status: 503, body: {} }]);
  const start = Date.now();
  await assert.rejects(eid.session.waitForResult("s-1", { maxWaitMs: 1_500, serverPollMs: 1_000 }), (e: unknown) => e instanceof ApiError && e.status === 503);
  assert.ok(Date.now() - start <= 2_000, `${Date.now() - start} мс`);
  assert.ok(calls.length >= 2);
});
