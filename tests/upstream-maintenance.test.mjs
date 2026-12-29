import test from "node:test";
import assert from "node:assert/strict";
import { fetchWithRetry, probePublicSource } from "../scripts/public-fetch.mjs";
import { dueSources, expandRefreshDependencies } from "../scripts/refresh-schedule.mjs";
import { CACHE, download } from "../scripts/data-utils.mjs";
import { rm } from "node:fs/promises";
import path from "node:path";

const noWait = async () => {};
const response = (status, headers = {}) => new Response(null, { status, headers });
const url = "https://example.invalid/public-dataset";
test("transient 503/network errors recover and retain the actual upstream timestamp", async () => {
  let n = 0;
  const result = await probePublicSource("license", url, {
    sleep: noWait,
    fetchImpl: async () => {
      if (++n === 1) return response(503);
      if (n === 2) throw new TypeError("network");
      return response(200, { "Last-Modified": "Wed, 23 Dec 2026 19:25:39 GMT" });
    },
  });
  assert.equal(result.ok, true);
  assert.equal(result.requests, 3);
  assert.equal(result.lastModified, "Wed, 23 Dec 2026 19:25:39 GMT");
});
test("persistent outage remains a failure and retries are bounded", async () => {
  const result = await probePublicSource("license", url, { sleep: noWait, fetchImpl: async () => response(503) });
  assert.equal(result.ok, false);
  assert.equal(result.status, 503);
  assert.equal(result.requests, 3);
});
test("permanent errors are not retried; unsupported HEAD uses a bounded ranged GET", async () => {
  const calls = [];
  const result = await probePublicSource("data", url, {
    sleep: noWait, fetchImpl: async (_, options) => {
      calls.push(options);
      return response(calls.length === 1 ? 405 : 206);
    },
  });
  assert.equal(result.ok, true);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].method, "GET");
  assert.equal(calls[1].headers.Range, "bytes=0-1023");
  const missing = await probePublicSource("data", url, { sleep: noWait, fetchImpl: async () => response(404) });
  assert.equal(missing.ok, false);
  assert.equal(missing.requests, 1);
});
test("Retry-After prevents early retry of an overloaded upstream", async () => {
  let calls = 0;
  const result = await fetchWithRetry(async () => { calls++; return response(429, { "Retry-After": "60" }); }, { sleep: noWait });
  assert.equal(result.status, 429);
  assert.equal(calls, 1);
  const waits = [];
  const recovered = await fetchWithRetry(async () => response(++calls === 2 ? 503 : 200, { "Retry-After": "2" }), { sleep: async ms => waits.push(ms) });
  assert.equal(recovered.status, 200);
  assert.deepEqual(waits, [2000]);
});
test("real download code retries a 503 without altering the published timestamp", async () => {
  const original = globalThis.fetch;
  const id = "maintenance-test-" + process.pid;
  const target = path.join(CACHE, id);
  let calls = 0;
  globalThis.fetch = async () => ++calls === 1 ? response(503) :
    new Response("public fixture", { headers: { "Last-Modified": "Wed, 23 Dec 2026 19:25:39 GMT" } });
  try {
    const receipt = await download(id, url);
    assert.equal(calls, 2);
    assert.equal(receipt.publishedAt, "2026-12-23T19:25:39.000Z");
    assert.equal(receipt.byteLength, 14);
    const cached = await download(id, url, { reuse: true });
    assert.equal(calls, 2);
    assert.equal(cached.fetchedAt, receipt.fetchedAt);
    assert.equal(cached.publishedAt, receipt.publishedAt);
  } finally {
    globalThis.fetch = original;
    await rm(target, { force: true });
    await rm(target + ".metadata.json", { force: true });
  }
});
test("refresh cadence prioritizes degraded sources without overriding freshness", () => {
  const hour = 3600000;
  const now = Date.parse("2026-12-29T12:00:00Z");
  const source = (id, state, offset) => ({ id, state, expiresAt: new Date(now + offset * hour).toISOString() });
  const previous = { sources: [
    source("fresh", "ready", 20), source("stale", "stale", -48),
    source("unavailable", "unavailable", -48), source("justExpired", "ready", -1),
    source("short", "stale", -48), source("backoff", "stale", -48),
  ] };
  const cadence = { fresh: 24, stale: 24, unavailable: 24, justExpired: 24, short: 2, backoff: 24, missing: 24 };
  const state = { fresh: now - 6*hour, stale: now - 6*hour, unavailable: now - 2*hour,
    justExpired: now - 2*hour, short: now - 2*hour, backoff: now - 2*hour, missing: now };
  assert.deepEqual(dueSources(cadence, previous, state, now), ["stale", "unavailable", "justExpired", "short", "missing"]);
  assert.equal(dueSources(cadence, previous, state, now, true).length, 7);
  assert.deepEqual(expandRefreshDependencies(["iptoasn-v6", "dbip-asn", "ffraud"]), ["iptoasn-v6", "dbip-asn", "ffraud", "ffraud-asn", "ipverse-network"]);
});
