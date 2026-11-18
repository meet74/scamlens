import { test } from "node:test";
import assert from "node:assert/strict";
import { checkContent, ApiError } from "../src/api.js";

const DONE = {
  status: "done",
  verdict: "likely_scam",
  headline: "Likely a scam.",
  reasons: ["r1"],
  advice: "Do not click.",
  report: "India: call 1930",
  scam_type: "bank_or_kyc",
  checked: ["wording"],
  language: "en",
};

const json = (status, body, headers = {}) => ({
  status,
  headers: { get: (k) => headers[k] ?? null },
  json: async () => body,
});
const noSleep = () => Promise.resolve();
const base = { apiBase: "http://127.0.0.1:8090/", apiKey: "k1", fields: { text: "hello", source: "extension-gmail", country: "IN" }, sleep: noSleep };

test("200: returns normalized result, sends form + key header", async () => {
  let seen;
  const fetchImpl = async (url, init) => {
    seen = { url, init };
    return json(200, DONE);
  };
  const r = await checkContent({ ...base, fetchImpl });
  assert.equal(r.verdict, "likely_scam");
  assert.equal(seen.url, "http://127.0.0.1:8090/v1/check");
  assert.equal(seen.init.method, "POST");
  assert.equal(seen.init.headers["X-API-Key"], "k1");
  assert.equal(seen.init.body.get("source"), "extension-gmail");
  assert.equal(seen.init.body.get("text"), "hello");
});

test("no API key: header is not sent", async () => {
  let h;
  await checkContent({ ...base, apiKey: "", fetchImpl: async (u, i) => ((h = i.headers), json(200, DONE)) });
  assert.equal("X-API-Key" in h, false);
});

test("202 then pending then done", async () => {
  const calls = [];
  let polls = 0;
  const fetchImpl = async (url) => {
    calls.push(url);
    if (url.endsWith("/v1/check")) return json(202, { status: "pending", job_id: "abc 1", poll_after_ms: 10 });
    polls++;
    return polls < 2 ? json(200, { status: "pending" }) : json(200, DONE);
  };
  const r = await checkContent({ ...base, fetchImpl });
  assert.equal(r.verdict, "likely_scam");
  assert.equal(calls[1], "http://127.0.0.1:8090/v1/jobs/abc%201");
  assert.equal(polls, 2);
});

test("202 then job error", async () => {
  const fetchImpl = async (url) =>
    url.endsWith("/v1/check") ? json(202, { status: "pending", job_id: "j" }) : json(200, { status: "error", message: "x" });
  await assert.rejects(checkContent({ ...base, fetchImpl }), (e) => e instanceof ApiError && e.code === "job");
});

test("202 that never finishes times out", async () => {
  const fetchImpl = async (url) =>
    url.endsWith("/v1/check") ? json(202, { status: "pending", job_id: "j", poll_after_ms: 5000 }) : json(200, { status: "pending" });
  await assert.rejects(checkContent({ ...base, fetchImpl, maxWaitMs: 12000 }), (e) => e.code === "timeout");
});

test("401 -> unauthorized", async () => {
  await assert.rejects(checkContent({ ...base, fetchImpl: async () => json(401, {}) }), (e) => e.code === "unauthorized");
});

test("429 -> busy, keeps Retry-After", async () => {
  await assert.rejects(
    checkContent({ ...base, fetchImpl: async () => json(429, {}, { "Retry-After": "7" }) }),
    (e) => e.code === "busy" && e.retryAfter === 7,
  );
});

test("network error -> unreachable", async () => {
  await assert.rejects(
    checkContent({ ...base, fetchImpl: async () => { throw new TypeError("Failed to fetch"); } }),
    (e) => e.code === "unreachable",
  );
});

test("a verdict of 'safe' or garbage is rejected, never shown", async () => {
  for (const bad of [{ verdict: "safe" }, { verdict: "ok" }, {}, null]) {
    await assert.rejects(checkContent({ ...base, fetchImpl: async () => json(200, bad) }), (e) => e.code === "bad_response");
  }
});

test("other statuses", async () => {
  const code = async (s) => {
    try {
      await checkContent({ ...base, fetchImpl: async () => json(s, {}) });
    } catch (e) {
      return e.code;
    }
  };
  assert.equal(await code(400), "bad_request");
  assert.equal(await code(413), "too_large");
  assert.equal(await code(503), "busy");
  assert.equal(await code(500), "unknown");
});
