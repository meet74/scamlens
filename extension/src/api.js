// api.js - talks to the Family Guard server (see docs/API.md).
// `fetchImpl` and `sleep` can be replaced in tests.

export class ApiError extends Error {
  constructor(code, message, extra = {}) {
    super(message || code);
    this.name = "ApiError";
    this.code = code; // see ERRORS in messages.js
    Object.assign(this, extra);
  }
}

const VERDICTS = ["likely_scam", "suspicious", "no_red_flags"];

export function normalizeBase(apiBase) {
  return String(apiBase || "").trim().replace(/\/+$/, "");
}

function str(v) {
  return typeof v === "string" ? v : "";
}

/** Keep only the fields we know, with the right types. Never trust the shape. */
export function normalizeResult(body) {
  if (!body || typeof body !== "object" || !VERDICTS.includes(body.verdict)) {
    throw new ApiError("bad_response");
  }
  return {
    verdict: body.verdict,
    headline: str(body.headline),
    reasons: Array.isArray(body.reasons) ? body.reasons.filter((r) => typeof r === "string").slice(0, 8) : [],
    advice: str(body.advice),
    report: str(body.report),
    scam_type: str(body.scam_type),
    checked: Array.isArray(body.checked) ? body.checked.filter((r) => typeof r === "string").slice(0, 12) : [],
    language: str(body.language),
  };
}

async function request(fetchImpl, url, init, timeoutMs) {
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    return await fetchImpl(url, { ...init, signal: ctrl ? ctrl.signal : undefined });
  } catch {
    // Network down, server not running, CORS/permission refused, or timeout.
    throw new ApiError("unreachable");
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function readJson(res) {
  try {
    return await res.json();
  } catch {
    return null;
  }
}

function errorFromStatus(res) {
  switch (res.status) {
    case 401:
    case 403:
      return new ApiError("unauthorized");
    case 429: {
      const ra = Number(res.headers?.get?.("Retry-After"));
      return new ApiError("busy", "", { retryAfter: Number.isFinite(ra) ? ra : undefined });
    }
    case 503:
      return new ApiError("busy");
    case 400:
      return new ApiError("bad_request");
    case 413:
      return new ApiError("too_large");
    default:
      return new ApiError("unknown", `HTTP ${res.status}`);
  }
}

/**
 * Check something. `fields` may hold text, url, subject, sender, country, source.
 * Returns the normalized result, or throws ApiError.
 */
export async function checkContent({
  apiBase,
  apiKey,
  fields,
  fetchImpl = globalThis.fetch,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  timeoutMs = 20000,
  maxWaitMs = 90000,
}) {
  const base = normalizeBase(apiBase);
  if (!base) throw new ApiError("unreachable");
  const headers = { Accept: "application/json" };
  if (apiKey) headers["X-API-Key"] = apiKey;

  const form = new FormData();
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined && v !== null && v !== "") form.append(k, String(v));
  }

  const res = await request(fetchImpl, `${base}/v1/check`, { method: "POST", headers, body: form }, timeoutMs);
  if (res.status === 200) return normalizeResult(await readJson(res));
  if (res.status === 202) {
    const body = await readJson(res);
    if (!body || typeof body.job_id !== "string" || !body.job_id) throw new ApiError("bad_response");
    return pollJob({ base, headers, jobId: body.job_id, firstDelay: body.poll_after_ms, fetchImpl, sleep, timeoutMs, maxWaitMs });
  }
  throw errorFromStatus(res);
}

async function pollJob({ base, headers, jobId, firstDelay, fetchImpl, sleep, timeoutMs, maxWaitMs }) {
  let waited = 0;
  let delay = clamp(Number(firstDelay) || 1500);
  while (waited <= maxWaitMs) {
    await sleep(delay);
    waited += delay;
    const res = await request(fetchImpl, `${base}/v1/jobs/${encodeURIComponent(jobId)}`, { method: "GET", headers }, timeoutMs);
    if (res.status !== 200) throw errorFromStatus(res);
    const body = await readJson(res);
    if (body && body.status === "pending") {
      delay = clamp(Math.round(delay * 1.3));
      continue;
    }
    if (body && body.status === "error") throw new ApiError("job");
    return normalizeResult(body);
  }
  throw new ApiError("timeout");
}

function clamp(ms) {
  return Math.min(5000, Math.max(500, ms));
}
