# Family Guard API contract (v1)

One API that every client uses: the browser extension, the Gmail add-on, the
Outlook add-in and any future app. The WhatsApp and Telegram bots call the
same engine in-process.

Nothing sent to the API is stored. Content is checked and then dropped. The one thing a server can
keep, when it turns on `FG_FEEDBACK_DB`, is the optional answer to "Was this right?" (see
`POST /v1/feedback` below), and that never includes content.

## POST /v1/check

Request: `multipart/form-data` (or `application/json` without a file).

| Field | Type | Notes |
|---|---|---|
| `text` | string, optional | Message or email body. Max 6,000 characters. Longer text keeps its first and last 3,000 characters and loses the middle, so a link at the end is still checked. |
| `url` | string, optional | A single link to check (for example the current web page). |
| `subject` | string, optional | Email subject. |
| `sender` | string, optional | Email `From`, e.g. `PayPal <help@paypa1.com>`. |
| `country` | string, optional | ISO 3166 alpha-2, e.g. `IN`. Defaults to `IN`. |
| `source` | string, optional | `extension-gmail`, `extension-outlook`, `extension-page`, `gmail-addon`, `outlook-addin`, `api`. Used only for counting, never stored with content. |
| `file` | file, optional | `image/jpeg`, `image/png`, `image/webp` (max 5 MB); `application/pdf` (max 10 MB); `video/mp4`, `video/3gpp` (max 16 MB); `audio/ogg`, `audio/mpeg`, `audio/mp4`, `audio/aac`, `audio/amr` (max 16 MB). Images may have at most 25 megapixels (a tiny file can claim billions) and video frames at most 8K (7680 x 4320). |

At least one of `text`, `url` or `file` is required.

Headers:
- `X-API-Key`: required when the server has tenant keys (`FG_TENANTS_DB`) or `FG_API_KEYS` (comma-separated). See Authentication.

### Response: finished (200)

```json
{
  "status": "done",
  "verdict": "likely_scam",
  "headline": "Likely a scam.",
  "reasons": ["The link imitates PayPal but is not its real website."],
  "advice": "Don't click, don't pay, don't share codes.",
  "report": "India: call 1930 or report at cybercrime.gov.in",
  "scam_type": "bank_or_kyc",
  "checked": ["wording", "short links", "AI review"],
  "language": "en"
}
```

When the server has feedback turned on, the finished response also carries `"check_id"`, a random
code for this verdict (not derived from your input). It is valid for one hour and answers once.

`verdict` is always one of `likely_scam`, `suspicious`, `no_red_flags`.
There is no `safe`. For `no_red_flags`, `headline` says "No red flags found",
never "safe".

### Response: slow media (202)

Video and audio take longer. The server answers at once:

```json
{"status": "pending", "job_id": "b7e3...", "poll_after_ms": 1500}
```

## GET /v1/jobs/{job_id}

Returns `{"status": "pending"}`, the finished shape above, or
`{"status": "error", "message": "..."}`. Jobs expire 10 minutes after they
finish. Job results hold only the verdict text, never the original content.

## POST /v1/feedback

Tell Family Guard whether a verdict was right. Request: JSON.

```json
{"check_id": "Zk3f...", "correct": true}
```

`check_id` comes from the `/v1/check` response (or the finished `/v1/jobs/{id}` response). `correct` must be a
JSON boolean: `true` means the verdict was right. Answer: `200 {"status": "done"}`.

What the server holds while it waits for your answer (memory only, at most one hour): the verdict, scam type,
language, channel, country, the names of the rules and signals that fired (for example `asks_for_secret`) and
whether AI review ran. When you answer, one row is written with those same fields, your answer and the date (day
only). It never holds the text, link, file, sender, a phone number, an IP address, a key or any user id. A
`check_id` accepts one answer; a second one, an unknown id or an expired one gets `404`. Too many answers from one
address in an hour get `429` with `Retry-After`. Feedback uses the key's normal authentication and rate limit
headers, never counts toward the monthly quota, and answers `404` when the server has feedback turned off
(`FG_FEEDBACK_DB` unset).

## Authentication

Send the key in `X-API-Key`. Two kinds of key are accepted side by side:

- **Tenant keys** (`fg_live_...`), created with `python -m scamguard.admin key create`. They belong to a
  tenant (one customer), carry that tenant's quotas, and feed its usage counts. A key is shown once when
  it is created and the server keeps only a hash of it. The first 12 characters (`fg_live_ab12`) are the
  prefix you can quote when asking for a key to be revoked. A revoked key stops working at once.
  Tenant keys are on when the server sets `FG_TENANTS_DB`.
- **Legacy keys** from `FG_API_KEYS`. They keep working as before: one shared rate limit per key
  (`FG_RATE_PER_MIN`), no monthly quota, no usage report.

With neither set, the API is open and limits by client address.

## Quotas and rate limit headers

Each tenant has a **per-minute** quota (a sliding 60 second window, shared by all of its keys) and a
**per-month** quota (calendar month, UTC). `0` means unlimited. Defaults for a new tenant: 60 a minute,
10,000 a month. Only checks that reach the engine count toward the monthly quota: requests refused for being
invalid, unauthorised or rate limited do not, and a check refused with 503 is given back.

Every authenticated response from `/v1/check`, `/v1/jobs/{id}` and `/v1/usage` carries:

| Header | Meaning |
|---|---|
| `X-RateLimit-Limit` | Requests allowed per minute |
| `X-RateLimit-Remaining` | Requests left in the current window |
| `X-RateLimit-Reset` | Seconds until the window frees a slot (a number of seconds, not a timestamp) |

Over the per-minute quota: `429` with `Retry-After` in seconds. Over the monthly quota: `429` with
`Retry-After` set to the seconds until the first of next month (UTC). Both bodies use the usual error shape;
the monthly one says "monthly" in its message. Job polling has a separate, ten times larger per-minute allowance.

`X-Request-Id` (a random 32 character id) is returned on every response, including errors, and written to
the server log with the method, route, status and time. Quote it when asking for support. Logs never hold
message text, links, file contents or file names.

## GET /v1/usage

Your own usage, for a tenant key. Legacy keys get `403`.

Query: `from` and `to` (`YYYY-MM-DD`, inclusive, at most 366 days apart; default is the current month).

```json
{
  "status": "done", "tenant": "Acme Bank", "from": "2026-03-01", "to": "2026-03-31", "total": 3,
  "days": [
    {"date": "2026-03-15", "input_type": "text", "verdict": "suspicious", "count": 2},
    {"date": "2026-03-15", "input_type": "pdf", "verdict": "no_red_flags", "count": 1}
  ],
  "quota": {"per_minute": 60, "per_month": 10000, "used_this_month": 3}
}
```

`input_type` is `text`, `url` (a link with no text), `image`, `pdf`, `audio` or `video`. `verdict` is one of the
three verdicts, or `error` when the check failed. Days are UTC. Only these counts are stored, never content.

## Errors

| Code | When |
|---|---|
| 400 | Nothing to check, an unsupported file type, or a body that is not valid JSON or multipart (including JSON nested too deeply) |
| 401 | Keys are required and the key is missing, wrong or revoked |
| 403 | `/v1/usage` with a key that has no tenant (a legacy key) |
| 404 | Unknown path, a job that does not exist or expired (`/v1/jobs/{id}`), or a `check_id` that is unknown, expired or already answered (`/v1/feedback`) |
| 405 | Wrong HTTP method (`Allow` header set) |
| 413 | File, body or single form field too large, or an image over 25 megapixels |
| 429 | Per-minute or monthly quota (per tenant; per legacy key; per IP without keys). `Retry-After` header set |
| 500 | The check failed or timed out. The message never contains input, file names or internal detail |
| 503 | Busy (all slots taken; `Retry-After` set) or daily AI budget used up: rules-only results still return 200 with `checked` showing no "AI review" |

Every error body, including 404 and 405, is `{"status": "error", "message": "..."}`.

PDFs are read in a separate process with a memory and time limit. If that process
cannot finish (for example a PDF that inflates to gigabytes), the check still
returns, `advice` says the PDF "could not be read" and `checked` is shorter.

## CORS

Allowed origins come from `FG_CORS_ORIGINS` (comma-separated, e.g.
`chrome-extension://<id>`). Default: none.

## GET /v1/health

`{"status": "ok", "version": "..."}`
