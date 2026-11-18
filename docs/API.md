# Family Guard API contract (v1)

One API that every client uses: the browser extension, the Gmail add-on, the
Outlook add-in and any future app. The WhatsApp and Telegram bots call the
same engine in-process.

Nothing sent to the API is stored. Content is checked and then dropped.

## POST /v1/check

Request: `multipart/form-data` (or `application/json` without a file).

| Field | Type | Notes |
|---|---|---|
| `text` | string, optional | Message or email body. Max 6,000 characters (longer is cut). |
| `url` | string, optional | A single link to check (for example the current web page). |
| `subject` | string, optional | Email subject. |
| `sender` | string, optional | Email `From`, e.g. `PayPal <help@paypa1.com>`. |
| `country` | string, optional | ISO 3166 alpha-2, e.g. `IN`. Defaults to `IN`. |
| `source` | string, optional | `extension-gmail`, `extension-outlook`, `extension-page`, `gmail-addon`, `outlook-addin`, `api`. Used only for counting, never stored with content. |
| `file` | file, optional | `image/jpeg`, `image/png`, `image/webp` (max 5 MB); `application/pdf` (max 10 MB); `video/mp4`, `video/3gpp` (max 16 MB); `audio/ogg`, `audio/mpeg`, `audio/mp4`, `audio/aac`, `audio/amr` (max 16 MB). |

At least one of `text`, `url` or `file` is required.

Headers:
- `X-API-Key`: required only when the server sets `FG_API_KEYS` (comma-separated).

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

## Errors

| Code | When |
|---|---|
| 400 | Nothing to check, or an unsupported file type |
| 401 | `FG_API_KEYS` is set and the key is missing or wrong |
| 413 | File or body too large |
| 429 | Rate limit (per API key, or per IP without keys). `Retry-After` header set |
| 503 | Daily AI budget used up: rules-only results still return 200 with `checked` showing no "AI review" |

## CORS

Allowed origins come from `FG_CORS_ORIGINS` (comma-separated, e.g.
`chrome-extension://<id>`). Default: none.

## GET /v1/health

`{"status": "ok", "version": "..."}`
