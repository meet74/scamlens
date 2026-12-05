# Changelog

## 0.6.1 (unreleased)

- One-container server (`python -m scamguard.serve`): web app, `/v1` API and WhatsApp webhook on `$PORT`, with `/healthz`, a webhook per-IP limit, a safe AI daily cap default and a startup check for required settings. Cloud Run guide and settings list in `deploy/`.
- Web app: `/privacy` now lists the services actually in use and covers India DPDP and Canada PIPEDA; new `/terms` and `/about` pages.
- Enterprise API: tenants and hashed API keys, per-minute and monthly quotas, daily usage counts, audit log, `python -m scamguard.admin`, `GET /v1/usage`, `X-RateLimit-*` and `X-Request-Id` headers. `FG_API_KEYS` still works. See docs/ENTERPRISE.md.
- Tested end to end: browser extension in real Chromium (fake Gmail/Outlook), WhatsApp bot against a fake Meta server (15 scenarios), red-team messages and API fuzzing.
- Extension: consent now applies to an already-open email; banner protected from page CSS; Outlook message body found.
- Detection: normaliser for evasions (K Y C, 0TP, p@y, "dot com", split links, look-alike letters); wider family, extortion, task-deposit and voucher rules; two false alarms fixed.
- API hardening: PDFs parsed in a memory-limited child process (PDF bombs), image pixel limit, long text keeps head and tail, video resolution limit, consistent error bodies.
- WhatsApp: webhook bodies over 1 MB refused; Graph base URL configurable (WHATSAPP_GRAPH_BASE).
- Red-team set added to the benchmark (evals/benchmark/data/redteam_2026_11.jsonl).

## 0.6.0 (unreleased)

- WhatsApp: photos, videos, voice notes and PDFs, with a "Checking..." message for slow media, size limits and per-sender limits.
- Media engine: video frames (QR codes, on-screen text), voice transcription with open-source Whisper (optional), and an AI-generated-image hint from Claude vision that can only raise risk.
- New rule: family impersonation ("new number, send money"), English, Hinglish, Hindi and Gujarati.
- India rules: 11 new scam patterns (UPI collect, safe-account, parcel-drugs, task deposit, extortion and more) and three false alarms fixed.
- JSON API (`python -m scamguard.api`), see docs/API.md.
- Browser extension for Gmail and Outlook on the web (extension/), see docs/EXTENSION.md.
- Benchmark harness over public datasets (evals/benchmark/), see docs/BENCHMARK.md.
- `.env` is now read automatically when running outside Docker.
- docs/GUIDE.md: a plain-language tour of the code.
- Red-team pass (November 2026): `scamguard/normalize.py` undoes "K Y C", `0TP`, "sbi dot com", zero-width and look-alike letters before the rules run; new red-team benchmark set; API hardening (explicit 25 MP image limit, PDFs read in a memory-limited worker process, long text keeps its end, standard error bodies for 404/405, nested-JSON 400, 8K video cap). See docs/BENCHMARK.md and docs/API.md.

## 0.4.0

No breaking changes. Existing Telegram, WhatsApp and Inbox Guard setups keep
working with the same settings.

Added
- **Web app** (`python -m scamguard.web`): no JavaScript, nothing stored,
  screenshots and PDFs, Android "Share to Family Guard", Docker files. New
  optional `[web]` extra (`jinja2`, `python-multipart`).
- **Email-in** (`python -m scamguard.emailin`): forward a suspicious email to a
  dedicated mailbox and get a plain-text verdict back. Closed by default,
  read-only IMAP, ten safety rules, replies at most once per message. Inbox
  Guard still never replies to anyone.
- **Inbox Guard alerts** by email, ntfy and a daily digest
  (`INBOX_ALERTS`). Telegram is now optional. Our own alert emails are
  recognised and never re-checked.
- Shared mailer (`scamguard/mailer.py`, SMTP over TLS only), `advice.py`,
  `ScamGuardService.check()`, PDF text and QR checks.
- Safety limits: image and PDF pixel caps, bounded rate-limiter memory.

Changed
- New default AI daily cap of 500 calls a day per process
  (`SCAMGUARD_AI_DAILY_CAP`, `0` = no cap). It also applies to Telegram and
  the CLI.
- Version numbers are now consistent (package, link-check user agent, Safe
  Browsing client).
