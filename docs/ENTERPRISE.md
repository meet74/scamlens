# Family Guard for pilot customers

This page is for a bank, credit union or fintech trying the API. It says what you get today, what happens
to your data, how to run it yourself, and what is not available yet. The API itself is in [API.md](API.md).

## What a pilot gets today

- The JSON API (`POST /v1/check`) for text, links, images, PDFs, audio and video. Verdicts are
  `likely_scam`, `suspicious` or `no_red_flags`, with reasons and advice. Never "safe".
- Your own tenant, with one or more API keys. Keys are random, shown once and stored only as a hash.
  We can revoke a key on request and it stops working immediately.
- Quotas you agree with us: requests per minute and checks per month. Over a quota you get HTTP 429 with
  `Retry-After`. `X-RateLimit-*` headers tell you where you stand.
- A usage endpoint (`GET /v1/usage`) with your daily counts by verdict and input type, so you can reconcile
  against your own logs.
- A request id (`X-Request-Id`) on every response, for support questions.
- An audit log on our side of key creation, revocation and quota changes (who, when, what).
- The source code. You can read it, test it and run it yourself.

## Data handling

- **Message content is not stored.** Text, links, subjects, senders, files and file names are held in memory
  while the check runs and then dropped. Job results keep only the verdict text, for 10 minutes.
- **What is stored** (in a small SQLite file): tenant name, quotas, key hashes and prefixes, per day counts by
  verdict and input type, and the audit log. A test checks that content sent through the API never reaches
  this database.
- **Logs** hold counts, status codes, timings and request ids. Not content, links, file names or client addresses.
- **Processors.** What leaves the server depends on what you switch on:
  - Anthropic (the "AI review"): when `ANTHROPIC_API_KEY` is set and `FG_API_AI` is on (the default), the
    text, or the image, of a check may be sent to Anthropic's API for a second opinion. Turn it off with
    `FG_API_AI=false` and checks run on local rules only.
  - Google Safe Browsing: only with `SCAMGUARD_REPUTATION=true`. The links found in a message are sent to Google.
  - RDAP (domain registration age): the domain name only, same switch.
  - Link shorteners: with `SCAMGUARD_UNMASK_LINKS` (on by default) we ask a known shortener, such as bit.ly,
    where a short link goes. Some shorteners may count that as a click.
  - Speech-to-text for audio and video runs locally (`faster-whisper`); nothing is sent for it.
- Nothing is sent to any other service.

## Self-hosting with Docker

```
cp .env.example .env     # set ANTHROPIC_API_KEY (optional), FG_KEY_SECRET, FG_TENANTS_DB=/data/tenants.db
docker compose up -d api
docker compose exec api python -m scamguard.admin tenant create "Acme Bank" --per-minute 120 --per-month 50000
docker compose exec api python -m scamguard.admin key create "Acme Bank" --label pilot
```

- Put the tenant database on a volume (the compose file mounts `api-data` at `/data`) and back it up.
- Set `FG_KEY_SECRET` to a long random value and keep it outside the database. Without it, a secret is
  generated and stored in the same file as the key hashes. Changing the secret later invalidates every key.
- Put Caddy or nginx in front for TLS and set `FG_TRUSTED_PROXY_HOPS=1`.
- Use `python -m scamguard.admin usage report --from 2026-03-01 --to 2026-03-31` for a CSV of usage, and
  `audit list` for the audit log.
- Run one API process per database file for now. SQLite handles a pilot's traffic; a shared database for
  several replicas is not built yet (see below).

## What is not offered yet

Said plainly, so you can plan around it:

- **No SLA.** No uptime commitment, no service credits, no formal incident process.
- **No 24/7 support.** Support is best effort.
- **No SSO or user accounts.** Access is by API key only. There is no web console for tenants; an operator
  uses the command line.
- **No SOC 2, ISO 27001 or similar certification**, and no independent penetration test report.
- **No data processing agreement template or regional hosting commitment** beyond running it yourself.
- **No key expiry, IP allow-lists or mutual TLS.** Rotate a key by creating a new one and revoking the old one.
- **No shared database for multiple replicas.** Per-minute limits are held in each process's memory and
  the tenant store is SQLite (the Postgres option is not built).
- **No webhooks or batch API.** One check per request; video and audio return a job to poll.
- **The verdict is advice, not a guarantee.** Some scams will be missed and some honest messages flagged.
  Measured results are in `evals/`.
