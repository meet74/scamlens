# Settings for the one-container server

`python -m scamguard.serve` (the image default) reads these from the environment.
Secrets come from the environment only: on Cloud Run, from Secret Manager (see
`cloudrun.md`). Nothing secret is ever read from a file in the image, and a `.env`
file is only picked up when you run the server by hand.

If a required setting is missing or a number is not a number, the server prints which
one and exits before it listens, so a bad deploy fails at once instead of at the first message.

Secrets are marked **secret**. Everything else is safe to put in plain `--set-env-vars`.

## Required

| Name | Required? | Default | Meaning |
|---|---|---|---|
| `WHATSAPP_VERIFY_TOKEN` (secret) | Yes, unless `FG_WHATSAPP=false` | none | A long random string you invent. You type the same string into Meta's webhook setup; Meta sends it back during the handshake. |
| `WHATSAPP_APP_SECRET` (secret) | Yes, unless `FG_WHATSAPP=false` | none | The Meta app secret (App settings > Basic). Every webhook POST is checked against it; unsigned requests get 401. |
| `WHATSAPP_ACCESS_TOKEN` (secret) | Yes, unless `FG_WHATSAPP=false` | none | The WhatsApp Cloud API token, used to send replies and download media. |
| `WHATSAPP_PHONE_NUMBER_ID` | Yes, unless `FG_WHATSAPP=false` | none | The sending number's ID (WhatsApp > API setup). Not secret, but specific to you. |

## Feedback ("Was this right?")

| Name | Required? | Default | Meaning |
|---|---|---|---|
| `FG_FEEDBACK_DB` | No | unset (feedback off) | Path of the small SQLite file that keeps the answers, for example `/data/feedback.db` (the Oracle compose file sets this). When unset, no feedback buttons are shown and nothing is written. Each row holds the verdict, kind of scam, language, channel, country, warning-sign names, whether AI review ran, the yes/no answer and the day. Never message content, phone numbers or IP addresses. See `docs/FEEDBACK.md`. The file needs a writable folder, so on a read-only container mount a volume there. |

Read the counts with `python -m scamguard.admin feedback report --from 2026-01-01 --to 2026-01-31`.

## Server and proxy

| Name | Required? | Default | Meaning |
|---|---|---|---|
| `PORT` | No | `8080` | Port to listen on. Cloud Run sets it for you. |
| `FG_WHATSAPP` | No | `true` | `false` runs web and API only; `/webhook` then answers 404. Useful for a first deploy before Meta is set up. |
| `TRUSTED_PROXY_HOPS` | No | `1` | How many proxies sit in front of the container and add to `X-Forwarded-For`. `1` is right for a Cloud Run URL or a Cloud Run domain mapping. See the assumption below. |
| `WEB_TRUSTED_PROXY_HOPS`, `FG_TRUSTED_PROXY_HOPS` | No | `TRUSTED_PROXY_HOPS` | Override the above for the web app or the API alone. Leave unset. |
| `WEB_ORIGIN` | No | the request's own host | The public address, such as `https://scamlens.example.org`. Used to reject cross-site form posts. Must start with `https://`. Set it once the custom domain works. |
| `WEB_HSTS`, `FG_HSTS` | No | `true` | Send `Strict-Transport-Security`. Cloud Run only serves HTTPS, so leave on. |
| `WEB_HOST` | No | `0.0.0.0` | Interface to bind. |
| `FG_CONTACT_EMAIL` | No | none | An email address to show on /privacy, /terms and /about next to the PO box. |
| `FG_ENV_FILE` | No | `.env` | A settings file for running by hand. Real environment variables always win. Not used on Cloud Run. |

## AI review and cost

| Name | Required? | Default | Meaning |
|---|---|---|---|
| `ANTHROPIC_API_KEY` (secret) | No | none | Turns AI review on where a channel allows it. Without it the service runs on its own rules and nothing leaves the server for AI. |
| `SCAMGUARD_AI_MODEL` | No | `claude-haiku-5-5` | The Anthropic model used for AI review. |
| `SCAMGUARD_AI_DAILY_CAP` | No | `100` in production (`500` outside it) | Most AI calls per day for the whole container. Must be 1 or more here. The count is per process and resets when the process restarts, so a container that scales to zero starts again from 0. Keep a spend limit in the Anthropic console as the real ceiling. |
| `SCAMGUARD_AI_ON_WEB` | No | `false` | `true` sends text and screenshots from the website to Anthropic. /privacy changes wording to match. |
| `SCAMGUARD_AI_ON_WHATSAPP` | No | `false` | `true` does the same for WhatsApp. Read the Meta policy note in the README first. |
| `FG_API_AI` | No | `true` | AI review for `/v1` calls (only when a key is set). `false` keeps the API rules-only. |
| `WEB_AI_PER_IP_PER_DAY` | No | `5` | AI-reviewed web checks one visitor may run per day. |

## Lookups that contact other services

| Name | Required? | Default | Meaning |
|---|---|---|---|
| `SCAMGUARD_UNMASK_LINKS` | No | `true` | Ask known link shorteners (bit.ly and similar) where a short link goes. Only those hosts are contacted. |
| `SCAMGUARD_REPUTATION` | No | `false` | `true` sends website names to rdap.org for domain age, and links to Google Safe Browsing when the key below is set. |
| `SAFE_BROWSING_API_KEY` (secret) | No | none | Google Safe Browsing key. Only used with `SCAMGUARD_REPUTATION=true`. Google limits this API to non-commercial use. |

/privacy lists exactly the services that are switched on by these settings.

## Abuse limits

| Name | Required? | Default | Meaning |
|---|---|---|---|
| `WEB_CHECKS_PER_HOUR` | No | `20` | Website checks per visitor per hour (per client address). |
| `WEB_MAX_CONCURRENT` | No | `4` | Website checks running at once; more get a "busy" page. |
| `FG_RATE_PER_MIN` | No | `20` | API calls per minute, per API key, or per client address when no keys are set. |
| `FG_API_KEYS` (secret) | No | none | Comma-separated keys. When set, `/v1/check` needs an `X-API-Key` header. |
| `FG_CORS_ORIGINS` | No | none | Comma-separated exact origins allowed to call the API from a browser, such as `chrome-extension://<id>`. `*` is ignored. |
| `FG_MEDIA_CONCURRENCY`, `FG_MEDIA_QUEUE`, `FG_MEDIA_TIMEOUT` | No | `2`, `8`, `120` | API video and audio jobs: at once, waiting, seconds allowed. |
| `WEBHOOK_RATE_PER_MIN` | No | `600` | Requests per minute to `/webhook` from one client address. Meta's traffic comes from a small set of addresses, so this is generous on purpose. Real per-person limiting is per WhatsApp sender (10 checks per 10 minutes). |
| `FG_WA_MEDIA_CONCURRENCY` | No | `2` | WhatsApp media files processed at once. |

## WhatsApp and media

| Name | Required? | Default | Meaning |
|---|---|---|---|
| `WHATSAPP_GRAPH_VERSION` | No | `v27.0` | Meta Graph API version. Check Meta's docs now and then. |
| `WHATSAPP_GRAPH_BASE` | No | `https://graph.facebook.com` | Only changed to point tests at a fake Meta. |
| `FG_TRANSCRIBE` | No | on if installed | `off` never transcribes voice notes. The default (Cloud Run) image does not include the speech-to-text package, so voice notes and video audio are not transcribed there. The Oracle image is built with `--build-arg WITH_VOICE=1` and does include it (see `oracle.md`). |
| `FG_WHISPER_MODEL` | No | `base` | Speech-to-text model size, when installed. The image has the model chosen at build time (`--build-arg WHISPER_MODEL=`); a different size would need a download and will fail on a read-only container. |

## Proxy assumption (rate limits)

Rate limits count visitors by client address. Behind a proxy the TCP peer is the proxy, so the
server must read `X-Forwarded-For`, and that header can be forged by the visitor. The rule used here:

* The address is taken **from the right** of `X-Forwarded-For`, `TRUSTED_PROXY_HOPS` places in, never from the left.
* Cloud Run's front end appends the connecting client's address to whatever the client sent, so with
  a Cloud Run URL or a Cloud Run domain mapping the last entry is the real client: `TRUSTED_PROXY_HOPS=1` (the default).
  Anything a visitor writes to the left of it is ignored.
* If you put another proxy in front (for example a Google Cloud external load balancer), the real
  client moves one place left of the end. Set `TRUSTED_PROXY_HOPS=2` and check it with two test requests
  from different networks before relying on it. A wrong number means every visitor shares one bucket
  (too strict) or a visitor can pick their own bucket (no limit).
* Only the hash of the address is kept, salted per process, in memory. The address itself is never stored.

These limits are in memory per container instance. With several instances a visitor gets the limit once per
instance, so `cloudrun.md` starts with `--max-instances=1`.
