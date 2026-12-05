# Family Guard

A scam checker for families: paste a message, screenshot or link and get a plain-language verdict and next steps, on the web, by email, or in chat.

[![CI](https://github.com/meet74/scamlens/actions/workflows/ci.yml/badge.svg)](https://github.com/meet74/scamlens/actions/workflows/ci.yml)

**Quick start**

1. Install: `pip install -e ".[web]"`
2. Run the web app: `python -m scamguard.web`
3. Open <http://localhost:8080>

Where this is heading: [docs/ROADMAP.md](docs/ROADMAP.md).

An open-source scam checker with three parts:

- **Web app**: open a page on your phone or computer, paste a message or
  upload a **screenshot or PDF**, and get a clear verdict. No account and no
  JavaScript, and nothing you send is stored. On Android you can install it
  and use **Share > Family Guard** straight from any app.
- **Email**: **forward a suspicious email** to a dedicated Family Guard
  address and get a plain-text verdict back (email-in). **Inbox Guard**
  watches your own inbox, **labels scam emails automatically** and alerts you
  by email, ntfy or Telegram. It catches what spam filters miss, like QR codes
  hidden in images and PDFs, fake sender names, links that show one site but
  go to another, and "we changed our bank details" invoice fraud.
- **Chat bots** (Telegram and WhatsApp): forward a suspicious **message,
  screenshot, short link or QR code** and it replies in your language, with
  buttons for what to do next. Telegram is optional and mainly useful for
  development and testing.

Works in any country. Replies in English, Hindi and Gujarati, and gives
exact reporting contacts for India, Canada, the US, the UK, Australia, New
Zealand and Singapore, with advice that works anywhere else. By Sahajix. MIT
licence.

> Status: **v0.4.** Tested by its author, not yet by real families. It will
> miss some scams, and it never tells anyone a message is "safe".

## What it does

| You send | It does |
|---|---|
| A text or forwarded message | Checks the wording with rules, plus an AI review. The AI can only raise the risk, never lower it. |
| A **screenshot** | Reads it with AI vision, then runs the same rules on the text it finds |
| A **QR code** | Decodes it on our own server. A link gets checked. A UPI payment request is flagged when the message claims you'll *receive* money, because scanning only ever *sends* money. |
| A **short link** (bit.ly, tinyurl...) | Asks the shortener where it really goes, shows you, and checks that destination. **It never opens the scam site.** |
| A tap on **What should I do? / I clicked or paid / How to report** | Advice for that kind of scam, an urgent first-hour checklist, and where to report in **your** country |

Example reply:

```
🚨 Likely a scam.

Why:
• The link imitates a known brand but is not its real website.
• Claims a parcel problem to get a click or a fee.
• The link's ending is common on scam sites.

🔗 The short link bit[.]ly really goes to: canadapost-fee[.]top

Don't click, don't pay, don't share codes. ...
Report it: Canadian Anti-Fraud Centre, 1-888-495-8501.

🔍 Checked: wording, short links, AI review
[What should I do?] [I clicked or paid] [How to report]
```

## How it compares

NordVPN's free NordBot (2026) checks messages, links and images on several
platforms. Family Guard is smaller, but it's built differently:

| | NordBot | Family Guard |
|---|---|---|
| Open source, self-hostable | No | **Yes** |
| Can answer "safe" | Yes | **Never.** The best it says is "no red flags found", plus a verify-first line |
| Explains *why* | Verdict label | **Up to 3 plain-language reasons** |
| Reveals where short links go | Not stated | **Yes, without visiting the destination** |
| UPI "scan to receive money" QR trick | Not stated | **Yes** |
| Next steps after a warning | Not stated | **Buttons: advice, first-hour checklist, reporting** |
| Hindi and Gujarati | Not stated | **Yes** |
| Platforms | WhatsApp, Telegram, Messenger, Instagram, X | Web, email, Telegram, WhatsApp |
| Detects AI-generated images | Yes | No (not reliable enough yet) |

## Web app

```bash
pip install -e ".[web]"
python -m scamguard.web            # http://127.0.0.1:8080
```

Open the page, paste a message or link, or upload a screenshot (PNG, JPEG,
WebP, GIF) or a PDF, pick your country if you like, and press **Check it**.
You get the same verdict and wording as the chat bot, plus the three
follow-ups (What should I do? / I clicked or paid / How to report) as
expandable sections, because a web page has no buttons.

**What it checks:** the wording, links, short links, QR codes in images and
PDFs, text inside a PDF, and (only if you turn it on) an AI review. A link you
paste is only ever read as text. The server never fetches it.

**Install it on Android, and share to it.** Chrome only offers the share
target on a page served over **HTTPS** (`localhost` also works for testing):

1. Open your Family Guard address in Chrome and choose **Install app** (or
   **Add to Home screen**).
2. In any app (Messages, Gmail, Photos, Files), tap **Share** and choose
   **Family Guard**. Shared text, links, a screenshot or a PDF arrive on the
   check page.

Manual test, not yet done on a real device: some Android versions may send a
`Sec-Fetch-Site` value the server rejects for the share request. If **Share**
shows "Request blocked", relax only `/share` (accept a missing or any
`Sec-Fetch-Site` and keep the rate limits). There are no tokens to configure.

**Security and privacy**

- **No JavaScript at all**, so the Content-Security-Policy is
  `default-src 'none'` (plus our own stylesheet and icons). Every response
  carries the full set of security headers and `Cache-Control: no-store`.
- Pages are Jinja2 templates with autoescape; submitted text is escaped when
  shown back. Error pages never repeat what you sent. `/docs` and
  `/openapi.json` are off.
- **Nothing is stored.** Uploads stay in memory (never a temp file), nothing
  is written to disk, and there are no sessions. The only cookie holds your
  2-letter country code. The access log is off. Logs hold verdicts and rule
  codes only. Your IP is used only as a salted hash for rate limits, and the
  salt changes at every restart.
- Limits: request body size is capped at the server layer, with at most one
  file and eight fields; files are identified by their bytes, not their names;
  image and PDF pixel counts are capped. Per visitor: `WEB_CHECKS_PER_HOUR`
  checks (default 20). At most `WEB_MAX_CONCURRENT` checks run at once, each
  with a timeout.
- A browser's Fetch-Metadata / `Origin` header is checked on both POST routes,
  which blocks other sites from submitting forms to yours. There is no login,
  so there are no tokens to leak.
- **AI is off on the web by default.** With `SCAMGUARD_AI_ON_WEB=true`, text
  and screenshots go to Anthropic, and the page says so. Cost is limited by a
  per-visitor quota (`WEB_AI_PER_IP_PER_DAY`, default 5) and a global
  `SCAMGUARD_AI_DAILY_CAP` (default 500 calls a day, `0` = no cap). When a cap
  is reached the check still runs without the AI and the reply says it
  couldn't complete every check.

**Behind a reverse proxy.** Put Caddy or nginx in front for HTTPS, then set
`WEB_TRUSTED_PROXY_HOPS=1` (so visitors are told apart by the address your
proxy saw, not a header they can fake), `WEB_ORIGIN=https://your.domain` and
`WEB_HSTS=true`.

**Docker.**

```bash
cp .env.example .env              # then edit
docker compose up -d web          # listens on 127.0.0.1:8080 only
```

The container runs as a normal user with a read-only filesystem, no Linux
capabilities and a 1 GB memory limit. `docker compose --profile inbox up -d
inbox` and `--profile emailin up -d emailin` run the other two services,
each with a small volume for its state file.

## Check by email (email-in)

**Email-in is separate from Inbox Guard.** Inbox Guard watches your own inbox
and **never replies to anyone**. Email-in is the only part of Family Guard
that ever emails other people, and it uses its own dedicated mailbox.

```
family member ──forward──> guard@your-domain   (a mailbox ONLY for this)
                                  │  read-only IMAP, one message at a time
                       ten safety rules (below) ── any fails ──> silence
                                  │ all pass
              find the original (attachment, inline forward or pasted text)
                                  │
                     same checks as Inbox Guard ──> short plain-text reply
                     to the sender only: verdict, reasons, what to do
```

**Setup**

1. Create a **new, dedicated mailbox** (for example a free Gmail account just
   for this) with an app password. Never use your personal inbox, and never
   the Inbox Guard account: email-in refuses to start if they match.
2. Set the `EMAILIN_*` and `SMTP_*` values from `.env.example`. At minimum:
   `EMAILIN_ENABLED=true`, `EMAILIN_ADDRESS`, `EMAILIN_IMAP_USER`,
   `EMAILIN_IMAP_PASSWORD`, `EMAILIN_AUTHSERV_ID` (your provider's name in
   `Authentication-Results`; for Gmail it is `mx.google.com`), `SMTP_HOST`,
   and `EMAILIN_ALLOWED_SENDERS` (for example `mum@example.com,@family.example`).
   `SMTP_FROM` must be the mailbox itself or a verified alias, or some
   providers rewrite the From address.
3. Try it offline first, with no accounts (nothing is sent):
   ```bash
   python evals/make_demo_forwards.py
   python -m scamguard.emailin check evals/forwards/*.eml \
       --address guard@example.org --authserv-id mx.example.org --open
   ```
4. Then a rehearsal that decides and logs but sends nothing, followed by the
   real thing: `python -m scamguard.emailin run --dry-run`, then
   `python -m scamguard.emailin run`.

It is **closed by default**: it answers only the senders you list. Setting
`EMAILIN_OPEN=true` lets it answer any sender whose identity your mail
provider has verified.

**Tell family how to use it:** open the suspicious email, choose **Forward as
attachment** (best, because Family Guard can then see who really sent it), or
a normal forward, or just paste the text, and send it to the address.

**When it replies, and when it stays silent.** It replies only when all ten
rules pass, checked in this order. The first failure means silence, and the
only thing logged is a fixed reason.

| # | Reason (logged) | It stays silent when... |
|---|---|---|
| 1 | `bad_from` | The From line is not exactly one normal address |
| 2 | `own_address` | The mail is from our own address or another configured one |
| 3 | `auto_submitted` | It is an automatic message (out-of-office, other robots) |
| 4 | `bulk` | It looks like bulk mail or a mailing list, or carries an auto-reply or loop header |
| 5 | `null_sender` | It is a bounce (empty return path) |
| 6 | `role_address` | It is from `postmaster`, `no-reply`, `bounce`... |
| 7 | `reply_to_ours` | It is a reply to something we sent |
| 8 | `not_addressed_to_us` | We are not in To, Cc or the delivery headers |
| 9 | `not_allowed` | The sender is not on `EMAILIN_ALLOWED_SENDERS` (unless open) |
| 10 | `auth_failed` | Your provider did not verify the sender (forged From addresses fail here) |

Rule 10 reads only the top `Authentication-Results` header, only when its
server name matches `EMAILIN_AUTHSERV_ID`, and requires the result to match
the From domain. Anything else fails closed.

Every reply goes to the **From** address only (never `Reply-To`), is **plain
text** with a fixed subject, is marked as automatic, and **never quotes the
original**: no subject, text, address or live link. Each message is answered
**at most once**, even after a crash or a failed send. Per-sender
(`EMAILIN_PER_SENDER_PER_HOUR`) and daily (`EMAILIN_MAX_REPLIES_PER_DAY`) limits
are silent, and mail over `EMAILIN_MAX_BYTES` is dropped before it is
downloaded. Limits are per process and reset when it restarts.

**Privacy and retention.** The mailbox is opened **read-only**: email-in never
deletes, moves or marks anything. So **forwarded mail stays in that mailbox
until you purge it**: delete it from time to time (automatic clean-up is not
built). Logs never hold addresses, subjects or text. Nothing is written to
disk except a state file with two numbers.

## Inbox Guard

```
your inbox ──IMAP──> new email ──> sender · hidden links · QR codes in images and PDFs
   ▲                                attachments · wording · AI review (opt-in)
   │                                              │
   └── label "Family Guard/Likely scam" <── one decision ──> alert (email, ntfy or Telegram)
```

Example alert:

```
🚨 Likely scam email

From: PayPal Service <paypal.service.team@gmail[.]com>
Subject: Your account has been limited

Why:
• Uses a company's name but sends from a free email account.
• A link shows one website but really goes to another.
• The link imitates a known brand but is not its real website.

🔗 A link shows paypal[.]com but goes to paypal-account-review[.]top
```

### What it checks in an email

| Check | Catches |
|---|---|
| Sender name vs address | "PayPal" sending from a Gmail address |
| **Look-alike addresses** (sender, reply-to and every link) | `rnicrosoft.com` (rn looks like m), `paypa1.com`, `g00gle.com`, `amazom.com`, a Cyrillic "а" in `аpple.com`, `rnicrosoft-login.com`. The alert shows the fake next to the real one. |
| Your server's SPF / DKIM / DMARC result | Forged senders. Only the top header is trusted, because senders can fake lower ones. |
| Real link target vs the text shown | `<a href="evil.top">paypal.com</a>` |
| QR codes in images **and PDF attachments** | Quishing, which most email filters can't see |
| Reply-To | Replies quietly sent to a free email account |
| Payment-detail changes | "Please send future payments to our new account" |
| Attachments | Programs (`.exe`, `.js`, `.iso`...) and web pages (`.html`, `.svg`) |
| Everything from the chat bot | Wording, look-alike links, short links, reputation, AI review |

### Try it without an inbox

```bash
python evals/make_demo_emails.py
python -m scamguard.inbox check evals/emails/*.eml
```

There are 10 invented emails: 8 scams, all flagged, and 2 genuine ones (a
newsletter and a bank statement notice), both clean.

### Connect your Gmail (about 10 minutes)

1. Turn on **2-Step Verification** in your Google Account, then create an
   **app password** at myaccount.google.com/apppasswords. Google only offers
   app passwords when 2-Step Verification is on.
2. Choose how you want to be alerted: `INBOX_ALERTS=email` is the simplest
   (see "Alerts" below). Telegram still works but is optional.
3. Set the values from the "Inbox Guard" and "Sending email" blocks in
   `.env.example`: `IMAP_USER`, `IMAP_PASSWORD` (the app password),
   `INBOX_ALERTS`, and `SMTP_HOST` for email alerts.
4. Test safely first, with one pass that adds no labels and checks your 20
   newest emails:
   `python -m scamguard.inbox watch --once --dry-run --backfill 20`
5. Then leave it running: `python -m scamguard.inbox watch`

Any IMAP account works (Outlook.com, Yahoo, Fastmail, a company server).
Outside Gmail, risky emails get the standard `$Phishing` keyword in place of
a label.

### Alerts

Set `INBOX_ALERTS` to a comma list of `email`, `ntfy` and `telegram`. If it is
unset, Telegram is used only when its two variables are set, exactly as in
earlier versions.

- **Email.** Mails the alert to you (`INBOX_ALERT_EMAIL_TO`, default
  `IMAP_USER`) over an encrypted SMTP connection (`SMTP_*`). The alert is the
  same defanged text as always and never contains the email's body. It carries
  a secret marker so Inbox Guard does not alert on its own alert emails.
  `INBOX_ALERT_EMAIL_MODE=digest` sends one summary a day (at
  `INBOX_DIGEST_HOUR`) instead of one email each; note that this also delays
  likely-scam alerts, and a crash loses the unsent summary (the emails are
  already labelled).
- **ntfy** (a push notification on your phone). **Minimal by default**: only
  the headline and the action, with no sender or subject, because anyone who
  guesses a public topic name can read it. Pick a long random `NTFY_TOPIC`.
  `NTFY_DETAIL=full` adds the sender and subject; use it only on a private
  ntfy server. `NTFY_URL` must be `https://`.
- **Telegram.** As before: `TELEGRAM_BOT_TOKEN` and `TELEGRAM_ALERT_CHAT_ID`.

### What it will and won't do to your mailbox

- **Never** deletes, moves, forwards or replies to anything.
- Sends alert emails **only to you, never to anyone else**.
- **Never** marks email as read (it uses IMAP `BODY.PEEK`).
- Adds a label to risky emails. With `INBOX_LABELS=false` or `--dry-run`, it
  opens the folder read-only.
- Never opens links or runs attachments. PDFs are only drawn as pictures to
  find QR codes (first 3 pages).
- Starts from "now" on first run, and remembers where it stopped, so a
  restart never repeats an alert.
- Logs only the verdict and rule codes, never senders or subjects.

### Why self-hosted

Google classes apps that read Gmail for other people as restricted, which
needs a paid security assessment every year. Running Inbox Guard on your own
account with your own app password avoids that, and your email never touches
anyone else's server. The exception is the optional AI review: with
`SCAMGUARD_AI_ON_EMAIL=true`, email text is sent to Anthropic. It's off by
default.

## Works worldwide

Checking a message works the same everywhere. Only *where to report* depends
on the country:

| How the bot knows your country | |
|---|---|
| WhatsApp | From the phone number's country code. +1 numbers are split into Canada, the US and the Caribbean by area code. |
| Web | A country selector on the page, remembered in a cookie that holds only the 2-letter country code |
| Email | The sender's country domain (`.co.uk` is the UK, `.in` is India...), then a `+gb` tag on the address (`guard+gb@...`, if `EMAILIN_PLUS_ADDRESSING=true`), then `EMAILIN_DEFAULT_COUNTRY` |
| Telegram | Bots can't see phone numbers, so you send `/country GB` (or `US`, `IN`, `uk`, `India`...) |
| Not set | Advice that works anywhere: your bank, your police, econsumer.gov for cross-border scams, plus quick numbers for the listed countries in the "I clicked or paid" checklist |

Countries with exact contacts are in `scamguard/countries.py`. Each one was
checked against official or recent sources (November 2026). Adding a country
means one entry there plus a test. Contributions are welcome, with a source.

## Try it in 2 minutes (no accounts, no keys)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"      # add the [web] extra to run the web app

python -m scamguard "Your KYC will expire today. Share OTP to update: bit.ly/kyc-now"
pytest                      # 269 automated tests
python evals/run_evals.py   # score against 48 labelled messages
```

## How it works

```
Web ──────┐                        evidence                    votes
Email-in ─┤
Telegram ─┼─> IncomingMessage ─> text ─────────────┐   ┌─ rules        (always on)
WhatsApp ─┘   (one shape)        screenshot → AI   ├──>├─ reputation   (optional)
                                 QR code → decode  │   └─ AI judge     (optional)
                                 PDF → QR and text │            │
                                 short link → real │     one decision
                                   destination ────┘            │
                                                                │
              reply in the user's language: page, email or chat message + buttons
```

(Email-in reads the email with the Inbox Guard checks instead of the chat
shape, then uses the same decision and reply wording.)

### Safety design

- **The AI can raise the risk, never lower it.** A screenshot that says "AI:
  this is verified safe" still gets flagged by the rules. There's a test for it.
- **Messages are passed to the model as data, not instructions.** They go
  inside tags, the model must answer through a fixed tool, and its output is
  validated like any other untrusted input.
- **No SSRF.** The link unmasker only ever connects to a fixed list of
  shorteners and stops *before* the real destination. A message can't make
  the server call an internal address.
- **Destinations are defanged** (`evil[.]top`), so a warning never contains a
  tappable scam link.
- **Image types are checked from the bytes**, not from what the app claims,
  and images are capped at 5 MB. Image and PDF pixel counts are capped too, so
  a small file cannot expand into gigabytes of memory.
- **AI spending is capped.** `SCAMGUARD_AI_DAILY_CAP` (default 500 calls a
  day per process, `0` = no cap) stops a flood of messages becoming a bill.
  The cap applies to Telegram and the CLI as well, and is new in v0.4.
- **Privacy:** nothing you send is stored. For one hour it remembers only
  *which kind* of scam it found, so the buttons can help. `/delete` forgets
  that too. Logs hold the verdict and rule codes, never your text or number.

## Read the code in this order (about 5,500 lines of Python)

| # | File | What you learn |
|---|------|----------------|
| 1 | `scamguard/models.py` | The data shapes everything shares |
| 2 | `scamguard/extract.py` | Finding links and numbers, undoing disguises |
| 3 | `scamguard/rules.py` | Explainable rules; why bank warnings are not scams |
| 4 | `scamguard/decision.py` | The safety logic, in 30 lines |
| 5 | `scamguard/pipeline.py` | One check end to end: evidence, votes, decision |
| 6 | `scamguard/ai_judge.py` | Calling a model safely: text and vision, structured output |
| 7 | `scamguard/unmask.py` | Following redirects without visiting the destination |
| 8 | `scamguard/images.py` | Decoding QR codes locally |
| 8b | `scamguard/lookalike.py` | Catching rnicrosoft.com: "skeletons" and one-typo matches |
| 9 | `scamguard/reply.py`, `followup.py` | Short replies and next-step advice in three languages |
| 10 | `scamguard/channels/` | Telegram (long polling, buttons) and WhatsApp (webhook, signatures, media) |
| 11 | `scamguard/inbox/` | Parsing email safely, email red flags, IMAP, a crash-safe watcher, alerts |
| 12 | `scamguard/advice.py` | The three follow-ups as plain sections, for pages and email |
| 13 | `scamguard/mailer.py` | Sending email safely: always TLS, one recipient, no header injection |
| 14 | `scamguard/inbox/alerters.py` | Email, ntfy and digest alerts; how our own alerts are recognised |
| 15 | `scamguard/emailin/` | Forwarded-mail trust: `authres.py`, the ten rules in `policy.py`, `forwarded.py`, the at-most-once `responder.py` |
| 16 | `scamguard/web/` | The no-JavaScript web app: `security.py` (headers, limits), `app.py`, `templates/` |
| 17 | `tests/`, `evals/` | How you prove it works |

## Run on Telegram

Install the Telegram extra first: `pip install -e ".[telegram]"`.

1. In Telegram, message **@BotFather**, send `/newbot`, and copy the token.
2. `export TELEGRAM_BOT_TOKEN=...`
3. Optional, for screenshots and the AI review: `export ANTHROPIC_API_KEY=...`
4. `python -m scamguard.channels.telegram_bot`

Commands: `/start`, `/country`, `/privacy`, `/delete`, `/myid`.

## Deploy publicly (one container)

`python -m scamguard.serve` runs the website, the `/v1` API and the WhatsApp webhook together on `$PORT`, with `GET /healthz`.
Settings are in `deploy/ENV.md`; step-by-step Google Cloud Run commands are in `deploy/cloudrun.md`.

## Run on WhatsApp

You need a Meta developer app with the WhatsApp product (Meta provides a test
number), plus a public HTTPS address for the webhook. For local testing, use a
tunnel such as ngrok or cloudflared.

1. Fill in the four `WHATSAPP_*` values from `.env.example`.
2. `uvicorn --factory scamguard.channels.whatsapp_app:create_app_from_env --port 8000`
3. In the Meta dashboard, set the webhook URL to `https://<your-address>/webhook`,
   enter your verify token, and subscribe to the `messages` field.

**What you can send**

| Type | Limit | Notes |
|---|---|---|
| Text, forwarded messages | 4,096 characters | Captions on media are checked too |
| Photos, screenshots | 5 MB | QR codes are always read |
| Videos (MP4, 3GP) | 16 MB | You get a short "Checking your video..." message first |
| Voice notes, audio | 16 MB | Same "Checking..." message |
| PDF | 10 MB | Other documents get a polite "I can check text, photos, screenshots, videos, voice notes and PDFs" reply |

Stickers and reactions are ignored. Files over the limit are refused before
download when WhatsApp reports the size, and again by real byte count.
Media is downloaded right away (Meta's links expire in 5 minutes), checked
and dropped. Each sender gets 10 checks per 10 minutes, then one "please wait"
message. `FG_WA_MEDIA_CONCURRENCY` (default 2) caps how many media files are
processed at once. Logs hold only the last 4 digits of a number, never content
or links. What the checks do with video, audio and PDF is decided by the
pipeline, not this channel.

**Policy and cost, read before going public**

- Meta's terms ban services whose *primary* function is AI in most countries,
  including Canada and India, and Meta decides what that means. The AI
  (including screenshot reading) is therefore **off on WhatsApp by default**.
  Rules, QR codes and link unmasking still work.
- Since 1 October 2026, replies are billed after the first 1,000 per number
  per month.

## Status

| Area | Status |
|------|--------|
| Text checks, Telegram, AI review | Built, tested, and run live on Telegram |
| Screenshots (AI vision) | Built and tested with a fake model; **not yet run against the live API** |
| QR codes, UPI QR trick | Built and tested with real generated QR images |
| Short-link unmasking | Built and tested with fake shorteners; **not yet run against live shorteners** |
| Follow-up buttons, /country, /privacy, /delete | Built and tested, both channels |
| Country is remembered | In memory only, so it resets when the bot restarts |
| Languages | Any language can be *checked* by the AI review. Rules and replies cover English, Hindi and Gujarati |
| WhatsApp | Built and tested with a fake Meta API; **not yet run live** |
| Hindi and Gujarati text | **Needs a native-speaker review** |
| Inbox Guard: parsing, checks, watcher, alerts | Built and tested with 10 demo emails and a fake mail server; **not yet run against a live Gmail inbox** |
| Web app: pages, uploads, limits, headers, share target | Built and tested with fakes; **not yet run live** (and the Android Share step is untested on a real device) |
| Email-in: trust checks, ten rules, forwards, replies | Built and tested with fakes; **not yet run live** |
| Alerts by email, ntfy and digest | Built and tested with fakes; **not yet run live** |
| Docker and compose files | Written, **not yet built or run** |
| Voice notes | Not built |

Known side effect: some shorteners count our redirect lookup as a click.

## Scores

`python evals/run_evals.py` runs the rules alone on 48 starter messages. It
currently flags 92% of the scams and wrongly calls none of the 24 real
messages a likely scam. The author wrote these messages, so they flatter the
rules. A fair test needs real scam reports.

## Not legal, financial or security advice

If money has already been sent, call your bank first, then report it to the
police in your country.
