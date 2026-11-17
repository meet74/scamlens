# Changelog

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
