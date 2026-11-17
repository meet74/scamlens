# Security Policy

## Reporting a vulnerability

Please report security issues privately using GitHub security advisories:
go to the repository's **Security** tab, then **Report a vulnerability**.
Do not open a public issue for a vulnerability. Include steps to reproduce,
the version, and the impact you see. We aim to acknowledge reports within a
few days.

## Scope

In scope: the `scamguard` package, including the web app, email-in, Inbox
Guard, the chat bots, the Dockerfile and compose files, and the detection
rules when a flaw could mislead users or harm them (for example, a bypass
that makes a clear scam look harmless, or injection through message content).

Out of scope: scams the detector simply misses (open a normal issue with a
synthetic example), vulnerabilities in third-party services, and problems that
need an attacker who already controls your server or API keys.

## Design notes relevant to security

- The app **stores nothing users submit**. Messages, screenshots and PDFs
  are processed and discarded.
- It **never tells a user a message is "safe"**. The best result is "no red
  flags found", with advice to verify through an official channel.

If you find behaviour that contradicts either point, please report it.

## Secrets

Never put real API keys, bot tokens or mailbox passwords in issues, pull
requests or test fixtures. Rotate any secret you think has leaked.
