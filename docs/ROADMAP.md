# Family Guard Roadmap

## Positioning

> The scam checker for Indian families: in your language, inside your family
> group, and it tells you what to do next.

We do not compete with NordBot on reach. We win on depth in one market:
Indian languages (including Hinglish), UPI-specific scams, the family group
where people already forward suspicious messages, honest verdicts (never
"safe"), and country-specific next steps.

Every phase ends with a gate. If a gate fails, we stop or change direction
instead of building more.

## Phase 0: Credible foundation (2 weeks)

| # | Task | Owner | Done when |
|---|---|---|---|
| 0.1 | Fix the cookie test (newer httpx keeps both cookies) | Done | 269/269 pass |
| 0.2 | GitHub Actions CI (Python 3.11 and 3.12, pytest, evals) | Done | Workflow file valid, runs locally |
| 0.3 | `pyproject.toml` metadata, optional extras (telegram, whatsapp) | Done | Web-only install works without Telegram |
| 0.4 | SECURITY.md, CONTRIBUTING.md, short README top section | Done | Files present |
| 0.5 | Real benchmark: public datasets, harness with per-language and per-category scores | Done | Harness runs; dataset sources and licences documented |
| 0.6 | Live reputation lookups and free threat feeds (URLhaus) | Later (needs network) | Lookups verified against live services |
| 0.7 | Publish on GitHub, demo video, LinkedIn post | Owner | Repo public and green |

**Gate:** honest benchmark score published. Below about 85% on real data,
fix detection before anything else.

## Phase 1: Detection depth for India (3–4 weeks)

- UPI checks: fake UPI IDs, collect-request fraud, QR "receive money",
  fake customer-care numbers.
- India scam playbook: digital arrest, task and job scams, KYC expiry,
  electricity disconnection, courier and customs, investment groups.
- Hinglish first, then Marathi, Tamil, Bengali, Telugu.
- Reporting: 1930 helpline, cybercrime.gov.in, Chakshu text pre-filled.

Started: gap audit and first India rules, with tests (see docs/INDIA_DETECTION.md).

**Gate:** beats a plain "paste it into an AI" baseline on the benchmark.

## Phase 2: Family-group bot (3–4 weeks)

- Bot in the family group checks forwarded messages automatically.
- Quiet mode: speaks only when there is a red flag.
- Telegram group bot first (privacy mode off or admin). Verify that
  forwards and photos arrive in a test group before building more.
- WhatsApp: 1:1 forward-to-bot only. An in-group bot in an existing family
  group is not possible on WhatsApp (needs an Official Business Account,
  8-member cap, invite-link only). See docs/PLATFORM_RESEARCH.md.
- Clear opt-in for every group member.

**Gate:** 10 real families use it for 2 weeks and keep it on.

## Phase 3: Launch and data flywheel (4 weeks)

- WhatsApp production: Meta business verification, current pricing.
- "Was this right?" button on every verdict (built: labels and counts only, see docs/FEEDBACK.md).
- Sharing a message to improve Family Guard is not built. It would store message content, so it needs the
  person's explicit, separate consent for each message, an opt-in that is off by default, a way to delete what
  was shared, and a rewritten privacy page and bot privacy text before it ships. Until then nothing a person
  sends is ever kept.
- Weekly scam-trend page for content marketing.

**Gate:** 1,000 active users and a published error rate.

## Phase 4: Sustainability (ongoing)

- Cost control: rules first, AI only when needed, cache repeat messages.
- Funding: grants, bank CSR partnerships, paid API, SME Inbox Guard tier.

## Risks

- Scammers using the bot as a test oracle: rate limits, no rule-level detail.
- India's DPDP Act: minimal storage, privacy policy, deletion.
- Liability: keep "never says safe".
- Cost spikes: keep the AI budget caps.
- Time: 3–4 months part-time, alongside client work.
