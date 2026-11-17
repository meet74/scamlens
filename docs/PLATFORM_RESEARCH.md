# Group-bot platform research (17 Nov 2026)

Question: can Family Guard sit inside a family's existing group chat and
check forwarded messages automatically?

## Verdicts

| Platform | In-group bot in an existing family group | 1:1 forward-to-bot |
|---|---|---|
| Telegram | **Feasible now** (privacy mode off, or bot as admin) | Feasible |
| WhatsApp | **Not feasible** | **Feasible now** (Cloud API, no Official Business Account needed) |

## WhatsApp

- The Groups API needs an Official Business Account (OBA), caps groups at
  8 people including the bot, works by invite link only, and cannot import
  or join existing groups.
  ([Meta docs](https://developers.facebook.com/documentation/business-messaging/whatsapp/groups/),
  [Periskope](https://periskope.app/blog/normal-whatsapp-groups-vs-whatsapp-groups-api))
- OBA requires "notable brand" status. An open-source solo project is
  unlikely to qualify.
  ([WeTarseel, third party](https://wetarseel.ai/whatsapp-official-business-account-requirements-in-2026-the-complete-eligibility-checklist/))
- Pricing changed on 1 Oct 2026: service messages inside the 24-hour window
  are billable after 1,000 free per number per month. India service rate
  reported around ₹0.145 (secondary source, check Meta's INR rate card).
  ([YCloud](https://www.ycloud.com/blog/whatsapp-api-message-pricing-update-effective-october-1-2026),
  [AiSensy](https://m.aisensy.com/blog/whatsapp-pricing-update-october-2026/))
- Policy: Meta bars general-purpose AI assistants from the Business API
  (from 15 Jan 2026, "sole discretion"). A narrow scam checker likely falls
  outside it, but this is not confirmed with Meta. Keep replies narrow:
  verdict, reasons, next step.
  ([TechCrunch](https://techcrunch.com/2025/10/18/whatssapp-changes-its-terms-to-bar-general-purpose-chatbots-from-its-platform))
- Unofficial WhatsApp Web libraries could join existing groups but violate
  WhatsApp's terms and risk bans. Not recommended.

## Telegram

- With privacy mode off, or added as admin, a bot receives all group
  messages. Changing privacy mode requires re-adding the bot.
  ([Telegram bot features](https://core.telegram.org/bots/features.md))
- Forwarded messages and photos should arrive (the Message object has
  `forward_origin` and `photo`), but this must be verified in a test group.
- Rate limit about 20 messages per minute per group; quiet mode makes this
  irrelevant.

## Existing products

- WhatsApp Scam Alert (limited beta, Aug 2026): on-device banner for
  senders outside contacts. Does not cover what a family member forwards.
  ([Malwarebytes](https://www.malwarebytes.com/blog/news/2026/08/whatsapp-is-testing-a-new-warning-for-scam-messages))
- The Quint's Scamguard: a 1:1 WhatsApp tipline in English and Hindi.
  ([The Quint](https://www.thequint.com/news/webqoof/the-quint-new-ai-powered-chatbot-scamguard-with-suwali))
- No product found that sits quietly in the family group. Not proof none exists.

## Decision for Phase 2

1. Telegram group bot with quiet mode first. Verify forward and photo
   delivery in a test group before building more.
2. WhatsApp: 1:1 forward-to-bot, with a simple "how to forward" guide for parents.
3. Do not build around WhatsApp groups unless Meta relaxes the OBA rules.
4. Group members must opt in clearly, since the bot reads everyone's messages.
