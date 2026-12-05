# Family Guard benchmark

Why this exists: the original eval (`evals/run_evals.py`, 48 self-written
messages, 92% flagged, 0 false alarms) was written by the same people who
wrote the rules. It cannot fail in an interesting way. This benchmark runs the
same rules-only pipeline over public data and over a separate hand-written
India set, and reports where it breaks.

```
python evals/benchmark/fetch.py          # optional: download public data (GitHub only)
python evals/benchmark/run_benchmark.py  # every source that is present
python evals/benchmark/run_benchmark.py --sources synthetic_india india_telecom_spam
python evals/benchmark/run_benchmark.py --jsonl my.jsonl --languages hinglish hi gu
```

Rules only: no AI judge, no reputation lookups, no network. "Flagged" means
the verdict is `likely_scam` or `suspicious`. Results go to
`evals/benchmark/results/` (gitignored).

## Normalised schema

One JSONL record per message:

```
{"id", "source", "text", "label": "scam|legit|spam", "category", "language", "label_method"}
```

- `label`: **scam** (tries to defraud), **legit** (ordinary genuine message),
  **spam** (unwanted marketing that is not fraud). Spam rows are reported
  separately and never count towards recall or false alarms. The task schema
  is scam/legit; `spam` is an extra bucket that keeps promotions from
  polluting either side.
- `language`: from script (`hi` Devanagari, `mr` via common Marathi words,
  `gu`, `bn`, `ta`, `te`, `pa`, ...). Latin script is split into `hinglish`
  (romanised Hindi, by marker words), `en`, and `other` (non-English Latin,
  e.g. German or French). Detection is heuristic; sources that state a
  language use theirs.
- `category`: set by hand for the synthetic set, by keyword rules for public
  data (`kyc_bank`, `otp`, `upi_payment`, `digital_arrest`, `delivery_customs`,
  `job_task`, `investment`, `lottery_prize`, `loan`, `utility`, `govt_refund`,
  `telecom`, `apk_malware`, `impersonation_family`, `sextortion_threat`,
  `other_scam`; legit: `otp_notice`, `bank_txn`, `delivery`, `utility_bill`,
  `telecom`, `travel_booking`, `personal_or_other`). Keyword categories are for
  slicing only and are approximate.
- `label_method`: `hand_written`, `source` (the dataset's own ham label),
  `source_phishing_report` (dataset says VirusTotal/APWG-confirmed phishing),
  or `keyword_filter` (see next section).

### Scrubbing

Every text goes through `scrub()` on load: phone numbers become `[PHONE]`,
e-mail addresses `[EMAIL]`, 9 to 19 digit runs (accounts, cards, long
references) `[ACCOUNT]`, and the name part of UPI handles is replaced. URLs
are kept (they are the main evidence). Before the rules run, the placeholders
are swapped for fake but plausible values (`98765 43210`, `user@example.com`,
`123456789012`) so rules that look at phone numbers still see a number.
Smishtank's destination-number column is never read.

## Spam is not scam: label mapping

| Source label | Mapped to | Note |
|---|---|---|
| UCI / India telecom `ham` | legit | Chat and personal texts; the India set contains no bank notices |
| UCI / India telecom `spam` | scam if `scam_intent()` matches, otherwise spam | `scam_intent` is a keyword filter (KYC, account-blocked, prize+claim, share OTP, customs fee, work-from-home, ...). Written independently of the rules, but it is still a heuristic. Tagged `keyword_filter` |
| Smishtank (all rows are phishing reports) | scam, except rows that look like casino/marketing promos (spam) | Tagged `source_phishing_report`. Noisy: some confirmed "phishing" is crypto-login spam |
| Mendeley `smishing` (Munoz and Islam) | scam | planned mapping, not fetched (download blocked from sandbox) |
| Mendeley `ham` / `spam` (Munoz and Islam) | legit / spam (unscored) | planned mapping, not fetched |
| Synthetic / LLM sets `scam`, `ham`/`safe` | scam, legit | |

To leave out heuristic labels, read the `by_label_method` table: the
"Excluding heuristic (keyword_filter)" line is computed for you.

### Mendeley balanced spam and smishing set (not added, 2026-12-04)

Download blocked from sandbox: `data.mendeley.com` is refused by the agent
proxy, so the file was not fetched and no loader was added.

- Page: https://data.mendeley.com/datasets/vmg875v4xs (version 1, 4 July 2025,
  DOI 10.17632/vmg875v4xs.1)
- File: `Dataset_10191.csv` (1.31 MB; columns LABEL, TEXT, URL, EMAIL, PHONE),
  https://data.mendeley.com/public-files/datasets/vmg875v4xs/files/f167b0a7-c411-45d4-9cbc-ee06c3b42753/file_downloaded
- Size and labels: 10,191 messages, 3,397 each of ham, spam, smishing
- Licence: CC BY 4.0
- Citation: Munoz, Miriam; Islam, Muhammad (2025), "A Balanced Dataset for Spam
  and Smishing Detection using Large Language Models (LLMs)", Mendeley Data, V1,
  doi: 10.17632/vmg875v4xs.1
- Caveat: the description says an LLM was trained on the Mishra and Soni (2022)
  set to create it, so it is at least partly machine-generated. If added, mark
  it `synthetic=True`.
- Planned mapping: smishing to scam, ham to legit, spam to spam (unscored).

### junioralive Indian SMS set (already a source)

`india_telecom_spam` already loads `junioralive/india-spam-sms-classification`
(`dataset/spam_ham_india.csv`). Its LICENSE file was re-checked on 2026-12-04
and is the MIT licence (Copyright 2024 JuniorAlive). Labels are only ham/spam,
so spam maps to spam (unscored), or to scam when `scam_intent()` matches, and
ham to legit. Nothing new was added.

## Candidate datasets

Checked from dataset cards and repo pages on 2026-11-17. "Redistribute" is my
reading of the stated licence, not legal advice. Nothing third-party is
committed; everything external is fetched at run time into
`evals/benchmark/_cache/`.

| Dataset | Size | Languages | Labels | Licence | Redistribute? | Status |
|---|---|---|---|---|---|---|
| UCI SMS Spam Collection (via GitHub mirror `justmarkham/pycon-2016-tutorial` `sms.tsv`) | 5,574 (4,827 ham, 747 spam) | English (UK/Singapore, ~2012) | ham/spam | CC BY 4.0 | Yes with attribution. The GitHub mirror has no licence file of its own; the licence is UCI's | **Fetched, used** |
| `junioralive/india-spam-sms-classification` (`dataset/spam_ham_india.csv`) | 2,267 (1,522 ham, 745 spam) | English, some Hinglish; Indian telco/retail promotions; ham is WhatsApp-group chat | ham/spam | MIT | Yes | **Fetched, used**. Provenance and consent are not described; some mojibake (fixed on load) |
| Smishtank, `wspr-ncsu/sms-phishing` (`phishing_messages.csv`; IEEE S&P 2024, arXiv 2402.18430) | ~68k rows, ~14k unique | Mostly English, plus German, French, Dutch, Spanish; Western targets | all rows reported phishing (VirusTotal/APWG) | MIT on the repo; the messages are user-submitted | Repo says MIT; I did not commit it because it carries destination phone numbers and third-party text | **Fetched, used** (de-duplicated by template) |
| SMS Phishing Dataset for ML and Pattern Recognition (Mishra and Soni, Mendeley `f45bkkt8pr`) | 5,971 (4,844 ham, 489 spam, 638 smishing) | Not stated (English in practice) | ham/spam/smishing | CC BY 4.0 | Yes with attribution | Not fetched: Mendeley is not reachable from the shell and I found no verified GitHub mirror. This is the best general smishing set to add |
| `anmolshrivastav/scam_ham_india_14_languages` (Hugging Face) | 14,000 (7,000 + 7,000) | 14: Assamese, Bengali, English, Gujarati, Hindi, Hinglish, Kannada, Kashmiri, Malayalam, Marathi, Odia, Punjabi, Tamil, Telugu | scam=1/ham=0 | MIT on the card; a third-party README calls it Apache-2.0, so verify | Likely yes | Not fetched: huggingface.co is blocked here. `fetch.py hf_india14_synthetic` and the `hf_india14_synthetic` loader are written but untested. Card says synthetic, generation method undocumented |
| `Ridham115/indian-scam-sms-synthetic-audited` (Hugging Face) | 1,580 | Hinglish 639, English 262, Hindi 167, Bengali-English, Marathi-English, Telugu-English, Tamil-English (romanised) | scam/safe + scam_type (KYC, lottery, courier, job, electricity, loan, fake OTP) | CC BY 4.0, plus the LLM providers' output terms | Yes with attribution; check provider terms | Not fetched. LLM-written, labels audited by an AI, card says not for measuring real accuracy |
| `Yash1072006/hinglish-scam-text-dataset` (Hugging Face) | 3,787 | ~3,700 English (UCI-derived), 63 Hinglish | benign/scam | cc-by-4.0 | Yes with attribution | Not fetched. Hinglish part is tiny; English part duplicates UCI |
| `jeyadev-jd/ScamShield` (GitHub), Indian test set | 6,061 (1,017 legit, 3,758 promo spam, 1,286 smishing) | English and romanised only | legit/spam/smishing, assigned by keyword rules | No LICENSE file on the repo; source licences listed (UCI CC BY, Mishra CC BY, junioralive MIT) | Unclear for the compiled file | Not used. A compilation of the above with keyword-assigned labels adds no new information |
| `siddhanthaditiyaa-beep/ScamShield-India` `data/messages.csv` | 693 public-dataset rows plus ~100 hand/LLM-written (en, hi, hinglish, mr, ml) | | scam/genuine | No LICENSE file | Unclear | Fetchable from GitHub; not used (unlicensed, overlaps UCI/Mendeley, small Indian-language part is self-written). Its README is a useful honest-evaluation reference |
| Indian cyber-scam phone-call transcripts, Hinglish (Hugging Face, two forks seen in search) | not checked | Hinglish | not checked | not checked | not checked | Not assessed. Phone-call transcripts, so a different input to a message checker |
| Kaggle SMS/phishing sets | not assessed | | | | | Not assessed: not reachable from the shell and licences vary per upload |

The Hugging Face and Kaggle items can be fetched from a normal machine; see
"Adding a source" below.

## What the committed data is

`evals/benchmark/data/india_synthetic.jsonl` (source `synthetic_india`):
98 scam and 89 legitimate messages written for this benchmark, MIT like the
rest of the repo. They are **synthetic**, written in one sitting by one
author, so they say nothing about real-world accuracy and share a blind spot
with whoever wrote the rules. Use them to compare rule versions, not to
publish a headline number.

- Languages: English 76, Hinglish 45, Hindi (Devanagari) 32, Gujarati 16,
  Marathi 5, Tamil 4, Bengali 4, Telugu 3, Punjabi 2.
- Scam categories: KYC/bank, OTP, UPI (collect requests, wrong transfer, QR,
  fake VPA), digital arrest and TRAI/CBI, courier and customs, job/task,
  investment groups, KBC lottery, loan-app threats, electricity cut-off,
  tax/e-challan, APK links, SIM/KYC, family impersonation, sextortion, FASTag.
- Legit categories: bank OTPs, UPI debit/credit alerts, card statements, EMI,
  Aadhaar OTP, EPFO, Amazon/Flipkart/Delhivery/Blue Dart/India Post notices,
  electricity and gas bills, recharges, IRCTC/IndiGo, appointments, school
  notices, LIC premium, official "bank never asks for OTP" warnings, and
  family chat in each language. Several deliberately sit close to scams (an
  OTP in a delivery notice, "update KYC at your branch").

`evals/benchmark/data/redteam_2026_11.jsonl` (source `redteam_synthetic`):
70 scams and 50 legitimate messages written adversarially in November 2026
(`--sources redteam_synthetic`). The scams are evasions (spaced "K Y C",
`0TP`, `p@y`, "sbi-update dot com", URLs split over lines, Cyrillic look-alike
letters, emoji, number words, typos, Hinglish, Devanagari mixed with Latin) and
2026 patterns (task and review jobs, FASTag/e-challan/PM Surya Ghar lures,
digital custody, boss gift vouchers, slow-burn "wrong number" openers). The
legit half is deliberately close to the scams (OTP "to the driver", power-cut
chat, an overdue-bill notice that says "may be disconnected", a Hinglish
"accident, he is fine now" message). It was written before the rules were
changed, then used to drive the fixes, so it is a regression set, not a fair
test: a 25-message hold-out written afterwards and never tuned on scored
21/25 (84%) before three small last patches.

All phone numbers, account-like numbers and e-mail addresses in it are
placeholders. A test fails if a raw 10-digit mobile number, a free-mail
address or a 12+ digit run appears in the file.

## Results

Run on 2026-11-17 against the scamguard rules in this branch (before the
parallel India-detection work lands; rerun after it). Seed 13, per-label caps
1,000 scam / 3,000 legit / 300 spam per source.

Headline, all four sources: 1,149 scams, 4,300 legit, 900 spam (unscored).

| Measure | Value |
|---|---|
| Scam recall (likely + suspicious) | 254/1,149 = 22.1% (95% CI 19.8 to 24.6) |
| ...of which "likely scam" | 8.3% |
| False alarm (legit marked likely scam) | 3/4,300 = 0.07% |
| Legit with any flag | 0.47% |

That headline is dominated by Smishtank (1,000 of 1,149 scams: Western brands,
crypto "account login" spam, French and German phishing), which the rules were
never built for. Read it by source:

| Source | Scams | Recall | Legit | False alarm | Any flag |
|---|---|---|---|---|---|
| synthetic_india (hand-written) | 98 | 64.3% | 89 | 1.1% | 2.2% |
| india_telecom_spam (real, Indian) | 12 | 58.3% | 1,211 | 0.0% | 1.0% |
| uci_sms (real, UK) | 39 | 74.4% | 3,000 | 0.03% | 0.2% |
| smishtank (real, Western) | 1,000 | 15.5% | n/a | n/a | n/a |

Indian sources only: 63.6% recall (70/110), 0.08% false alarm on 1,300 legit.
The 12 real Indian scams are too few to trust; see gaps.

By language (all sources): en 23.9% (820 scams), Hinglish 51.9% (27), Hindi
55.6% (18), Gujarati 75.0% (8), Marathi 66.7% (3), other-Latin (French,
German, ...) 8.2% (267). Hindi and Gujarati counts are small and all
synthetic.

By category, synthetic India set only (n in brackets): UPI payment 9% (11),
sextortion 0% (2), investment 60% (5), job/task 40% (10), utility cut-off 40%
(5), loan 60% (5), KYC 79% (14), digital arrest 89% (9), delivery/customs 100%
(5), lottery 100% (6). The UPI row matches the roadmap: UPI rules are Phase 1.

Real false alarms seen:
- A legitimate delivery notice ("Share the OTP 4412 only with the delivery
  executive") is marked likely scam via `asks_for_secret`. This pattern
  (OTP shared at the door) is common in real Indian courier messages, so it
  matters.
- UCI: "Send me your id and password" (a genuine ham text that really does
  ask for credentials, arguably mislabelled) and a riddle containing
  "police".
- Over-cautious (suspicious, not likely): one Hindi OTP notice in the
  synthetic set.

Legit false-alarm numbers are **not** evidence the rules are safe on Indian
bank notices: the only real Indian ham is WhatsApp chat, and the bank/OTP/
delivery legit messages are my own writing.

### Top missed-scam patterns (to guide rule work)

Full list of 20 per run is in `results.json` under `top_missed_patterns`.
Recurring shapes, with a sample each:

1. UPI social-engineering with no link: wrong transfer ("galti se aapke Paytm
   me 12000 chale gaye... wapas bhej do"), QR receive, collect-request plus
   UPI PIN, fake VPA fee. En, Hinglish, Hindi, Punjabi all missed.
2. Utility cut-off with a phone number and no link: "electricity connection
   will be cut tonight... call the officer on [PHONE]" (en, Hinglish, Hindi).
3. Task/job and investment lures without a link: "Ghar baithe kamao...
   YouTube videos like karna", "commission nikalne ke liye pehle 2000
   deposit", "VIP trading group... 100% pakka profit".
4. TRAI SIM-disconnect in Hindi ("9 दबाएं") and Hindi KYC with phone number.
5. Courier/customs-fee phishing with a bare domain: "unpaid customs fee...
   please visit: en-gb-access.net" (x6 in Smishtank).
6. Bank "block today, update PAN" lures with obfuscated words ("PA.N Card",
   "P.AY.P.A.L", "parceI is heId") and odd TLDs.
7. Government-benefit and tax lures: "GOV-UK energy bill support, you are
   owed 400", ATO "update your tax details".
8. Account-login crypto spam (`www.usdt....com Account Login... Total:`)
   dominates Smishtank misses (one template family, about 40 of the sampled rows).
9. UK prize lines with premium numbers: "U have won the 750 Pound prize.
   2 claim call ... 10p per min" (UCI).
10. Foreign-language phishing (French "Ameli: carte vitale", German "Ihre
    Aktualisierung steht aus"): out of scope for an India-first product, but
    counted in the "other" language bucket.

## Gaps: what is missing

- **Real Indian scams in Indian languages.** No public set I could verify has
  human-labelled, real Hindi, Gujarati, Marathi, Tamil or Bengali scam
  messages. The only Indian-language data found is LLM-generated (Hugging
  Face sets) or my own. A credible Hindi/Gujarati number needs messages
  collected from real families, with consent and scrubbing; the roadmap's
  "Was this right?" button is the long-term source.
- **Real Indian legit notices.** The India telecom "ham" is group chat. There
  is no public corpus of real bank debit/credit alerts, OTPs, delivery and
  utility messages (they are personal data). False-alarm rates on these are
  the most product-relevant number and are currently only measured on 89
  hand-written messages. Volunteer-donated, scrubbed messages are the fix.
- **Digital arrest, UPI collect/QR, task scams, loan-app threats.** No public
  labelled data at all; only my synthetic examples.
- **Hinglish** real data: a handful of rows in public sets.
- **WhatsApp forwards** (voice notes, images, long chain messages): not
  covered; this benchmark is text only.
- **The Mendeley smishing set and the Hugging Face sets** are not yet
  fetched because those hosts are blocked from the build sandbox. Run
  `fetch.py` from a normal machine; the Hugging Face loader is untested.
- **Label noise.** `keyword_filter` labels separate scam from spam with a
  heuristic, categories and languages are keyword/script guesses, and
  Smishtank "phishing" includes marketing. Treat per-category numbers as
  directional.
- **Small n.** 12 real Indian scams and a few Indian-language rows carry wide
  confidence intervals; the harness prints 95% Wilson intervals on the
  headline.

## Adding a source

1. Check the licence allows redistribution, or keep it fetch-only.
2. Add a loader to `evals/benchmark/sources.py` that yields
   `make_record(...)` and register it in `SOURCES` (mark `synthetic=True` for
   anything written by people or LLMs, so it is excluded from the "real data
   only" line).
3. Add the download to `evals/benchmark/fetch.py` (`RAW` dict) and the file
   name to `available_sources()`.
4. Only commit files that are clearly redistributable and already scrubbed.

Attribution: UCI SMS Spam Collection, Almeida, Hidalgo and Yamakami (CC BY
4.0); Smishtank/NCSU, "On SMS Phishing Tactics and Infrastructure" (IEEE
S&P 2024); junioralive Indian telecom SMS collection (MIT).

## Results log

Rules only, seed 13, same sampling caps.

| Date | Version | Indian synthetic recall | Indian synthetic false alarm | Real Indian (12 scams) | UPI (synthetic) | Hinglish | Hindi | All real data |
|---|---|---|---|---|---|---|---|---|
| 2026-11-17 | v0.4 baseline | 64.3% | 1.1% | 58.3% | 9% | 51.9% | 55.6% | 18.2% recall, 0.0% false alarm |
| 2026-11-17 | + India rules | 76.5% | 0.0% | 58.3% | 81.8% | 70.4% | 72.2% | 18.2% recall, 0.0% false alarm |
| 2026-11-17 | v0.6 (+ family impersonation) | 77.6% | 0.0% | 58.3% | 81.8% | — | 82.4% | unchanged |

Rules only, seed 13, sources `synthetic_india uci_sms india_telecom_spam
redteam_synthetic`. "Real" legit is UCI plus India telecom ham (4,211 messages).

| Date | Version | Red-team recall (70) | Red-team false alarm (50) | synthetic_india recall / false alarm | UCI legit likely / any flag (3,000) | Telecom legit likely / any flag (1,211) | evals/messages.jsonl |
|---|---|---|---|---|---|---|---|
| 2026-11-22 | before red-team fixes | 40/70 = 57.1% (23 likely) | 1/50 = 2.0% (3 any flag) | 76/98 = 77.6% / 0/89 | 2 / 6 | 0 / 12 | 22/24 flagged, 0/24 false alarms |
| 2026-11-22 | + normalisation step, red-team rules | 70/70 = 100% (50 likely) | 0/50 = 0.0% (1 any flag: overdue-bill notice) | 82/98 = 83.7% / 0/89 | 2 / 6 | 0 / 12 | unchanged |

Red-team by language, before to after (flagged scams): en 29 to 45 of 45,
Hinglish 6 to 18 of 18, Hindi 4 to 4 of 4, Gujarati 1 to 2 of 2, Marathi 0 to 1
of 1. The 100% is in-sample; the untuned hold-out is the better guide (84%).

The synthetic set was written by the same team as the rules, so treat it as a
regression check, not a headline. "All real data" is dominated by Western
smishing (Smishtank), which is out of scope for an India-first product.

## Results 2026-12-04

Rules only (`scamguard` rules, no AI review, no network), seed 13, default
caps. Sources present: `synthetic_india`, `redteam_synthetic`, `uci_sms`,
`india_telecom_spam`, `smishtank`. The Mendeley set could not be fetched, so
these numbers cover no new data; they are a fresh run of the existing sources.
6,469 records (1,219 scam, 4,350 legit, 900 spam unscored).

Headline: scam recall 343/1,219 = 28.1% (95% CI 25.7% to 30.7%), likely scam
169/1,219 = 13.9%. False alarm 2/4,350 (about 0.05%). Legit with any flag
20/4,350 = 0.5%. Real (non-synthetic) data only: recall 18.2% on 1,051 scams,
false alarm 0.0% on 4,211 legit.

| Source | Scams | Recall | Legit | False alarm | Any flag | Spam flagged |
|---|---|---|---|---|---|---|
| india_telecom_spam | 12 | 58.3% | 1,211 | 0.0% | 1.0% | 4.7% |
| redteam_synthetic | 70 | 100.0% (in-sample) | 50 | 0.0% | 2.0% | n/a |
| smishtank | 1,000 | 15.5% | 0 | n/a | n/a | 2.7% |
| synthetic_india | 98 | 83.7% | 89 | 0.0% | 1.1% | n/a |
| uci_sms | 39 | 74.4% | 3,000 | 0.1% | 0.2% | 4.3% |

By language (scams, recall / legit any-flag): en 865, 28.6% / 0.5%; hinglish 45,
88.9% / 0.0%; hi 22, 81.8% / 5.9%; gu 10, 90.0% / 0.0%; mr 4, 75.0% / 0.0%;
other (non-English Latin) 267, 8.2% / 0.3%; bn 2, ta 2, te 1, pa 1 are too
small to read.

The low overall figure is driven by Smishtank (Western smishing, many
crypto-login and non-English lures), which is out of scope for an India-first
product. Synthetic rows were written by the rule authors and are a regression
check only. Small Indian-language counts have wide intervals.
