# India detection: gap audit and what changed

Scope: rules only (`run_rules`, no AI, no network). The AI layer can only raise
risk, so anything the rules miss is a floor, not a ceiling. Example messages
are paraphrased patterns with made-up numbers, not real scam texts.

Verdict words below are what `decide()` returns from the rules alone:
**LIKELY** (likely scam), **SUSP** (suspicious), **MISS** (no red flags).

## How the audit was run

A probe set of 50 scam wordings (English, Hinglish, Hindi, Gujarati) and 26
genuine Indian messages (HDFC/SBI OTP and debit/credit SMS, Amazon, Blue Dart,
Delhivery, electricity bills, bank KYC reminders, UPI collect notices, telecom,
EMI, government awareness text) was run through the rules before and after the
change. The same cases now live in `tests/test_india.py`.

Three false alarms on genuine messages were found in the *existing* rules and
fixed first, because they matter more than any miss:

| Genuine message | Before | Cause | Fix |
|---|---|---|---|
| Delhivery: "Share OTP 4521 with the delivery agent only on receipt." | LIKELY (HARD `asks_for_secret`) | "share ... OTP" with no warning word | Skipped when the OTP is for the delivery agent/partner/rider and the message has no link |
| Hinglish bank warning: "OTP kisi ko mat batao" | LIKELY (HARD) | Only English negation was checked for Hinglish | "mat/na/nahi/kabhi" inside the match now means a warning |
| MHA-style notice: "Digital arrest is a scam. Report at 1930 or cybercrime.gov.in" | LIKELY (HARD `digital_arrest`) | Keyword match with no context | Awareness notices (warning word plus a 1930 / cybercrime / Chakshu pointer) no longer raise `digital_arrest` or `threat_legal` |

Still open (existing behaviour, not changed): India Post "could not be delivered,
we will re-attempt tomorrow" gets SUSP from `parcel_fee`. It stays below "likely
scam", so it was left alone.

## Gap audit by scam type

"Before" is the rules-only verdict on the paraphrased pattern. "After" is the
verdict after this change. New signal strength is in brackets.

| Scam type | Example pattern (paraphrased) | Before | After | Signal |
|---|---|---|---|---|
| UPI collect-request fraud | "A collect request of Rs X is pending. Accept it and enter your UPI PIN to receive the money." | EN: LIKELY (via generic OTP/PIN rule). Hinglish, Hindi, Gujarati: MISS | LIKELY in all four | `upi_pin_to_receive` (HARD): PIN, "accept the request" or "approve" tied to receiving money |
| Fake UPI IDs / VPAs | "Pay the fee to refund.desk@ybl / customercare.sbi@okaxis" | MISS (SUSP only if "registration fee" was also present) | SUSP alone; LIKELY with any second flag | `fake_upi_id` (SOFT): a UPI ID whose name sounds like a bank, refund desk or agency, plus a "pay/send" verb |
| QR "scan to receive money" | "Scan this QR to receive Rs 3000" as plain text | Image with a readable `upi://pay` payload: HARD. Text only: MISS | LIKELY | `scan_qr_to_receive` (HARD): text twin of the existing `qr_receive_money_trick`, in English, Hinglish, Hindi, Gujarati |
| KYC / PAN / Aadhaar expiry | "Your PAN will be blocked today. Update at <non-bank link> or call 98xxxxxx" | LIKELY (EN, Hindi, Gujarati, Hinglish with a number) | unchanged | Existing `threat_account` plus `call_unknown_number`. No new rule: real banks do send KYC reminders, so a lone keyword rule would cause false alarms |
| Electricity disconnection | "Connection will be cut tonight 9:30 pm, bill not updated, call officer 98xxxxxx" | EN, Hindi, Gujarati: LIKELY. Hinglish ("kaat diya jayega"): MISS | LIKELY in all four | Widened `threat_account` with Hinglish verbs (band/kaat/block ho jayega). A normal bill with a due date stays quiet |
| Digital arrest, fake CBI/ED/customs/TRAI | "This is CBI. A case is registered on your Aadhaar. Transfer funds to the RBI safe account." | Only the literal words "digital arrest" or "stay on video call ... police" were HARD. CBI/ED/TRAI wording: SUSP at best. Hinglish TRAI: MISS | LIKELY | `safe_account_transfer` (HARD), `agency_impersonation` (SOFT), Hinglish/Hindi/Gujarati "video call par rahiye" added to `digital_arrest` |
| Courier/FedEx parcel with drugs | "A parcel in your name was seized at customs with drugs and passports. Press 1." | EN: SUSP. Hinglish: MISS | LIKELY | `parcel_drugs_scam` (HARD): needs a parcel word, "in your name" and a drugs word together |
| Task / part-time job / "like videos" | "Like YouTube videos, earn Rs 5000 a day" then "deposit Rs 1000 to unlock the next task / withdraw commission" | First message EN, Hinglish, Gujarati: SUSP; Hindi: MISS. Deposit stage: MISS | First message: SUSP in all four (Hindi and more Hinglish added). Deposit stage: LIKELY | `task_deposit_scam` (HARD): task words, a deposit word, unlock/withdraw/commission, and an amount together |
| Investment / stock-tip groups | "Join our VIP WhatsApp group, SEBI registered, guaranteed profit, IPO allotment sure" | SUSP | unchanged | Covered by `investment_returns` (SOFT). Left as is; see "Not done" |
| Fake customer-care numbers | "For refund call SBI customer care 98xxxxxx" | MISS | SUSP alone; LIKELY with a threat | `fake_customer_care` (SOFT): "customer care/helpline" plus an ordinary Indian mobile number. Toll-free 1800 and landlines never match |
| Lottery / KBC | "KBC lucky draw: you won 25 lakh, WhatsApp us" | SUSP; Hinglish LIKELY by accident | SUSP / LIKELY | `prize_lottery` widened (Hinglish "jeete", Hindi "लाख जीते", केबीसी). `pay_to_receive` (HARD) when a fee is asked |
| Loan apps (lure) | "Instant loan in 5 minutes, only Aadhaar and PAN, download our app" | MISS | MISS | Deliberately not added; see "Not done" |
| Loan apps (harassment), sextortion | "Repay or we send your photos / contacts list / morphed images to your family. Pay Rs X." Sextortion has the same shape with a private video | MISS | LIKELY | `extortion_threat` (HARD): a "will send/share/leak/viral" threat, a private object ("your video/photos/contacts"), an audience (family, contacts, friends), a payment word, and either "if you don't/warna/nahi to" or an obviously private object. Pattern only; no explicit content is stored or described |
| Fake refund / cashback | "Cashback of Rs 500 received. Enter your UPI PIN to claim." / "Pay Rs 99 to release your refund" | With a link: SUSP/LIKELY. PIN variant in English: LIKELY. Hinglish PIN, "pay to release": MISS | LIKELY | `upi_pin_to_receive` (HARD), `pay_to_receive` (HARD): a fee, then "to receive/get/claim/release" a refund, prize, loan or "your money" |
| "Wrong UPI transfer, please return" | "I sent Rs 15,000 to your number by mistake, please send it back, emergency." | MISS | SUSP | `wrong_transfer_return` (SOFT). Genuine mix-ups exist, so it never reaches "likely scam" on its own |

## Language coverage of the existing keyword rules (before this change)

Y = covered, p = partly, n = not covered. "Hinglish" is Hindi in Latin letters.

| Rule | English | Hinglish | Hindi (Devanagari) | Gujarati |
|---|---|---|---|---|
| `asks_for_secret` (OTP/PIN) | Y | p (asking verbs only; warning check was broken, fixed) | Y | Y |
| `digital_arrest` | Y | n | Y (phrase only) | Y (phrase only) |
| `secrecy` | Y | Y ("kisi ko mat bata") | Y | Y |
| `threat_account` | Y | n ("band ho" only; "kaat diya jayega" missed) | Y | Y |
| `threat_legal` | Y | n (no "arrest karenge", "giraftar") | Y | Y |
| `prize_lottery` | Y | p (only "lottery", "kbc", "lucky draw") | p | p |
| `investment_returns` | Y | p ("guaranteed" works; "pakka munafa" does not) | Y | Y |
| `job_task` | Y | p (only "kamao ... rozana") | p (only "घर बैठे") | p (only "ઘરે બેઠા") |
| `parcel_fee` | Y | n | p | p |
| `advance_fee` | Y | n | n | n |
| `family_emergency` | Y | p ("naya number ... paise bhej") | n | n |
| `urgency` | Y | Y (turant, jaldi, abhi) | Y | Y |
| `gift_card_payment` | Y | n | Y | Y |

Changes in this pass: Hinglish `asks_for_secret` verbs and negation,
`threat_account` Hinglish verbs, `digital_arrest` Hinglish/Hindi/Gujarati
"video call par rahiye", `job_task` Hindi/Hinglish/Gujarati like-and-earn
patterns, `prize_lottery` Hinglish and Hindi amounts. Every new India rule has
English, Hinglish and Hindi test wording; Gujarati is covered for the UPI,
agency, safe-account, QR, fee and wrong-transfer rules.

Remaining language gaps: `threat_legal`, `parcel_fee`, `advance_fee`,
`family_emergency` and `gift_card_payment` for Hinglish; Hindi/Gujarati
`advance_fee` and `family_emergency`. Marathi, Tamil, Bengali and Telugu are
not covered at all (Roadmap Phase 1, after Hinglish).

## New signals

| Code | Strength | Catches | Scam type for advice |
|---|---|---|---|
| `upi_pin_to_receive` | HARD | UPI PIN, "accept collect request" or "approve" to receive money, refund, cashback | `upi_fraud` |
| `scan_qr_to_receive` | HARD | "Scan this QR to receive money" in words | `upi_fraud` |
| `pay_to_receive` | HARD | A fee or deposit demanded first to receive a refund, prize or loan | `prize` |
| `safe_account_transfer` | HARD | "Move your money to the RBI / safe / government account" | `digital_arrest` |
| `parcel_drugs_scam` | HARD | Parcel in your name with drugs, passports, customs seizure | `digital_arrest` |
| `task_deposit_scam` | HARD | Deposit or top-up to unlock a task or withdraw commission | `job_or_task` |
| `extortion_threat` | HARD | Pay or your photos/video/contacts go to your family and friends | `extortion` |
| `agency_impersonation` | SOFT | Caller says CBI, ED, NCB, TRAI, cyber cell, crime branch | `digital_arrest` |
| `fake_customer_care` | SOFT | "Customer care" with an ordinary mobile number | `bank_or_kyc` |
| `wrong_transfer_return` | SOFT | "Sent to you by mistake, please send it back" | `upi_fraud` |
| `fake_upi_id` | SOFT | Pay request to a UPI ID named like a bank, refund desk or agency | `upi_fraud` |

Design guards (all in `scamguard/india_rules.py`):

* A warning is skipped. "Never enter your UPI PIN to receive money" and "Never
  transfer money to a safe account" do not fire, because a "never/mat/नहीं"
  appears in the clause or the match.
* Awareness notices (a warning word like "beware/सावधान" plus 1930,
  cybercrime.gov.in or Chakshu) switch off `digital_arrest`, `threat_legal`,
  `agency_impersonation`, `safe_account_transfer` and `parcel_drugs_scam`.
  "Beware" on its own does not, so a scam cannot dodge the rules by adding one
  word.
* Multi-part HARD rules (`parcel_drugs_scam`, `task_deposit_scam`,
  `extortion_threat`) need all their parts, so a genuine courier notice, an
  app that says "complete the tasks to earn your streak", or "I'll send the
  photos to the family group, please pay your share" stays quiet.
* "Scan the QR to pay", "Pay Rs 450 to get your order delivered" and merchant
  cashback offers do not match. Cashback alone is deliberately not a trigger
  for `pay_to_receive`, because genuine promotions say "pay to get cashback".

## Reporting text

`countries.py` already had 1930, cybercrime.gov.in and "Sanchar Saathi
(Chakshu)" for India. Changes:

* The India report list now names the address, sancharsaathi.gov.in, and adds
  SMS and WhatsApp to what Chakshu takes, plus a "tell your bank first, then
  call 1930" line.
* The Hindi and Gujarati India report lines name sancharsaathi.gov.in too.
* The digital-arrest advice (English, Hindi, Gujarati) now says "1930 or
  cybercrime.gov.in" instead of 1930 only. The new `extortion` advice does the
  same.
* New advice entries: `upi_fraud` (a PIN, QR scan or "approve" only sends
  money; ask your bank to reverse a real mistaken transfer) and `extortion`
  (do not pay, keep screenshots, block, you are not at fault).

Not changed: the worldwide fallback already says "India 1930" and the web and
email advice sections reuse the same text, so they pick all of this up.

## Not done, and why

* **Loan-app lure** ("instant loan in 5 minutes, no documents"). Genuine banks
  and fintechs send near-identical marketing. Any rule would have raised false
  alarms on real offers. The harassment stage (`extortion_threat`) is caught.
* **A new investment-group rule.** `investment_returns` already fires on
  "guaranteed profit" and "tips ... WhatsApp group". Adding a second SOFT code
  for the same text would turn a mere "join our stock tips group" forward into
  "likely scam". Better handled with real-message data from the benchmark.
* **KYC/PAN link rule.** Real banks use their own short links (for example
  hdfcbk.io style) in KYC SMS. The existing brand-lookalike check already
  catches fake bank domains.
* **Customs / income-tax wording without first-person framing** ("Income Tax
  Department: your return is processed") is not treated as agency
  impersonation, to protect genuine notices.
* **Marathi, Tamil, Bengali, Telugu** keyword coverage, and the Hinglish gaps
  listed above. Reply language for Hinglish is still English (`detect_language`
  known gap).
* **Reply wording** in Hindi and Gujarati was written without a native-speaker
  review, like the existing text.

## Results

* Tests: 349 total (269 before plus 80 new in `tests/test_india.py`); 348 pass.
  The one failure is the known `test_country_cookie_remembered_and_validated`.
* `python evals/run_evals.py` (48 messages): unchanged. Scams flagged 22/24,
  "likely" 17/24, missed 2/24 (both subtle English), legit marked "likely
  scam" 0/24. The eval set has few India-specific messages, so the India
  results above come from `tests/test_india.py` (35 scam wordings and 33
  genuine messages).

## Evasion handling (red-team pass, 2026-11-22)

`scamguard/normalize.py` runs before the rules and before link extraction, so
every rule sees the message the way a person reads it:

* zero-width, bidi-override (RTL) and C0/C1 control characters are removed;
* fullwidth and maths-bold letters are folded (NFKC, but never on Indic
  scripts, where it would split letters the rule patterns expect whole);
* Cyrillic and Greek look-alikes inside a Latin word become Latin (`SВI`);
* spaced or dotted letters are joined (`K Y C`, `K.Y.C`, `d i g i t a l a r r e s t`);
* leet words are decoded only when the result is a known word (`0TP`, `p@y`,
  `acc0unt`), and a short list of typos is fixed (`acount`, `blok`, `adhar`);
  flight codes, `6E`, `4G`, UPI ids and domain labels are left alone;
* `sbi-update dot com`, `www dot x dot in` and URLs broken over lines are put
  back together.

New or widened signals from the same pass: `forward_chain` (SOFT: "share with
10 groups to get it"), `brand_lookalike_link` for a "gov" label on an ordinary
domain (`pan-link-gov.in`, never `gov.in`/`nic.in`) and for parivahan, PM Surya
Ghar, DigiLocker, LIC, Jio, HDFC/ICICI/OnlineSBI names, voucher scratch-and-send
(boss scam), "Any Desk", "share the code you received", "do not disconnect
this call" beside an agency word, job fees (visa/agent/joining), review and
task-deposit wording, loan-app and adult-site extortion in Hinglish, Marathi
electricity cut-off, and family wording ("new WhatsApp, old one got hacked",
"friend's number"). A family emergency message that says the person is fine now
or that the bill is paid is no longer a plea.

Known gaps left open: number words ("one two three four") are not turned into
digits; a bare "wrong number, anyway I trade crypto" opener with no pitch yet;
an overdue electricity bill that says "may be disconnected" is still
SUSPICIOUS (real utilities write exactly that); fake utility domains without a
known brand name (`tsspdcl-bill-pay.in`) only get SUSPICIOUS from the threat
wording.
