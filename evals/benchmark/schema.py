"""The normalised record, text scrubbing, language and category tagging.

Every source, whatever its own format, is turned into this shape:

    {"id", "source", "text", "label", "category", "language"}

plus optional "label_method" (how the label was decided).

label is one of:
    scam   a message that tries to defraud the reader
    legit  an ordinary, genuine message (bank notice, OTP, chat, ...)
    spam   unwanted marketing that is NOT a scam. Kept for information only
           and never counted in recall or false-alarm numbers.

Spam is not scam. Public "spam" labels mix promotions with fraud, so for
sources that only say spam/ham, `scam_intent()` decides which spam rows look
like fraud. That filter is a heuristic and is reported per row in
label_method ("keyword_filter"), so you can leave those rows out.
"""

from __future__ import annotations

import hashlib
import html
import re
from collections import Counter
from typing import Iterable

LABELS = ("scam", "legit", "spam")

# ---------------------------------------------------------------- scrubbing

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# UPI ids look like name@bank (no dot after the @). Keep those, they are
# the thing a fake-VPA rule looks at, but they are not personal data when they
# are handles of a business; for real people we cannot tell, so we keep only
# a fixed set of well-known handle suffixes and still scrub the name part.
_UPI = re.compile(r"\b([\w.-]{2,})@(ybl|okaxis|okhdfcbank|okicici|oksbi|paytm|upi|apl|ibl|axl|sbi|icici|hdfcbank)\b", re.I)
# Phone numbers: optional +91/0091/91/0 prefix and 10 digits starting 6-9,
# or any international-looking run of 8-15 digits with separators.
_PHONE_IN = re.compile(r"(?<![\w/.])(?:\+?\s?91[\s-]?|0091[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?![\w])")
_PHONE_INTL = re.compile(r"(?<![\w/.])\+\d[\d\s().-]{7,16}\d(?![\w])")
_PHONE_GENERIC = re.compile(r"(?<![\w/.:-])\(?\d{3,5}\)?[\s.-]\d{3,4}[\s.-]\d{3,4}(?![\w])")
# Masked numbers ("98XXXX1234") are already safe.
# Account / card / reference numbers: 9 to 19 digits in a row.
_LONGDIGITS = re.compile(r"(?<![\w.])\d{9,19}(?![\w])")
# UCI-style premium-rate short codes (5 digits) are not personal; left alone.

PHONE = "[PHONE]"
EMAIL = "[EMAIL]"
ACCOUNT = "[ACCOUNT]"

# What the runner substitutes back in, so rules that look at phone numbers or
# account numbers still see something realistic. All of these are fake.
MATERIALISE = {PHONE: "98765 43210", EMAIL: "user@example.com", ACCOUNT: "123456789012"}


def scrub(text: str) -> str:
    """Replace phone numbers, e-mail addresses and account numbers.

    URLs are left alone (they are the main evidence), but any digits inside a
    URL are protected from the number patterns.
    """
    urls: list[str] = []

    def keep_url(m: re.Match) -> str:
        urls.append(m.group(0))
        return f"\x00{len(urls) - 1}\x00"

    t = re.sub(r"(?:https?://|www\.)\S+", keep_url, text)
    # keep well-known UPI handles intact but hide the name part
    t = _UPI.sub(lambda m: f"upiuser@{m.group(2).lower()}", t)
    t = _EMAIL.sub(lambda m: m.group(0) if m.group(0).startswith("upiuser@") else EMAIL, t)
    t = _PHONE_INTL.sub(PHONE, t)
    t = _PHONE_IN.sub(PHONE, t)
    t = _LONGDIGITS.sub(ACCOUNT, t)
    t = _PHONE_GENERIC.sub(PHONE, t)
    return re.sub(r"\x00(\d+)\x00", lambda m: urls[int(m.group(1))], t)


def materialise(text: str) -> str:
    """Put fake-but-plausible values back where scrub() left placeholders."""
    for k, v in MATERIALISE.items():
        text = text.replace(k, v)
    return text


def fix_mojibake(text: str) -> str:
    if "Ã" in text or "â€" in text or "Â" in text:
        try:
            return text.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    return text


# ----------------------------------------------------------------- language

_SCRIPTS = (
    ("hi", 0x0900, 0x097F),  # Devanagari: Hindi (also Marathi, see below)
    ("bn", 0x0980, 0x09FF),
    ("pa", 0x0A00, 0x0A7F),
    ("gu", 0x0A80, 0x0AFF),
    ("or", 0x0B00, 0x0B7F),
    ("ta", 0x0B80, 0x0BFF),
    ("te", 0x0C00, 0x0C7F),
    ("kn", 0x0C80, 0x0CFF),
    ("ml", 0x0D00, 0x0D7F),
)
# Marathi shares the script with Hindi. A few very common Marathi words
# tell them apart well enough for a benchmark breakdown.
_MARATHI_WORDS = re.compile(r"(आहे|आपले|तुमचे|तुमची|करा|नाही|झाले|होईल|आणि|साठी|कृपया\s+तुमच)")

_HINGLISH = set(
    """hai hain aap aapka aapke aapki aapko karein karo kare karna nahi nahin kya hoga hogi jayega jayegi
    jaayega kiya bhej bhejein bhejo bhai bhaiya paise paisa rupaye rupay turant jaldi abhi warna varna
    ka ki ke ko se mein ghar kamao kamaye kamayein dabaye dabayein band chalu wapas lijiye dijiye
    milega mila mili gaya gayi gaye raha rahi rahe hum hamare tumhare tumhari tumhara bataiye batao
    bataye apna apne apni liye lie kripya dhanyawad shukriya sir madam ji beta mummy papa""".split()
)
_ENGLISH = set(
    """the is are to of and your you for in on a an with this that will be not has have from at by or as
    it we our please now today click link account bank dear customer thank thanks hi hello ok yes no
    free call text reply stop get can if""".split()
)


def detect_language(text: str) -> str:
    """Script first; then Hinglish vs English vs other for Latin script."""
    counts = {code: 0 for code, _, _ in _SCRIPTS}
    for ch in text:
        o = ord(ch)
        for code, lo, hi in _SCRIPTS:
            if lo <= o <= hi:
                counts[code] += 1
                break
    code, n = max(counts.items(), key=lambda kv: kv[1])
    if n >= 3:
        if code == "hi" and _MARATHI_WORDS.search(text):
            return "mr"
        return code
    words = re.findall(r"[a-z]+", text.lower())
    hing = sum(w in _HINGLISH for w in words)
    eng = sum(w in _ENGLISH for w in words)
    if hing >= 2 and hing * 2 >= eng:
        return "hinglish"
    if eng >= 1 or len(words) < 4:
        return "en"
    return "other"


# ----------------------------------------------------------------- category

_I = re.I
_SCAM_CATEGORIES: tuple[tuple[str, re.Pattern], ...] = (
    ("digital_arrest", re.compile(r"digital arrest|\bcbi\b|\btrai\b|enforcement directorate|narcotics|money laundering|arrest warrant|cyber ?(crime|cell)|सीबीआई|डिजिटल अरेस्ट|गिरफ्तार|ધરપકડ", _I)),
    ("upi_payment", re.compile(r"\bupi\b|collect request|\bqr\b|paytm|phonepe|google ?pay|\bgpay\b|bhim|यूपीआई|युपीआय", _I)),
    ("otp", re.compile(r"\botp\b|ओटीपी|ઓટીપી", _I)),
    ("kyc_bank", re.compile(r"\bkyc\b|\bpan\b|aadhaar|aadhar|account.{0,40}(block|suspend|clos|frozen|deactivat|limited|locked)|(block|suspend|frozen).{0,40}account|केवाईसी|आधार|खाता|ખાતું|કેવાયસી", _I)),
    ("delivery_customs", re.compile(r"parcel|courier|package|customs|fedex|dhl|redeliver|undelivered|speed ?post|india post|कूरियर|पार्सल", _I)),
    ("job_task", re.compile(r"part[- ]time|work from home|earn\W.{0,30}(day|daily|week)|\btask|commission|hiring|job offer|घर बैठे|नौकरी|ghar baithe|kamao|રોજ કમાઓ", _I)),
    ("investment", re.compile(r"invest|stock|\bipo\b|trading|crypto|bitcoin|guaranteed (profit|return)|shares?\b|शेयर|मुनाफा|nifty", _I)),
    ("lottery_prize", re.compile(r"\bwon\b|winner|lottery|lucky draw|\bkbc\b|prize|congratulations|you have been selected|jeet|जीते|लॉटरी", _I)),
    ("loan", re.compile(r"\bloan\b|लोन|લોન", _I)),
    ("utility", re.compile(r"electricity|bijli|बिजली|વીજળી|gas (connection|cylinder|subsidy)|water bill|disconnect", _I)),
    ("govt_refund", re.compile(r"refund|income tax|\bitr\b|challan|\brto\b|parivahan|echallan|subsidy|fastag|रिफंड", _I)),
    ("telecom", re.compile(r"\bsim\b|recharge|\bjio\b|airtel|\bvi\b|vodafone|bsnl|number (will be|is) (block|disconnect)", _I)),
    ("sextortion_threat", re.compile(r"your (video|photos?)|morphed|send (it )?to all your (contacts|family)|वीडियो", _I)),
    ("apk_malware", re.compile(r"\.apk|download.{0,20}app|install.{0,20}app", _I)),
    ("impersonation_family", re.compile(r"\b(new number|lost my phone|broke my phone)\b|naya number", _I)),
)
_LEGIT_CATEGORIES: tuple[tuple[str, re.Pattern], ...] = (
    ("otp_notice", re.compile(r"\botp\b|one[- ]time password|verification code|ओटीपी|ઓટીપી", _I)),
    ("bank_txn", re.compile(r"debited|credited|a/c|acct|balance|upi ref|txn|transaction|statement|जमा|निकासी|જમા", _I)),
    ("delivery", re.compile(r"delivered|out for delivery|shipment|order|awb|courier|dispatched|parcel|तारीख", _I)),
    ("utility_bill", re.compile(r"electricity|bijli|bill|gas|water|बिजली|વીજળી", _I)),
    ("telecom", re.compile(r"recharge|data pack|plan|validity|\bjio\b|airtel|\bvi\b|bsnl", _I)),
    ("travel_booking", re.compile(r"\bpnr\b|irctc|train|flight|booking|ticket", _I)),
)


def categorise(text: str, label: str) -> str:
    if label == "scam":
        for name, rx in _SCAM_CATEGORIES:
            if rx.search(text):
                return name
        return "other_scam"
    if label == "legit":
        for name, rx in _LEGIT_CATEGORIES:
            if rx.search(text):
                return name
        return "personal_or_other"
    return "promo_spam"


# -------------------------------------------------- scam-intent filter (spam)

_INTENT = tuple(
    re.compile(p, _I)
    for p in (
        r"\bkyc\b",
        r"(account|a/c|card|sim|number).{0,50}(block|suspend|clos|frozen|deactivat|expire|disconnect|barred)",
        r"verify your (account|identity|details|bank)",
        r"(you('ve| have)?|u)\s+(have\s+)?(won|been selected)\b.{0,80}(claim|call|click|prize|£|\$|rs\.?|₹|lakh|cash|award)",
        r"\b(lottery|lucky draw)\b",
        r"claim.{0,25}(your )?(prize|cash prize|winnings)",
        r"(share|send|tell|give).{0,25}\botp\b",
        r"upi pin|collect request",
        r"(wallet|account).{0,40}(credited|bonus).{0,80}(withdraw|join now|click)",
        r"(customs|redelivery|delivery) fee|parcel.{0,40}(held|on hold|undelivered|returned)|redeliver",
        r"work from home|part[- ]time job|earn (rs|inr|₹|\$)?\s?\d+.{0,20}(daily|per day|a day|weekly)",
        r"(pre-?approved|instant|approved).{0,15}loan",
        r"(tax )?refund.{0,60}(click|claim|link|http)",
        r"(arrest|warrant|legal action|court).{0,60}(call|pay|click|today)",
        r"(electricity|power).{0,40}(disconnect|cut)",
        r"(urgent|immediately|final notice).{0,80}(click|call|verify|update|pay).{0,60}(http|www|bit\.ly|\.[a-z]{2,4}/)",
        r"(bit\.ly|tinyurl|cutt\.ly|t\.co)/\S+.{0,60}(verify|update|login|claim)",
        r"(you owe|unpaid|overdue).{0,40}(pay|click|http)",
        r"(pay|deposit).{0,30}(fee|charges).{0,40}(release|claim|receive)",
    )
)


def scam_intent(text: str) -> bool:
    return any(rx.search(text) for rx in _INTENT)


# ------------------------------------------------------------------ records

def make_record(
    source: str,
    text: str,
    label: str,
    *,
    category: str | None = None,
    language: str | None = None,
    label_method: str = "source",
    scrub_text: bool = True,
) -> dict | None:
    """Build one normalised record, or None when the text is unusable."""
    text = html.unescape(fix_mojibake(text)).replace("\xa0", " ").strip()
    text = re.sub(r"[ \t]+", " ", text)
    if scrub_text:
        text = scrub(text)
    if len(text) < 8 or label not in LABELS:
        return None
    digest = hashlib.sha1(text.encode("utf-8")).hexdigest()[:10]
    return {
        "id": f"{source}:{digest}",
        "source": source,
        "text": text,
        "label": label,
        "category": category or categorise(text, label),
        "language": language or detect_language(text),
        "label_method": label_method,
    }


def dedupe(records: Iterable[dict]) -> list[dict]:
    seen: set[str] = set()
    out = []
    for r in records:
        key = re.sub(r"\W+", " ", r["text"].lower()).strip()
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def template_key(text: str) -> str:
    """Opening words with digits and URLs removed: near-duplicate campaigns
    (same message, different random suffix or number) share a key."""
    t = re.sub(r"https?://\S+|www\.\S+", " ", text.lower())
    t = re.sub(r"\[[a-z]+\]", " ", t)
    return " ".join(re.findall(r"[^\W\d_]+", t)[:8])


def cap_templates(records: Iterable[dict], per_template: int = 3) -> list[dict]:
    """Keep at most `per_template` rows per template_key, in input order."""
    counts: Counter = Counter()
    out = []
    for r in records:
        k = template_key(r["text"])
        counts[k] += 1
        if counts[k] <= per_template:
            out.append(r)
    return out


_PROMO = re.compile(
    r"casino|free spins|\bfs\b|betting|\bbet\b|slots?\b|jackpot|opt-?out|unsubscribe|stop to \d+|reply stop|"
    r"discount code|% off|mortgage|real estate|cash-?flow|\bforex\b|sale ends",
    re.I,
)


def looks_like_promo(text: str) -> bool:
    return bool(_PROMO.search(text))
