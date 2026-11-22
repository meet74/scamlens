"""Layer 1: explainable rules.

Rules are fast, free, and cannot be talked out of a verdict by a clever
message. They miss new wording - that is what the AI layer is for.

Each rule has a stable `code`. reply.py turns codes into plain words in the
user's language, so no rule text is ever shown raw.

This list is a starting point. Every rule should earn its place against the
labelled messages in evals/ - add, tighten or remove rules based on results.
"""

from __future__ import annotations

import re

from .extract import Link, extract_links, extract_phone_numbers
from .india_rules import india_signals, is_awareness_notice
from .models import Signal, Strength
from .normalize import normalize

I = re.IGNORECASE

# --------------------------------------------------------------------------
# Brand names scammers imitate -> the real registrable domains.
# A link that uses the brand's name but is NOT one of these is a hard signal.
# Brands of 4 letters or fewer must match a whole word-part of the domain.
# --------------------------------------------------------------------------
BRANDS: dict[str, set[str]] = {
    # Canada
    "canadapost": {"canadapost.ca", "canadapost-postescanada.ca"},
    "interac": {"interac.ca"},
    "rbc": {"rbc.com", "rbcroyalbank.com"},
    "scotiabank": {"scotiabank.com"},
    "cibc": {"cibc.com"},
    "bmo": {"bmo.com"},
    "desjardins": {"desjardins.com"},
    "cra": {"canada.ca"},
    "servicecanada": {"canada.ca"},
    # India
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "bank.sbi", "sbicard.com", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfc.bank.in"},
    "icici": {"icicibank.com", "icici.bank.in"},
    "axisbank": {"axisbank.com", "axis.bank.in"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "indiapost": {"indiapost.gov.in"},
    "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in"},
    "bluedart": {"bluedart.com"},
    "parivahan": {"parivahan.gov.in"},
    "echallan": {"parivahan.gov.in"},
    "pmsuryaghar": {"pmsuryaghar.gov.in"},
    "digilocker": {"digilocker.gov.in"},
    "licindia": {"licindia.in", "licindia.com"},
    "jio": {"jio.com", "jio.in"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.net", "hdfc.bank.in"},
    "icicibank": {"icicibank.com", "icici.bank.in"},
    "onlinesbi": {"onlinesbi.sbi", "onlinesbi.com"},
    # UK, US, Australia, New Zealand, Singapore
    "royalmail": {"royalmail.com"},
    "evri": {"evri.com"},
    "hmrc": {"gov.uk"},
    "dvla": {"gov.uk"},
    "barclays": {"barclays.co.uk", "barclays.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk", "hsbc.co.in", "hsbc.com.au", "hsbc.ca"},
    "natwest": {"natwest.com"},
    "usps": {"usps.com"},
    "irs": {"irs.gov"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "auspost": {"auspost.com.au"},
    "commbank": {"commbank.com.au"},
    "nzpost": {"nzpost.co.nz"},
    "singpost": {"singpost.com"},
    "dbs": {"dbs.com", "dbs.com.sg"},
    # Global
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "fb.com"},
    "amazon": {"amazon.com", "amazon.ca", "amazon.in", "amazon.co.uk", "amazonaws.com", "amazon.jobs"},
    "paypal": {"paypal.com", "paypal.me"},
    "netflix": {"netflix.com"},
    "microsoft": {"microsoft.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "ups": {"ups.com"},
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "ow.ly", "tiny.cc", "rebrand.ly", "t.ly", "s.id", "shorturl.asia",
}
RISKY_TLDS = {
    "top", "xyz", "click", "icu", "cfd", "sbs", "buzz", "rest", "tk", "ml",
    "ga", "cf", "gq", "vip", "loan", "work", "cc",
}

# --------------------------------------------------------------------------
# Text rules: (code, strength, patterns). First matching pattern wins.
# --------------------------------------------------------------------------
_TEXT_RULES: list[tuple[str, Strength, list[re.Pattern[str]]]] = [
    ("gift_card_payment", Strength.HARD, [
        re.compile(r"(buy|purchase|get|pay|send|kharid)\b.{0,50}(gift\s?cards?|google play cards?|itunes cards?|steam cards?|gift vouchers?)", I),
        re.compile(r"(gift\s?cards?|google play cards?|itunes cards?).{0,50}(code|number|scratch|photo|picture|pin)", I),
        re.compile(r"(amazon|google play|flipkart|itunes|apple|steam|paytm)\s+(gift\s+)?(vouchers?|cards?)\b.{0,80}\b(scratch|photos?|pictures?|send (me )?the (code|pin|number))|\b(vouchers?|gift cards?)\b.{0,60}\bscratch\b.{0,40}\b(send|share|photo)", I | re.S),
        re.compile(r"गिफ्ट कार्ड|ગિફ્ટ કાર્ડ"),
    ]),
    ("crypto_payment", Strength.HARD, [
        re.compile(r"(pay|send|transfer|deposit|convert)\b.{0,50}\b(bitcoin|btc|usdt|crypto|ethereum|tether)\b", I),
        re.compile(r"\b(bitcoin|crypto)\s?(atm|machine|wallet address)\b", I),
    ]),
    ("remote_access_app", Strength.HARD, [
        re.compile(r"\b(any\s?desk|team\s?viewer|quick\s?support|rust\s?desk|ultra\s?viewer|ammyy)\b", I),
    ]),
    ("digital_arrest", Strength.HARD, [
        re.compile(r"digital(ly)?\s+(arrest|custody)", I),
        re.compile(r"\b(do not|don't|dont|never)\s+(disconnect|cut|hang up|end)\s+(this|the|your)\s+(video\s+)?(call|line)\b.{0,160}\b(police|cbi|officer|investigation|custody|arrest|narcotics|crime)", I | re.S),
        re.compile(r"\b(police|cbi|officer|investigation|narcotics|crime\s*branch)\b.{0,160}\b(do not|don't|dont|never)\s+(disconnect|cut|hang up|end)\s+(this|the|your)\s+(video\s+)?(call|line)\b", I | re.S),
        re.compile(r"\b(call|phone|line)\s+(mat|na)\s+(kaat|kat|cut|disconnect|band)\w*\b.{0,160}\b(police|cbi|officer|narcotics|crime|customs)|\b(police|cbi|officer|narcotics|crime\s*branch|customs)\b.{0,160}\b(call|phone|line)\s+(mat|na)\s+(kaat|kat|cut|disconnect|band)\w*", I | re.S),
        re.compile(r"डिजिटल\s*(अरेस्ट|गिरफ्तार)|ડિજિટલ\s*(અરેસ્ટ|ધરપકડ)"),
        re.compile(r"(stay|remain)\s+on\s+(the\s+)?(video\s+)?call.{0,60}(police|cbi|officer|investigation)", I),
        re.compile(r"video\s*call\s*(par|pe|me|mein)\s*(bane\s*)?(rahiye|rahna|rahein|rahen)\b.{0,80}(police|cbi|crime|officer|investigation|jaanch)", I),
        re.compile(r"(वीडियो|विडियो)\s*कॉल\s*(पर|में)\s*(बने\s*)?(रहिए|रहना|रहें|रहो).{0,80}(पुलिस|सीबीआई|क्राइम|अधिकारी|जांच)"),
        re.compile(r"(વીડિયો|વિડિયો)\s*કોલ\s*(પર)\s*(રહો|રહેવું).{0,80}(પોલીસ|સીબીઆઈ|ક્રાઈમ|અધિકારી|તપાસ)"),
    ]),
    ("secrecy", Strength.SOFT, [
        re.compile(r"(do not|don't|dont|never)\s+(tell|inform|discuss).{0,20}(anyone|family|bank|police|husband|wife|children)", I),
        re.compile(r"keep (this|it)\s+(a\s+)?(secret|confidential|private)", I),
        re.compile(r"kisi ko (mat|na) bata", I),
        re.compile(r"किसी को (मत|न) बता|કોઈને (ન|ના) કહ"),
    ]),
    ("threat_account", Strength.SOFT, [
        re.compile(r"\b(account|card|kyc|sim|number|service|connection|electricity|power|bijli|pan|aadhaar|wallet|netbanking|upi|subscription|membership)\b.{0,50}\b(block(ed)?|suspend(ed)?|deactivat(ed|e)|disconnect(ed)?|closed?|frozen|freeze|expir(e|ed|es|ing)|restrict(ed)?|lock(ed)?|cut off|terminated?|band ho)", I),
        re.compile(r"\b(account|card|kyc|sim|number|bijli|connection|pan|aadhaar|wallet|upi|service)\b.{0,60}\b(band|block|kat|kaat|suspend|expire|bund)\s+(ho\s+(ja\w+|gaya|chuka|sakta)|kar\s+di\w*|kar\s+diy\w+|hone\s+wala)|\b(kaat|kat)\s+(di\w+|jayega|jaayega|jaega)\b", I),
        re.compile(r"\b(else|otherwise|or|warna|unless)\b.{0,20}\b(supply|power|electricity|bijli|connection)\b.{0,25}\b(stops?|cut|disconnect\w*|off|band)\b", I),
        re.compile(r"(वीज|कनेक्शन|खाते|सिम|खाता).{0,40}(कापले|कापली|कापला|खंडित|बंद होईल|ब्लॉक)"),
        re.compile(r"(खाता|खाते|केवाईसी|बिजली|सिम|कार्ड|पैन).{0,40}(बंद|ब्लॉक|निलंबित|काट|समाप्त)"),
        re.compile(r"(ખાતું|ખાતા|કેવાયસી|વીજળી|સિમ|કાર્ડ|પાન).{0,40}(બંધ|બ્લોક|કપાઈ|કાપી|સમાપ્ત)"),
    ]),
    ("threat_legal", Strength.SOFT, [
        re.compile(r"\b(arrest(ed)?|warrant|legal action|court case|court notice|legal notice|summons|lawsuit|police case|\bfir\b|jail|deport(ed|ation)?|money laundering|criminal charges?)\b", I),
        re.compile(r"गिरफ्तार|वारंट|कानूनी कार्रवाई|मनी लॉन्ड्रिंग"),
        re.compile(r"ધરપકડ|વોરંટ|કાનૂની કાર્યવાહી|મની લોન્ડરિંગ"),
    ]),
    ("prize_lottery", Strength.SOFT, [
        re.compile(r"\b(lottery|lucky draw|jackpot|kbc)\b", I),
        re.compile(r"\b(you('ve| have)? (won|been selected)|winner|claim your (prize|reward|gift))\b", I),
        re.compile(r"congratulations.{0,60}(prize|won|selected|reward|cash)", I),
        re.compile(r"\b(jeet(a|e|i|ne)|jeete|jeet liye)\b.{0,40}(lakh|crore|rupaye|rs\.?|₹|inaam)|(lakh|crore|₹|rs\.?).{0,40}\b(jeet\w*|inaam)\b|\b(badhai ho|aap(ne|ko)).{0,40}\b(lottery|inaam|kbc)\b", I),
        re.compile(r"लॉटरी|केबीसी|इनाम जीत|आपने जीता|आपने.{0,30}(लाख|करोड़).{0,20}जीत|લોટરી|ઇનામ જીત|તમે જીત્યા|જીતી છે|જીત્યા છો|લકી ડ્રો"),
        re.compile(r"\b(free|muft)\b.{0,30}\b(laptops?|smartphones?|mobiles?|phones?|scooty|scooter|recharge|gas cylinders?|ration)\b.{0,100}\b(yojana|scheme|govt|government|sarkari)\b", I),
    ]),
    ("investment_returns", Strength.SOFT, [
        re.compile(r"\b(guaranteed|assured|risk[- ]?free|fixed)\b.{0,30}\b(returns?|profits?|income)\b", I),
        re.compile(r"\bdouble your (money|investment)\b", I),
        re.compile(r"(?<!\d)\d+\s?%\s*(daily|per day|a day|weekly|per week|monthly returns?|profit)", I),
        re.compile(r"\b(trading|investment|crypto|stock|ipo|forex)\b.{0,50}\b(whatsapp group|telegram group|vip group|tips|signals?)\b", I),
        re.compile(r"\b(pre[- ]?ipo|unlisted)\s+shares?\b.{0,120}\b(pay|book|slots?|allot\w*|list(ing|ed)? (at|price))", I),
        re.compile(r"\b(sure[- ]?shot|100%\s*(sure|pakka|guaranteed)|pakka\s+(profit|munafa)|zero\s+risk)\b", I),
        re.compile(r"\b(roz|rozana|har\s*din|daily)\s*\d+\s?%|(?<!\d)\d+\s?%\s*(roz|rozana|har\s*din)\b", I),
        re.compile(r"\b(crypto|trading|arbitrage)\s+(bot|app|platform)\b.{0,100}\b(earn|profit|returns?|deta|milta)\b|\b(made|earned|profit of)\s+(rs\.?\s?|₹\s?)?[\d,]+\s?k?\s+(last week|yesterday|this week|in a day|in \d+ days)\b.{0,80}\b(trading|crypto|platform|invest\w*)\b|\b(trading|crypto|platform)\b.{0,120}\b(made|earned)\s+(rs\.?\s?|₹\s?)?[\d,]+\s?k?\s+(last week|yesterday|this week|in a day)\b", I),
        re.compile(r"गारंटीड|पक्का मुनाफा|पैसा डबल|ગેરંટી|પૈસા ડબલ|ખાતરીપૂર્વક નફો"),
    ]),
    ("job_task", Strength.SOFT, [
        re.compile(r"\b(work from home|part[- ]?time job|online job|remote job)\b.{0,100}(earn|income|salary|per day|daily|₹|rs\.?|\$|cad|inr)", I),
        re.compile(r"\b(earn|kamao|kamaye|kamaiye)\b.{0,40}(per day|daily|a day|rozana|ghar baithe|every day)", I),
        re.compile(r"\b(like|subscribe|rate|review)\b.{0,40}(youtube|videos?|hotels?|google maps|products?).{0,80}(earn|paid|pay|₹|rs\.?|\$)", I),
        re.compile(r"\b(like|subscribe|rate|review|rating)\b.{0,40}\b(karo|karke|kar ke|karein|kare)\b.{0,60}\b(paise|paisa|kamao|kamai|kamaye|earn)\b", I),
        re.compile(r"\b(daily|rozana|roz)\s*(rs\.?|₹)?\s?\d[\d,]*.{0,25}\b(kamao|kamai|kamaye|earn)\b|\bpart[- ]?time\b.{0,50}\b(kamao|kamai|income|earn)\b", I),
        re.compile(r"\b(har|per|each|every)\s+(review|rating|like|video|task|share|subscribe)s?\b[^.\n]{0,25}?(?:₹|rs\.?\s?\d|\d+\s*(?:rs|rupaye|rupees|inr)\b)", I),
        re.compile(r"\b(job|vacancy|vacancies|hiring|recruitment|shortlisted|interview|joining|visa|placement)\b.{0,120}\b(pay|deposit|send|jama)\b.{0,50}\b(fees?|charges?|security|registration|agent|processing)\b|\b(pay|deposit|send)\b.{0,60}\b(agent|visa|joining|interview|training|uniform|kit)\s+(fees?|charges?|deposit)\b", I),
        re.compile(r"घर बैठे.{0,40}(कमाएं|कमाओ|कमाई)|ઘરે બેઠા.{0,40}(કમાઓ|કમાણી)"),
        re.compile(r"(लाइक|रेटिंग|रिव्यू|सब्सक्राइब).{0,60}(कमाएं|कमाओ|कमाई|पैसे)|पार्ट\s?टाइम.{0,60}(कमा|₹|रुपये)|(रोज़|रोज|प्रतिदिन).{0,15}₹.{0,20}कमा"),
        re.compile(r"(લાઈક|રેટિંગ|રિવ્યૂ|સબ્સ્ક્રાઇબ).{0,60}(કમાઓ|કમાણી|પૈસા)|પાર્ટ\s?ટાઇમ.{0,60}(કમાઓ|₹|રૂપિયા)"),
    ]),
    ("parcel_fee", Strength.SOFT, [
        re.compile(r"\b(parcel|package|shipment|courier|delivery|consignment)\b.{0,80}\b(held|on hold|customs|unpaid|fee|charges?|failed|could not be delivered|unable to deliver|undeliverable|redelivery|incomplete address|incorrect address|update.{0,20}address|seized|illegal)", I),
        re.compile(r"(पार्सल|कूरियर).{0,60}(रोक|शुल्क|कस्टम|पता अपडेट)|(પાર્સલ|કુરિયર).{0,60}(રોક|ફી|કસ્ટમ|સરનામું)"),
    ]),
    ("advance_fee", Strength.SOFT, [
        re.compile(r"\b(pay|payment of|deposit|send)\b.{0,25}(₹|rs\.?|\$|inr|cad|usd)\s?[\d,]+.{0,80}\b(to (release|claim|receive|avoid|verify|activate|unlock|process)|processing fee|registration fee|clearance|security deposit|refundable)", I),
        re.compile(r"\b(processing|registration|clearance|activation|verification|agent|visa|joining|interview)\s+(fee|charge)\b", I),
    ]),
    ("family_emergency", Strength.SOFT, [
        re.compile(r"\b(hi|hey|hello)\s+(mom|mum|mummy|dad|papa|grandma|grandpa|nana|nani)\b.{0,160}(new number|lost my phone|broke my phone|phone (is )?broken|changed my number)", I | re.S),
        re.compile(r"(new number|lost my phone|broke my phone|naya number).{0,220}(send|transfer|pay|money|e-?transfer|urgent|paise|bhej)", I | re.S),
        re.compile(r"\b(bail|accident|hospital|stranded)\b.{0,100}(send money|need money|wire|transfer|e-?transfer|paise bhej)", I | re.S),
    ]),
    ("install_app", Strength.SOFT, [
        re.compile(r"\.apk\b", I),
        re.compile(r"\b(install|download)\b.{0,30}\b(app|apk|application)\b.{0,50}(link|below|here|from|attached)", I),
    ]),
    ("forward_chain", Strength.SOFT, [
        re.compile(r"\b(share|forward|send)\b.{0,40}\b(\d+|five|ten|twenty)\s+(groups?|friends|contacts|people)\b.{0,50}\b(to (get|receive|claim|win|unlock|confirm|activate|register)|tabhi|milega)\b", I),
        re.compile(r"\b(to (get|receive|claim|win|unlock|confirm|activate)|tabhi)\b.{0,40}\b(share|forward|send)\b.{0,40}\b(\d+|five|ten|twenty)\s+(groups?|friends|contacts|people)\b", I),
    ]),
    ("urgency", Strength.WEAK, [
        re.compile(r"\b(immediately|urgent(ly)?|right now|today only|last warning|final (notice|warning|reminder)|act now|asap|tonight|turant|jaldi|abhi|aaj hi|aaj raat|raat tak|kal tak)\b", I),
        re.compile(r"\bwithin\s+\d+\s*(hours?|hrs?|minutes?|mins?)\b", I),
        re.compile(r"तुरंत|जल्दी|आज ही|अंतिम चेतावनी|आज रात|त्वरित"),
        re.compile(r"તરત|તાત્કાલિક|આજે જ|છેલ્લી ચેતવણી|આજે રાત્રે"),
    ]),
]

_REFUND_RE = re.compile(
    r"\b(refund|rebate|tax return|e-?transfer|reimbursement|cashback|compensation|deposit)\b.{0,80}\b(claim|accept|pending|click|receive|collect|waiting)", I
)

# --------------------------------------------------------------------------
# Requests for secrets (OTP, PIN...). Real banks send the opposite message:
# "never share your OTP". So a request only counts when the same sentence
# does not also carry a warning word.
# --------------------------------------------------------------------------
_SECRET_EN = r"(otp|one[- ]time (password|code|passcode)|pin|cvv|password|passcode|verification code|security code|card number|card details|aadhaar number|sin number|social insurance number|net ?banking (id|password))"
_ASK_EN = re.compile(
    rf"\b(share|send|tell|provide|give|enter|confirm|verify|submit|reply with|forward|update)\b\W+(?:[\w']+\W+){{0,5}}?{_SECRET_EN}\b", I
)
_ASK_HINGLISH = re.compile(
    r"\b(otp|pin|cvv|password)\b\W+(?:\w+\W+){0,3}?(batao|bataye|bataiye|bata do|bata dijiye|bata dijiyega|bata dena|bata de|bhejo|bheje|bhejiye|bhej do|bhej dijiye|bhej dena|share karo|share kare|share karein|share kar do|send karo|forward karo|dijiye|de do|dedo|daalein|daaliye|daalo|dalo|dalein|enter karo|enter karein|type karo)\b", I
)
# "Share the code you just received" (no OTP word at all)
_ASK_CODE = re.compile(
    r"\b(share|send|tell|read( out)?|give|forward)\b\W+(?:[\w']+\W+){0,3}?(code|digits)\b[^.!?\n]{0,25}?\b(received|got|sent|on your (phone|mobile)|you get)\b", I
)
_NEG_HINGLISH = re.compile(r"\b(mat|na|nahi|nahin|nhi|kabhi)\b", I)
_ASK_HI = re.compile(r"(ओटीपी|पिन|पासवर्ड|सीवीवी).{0,30}(बताएं|बताइए|बताये|बताओ|भेजें|भेजिए|भेजो|साझा करें|शेयर करें|दर्ज करें)")
_ASK_GU = re.compile(r"(ઓટીપી|પિન|પાસવર્ડ|સીવીવી).{0,30}(આપો|જણાવો|મોકલો|શેર કરો|દાખલ કરો|કહો)")
_NEG_EN = re.compile(r"\b(never|do not|don't|dont|not|won't|will not|na|mat|nahi|kabhi)\b", I)
_NEG_INDIC = re.compile(r"(नहीं|मत|किसी को|किसी के साथ|कभी न|ન |ના |નહીં|નહિ|કોઈને|કોઈની સાથે)")

_SECRET_WORD = re.compile(r"\b(otp|pin|cvv|password|passcode|code)\b|ओटीपी|पिन|पासवर्ड|कोड|ઓટીપી|પિન|પાસવર્ડ|કોડ", I)

# "Share OTP 4521 with the delivery agent only on receipt" (Delhivery, Amazon,
# Zomato, Swiggy). Only honoured when the message has no link in it.
_DELIVERY_OTP_OK = re.compile(
    r"^\W*(\d{3,8}\W+)?(only\s+)?(with|to)\s+(the\s+|our\s+)?(delivery|courier|rider|cab|ride|pickup)\s+(agent|partner|executive|boy|person|associate|driver|captain|rider)"
    r"|^\W*(\d{3,8}\W+)?(only\s+)?(with|to)\s+(the\s+|your\s+|our\s+)?(driver|captain|pilot|technician|rider)\b"
    r"|^\W*(\d{3,8}\W+)?(delivery|courier)\s+(agent|partner|executive|boy)\s+ko\b", I)

_TOLL_FREE_RE = re.compile(r"^(1?(800|833|844|855|866|877|888)\d{7}|1800\d{6,7})$")


def _sentence_around(text: str, start: int, end: int, delimiters: str) -> str:
    left = max((text.rfind(d, 0, start) for d in delimiters), default=-1)
    rights = [i for i in (text.find(d, end) for d in delimiters) if i != -1]
    right = min(rights) if rights else len(text)
    return text[left + 1 : right]


def _asks_for_secret(text: str) -> str | None:
    for pattern in (_ASK_EN, _ASK_HINGLISH, _ASK_CODE):
        for match in pattern.finditer(text):
            # "OTP kisi ko mat batao" is the bank's warning: the "don't" is inside the match.
            if pattern is _ASK_HINGLISH and _NEG_HINGLISH.search(match.group(0)):
                continue
            # A delivery OTP shared with the rider at the door is the real thing.
            if _DELIVERY_OTP_OK.search(text[match.end(): match.end() + 60]) and not extract_links(text):
                continue
            # The words between the start of this clause and the request.
            so_far = text[: match.start()]
            clause_start = max(so_far.rfind(d) for d in ".!?\n,;") + 1
            lead_in = so_far[clause_start:][-60:]
            if not _NEG_EN.search(lead_in):
                return match.group(0)
    for pattern in (_ASK_HI, _ASK_GU):
        for match in pattern.finditer(text):
            # "यह ओटीपी किसी को न बताएं" is a bank's warning: the "don't"
            # sits between the secret and the verb, inside the match itself.
            if not _NEG_INDIC.search(match.group(0)):
                return match.group(0)
    return None


def _brand_in_domain(link: Link) -> str | None:
    """Return the imitated brand if the link borrows a brand name it does not own."""
    if link.is_ip:
        return None
    parts = [p for p in re.split(r"[^a-z0-9]+", link.host) if p]
    squashed = re.sub(r"[^a-z0-9]", "", link.host)
    for brand, official in BRANDS.items():
        if link.domain in official:
            return None  # a real domain of some brand: trust the whole host
    for brand, official in BRANDS.items():
        hit = brand in parts if len(brand) <= 4 else brand in squashed
        if hit:
            return brand
    return None


_GOV_SUFFIXES = ("gov.in", "nic.in", "gov.uk", "gov.au", "gov.sg", "govt.nz", "gc.ca", "canada.ca", "gov", "mil", "edu")


def _fake_government_host(link: Link) -> bool:
    """'itr-payout-gov.in', 'pan-link-gov.top': a name that says "gov" on an ordinary domain.

    Governments use gov.in / nic.in, so a "gov" or "govt" label anywhere else is borrowed credibility.
    """
    if link.is_ip or link.host.endswith(tuple("." + s for s in _GOV_SUFFIXES)):
        return False
    name = link.domain[: -len(link.tld) - 1] if link.tld else link.domain  # "pan-link-gov" in pan-link-gov.in
    if "-" not in name:
        return False  # a lone word like govt.in is not a disguise, and often just text with a full stop in it
    return any(p in ("gov", "govt", "govtindia", "sarkari") for p in re.split(r"[^a-z0-9]+", name))


def link_signals(links: list[Link]) -> list[Signal]:
    from .lookalike import lookalike_of  # imported here: lookalike.py reads BRANDS

    signals: list[Signal] = []
    for link in links:
        brand = _brand_in_domain(link)
        if brand:
            signals.append(Signal("brand_lookalike_link", Strength.HARD, "rules", link.host))
        if not brand and _fake_government_host(link):
            signals.append(Signal("brand_lookalike_link", Strength.HARD, "rules", link.host))
        imitated = None if link.is_ip else lookalike_of(link.domain)
        if imitated:
            signals.append(Signal("lookalike_domain", Strength.HARD, "rules", f"{link.domain}~{imitated}"))
        if link.is_ip:
            signals.append(Signal("ip_link", Strength.SOFT, "rules", link.host))
        if link.is_punycode:
            signals.append(Signal("disguised_link", Strength.SOFT, "rules", link.host))
        if link.tld in RISKY_TLDS:
            signals.append(Signal("risky_link_ending", Strength.SOFT, "rules", link.host))
        if link.domain in SHORTENERS:
            signals.append(Signal("shortened_link", Strength.WEAK, "rules", link.host))
    return signals


def run_rules(text: str) -> list[Signal]:
    """Return every red flag the rules can find. Order: strongest first."""
    signals: list[Signal] = []
    text = normalize(text)  # undo "K Y C", "0TP", "sbi dot com", zero-width characters, ...

    asked = _asks_for_secret(text)
    if asked:
        signals.append(Signal("asks_for_secret", Strength.HARD, "rules", asked[:80]))

    for code, strength, patterns in _TEXT_RULES:
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                signals.append(Signal(code, strength, "rules", match.group(0)[:80]))
                break

    signals.extend(india_signals(text))

    # "Don't tell anyone your OTP" is a bank's warning, not a demand for secrecy.
    if _SECRET_WORD.search(text):
        signals = [s for s in signals if s.code != "secrecy" or not _SECRET_WORD.search(
            _sentence_around(text, text.find(s.evidence), text.find(s.evidence) + len(s.evidence), ".!?\n।"))]

    links = extract_links(text)
    signals.extend(link_signals(links))

    if links and _REFUND_RE.search(text):
        signals.append(Signal("refund_link", Strength.SOFT, "rules"))

    # A threat plus "call this ordinary mobile number" is the classic
    # electricity / KYC / fake-police pattern.
    codes = {s.code for s in signals}
    if codes & {"threat_account", "threat_legal"}:
        ordinary = [n for n in extract_phone_numbers(text) if not _TOLL_FREE_RE.match(n)]
        if ordinary:
            signals.append(Signal("call_unknown_number", Strength.SOFT, "rules"))

    # "Digital arrest is a scam. Report at 1930" is an awareness notice, not a threat.
    if is_awareness_notice(text):
        signals = [s for s in signals if s.code not in ("digital_arrest", "threat_legal")]

    # One signal per code, strongest first.
    unique: dict[str, Signal] = {}
    for signal in signals:
        unique.setdefault(signal.code, signal)
    order = {Strength.HARD: 0, Strength.SOFT: 1, Strength.WEAK: 2}
    return sorted(unique.values(), key=lambda s: order[s.strength])


# --------------------------------------------------------------------------
# QR codes. Scanning a UPI QR code can only SEND money, never receive it.
_RECEIVE_RE = re.compile(
    r"(receive|get|claim|collect|credit|refund|cashback|prize|reward|won|winning|"
    r"पैसे\s*(मिल|प्राप्त)|रिफंड|इनाम|પૈસા\s*મળ|રિફંડ|ઇનામ)",
    I,
)


def qr_signals(payloads: list[str], text: str) -> list[Signal]:
    signals: list[Signal] = []
    for payload in payloads:
        if payload.strip().lower().startswith("upi://pay"):
            if _RECEIVE_RE.search(text):
                signals.append(Signal("qr_receive_money_trick", Strength.HARD, "rules", payload[:80]))
            else:
                signals.append(Signal("upi_payment_qr", Strength.WEAK, "rules", payload[:80]))
    return signals


# --------------------------------------------------------------------------
# Which kind of scam is this? Picks the follow-up advice. First match wins.
_SCAM_TYPE_BY_CODE = [
    ("digital_arrest", "digital_arrest"),
    ("bank_details_change", "invoice_fraud"),
    ("dangerous_attachment", "malware"),
    ("sender_impersonates_brand", "phishing"),
    ("sender_lookalike_domain", "phishing"),
    ("lookalike_domain", "phishing"),
    ("link_text_mismatch", "phishing"),
    ("qr_login_lure", "phishing"),
    ("parcel_drugs_scam", "digital_arrest"),
    ("safe_account_transfer", "digital_arrest"),
    ("extortion_threat", "extortion"),
    ("upi_pin_to_receive", "upi_fraud"),
    ("scan_qr_to_receive", "upi_fraud"),
    ("wrong_transfer_return", "upi_fraud"),
    ("fake_upi_id", "upi_fraud"),
    ("pay_to_receive", "prize"),
    ("task_deposit_scam", "job_or_task"),
    ("qr_receive_money_trick", "prize"),
    ("investment_returns", "investment"),
    ("crypto_payment", "investment"),
    ("job_task", "job_or_task"),
    ("family_impersonation", "romance_or_family"),
    ("family_emergency", "romance_or_family"),
    ("parcel_fee", "delivery"),
    ("remote_access_app", "tech_support"),
    ("gift_card_payment", "government_impersonation"),
    ("agency_impersonation", "digital_arrest"),
    ("threat_legal", "government_impersonation"),
    ("prize_lottery", "prize"),
    ("refund_link", "prize"),
    ("asks_for_secret", "bank_or_kyc"),
    ("threat_account", "bank_or_kyc"),
    ("fake_customer_care", "bank_or_kyc"),
    ("brand_lookalike_link", "bank_or_kyc"),
]


def scam_type_from_signals(signals: list[Signal]) -> str:
    codes = {s.code for s in signals}
    for code, scam_type in _SCAM_TYPE_BY_CODE:
        if code in codes:
            return scam_type
    return "other" if signals else ""


def brand_named_in(name: str) -> str | None:
    """'PayPal Support' -> 'paypal'. Used for email display names."""
    lowered = name.lower()
    words = set(re.split(r"[^a-z0-9]+", lowered))
    squashed = re.sub(r"[^a-z0-9]", "", lowered)
    for brand in BRANDS:
        if (brand in words) if len(brand) <= 4 else (brand in squashed):
            return brand
    return None


def is_official_domain(brand: str, domain: str) -> bool:
    return domain in BRANDS.get(brand, set())
