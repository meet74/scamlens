"""India-specific rules: UPI tricks, digital arrest, task scams, extortion.

These sit beside the general rules in rules.py (which calls `india_signals`).
They follow the same design:

* Explainable: every rule has a stable code and a plain-words line in reply.py.
* HARD only when the pattern is near-certain fraud, because no genuine bank,
  police force, courier or employer ever sends it. Everything else is SOFT.
* Real bank, OTP, delivery and bill messages must stay quiet. Two guards help:
  a warning ("never enter your UPI PIN to receive money") is skipped, and
  public-awareness notices that point to 1930 / cybercrime.gov.in are skipped.

Each pattern covers English, Hinglish (Hindi in Latin letters), Hindi
(Devanagari) and Gujarati where the scam is commonly sent in that language.
See docs/INDIA_DETECTION.md for the audit behind this list.
"""

from __future__ import annotations

import re

from .extract import extract_phone_numbers, extract_upi_ids
from .models import Signal, Strength

I = re.IGNORECASE

# A "don't" near the match means the message is a warning, not a demand.
_NEG = re.compile(
    r"\b(never|do not|don't|dont|not|won't|will not|nobody|no one|mat|na|nahi|nahin|nhi|kabhi|beware)\b"
    r"|नहीं|नही|मत|कभी न|कभी नहीं|ન કરો|નહીં|નહિ|ક્યારેય",
    I,
)

# Public-awareness notices ("Digital arrest is a scam. Report at 1930").
_WARN = re.compile(
    r"\b(beware|be aware|stay alert|awareness|advisory|do not fall for|don't fall for|savdhan|sawdhan|satark)\b"
    r"|\b(is|are|hai)\s+(a\s+)?(scam|fraud|fake|dhokha|thagi)\b|सावधान|सतर्क|जागरूक|ठगी है|ધોખો|સાવધાન|સતર્ક",
    I,
)
_POINTER = re.compile(r"\b1930\b|cybercrime\.gov\.in|sancharsaathi|chakshu|sanchar saathi|संचार साथी|સંચાર સાથી", I)


def is_awareness_notice(text: str) -> bool:
    return bool(_WARN.search(text) and _POINTER.search(text))


def _clause_start(text: str, pos: int) -> int:
    return max((text.rfind(d, 0, pos) for d in ".!?\n;।"), default=-1) + 1


def _first_unwarned(patterns: list[re.Pattern[str]], text: str) -> str | None:
    """First match that is not inside a warning ("never ... to receive money")."""
    for pattern in patterns:
        for match in pattern.finditer(text):
            lead_in = text[_clause_start(text, match.start()) : match.start()][-60:]
            if not _NEG.search(lead_in) and not _NEG.search(match.group(0)):
                return match.group(0)
    return None


_MONEY_IN = r"(money|payment|amount|cash|refund|prize|reward|winnings?|funds?|rs\.?\s?[\d,]+|₹\s?[\d,]+|rupees?|rupaye|paisa|paise)"

# --------------------------------------------------------------------------
# 1. UPI PIN or "accept the request" to RECEIVE money. A PIN is only ever used
#    to SEND money, so this is fraud every time.
# --------------------------------------------------------------------------
_UPI_PIN_TO_RECEIVE = [
    re.compile(r"\bpin\b[^.!?\n]{0,50}?\b(to|and|for)\s+(receive|get|claim|collect|credit)\b[^.!?\n]{0,30}?\b(money|payment|amount|cashback|refund|prize|reward)", I),
    re.compile(r"\b(receive|get|claim|collect)\b[^.!?\n]{0,40}?\b(money|payment|amount|cashback|refund|prize|reward)\b[^.!?\n]{0,60}?\b(enter|put|type|share|dal\w*|daal\w*)\b[^.!?\n]{0,20}?\bpin\b", I),
    re.compile(r"\b(accept|approve|confirm)\b[^.!?\n]{0,30}?\b(collect|payment|money)\s+request\b[^.!?\n]{0,60}?\b(to|and)\s+(receive|get|claim|credit)\b", I),
    re.compile(r"\b(collect|payment|money)\s+request\b[^.!?\n]{0,40}?\b(accept|approve|confirm)\s+(kar\w*|kijiye)\b[^.!?\n]{0,80}?\b(receive|paisa|paise|refund|cashback|inaam|milega|aayenge)", I),
    re.compile(r"\b(receive|paisa|paise|refund|cashback|inaam)\b[^.!?\n]{0,60}?\bpin\b[^.!?\n]{0,25}?\b(dal\w*|daal\w*|enter|type)\b", I),
    re.compile(r"\bpin\b[^.!?\n]{0,25}?\b(dal\w*|daal\w*|enter\s+kar\w*|type\s+kar\w*)\b[^.!?\n]{0,60}?\b(receive|paisa milega|paise aayenge|aane ke liye|refund|cashback)", I),
    re.compile(r"पिन[^।.!?\n]{0,40}?(डालें|डालिए|डालो|दर्ज करें)[^।.!?\n]{0,60}?(पैसे|रकम|रिफंड|कैशबैक|इनाम)"),
    re.compile(r"(पैसे|रकम|रिफंड|कैशबैक|इनाम)[^।.!?\n]{0,60}?पिन[^।.!?\n]{0,25}?(डालें|डालिए|डालो|दर्ज करें)"),
    re.compile(r"(कलेक्ट|पेमेंट)\s*(रिक्वेस्ट|अनुरोध)[^।.!?\n]{0,40}?(स्वीकार|एक्सेप्ट|अप्रूव|मंज़ूर)[^।.!?\n]{0,60}?(पैसे|रकम|रिफंड|पाने)"),
    re.compile(r"પિન[^.!?\n]{0,40}?(નાખો|દાખલ કરો)[^.!?\n]{0,60}?(પૈસા|રકમ|રિફંડ|કેશબેક|ઇનામ)"),
    re.compile(r"(પૈસા|રકમ|રિફંડ|કેશબેક|ઇનામ)[^.!?\n]{0,60}?પિન[^.!?\n]{0,25}?(નાખો|દાખલ કરો)"),
]

# --------------------------------------------------------------------------
# 2. "Scan this QR to receive money" in the words (the photo case is already
#    handled in qr_signals when the QR payload is readable).
# --------------------------------------------------------------------------
_SCAN_TO_RECEIVE = [
    re.compile(r"\bscan\b[^.!?\n]{0,40}?\b(qr|barcode|code)\b[^.!?\n]{0,60}?\b(receive|claim|collect|credit)\b[^.!?\n]{0,40}?\b" + _MONEY_IN, I),
    re.compile(r"\bscan\b[^.!?\n]{0,40}?\b(qr|barcode|code)\b[^.!?\n]{0,60}?\bget\b[^.!?\n]{0,30}?\b(money|payment|amount|refund|prize)\b", I),
    re.compile(r"\b(receive|claim|collect)\b[^.!?\n]{0,40}?\b" + _MONEY_IN + r"\b[^.!?\n]{0,60}?\bscan\b[^.!?\n]{0,30}?\b(qr|barcode|code)\b", I),
    re.compile(r"\bqr\b[^.!?\n]{0,20}?\bscan\s*(karo|karein|kijiye|karke|kar ke|kare)\b[^.!?\n]{0,80}?\b(receive|paisa|paise|rupaye|refund|inaam|milega|aayenge)", I),
    re.compile(r"\b(receive|paisa|paise|rupaye|refund)\b[^.!?\n]{0,60}?\bqr\b[^.!?\n]{0,20}?\bscan\b", I),
    re.compile(r"(क्यूआर|क्यू आर|QR)[^।.!?\n]{0,30}?स्कैन[^।.!?\n]{0,80}?(पैसे|रकम|रिफंड|इनाम)"),
    re.compile(r"(पैसे|रकम|रिफंड|इनाम)[^।.!?\n]{0,60}?(क्यूआर|क्यू आर|QR)[^।.!?\n]{0,30}?स्कैन"),
    re.compile(r"(ક્યુઆર|QR)[^.!?\n]{0,30}?સ્કેન[^.!?\n]{0,80}?(પૈસા|રકમ|રિફંડ|ઇનામ)"),
]

# --------------------------------------------------------------------------
# 3. Pay a fee to RECEIVE a refund, prize or loan. Real prizes and refunds
#    never need money first.
# --------------------------------------------------------------------------
_FEE = r"(₹|\brs\.?\s?\d|\binr\b|rupees?|\bfees?\b|charges?|\btax\b|\bgst\b|insurance|deposit)"
_PAY_TO_RECEIVE = [
    re.compile(
        r"\b(pay|send|deposit|transfer)\b[^.!?\n]{0,60}?" + _FEE + r"[^.!?\n]{0,60}?\b(to|and|for)\s+(receive|get|claim|release|unlock|withdraw)\b[^.!?\n]{0,40}?"
        r"\b(refund|prize|reward|lottery|winnings?|loan|money back|your money|parcel)\b", I),
    re.compile(
        r"\b(processing|registration|release|clearance|gst|tax|insurance|activation|verification)\s*(fee|charges?|shulk|tax)\b[^.!?\n]{0,50}?"
        r"\b(bhej\w*|jama|pay\s+karo|pay\s+karein|transfer\s+karo|de\s?do|deposit\s+karo)\b", I),
    re.compile(r"(इनाम|लॉटरी|रिफंड|लोन)[^।.!?\n]{0,60}?(प्रोसेसिंग|रजिस्ट्रेशन|क्लियरेंस|टैक्स|जीएसटी)\s*(फीस|शुल्क)?[^।.!?\n]{0,40}?(भेजें|जमा करें|भरें|भेजिए)"),
    re.compile(r"(ઇનામ|લોટરી|રિફંડ|લોન|લકી ડ્રો|જીત)[^.!?\n]{0,80}?(પ્રોસેસિંગ|રજિસ્ટ્રેશન|રજીસ્ટ્રેશન|ક્લિયરન્સ|ટેક્સ|જીએસટી)\s*(ફી)?[^.!?\n]{0,40}?(મોકલો|જમા કરો|ભરો)"),
]
# The Hinglish "<fee> bhejein" form needs a prize/refund/loan word around it.
_PRIZE_CONTEXT = re.compile(r"\b(jeet\w*|inaam|lottery|kbc|lucky draw|prize|loan|refund|claim|winner)\b", I)

# --------------------------------------------------------------------------
# 4. "Move your money to a safe / RBI / government account." No agency does.
# --------------------------------------------------------------------------
_SAFE_ACCOUNT = [
    re.compile(
        r"\b(transfer|send|deposit|move|shift|pay)\b[^.!?\n]{0,60}?\b(money|funds?|amount|balance|savings|cash|rs\.?\s?[\d,]+|₹\s?[\d,]+)\b[^.!?\n]{0,50}?"
        r"\b(rbi|supreme court|government|govt|supervision|verification|investigation|monitoring|safe|escrow)\s+(safe\s+)?(account|wallet|a/c)\b", I),
    re.compile(r"\b(rbi|government|govt|supervision|verification|investigation)\s+safe\s+(account|wallet)\b", I),
    re.compile(
        r"\b(paise|paisa|rakam|raashi|amount|funds?)\b[^.!?\n]{0,60}?\b(rbi|sarkari|government|safe|supervision|verification|jaanch)\s*(ke\s+)?(account|khate)\b[^.!?\n]{0,40}?"
        r"\b(transfer|bhej\w*|jama)\b", I),
    re.compile(r"\bsafe\s+account\s+(me|mein|mai)\b[^.!?\n]{0,40}?\b(transfer|bhej\w*|jama|paise|paisa)", I),
    re.compile(r"(पैसे|राशि|रकम|फंड)[^।.!?\n]{0,60}?(आरबीआई|सुरक्षित|सरकारी|वेरिफिकेशन|जांच)\s*(खाते|अकाउंट|खाता)[^।.!?\n]{0,30}?(ट्रांसफर|भेज|जमा)"),
    re.compile(r"(પૈસા|રકમ|ફંડ)[^.!?\n]{0,60}?(આરબીઆઈ|સુરક્ષિત|સરકારી|વેરિફિકેશન|તપાસ)\s*(ખાતા|એકાઉન્ટ|ખાતું)[^.!?\n]{0,30}?(ટ્રાન્સફર|મોકલો|જમા)"),
]

# --------------------------------------------------------------------------
# 5. A caller who says they are the CBI / ED / NCB / TRAI / cyber cell.
#    SOFT: with any threat or a safe-account demand it becomes "likely scam".
# --------------------------------------------------------------------------
_AGENCY_STRICT = r"(cbi|enforcement directorate|ncb|narcotics(\s+control\s+bureau)?|crime\s*branch|cyber\s*crime|cyber\s*cell|trai)"
_AGENCY_ALL = r"(cbi|enforcement directorate|ncb|narcotics|crime\s*branch|cyber\s*(crime|cell|police)|customs|trai|income tax|rbi|reserve bank|supreme court|mumbai police|delhi police)"
_AGENCY_CASE = r"(case|investigation|warrant|laundering|illegal|aadhaar|parcel|sim|fir|violation|complaint|registered against|involved|misuse)"
_AGENCY = [
    re.compile(r"\b(this is|i am|i'm|calling from|speaking from|hum|main|mai)\b[^.!?\n]{0,40}?\b" + _AGENCY_ALL + r"\b[^\n]{0,150}?\b" + _AGENCY_CASE + r"\b", I),
    re.compile(r"\b" + _AGENCY_STRICT + r"\s+(officer|inspector|official|department|cell|desk|branch)\b", I),
    re.compile(r"\b" + _AGENCY_ALL + r"\s+(se|ki taraf se|ke officer|ka officer|ke adhikari)\s+(bol|baat|call|line|aayega|aayegi|aayenge)", I),
    re.compile(r"(सीबीआई|ईडी|एनसीबी|ट्राई|क्राइम ब्रांच|साइबर क्राइम|साइबर सेल|नारकोटिक्स|कस्टम)\s*(के\s*)?(अधिकारी|ऑफिसर|विभाग|से बोल|बोल रहा|बोल रही)"),
    re.compile(r"(मैं|मै|हम)[^।.!?\n]{0,30}?(सीबीआई|ईडी|एनसीबी|ट्राई|क्राइम ब्रांच|साइबर क्राइम|साइबर सेल|नारकोटिक्स|कस्टम)"),
    re.compile(r"(સીબીઆઈ|ઈડી|ટ્રાઈ|ક્રાઈમ બ્રાન્ચ|સાયબર ક્રાઈમ|નાર્કોટિક્સ|કસ્ટમ)\s*(ના\s*)?(અધિકારી|ઓફિસર|વિભાગ|માંથી બોલ|બોલું છું)"),
]

# --------------------------------------------------------------------------
# 6. "A parcel in your name has drugs" (FedEx / customs / courier variant of
#    digital arrest). Needs three parts together, so a normal courier notice
#    never matches.
# --------------------------------------------------------------------------
_PARCEL_WORD = re.compile(r"\b(parcel|package|courier|consignment|shipment|fedex|dhl|bluedart)\b|पार्सल|कूरियर|પાર્સલ|કુરિયર", I)
_IN_YOUR_NAME = re.compile(r"\b(in|under|on) your (name|aadhaar|id)\b|\baapke (naam|aadhaar)\b|आपके (नाम|आधार)|તમારા (નામ|આધાર)", I)
_DRUGS = re.compile(
    r"\b(drugs?|mdma|narcotics?|contraband|cocaine|heroin|ganja|illegal (items?|goods|substances?)|fake passports?)\b"
    r"|ड्रग्स|नशीले|मादक|ડ્રગ્સ|નાર્કોટિક્સ", I)

# --------------------------------------------------------------------------
# 7. Task / "like videos" scams after the first small payout: deposit to
#    unlock the next task or withdraw the commission.
# --------------------------------------------------------------------------
_TASK = re.compile(
    r"\b(complete|finish|do)\s+(the\s+|these\s+|your\s+|\d+\s+|more\s+|daily\s+)*tasks?\b|\btask\s+(order|package|balance|complete|pura)\b|\bnext task\b|\bmerchant (account|tasks?)\b|\bprepaid tasks?\b|\bunlock\b.{0,25}\btasks?\b|टास्क|ટાસ્ક", I)
_DEPOSIT = re.compile(
    r"\b(deposit|top[- ]?up|recharge|invest|prepay|advance)\b|\b(deposit|jama|recharge|top ?up|invest)\s*(karo|karein|kare|kijiye|karna)\b"
    r"|डिपॉज़िट|डिपॉजिट|जमा|रिचार्ज|ડિપોઝિટ|જમા|રિચાર્જ", I)
_UNLOCK = re.compile(
    r"\b(unlock|withdraw(al)?|release|commission|cash ?out|upgrade)\b|निकाल|कमीशन|अनलॉक|કમિશન|ઉપાડ|અનલૉક", I)
_AMOUNT = re.compile(
    r"(₹|\brs\.?\s?|\binr\s?|\busdt\s?)\d|\d\s?(₹|rs\b|rupees?|rupaye|usdt)"
    r"|\b(deposit|jama|recharge|top ?up|invest|prepay|advance)\b\W+(?:\w+\W+){0,2}?\d{3,6}\b|\b\d{3,6}\W+(?:\w+\W+){0,1}?(deposit|jama|recharge|top ?up)\b", I)

# --------------------------------------------------------------------------
# 8. Extortion: "pay or I send your video / photos / contacts list to your
#    family". Sextortion and illegal loan-app recovery both look like this.
#    All four parts are needed, and a coercive "if you do not" or an obviously
#    private object, so "I'll send the photos to the family group, please pay
#    your share" does not match.
# --------------------------------------------------------------------------
_THREAT_VERB = re.compile(
    r"\b(will|gonna|shall)\s+(send|share|post|upload|leak|forward|circulate|publish|expose|make\b[^.!?\n]{0,20}\bviral)\b|\bsend it to\b"
    r"|\b(goes|go|going)\s+viral\b|\bviral\s+kar|\bleak\s+kar|\bbhej\s*(dunga|dungi|denge|dege)\b|\bbhejenge\b|\bbadnam\b"
    r"|वायरल\s*कर|भेज\s*(दूंगा|दूँगा|देंगे|दूंगी)|બદનામ|વાયરલ\s*કર|મોકલી\s*(દઈશ|દેશું)", I)
_PRIVATE_OBJECT = re.compile(
    r"\b(your|tumhari|tumhare|aapki|aapke|teri|tera)\s+(profile\s+|private\s+|intimate\s+|nude\s+|morphed\s+|personal\s+|obscene\s+|objectionable\s+|recorded\s+)?"
    r"(videos?|photos?|pictures?|pics?|images?|chats?|recording|screenshots?|contact(s| list)?)\b"
    r"|\b(morph(ed)?|nude|intimate|obscene|adult\s+(site|video|website|portal))\b|\b(video|photos?)\s+(recorded|mere paas)\b|\bi\s+(have|recorded|captured)\s+your\b"
    r"|(आपका|तुम्हारा|तेरा|आपकी|तुम्हारी)\s*(वीडियो|फोटो|तस्वीर)|(તમારો|તારો|તમારા|તારા)\s*(વીડિયો|ફોટો)", I)
_COERCIVE_OBJECT = re.compile(r"\b(morph(ed)?|adult\s+(site|video|website)|nude|intimate|obscene|objectionable|private (video|photos?)|video recorded|video mere paas)\b|नग्न|અશ્લીલ", I)
_AUDIENCE = re.compile(
    r"\b(contacts?|family|friends|relatives|colleagues|everyone|facebook|instagram|whatsapp|social media|youtube|sabko|sab\s+ko|rishtedar\w*|parivaar)\b"
    r"|परिवार|रिश्तेदार|दोस्त|सबको|કુટુંબ|પરિવાર|મિત્ર|સગા", I)
_IF_YOU = re.compile(r"\b(if you|unless|otherwise|or else|or\s+(it|i|we|they)\b|warna|varna|nahi\s+to|nahin\s+to|agar\b[^.!?\n]{0,30}\b(nahi|nahin)|nahi\s+(aaya|diya|bheja|kiya|chukaya)\b[^.!?\n]{0,15}\bto)\b|वरना|नहीं तो|નહીંતર|નહિતર", I)
_PAY_WORD = re.compile(r"\b(pay|payment|rs\.?\s?\d|rupees?|rupaye|paisa|paise|bitcoin|transfer|usdt|chukaya|chukao|repay|bhejo|\d{3,6})\b|₹|पैसे|रुपये|પૈસા|રૂપિયા", I)

# --------------------------------------------------------------------------
# 9. Fake customer-care number: "customer care" plus an ordinary mobile
#    number. Real banks and companies give toll-free (1800) or landline
#    numbers. SOFT, because small local firms do share mobiles.
# --------------------------------------------------------------------------
_CARE = re.compile(
    r"customer\s*(care|support|service|executive)|care\s*(number|executive)|help\s*line|helpline|support\s*(number|team)"
    r"|कस्टमर\s*केयर|ग्राहक\s*सेवा|हेल्पलाइन|ગ્રાહક\s*સેવા|કસ્ટમર\s*કેર", I)
_CONTACT = re.compile(r"\b(call|contact|dial|whatsapp|sampark|baat)\b|कॉल|संपर्क|फोन|કોલ|ફોન|સંપર્ક", I)
_INDIAN_MOBILE = re.compile(r"^(91|0)?[6-9]\d{9}$")

# --------------------------------------------------------------------------
# 10. "I sent money to your UPI by mistake, please send it back."
# --------------------------------------------------------------------------
_WRONG_TRANSFER = [
    re.compile(r"\b(mistakenly|by mistake|wrongly|accidentally|wrong (upi )?(transfer|number|account))\b[^.!?\n]{0,80}?\b(sent|transferred|credited|paid|gone|went)\b[^\n]{0,120}?\b(return|send (it )?back|refund|give back|resend|wapas|vapas|revert)\b", I),
    re.compile(r"\b(sent|transferred|paid)\b[^.!?\n]{0,60}?\b(by mistake|mistakenly|wrong number)\b[^\n]{0,120}?\b(return|send (it )?back|refund|give back|resend|wapas|vapas|revert)\b", I),
    re.compile(r"\bgalti\s+se\b[^\n]{0,100}?\b(chale gaye|chali gayi|chala gaya|chala gya|chale gye|bhej diye|bhej diya|transfer ho gaye|aa gaye|aa gaya|gaye hain)\b[^\n]{0,120}?\b(wapas|vapas|return|lauta|laut)", I),
    re.compile(r"गलती से[^\n]{0,100}?(चले गए|भेज दिए|भेज दिया|ट्रांसफर)[^\n]{0,120}?(वापस|लौटा)"),
    re.compile(r"ભૂલથી[^\n]{0,100}?(મોકલાઈ|જમા|ટ્રાન્સફર|ગયા)[^\n]{0,120}?(પાછા|પરત)"),
]

# --------------------------------------------------------------------------
# 11. Pay to a UPI ID whose name sounds like a bank, refund desk or agency.
# --------------------------------------------------------------------------
_VPA_WORDS = {
    "refund", "customer", "customercare", "support", "helpdesk", "help", "kyc", "cashback", "prize", "lottery",
    "reward", "official", "govt", "police", "cbi", "rbi", "tax", "electricity", "bijli", "amazon", "flipkart",
    "paytm", "phonepe", "sbi", "hdfc", "icici", "axis", "bank", "verify", "claim", "care", "service",
}
_VPA_LONG = ("refund", "customer", "support", "helpdesk", "cashback", "official", "lottery", "police")
_PAY_VERB = re.compile(r"\b(pay|send|transfer|deposit|bhej\w*|jama)\b|भेज|जमा|ટ્રાન્સફર|મોકલ", I)


def _vpa_looks_official(local: str) -> bool:
    parts = [p for p in re.split(r"[._\-\d]+", local) if p]
    squashed = "".join(parts)
    return any(p in _VPA_WORDS for p in parts) or any(w in squashed for w in _VPA_LONG)


# --------------------------------------------------------------------------
# 12. "Mum, this is my new number" plus a money ask. The most common family
#     scam, and with cloned voices it now arrives as a voice note or video.
#     SOFT needs all three: a new-number/phone-broke line, a family word and a
#     money or urgent-help ask. Without the ask it is only WEAK, because
#     "hi mum new number save this" is also what real children send.
# --------------------------------------------------------------------------
_NOT_INDIC = r"(?<![ऀ-ॿ઀-૿])"
_NOT_INDIC_AFTER = r"(?![ऀ-ॿ઀-૿])"
_NEW_NUMBER = re.compile(
    r"\bnew\s+(phone\s+)?(number|no\.?|num)\b|\bnew\s+(whatsapp|account|sim)\b|\b(old|my)\s+(whatsapp|account|number|phone)\s+(got\s+|was\s+|is\s+)?(hacked|blocked|banned|stolen|lost)\b|\b(changed|changing|change)\s+(my\s+)?(phone\s+)?(number|no\.?)\b|\bnumber\s+(change|badal|badla)\w*\b"
    r"|\b(lost|broke|broken|dropped|cracked|stolen|damaged)\s+(my\s+)?(old\s+)?(phone|mobile)\b|\b(phone|mobile)\s+(is\s+|got\s+|has\s+)?(lost|broken|broke|stolen|damaged|not working|dead|fell|dropped)\b|\b(using|on)\s+(a\s+|my\s+)?(friend|friends|friend's|someone's|colleague's)\s+(number|phone|mobile)\b"
    r"|\bnaya\s+(phone\s+)?(number|no\.?|num)\b|\bnaye\s+number\b|\bnumber\s+badal\w*\b|\b(phone|mobile)\s+(toot|tut|kho|gum|kharab|chori|kharaab)\w*\b"
    r"|\b(mera|meri|mere)\s+(phone|mobile)\s+(kho|toot|tut|gum|kharab|chori)\w*\b|\bphone\s+(gir|gira)\s+(gaya|gya)\b|\bold\s+number\s+(band|not working|nahi)\b"
    r"|नया\s*(फोन\s*)?(नंबर|नम्बर)|नये\s*नंबर|नंबर\s*बदल|(फोन|मोबाइल)\s*(टूट|खो|खराब|चोरी|गुम)"
    r"|નવો\s*(ફોન\s*)?નંબર|નવા\s*નંબર|નંબર\s*બદલ|(ફોન|મોબાઇલ)\s*(તૂટ|ખોવાઈ|ખોવાય|બગડ|ચોરાઈ|ગુમ)",
    I,
)
_FAMILY_TERM = re.compile(
    r"\b(mum|mom|mummy|mommy|mumma|mamma|mother|dad|daddy|papa|pappa|beta|beti|bete|didi|dida|bhaiya|bhaiyya|bhai|bhabhi|"
    r"maa|maaji|mataji|pitaji|bapu|bapuji|dadu|dada|dadi|nana|nani|mama|mami|chacha|chachi|mausi|massi|fufa|bua|"
    r"grandma|grandpa)\b(?!['’]s\b)"
    + "|" + _NOT_INDIC + r"(मम्मी|मम्मा|मां|माँ|मा जी|पापा|पिताजी|पिता जी|बेटा|बेटी|दीदी|भैया|भइया|भाई|भाभी|दादी|दादा|नानी|नाना|मामा|चाचा|मौसी|बुआ|अंकल|आंटी)" + _NOT_INDIC_AFTER
    + "|" + r"(મમ્મી|મમ્મા|પપ્પા|બાપુજી|બાપુ|દીકરા|દીકરી|બેટા|બેટી|ભાઈ|ભૈયા|બહેન|દીદી|ભાભી|દાદા|દાદી|નાના|નાની|મામા|કાકા|માસી|ફોઈ|અંકલ|આંટી)",
    I,
)
_MONEY_NOUN = re.compile(
    r"\b(money|paise|paisa|pese|rs\.?\s?\d|rupees?|rupaye|rupiya|inr|amount|upi|gpay|google\s*pay|phonepe|paytm|bhim|"
    r"bank\s+(account|details)|account\s+(number|no)|payment|recharge|cash|loan|udhaar|udhar|bail|fine|challan|e-?transfer)\b"
    r"|₹|\b\d{3,6}\s*(rs|rupees?|rupaye|/-)|(?<![\d./:-])\d{4,6}(?![\d./:-])"
    r"|पैसे|पैसा|रुपये|रुपए|रकम|भुगतान|पेमेंट|यूपीआई|फोनपे|गूगल\s*पे|पेटीएम"
    r"|પૈસા|પૈસ|રૂપિયા|રકમ|ચુકવણી|પેમેન્ટ|યુપીઆઈ|ફોનપે|ગુગલ\s*પે|પેટીએમ",
    I,
)
_REQUEST = re.compile(
    r"\b(send|transfer|pay|give|lend|need|want|bhej\w*|bhejo|bhejna|de\s+do|dedo|dena|de\s+dena|chahiye|chahie|jama|dal\s+do|daal\s+do)\b"
    r"|\b(phonepe|gpay|paytm|upi|google\s*pay|bhim)\s+(kar|karo|kardo|kar\s+do|kar\s+dena|karna)\b"
    r"|भेज|चाहिए|चाहिये|दे\s*दो|दे\s*दें|ट्रांसफर|डाल\s*दो|जमा"
    r"|મોકલ|જોઈએ|આપો|આપ\s*ને|ટ્રાન્સફર|નાખો",
    I,
)
_URGENT_HELP = re.compile(
    r"\b(urgent(ly)?|emergency|asap|immediately|right now|jaldi|jldi|turant|abhi|foran|fatafat)\b|तुरंत|जल्दी|अभी|ज़रूरी|जरूरी|आपातकाल"
    r"|તાત્કાલિક|જલ્દી|જલદી|અત્યારે|તરત|ઈમરજન્સી|જરૂરી",
    I,
)
_HELP_ASK = re.compile(
    r"\b(help\s+me|need\s+(your\s+)?help|need\s+some|i\s+need|send|bhej\w*|bhejo|madad|zarurat|zaroorat|chahiye|do\s+na|de\s+do|dedo|pay)\b"
    r"|मदद|ज़रूरत|जरूरत|चाहिए|भेज|મદદ|જરૂર|જોઈએ|મોકલ",
    I,
)
_DISTRESS = re.compile(
    r"\b(police\s+(station|thana|custody)|thana|thane|arrest(ed)?|lock\s*up|jail|custody|accident|hospital|kidnap\w*|stranded|stuck|"
    r"gir\s*ftar|giraftar|challan|case\s+ho)\b|पुलिस\s*(स्टेशन|थाने|हिरासत)|थाने|गिरफ्तार|हॉस्पिटल|अस्पताल|एक्सीडेंट|दुर्घटना"
    r"|પોલીસ\s*(સ્ટેશન|કસ્ટડી)|પોલીસ|ધરપકડ|હોસ્પિટલ|અકસ્માત|એક્સિડન્ટ",
    I,
)
_FAVOUR = re.compile(r"\bfavou?r\b|\bek\s+(kaam|help)\b|\bhelp\s+chahiye\b")
# "Rahul's accident was yesterday, he is fine now, the hospital bill is paid": news, not a plea.
_REASSURE = re.compile(
    r"\b(he|she|they|everyone|sab|woh|wo|ab)\s+(is\s+|are\s+|hai\s+|hain\s+)?(fine|theek|thik|safe|stable|ok|okay)\b|\bfine\s+now\b|\bdischarge[d]?\b"
    r"|\b(paid)\b|\b(pay|payment)\s+ho\s+(gaya|gayi)\b", I)
_MAX_IMPERSONATION_CHARS = 800  # these are short chat messages; long emails are not this scam


def _family_impersonation(text: str) -> tuple[Strength, str] | None:
    if len(text) > _MAX_IMPERSONATION_CHARS or is_awareness_notice(text):
        return None
    family = _FAMILY_TERM.search(text)
    if not family:
        return None
    asks_money = bool(_MONEY_NOUN.search(text) and _REQUEST.search(text))
    asks_urgent_help = bool(_URGENT_HELP.search(text) and _HELP_ASK.search(text))
    new_number = _NEW_NUMBER.search(text)
    if new_number:
        if asks_money or asks_urgent_help or _FAVOUR.search(text):
            return Strength.SOFT, new_number.group(0)
        return Strength.WEAK, new_number.group(0)
    # No "new number" line, but a family word in distress (police station,
    # accident, hospital) and a money demand: the voice-clone emergency scam.
    distress = _DISTRESS.search(text)
    if distress and asks_money and not _REASSURE.search(text):
        return Strength.SOFT, distress.group(0)
    return None


def _spans_all(text: str, *patterns: re.Pattern[str]) -> bool:
    return all(p.search(text) for p in patterns)


def india_signals(text: str) -> list[Signal]:
    """Red flags for India's most common scam types. Order is not significant."""
    out: list[Signal] = []

    def add(code: str, strength: Strength, evidence: str = "") -> None:
        out.append(Signal(code, strength, "rules", evidence[:80]))

    awareness = is_awareness_notice(text)

    hit = _first_unwarned(_UPI_PIN_TO_RECEIVE, text)
    if hit:
        add("upi_pin_to_receive", Strength.HARD, hit)

    hit = _first_unwarned(_SCAN_TO_RECEIVE, text)
    if hit:
        add("scan_qr_to_receive", Strength.HARD, hit)

    hit = _first_unwarned(_PAY_TO_RECEIVE[:1] + _PAY_TO_RECEIVE[2:], text)
    if not hit and _PRIZE_CONTEXT.search(text):
        hit = _first_unwarned(_PAY_TO_RECEIVE[1:2], text)
    if hit:
        add("pay_to_receive", Strength.HARD, hit)

    if not awareness:
        hit = _first_unwarned(_SAFE_ACCOUNT, text)
        if hit:
            add("safe_account_transfer", Strength.HARD, hit)

        for pattern in _AGENCY:
            match = pattern.search(text)
            if match:
                add("agency_impersonation", Strength.SOFT, match.group(0))
                break

        if _spans_all(text, _PARCEL_WORD, _IN_YOUR_NAME, _DRUGS):
            add("parcel_drugs_scam", Strength.HARD, _DRUGS.search(text).group(0))

    if _spans_all(text, _TASK, _DEPOSIT, _UNLOCK, _AMOUNT):
        add("task_deposit_scam", Strength.HARD, _TASK.search(text).group(0))

    if (
        _THREAT_VERB.search(text) and _PRIVATE_OBJECT.search(text) and _AUDIENCE.search(text)
        and (_IF_YOU.search(text) or (_COERCIVE_OBJECT.search(text) and _PAY_WORD.search(text)))
        and _PAY_WORD.search(text)
    ):
        add("extortion_threat", Strength.HARD, _THREAT_VERB.search(text).group(0))

    if _CARE.search(text) and _CONTACT.search(text):
        if any(_INDIAN_MOBILE.match(n) for n in extract_phone_numbers(text)):
            add("fake_customer_care", Strength.SOFT, _CARE.search(text).group(0))

    impersonation = _family_impersonation(text)
    if impersonation:
        add("family_impersonation", impersonation[0], impersonation[1])

    hit = _first_unwarned(_WRONG_TRANSFER, text)
    if hit:
        add("wrong_transfer_return", Strength.SOFT, hit)

    if _PAY_VERB.search(text):
        for vpa in extract_upi_ids(text):
            if _vpa_looks_official(vpa.split("@", 1)[0]):
                add("fake_upi_id", Strength.SOFT, vpa)
                break

    return out
