"""Follow-up buttons: what to do next, after a warning.

After a "likely scam" or "suspicious" reply the person sees three buttons:

    [What should I do?]  [I clicked or paid]  [How to report]

To answer them we remember, for one hour, only the KIND of scam and the
language of the last check - never the message itself. /delete forgets it.

The Hindi and Gujarati text was written without a native-speaker review.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass

WHAT, PAID, REPORT = "fu:what", "fu:paid", "fu:report"
SESSION_SECONDS = 3600

BUTTON_LABELS = {  # WhatsApp allows at most 20 characters per button
    WHAT: {"en": "What should I do?", "hi": "अब क्या करूं?", "gu": "હવે શું કરું?"},
    PAID: {"en": "I clicked or paid", "hi": "क्लिक/भुगतान किया", "gu": "ક્લિક/ચુકવણી કરી"},
    REPORT: {"en": "How to report", "hi": "शिकायत कैसे करें", "gu": "ફરિયાદ કેવી રીતે"},
}


def buttons(language: str) -> tuple[tuple[str, str], ...]:
    lang = language if language in ("en", "hi", "gu") else "en"
    return tuple((key, BUTTON_LABELS[key][lang]) for key in (WHAT, PAID, REPORT))


@dataclass(frozen=True)
class Session:
    scam_type: str
    language: str
    at: float
    check_id: str = ""  # random id for "Was this right?"; not derived from the message


class Sessions:
    """Last check per person: scam type and language only. In memory, 1 hour."""

    def __init__(self, ttl: float = SESSION_SECONDS, capacity: int = 10000, clock=time.monotonic):
        self._items: OrderedDict[str, Session] = OrderedDict()
        self._ttl, self._capacity, self._clock = ttl, capacity, clock

    def remember(self, key: str, scam_type: str, language: str, check_id: str = "") -> None:
        self._items.pop(key, None)
        self._items[key] = Session(scam_type, language, self._clock(), check_id)
        while len(self._items) > self._capacity:
            self._items.popitem(last=False)

    def get(self, key: str) -> Session | None:
        session = self._items.get(key)
        if session and self._clock() - session.at > self._ttl:
            self._items.pop(key, None)
            return None
        return session

    def forget(self, key: str) -> None:
        self._items.pop(key, None)


# ---------------------------------------------------------------------------
# "What should I do?" - one short answer per kind of scam.

_WHAT: dict[str, dict[str, str]] = {
    "bank_or_kyc": {
        "en": "Don't use the link or number in the message. Open your bank's app yourself, or call the number on the back of your card. Banks never ask for your OTP, PIN or password.",
        "hi": "संदेश के लिंक या नंबर का उपयोग न करें। बैंक का ऐप खुद खोलें या कार्ड के पीछे लिखे नंबर पर कॉल करें। बैंक कभी OTP, पिन या पासवर्ड नहीं मांगते।",
        "gu": "સંદેશની લિંક કે નંબરનો ઉપયોગ કરશો નહીં. બેંકની એપ જાતે ખોલો અથવા કાર્ડની પાછળ લખેલા નંબર પર ફોન કરો. બેંક ક્યારેય OTP, પિન કે પાસવર્ડ માંગતી નથી.",
    },
    "delivery": {
        "en": "Check your tracking number on the courier's official app or website. Couriers don't ask for small fees by text message.",
        "hi": "ट्रैकिंग नंबर कूरियर के आधिकारिक ऐप या वेबसाइट पर जांचें। कूरियर SMS से छोटी फीस नहीं मांगते।",
        "gu": "ટ્રેકિંગ નંબર કુરિયરની સત્તાવાર એપ કે વેબસાઇટ પર તપાસો. કુરિયર SMS દ્વારા નાની ફી માંગતા નથી.",
    },
    "government_impersonation": {
        "en": "Government offices never demand payment by gift card, crypto or over the phone. Hang up and call the official number from the government's website.",
        "hi": "सरकारी दफ्तर कभी गिफ्ट कार्ड, क्रिप्टो या फोन पर भुगतान नहीं मांगते। फोन काटें और सरकारी वेबसाइट पर दिए आधिकारिक नंबर पर कॉल करें।",
        "gu": "સરકારી કચેરીઓ ક્યારેય ગિફ્ટ કાર્ડ, ક્રિપ્ટો કે ફોન પર ચુકવણી માંગતી નથી. ફોન કાપો અને સરકારી વેબસાઇટ પરના સત્તાવાર નંબર પર ફોન કરો.",
    },
    "digital_arrest": {
        "en": "Hang up now. Police never arrest anyone or keep them \"under watch\" by video call, and never ask you to move money. Tell a family member right away and report it to the police (in India, call 1930 or file at cybercrime.gov.in).",
        "hi": "अभी फोन काटें। पुलिस वीडियो कॉल पर न गिरफ्तार करती है, न \"निगरानी\" में रखती है, और न पैसे ट्रांसफर करवाती है। तुरंत परिवार को बताएं। भारत में 1930 पर कॉल करें या cybercrime.gov.in पर शिकायत करें।",
        "gu": "હમણાં જ ફોન કાપો. પોલીસ વીડિયો કૉલ પર ધરપકડ કરતી નથી, \"નજર હેઠળ\" રાખતી નથી અને પૈસા ટ્રાન્સફર કરાવતી નથી. તરત પરિવારને જણાવો. ભારતમાં 1930 પર ફોન કરો અથવા cybercrime.gov.in પર ફરિયાદ કરો.",
    },
    "investment": {
        "en": "Don't send more money. Check the company is registered with {regulator}. Try withdrawing a small amount: if they invent a fee or tax first, it's a scam.",
        "hi": "और पैसे न भेजें। कंपनी को नियामक के पास जांचें: भारत में SEBI। थोड़ी रकम निकालने की कोशिश करें: अगर पहले कोई फीस या टैक्स मांगें, तो यह ठगी है।",
        "gu": "વધુ પૈસા મોકલશો નહીં. કંપનીને નિયમનકાર પાસે તપાસો: ભારતમાં SEBI. થોડી રકમ ઉપાડવાનો પ્રયાસ કરો: જો પહેલાં કોઈ ફી કે ટેક્સ માંગે, તો તે છેતરપિંડી છે.",
    },
    "job_or_task": {
        "en": "Real jobs never ask you to pay, deposit or \"top up\" to unlock your earnings. Stop replying and don't send any money.",
        "hi": "असली नौकरी में कमाई पाने के लिए पैसे जमा करने या \"टॉप-अप\" करने को कभी नहीं कहा जाता। जवाब देना बंद करें और पैसे न भेजें।",
        "gu": "સાચી નોકરીમાં કમાણી મેળવવા પૈસા જમા કરવાનું કે \"ટોપ-અપ\" કરવાનું ક્યારેય કહેવાતું નથી. જવાબ આપવાનું બંધ કરો અને પૈસા મોકલશો નહીં.",
    },
    "upi_fraud": {
        "en": "A UPI PIN, a QR scan or \"approve\" only ever SENDS money. You never need them to receive it. Don't pay or return money to a stranger. If money really arrived by mistake, ask your bank to reverse it.",
        "hi": "UPI पिन, QR स्कैन या \"अप्रूव\" से पैसे सिर्फ़ जाते हैं। पैसे पाने के लिए इनकी ज़रूरत नहीं होती। अनजान को पैसे न भेजें और न लौटाएं। सच में गलती से पैसे आए हों तो बैंक से वापसी करवाएं।",
        "gu": "UPI પિન, QR સ્કેન કે \"અપ્રૂવ\" થી પૈસા ફક્ત જાય છે. પૈસા મેળવવા તેની જરૂર પડતી નથી. અજાણ્યાને પૈસા મોકલશો નહીં કે પાછા આપશો નહીં. ખરેખર ભૂલથી પૈસા આવ્યા હોય તો બેંક પાસે પાછા કરાવો.",
    },
    "extortion": {
        "en": "Don't pay and don't reply. Paying only brings more demands. Take screenshots, block the sender, and tell someone you trust. This is a crime and you are not at fault. Report it at cybercrime.gov.in or call 1930.",
        "hi": "पैसे न दें, जवाब न दें। पैसे देने से मांग बढ़ती ही है। स्क्रीनशॉट रखें, नंबर ब्लॉक करें और किसी भरोसेमंद को बताएं। यह अपराध है, गलती आपकी नहीं है। cybercrime.gov.in पर शिकायत करें या 1930 पर कॉल करें।",
        "gu": "પૈસા આપશો નહીં, જવાબ આપશો નહીં. પૈસા આપવાથી માંગ વધે જ છે. સ્ક્રીનશૉટ રાખો, નંબર બ્લૉક કરો અને ભરોસાપાત્ર વ્યક્તિને જણાવો. આ ગુનો છે, તમારો વાંક નથી. cybercrime.gov.in પર ફરિયાદ કરો અથવા 1930 પર ફોન કરો.",
    },
    "romance_or_family": {
        "en": "Call the person on the number you already had saved, or ask a question only they would know. Don't send money until you've spoken to them.",
        "hi": "उस व्यक्ति को उसके पहले से सेव नंबर पर कॉल करें, या ऐसा सवाल पूछें जो सिर्फ़ वही जानता हो। बात होने तक पैसे न भेजें।",
        "gu": "તે વ્યક્તિને તેના પહેલાંથી સેવ કરેલા નંબર પર ફોન કરો, અથવા એવો પ્રશ્ન પૂછો જે ફક્ત તે જ જાણે. વાત થાય ત્યાં સુધી પૈસા મોકલશો નહીં.",
    },
    "prize": {
        "en": "You can't win a contest you didn't enter, and real prizes never need a fee. Scanning a QR code or entering your UPI PIN only SENDS money, it never receives it.",
        "hi": "जिस प्रतियोगिता में भाग नहीं लिया, उसमें इनाम नहीं मिलता, और असली इनाम के लिए फीस नहीं लगती। QR कोड स्कैन करने या UPI पिन डालने से पैसे सिर्फ़ जाते हैं, आते नहीं।",
        "gu": "જે સ્પર્ધામાં ભાગ લીધો નથી તેમાં ઇનામ મળતું નથી, અને સાચા ઇનામ માટે ફી લાગતી નથી. QR કોડ સ્કેન કરવાથી કે UPI પિન નાખવાથી પૈસા ફક્ત જાય છે, આવતા નથી.",
    },
    "tech_support": {
        "en": "Don't install anything or let anyone control your screen. Real companies don't call you about viruses. If you already gave access, turn off the internet and call your bank.",
        "hi": "कुछ भी इंस्टॉल न करें, किसी को अपनी स्क्रीन न चलाने दें। असली कंपनियां वायरस के बारे में फोन नहीं करतीं। अगर एक्सेस दे दिया है, तो इंटरनेट बंद करें और बैंक को कॉल करें।",
        "gu": "કંઈ ઇન્સ્ટોલ કરશો નહીં, કોઈને તમારી સ્ક્રીન ચલાવવા દેશો નહીં. સાચી કંપનીઓ વાયરસ વિશે ફોન કરતી નથી. જો ઍક્સેસ આપી દીધો હોય, તો ઇન્ટરનેટ બંધ કરો અને બેંકને ફોન કરો.",
    },
    "phishing": {
        "en": "Don't click the link or scan the QR code. Go to the company's website or app by typing it yourself and check your account there. If you already entered a password, change it now.",
        "hi": "लिंक पर क्लिक न करें, QR कोड स्कैन न करें। कंपनी की वेबसाइट या ऐप खुद खोलकर अपना खाता जांचें। अगर पासवर्ड डाल दिया है, तो तुरंत बदलें।",
        "gu": "લિંક પર ક્લિક કરશો નહીં, QR કોડ સ્કેન કરશો નહીં. કંપનીની વેબસાઇટ કે એપ જાતે ખોલીને તમારું ખાતું તપાસો. જો પાસવર્ડ નાખી દીધો હોય, તો તરત બદલો.",
    },
    "invoice_fraud": {
        "en": "Don't change any payment details based on an email. Call the supplier on a number you already have, not one in this email, and confirm before paying anything.",
        "hi": "ईमेल के आधार पर भुगतान की जानकारी न बदलें। सप्लायर को पहले से मौजूद नंबर पर कॉल करें, इस ईमेल वाले पर नहीं, और भुगतान से पहले पुष्टि करें।",
        "gu": "ઈમેલના આધારે ચુકવણીની માહિતી બદલશો નહીં. સપ્લાયરને પહેલાંથી હોય તે નંબર પર ફોન કરો, આ ઈમેલમાંના પર નહીં, અને ચુકવણી પહેલાં પુષ્ટિ કરો.",
    },
    "malware": {
        "en": "Don't open the attachment. Delete the email. If you already opened it, disconnect from the internet and run a security scan, then change your passwords from another device.",
        "hi": "अटैचमेंट न खोलें। ईमेल डिलीट करें। अगर खोल लिया है, तो इंटरनेट बंद करें, सुरक्षा स्कैन चलाएं, और दूसरे डिवाइस से पासवर्ड बदलें।",
        "gu": "અટેચમેન્ટ ખોલશો નહીં. ઈમેલ ડિલીટ કરો. જો ખોલી દીધું હોય, તો ઇન્ટરનેટ બંધ કરો, સુરક્ષા સ્કેન ચલાવો, અને બીજા ડિવાઇસથી પાસવર્ડ બદલો.",
    },
    "other": {
        "en": "Don't reply, click or pay. Contact the person or company through a number or website you find yourself, not one in the message.",
        "hi": "जवाब न दें, क्लिक न करें, भुगतान न करें। व्यक्ति या कंपनी से खुद ढूंढे गए नंबर या वेबसाइट से संपर्क करें, संदेश वाले से नहीं।",
        "gu": "જવાબ આપશો નહીં, ક્લિક કરશો નહીં, ચુકવણી કરશો નહીં. વ્યક્તિ કે કંપનીનો સંપર્ક જાતે શોધેલા નંબર કે વેબસાઇટ દ્વારા કરો, સંદેશમાં આપેલાથી નહીં.",
    },
}

# "I clicked or paid" - the first hour matters most, so this is a checklist.
# Steps that work anywhere, with the person's country contacts slotted in.
_PAID_INTRO = {
    "en": "Act now. The first hour matters most.",
    "hi": "अभी कदम उठाएं। पहला एक घंटा सबसे ज़रूरी है।",
    "gu": "હમણાં જ પગલાં લો. પહેલો એક કલાક સૌથી મહત્વનો છે.",
}
_PAID_BANK = {
    "en": "Call your bank's fraud line on the number on your card or in its app. Ask them to stop or recall the payment and block your card.",
    "hi": "कार्ड या बैंक ऐप पर दिए नंबर से बैंक को कॉल करें। भुगतान रोकने और कार्ड ब्लॉक करने को कहें।",
    "gu": "કાર્ડ કે બેંક એપ પરના નંબરથી બેંકને ફોન કરો. ચુકવણી રોકવા અને કાર્ડ બ્લોક કરવા કહો.",
}
_PAID_REST = {
    "en": (
        "Gift cards or crypto: contact the card company or exchange right away with the card numbers or transaction ID.",
        "Shared an OTP or password? Change that password now and log out of other devices.",
        "Installed an app they asked for? Uninstall it and turn off the internet.",
        "Stop replying. Anyone offering to \"recover\" your money for a fee is another scam.",
        "Keep screenshots of the chat and the payment.",
    ),
    "hi": (
        "गिफ्ट कार्ड या क्रिप्टो: कार्ड नंबर या ट्रांज़ैक्शन ID के साथ तुरंत कार्ड कंपनी या एक्सचेंज से संपर्क करें।",
        "OTP या पासवर्ड बता दिया? तुरंत पासवर्ड बदलें और बाकी डिवाइस से लॉग आउट करें।",
        "उनके कहने पर कोई ऐप इंस्टॉल किया? उसे हटाएं और इंटरनेट बंद करें।",
        "जवाब देना बंद करें। फीस लेकर पैसे \"वापस दिलाने\" वाला भी ठग है।",
        "चैट और भुगतान के स्क्रीनशॉट संभालकर रखें।",
    ),
    "gu": (
        "ગિફ્ટ કાર્ડ કે ક્રિપ્ટો: કાર્ડ નંબર કે ટ્રાન્ઝેક્શન ID સાથે તરત કાર્ડ કંપની કે એક્સચેન્જનો સંપર્ક કરો.",
        "OTP કે પાસવર્ડ આપી દીધો? તરત પાસવર્ડ બદલો અને બીજા ડિવાઇસમાંથી લૉગ આઉટ કરો.",
        "તેમના કહેવાથી કોઈ એપ ઇન્સ્ટોલ કરી? તેને દૂર કરો અને ઇન્ટરનેટ બંધ કરો.",
        "જવાબ આપવાનું બંધ કરો. ફી લઈને પૈસા \"પાછા અપાવનાર\" પણ છેતરનાર છે.",
        "ચેટ અને ચુકવણીના સ્ક્રીનશૉટ સાચવી રાખો.",
    ),
}

_REPORT_HEADER = {"en": "Where to report", "hi": "शिकायत कहां करें", "gu": "ફરિયાદ ક્યાં કરવી"}
_REPORT_APP = {
    "en": "In the app: block and report the sender.",
    "hi": "ऐप में: भेजने वाले को ब्लॉक और रिपोर्ट करें।",
    "gu": "એપમાં: મોકલનારને બ્લૉક અને રિપોર્ટ કરો.",
}

# India's lines in Hindi and Gujarati; every other country's contacts are in English.
INDIA_LOCAL = {
    "hi": {
        "short": "शिकायत करें: 1930 पर कॉल करें या cybercrime.gov.in।",
        "report": ("1930 पर कॉल करें या cybercrime.gov.in पर शिकायत करें।",
                   "ठगी वाले कॉल, SMS और WhatsApp की शिकायत संचार साथी (चक्षु) पर करें: sancharsaathi.gov.in।"),
        "urgent": ("तुरंत 1930 पर कॉल करें, फिर cybercrime.gov.in पर शिकायत दर्ज करें।",),
    },
    "gu": {
        "short": "ફરિયાદ કરો: 1930 પર ફોન કરો અથવા cybercrime.gov.in.",
        "report": ("1930 પર ફોન કરો અથવા cybercrime.gov.in પર ફરિયાદ કરો.",
                   "છેતરપિંડીના કૉલ, SMS અને WhatsAppની ફરિયાદ સંચાર સાથી (ચક્ષુ) પર કરો: sancharsaathi.gov.in."),
        "urgent": ("તરત 1930 પર ફોન કરો, પછી cybercrime.gov.in પર ફરિયાદ નોંધાવો.",),
    },
}
GLOBAL_LOCAL = {
    "hi": {
        "short": "बैंक और अपने देश की पुलिस या साइबर क्राइम एजेंसी को शिकायत करें।",
        "report": ("अपने देश की पुलिस या साइबर क्राइम एजेंसी को शिकायत करें।",
                   "भारत में हैं? /country IN लिखें।"),
        "urgent": ("भारत में हैं तो तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर शिकायत करें। दूसरे देश में: पुलिस में शिकायत करें और रेफरेंस नंबर संभालकर रखें।",),
    },
    "gu": {
        "short": "બેંક અને તમારા દેશની પોલીસ કે સાયબર ક્રાઇમ એજન્સીને ફરિયાદ કરો.",
        "report": ("તમારા દેશની પોલીસ કે સાયબર ક્રાઇમ એજન્સીને ફરિયાદ કરો.",
                   "ભારતમાં છો? /country IN લખો."),
        "urgent": ("ભારતમાં હો તો તરત 1930 પર ફોન કરો અને cybercrime.gov.in પર ફરિયાદ કરો. બીજા દેશમાં: પોલીસમાં ફરિયાદ કરો અને રેફરન્સ નંબર સાચવી રાખો.",),
    },
}


def country_lines(country_code: str, lang: str, kind: str) -> tuple[str, ...] | str:
    """kind: 'short', 'report' or 'urgent'. Falls back to worldwide advice."""
    from .countries import GLOBAL_REPORT, GLOBAL_REPORT_SHORT, GLOBAL_URGENT, lookup

    country = lookup(country_code)
    if lang in ("hi", "gu"):
        if country and country.code == "IN":
            return INDIA_LOCAL[lang][kind]
        if country is None:
            return GLOBAL_LOCAL[lang][kind]
    if country is None:
        return {"short": GLOBAL_REPORT_SHORT, "report": GLOBAL_REPORT, "urgent": GLOBAL_URGENT}[kind]
    return {"short": country.report_short, "report": country.report, "urgent": country.urgent}[kind]


def _paid_text(lang: str, country_code: str) -> str:
    steps = [_PAID_BANK[lang], *country_lines(country_code, lang, "urgent"), *_PAID_REST[lang]]
    numbered = "\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1))
    return f"{_PAID_INTRO[lang]}\n\n{numbered}"


def _report_text(lang: str, country_code: str) -> str:
    from .countries import lookup

    country = lookup(country_code)
    header = _REPORT_HEADER[lang] + (f" ({country.name})" if country and lang == "en" else "")
    lines = [*country_lines(country_code, lang, "report"), _REPORT_APP[lang]]
    return header + ":\n" + "\n".join(f"• {line}" for line in lines)


_EXPIRED = {
    "en": "Send me the message again and I'll check it, then I can tell you what to do.",
    "hi": "संदेश फिर से भेजें, मैं जांच कर बताऊंगा कि क्या करना है।",
    "gu": "સંદેશ ફરી મોકલો, હું તપાસીને જણાવીશ કે શું કરવું.",
}


def follow_up_text(action: str, session: Session | None, language: str = "en", country_code: str = "") -> str:
    lang = (session.language if session else language)
    lang = lang if lang in ("en", "hi", "gu") else "en"
    if action == PAID:  # urgent: answer even if we no longer remember the check
        return _paid_text(lang, country_code)
    if action == REPORT:
        return _report_text(lang, country_code)
    if action == WHAT:
        if session is None:
            return _EXPIRED[lang]
        advice = (_WHAT.get(session.scam_type) or _WHAT["other"])[lang]
        if "{regulator}" in advice:
            from .countries import GLOBAL_REGULATOR, lookup

            country = lookup(country_code)
            advice = advice.format(regulator=country.regulator if country else GLOBAL_REGULATOR)
        return advice
    return _EXPIRED[lang]
