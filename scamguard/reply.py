"""Turn a CheckResult into a short reply in the person's language.

Design rules:
* Short. A worried 70-year-old should get the point in five seconds.
* Verdict first, then up to three reasons, then ONE clear action.
* The word "safe" is never used as a verdict. Nothing found is only
  "no red flags found", always followed by a verify-first line.

The Hindi and Gujarati text below was written without a native-speaker
review. Get one before real families use it (Phase 3 in the plan).
"""

from __future__ import annotations

from .models import CheckResult, Strength, Verdict

MAX_FLAGS = 3
AI_FLAG_CONFIDENCE = 0.5

_DEVANAGARI = (0x0900, 0x097F)
_GUJARATI = (0x0A80, 0x0AFF)


def detect_language(text: str) -> str:
    """Pick the reply language from the script used. Latin script -> English.

    Known gap: Hindi or Gujarati typed in English letters ("Hinglish") gets an
    English reply. The AI layer can report the language later.
    """
    hindi = sum(_DEVANAGARI[0] <= ord(c) <= _DEVANAGARI[1] for c in text)
    gujarati = sum(_GUJARATI[0] <= ord(c) <= _GUJARATI[1] for c in text)
    if max(hindi, gujarati) < 3:
        return "en"
    return "hi" if hindi >= gujarati else "gu"


_HEADLINE = {
    Verdict.LIKELY_SCAM: {
        "en": "🚨 Likely a scam.",
        "hi": "🚨 यह संभवतः धोखाधड़ी (स्कैम) है।",
        "gu": "🚨 આ મોટે ભાગે છેતરપિંડી (સ્કેમ) છે.",
    },
    Verdict.SUSPICIOUS: {
        "en": "⚠️ Suspicious. Verify before you act.",
        "hi": "⚠️ यह संदिग्ध है। कुछ भी करने से पहले जांच लें।",
        "gu": "⚠️ આ શંકાસ્પદ છે. કંઈ પણ કરતા પહેલાં ચકાસો.",
    },
    Verdict.NO_RED_FLAGS: {
        "en": "No red flags found.",
        "hi": "कोई खतरे का संकेत नहीं मिला।",
        "gu": "કોઈ જોખમનો સંકેત મળ્યો નથી.",
    },
}

_ACTION = {
    Verdict.LIKELY_SCAM: {
        "en": "Don't click, don't pay, don't share codes. If it names your bank or a company, call them yourself on the number from their official website or your card.",
        "hi": "लिंक न खोलें, पैसे न भेजें, OTP या पिन किसी को न बताएं। बैंक या कंपनी का नाम हो तो उनकी आधिकारिक वेबसाइट या कार्ड पर लिखे नंबर पर खुद कॉल करें।",
        "gu": "લિંક ખોલશો નહીં, પૈસા મોકલશો નહીં, OTP કે પિન કોઈને આપશો નહીં. બેંક કે કંપનીનું નામ હોય તો તેમની સત્તાવાર વેબસાઇટ અથવા કાર્ડ પર લખેલા નંબર પર જાતે ફોન કરો.",
    },
    Verdict.SUSPICIOUS: {
        "en": "Don't use the links or numbers in the message. Contact the organization through its official website or app.",
        "hi": "संदेश में दिए लिंक या नंबर का उपयोग न करें। संस्था से उसकी आधिकारिक वेबसाइट या ऐप के ज़रिए संपर्क करें।",
        "gu": "સંદેશમાં આપેલી લિંક કે નંબરનો ઉપયોગ કરશો નહીં. સંસ્થાનો સંપર્ક તેની સત્તાવાર વેબસાઇટ કે એપ દ્વારા કરો.",
    },
    Verdict.NO_RED_FLAGS: {
        "en": "Scammers change tactics. If money or personal details are involved, call the organization using the number on its official website.",
        "hi": "ठग अपने तरीके बदलते रहते हैं। पैसे या निजी जानकारी की बात हो तो संस्था की आधिकारिक वेबसाइट पर दिए नंबर पर कॉल करके पुष्टि करें।",
        "gu": "છેતરનારા પોતાની રીતો બદલતા રહે છે. પૈસા કે અંગત માહિતીની વાત હોય તો સંસ્થાની સત્તાવાર વેબસાઇટ પરના નંબર પર ફોન કરીને ખાતરી કરો.",
    },
}

_WHY = {"en": "Why:", "hi": "कारण:", "gu": "કારણ:"}


_PARTIAL = {
    "en": "Note: I couldn't complete every check just now, so verify first.",
    "hi": "ध्यान दें: अभी पूरी जांच नहीं हो सकी, इसलिए पहले पुष्टि ज़रूर करें।",
    "gu": "નોંધ: હમણાં સંપૂર્ણ તપાસ થઈ શકી નથી, તેથી પહેલાં ખાતરી જરૂર કરો.",
}

# code -> plain words. Keep each under about 12 words.
_FLAGS: dict[str, dict[str, str]] = {
    "sender_lookalike_domain": {
        "en": "The sender's address is spelled to look like a real company's.",
        "hi": "भेजने वाले का पता असली कंपनी जैसा दिखने के लिए लिखा गया है।",
        "gu": "મોકલનારનું સરનામું સાચી કંપની જેવું દેખાય તે રીતે લખ્યું છે.",
    },
    "reply_to_lookalike_domain": {
        "en": "Replies go to an address spelled to look like a real company's.",
        "hi": "जवाब असली कंपनी जैसे दिखने वाले पते पर जाएगा।",
        "gu": "જવાબ સાચી કંપની જેવા દેખાતા સરનામે જશે.",
    },
    "lookalike_domain": {
        "en": "A web address is spelled to look like a real company's.",
        "hi": "वेब पता असली कंपनी जैसा दिखने के लिए लिखा गया है।",
        "gu": "વેબ સરનામું સાચી કંપની જેવું દેખાય તે રીતે લખ્યું છે.",
    },
    "sender_domain_uses_brand": {
        "en": "The sender uses a company's name in an address it doesn't own.",
        "hi": "भेजने वाला किसी कंपनी का नाम ऐसे पते में इस्तेमाल करता है जो उसका नहीं है।",
        "gu": "મોકલનાર કંપનીનું નામ એવા સરનામામાં વાપરે છે જે તેનું નથી.",
    },
    "sender_impersonates_brand": {
        "en": "Uses a company's name but sends from a free email account.",
        "hi": "कंपनी का नाम, पर मुफ़्त ईमेल पते से भेजा गया।",
        "gu": "કંપનીનું નામ, પણ મફત ઈમેલ સરનામેથી મોકલ્યું.",
    },
    "sender_name_mismatch": {
        "en": "The sender's name doesn't match the address it came from.",
        "hi": "भेजने वाले का नाम उसके ईमेल पते से मेल नहीं खाता।",
        "gu": "મોકલનારનું નામ તેના ઈમેલ સરનામા સાથે મેળ ખાતું નથી.",
    },
    "link_text_mismatch": {
        "en": "A link shows one website but really goes to another.",
        "hi": "लिंक एक वेबसाइट दिखाता है पर असल में दूसरी पर जाता है।",
        "gu": "લિંક એક વેબસાઇટ બતાવે છે પણ ખરેખર બીજી પર જાય છે.",
    },
    "sender_failed_authentication": {
        "en": "Your mail server couldn't confirm who really sent it.",
        "hi": "आपका मेल सर्वर पुष्टि नहीं कर सका कि इसे असल में किसने भेजा।",
        "gu": "તમારું મેલ સર્વર પુષ્ટિ કરી શક્યું નહીં કે ખરેખર કોણે મોકલ્યું.",
    },
    "reply_to_mismatch": {
        "en": "Replies would go to a different address than the sender's.",
        "hi": "जवाब भेजने वाले से अलग पते पर जाएगा।",
        "gu": "જવાબ મોકલનારથી અલગ સરનામે જશે.",
    },
    "bank_details_change": {
        "en": "Asks you to pay a new or changed bank account.",
        "hi": "नए या बदले हुए बैंक खाते में भुगतान करने को कहता है।",
        "gu": "નવા કે બદલાયેલા બેંક ખાતામાં ચુકવણી કરવા કહે છે.",
    },
    "dangerous_attachment": {
        "en": "Has an attachment that runs a program when opened.",
        "hi": "इसमें ऐसा अटैचमेंट है जो खोलते ही प्रोग्राम चलाता है।",
        "gu": "તેમાં એવું અટેચમેન્ટ છે જે ખોલતાં જ પ્રોગ્રામ ચલાવે છે.",
    },
    "browser_attachment": {
        "en": "Has a web-page attachment, a common way to hide a fake login.",
        "hi": "वेब-पेज अटैचमेंट है, नकली लॉगिन छिपाने का आम तरीका।",
        "gu": "વેબ-પેજ અટેચમેન્ટ છે, નકલી લૉગિન છુપાવવાની સામાન્ય રીત.",
    },
    "qr_login_lure": {
        "en": "Asks you to scan a QR code to sign in or verify.",
        "hi": "साइन इन या वेरिफाई करने के लिए QR कोड स्कैन करने को कहता है।",
        "gu": "સાઇન ઇન કે વેરિફાય કરવા QR કોડ સ્કેન કરવા કહે છે.",
    },
    "qr_in_email": {
        "en": "Contains a QR code, which email filters can't check.",
        "hi": "इसमें QR कोड है, जिसे ईमेल फ़िल्टर जांच नहीं सकते।",
        "gu": "તેમાં QR કોડ છે, જેને ઈમેલ ફિલ્ટર તપાસી શકતા નથી.",
    },
    "asks_for_secret": {
        "en": "Asks for an OTP, PIN or password. Real banks never do.",
        "hi": "OTP, पिन या पासवर्ड मांगा गया है। असली बैंक कभी नहीं मांगते।",
        "gu": "OTP, પિન કે પાસવર્ડ માંગે છે. સાચી બેંક ક્યારેય માંગતી નથી.",
    },
    "gift_card_payment": {
        "en": "Asks for payment by gift card.",
        "hi": "गिफ्ट कार्ड से भुगतान मांगा गया है।",
        "gu": "ગિફ્ટ કાર્ડથી ચુકવણી માંગે છે.",
    },
    "crypto_payment": {
        "en": "Asks for payment in crypto.",
        "hi": "क्रिप्टो में भुगतान मांगा गया है।",
        "gu": "ક્રિપ્ટોમાં ચુકવણી માંગે છે.",
    },
    "remote_access_app": {
        "en": "Asks you to install a screen-sharing app.",
        "hi": "स्क्रीन शेयर करने वाला ऐप इंस्टॉल करने को कहा गया है।",
        "gu": "સ્ક્રીન શેર કરતી એપ ઇન્સ્ટોલ કરવાનું કહે છે.",
    },
    "digital_arrest": {
        "en": "\"Digital arrest\" does not exist. Police never arrest by video call.",
        "hi": "\"डिजिटल अरेस्ट\" जैसा कुछ नहीं होता। पुलिस वीडियो कॉल पर गिरफ्तार नहीं करती।",
        "gu": "\"ડિજિટલ અરેસ્ટ\" જેવું કંઈ હોતું નથી. પોલીસ વીડિયો કૉલ પર ધરપકડ કરતી નથી.",
    },
    "upi_pin_to_receive": {
        "en": "Asks for your UPI PIN or an approval to RECEIVE money. A PIN only sends money.",
        "hi": "पैसे पाने के लिए UPI पिन या रिक्वेस्ट मंज़ूर करने को कहा गया है। पिन से पैसे सिर्फ़ जाते हैं।",
        "gu": "પૈસા મેળવવા UPI પિન કે રિક્વેસ્ટ મંજૂર કરવા કહે છે. પિનથી પૈસા ફક્ત જાય છે.",
    },
    "scan_qr_to_receive": {
        "en": "Says to scan a QR code to receive money. Scanning only sends money.",
        "hi": "पैसे पाने के लिए QR स्कैन करने को कहा गया है। स्कैन से पैसे सिर्फ़ जाते हैं।",
        "gu": "પૈસા મેળવવા QR સ્કેન કરવા કહે છે. સ્કેનથી પૈસા ફક્ત જાય છે.",
    },
    "pay_to_receive": {
        "en": "Asks you to pay a fee first to get a refund, prize or loan.",
        "hi": "रिफंड, इनाम या लोन पाने के लिए पहले फीस भरने को कहा गया है।",
        "gu": "રિફંડ, ઇનામ કે લોન મેળવવા પહેલાં ફી ભરવા કહે છે.",
    },
    "safe_account_transfer": {
        "en": "Asks you to move money to a \"safe\" or RBI account. No agency does this.",
        "hi": "पैसे \"सुरक्षित\" या RBI खाते में डालने को कहा गया है। कोई एजेंसी ऐसा नहीं करती।",
        "gu": "પૈસા \"સુરક્ષિત\" કે RBI ખાતામાં નાખવા કહે છે. કોઈ એજન્સી આવું કરતી નથી.",
    },
    "agency_impersonation": {
        "en": "Caller says they are from CBI, ED, TRAI, customs or a cyber cell.",
        "hi": "कॉल करने वाला खुद को CBI, ED, TRAI, कस्टम या साइबर सेल का बताता है।",
        "gu": "ફોન કરનાર પોતાને CBI, ED, TRAI, કસ્ટમ કે સાયબર સેલનો ગણાવે છે.",
    },
    "parcel_drugs_scam": {
        "en": "Says a parcel in your name has drugs. Real couriers never call about this.",
        "hi": "कहा गया है कि आपके नाम के पार्सल में ड्रग्स हैं। असली कूरियर ऐसा फोन नहीं करते।",
        "gu": "કહે છે કે તમારા નામના પાર્સલમાં ડ્રગ્સ છે. સાચી કુરિયર કંપની આવો ફોન કરતી નથી.",
    },
    "task_deposit_scam": {
        "en": "Asks you to deposit money to unlock tasks or withdraw earnings.",
        "hi": "टास्क अनलॉक करने या कमाई निकालने के लिए पैसे जमा करने को कहा गया है।",
        "gu": "ટાસ્ક અનલૉક કરવા કે કમાણી ઉપાડવા પૈસા જમા કરવા કહે છે.",
    },
    "extortion_threat": {
        "en": "Threatens to send your photos, video or contacts to others unless you pay.",
        "hi": "पैसे न देने पर आपकी फोटो, वीडियो या कॉन्टैक्ट दूसरों को भेजने की धमकी है।",
        "gu": "પૈસા ન આપો તો તમારા ફોટા, વીડિયો કે કૉન્ટેક્ટ બીજાને મોકલવાની ધમકી છે.",
    },
    "fake_customer_care": {
        "en": "Gives an ordinary mobile number as \"customer care\".",
        "hi": "\"कस्टमर केयर\" के नाम पर साधारण मोबाइल नंबर दिया गया है।",
        "gu": "\"કસ્ટમર કેર\" તરીકે સાદો મોબાઇલ નંબર આપ્યો છે.",
    },
    "wrong_transfer_return": {
        "en": "Says money came by mistake and asks you to send it back.",
        "hi": "कहा गया है कि पैसे गलती से आए हैं और वापस भेजने को कहा गया है।",
        "gu": "કહે છે કે પૈસા ભૂલથી આવ્યા છે અને પાછા મોકલવા કહે છે.",
    },
    "fake_upi_id": {
        "en": "Asks you to pay a UPI ID named like a bank, refund desk or agency.",
        "hi": "बैंक, रिफंड डेस्क या एजेंसी जैसे नाम वाली UPI ID में पैसे भेजने को कहा गया है।",
        "gu": "બેંક, રિફંડ ડેસ્ક કે એજન્સી જેવા નામવાળી UPI ID માં પૈસા મોકલવા કહે છે.",
    },
    "known_unsafe_link": {
        "en": "The link is on a list of suspected unsafe sites (Google Safe Browsing).",
        "hi": "लिंक संदिग्ध असुरक्षित साइटों की सूची में है (Google Safe Browsing)।",
        "gu": "લિંક શંકાસ્પદ અસુરક્ષિત સાઇટોની યાદીમાં છે (Google Safe Browsing).",
    },
    "brand_lookalike_link": {
        "en": "The link imitates a known brand but is not its real website.",
        "hi": "लिंक किसी जानी-मानी कंपनी की नकल करता है, असली वेबसाइट नहीं है।",
        "gu": "લિંક જાણીતી કંપનીની નકલ કરે છે, સાચી વેબસાઇટ નથી.",
    },
    "secrecy": {
        "en": "Tells you to keep it secret.",
        "hi": "इसे गुप्त रखने को कहा गया है।",
        "gu": "આ વાત ગુપ્ત રાખવાનું કહે છે.",
    },
    "threat_account": {
        "en": "Threatens to block or cut off an account or service.",
        "hi": "खाता या सेवा बंद करने की धमकी है।",
        "gu": "ખાતું કે સેવા બંધ કરવાની ધમકી છે.",
    },
    "threat_legal": {
        "en": "Threatens arrest or legal action.",
        "hi": "गिरफ्तारी या कानूनी कार्रवाई की धमकी है।",
        "gu": "ધરપકડ કે કાનૂની કાર્યવાહીની ધમકી છે.",
    },
    "prize_lottery": {
        "en": "Promises a prize you didn't enter for.",
        "hi": "ऐसे इनाम का वादा है जिसमें आपने भाग नहीं लिया।",
        "gu": "એવા ઇનામનું વચન છે જેમાં તમે ભાગ લીધો નથી.",
    },
    "investment_returns": {
        "en": "Promises guaranteed or very high returns.",
        "hi": "पक्के या बहुत ऊंचे मुनाफे का वादा है।",
        "gu": "ખાતરીપૂર્વક કે ખૂબ ઊંચા નફાનું વચન છે.",
    },
    "job_task": {
        "en": "Offers easy money for simple online tasks.",
        "hi": "आसान ऑनलाइन काम के बदले पैसे का लालच है।",
        "gu": "સહેલા ઓનલાઇન કામ માટે પૈસાની લાલચ છે.",
    },
    "parcel_fee": {
        "en": "Claims a parcel problem to get a click or a fee.",
        "hi": "पार्सल की समस्या बताकर क्लिक या शुल्क मांगा गया है।",
        "gu": "પાર્સલની સમસ્યા બતાવી ક્લિક કે ફી માંગે છે.",
    },
    "advance_fee": {
        "en": "Asks you to pay a fee first to receive something.",
        "hi": "कुछ पाने के लिए पहले शुल्क भरने को कहा गया है।",
        "gu": "કંઈક મેળવવા પહેલાં ફી ભરવાનું કહે છે.",
    },
    "family_emergency": {
        "en": "Claims to be family on a new number, asking for money.",
        "hi": "नए नंबर से परिवार का सदस्य बनकर पैसे मांगे गए हैं।",
        "gu": "નવા નંબર પરથી પરિવારના સભ્ય બનીને પૈસા માંગે છે.",
    },
    "family_impersonation": {
        "en": "Says it is family on a new number and asks for money or urgent help.",
        "hi": "परिवार का सदस्य बनकर नए नंबर से पैसे या तुरंत मदद मांगी गई है।",
        "gu": "પરિવારના સભ્ય બનીને નવા નંબરથી પૈસા કે તાત્કાલિક મદદ માંગે છે.",
    },
    "ai_generated_image": {
        "en": "The picture may be AI-generated.",
        "hi": "यह तस्वीर AI से बनी हो सकती है।",
        "gu": "આ તસવીર AI દ્વારા બનાવેલી હોઈ શકે છે.",
    },
    "install_app": {
        "en": "Asks you to install an app from a link.",
        "hi": "लिंक से ऐप इंस्टॉल करने को कहा गया है।",
        "gu": "લિંક પરથી એપ ઇન્સ્ટોલ કરવાનું કહે છે.",
    },
    "refund_link": {
        "en": "Offers money through a link.",
        "hi": "लिंक के ज़रिए पैसे देने का वादा है।",
        "gu": "લિંક દ્વારા પૈસા આપવાનું વચન છે.",
    },
    "call_unknown_number": {
        "en": "Tells you to call an ordinary mobile number.",
        "hi": "एक साधारण मोबाइल नंबर पर कॉल करने को कहा गया है।",
        "gu": "સાદા મોબાઇલ નંબર પર ફોન કરવાનું કહે છે.",
    },
    "very_new_website": {
        "en": "The website was created only days ago.",
        "hi": "वेबसाइट कुछ ही दिन पहले बनी है।",
        "gu": "વેબસાઇટ થોડા દિવસ પહેલાં જ બની છે.",
    },
    "ip_link": {
        "en": "The link uses numbers instead of a website name.",
        "hi": "लिंक में वेबसाइट के नाम की जगह सिर्फ़ अंक हैं।",
        "gu": "લિંકમાં વેબસાઇટના નામને બદલે માત્ર આંકડા છે.",
    },
    "disguised_link": {
        "en": "The link uses look-alike letters.",
        "hi": "लिंक में मिलते-जुलते अक्षरों का इस्तेमाल है।",
        "gu": "લિંકમાં મળતા આવતા અક્ષરો વપરાયા છે.",
    },
    "risky_link_ending": {
        "en": "The link's ending is common on scam sites.",
        "hi": "लिंक का अंत वैसा है जैसा अक्सर ठगी वाली साइटों में होता है।",
        "gu": "લિંકનો અંત એવો છે જે છેતરપિંડીની સાઇટોમાં સામાન્ય છે.",
    },
    "shortened_link": {
        "en": "A shortened link hides where it really goes.",
        "hi": "छोटा किया गया लिंक असली पता छिपाता है।",
        "gu": "ટૂંકી લિંક સાચું સરનામું છુપાવે છે.",
    },
    "forward_chain": {
        "en": "Asks you to forward it to many people before you get anything.",
        "hi": "कुछ मिलने से पहले इसे कई लोगों को फॉरवर्ड करने को कहा गया है।",
        "gu": "કંઈ મળે તે પહેલાં ઘણા લોકોને ફોરવર્ડ કરવા કહે છે.",
    },
    "urgency": {
        "en": "Pushes you to act right now.",
        "hi": "तुरंत कुछ करने का दबाव है।",
        "gu": "તરત કંઈક કરવાનું દબાણ છે.",
    },
    "qr_receive_money_trick": {
        "en": "The QR code SENDS money from you. Scanning never receives money.",
        "hi": "यह QR कोड आपसे पैसे भेजता है। स्कैन करने से पैसे कभी नहीं आते।",
        "gu": "આ QR કોડ તમારા પૈસા મોકલે છે. સ્કેન કરવાથી પૈસા ક્યારેય આવતા નથી.",
    },
    "upi_payment_qr": {
        "en": "The QR code is a request to pay money.",
        "hi": "यह QR कोड पैसे भुगतान करने का अनुरोध है।",
        "gu": "આ QR કોડ પૈસા ચૂકવવાની વિનંતી છે.",
    },
    "ai_flag": {
        "en": "The wording matches known scam tactics.",
        "hi": "शब्दों का तरीका जाने-पहचाने ठगी के तरीकों से मेल खाता है।",
        "gu": "શબ્દોની રીત જાણીતી છેતરપિંડીની રીતો સાથે મળતી આવે છે.",
    },
}

_SERVICE_TEXT = {
    "welcome": {
        "en": "Hi, I'm Family Guard. Forward me any message, link, screenshot or QR code you're unsure about and I'll check it for signs of a scam. I'll also show you where short links really go.\n\nYou can also write in Hindi (हिंदी) or Gujarati (ગુજરાતી).\n\nI can miss things, so when money is involved always verify with the organization directly.\n\nTell me your country so I can give the right reporting contacts, e.g. /country GB. /privacy explains what I keep.",
        "hi": "नमस्ते, मैं फ़ैमिली गार्ड हूं। जिस संदेश, लिंक, स्क्रीनशॉट या QR कोड पर शक हो, मुझे भेजें। मैं ठगी के संकेत जांचूंगा।\n\nमुझसे चूक हो सकती है, इसलिए पैसों के मामले में संस्था से सीधे पुष्टि ज़रूर करें।",
        "gu": "નમસ્તે, હું ફેમિલી ગાર્ડ છું. જે સંદેશ, લિંક, સ્ક્રીનશૉટ કે QR કોડ પર શંકા હોય તે મને મોકલો. હું છેતરપિંડીના સંકેતો તપાસીશ.\n\nમારાથી ભૂલ થઈ શકે છે, તેથી પૈસાની બાબતમાં સંસ્થા સાથે સીધી ખાતરી જરૂર કરો.",
    },
    "unsupported": {
        "en": "I can't check this kind of file yet. Send the message as text or a screenshot, or type what the caller said.",
        "hi": "मैं अभी इस तरह की फ़ाइल नहीं जांच सकता। संदेश टेक्स्ट या स्क्रीनशॉट के रूप में भेजें, या कॉल करने वाले ने जो कहा वह लिखें।",
        "gu": "હું હજી આ પ્રકારની ફાઇલ તપાસી શકતો નથી. સંદેશ ટેક્સ્ટ કે સ્ક્રીનશૉટ તરીકે મોકલો, અથવા ફોન કરનારે જે કહ્યું તે લખો.",
    },
    "image_needs_text": {
        "en": "I found no QR code in this image, and reading screenshots isn't switched on here. Please copy the message text and send it to me.",
        "hi": "इस तस्वीर में कोई QR कोड नहीं मिला, और यहां स्क्रीनशॉट पढ़ना चालू नहीं है। कृपया संदेश का टेक्स्ट कॉपी करके भेजें।",
        "gu": "આ ફોટામાં કોઈ QR કોડ મળ્યો નથી, અને અહીં સ્ક્રીનશૉટ વાંચવાનું ચાલુ નથી. કૃપા કરીને સંદેશનો ટેક્સ્ટ કૉપિ કરીને મોકલો.",
    },
    "image_unreadable": {
        "en": "I couldn't read this image. Try a clearer screenshot, or copy the message text and send it to me.",
        "hi": "मैं यह तस्वीर नहीं पढ़ सका। साफ़ स्क्रीनशॉट भेजें, या संदेश का टेक्स्ट कॉपी करके भेजें।",
        "gu": "હું આ ફોટો વાંચી શક્યો નહીં. વધુ સ્પષ્ટ સ્ક્રીનશૉટ મોકલો, અથવા સંદેશનો ટેક્સ્ટ કૉપિ કરીને મોકલો.",
    },
    "country_set": {
        "en": "Got it: {name}. Reporting advice will now be for {name}.",
        "hi": "ठीक है: {name}। अब शिकायत की जानकारी {name} के हिसाब से होगी।",
        "gu": "બરાબર: {name}. હવે ફરિયાદની માહિતી {name} પ્રમાણે હશે.",
    },
    "country_unknown": {
        "en": "Saved: {name}. I don't have that country's reporting contacts yet, so I'll give advice that works anywhere. Checking messages works the same in every country.",
        "hi": "सेव किया: {name}। इस देश के शिकायत संपर्क अभी मेरे पास नहीं हैं, इसलिए मैं हर जगह काम आने वाली सलाह दूंगा।",
        "gu": "સાચવ્યું: {name}. આ દેશના ફરિયાદ સંપર્ક હજી મારી પાસે નથી, તેથી હું દરેક જગ્યાએ કામ આવે તેવી સલાહ આપીશ.",
    },
    "country_help": {
        "en": "Send /country and your country's 2-letter code, e.g. /country GB, /country US, /country IN. I have exact reporting contacts for: {list}. Anywhere else gets advice that works worldwide.",
        "hi": "/country और अपने देश का 2 अक्षर का कोड भेजें, जैसे /country IN। इन देशों के सटीक संपर्क हैं: {list}।",
        "gu": "/country અને તમારા દેશનો 2 અક્ષરનો કોડ મોકલો, જેમ કે /country IN. આ દેશોના ચોક્કસ સંપર્ક છે: {list}.",
    },
    "deleted": {
        "en": "Done. I never store your messages, and I've now forgotten your last check and your country too.",
        "hi": "हो गया। मैं आपके संदेश कभी सेव नहीं करता, और अब आपकी पिछली जांच भी भूल गया हूं।",
        "gu": "થઈ ગયું. હું તમારા સંદેશ ક્યારેય સાચવતો નથી, અને હવે તમારી છેલ્લી તપાસ પણ ભૂલી ગયો છું.",
    },
    "privacy": {
        "en": "What I keep: nothing you send is stored. For one hour I remember only the kind of scam I found, so the buttons can help you. If you set /country, I remember that code. Logs record the verdict, never your message or number. Short links are checked by asking the shortener where they go; I never open the scam site. Type /delete to forget your last check now.",
        "hi": "मैं क्या रखता हूं: आपका भेजा कुछ भी सेव नहीं होता। सिर्फ़ एक घंटे तक याद रहता है कि किस तरह की ठगी मिली, ताकि बटन मदद कर सकें। लॉग में सिर्फ़ नतीजा होता है, आपका संदेश या नंबर नहीं। /delete लिखकर पिछली जांच अभी भुलवा सकते हैं।",
        "gu": "હું શું રાખું છું: તમે મોકલેલું કંઈ સાચવાતું નથી. ફક્ત એક કલાક સુધી યાદ રહે છે કે કયા પ્રકારની છેતરપિંડી મળી, જેથી બટન મદદ કરી શકે. લૉગમાં ફક્ત પરિણામ હોય છે, તમારો સંદેશ કે નંબર નહીં. /delete લખીને છેલ્લી તપાસ હમણાં ભૂલાવી શકો છો.",
    },
    "empty": {
        "en": "Send me the message you want checked.",
        "hi": "जो संदेश जांचना है, वह मुझे भेजें।",
        "gu": "જે સંદેશ તપાસવો હોય તે મને મોકલો.",
    },
    "rate_limited": {
        "en": "You've sent a lot of checks in a short time. Please try again in a little while.",
        "hi": "आपने कम समय में बहुत से संदेश भेजे हैं। कृपया थोड़ी देर बाद फिर कोशिश करें।",
        "gu": "તમે ટૂંકા સમયમાં ઘણા સંદેશ મોકલ્યા છે. કૃપા કરીને થોડી વાર પછી ફરી પ્રયાસ કરો.",
    },
}


def service_text(key: str, language: str = "en") -> str:
    return _SERVICE_TEXT[key].get(language, _SERVICE_TEXT[key]["en"])


_REVEAL = {
    "lookalike": {
        "en": "👀 {fake} is made to look like {real}",
        "hi": "👀 {fake} को {real} जैसा दिखाया गया है",
        "gu": "👀 {fake} ને {real} જેવું દેખાડ્યું છે",
    },
    "unmasked": {
        "en": "🔗 The short link {short} really goes to: {dest}",
        "hi": "🔗 छोटा लिंक {short} असल में यहां जाता है: {dest}",
        "gu": "🔗 ટૂંકી લિંક {short} ખરેખર અહીં જાય છે: {dest}",
    },
    "qr_link": {
        "en": "🔳 The QR code opens: {dest}",
        "hi": "🔳 QR कोड यह खोलता है: {dest}",
        "gu": "🔳 QR કોડ આ ખોલે છે: {dest}",
    },
    "qr_upi": {
        "en": "🔳 The QR code is a UPI payment to: {dest}",
        "hi": "🔳 QR कोड इस UPI पते पर भुगतान है: {dest}",
        "gu": "🔳 QR કોડ આ UPI સરનામે ચુકવણી છે: {dest}",
    },
}

# Said whenever the AI suspects a picture or video frame is synthetic, at any
# strength. It never says the opposite: no picture is ever called real.
_AI_IMAGE_NOTE = {
    "en": "🖼️ This picture may be AI-generated. Photos and videos of people can be faked. If it shows someone you know asking for help or money, call them on a number you already have.",
    "hi": "🖼️ यह तस्वीर AI से बनी हो सकती है। लोगों की फोटो और वीडियो नकली बनाए जा सकते हैं। अगर इसमें कोई जानकार मदद या पैसे मांग रहा है, तो उसके पुराने, आपके पास पहले से मौजूद नंबर पर कॉल करें।",
    "gu": "🖼️ આ તસવીર AI દ્વારા બનાવેલી હોઈ શકે છે. લોકોના ફોટા અને વીડિયો નકલી બનાવી શકાય છે. જો તેમાં કોઈ જાણીતું મદદ કે પૈસા માંગતું હોય, તો તમારી પાસે પહેલેથી હોય તે નંબર પર ફોન કરો.",
}

_MEDIA_NOTES = {
    "video too long": {
        "en": "The video is longer than 3 minutes, so I could not check it. Send a shorter clip, or type what it says.",
        "hi": "वीडियो 3 मिनट से लंबा है, इसलिए मैं उसे जांच नहीं सका। छोटा क्लिप भेजें, या जो कहा गया है वह लिखकर भेजें।",
        "gu": "વીડિયો 3 મિનિટથી લાંબો છે, તેથી હું તપાસી શક્યો નથી. ટૂંકી ક્લિપ મોકલો, અથવા જે કહ્યું છે તે લખીને મોકલો.",
    },
    "video too large": {
        "en": "The video file is bigger than 16 MB, so I could not check it. Send a shorter clip, or type what it says.",
        "hi": "वीडियो फ़ाइल 16 MB से बड़ी है, इसलिए मैं उसे जांच नहीं सका। छोटा क्लिप भेजें, या जो कहा गया है वह लिखकर भेजें।",
        "gu": "વીડિયો ફાઇલ 16 MB થી મોટી છે, તેથી હું તપાસી શક્યો નથી. ટૂંકી ક્લિપ મોકલો, અથવા જે કહ્યું છે તે લખીને મોકલો.",
    },
    "couldn't read video": {
        "en": "I could not read this video, so it was not fully checked.",
        "hi": "मैं यह वीडियो पढ़ नहीं सका, इसलिए इसकी पूरी जांच नहीं हुई।",
        "gu": "હું આ વીડિયો વાંચી શક્યો નથી, તેથી તેની પૂરી તપાસ થઈ નથી.",
    },
    "couldn't read PDF": {
        "en": "I could not read this PDF, so it was not fully checked.",
        "hi": "मैं यह PDF पढ़ नहीं सका, इसलिए इसकी पूरी जांच नहीं हुई।",
        "gu": "હું આ PDF વાંચી શક્યો નથી, તેથી તેની પૂરી તપાસ થઈ નથી.",
    },
    "audio too large": {
        "en": "The audio file is bigger than 16 MB, so I could not check it.",
        "hi": "ऑडियो फ़ाइल 16 MB से बड़ी है, इसलिए मैं उसे जांच नहीं सका।",
        "gu": "ઓડિયો ફાઇલ 16 MB થી મોટી છે, તેથી હું તપાસી શક્યો નથી.",
    },
    "couldn't transcribe": {
        "en": "I could not turn the voice into text, so what was said was not checked. If it asks for money or help, call the person on a number you already have.",
        "hi": "मैं आवाज़ को लिखित रूप में नहीं बदल सका, इसलिए जो कहा गया उसकी जांच नहीं हुई। अगर वह पैसे या मदद मांग रहा है, तो उस व्यक्ति के पुराने, आपके पास पहले से मौजूद नंबर पर कॉल करें।",
        "gu": "હું અવાજને લખાણમાં ફેરવી શક્યો નથી, તેથી જે કહ્યું તેની તપાસ થઈ નથી. જો તે પૈસા કે મદદ માંગે છે, તો તે વ્યક્તિને તમારી પાસે પહેલેથી હોય તે નંબર પર ફોન કરો.",
    },
}
_MEDIA_NOTE_GENERIC = {
    "en": "Part of this media could not be checked.",
    "hi": "इस मीडिया का एक हिस्सा जांचा नहीं जा सका।",
    "gu": "આ મીડિયાનો એક ભાગ તપાસી શકાયો નથી.",
}


def media_note_text(note: str, language: str = "en") -> str:
    """Plain words for CheckResult.media_note (several notes are joined with '; ')."""
    lang = language if language in ("en", "hi", "gu") else "en"
    lines = [
        _MEDIA_NOTES.get(n.strip(), _MEDIA_NOTE_GENERIC)[lang]
        for n in dict.fromkeys(note.split(";")) if n.strip()
    ]
    return "\n".join(lines)


# When two signals say the same thing, show only the clearer one. This only
# changes the wording shown; the verdict still counts every signal.
_SAME_AS = {
    "family_emergency": "family_impersonation",
    "scan_qr_to_receive": "qr_receive_money_trick",
}


def display_codes(codes: list[str]) -> list[str]:
    present = set(codes)
    return [c for c in dict.fromkeys(codes) if _SAME_AS.get(c) not in present]


_CHECKED_LABEL = {"en": "Checked", "hi": "जांचा गया", "gu": "તપાસ્યું"}
_CHECKED_NAMES = {
    "wording": {"en": "wording", "hi": "शब्द", "gu": "શબ્દો"},
    "screenshot": {"en": "screenshot", "hi": "स्क्रीनशॉट", "gu": "સ્ક્રીનશૉટ"},
    "qr": {"en": "QR code", "hi": "QR कोड", "gu": "QR કોડ"},
    "QR code": {"en": "QR codes", "hi": "QR कोड", "gu": "QR કોડ"},
    "PDF": {"en": "PDF", "hi": "PDF", "gu": "PDF"},
    "sender": {"en": "sender", "hi": "भेजने वाला", "gu": "મોકલનાર"},
    "links": {"en": "links", "hi": "लिंक", "gu": "લિંક"},
    "attachments": {"en": "attachments", "hi": "अटैचमेंट", "gu": "અટેચમેન્ટ"},
    "short links": {"en": "short links", "hi": "छोटे लिंक", "gu": "ટૂંકી લિંક"},
    "link reputation": {"en": "link reputation", "hi": "लिंक की साख", "gu": "લિંકની વિશ્વસનીયતા"},
    "AI review": {"en": "AI review", "hi": "AI समीक्षा", "gu": "AI સમીક્ષા"},
    "video": {"en": "video", "hi": "वीडियो", "gu": "વીડિયો"},
    "voice": {"en": "voice", "hi": "आवाज़", "gu": "અવાજ"},
    "AI-image check": {"en": "AI-image check", "hi": "AI-तस्वीर जांच", "gu": "AI-તસવીર તપાસ"},
}


def _reveal_lines(result: CheckResult, lang: str) -> list[str]:
    from .images import is_upi_payment, upi_payee
    from .unmask import defang

    lines = []
    for signal in result.signals:  # rnicrosoft[.]com is made to look like microsoft[.]com
        if signal.code.endswith("lookalike_domain") and "~" in signal.evidence:
            fake, _, real = signal.evidence.partition("~")
            line = _REVEAL["lookalike"][lang].format(fake=fake.replace(".", "[.]"), real=real.replace(".", "[.]"))
            if line not in lines:
                lines.append(line)
    lines += [
        _REVEAL["unmasked"][lang].format(short=short.replace(".", "[.]"), dest=defang(dest))
        for short, dest in result.unmasked
    ]
    for payload in result.qr_codes:
        if is_upi_payment(payload):
            lines.append(_REVEAL["qr_upi"][lang].format(dest=upi_payee(payload) or "?"))
        elif payload.lower().startswith(("http://", "https://", "www.")):
            lines.append(_REVEAL["qr_link"][lang].format(dest=defang(payload)))
    return lines


def compose_reply(result: CheckResult, country_code: str = "") -> str:
    lang = result.language if result.language in ("en", "hi", "gu") else "en"
    lines = [_HEADLINE[result.verdict][lang]]

    if result.verdict is not Verdict.NO_RED_FLAGS:
        order = {Strength.HARD: 0, Strength.SOFT: 1, Strength.WEAK: 2}
        codes = [s.code for s in sorted(result.signals, key=lambda s: order[s.strength])]
        if result.ai and result.ai.is_scam and result.ai.confidence >= AI_FLAG_CONFIDENCE:
            codes.append("ai_flag")
        flags = [_FLAGS[c][lang] for c in display_codes(codes) if c in _FLAGS][:MAX_FLAGS]
        if flags:
            lines.append("")
            lines.append(_WHY[lang])
            lines.extend(f"• {flag}" for flag in flags)

    reveal = _reveal_lines(result, lang)
    if reveal:
        lines.append("")
        lines.extend(reveal)

    if any(sig.code == "ai_generated_image" for sig in result.signals):
        lines.append("")
        lines.append(_AI_IMAGE_NOTE[lang])

    lines.append("")
    lines.append(_ACTION[result.verdict][lang])
    if result.verdict is Verdict.LIKELY_SCAM:
        from .followup import country_lines

        lines.append(country_lines(country_code, lang, "short"))
    if result.media_note:
        lines.append("")
        lines.append(media_note_text(result.media_note, lang))
    if not result.fully_checked:
        lines.append("")
        lines.append(_PARTIAL[lang])
    if result.checked:
        names = ", ".join(_CHECKED_NAMES.get(c, {}).get(lang, c) for c in result.checked)
        lines.append("")
        lines.append(f"🔍 {_CHECKED_LABEL[lang]}: {names}")
    return "\n".join(lines)


# Public names for other modules (the API renders the same text pieces).
HEADLINES = _HEADLINE
ACTIONS = _ACTION
PARTIAL_NOTES = _PARTIAL
FLAG_TEXT = _FLAGS
reveal_lines = _reveal_lines
