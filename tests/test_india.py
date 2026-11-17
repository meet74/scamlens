"""India-specific detection: every new rule has scam wording (English, Hinglish,
Hindi, Gujarati where it matters) and genuine messages that must stay quiet.

A false "likely scam" on a real bank SMS is worse than a miss, so the legit
list below is as important as the scam list.
"""

import pytest

from scamguard.advice import advice_sections
from scamguard.decision import decide
from scamguard.followup import REPORT, Session, follow_up_text
from scamguard.models import CheckResult, Strength, Verdict
from scamguard.pipeline import check_message
from scamguard.models import IncomingMessage
from scamguard.reply import _FLAGS
from scamguard.rules import run_rules, scam_type_from_signals


def signals(text):
    return {s.code: s for s in run_rules(text)}


def codes(text):
    return set(signals(text))


def verdict(text):
    return decide(run_rules(text), None)


NEW_CODES = {
    "upi_pin_to_receive": Strength.HARD,
    "scan_qr_to_receive": Strength.HARD,
    "pay_to_receive": Strength.HARD,
    "safe_account_transfer": Strength.HARD,
    "agency_impersonation": Strength.SOFT,
    "parcel_drugs_scam": Strength.HARD,
    "task_deposit_scam": Strength.HARD,
    "extortion_threat": Strength.HARD,
    "fake_customer_care": Strength.SOFT,
    "wrong_transfer_return": Strength.SOFT,
    "fake_upi_id": Strength.SOFT,
}

# (code, text) - each must fire.
POSITIVE = [
    ("upi_pin_to_receive", "You have received a collect request of Rs 4,999. Enter your UPI PIN to receive the money."),
    ("upi_pin_to_receive", "Aapke account me Rs 5000 aane wale hain. Collect request accept karein aur UPI PIN daalein paisa receive karne ke liye."),
    ("upi_pin_to_receive", "आपके खाते में ₹5000 आ रहे हैं। पैसे पाने के लिए UPI पिन डालें।"),
    ("upi_pin_to_receive", "તમારું રિફંડ મેળવવા UPI પિન નાખો."),
    ("upi_pin_to_receive", "Aapko Rs 500 cashback mila hai. Receive karne ke liye UPI PIN daalein."),
    ("scan_qr_to_receive", "Scan this QR code to receive Rs 3000 in your account."),
    ("scan_qr_to_receive", "Ye QR code scan karo aur 3000 rupaye apne account me receive karo"),
    ("scan_qr_to_receive", "पैसे पाने के लिए यह QR कोड स्कैन करें।"),
    ("pay_to_receive", "Pay the registration fee of Rs 500 to UPI ID helpdesk@ybl to get your refund."),
    ("pay_to_receive", "Badhai ho! Aapne KBC lucky draw jeeta hai. Claim karne ke liye processing fee Rs 5000 bhejein."),
    ("pay_to_receive", "आपका इनाम पाने के लिए प्रोसेसिंग फीस भेजें।"),
    ("safe_account_transfer", "Transfer your money to the RBI safe account for verification. It will be returned after the investigation."),
    ("safe_account_transfer", "Aapke paise RBI ke safe account me transfer karo, jaanch ke baad wapas milenge."),
    ("safe_account_transfer", "अपनी रकम जांच के लिए सरकारी खाते में ट्रांसफर करें।"),
    ("agency_impersonation", "This is CBI officer calling. A case is registered against your Aadhaar."),
    ("agency_impersonation", "TRAI se bol raha hu. Aapke number se illegal activity hui hai."),
    ("agency_impersonation", "मैं सीबीआई अधिकारी बोल रहा हूं। आपके आधार पर केस है।"),
    ("agency_impersonation", "અમે સાયબર ક્રાઈમ વિભાગમાંથી બોલું છું. તમારા નામે કેસ છે."),
    ("parcel_drugs_scam", "FedEx: A parcel booked in your name has been seized by customs. It contains drugs and 5 passports. Press 1 for customer service."),
    ("parcel_drugs_scam", "Aapke naam ka parcel Mumbai airport par pakda gaya hai jisme drugs hain."),
    ("parcel_drugs_scam", "आपके नाम के पार्सल में ड्रग्स मिले हैं।"),
    ("task_deposit_scam", "Complete the 3 tasks and earn commission. To unlock the next task you must deposit Rs 1000. You can withdraw after."),
    ("task_deposit_scam", "Task complete karo, commission pao. Withdraw ke liye pehle Rs 2000 deposit karo."),
    ("task_deposit_scam", "टास्क पूरा करें। कमीशन निकालने के लिए ₹2000 जमा करें।"),
    ("extortion_threat", "I have your video recorded. If you do not pay Rs 20000, I will send it to all your contacts and family."),
    ("extortion_threat", "Tumhari video mere paas hai. Agar paisa nahi diya to sabko bhej dunga, family aur friends ko."),
    ("extortion_threat", "Loan repay karo nahi to hum tumhare contacts ko tumhari photo bhejenge aur badnam karenge. Rs 5000 pay karo."),
    ("fake_customer_care", "For refund contact SBI customer care 9876543210 immediately."),
    ("fake_customer_care", "Account problem? Call customer care +91 98765 43210."),
    ("fake_customer_care", "रिफंड के लिए कस्टमर केयर 9876543210 पर कॉल करें।"),
    ("wrong_transfer_return", "Sir, mistakenly sent Rs 15,000 to your UPI by wrong transfer. Please return it back."),
    ("wrong_transfer_return", "Bhaiya galti se aapke account me 15000 rupaye chale gaye hain. Please wapas bhej do."),
    ("wrong_transfer_return", "भैया गलती से आपके खाते में 15000 रुपये चले गए हैं। कृपया वापस भेज दें।"),
    ("fake_upi_id", "Send Rs 200 to customercare.sbi@okaxis for verification"),
    ("fake_upi_id", "Please pay Rs 10 to refund-desk@ybl"),
]

# Genuine messages: none of the new codes may fire, and none may be "likely scam".
LEGIT = [
    "123456 is your OTP for transaction of Rs 2,500.00 at AMAZON on HDFC Bank Card ending 4321. Do not share this OTP with anyone. Bank never asks for OTP.",
    "Dear Customer, OTP for UPI transaction of Rs 500 is 482913. Never share OTP, PIN with anyone including bank staff. -SBI",
    "आपका OTP 482913 है। यह OTP किसी को न बताएं। - SBI",
    "Aapka OTP 482913 hai. OTP kisi ko mat batao. - HDFC Bank",
    "Dear UPI user A/C X1234 debited by 500.0 on date 17Nov26 trf to RAJESH KUMAR Refno 123456789. If not you, call 1800 1234 or SMS BLOCK UPI to 9223966666 -SBI",
    "Rs 15,000.00 credited to your A/c XX1234 on 17-11-26 by UPI Ref 123456789012. -HDFC Bank",
    "Rahul has requested Rs 500 from you via UPI. Approve in your UPI app only if you know the sender. -PhonePe",
    "You have a pending collect request of Rs 300 from ZOMATO. Open your UPI app to approve or decline.",
    "Never enter your UPI PIN to receive money. A PIN is only needed to send money. -NPCI",
    "Your Amazon order of Fire TV Stick has been delivered. Rate your experience: https://www.amazon.in/gp/css/order-details",
    "Blue Dart: Your shipment AWB 1234567 is out for delivery today. Track at https://www.bluedart.com. Please keep Rs 450 COD ready.",
    "Delhivery: Your package from Myntra will be delivered today between 2-6 PM. Share OTP 4521 with the delivery agent only on receipt.",
    "Zomato: Your order is arriving. Share code 4521 with the delivery partner to receive your food.",
    "Dear consumer, your electricity bill of Rs 1,420 for Oct 2026 is generated. Due date 25-Nov-2026. Pay via the official app. -BSES",
    "Aapka bijli bill Rs 1420 generate ho gaya hai. Last date 25 Nov. Online pay karein official app se.",
    "Your electricity bill of Rs 1,420 is overdue. Please pay by 30 Nov to avoid late fee. -TPDDL",
    "Dear customer, KYC update is due. Please visit your nearest branch with ID proof or update through the SBI YONO app. Do not share OTP/PIN. -SBI",
    "Hi, I sent you Rs 500 on UPI for dinner. My UPI ID is rahul@okhdfcbank",
    "Beta, I sent you 2000 by mistake? Check your account. Actually no, it was for Ramesh. Sorry.",
    "Beware of fraud calls. Digital arrest is a scam. Police never arrest on video call. Report at 1930 or cybercrime.gov.in. -MHA",
    "सावधान! डिजिटल अरेस्ट एक ठगी है। पुलिस वीडियो कॉल पर गिरफ्तार नहीं करती। 1930 पर शिकायत करें।",
    "Airtel: Your postpaid bill of Rs 599 is due on 25 Nov. Pay on Airtel Thanks app.",
    "HDFC Bank: Your EMI of Rs 12,400 for loan A/c XX5678 is due on 5 Dec. Maintain balance. Pay on HDFC app.",
    "Amazon: Your refund of Rs 1,299 for order 402-88 has been processed to your original payment method. It will reflect in 3-5 days.",
    "Mumbai Police: Your passport police verification is scheduled on 20 Nov at 11 AM. Carry original documents.",
    "Your application at TCS has been shortlisted. Interview on 22 Nov at 11 AM. Check your email for details.",
    "For help, call customer care on 1800 123 4567 (toll free), Mon-Sat 9 to 6.",
    "I will send the photos to everyone in the family group tonight. Please pay your share for the cake, Rs 200.",
    "Complete the 3 tasks in the Duolingo app to earn your streak reward.",
    "Scan the QR code at the counter to pay Rs 450.",
    "Scan this QR code to receive your digital ticket.",
    "Pay Rs 450 to get your order delivered today.",
    "Dad, my UPI ID is priya.sharma@oksbi. Send me Rs 500 for the books.",
]


@pytest.mark.parametrize("code,text", POSITIVE)
def test_new_rule_fires(code, text):
    found = signals(text)
    assert code in found, (code, text, list(found))
    assert found[code].strength is NEW_CODES[code]


@pytest.mark.parametrize("text", LEGIT)
def test_genuine_indian_messages_stay_quiet(text):
    found = signals(text)
    assert not (set(found) & set(NEW_CODES)), (text, list(found))
    assert verdict(text) is not Verdict.LIKELY_SCAM, (text, list(found))


def test_every_new_code_has_scam_wording_and_reply_text_in_three_languages():
    assert {code for code, _ in POSITIVE} == set(NEW_CODES)
    for code in NEW_CODES:
        assert set(_FLAGS[code]) == {"en", "hi", "gu"}, code


def test_hard_rules_are_hard_and_soft_ones_alone_are_only_suspicious():
    assert verdict("Scan this QR code to receive Rs 3000 in your account.") is Verdict.LIKELY_SCAM
    assert verdict("Send Rs 200 to customercare.sbi@okaxis for verification") is Verdict.SUSPICIOUS
    assert verdict("For refund contact SBI customer care 9876543210.") is Verdict.SUSPICIOUS


def test_soft_india_rules_combine_into_likely_scam():
    # agency + threat, customer care + account threat
    assert verdict("This is TRAI. Your mobile number will be disconnected in 2 hours because illegal ads were sent from it.") is Verdict.LIKELY_SCAM
    assert verdict("Your Paytm wallet is blocked. Call customer care 8800123456 to unblock.") is Verdict.LIKELY_SCAM


def test_warning_is_not_a_demand_but_a_scam_borrowing_the_word_beware_is_still_caught():
    assert "safe_account_transfer" not in codes("Never transfer money to a safe account. Police will not ask you to.")
    assert "upi_pin_to_receive" not in codes("Do not enter your UPI PIN to receive money.")
    # "Beware" without a 1930 / cybercrime pointer does not switch rules off.
    assert "digital_arrest" in codes("Beware! You are under digital arrest. Stay on video call.")


# ---- the widened existing rules ------------------------------------------

def test_hinglish_bank_warning_is_not_an_otp_request():
    assert "asks_for_secret" not in codes("OTP kisi ko mat batao")
    assert "asks_for_secret" not in codes("Apna OTP kisi ko na bataye")
    assert "asks_for_secret" in codes("abhi OTP bata do sir")
    assert "asks_for_secret" in codes("UPI PIN daalein")


def test_delivery_otp_for_the_rider_is_fine_but_not_with_a_link():
    ok = "Share OTP 4521 with the delivery agent only on receipt."
    assert "asks_for_secret" not in codes(ok)
    assert "asks_for_secret" in codes(ok + " Or confirm at http://delivery-confirm.top/otp")
    assert "asks_for_secret" in codes("Please share the OTP with me")


def test_hinglish_hindi_threats_and_tasks_and_lottery():
    assert "threat_account" in codes("Aapka bijli connection aaj raat kaat diya jayega.")
    assert "threat_account" in codes("Aapka number 2 ghante me band kar diya jayega.")
    assert "job_task" in codes("YouTube videos like karo aur paise pao.")
    assert "job_task" in codes("पार्ट टाइम जॉब! यूट्यूब वीडियो लाइक करें और रोज़ ₹3000 कमाएं।")
    assert "prize_lottery" in codes("Aapne 25 lakh rupaye jeete hain, badhai ho!")
    assert "digital_arrest" in codes("CBI officer: video call par rahiye aur police jaanch me sahyog kariye.")
    assert "threat_account" not in codes("Aapka bijli bill Rs 1420 generate ho gaya hai. Last date 25 Nov.")


def test_awareness_notice_is_not_flagged_as_digital_arrest():
    text = "Beware of fraud calls. Digital arrest is a scam. Police never arrest on video call. Report at 1930 or cybercrime.gov.in."
    assert verdict(text) is Verdict.NO_RED_FLAGS


# ---- scam type -> advice, and reporting ----------------------------------

def test_scam_types_pick_matching_advice():
    assert scam_type_from_signals(run_rules("Enter your UPI PIN to receive the money.")) == "upi_fraud"
    assert scam_type_from_signals(run_rules("Tumhari video mere paas hai. Agar paisa nahi diya to sabko bhej dunga, family ko.")) == "extortion"
    assert scam_type_from_signals(run_rules("Your parcel in your name has drugs. This is CBI officer.")) == "digital_arrest"


async def test_pipeline_end_to_end_gives_india_reporting_lines():
    msg = IncomingMessage("web", "u", "Scan this QR code to receive Rs 3000 in your account.")
    result = await check_message(msg)
    assert result.verdict is Verdict.LIKELY_SCAM and result.scam_type == "upi_fraud"
    sections = dict(advice_sections(result, "IN"))
    text = "\n".join(sections.values())
    assert "1930" in text and "cybercrime.gov.in" in text and "sancharsaathi.gov.in" in text


def test_india_report_text_in_all_languages_names_chakshu_and_1930():
    for lang in ("en", "hi", "gu"):
        text = follow_up_text(REPORT, Session("other", lang, 0.0), lang, "IN")
        assert "sancharsaathi.gov.in" in text and "1930" in text and "cybercrime.gov.in" in text, lang


def test_digital_arrest_and_extortion_advice_mention_the_helpline():
    for kind in ("digital_arrest", "extortion"):
        for lang in ("en", "hi", "gu"):
            text = follow_up_text("fu:what", Session(kind, lang, 0.0), lang, "IN")
            assert "1930" in text, (kind, lang)
