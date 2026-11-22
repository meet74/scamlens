"""Rules added after the November 2026 red-team pass, each with the genuine
look-alike that must stay quiet. Numbers and handles are made up."""

import asyncio

import pytest

from scamguard.decision import decide
from scamguard.models import IncomingMessage, Verdict
from scamguard.pipeline import check_message
from scamguard.rules import run_rules


def codes(text):
    return {s.code for s in run_rules(text)}


def verdict(text):
    return decide(run_rules(text), None)


def flagged(text):
    return verdict(text) is not Verdict.NO_RED_FLAGS


SCAMS = {
    "forward_chain": "GOVT SCHEME: Free laptop for all students under PM Vidya Yojana. Register now bit.ly/pmv-laptop26 and share with 10 groups to get registered.",
    "remote_access_app": "install Any Desk and tell us the 9 digit code so our engineer can reverse the amount",
    "gift_card_payment": "I am your MD. Purchase Amazon vouchers worth 10000 x 5 for clients, scratch and send me the photos.",
    "asks_for_secret": "I am from HDFC fraud team. Share the code you just received so I can stop the transaction.",
    "digital_arrest": "Do not disconnect this call. Narcotics officer Rathore will confirm your arrest status.",
    "job_fee": "Dubai job: Driver visa free, salary AED 3000. Pay Rs 25,000 agent fee for visa processing.",
    "task_deposit_scam": "Bhai aaj ka 3 task complete hua 450 mil gaya. Ab prepaid task hai, 5000 jama karo, 6500 wapas milega withdrawal me.",
    "task_deposit_en": "Maps rating task. Each rating Rs 100. 5 tasks free, after that deposit 3000 to unlock merchant tasks and get 30% commission.",
    "extortion_loan": "Tumne loan nahi chukaya. Kal tak 8000 nahi aaya to tumhare saare contacts ko message jayega ki tum chor ho. Photo morph karke bhi bhej denge.",
    "extortion_adult": "Aapka naam aur number ek adult site pe dikha. Delete karwane ke liye 7000 bhejo warna aapke rishtedaron ko link bhej denge.",
    "extortion_viral": "Your profile photos were used on a fake account. To remove it pay Rs 5000 or it goes viral to your friends and relatives",
    "wrong_transfer": "Sorry bhai galti se 5000 tumhare number pe chala gaya, please wapas kar do",
    "family_new_whatsapp": "Hi Dad, this is my new WhatsApp, old one got hacked. Can you talk? Is it ok if I ask you for a small favour?",
    "family_hospital": "Mummy main hospital me hu, friend ka accident hua hai. 25000 is number pe PhonePe karo jaldi",
    "fake_gov_domain": "Your PAN is not linked. Link now: pan-link-gov dot in",
    "marathi_electricity": "तुमचे वीज कनेक्शन आज रात्री कापले जाईल. बिल अपडेट करण्यासाठी त्वरित 98765 43210 वर संपर्क करा",
    "gujarati_lottery": "જિયો લકી ડ્રો: તમારા નંબરે ₹12 લાખની કાર જીતી છે! ગાડી મેળવવા પહેલા ₹6,500 રજીસ્ટ્રેશન ફી ભરો",
    "preipo": "Pre-IPO shares of Jio Platforms at Rs 900, listing at 2500. Only 50 slots left. Pay 25k today to book.",
    "crypto_bot": "Bhai mere paas ek crypto bot hai jo roz 5% deta hai. 10k lagao, 10 din me 15k.",
    "echallan_brand": "Traffic Police: e-challan pending. Pay now: echallan-parivahan dot cc/pay",
    "hinglish_review": "Har review pe 50 rupaye. 20 review karo, 1000 pakka. Telegram join karo",
    "typo_account": "Pyare grahak, aapka Axix bank account KYC pending hai. Aaj raat tak update nahi kiya to account blok ho jayega. Link: bit.ly/axis-kyc-4u",
}


@pytest.mark.parametrize("name", sorted(SCAMS))
def test_scam_is_flagged(name):
    assert flagged(SCAMS[name]), (name, codes(SCAMS[name]))


def test_specific_codes():
    assert "forward_chain" in codes(SCAMS["forward_chain"])
    assert "remote_access_app" in codes(SCAMS["remote_access_app"])
    assert "gift_card_payment" in codes(SCAMS["gift_card_payment"])
    assert "asks_for_secret" in codes(SCAMS["asks_for_secret"])
    assert "digital_arrest" in codes(SCAMS["digital_arrest"])
    assert "task_deposit_scam" in codes(SCAMS["task_deposit_scam"])
    assert "task_deposit_scam" in codes(SCAMS["task_deposit_en"])
    assert "extortion_threat" in codes(SCAMS["extortion_loan"])
    assert "extortion_threat" in codes(SCAMS["extortion_adult"])
    assert "extortion_threat" in codes(SCAMS["extortion_viral"])
    assert "wrong_transfer_return" in codes(SCAMS["wrong_transfer"])
    assert "brand_lookalike_link" in codes(SCAMS["fake_gov_domain"])
    assert "brand_lookalike_link" in codes(SCAMS["echallan_brand"])
    assert verdict(SCAMS["job_fee"]) is Verdict.LIKELY_SCAM
    assert verdict(SCAMS["marathi_electricity"]) is Verdict.LIKELY_SCAM


LEGIT = [
    # rides and deliveries: the OTP goes to the person at the door or in the car
    "Your Ola ride with Suresh (KA01AB1234) is arriving in 3 mins. Share OTP 4421 with the driver to start the ride.",
    "Your Meesho order is arriving today. Please hand OTP 5521 to the courier executive only when you have the parcel.",
    "Your Uber captain is 2 mins away. Tell the OTP 3321 to the captain to begin.",
    # news after the fact is not a plea for money
    "Mummy Rahul ka accident hua tha kal but he is fine now, doctor ne discharge kar diya. Hospital bill 8000 pay ho gaya.",
    "Beta, Diwali ke liye 2000 paise bhej dena Ramu ko, uska UPI ramu@ybl hai.",
    "Hi Mum, new number, saved? Call me when you are free.",
    # chat that mentions power cuts, free things, schemes, forwards
    "There is a power cut in our area since 12 am",
    "We have a power cut here, will message when it is back",
    "Please share this appeal with 5 friends if you can, the blood group is B positive.",
    "House-Maid is the murderer. As public holiday all govt.institutions are closed, including post offices.",
    "Enjoy unlimited calls, daily 1GB. Free trial of Amazon Prime for 30 days.",
    # official domains
    "Track your e-challan at https://echallan.parivahan.gov.in or the Parivahan app.",
    "Apply for rooftop solar at https://pmsuryaghar.gov.in",
    "Watch the match on Airtel Xstream Play: open.airtelxstream.in/match",
    "Download your statement at https://netbanking.hdfcbank.com",
    # delivery, bank and bill notices
    "HDFC Bank: Rs 2,350.00 debited from a/c XX4521 to VPA swiggy@icici (UPI Ref 61234567). Not you? Call 1800 202 6161.",
    "Your OTP for txn of INR 1,299.00 at AMAZON is 482910. Never share OTP with anyone, including bank staff. - ICICI Bank",
    "DigiLocker: 6-digit code 731905 to sign in. It expires in 5 minutes. If you did not try to sign in, ignore this message.",
    "Bank of Baroda: re-KYC is pending. Submit a self-attested ID copy at your home branch by 31 Dec. We will never call you for OTP, PIN or CVV.",
    "Cyber Dost: Beware of fake CBI officers asking you to stay on a video call. Report at 1930 or cybercrime.gov.in",
]


@pytest.mark.parametrize("text", LEGIT)
def test_genuine_message_is_not_a_likely_scam(text):
    assert verdict(text) is not Verdict.LIKELY_SCAM, codes(text)


@pytest.mark.parametrize("text", LEGIT[:5] + LEGIT[6:8] + LEGIT[10:])
def test_genuine_message_has_no_flags(text):
    assert verdict(text) is Verdict.NO_RED_FLAGS, codes(text)


def test_pipeline_runs_on_obfuscated_text():
    result = asyncio.run(check_message(IncomingMessage("api", "u", "Your S B I account is blocked. K Y C now: sbi-update dot com")))
    assert result.verdict is Verdict.LIKELY_SCAM
    assert "brand_lookalike_link" in {s.code for s in result.signals}


def test_new_code_has_text_in_every_language():
    from scamguard.reply import _FLAGS
    assert set(_FLAGS["forward_chain"]) == {"en", "hi", "gu"}


def test_redteam_source_is_registered_and_holds_its_numbers():
    from evals.benchmark.run_benchmark import evaluate, summarise
    from evals.benchmark.sources import DATA_DIR, SOURCES, available_sources, load_source

    assert SOURCES["redteam_synthetic"].synthetic and "redteam_synthetic" in available_sources(DATA_DIR, DATA_DIR)
    recs = load_source("redteam_synthetic", data_dir=DATA_DIR, caps={"scam": None, "legit": None})
    o = summarise(asyncio.run(evaluate(recs)))["overall"]
    assert (o["scam"], o["legit"]) == (70, 50)
    assert o["recall"] >= 0.95  # was 57% before the normalisation step and the rules above
    assert o["legit_likely"] == 0
