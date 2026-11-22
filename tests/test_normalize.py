"""Evasion tricks are undone before the rules run, and ordinary text is left alone."""

import json
from pathlib import Path

import pytest

from scamguard.decision import decide
from scamguard.extract import extract_links
from scamguard.models import Verdict
from scamguard.normalize import normalize
from scamguard.rules import run_rules


def verdict(text):
    return decide(run_rules(text), None)


@pytest.mark.parametrize("raw, expected", [
    ("complete K Y C now", "complete KYC now"),
    ("complete K.Y.C now", "complete KYC now"),
    ("complete K-Y-C now", "complete KYC now"),
    ("d i g i t a l  a r r e s t", "digital  arrest"),
    ("d i g i t a l a r r e s t", "digital arrest"),  # gaps between words already lost
    ("share your 0TP", "share your otp"),
    ("please p@y now", "please pay now"),
    ("your acc0unt is blok", "your account is block"),
    ("sbi-update dot com", "sbi-update.com"),
    ("www dot hdfc-login dot in/pay", "www.hdfc-login.in/pay"),
    ("bank (dot) in", "bank.in"),
    ("https://sbi-yono-\nverify.top/login", "https://sbi-yono-verify.top/login"),
    ("https://sbi-yono\n-verify.top", "https://sbi-yono-verify.top"),
    ("O​T‍P and ‮evil.com", "OTP and evil.com"),
    ("ｓｂｉ 𝐊𝐘𝐂", "sbi KYC"),
    ("your SВI account", "your SBI account"),  # Cyrillic В
])
def test_normalize_undoes_the_trick(raw, expected):
    assert normalize(raw) == expected


@pytest.mark.parametrize("text", [
    "Flight 6E 2145 BOM-DEL, 4G plan, A/c XX4521",
    "Pay rahul.m@ybl or amit@okhdfcbank",
    "Visit https://www.amazon.in/orders?ref=a1 or pay.amazon.in",
    "बिजली का बिल ज़रूरी है, क़ीमत ₹1,240",  # Indic text is byte-for-byte unchanged
    "તમારું વીજળી બિલ ₹1,120 છે",
    "Dr. A. B. Kumar, Mr A B",
    "I am fine, see you at 6 pm. dot.",
    "order #1234 no 5 stock 8 ball",
    "",
])
def test_normalize_leaves_ordinary_text_alone(text):
    assert normalize(text) == text


def test_normalize_is_idempotent_and_never_raises():
    for t in ["K Y C 0TP p@y sbi dot com", "\x00\x01 control \x7f chars", "x" * 20000, "🚨 K.Y.C 🚨"]:
        once = normalize(t)
        assert normalize(once) == once


def test_control_characters_become_spaces_or_vanish():
    assert "\x00" not in normalize("pay\x00ment\x07 now")


def test_links_found_through_obfuscation():
    assert extract_links("go to sbi-update dot com now")[0].host == "sbi-update.com"
    assert extract_links("https://sbi-yono-\nverify.top/login")[0].host == "sbi-yono-verify.top"
    assert extract_links("open ‮https://evil.top/x")[0].host == "evil.top"


@pytest.mark.parametrize("text", [
    "Dear customer your S B I account will be blocked today. Complete K Y C now at sbi-update dot com",
    "Sir aapka 0TP bata dijiye, account blok ho jayega",
    "d i g i t a l  a r r e s t notice: join the call now",
    "SBI YONO: account restricted. Re-verify:\nhttps://sbi-yono-\nverify.top/login",
    "Your HDFC netbanking is locked. Unlock: www dot hdfcbank-secure-login dot in",
    "To fix your SIM issue install Any Desk and tell us the 9 digit code",
    "Dear customer your SВI account will be blocked. Call 98765 43210 now",
])
def test_obfuscated_scams_are_flagged(text):
    assert verdict(text) is not Verdict.NO_RED_FLAGS


def test_obfuscated_spaced_kyc_with_fake_domain_is_likely():
    assert verdict("Your S B I account is blocked. K Y C now: sbi-update dot com") is Verdict.LIKELY_SCAM


@pytest.mark.parametrize("text", [
    "Dear Customer, Rs.500.00 credited to your A/c XX1234 by UPI/ravi.k@okaxis. Avl Bal Rs 14,203.55.",
    "IRCTC PNR 4512345678 Train 12951 SL/B2 Berth 34 CNF. Happy journey.",
    "OTP 123456 for login. Do not share it with anyone. -SBI",
    "Your flight 6E 2145 BOM-DEL departs at 06:20. Web check-in opens 48 hrs before.",
    "Order #1234 will arrive by 8 pm. Track at https://www.amazon.in/progress-tracker",
])
def test_normalising_does_not_make_genuine_messages_suspicious(text):
    assert verdict(text) is Verdict.NO_RED_FLAGS


def test_redteam_set_is_scrubbed_and_balanced():
    path = Path(__file__).resolve().parents[1] / "evals" / "benchmark" / "data" / "redteam_2026_11.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert sum(r["label"] == "scam" for r in rows) == 70 and sum(r["label"] == "legit" for r in rows) == 50
    assert all(r["source"] == "redteam_synthetic" for r in rows)
    import re
    raw = path.read_text(encoding="utf-8")
    assert not re.search(r"(?<![\d ])[6-9]\d{9}(?!\d)", raw)
    assert not re.search(r"\d{12,}", raw)
    assert not re.search(r"[\w.]+@(gmail|yahoo|outlook|hotmail)\.", raw)
