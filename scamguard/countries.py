"""Where to report, by country. Everyone else gets advice that works anywhere.

The bot is global: checking a message works the same in every country. Only
the reporting contacts differ. We include a country only when its contacts
were checked against official or recent sources (November 2026), because a
wrong number given to someone who just lost money is worse than none.

How we know someone's country:
  * WhatsApp: from the phone number's country code (+1 is split into Canada,
    the US and the Caribbean by area code).
  * Telegram: bots can't see phone numbers, so people set it with /country.
  * Otherwise: the worldwide advice below.

To add a country, add an entry here and a test in tests/test_countries.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Country:
    code: str  # ISO 3166 alpha-2
    name: str
    report_short: str  # one line under every warning
    report: tuple[str, ...]  # "How to report" button
    urgent: tuple[str, ...]  # country lines in "I clicked or paid"
    regulator: str = ""  # where to check an investment company


COUNTRIES: dict[str, Country] = {
    c.code: c
    for c in [
        Country(
            "IN", "India",
            "Report it: call 1930 or cybercrime.gov.in.",
            ("Call 1930 or file at cybercrime.gov.in.",
             "Lost money? Tell your bank at once, then call 1930.",
             "Report fraud calls, SMS and WhatsApp messages on Sanchar Saathi (Chakshu): sancharsaathi.gov.in."),
            ("Call 1930 right away, then file at cybercrime.gov.in.",),
            "SEBI",
        ),
        Country(
            "CA", "Canada",
            "Report it: Canadian Anti-Fraud Centre, 1-888-495-8501.",
            ("Canadian Anti-Fraud Centre: 1-888-495-8501, and your local police.",
             "Forward scam texts to 7726 (SPAM)."),
            ("After your bank, call the Canadian Anti-Fraud Centre: 1-888-495-8501.",),
            "aretheyregistered.ca",
        ),
        Country(
            "US", "United States",
            "Report it: reportfraud.ftc.gov.",
            ("Report scams to the FTC at reportfraud.ftc.gov.",
             "Internet crime with a money loss: also ic3.gov (FBI).",
             "Forward scam texts to 7726 (SPAM)."),
            ("After your bank, report at reportfraud.ftc.gov and ic3.gov.",),
            "FINRA BrokerCheck or the SEC",
        ),
        Country(
            "GB", "United Kingdom",
            "Report it: Report Fraud, 0300 123 2040.",
            ("England, Wales, Northern Ireland: Report Fraud, reportfraud.police.uk or 0300 123 2040. Scotland: Police Scotland on 101.",
             "Forward scam texts to 7726 and scam emails to report@phishing.gov.uk."),
            ("Call your bank on 159 (it connects you to most UK banks safely).",
             "Then report to Report Fraud (0300 123 2040), or Police Scotland on 101. Banks may need the reference number to refund you."),
            "the FCA register",
        ),
        Country(
            "AU", "Australia",
            "Report it: scamwatch.gov.au.",
            ("Report the scam to Scamwatch: scamwatch.gov.au.",
             "Lost money or information? Also report to police via ReportCyber: cyber.gov.au."),
            ("After your bank, report to ReportCyber (cyber.gov.au) and Scamwatch.",
             "For recovery help, call IDCARE: 1800 595 160."),
            "ASIC",
        ),
        Country(
            "NZ", "New Zealand",
            "Report it: Own Your Online (NCSC).",
            ("Report to the NCSC at ownyouronline.govt.nz.",
             "Lost money? Report to NZ Police on 105."),
            ("After your bank, report to NZ Police on 105.",
             "IDCARE can help with recovery: idcare.org."),
            "the FMA",
        ),
        Country(
            "SG", "Singapore",
            "Report it: ScamShield helpline 1799.",
            ("Call the ScamShield helpline on 1799 for guidance, or check and report on the ScamShield app or bot.",
             "Make a police report if you lost money."),
            ("After your bank, make a police report and call ScamShield on 1799.",),
            "the MAS Financial Institutions Directory",
        ),
    ]
}

GLOBAL_REPORT_SHORT = "Report it to your bank and your country's police or fraud agency."
GLOBAL_REPORT = (
    "Report it to your country's police or national fraud or cybercrime agency.",
    "Scam from another country? You can also report it at econsumer.gov (consumer agencies from 65+ countries).",
    "Tell me your country for exact contacts, e.g. /country GB",
)
GLOBAL_URGENT = (
    "Quick numbers: India 1930 · UK 159 (reaches your bank) · Canada 1-888-495-8501 · Singapore 1799 · Australia 1800 595 160 (IDCARE recovery help).",
    "Then report it to the police and keep the reference number. Banks often need it.",
)
GLOBAL_REGULATOR = "your country's financial regulator"

_ALIASES = {
    "uk": "GB", "britain": "GB", "england": "GB", "scotland": "GB", "wales": "GB",
    "united kingdom": "GB", "usa": "US", "america": "US", "united states": "US",
    "india": "IN", "bharat": "IN", "canada": "CA", "australia": "AU",
    "new zealand": "NZ", "singapore": "SG",
}


def parse_country(text: str) -> str | None:
    """'gb', 'UK', 'India', 'United States' -> ISO code. None if not a country code."""
    cleaned = text.strip().lower()
    if cleaned in _ALIASES:
        return _ALIASES[cleaned]
    if re.fullmatch(r"[a-z]{2}", cleaned):
        return cleaned.upper()
    return None


def lookup(code: str) -> Country | None:
    return COUNTRIES.get((code or "").upper())


# --- phone numbers -> country (WhatsApp only) ------------------------------

_CANADA_AREA_CODES = {
    "204", "226", "236", "249", "250", "257", "263", "289", "306", "343", "354",
    "365", "367", "368", "382", "403", "416", "418", "428", "431", "437", "438",
    "450", "468", "474", "506", "514", "519", "548", "579", "581", "584", "587",
    "604", "613", "639", "647", "672", "683", "705", "709", "742", "753", "778",
    "780", "782", "807", "819", "825", "867", "873", "879", "902", "905", "942",
}
# +1 numbers in Caribbean countries (not US territories): use worldwide advice.
_CARIBBEAN_AREA_CODES = {
    "242", "246", "264", "268", "284", "345", "441", "473", "649", "658", "664",
    "721", "758", "767", "784", "809", "829", "849", "868", "869", "876",
}
_PREFIXES = {"91": "IN", "44": "GB", "61": "AU", "64": "NZ", "65": "SG"}


def country_from_phone(number: str) -> str:
    """WhatsApp gives numbers like '14165550199' (no +). '' if unknown."""
    digits = re.sub(r"\D", "", number or "")
    if digits.startswith("1") and len(digits) == 11:
        area = digits[1:4]
        if area in _CANADA_AREA_CODES:
            return "CA"
        if area in _CARIBBEAN_AREA_CODES:
            return ""
        return "US"
    for prefix, code in _PREFIXES.items():
        if digits.startswith(prefix):
            return code
    return ""
