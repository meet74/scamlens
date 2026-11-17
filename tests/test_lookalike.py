"""Addresses spelled to look like real companies: rnicrosoft.com and friends."""

import pytest

from scamguard.inbox.checks import check_email
from scamguard.inbox.parse import parse_email
from scamguard.lookalike import lookalike_of, skeleton
from scamguard.models import IncomingMessage, Verdict
from scamguard.pipeline import check_message
from scamguard.reply import compose_reply
from tests.test_inbox import make


@pytest.mark.parametrize("fake, real", [
    ("rnicrosoft.com", "microsoft.com"),        # rn looks like m
    ("arnazon.com", "amazon.com"),
    ("paypa1.com", "paypal.com"),               # 1 looks like l
    ("g00gle.com", "google.com"),               # 0 looks like o
    ("linkedln.com", "linkedin.com"),           # l for i
    ("netfiix.com", "netflix.com"),
    ("xn--pple-43d.com", "apple.com"),          # Cyrillic "а"
    ("amazom.com", "amazon.com"),               # one letter off
    ("paypall.com", "paypal.com"),              # one letter extra
    ("micorsoft.com", "microsoft.com"),         # two letters swapped
    ("pay-pal.com", "paypal.com"),              # hyphen inserted
    ("rnicrosoft-login.com", "microsoft.com"),  # trick inside a longer name
    ("secure-paypa1.com", "paypal.com"),
])
def test_lookalikes_are_caught(fake, real):
    assert lookalike_of(fake) == real


@pytest.mark.parametrize("domain", [
    "microsoft.com", "paypal.com", "amazon.in", "google.ca", "docusign.net",  # the real ones
    "finance.com", "interact.com", "pineapple.com", "applied.com",          # ordinary words
    "communications.com", "help-desk.com", "maplebooks.ca", "example.com",
    "shopify.com", "dropboxes.com", "outlooks.com", "west-chase.com",
])
def test_real_and_ordinary_domains_are_left_alone(domain):
    assert lookalike_of(domain) is None


def test_skeleton():
    assert skeleton("rnicrosoft") == skeleton("microsoft")
    assert skeleton("vvalmart") == skeleton("walmart")
    assert skeleton("pаypal") == "paypal"  # Cyrillic а


async def test_lookalike_link_in_a_chat_message():
    result = await check_message(IncomingMessage("telegram", "u", "Verify your account at rnicrosoft.com/login"))
    assert result.verdict is Verdict.LIKELY_SCAM
    assert "👀 rnicrosoft[.]com is made to look like microsoft[.]com" in compose_reply(result)


async def test_lookalike_sender_even_with_a_harmless_name():
    raw = make('"Account Team" <security@rnicrosoft.com>', subject="Unusual sign-in activity",
               text="We noticed a new sign-in to your account.")
    result = await check_email(parse_email(raw))
    assert result.verdict is Verdict.LIKELY_SCAM
    assert "sender_lookalike_domain" in {s.code for s in result.signals}


async def test_lookalike_reply_to():
    raw = make('"Shop" <orders@shop.example.com>', reply_to="support@paypa1.com", text="Order update")
    result = await check_email(parse_email(raw))
    assert "reply_to_lookalike_domain" in {s.code for s in result.signals}


async def test_brand_name_inside_a_sender_domain():
    raw = make('"Delivery notice" <notice@dhl-delivery-notice.com>', text="Your parcel is waiting.")
    result = await check_email(parse_email(raw))
    assert "sender_domain_uses_brand" in {s.code for s in result.signals}
