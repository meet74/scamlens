"""Legal pages: /privacy, /terms, /about must match what this deployment really does."""

import re

from starlette.testclient import TestClient

from scamguard.pipeline import ScamGuardService
from scamguard.web.app import Disclosures, WebSettings, create_app
from scamguard.web.security import SECURITY_HEADERS
from tests.test_v02 import FakeAI


def web(service=None, **disclosures):
    settings = WebSettings(disclosures=Disclosures(**disclosures))
    return TestClient(create_app(service or ScamGuardService(), settings))


def test_pages_render_with_headers_and_footer_links():
    client = web()
    for path in ("/", "/privacy", "/terms", "/about"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert all(name in response.headers for name in SECURITY_HEADERS), path
        for link in ('href="/privacy"', 'href="/terms"', 'href="/about"'):
            assert link in response.text, (path, link)
        assert client.head(path).status_code == 200


def test_contact_address_and_no_draft_banner_on_pages():
    for path in ("/privacy", "/terms", "/about"):
        text = web().get(path).text
        assert "PO Box 8" in text and "Brampton, ON L7A 0N0" in text and "Sahajix" in text
        assert "not legal advice" not in text.lower() and "draft" not in text.lower()


def test_privacy_covers_dpdp_and_pipeda():
    text = web().get("/privacy").text
    assert "Nothing you send is saved" in text
    assert "Digital Personal Data Protection Act" in text and "PIPEDA" in text
    assert "Privacy Commissioner of Canada" in text


def test_privacy_reflects_ai_setting():
    off = web().get("/privacy").text
    assert "AI review is off" in off and "shared with Anthropic" not in off
    ai = ScamGuardService(ai=FakeAI(), ai_channels={"web"})
    on = web(ai).get("/privacy").text
    assert "AI review is on" in on and "shared with Anthropic" in on


def test_privacy_lists_only_services_in_use():
    plain = web(link_lookup=False).get("/privacy").text
    for name in ("rdap.org", "Safe Browsing", "Meta", "Link shortening"):
        assert name not in plain, name
    full = web(whatsapp=True, link_lookup=True, domain_lookup=True, safe_browsing=True).get("/privacy").text
    for name in ("rdap.org", "Safe Browsing", "Meta (WhatsApp)", "Link shortening"):
        assert name in full, name


def test_privacy_per_channel_ai_flags():
    svc = ScamGuardService(ai=FakeAI(), ai_channels={"api"})
    text = web(svc, api=True, whatsapp=True).get("/privacy").text
    assert "On this website, AI review is off" in text
    assert "API used by browser extensions and add-ons, AI review is on" in text
    assert "On WhatsApp, AI review is off" in text


def test_contact_email_shown_only_when_set():
    assert "@" not in re.sub(r"[^@]*PO Box", "", web().get("/terms").text.split("<footer>")[0])
    assert "help@sahajix.example" in web(contact_email="help@sahajix.example").get("/terms").text


def test_terms_and_about_are_honest():
    terms = web().get("/terms").text
    assert "never says a message is safe" in terms and "Ontario" in terms
    about = web().get("/about").text
    assert "early" in about.lower() and "will miss some scams" in about and "never says a message is safe" in about
