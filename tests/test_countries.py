"""The bot works worldwide; reporting advice follows the person's country."""

from scamguard.countries import COUNTRIES, country_from_phone, parse_country
from scamguard.followup import PAID, REPORT, WHAT
from scamguard.models import IncomingMessage
from scamguard.pipeline import ScamGuardService

SCAM = "Your account is blocked. Share the OTP to reactivate it."
INVEST = "Join our VIP group, guaranteed 30% daily returns on crypto trading."


async def ask(service, user, text="", button="", channel="telegram"):
    return await service.handle(IncomingMessage(channel, user, text, button=button))


def test_phone_numbers_map_to_countries():
    assert country_from_phone("14165550199") == "CA"   # Toronto
    assert country_from_phone("12125550199") == "US"   # New York
    assert country_from_phone("18765550199") == ""     # Jamaica: worldwide advice
    assert country_from_phone("919812345678") == "IN"
    assert country_from_phone("447700900123") == "GB"
    assert country_from_phone("61412345678") == "AU"
    assert country_from_phone("6591234567") == "SG"
    assert country_from_phone("4915112345678") == ""   # Germany: not listed yet


def test_country_names_and_codes():
    assert parse_country("uk") == parse_country("GB") == parse_country("United Kingdom") == "GB"
    assert parse_country("de") == "DE"
    assert parse_country("hello there") is None


async def test_unknown_country_gets_worldwide_advice():
    service = ScamGuardService()
    reply = await ask(service, "u", SCAM)
    assert "your country's police or fraud agency" in reply.text
    assert "Canada" not in reply.text and "1930" not in reply.text


async def test_country_command_changes_the_advice():
    service = ScamGuardService()
    assert "Report Fraud" not in (await ask(service, "u", SCAM)).text
    assert "United Kingdom" in (await ask(service, "u", "/country uk")).text
    assert "0300 123 2040" in (await ask(service, "u", SCAM)).text
    paid = await ask(service, "u", button=PAID)
    assert "159" in paid.text and "1930" not in paid.text
    report = await ask(service, "u", button=REPORT)
    assert report.text.startswith("Where to report (United Kingdom)") and "7726" in report.text


async def test_whatsapp_number_sets_country_automatically():
    service = ScamGuardService()
    assert "1930" in (await ask(service, "919812345678", SCAM, channel="whatsapp")).text
    assert "scamwatch" in (await ask(service, "61412345678", SCAM, channel="whatsapp")).text
    assert "reportfraud.ftc.gov" in (await ask(service, "12125550199", SCAM, channel="whatsapp")).text


async def test_explicit_country_beats_phone_number():
    service = ScamGuardService()  # an Indian number living in Canada
    await ask(service, "919812345678", "/country CA", channel="whatsapp")
    assert "1-888-495-8501" in (await ask(service, "919812345678", SCAM, channel="whatsapp")).text


async def test_unlisted_country_is_saved_but_advice_stays_worldwide():
    service = ScamGuardService()
    reply = await ask(service, "u", "/country DE")
    assert "works anywhere" in reply.text
    assert "your country's police" in (await ask(service, "u", SCAM)).text


async def test_country_help_and_delete():
    service = ScamGuardService()
    help_text = (await ask(service, "u", "/country")).text
    assert all(c.name in help_text for c in COUNTRIES.values())
    await ask(service, "u", "/country AU")
    await ask(service, "u", "/delete")
    assert "scamwatch" not in (await ask(service, "u", SCAM)).text


async def test_investment_advice_names_the_right_regulator():
    service = ScamGuardService()
    await ask(service, "u", INVEST)
    assert "your country's financial regulator" in (await ask(service, "u", button=WHAT)).text
    await ask(service, "u", "/country GB")
    await ask(service, "u", INVEST)
    assert "FCA register" in (await ask(service, "u", button=WHAT)).text


async def test_every_country_is_complete():
    for country in COUNTRIES.values():
        assert country.report_short and country.report and country.urgent and country.regulator
