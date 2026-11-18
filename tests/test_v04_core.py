"""v0.4 shared pieces: version, limits, budgets, PDF text, service.check, advice."""

import tomllib
from pathlib import Path

import scamguard


def test_version_is_consistent():
    data = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())
    assert scamguard.__version__ == "0.6.0"
    assert data["project"]["version"] == scamguard.__version__


import io
import logging

import pytest
from PIL import Image

from scamguard import images
from scamguard.ai_judge import BudgetedJudge, ClaudeJudge
from scamguard.config import build_service
from scamguard.models import AIJudgement, IncomingMessage, Verdict
from scamguard.pipeline import RateLimiter, ScamGuardService, check_message
from tests.test_inbox import qr_pdf
from tests.test_v02 import FakeAI, qr_png


def text_pdf(text: str) -> bytes:
    """A tiny one-page PDF whose page text is `text` (hand-built, correct xref)."""
    stream = f"BT /F1 14 Tf 40 100 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 200] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return out


# ---- step 5 ---------------------------------------------------------------------

def test_rate_limiter_evicts_old_keys():
    now = [0.0]
    limiter = RateLimiter(limit=2, window=10, clock=lambda: now[0], max_keys=3)
    for key in "abcd":
        assert limiter.allow(key)
    assert len(limiter._hits) == 3 and "a" not in limiter._hits  # oldest key evicted
    assert limiter.allow("b") and not limiter.allow("b")  # limit still enforced
    now[0] = 100.0
    assert limiter.allow("b")  # window passed: pruned and re-added
    assert list(limiter._hits).count("b") == 1
    limiter2 = RateLimiter(limit=1, window=10, clock=lambda: now[0])
    limiter2.allow("x")
    now[0] = 200.0
    limiter2.allow("y")
    limiter2.allow("x")
    assert len(limiter2._hits["x"]) == 1  # emptied deque was dropped, not left behind


def test_huge_image_is_refused_not_decoded():
    # A decodable QR code on an 8000x8000 canvas (64M pixels, over the 40M cap).
    import qrcode

    code = qrcode.make("https://example.org/hidden").convert("RGB").resize((3000, 3000), Image.NEAREST)
    canvas = Image.new("RGB", (8000, 8000), "white")
    canvas.paste(code, (500, 500))
    big = io.BytesIO()
    canvas.save(big, format="PNG")
    assert images.decode_qr(big.getvalue()) == []
    assert images.decode_qr(qr_png("https://example.org/ok")) == ["https://example.org/ok"]  # small ones still work


def test_pdf_text_extraction():
    words = images.pdf_text(text_pdf("Share the OTP to unblock your account"))
    assert "Share the OTP" in words
    assert images.pdf_text(text_pdf("x" * 50), max_chars=10) == "x" * 10


def test_pdf_text_bad_input_returns_empty():
    assert images.pdf_text(b"") == "" and images.pdf_text(b"%PDF-1.4 not really") == ""
    assert images.pdf_text(b"\x00" * 100) == ""


class Counting:
    def __init__(self, judgement=None):
        self.calls = 0
        self.judgement = judgement

    async def judge(self, text):
        self.calls += 1
        return self.judgement

    async def judge_image(self, image, caption=""):
        self.calls += 1
        return None


async def test_ai_budget_stops_calls_and_reply_says_partial():
    inner = Counting(AIJudgement(False, 0.2, "none"))
    judge = BudgetedJudge(inner, daily_limit=1)
    service = ScamGuardService(ai=judge, ai_channels={"telegram"})
    first = await service.handle(IncomingMessage("telegram", "u1", "Lunch on Friday?"))
    second = await service.handle(IncomingMessage("telegram", "u2", "See you at six"))
    assert inner.calls == 1 and judge.remaining == 0
    assert "couldn't complete every check" not in first.text
    assert "couldn't complete every check" in second.text


async def test_ai_budget_resets_next_day(caplog):
    caplog.set_level(logging.WARNING)
    day = ["2026-01-01"]
    inner = Counting()
    judge = BudgetedJudge(inner, 2, today=lambda: day[0])
    for _ in range(5):
        await judge.judge("x")
    assert inner.calls == 2
    assert sum("AI daily cap reached" in r.getMessage() for r in caplog.records) == 1  # once per day
    day[0] = "2026-01-02"
    assert judge.remaining == 2
    await judge.judge_image(b"img")
    assert inner.calls == 3 and judge.remaining == 1


async def test_service_check_returns_result_and_logs_no_text(caplog):
    caplog.set_level(logging.INFO)
    service = ScamGuardService()
    result = await service.check(IncomingMessage("web", "abc", "Share the OTP now, ZEBRA-4412 urgent"))
    assert result.verdict is not Verdict.NO_RED_FLAGS
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "verdict=" in logged and "ZEBRA" not in logged and "channel=web" in logged


async def test_check_allow_ai_false_skips_ai():
    ai = FakeAI(AIJudgement(True, 0.9, "other"))
    service = ScamGuardService(ai=ai, ai_channels={"web"})
    assert service.ai_enabled_for("web") and not service.ai_enabled_for("telegram")
    assert not ScamGuardService(ai=None).ai_enabled_for("web")
    await service.check(IncomingMessage("web", "u", "hello there"), allow_ai=False)
    assert ai.text_calls == []
    result = await service.check(IncomingMessage("web", "u", "hello there"))
    assert len(ai.text_calls) == 1 and "AI review" in result.checked


async def test_pdf_qr_and_text_are_checked():
    msg = IncomingMessage("web", "u", "")
    result = await check_message(msg, pdf=qr_pdf("https://sbi-kyc-update.top/login"))
    assert result.verdict is Verdict.LIKELY_SCAM and "PDF" in result.checked and "qr" in result.checked
    words = await check_message(msg, pdf=text_pdf("Share the OTP to reactivate your SBI account"))
    assert words.verdict is not Verdict.NO_RED_FLAGS and "PDF" in words.checked
    blank = Image.new("RGB", (200, 200), "white")
    buf = io.BytesIO()
    blank.save(buf, format="PDF")
    empty = await check_message(msg, pdf=buf.getvalue())
    assert empty.readable is False
    with_caption = await check_message(IncomingMessage("web", "u", "hello"), pdf=buf.getvalue())
    assert with_caption.readable is True


def test_build_service_web_ai_flag_and_cap(monkeypatch):
    for name in ("SCAMGUARD_AI_ON_WEB", "SCAMGUARD_AI_DAILY_CAP", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    plain = build_service()
    assert "web" not in plain._ai_channels and not plain.ai_enabled_for("web")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    monkeypatch.setenv("SCAMGUARD_AI_ON_WEB", "true")
    capped = build_service()
    assert "web" in capped._ai_channels and isinstance(capped._ai, BudgetedJudge)
    assert capped._ai.remaining == 500
    monkeypatch.setenv("SCAMGUARD_AI_DAILY_CAP", "0")
    assert isinstance(build_service()._ai, ClaudeJudge)
    monkeypatch.setenv("SCAMGUARD_AI_DAILY_CAP", "7")
    assert build_service()._ai.remaining == 7


# ---- step 6: advice ----------------------------------------------------------------

from scamguard.advice import advice_sections
from scamguard.followup import BUTTON_LABELS, PAID, REPORT, WHAT, Session, follow_up_text
from scamguard.models import CheckResult


def scam_result(lang="en", scam_type="bank_or_kyc"):
    return CheckResult(Verdict.LIKELY_SCAM, language=lang, scam_type=scam_type)


def test_advice_sections_match_button_text():
    sections = advice_sections(scam_result(), "GB")
    assert [title for title, _ in sections] == [BUTTON_LABELS[k]["en"] for k in (WHAT, PAID, REPORT)]
    assert sections[0][1] == follow_up_text(WHAT, Session("bank_or_kyc", "en", 0.0), "en", "GB")
    assert sections[1][1] == follow_up_text(PAID, Session("bank_or_kyc", "en", 0.0), "en", "GB")


def test_advice_has_no_bot_commands():
    for lang in ("en", "hi", "gu"):
        for country in ("", "GB", "IN"):
            for _, text in advice_sections(scam_result(lang), country):
                assert "/country" not in text and "/delete" not in text, (lang, country)
                assert text.strip()


def test_advice_country_aware():
    joined = " ".join(text for _, text in advice_sections(scam_result(), "GB"))
    assert "0300 123 2040" in joined
    assert "0300 123 2040" not in " ".join(text for _, text in advice_sections(scam_result(), ""))
    assert "Tell me your country" not in " ".join(text for _, text in advice_sections(scam_result(), ""))


def test_no_advice_when_no_red_flags():
    assert advice_sections(CheckResult(Verdict.NO_RED_FLAGS)) == []
