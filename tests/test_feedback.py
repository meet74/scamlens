"""Was this right? feedback: the flow on every channel, and the promise that no content is kept."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import re
import sqlite3
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from scamguard import feedback as fb
from scamguard.admin import run as admin_run
from scamguard.api.app import ApiSettings, create_app as create_api
from scamguard.channels.telegram_bot import build_application, keyboard
from scamguard.channels.whatsapp_app import WhatsAppSender, WhatsAppSettings
from scamguard.config import feedback_from_env
from scamguard.models import IncomingMessage, Reply
from scamguard.pipeline import ScamGuardService
from scamguard.web.app import WebSettings, create_app as create_web

SCAM = "This is your bank. Please share the OTP sent to your phone."
CALM = "Hello, are we still meeting for lunch at noon tomorrow?"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def make_service(tmp_path, clock=None, per_hour=30, **kwargs):
    store = fb.FeedbackStore(tmp_path / "feedback.db")
    return ScamGuardService(feedback=fb.Feedback(store, clock=clock or Clock(), per_hour=per_hour), **kwargs)


def rows(tmp_path):
    db = sqlite3.connect(tmp_path / "feedback.db")
    try:
        return db.execute("SELECT * FROM feedback").fetchall()
    finally:
        db.close()


def check_id_of(html: str) -> str:
    return re.search(r'name="check_id" value="([^"]+)"', html).group(1)


def tap(service, button, user="u1", channel="telegram"):
    return asyncio.run(service.handle(IncomingMessage(channel, user, "", button=button)))


def verdict(service, text=SCAM, user="u1", channel="telegram"):
    return asyncio.run(service.handle(IncomingMessage(channel, user, text)))


# ---- the module ---------------------------------------------------------------------------

def test_off_without_a_database():
    assert feedback_from_env({}).enabled is False
    assert feedback_from_env({"FG_FEEDBACK_DB": "  "}).enabled is False
    service = ScamGuardService()
    reply = verdict(service)
    assert reply.feedback == () and service.feedback.issue(None) == ""  # nothing is offered or kept


def test_env_turns_it_on(tmp_path):
    assert feedback_from_env({"FG_FEEDBACK_DB": str(tmp_path / "f.db")}).enabled is True


def test_record_uses_fixed_vocabularies_only():
    from scamguard.models import CheckResult, Signal, Strength, Verdict

    result = CheckResult(Verdict.LIKELY_SCAM, signals=[
        Signal("asks_for_otp", Strength.HARD, "rules", evidence="SENTINEL-EVIDENCE"),
        Signal("Bad Name With Spaces SENTINEL", Strength.SOFT, "rules")],
        language="xx", scam_type="SENTINEL-TYPE", checked=("wording", "AI review"))
    record = fb.make_record(result, "SENTINEL-CHANNEL", "zz")
    assert record == fb.CheckRecord("likely_scam", "other", "en", "api", "", ("asks_for_otp",), True)


def test_one_answer_per_check_id(tmp_path):
    service = make_service(tmp_path)
    reply = verdict(service)
    yes = reply.feedback[0][0]
    assert "only your answer" in tap(service, yes).text
    assert len(rows(tmp_path)) == 1
    again = tap(service, yes)
    assert len(rows(tmp_path)) == 1 and "too old" in again.text


def test_check_id_expires_after_an_hour(tmp_path):
    clock = Clock()
    service = make_service(tmp_path, clock)
    yes = verdict(service).feedback[0][0]
    clock.now += 3601
    assert service.feedback.pending_count() == 1  # purged lazily...
    assert "too old" in tap(service, yes).text
    assert rows(tmp_path) == [] and service.feedback.pending_count() == 0


def test_check_id_still_works_just_inside_the_hour(tmp_path):
    clock = Clock()
    service = make_service(tmp_path, clock)
    yes = verdict(service).feedback[0][0]
    clock.now += 3599
    tap(service, yes)
    assert len(rows(tmp_path)) == 1


def test_unknown_and_malformed_ids_write_nothing(tmp_path):
    service = make_service(tmp_path)
    for button in ("fb:y:", "fb:y:short", "fb:n:" + "A" * 22, "fb:x:" + "A" * 22, "fb:y:" + "!" * 22):
        assert "too old" in tap(service, button).text
    assert rows(tmp_path) == []


def test_rate_limit_per_person(tmp_path):
    service = make_service(tmp_path, per_hour=2)
    replies = [verdict(service, user="same") for _ in range(3)]
    texts = [tap(service, r.feedback[1][0], user="same").text for r in replies]
    assert len(rows(tmp_path)) == 2 and "lot of answers" in texts[2]
    other = verdict(service, user="someone-else")
    tap(service, other.feedback[0][0], user="someone-else")
    assert len(rows(tmp_path)) == 3  # another person is not affected


def test_pending_memory_is_bounded(tmp_path):
    f = fb.Feedback(fb.FeedbackStore(tmp_path / "f.db"), capacity=3)
    record = fb.CheckRecord("suspicious", "other", "en", "web", "", (), False)
    ids = [f.issue(record) for _ in range(5)]
    assert f.pending_count() == 3 and f.submit(ids[0], True, "x") == "gone" and f.submit(ids[4], True, "x") == "ok"


def test_row_holds_exactly_the_documented_fields(tmp_path):
    service = make_service(tmp_path)
    tap(service, verdict(service, user="+16475550142", channel="whatsapp").feedback[1][0], user="+16475550142", channel="whatsapp")
    db = sqlite3.connect(tmp_path / "feedback.db")
    columns = [c[1] for c in db.execute("PRAGMA table_info(feedback)")]
    db.close()
    assert columns == ["day", "verdict", "scam_type", "language", "channel", "country", "signals", "ai_review", "correct"]
    (day, v, scam_type, lang, channel, country, signals, ai, correct), = rows(tmp_path)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", day)
    assert (v, scam_type, lang, channel, country, ai, correct) == ("likely_scam", "bank_or_kyc", "en", "whatsapp", "CA", 0, 0)
    assert "asks_for_secret" in signals.split(",")


def test_no_red_flags_gets_feedback_too(tmp_path):
    service = make_service(tmp_path)
    reply = verdict(service, CALM)
    assert reply.buttons == () and len(reply.feedback) == 2
    tap(service, reply.feedback[0][0])
    assert rows(tmp_path)[0][1:3] == ("no_red_flags", "")


def test_bot_privacy_text_mentions_feedback_only_when_on(tmp_path):
    assert "Was this check right" in verdict(make_service(tmp_path), "/privacy").text
    assert "Was this check right" not in verdict(ScamGuardService(), "/privacy").text


def test_delete_forgets_the_pending_check(tmp_path):
    service = make_service(tmp_path)
    yes = verdict(service).feedback[0][0]
    verdict(service, "/delete")
    assert "too old" in tap(service, yes).text and rows(tmp_path) == []


# ---- privacy: sentinels never reach the DB, logs or memory ---------------------------------

SENTINELS = ["SENTINELTEXT9f3a", "sentinel-link-7c1.example", "SENTINELSENDER@evil.test", "16475550199"]


def everything_remembered(service, user_ids) -> str:
    """Text of every in-memory structure that could hold content."""
    f = service.feedback
    parts = [repr(f._pending), repr(service._sessions._items), repr(f._limiter._hits.keys())]
    return "\n".join(parts)


def test_sentinels_never_reach_db_logs_or_memory_web(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    service = make_service(tmp_path)
    client = TestClient(create_web(service, WebSettings()))
    text = f"{SCAM} {SENTINELS[0]} visit http://{SENTINELS[1]}/pay from {SENTINELS[2]}"
    html = client.post("/check", data={"text": text}).text
    cid = check_id_of(html)
    mem = everything_remembered(service, [])
    assert client.post("/feedback", data={"check_id": cid, "correct": "no"}).status_code == 200
    blob = (tmp_path / "feedback.db").read_bytes().decode("latin-1") + caplog.text + mem + json.dumps(rows(tmp_path))
    for s in SENTINELS[:3]:
        assert s not in blob
    assert "testclient" not in blob and "127.0.0.1" not in blob


def test_sentinels_never_reach_db_logs_or_memory_whatsapp(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    service = make_service(tmp_path)
    phone = SENTINELS[3]
    text = f"{SCAM} {SENTINELS[0]} http://{SENTINELS[1]}/pay {SENTINELS[2]}"
    first = verdict(service, text, user=phone, channel="whatsapp")
    follow = tap(service, "fu:what", user=phone, channel="whatsapp")
    mem = everything_remembered(service, [phone])
    tap(service, follow.feedback[0][0], user=phone, channel="whatsapp")
    blob = (tmp_path / "feedback.db").read_bytes().decode("latin-1") + caplog.text + json.dumps(rows(tmp_path))
    for s in SENTINELS[:3] + [phone]:
        assert s not in blob
    for s in SENTINELS[:3]:
        assert s not in mem
    assert first.feedback and follow.feedback


def test_sentinels_never_reach_db_api(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    service = make_service(tmp_path, ai_channels={"api"})
    client = TestClient(create_api(service, ApiSettings()))
    body = client.post("/v1/check", json={"text": f"{SCAM} {SENTINELS[0]} http://{SENTINELS[1]}/x",
                                          "sender": SENTINELS[2]}).json()
    mem = everything_remembered(service, [])
    assert client.post("/v1/feedback", json={"check_id": body["check_id"], "correct": True}).status_code == 200
    blob = (tmp_path / "feedback.db").read_bytes().decode("latin-1") + caplog.text + mem
    for s in SENTINELS[:3]:
        assert s not in blob


# ---- web ------------------------------------------------------------------------------------

def web(tmp_path, clock=None, **kw):
    service = make_service(tmp_path, clock, **kw)
    return service, TestClient(create_web(service, WebSettings()))


def test_web_result_has_two_script_free_forms(tmp_path):
    _, client = web(tmp_path)
    html = client.post("/check", data={"text": SCAM}).text
    assert html.count('action="/feedback"') == 2 and "Yes, right" in html and "No, wrong" in html
    assert "<script" not in html.lower() and "onclick" not in html.lower()


def test_web_feedback_flow_and_one_per_check(tmp_path):
    _, client = web(tmp_path)
    cid = check_id_of(client.post("/check", data={"text": SCAM}).text)
    ok = client.post("/feedback", data={"check_id": cid, "correct": "yes"})
    assert ok.status_code == 200 and "only your answer" in ok.text
    again = client.post("/feedback", data={"check_id": cid, "correct": "no"})
    assert again.status_code == 410
    assert len(rows(tmp_path)) == 1 and rows(tmp_path)[0][-1] == 1


def test_web_feedback_rejects_bad_input_and_cross_site(tmp_path):
    _, client = web(tmp_path)
    cid = check_id_of(client.post("/check", data={"text": SCAM}).text)
    assert client.post("/feedback", data={"check_id": cid, "correct": "maybe"}).status_code == 400
    assert client.post("/feedback", data={"correct": "yes"}).status_code == 400
    assert client.post("/feedback", data={"check_id": cid, "correct": "yes"},
                       headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert rows(tmp_path) == []
    assert client.get("/feedback").status_code == 405


def test_web_feedback_is_rate_limited_per_visitor(tmp_path):
    _, client = web(tmp_path, per_hour=2)
    for i in range(3):
        cid = check_id_of(client.post("/check", data={"text": SCAM}).text)
        r = client.post("/feedback", data={"check_id": cid, "correct": "yes"})
    assert r.status_code == 429 and len(rows(tmp_path)) == 2


def test_web_expired_check_id(tmp_path):
    clock = Clock()
    _, client = web(tmp_path, clock)
    cid = check_id_of(client.post("/check", data={"text": SCAM}).text)
    clock.now += 4000
    assert client.post("/feedback", data={"check_id": cid, "correct": "yes"}).status_code == 410
    assert rows(tmp_path) == []


def test_web_without_database_shows_nothing(tmp_path):
    client = TestClient(create_web(ScamGuardService(), WebSettings()))
    html = client.post("/check", data={"text": SCAM}).text
    assert "/feedback" not in html and client.post("/feedback", data={"check_id": "x" * 22, "correct": "yes"}).status_code == 404


def test_privacy_page_describes_exactly_the_fields(tmp_path):
    from scamguard.web.app import Disclosures

    service = make_service(tmp_path)
    page = TestClient(create_web(service, WebSettings(disclosures=Disclosures()))).get("/privacy").text
    assert "Was this right?" in page and "never save your message" in page and "the day only" in page
    plain = TestClient(create_web(ScamGuardService(), WebSettings())).get("/privacy").text
    assert "Was this right?" not in plain and "There is no database" in plain


# ---- API ------------------------------------------------------------------------------------

def api(tmp_path, clock=None, api_keys=(), **kw):
    service = make_service(tmp_path, clock, ai_channels={"api"}, **kw)
    return service, TestClient(create_api(service, ApiSettings(api_keys=api_keys)))


def test_api_check_returns_check_id_and_feedback_is_stored(tmp_path):
    _, client = api(tmp_path)
    body = client.post("/v1/check", json={"text": SCAM, "country": "GB"}).json()
    assert re.fullmatch(r"[A-Za-z0-9_-]{16,32}", body["check_id"])
    r = client.post("/v1/feedback", json={"check_id": body["check_id"], "correct": False})
    assert r.status_code == 200 and r.json() == {"status": "done"}
    (row,) = rows(tmp_path)
    assert row[1:6] == ("likely_scam", "bank_or_kyc", "en", "api", "GB") and row[-1] == 0


def test_api_one_per_check_and_validation(tmp_path):
    _, client = api(tmp_path)
    cid = client.post("/v1/check", json={"text": SCAM}).json()["check_id"]
    for bad in ({"check_id": cid, "correct": "yes"}, {"check_id": cid}, {"correct": True}, [1], {"check_id": 5, "correct": True}):
        assert client.post("/v1/feedback", json=bad).status_code == 400
    assert client.post("/v1/feedback", content=b"{nope", headers={"Content-Type": "application/json"}).status_code == 400
    assert client.post("/v1/feedback", json={"check_id": cid, "correct": True}).status_code == 200
    assert client.post("/v1/feedback", json={"check_id": cid, "correct": True}).status_code == 404
    assert len(rows(tmp_path)) == 1
    assert client.post("/v1/feedback", json={"check_id": "a" * 22, "correct": True}).json()["status"] == "error"


def test_api_requires_key_when_keys_are_set(tmp_path):
    _, client = api(tmp_path, api_keys=("k1",))
    h = {"X-API-Key": "k1"}
    cid = client.post("/v1/check", json={"text": SCAM}, headers=h).json()["check_id"]
    assert client.post("/v1/feedback", json={"check_id": cid, "correct": True}).status_code == 401
    assert client.post("/v1/feedback", json={"check_id": cid, "correct": True}, headers=h).status_code == 200


def test_api_rate_limit_and_expiry(tmp_path):
    clock = Clock()
    _, client = api(tmp_path, clock, per_hour=1)
    a = client.post("/v1/check", json={"text": SCAM}).json()["check_id"]
    b = client.post("/v1/check", json={"text": SCAM}).json()["check_id"]
    assert client.post("/v1/feedback", json={"check_id": a, "correct": True}).status_code == 200
    assert client.post("/v1/feedback", json={"check_id": b, "correct": True}).status_code == 429
    clock.now += 4000
    assert client.post("/v1/feedback", json={"check_id": b, "correct": True}).status_code == 404


def test_api_off_by_default():
    client = TestClient(create_api(ScamGuardService(ai_channels={"api"}), ApiSettings()))
    assert "check_id" not in client.post("/v1/check", json={"text": SCAM}).json()
    assert client.post("/v1/feedback", json={"check_id": "a" * 22, "correct": True}).status_code == 404


# ---- WhatsApp -------------------------------------------------------------------------------

def sent_payloads(reply: Reply) -> list[dict]:
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={})

    sender = WhatsAppSender(WhatsAppSettings("v", "s", "tok", "123"), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    asyncio.run(sender.send_reply("1647", reply))
    return seen


def test_whatsapp_scam_verdict_keeps_its_three_follow_up_buttons(tmp_path):
    reply = verdict(make_service(tmp_path), channel="whatsapp")
    assert len(reply.buttons) == 3 and len(reply.feedback) == 2
    (payload,) = sent_payloads(reply)
    buttons = payload["interactive"]["action"]["buttons"]
    assert [b["reply"]["id"] for b in buttons] == [k for k, _ in reply.buttons]
    assert "Was this check right?" not in payload["interactive"]["body"]["text"]


def test_whatsapp_follow_up_answer_carries_the_two_feedback_buttons(tmp_path):
    service = make_service(tmp_path)
    verdict(service, channel="whatsapp")
    answer = tap(service, "fu:what", channel="whatsapp")
    (payload,) = sent_payloads(answer)
    buttons = payload["interactive"]["action"]["buttons"]
    assert len(buttons) == 2 and all(len(b["reply"]["title"]) <= 20 for b in buttons)
    assert [b["reply"]["title"] for b in buttons] == ["Yes, right", "No, wrong"]
    assert all(len(b["reply"]["id"]) <= 256 and b["reply"]["id"].startswith("fb:") for b in buttons)
    assert payload["interactive"]["body"]["text"].endswith("Was this check right?")
    assert len(payload["interactive"]["body"]["text"]) <= 1024


def test_whatsapp_calm_verdict_gets_feedback_buttons_directly(tmp_path):
    reply = verdict(make_service(tmp_path), CALM, channel="whatsapp")
    (payload,) = sent_payloads(reply)
    assert len(payload["interactive"]["action"]["buttons"]) == 2


def test_whatsapp_long_body_sends_text_then_question(tmp_path):
    reply = Reply("x" * 1500, feedback=fb.buttons("A" * 22), feedback_ask="Was this check right?")
    first, second = sent_payloads(reply)
    assert first["type"] == "text" and second["interactive"]["body"]["text"] == "Was this check right?"


def test_whatsapp_button_tap_goes_through_the_webhook(tmp_path):
    import hashlib
    import hmac

    from scamguard.channels.whatsapp_app import create_app as create_wa

    sent = []

    class Sender:
        async def send_reply(self, to, reply):
            sent.append(reply)

        async def download_media(self, media_id):
            return None

    service = make_service(tmp_path)
    secret = "s3cret"
    client = TestClient(create_wa(service, WhatsAppSettings("v", secret), Sender()))

    def post(message):
        raw = json.dumps({"entry": [{"changes": [{"value": {"messages": [message]}}]}]}).encode()
        sig = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        client.post("/webhook", content=raw, headers={"X-Hub-Signature-256": sig})

    post({"from": "16475550142", "id": "m1", "type": "text", "text": {"body": SCAM}})
    post({"from": "16475550142", "id": "m2", "type": "interactive",
          "interactive": {"button_reply": {"id": "fu:report", "title": "How to report"}}})
    feedback_button = sent[1].feedback[1][0]
    post({"from": "16475550142", "id": "m3", "type": "interactive",
          "interactive": {"button_reply": {"id": feedback_button, "title": "No, wrong"}}})
    assert "only your answer" in sent[2].text
    (row,) = rows(tmp_path)
    assert row[4] == "whatsapp" and row[5] == "CA" and row[-1] == 0


# ---- Telegram -------------------------------------------------------------------------------

def test_telegram_keyboard_has_follow_ups_then_one_feedback_row(tmp_path):
    reply = verdict(make_service(tmp_path))
    rows_ = keyboard(reply).inline_keyboard
    assert [len(r) for r in rows_] == [1, 1, 1, 2]
    assert [b.text for b in rows_[-1]] == ["Yes, right", "No, wrong"]
    assert all(len(b.callback_data.encode()) <= 64 for r in rows_ for b in r)


def test_telegram_calm_verdict_has_only_the_feedback_row(tmp_path):
    rows_ = keyboard(verdict(make_service(tmp_path), CALM)).inline_keyboard
    assert [len(r) for r in rows_] == [2]


def test_telegram_feedback_buttons_are_routed_and_stored(tmp_path):
    from telegram import Update
    from telegram.ext import CallbackQueryHandler

    service = make_service(tmp_path)
    app = build_application(service, "123456:TEST-TOKEN-not-real")
    handler = next(h for h in app.handlers[0] if isinstance(h, CallbackQueryHandler))
    yes = verdict(service).feedback[0][0]
    assert handler.pattern.match(yes) and handler.pattern.match("fu:what")
    asyncio.run(_tap_telegram(handler, yes))
    assert len(rows(tmp_path)) == 1 and rows(tmp_path)[0][4] == "telegram"


async def _tap_telegram(handler, data):
    replies, edits = [], []

    class Message:
        chat_id = 1
        reply_markup = SimpleNamespace(inline_keyboard=[[SimpleNamespace(callback_data=data)]])

        async def reply_text(self, text, **kw):
            replies.append(text)

        async def edit_reply_markup(self, markup):
            edits.append(markup)

    async def answer():
        return None

    query = SimpleNamespace(data=data, message=Message(), from_user=SimpleNamespace(id=1), answer=answer)
    await handler.callback(SimpleNamespace(callback_query=query), None)
    assert replies and "only your answer" in replies[0] and edits == [None]


# ---- admin report ---------------------------------------------------------------------------

def test_admin_report_counts_and_accuracy(tmp_path):
    store = fb.FeedbackStore(tmp_path / "f.db")
    from datetime import date

    rec = fb.CheckRecord("likely_scam", "bank_or_kyc", "en", "web", "IN", ("asks_for_otp",), False)
    other = fb.CheckRecord("no_red_flags", "", "hi", "whatsapp", "", (), False)
    for correct in (True, True, False):
        store.add(rec, correct, date(2026, 3, 5))
    store.add(other, True, date(2026, 3, 6))
    store.add(rec, False, date(2026, 4, 1))  # outside the range
    store.close()
    out, err = io.StringIO(), io.StringIO()
    code = admin_run(["feedback", "report", "--from", "2026-03-01", "--to", "2026-03-31",
                      "--feedback-db", str(tmp_path / "f.db")], out, err)
    assert code == 0
    table, summary = out.getvalue().split("\n\n")
    parsed = list(csv.DictReader(io.StringIO(table)))
    assert {(r["verdict"], r["correct"], r["n"]) for r in parsed} == {
        ("likely_scam", "yes", "2"), ("likely_scam", "no", "1"), ("no_red_flags", "yes", "1")}
    assert list(csv.DictReader(io.StringIO(summary))) == [
        {"answers": "4", "right": "3", "wrong": "1", "accuracy_percent": "75.0"}]


def test_admin_report_errors_are_plain(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    assert admin_run(["feedback", "report", "--feedback-db", str(tmp_path / "none.db")], out, err) == 1
    store = fb.FeedbackStore(tmp_path / "f.db")
    store.close()
    assert admin_run(["feedback", "report", "--from", "nope", "--feedback-db", str(tmp_path / "f.db")], out, err) == 1
    assert admin_run(["feedback", "report", "--feedback-db", str(tmp_path / "f.db")], out, err) == 0
    assert "accuracy_percent" in out.getvalue()
