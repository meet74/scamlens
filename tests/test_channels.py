"""Tests for the two channel adapters. No network: senders are faked."""

import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from scamguard.channels.telegram_bot import to_incoming
from scamguard.channels.whatsapp_app import WhatsAppSettings, create_app, parse_webhook
from scamguard.models import IncomingMessage
from scamguard.pipeline import ScamGuardService

SECRET = "test-app-secret"
SETTINGS = WhatsAppSettings(verify_token="my-verify-token", app_secret=SECRET)
SCAM = "This is your bank. Please share the OTP sent to your phone."


class FakeSender:
    def __init__(self, fail=False, media=None):
        self.sent, self.fail, self.media = [], fail, media
        self.buttons = []

    async def send_reply(self, to, reply):
        if self.fail:
            raise RuntimeError("token expired")
        self.sent.append((to, reply.text))
        self.buttons.append(reply.buttons)

    async def download_media(self, media_id):
        return self.media


def payload(message=None, statuses=None):
    value = {"messaging_product": "whatsapp"}
    if message:
        value["messages"] = [message]
    if statuses:
        value["statuses"] = statuses
    return {"object": "whatsapp_business_account", "entry": [{"changes": [{"field": "messages", "value": value}]}]}


def text_message(body=SCAM, message_id="wamid.1", **extra):
    return {"from": "14165550199", "id": message_id, "type": "text", "text": {"body": body}, **extra}


def post(client, data, secret=SECRET, signature=None):
    raw = json.dumps(data).encode()
    if signature is None:
        signature = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return client.post("/webhook", content=raw, headers={"X-Hub-Signature-256": signature, "Content-Type": "application/json"})


@pytest.fixture
def sender():
    return FakeSender()


@pytest.fixture
def client(sender):
    return TestClient(create_app(ScamGuardService(), SETTINGS, sender))


def test_w1_verification_handshake(client):
    ok = client.get("/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "my-verify-token", "hub.challenge": "12345"})
    assert ok.status_code == 200 and ok.text == "12345"
    bad = client.get("/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "guess", "hub.challenge": "12345"})
    assert bad.status_code == 403


def test_w2_bad_or_missing_signature_is_rejected(client, sender):
    assert post(client, payload(text_message()), secret="wrong-secret").status_code == 401
    assert post(client, payload(text_message()), signature="").status_code == 401
    assert sender.sent == []


def test_scam_text_gets_a_reply(client, sender):
    assert post(client, payload(text_message())).status_code == 200
    assert len(sender.sent) == 1
    to, body = sender.sent[0]
    assert to == "14165550199" and body.startswith("🚨")


def test_w3_duplicate_delivery_is_answered_once(client, sender):
    post(client, payload(text_message()))
    post(client, payload(text_message()))
    assert len(sender.sent) == 1


def test_w4_status_updates_are_ignored(client, sender):
    response = post(client, payload(statuses=[{"id": "wamid.1", "status": "delivered"}]))
    assert response.status_code == 200 and sender.sent == []


def test_w5_forwarded_flags_are_read():
    parsed = parse_webhook(payload(text_message(context={"frequently_forwarded": True})))
    message = parsed[0][0]
    assert message.forwarded and message.frequently_forwarded and message.channel == "whatsapp"


def test_w6_media_without_text_gets_a_friendly_reply(client, sender):
    post(client, payload({"from": "14165550199", "id": "wamid.2", "type": "audio", "audio": {"id": "m1"}}))
    # The fake has no media to give, so the download fails: a friendly note, no crash.
    assert "couldn't download" in sender.sent[-1][1]


def test_image_caption_is_checked(client, sender):
    post(client, payload({"from": "14165550199", "id": "wamid.3", "type": "image", "image": {"id": "m2", "caption": SCAM}}))
    assert sender.sent[-1][1].startswith("🚨")  # the caption is still checked if the photo can't be fetched


def test_w8_send_failure_does_not_crash():
    client = TestClient(create_app(ScamGuardService(), SETTINGS, FakeSender(fail=True)))
    assert post(client, payload(text_message())).status_code == 200


def test_malformed_payloads_do_not_crash(client, sender):
    assert post(client, {"entry": [{"changes": [{"value": {"messages": [{"type": "text"}]}}]}]}).status_code == 200
    assert post(client, {"entry": None}).status_code == 200
    assert post(client, ["not", "a", "dict"]).status_code == 400
    assert sender.sent == []


def test_app_refuses_to_start_without_secrets():
    with pytest.raises(ValueError):
        create_app(ScamGuardService(), WhatsAppSettings(verify_token="x", app_secret=""))


async def test_w10_same_verdict_on_both_channels():
    service = ScamGuardService()
    on_telegram = await service.handle(IncomingMessage("telegram", "a", SCAM))
    on_whatsapp = await service.handle(IncomingMessage("whatsapp", "b", SCAM))
    assert on_telegram == on_whatsapp


def test_telegram_message_conversion():
    user = SimpleNamespace(id=42)
    plain = SimpleNamespace(text="hello", caption=None, from_user=user, chat_id=42, message_id=7, forward_origin=None)
    forwarded = SimpleNamespace(text=None, caption="look at this", from_user=user, chat_id=42, message_id=8, forward_origin=object())
    photo_only = SimpleNamespace(text=None, caption=None, from_user=user, chat_id=42, message_id=9, forward_origin=None)
    assert to_incoming(plain) == IncomingMessage("telegram", "42", "hello", "7", False)
    assert to_incoming(forwarded).forwarded is True and to_incoming(forwarded).text == "look at this"
    assert to_incoming(photo_only) is None


def test_telegram_application_builds():
    from scamguard.channels.telegram_bot import build_application

    app = build_application(ScamGuardService(), "123456:TEST-TOKEN-not-real")
    assert len(app.handlers[0]) == 4


def test_every_service_command_is_routed_on_telegram():
    """Telegram sends commands to CommandHandlers only; a missing one is silently dropped."""
    from telegram.ext import CommandHandler

    from scamguard.channels.telegram_bot import build_application

    app = build_application(ScamGuardService(), "123456:TEST-TOKEN-not-real")
    routed = set().union(*(h.commands for h in app.handlers[0] if isinstance(h, CommandHandler)))
    assert {"start", "help", "privacy", "delete", "country", "myid"} <= routed
