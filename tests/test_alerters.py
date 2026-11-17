"""v0.4 alerts: SMTP mailer, email/ntfy/digest alerters, build_alerter."""

import pytest

from scamguard import mailer
from scamguard.mailer import SmtpMailer, SmtpSettings, build_message


# ---- mailer -------------------------------------------------------------------

class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=None, context=None):
        self.commands, self.kind = [("CONNECT", host, port)], type(self).__name__
        self.sent = None
        FakeSMTP.instances.append(self)

    def starttls(self, context=None):
        assert context is not None
        self.commands.append(("STARTTLS",))

    def login(self, user, password):
        self.commands.append(("LOGIN", user))

    def send_message(self, message, from_addr=None, to_addrs=None):
        self.commands.append(("SEND",))
        self.sent = (message, from_addr, to_addrs)

    def quit(self):
        self.commands.append(("QUIT",))


class FakeSMTPSSL(FakeSMTP):
    pass


@pytest.fixture()
def smtp(monkeypatch):
    FakeSMTP.instances = []
    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(mailer.smtplib, "SMTP_SSL", FakeSMTPSSL)
    return FakeSMTP


def msg(**kw):
    args = dict(from_address="guard@example.org", to="a@b.org", subject="Hi", body="Body")
    args.update(kw)
    return build_message(**args)


async def test_smtp_uses_starttls_and_single_recipient(smtp):
    settings = SmtpSettings(host="smtp.example.org", from_address="guard@example.org", user="u", password="p")
    await SmtpMailer(settings).send(msg())
    server = smtp.instances[-1]
    names = [c[0] for c in server.commands]
    assert server.kind == "FakeSMTP"
    assert names.index("STARTTLS") < names.index("LOGIN") < names.index("SEND")
    assert server.sent[2] == ["a@b.org"] and server.sent[1] == "guard@example.org"


async def test_smtp_ssl_on_465(smtp, monkeypatch):
    settings = SmtpSettings.from_env({"SMTP_HOST": "h", "SMTP_PORT": "465", "SMTP_USER": "u", "SMTP_PASSWORD": "p"})
    assert settings.security == "ssl" and settings.from_address == "u"
    await SmtpMailer(settings).send(msg())
    server = smtp.instances[-1]
    assert server.kind == "FakeSMTPSSL"
    assert "STARTTLS" not in [c[0] for c in server.commands]


def test_smtp_settings_defaults_and_none():
    assert SmtpSettings.from_env({}) is None
    s = SmtpSettings.from_env({"SMTP_HOST": "h", "IMAP_USER": "me@x.org", "IMAP_PASSWORD": "pw"})
    assert (s.port, s.user, s.password, s.from_address, s.security) == (587, "me@x.org", "pw", "me@x.org", "starttls")


def test_build_message_headers():
    m = msg(in_reply_to="<orig@x>", extra_headers={"X-Test": "1"})
    assert m["Auto-Submitted"] == "auto-generated" and m["X-Auto-Response-Suppress"] == "All"
    assert m["Message-ID"] and m["Date"] and m["In-Reply-To"] == "<orig@x>" and m["References"] == "<orig@x>"
    assert m["X-Test"] == "1" and m.get_content_type() == "text/plain"
    assert "@example.org" in m["Message-ID"]


def test_header_injection_is_stripped():
    m = msg(subject="Hello\r\nBcc: x@y")
    assert m["Bcc"] is None and "\n" not in m["Subject"]
    m = msg(in_reply_to="<a@b>\r\nBcc: z@y")
    assert m["Bcc"] is None


def test_multiple_recipients_rejected():
    for bad in ("a@b.org, c@d.org", "a@b.org;c@d.org", "a@b.org c@d.org", "a@b@c.org", "nobody"):
        with pytest.raises(ValueError):
            msg(to=bad)


# ---- alerters ------------------------------------------------------------------

import asyncio
import json
import logging
from datetime import datetime

import httpx

from scamguard.inbox.alerters import (
    DigestAlerter, EmailAlerter, MultiAlerter, NtfyAlerter, build_alerter,
)
from scamguard.inbox.alerts import NoAlerter, TelegramAlerter, alert_title, format_alert, minimal_alert
from scamguard.inbox.checks import check_email
from scamguard.inbox.parse import parse_email
from tests.test_inbox import make as make_raw


class CaptureMailer:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(message)


async def real_alert(sender='"PayPal Service" <pay.pal@gmail.com>', subject="Verify at paypal-help.top/now", **kw):
    raw = make_raw(sender, subject=subject, html='<a href="https://paypal-review.top/x">www.paypal.com</a>', **kw)
    doc = parse_email(raw)
    return format_alert(doc, await check_email(doc))


async def test_minimal_alert_has_no_sender_or_subject():
    text = await real_alert()
    short = minimal_alert(text)
    assert short.startswith("🚨 Likely scam email") and len(short.splitlines()) == 2
    for absent in ("From:", "Subject:", "gmail", "paypal-help"):
        assert absent not in short
    assert alert_title(text) == "Likely scam email"


async def test_email_alerter_sends_defanged_text_to_owner_only():
    mailer_ = CaptureMailer()
    alerter = EmailAlerter(mailer_, "guard@example.org", "owner@example.org", "s3cret")
    await alerter.send(await real_alert())
    sent = mailer_.sent[0]
    body = sent.get_content()
    assert sent["To"] == "owner@example.org" and "https://" not in body
    assert sent["X-Family-Guard-Alert"].startswith("v1.") and sent["Auto-Submitted"] == "auto-generated"
    assert sent["Subject"] == "Family Guard: Likely scam email"
    assert alerter.is_own_alert(bytes(sent))


async def test_email_alert_never_contains_body():
    raw = make_raw('"PayPal" <pp.help@gmail.com>',
                   text="ZEBRA-SENTINEL-9731 verify at https://paypal-review.top/x")
    doc = parse_email(raw)
    alert = format_alert(doc, await check_email(doc))
    mailer_ = CaptureMailer()
    await EmailAlerter(mailer_, "g@example.org", "o@example.org", "k").send(alert)
    assert "ZEBRA-SENTINEL-9731" not in alert and "ZEBRA" not in mailer_.sent[0].get_content()


async def test_ntfy_minimal_by_default_and_full_opt_in():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={})

    text = await real_alert()
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await NtfyAlerter("longrandomtopic", token="tk_1", client=client).send(text)
    body = json.loads(seen[0].content)
    assert body["topic"] == "longrandomtopic" and body["title"] == "Family Guard"
    assert body["priority"] == 4 and body["tags"] == ["warning"]
    assert "From:" not in body["message"] and seen[0].headers["Authorization"] == "Bearer tk_1"
    assert str(seen[0].url) == "https://ntfy.sh"
    await NtfyAlerter("t", detail="full", client=client).send(text)
    assert "From:" in json.loads(seen[1].content)["message"] and "Authorization" not in seen[1].headers


def test_ntfy_rejects_plain_http():
    with pytest.raises(ValueError):
        NtfyAlerter("t", base_url="http://ntfy.example.org")
    NtfyAlerter("t", base_url="http://localhost:8081")
    NtfyAlerter("t", base_url="http://127.0.0.1:8081")


class Rec:
    def __init__(self, fail=False):
        self.sent, self.fail = [], fail

    async def send(self, text):
        if self.fail:
            raise httpx.ConnectError("offline")
        self.sent.append(text)


async def test_multi_alerter_one_failure_does_not_block_others():
    good = Rec()
    await MultiAlerter([Rec(fail=True), good]).send("hello")
    assert good.sent == ["hello"]


async def test_multi_alerter_all_fail_raises():
    with pytest.raises(RuntimeError):
        await MultiAlerter([Rec(fail=True), Rec(fail=True)]).send("x")


async def test_digest_buffers_then_flushes_once_per_day():
    clock = [datetime(2026, 1, 5, 9, 0)]
    inner = Rec()
    digest = DigestAlerter(inner, hour=18, now=lambda: clock[0])
    await digest.send("🚨 Likely scam email\n\nOne\n\nAct A")
    await digest.send("⚠️ Suspicious email\n\nTwo\n\nAct B")
    await digest.flush_if_due()
    assert inner.sent == []  # too early
    clock[0] = datetime(2026, 1, 5, 18, 5)
    await digest.flush_if_due()
    assert len(inner.sent) == 1 and inner.sent[0].startswith("Family Guard: 2 risky emails today")
    assert minimal_alert(inner.sent[0]).count("\n") == 1
    await digest.send("⚠️ Suspicious email\n\nThree")
    await digest.flush_if_due()
    assert len(inner.sent) == 1  # already flushed today
    clock[0] = datetime(2026, 1, 6, 19, 0)
    await digest.flush_if_due()
    assert len(inner.sent) == 2
    await digest.flush_if_due()  # empty buffer: nothing
    assert len(inner.sent) == 2


async def test_digest_caps_items():
    inner = Rec()
    digest = DigestAlerter(inner, now=lambda: datetime(2026, 1, 5, 20, 0))
    for i in range(DigestAlerter.MAX_ITEMS + 7):
        await digest.send(f"alert {i}")
    await digest.flush_if_due()
    assert "(and 7 more)" in inner.sent[0] and "57 risky emails" in inner.sent[0]
    assert "alert 50" not in inner.sent[0]


async def test_digest_keeps_buffer_when_send_fails():
    inner = Rec(fail=True)
    digest = DigestAlerter(inner, now=lambda: datetime(2026, 1, 5, 20, 0))
    await digest.send("alert one")
    await digest.flush_if_due()
    inner.fail = False
    await digest.flush_if_due()
    assert len(inner.sent) == 1 and "alert one" in inner.sent[0]
    await digest.send("forced")
    await digest.flush_if_due(force=True)
    assert len(inner.sent) == 2


def test_build_alerter_backward_compatible_telegram():
    assert isinstance(build_alerter({"TELEGRAM_BOT_TOKEN": "t", "TELEGRAM_ALERT_CHAT_ID": "1"}), TelegramAlerter)
    assert isinstance(build_alerter({"INBOX_ALERTS": "telegram", "TELEGRAM_BOT_TOKEN": "t",
                                     "TELEGRAM_ALERT_CHAT_ID": "1"}), TelegramAlerter)


def test_build_alerter_email_and_ntfy():
    env = {"INBOX_ALERTS": "email,ntfy", "SMTP_HOST": "smtp.example.org", "IMAP_USER": "me@example.org",
           "IMAP_PASSWORD": "pw", "NTFY_TOPIC": "abc"}
    alerter = build_alerter(env)
    assert isinstance(alerter, MultiAlerter) and callable(alerter.is_own_alert)
    only_email = build_alerter({**env, "INBOX_ALERTS": "email"})
    assert isinstance(only_email, EmailAlerter)
    digest = build_alerter({**env, "INBOX_ALERTS": "email", "INBOX_ALERT_EMAIL_MODE": "digest",
                            "INBOX_DIGEST_HOUR": "7"})
    assert isinstance(digest, DigestAlerter)


def test_build_alerter_none_without_config():
    assert isinstance(build_alerter({}), NoAlerter)
    assert isinstance(build_alerter({"TELEGRAM_BOT_TOKEN": "t"}), NoAlerter)  # chat id missing


def test_build_alerter_missing_setting_exits():
    with pytest.raises(SystemExit, match="NTFY_TOPIC"):
        build_alerter({"INBOX_ALERTS": "ntfy"})
    with pytest.raises(SystemExit, match="SMTP_HOST"):
        build_alerter({"INBOX_ALERTS": "email"})
    with pytest.raises(SystemExit, match="TELEGRAM_BOT_TOKEN"):
        build_alerter({"INBOX_ALERTS": "telegram"})
    with pytest.raises(SystemExit):
        build_alerter({"INBOX_ALERTS": "carrier-pigeon"})


async def test_alerters_log_no_content(caplog):
    caplog.set_level(logging.DEBUG)
    text = await real_alert('"PayPal" <secret.person@gmail.com>', "Very private subject")
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(500)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    multi = MultiAlerter([NtfyAlerter("topic-xyz-secret", client=client), Rec(fail=True)])
    with pytest.raises(RuntimeError):
        await multi.send(text)
    digest = DigestAlerter(Rec(fail=True), now=lambda: datetime(2026, 1, 5, 20, 0))
    await digest.send(text)
    await digest.flush_if_due()
    logged = " ".join(r.getMessage() for r in caplog.records)
    for secret in ("secret.person", "Very private", "topic-xyz-secret"):
        assert secret not in logged


# ---- wired into Inbox Guard ----------------------------------------------------------

from pathlib import Path

from scamguard.inbox.watcher import InboxGuard
from scamguard.models import Verdict
from tests.test_inbox import CLEAN, SCAM, FakeMailbox


async def test_own_alert_email_is_not_rechecked(tmp_path):
    mailer_ = CaptureMailer()
    alerter = EmailAlerter(mailer_, "me@example.org", "me@example.org", "s3cret")
    box = FakeMailbox({1: CLEAN})
    guard = InboxGuard(box, tmp_path / "s.json", alerter=alerter)
    await guard.poll_once()
    box.messages[2] = SCAM
    await guard.poll_once()
    assert len(mailer_.sent) == 1 and box.labels == [(2, "likely_scam")]
    box.messages[3] = bytes(mailer_.sent[0])  # the alert lands in the same inbox
    outcomes = await guard.poll_once()
    assert [(o.uid, o.verdict) for o in outcomes] == [(3, None)]
    assert len(mailer_.sent) == 1 and box.labels == [(2, "likely_scam")]


async def test_forged_alert_header_is_still_checked(tmp_path):
    mailer_ = CaptureMailer()
    alerter = EmailAlerter(mailer_, "me@example.org", "me@example.org", "s3cret")
    forged = make_raw('"PayPal" <pp.help@gmail.com>', text="Your account is limited.")
    forged = b"X-Family-Guard-Alert: v1.0011223344556677." + b"0" * 64 + b"\r\n" + forged
    assert not alerter.is_own_alert(forged)
    box = FakeMailbox({1: CLEAN})
    guard = InboxGuard(box, tmp_path / "s.json", alerter=alerter)
    await guard.poll_once()
    box.messages[2] = forged
    outcomes = await guard.poll_once()
    assert outcomes[0].verdict is Verdict.LIKELY_SCAM and box.labels == [(2, "likely_scam")]
    # a marker made with another secret is also a forgery
    other = EmailAlerter(CaptureMailer(), "me@example.org", "me@example.org", "different")
    await other.send("🚨 Likely scam email\n\nx\n\nact")
    assert not alerter.is_own_alert(bytes(other._mailer.sent[0]))


async def test_alert_fallback_needs_dmarc_pass_and_exact_shape():
    mailer_ = CaptureMailer()
    alerter = EmailAlerter(mailer_, "me@example.org", "me@example.org", "k")
    await alerter.send("🚨 Likely scam email\n\nx\n\nact")
    sent = mailer_.sent[0]
    del sent["X-Family-Guard-Alert"]  # a provider stripped our header
    assert not alerter.is_own_alert(bytes(sent))  # no DMARC pass yet
    sent["Authentication-Results"] = "mx.example.org; dmarc=pass header.from=example.org"
    assert alerter.is_own_alert(bytes(sent))
    del sent["Auto-Submitted"]
    assert not alerter.is_own_alert(bytes(sent))


async def test_once_mode_flushes_digest(tmp_path, monkeypatch):
    import scamguard.inbox.__main__ as cli

    inner = Rec()
    digest = DigestAlerter(inner, hour=23, now=lambda: datetime(2026, 1, 5, 8, 0))  # not yet due
    box = FakeMailbox({1: CLEAN})
    guard = InboxGuard(box, tmp_path / "s.json", alerter=digest)
    await guard.poll_once()
    box.messages[2] = SCAM
    outcomes = await cli._once(guard)
    assert outcomes[0].verdict is Verdict.LIKELY_SCAM
    assert len(inner.sent) == 1 and inner.sent[0].startswith("Family Guard: 1 risky email today")


def test_inbox_guard_has_no_reply_path():
    folder = Path(__file__).parent.parent / "scamguard" / "inbox"
    for path in folder.glob("*.py"):
        assert "emailin" not in path.read_text(), path.name
    mailbox_source = (folder / "mailbox.py").read_text()
    assert "smtplib" not in mailbox_source and "APPEND" not in mailbox_source


# ---- UidPoller -------------------------------------------------------------------------

async def test_commit_before_never_reprocesses_after_crash(tmp_path):
    from scamguard.inbox.watcher import Outcome, UidPoller, load_state

    class Crash(BaseException):
        pass

    class Poller(UidPoller):
        commit_before = True

        def __init__(self, *args, crash=False, **kw):
            super().__init__(*args, **kw)
            self.crash, self.handled = crash, []

        async def _check_one(self, uid):
            self.handled.append(uid)
            if self.crash:
                raise Crash()
            return Outcome(uid, None)

    box = FakeMailbox({1: CLEAN})
    await Poller(box, tmp_path / "s.json").poll_once()
    box.messages[2] = SCAM
    crashing = Poller(box, tmp_path / "s.json", crash=True)
    with pytest.raises(Crash):
        await crashing.poll_once()
    assert crashing.handled == [2] and load_state(tmp_path / "s.json").last_uid == 2
    restarted = Poller(box, tmp_path / "s.json")
    assert await restarted.poll_once() == [] and restarted.handled == []  # not retried
