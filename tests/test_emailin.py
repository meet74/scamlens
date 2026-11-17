"""Email-in: trust (Authentication-Results), reply policy, forwards, responder."""

import email
from email import policy
from email.message import EmailMessage

import pytest

from scamguard.emailin.authres import AuthResults, parse_auth_results, sender_is_authenticated
from scamguard.emailin.policy import Decision, EmailInSettings, normalise, should_reply

GOOD_AUTH = "mx.example.org; spf=pass smtp.mailfrom=mum@family.example; dmarc=pass header.from=family.example"
SETTINGS = EmailInSettings(
    address="guard@example.org", authserv_id="mx.example.org",
    allowed_senders=frozenset({"mum@family.example"}),
    own_addresses=frozenset({"guard@example.org"}),
)


def inbound(sender="mum@family.example", to="guard@example.org", auth=GOOD_AUTH, **headers):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, "Is this real?"
    msg["Message-ID"] = "<abc@family.example>"
    if auth:
        msg["Authentication-Results"] = auth
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    msg.set_content("hello")
    return email.message_from_bytes(bytes(msg), policy=policy.default)


def decide(msg, **overrides):
    return should_reply(msg, EmailInSettings(**{**SETTINGS.__dict__, **overrides}))


def test_reply_allowed_for_authenticated_allowlisted_sender():
    assert decide(inbound()) == Decision(True, "ok", to="mum@family.example")
    assert decide(inbound("Mum <Mum+scams@family.example>", auth=GOOD_AUTH.replace("mum@", "mum+scams@"))).reply
    # a whole domain can be allowed
    assert decide(inbound("sis@family.example", auth=GOOD_AUTH),
                  allowed_senders=frozenset({"@family.example"})).reply


def test_no_reply_bad_from():
    assert decide(inbound("a@family.example, b@family.example")).reason == "bad_from"
    assert decide(inbound("not-an-address")).reason == "bad_from"
    assert decide(inbound("a@" + "x" * 250 + ".example")).reason == "bad_from"
    msg = inbound()
    del msg["From"]
    assert decide(msg).reason == "bad_from"


def test_no_reply_own_address():
    assert decide(inbound("guard@example.org")).reason == "own_address"
    assert decide(inbound("Guard+x@Example.org")).reason == "own_address"
    assert decide(inbound("me@family.example"), own_addresses=frozenset({"me@family.example"})).reason == "own_address"


def test_no_reply_auto_submitted():
    assert decide(inbound(Auto_Submitted="auto-replied")).reason == "auto_submitted"
    assert decide(inbound(Auto_Submitted="auto-generated")).reason == "auto_submitted"
    assert decide(inbound(Auto_Submitted="no")).reply


def test_no_reply_bulk():
    assert decide(inbound(Precedence="bulk")).reason == "bulk"
    assert decide(inbound(Precedence="Auto_Reply")).reason == "bulk"
    for header in ("List_Id", "List_Unsubscribe", "List_Post", "X_Auto_Response_Suppress", "X_Autoreply",
                   "X_Autorespond", "X_Loop", "X_Family_Guard_Reply", "X_Family_Guard_Alert"):
        assert decide(inbound(**{header: "x"})).reason == "bulk", header


def test_no_reply_null_sender():
    assert decide(inbound(Return_Path="<>")).reason == "null_sender"
    assert decide(inbound(Return_Path="<mum@family.example>")).reply


def test_no_reply_role_address():
    for sender in ("mailer-daemon@family.example", "postmaster@family.example", "no-reply@family.example",
                   "donotreply@family.example", "bounce-123@family.example", "x.noreply.y@family.example",
                   "notifications@family.example", "abuse@family.example"):
        assert decide(inbound(sender), open=True).reason == "role_address", sender


def test_no_reply_reply_to_ours():
    assert decide(inbound(In_Reply_To="<1.2.3.fg-reply@example.org>")).reason == "reply_to_ours"
    assert decide(inbound(References="<a@b> <1.2.3.fg-reply@example.org>")).reason == "reply_to_ours"


def test_no_reply_not_addressed_to_us():
    assert decide(inbound(to="someone@else.example")).reason == "not_addressed_to_us"
    assert decide(inbound(to="undisclosed@else.example", Delivered_To="guard@example.org")).reply  # bcc'd via Delivered-To
    assert decide(inbound(to="Guard+gb@example.org")).reply  # plus-tag still ours
    assert decide(inbound(to="x@else.example", Cc="guard@example.org")).reply


def test_no_reply_not_allowed():
    other = "stranger@elsewhere.example"
    auth = "mx.example.org; dmarc=pass header.from=elsewhere.example"
    assert decide(inbound(other, auth=auth)).reason == "not_allowed"
    assert decide(inbound(other, auth=auth), allowed_senders=frozenset()).reason == "not_allowed"
    assert decide(inbound(other, auth=auth), open=True).reply  # explicit open mode


def test_no_reply_auth_failed():
    assert decide(inbound(auth=None)).reason == "auth_failed"
    assert decide(inbound(auth="mx.example.org; spf=fail; dmarc=fail header.from=family.example")).reason == "auth_failed"
    assert decide(inbound(auth="mx.example.org; spf=none")).reason == "auth_failed"
    assert decide(inbound(auth=None), open=True).reason == "auth_failed"  # open does not skip authentication


def test_reply_goes_to_from_never_reply_to():
    decision = decide(inbound(Reply_To="attacker@evil.example"))
    assert decision.reply and decision.to == "mum@family.example"


def test_forged_lower_auth_header_is_ignored():
    msg = EmailMessage()
    msg["From"], msg["To"] = "mum@family.example", "guard@example.org"
    msg["Authentication-Results"] = "mx.example.org; dmarc=fail header.from=family.example"  # ours, on top
    msg["Authentication-Results"] = "mx.example.org; dmarc=pass header.from=family.example"  # the sender's forgery
    msg.set_content("x")
    parsed = email.message_from_bytes(bytes(msg), policy=policy.default)
    assert decide(parsed).reason == "auth_failed"


def test_wrong_authserv_id_fails_closed():
    forged = "evil.example; dmarc=pass header.from=family.example"
    assert decide(inbound(auth=forged)).reason == "auth_failed"
    assert not sender_is_authenticated(parse_auth_results(inbound(auth=forged)), "family.example", "mx.example.org")
    assert sender_is_authenticated(parse_auth_results(inbound(auth=forged)), "family.example", "EVIL.example")
    assert not sender_is_authenticated(parse_auth_results(inbound()), "family.example", "")


def test_dkim_pass_for_other_domain_is_not_enough():
    auth = "mx.example.org; dkim=pass header.d=attacker.example; spf=none"
    assert not sender_is_authenticated(parse_auth_results(inbound(auth=auth)), "family.example", "mx.example.org")
    good = "mx.example.org; dkim=pass header.d=mail.family.example"
    assert sender_is_authenticated(parse_auth_results(inbound(auth=good)), "family.example", "mx.example.org")


def test_spf_pass_unaligned_is_not_enough():
    auth = "mx.example.org; spf=pass smtp.mailfrom=bounce@mailer.attacker.example"
    assert not sender_is_authenticated(parse_auth_results(inbound(auth=auth)), "family.example", "mx.example.org")
    dmarc = "mx.example.org; dmarc=pass header.from=attacker.example"
    assert not sender_is_authenticated(parse_auth_results(inbound(auth=dmarc)), "family.example", "mx.example.org")


def test_gmail_style_auth_header_parses():
    auth = parse_auth_results(inbound("x@gmail.com", auth=(
        "mx.google.com; dkim=pass header.i=@gmail.com header.s=20230601 header.b=abc; "
        "spf=pass (google.com: domain of x@gmail.com designates 1.2.3.4 as permitted sender) "
        "smtp.mailfrom=x@gmail.com; dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com")))
    assert auth == AuthResults("mx.google.com", "pass", "gmail.com", ("gmail.com",), "pass", "gmail.com")
    assert sender_is_authenticated(auth, "gmail.com", "mx.google.com")


def test_normalise():
    assert normalise(" Mum+Tag@Gmail.COM ") == "mum@gmail.com"


# ---- step 9: forwarded mail ------------------------------------------------------------

from pathlib import Path

from scamguard.emailin.forwarded import extract_submission
from scamguard.inbox.checks import check_email
from scamguard.models import Verdict
from tests.test_inbox import qr_png

EVALS = Path(__file__).parent.parent / "evals"


def forwarder(body, sender='"PayPal Fan" <mum@gmail.com>', subject="Fwd: check this", html=None):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, "guard@example.org", subject
    msg["Message-ID"] = "<fwd1@gmail.com>"
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


async def run_check(raw):
    sub = extract_submission(raw)
    return sub, await check_email(sub.doc)


async def test_attached_forward_checks_original_sender():
    inner = email.message_from_bytes((EVALS / "emails" / "01_paypal_from_gmail.eml").read_bytes(),
                                     policy=policy.default)
    outer = forwarder("Mum here, is this real?", sender="mum@family.example")
    outer.add_attachment(inner)
    sub, result = await run_check(bytes(outer))
    assert sub.kind == "attached" and sub.doc.from_domain == "gmail.com"
    assert result.verdict is Verdict.LIKELY_SCAM
    assert "sender_impersonates_brand" in {s.code for s in result.signals}


async def test_eml_file_attachment_also_counts_as_attached():
    inner = (EVALS / "emails" / "01_paypal_from_gmail.eml").read_bytes()
    outer = forwarder("see attached", sender="mum@family.example")
    outer.add_attachment(inner, maintype="application", subtype="octet-stream", filename="Scam.eml")
    sub = extract_submission(bytes(outer))
    assert sub.kind == "attached" and sub.doc.from_domain == "gmail.com"


GMAIL_INLINE = """Is this real? Mum

---------- Forwarded message ---------
From: PayPal Service <help.desk@gmail.com>
Date: Mon, 5 Jan 2026 at 10:00
Subject: Your account is limited
To: Mum <mum@gmail.com>

Please verify your account at paypal-review.top/login now.
"""


async def test_gmail_inline_forward():
    sub, result = await run_check(bytes(forwarder(GMAIL_INLINE)))
    doc = sub.doc
    assert sub.kind == "inline" and (doc.from_name, doc.from_address, doc.from_domain) == (
        "PayPal Service", "help.desk@gmail.com", "gmail.com")
    assert doc.subject == "Your account is limited" and doc.text.startswith("Please verify")
    assert "Is this real" not in doc.text and doc.auth == {} and doc.reply_to_domain == ""
    assert result.verdict is Verdict.LIKELY_SCAM


OUTLOOK_INLINE = """FYI

*From:* PayPal Support [mailto:service.team@gmail.com]
*Sent:* Monday, January 5, 2026 10:00 AM
*To:* Mum
*Subject:* Action needed

Confirm your details today.
"""


async def test_outlook_inline_forward():
    sub, result = await run_check(bytes(forwarder(OUTLOOK_INLINE, subject="FW: Action needed")))
    doc = sub.doc
    assert sub.kind == "inline" and doc.from_address == "service.team@gmail.com"
    assert doc.from_name == "PayPal Support" and doc.subject == "Action needed"
    assert doc.text == "Confirm your details today."
    assert "sender_impersonates_brand" in {s.code for s in result.signals}


APPLE_INLINE = """Look at this

Begin forwarded message:

From: PayPal Service <pp.team@outlook.com>
Subject: Account limited
Date: 5 January 2026 at 10:00:00 GMT
To: Mum <mum@icloud.com>

Click to restore access.
"""


async def test_apple_inline_forward():
    sub, result = await run_check(bytes(forwarder(APPLE_INLINE, sender="mum@icloud.com")))
    assert sub.kind == "inline" and sub.doc.from_domain == "outlook.com" and sub.doc.subject == "Account limited"
    assert result.verdict is Verdict.LIKELY_SCAM


async def test_original_message_marker_and_quoted_lines():
    body = "hi\n\n> -----Original Message-----\n> From: Bank <alerts@bank-secure.top>\n> Subject: Hello\n>\n> Body here\n"
    sub = extract_submission(bytes(forwarder(body)))
    assert sub.kind == "inline" and sub.doc.from_domain == "bank-secure.top"
    # no marker at all, but a bare From:/Subject: block
    bare = "check:\nFrom: X <x@shop.example.com>\nSent: today\nSubject: Sale\n\nbuy now"
    assert extract_submission(bytes(forwarder(bare))).kind == "inline"


async def test_forwarder_is_never_treated_as_the_scammer():
    sub, result = await run_check(bytes(forwarder("lunch friday?", subject="Re: Fwd: lunch")))
    assert sub.kind == "plain" and sub.doc.from_address == "" and sub.doc.from_name == ""
    assert sub.doc.subject == "lunch"
    assert result.verdict is Verdict.NO_RED_FLAGS


async def test_screenshot_attachment_qr_is_checked():
    outer = forwarder("What is this?", sender="mum@family.example")
    outer.add_attachment(qr_png("https://sbi-kyc-update.top/login"), maintype="image", subtype="png", filename="s.png")
    sub, result = await run_check(bytes(outer))
    assert sub.kind == "plain" and not sub.empty
    assert result.verdict is Verdict.LIKELY_SCAM and result.qr_codes


async def test_empty_submission():
    sub = extract_submission(bytes(forwarder("", subject="Fwd:")))
    assert sub.empty and sub.kind == "plain"
    assert not extract_submission(bytes(forwarder("some text"))).empty


# ---- step 10: responder ----------------------------------------------------------------

import logging
import subprocess
import sys

from scamguard.emailin.__main__ import build_responder, build_settings
from scamguard.emailin.reply import SUBJECTS, compose_email_reply, country_for, empty_reply
from scamguard.emailin.responder import EmailInResponder
from scamguard.pipeline import RateLimiter
from tests.test_inbox import CLEAN, FakeIMAP, FakeMailbox

SENTINEL = "ZEBRA-SENTINEL-9731"
ORIGINAL_SUBJECT = "Original Secret Subject"


class FakeMailer:
    def __init__(self, fail=False):
        self.sent, self.fail = [], fail

    async def send(self, message):
        if self.fail:
            raise ConnectionError("smtp down")
        self.sent.append(message)


def forward_raw(sender="mum@family.example", body=None, subject="Fwd: " + ORIGINAL_SUBJECT, auth=None,
                msg_id="<f1@family.example>", **headers):
    domain = sender.rsplit("@", 1)[-1]
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"], msg["Message-ID"] = sender, "guard@example.org", subject, msg_id
    msg["Authentication-Results"] = auth or f"mx.example.org; dmarc=pass header.from={domain}"
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    msg.set_content(body or (
        "Is this real?\n\n---------- Forwarded message ---------\n"
        "From: PayPal Service <help.desk@gmail.com>\nSubject: " + ORIGINAL_SUBJECT + "\n\n"
        f"{SENTINEL} Your account is limited. Verify now at https://paypal-review.top/login today."))
    return bytes(msg)


async def make_responder(tmp_path, mailer=None, settings=None, ai=None, **kw):
    settings = settings or EmailInSettings(
        address="guard@example.org", authserv_id="mx.example.org",
        allowed_senders=frozenset({"@family.example", "@family.co.uk", "dad@home.example"}),
        own_addresses=frozenset({"guard@example.org"}))
    box = FakeMailbox({1: CLEAN})
    mailer = mailer or FakeMailer()
    responder = EmailInResponder(box, tmp_path / "state.json", mailer, settings, ai=ai, **kw)
    await responder.poll_once()  # first run starts from "now"
    return responder, box, mailer


async def test_forward_gets_one_plain_text_reply_with_verdict_and_reporting(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw("mum@family.co.uk")
    outcomes = await responder.poll_once()
    assert len(mailer.sent) == 1 and outcomes[0].verdict is Verdict.LIKELY_SCAM
    reply = mailer.sent[0]
    body = reply.get_content()
    assert reply.get_content_type() == "text/plain" and reply["To"] == "mum@family.co.uk"
    assert reply["Subject"] == SUBJECTS[Verdict.LIKELY_SCAM] and "Likely a scam" in body
    assert "0300 123 2040" in body and "/country" not in body  # .co.uk -> UK reporting advice
    assert reply["Auto-Submitted"] == "auto-replied" and reply["In-Reply-To"] == "<f1@family.example>"
    assert reply["X-Family-Guard-Reply"] == "1" and reply["Precedence"] == "auto_reply"
    assert ".fg-reply@" in reply["Message-ID"] and box.labels == []


async def test_reply_never_quotes_original(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw()
    await responder.poll_once()
    reply = mailer.sent[0]
    everything = bytes(reply).decode("utf-8", "replace")
    for forbidden in (SENTINEL, ORIGINAL_SUBJECT, "https://", "paypal-review.top", "help.desk", "gmail.com"):
        assert forbidden not in everything, forbidden
    assert reply["Subject"].startswith("Family Guard check:")


async def test_spoofed_sender_gets_no_reply(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw(auth="mx.example.org; spf=fail; dmarc=fail header.from=family.example")
    box.messages[3] = forward_raw(auth="evil.example; dmarc=pass header.from=family.example", msg_id="<f2@x>")
    await responder.poll_once()
    assert mailer.sent == []


async def test_autoreply_gets_no_reply(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw(Auto_Submitted="auto-replied")
    await responder.poll_once()
    assert mailer.sent == []


async def test_bounce_gets_no_reply(tmp_path):
    responder, box, mailer = await make_responder(tmp_path, settings=EmailInSettings(
        address="guard@example.org", authserv_id="mx.example.org", open=True))
    box.messages[2] = forward_raw("MAILER-DAEMON@family.example")
    box.messages[3] = forward_raw("mum@family.example", Return_Path="<>", msg_id="<b2@x>")
    await responder.poll_once()
    assert mailer.sent == []


async def test_our_own_reply_is_not_answered(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw()
    await responder.poll_once()
    sent = bytes(mailer.sent[0])
    box.messages[3] = sent  # our reply comes back to us
    # and a copy that was re-sent by a human from a third address, still threaded on our reply
    again = email.message_from_bytes(sent, policy=policy.default)
    del again["From"], again["To"], again["Auto-Submitted"], again["X-Family-Guard-Reply"], again["Precedence"], again["In-Reply-To"]
    again["From"], again["To"] = "dad@home.example", "guard@example.org"
    again["In-Reply-To"] = mailer.sent[0]["Message-ID"]
    box.messages[4] = bytes(again)
    await responder.poll_once()
    assert len(mailer.sent) == 1


async def test_per_sender_rate_limit_is_silent(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    for uid in range(2, 9):
        box.messages[uid] = forward_raw(msg_id=f"<m{uid}@x>")
    await responder.poll_once()
    assert len(mailer.sent) == 5  # per_sender_per_hour default: the rest got silence


async def test_daily_cap(tmp_path):
    settings = EmailInSettings(address="guard@example.org", authserv_id="mx.example.org",
                               allowed_senders=frozenset({"@family.example"}), max_replies_per_day=2)
    responder, box, mailer = await make_responder(tmp_path, settings=settings)
    for uid, who in enumerate(("a", "b", "c", "d"), 2):
        box.messages[uid] = forward_raw(f"{who}@family.example", msg_id=f"<d{uid}@x>")
    await responder.poll_once()
    assert len(mailer.sent) == 2


async def test_oversize_is_dropped_before_fetch(tmp_path):
    settings = EmailInSettings(address="guard@example.org", authserv_id="mx.example.org",
                               allowed_senders=frozenset({"@family.example"}), max_bytes=500)
    responder, box, mailer = await make_responder(tmp_path, settings=settings)
    box.messages[2] = forward_raw(body="x" * 2000)
    await responder.poll_once()
    assert 2 not in box.fetched and mailer.sent == []


async def test_restart_does_not_reply_twice(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw()
    await responder.poll_once()
    again = EmailInResponder(box, tmp_path / "state.json", mailer, responder.settings)
    await again.poll_once()
    await again.poll_once()
    assert len(mailer.sent) == 1


async def test_send_failure_is_not_retried_and_does_not_crash(tmp_path):
    mailer = FakeMailer(fail=True)
    responder, box, _ = await make_responder(tmp_path, mailer=mailer)
    box.messages[2] = forward_raw()
    box.messages[3] = forward_raw("dad@home.example", msg_id="<f3@x>")
    outcomes = await responder.poll_once()
    assert [o.verdict for o in outcomes] == [None, None]  # failed, and the next one still ran
    mailer.fail = False
    await EmailInResponder(box, tmp_path / "state.json", mailer, responder.settings).poll_once()
    assert mailer.sent == []  # never retried


def test_emailin_mailbox_is_read_only(monkeypatch):
    import scamguard.inbox.mailbox as mailbox

    monkeypatch.setattr(mailbox.imaplib, "IMAP4_SSL", FakeIMAP)
    responder = build_responder(ENV)
    responder.mailbox.open()
    responder.mailbox.label(9, "likely_scam")
    responder.mailbox.fetch(9)
    commands = FakeIMAP.instances[-1].commands
    assert any(c[0] == "SELECT" and c[2] is True for c in commands)
    assert not any(c[:2] == ("UID", "STORE") or c[0] == "CREATE" for c in commands)
    sent = " ".join(str(c) for c in commands)
    for forbidden in ("EXPUNGE", "\\\\Deleted", "MOVE", "COPY", "APPEND", "BODY[]"):
        assert forbidden not in sent.replace("BODY.PEEK[]", "")


async def test_emailin_logs_no_addresses_subjects_or_text(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw("secret.mum@family.example", subject="Fwd: Very private subject")
    box.messages[3] = forward_raw("secret.mum@family.example", Auto_Submitted="auto-replied", msg_id="<l2@x>")
    mailer.fail = True
    box.messages[4] = forward_raw("secret.mum@family.example", msg_id="<l3@x>")
    await responder.poll_once()
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "action=dropped reason=auto_submitted" in logged and "action=failed" in logged
    for secret in ("secret.mum", "family.example", "Very private", SENTINEL, "paypal-review", "help.desk", "guard@"):
        assert secret not in logged
    mailer.fail = False
    box.messages[5] = forward_raw("secret.mum@family.example", msg_id="<l4@x>")
    await responder.poll_once()
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "action=replied verdict=likely_scam signals=" in logged and "secret.mum" not in logged


ENV = {
    "EMAILIN_ENABLED": "true", "EMAILIN_ADDRESS": "guard@example.org", "EMAILIN_IMAP_USER": "guard@example.org",
    "EMAILIN_IMAP_PASSWORD": "pw", "EMAILIN_AUTHSERV_ID": "mx.example.org", "SMTP_HOST": "smtp.example.org",
    "EMAILIN_ALLOWED_SENDERS": "mum@family.example,@home.example",
}


def test_startup_refuses_same_mailbox_as_inbox_guard():
    with pytest.raises(SystemExit, match="own mailbox"):
        build_settings({**ENV, "IMAP_USER": "Guard@Example.org"})
    assert build_settings({**ENV, "IMAP_USER": "me@example.org"}).address == "guard@example.org"
    # Inbox Guard credentials are never a fallback
    broken = {k: v for k, v in ENV.items() if k != "EMAILIN_IMAP_PASSWORD"}
    with pytest.raises(SystemExit, match="EMAILIN_IMAP_PASSWORD"):
        build_settings({**broken, "IMAP_PASSWORD": "inbox-pw"})


def test_startup_refuses_open_relay_by_default():
    without_list = {k: v for k, v in ENV.items() if k != "EMAILIN_ALLOWED_SENDERS"}
    with pytest.raises(SystemExit, match="closed by default"):
        build_settings(without_list)
    assert build_settings({**without_list, "EMAILIN_OPEN": "true"}).open is True
    with pytest.raises(SystemExit, match="EMAILIN_ENABLED"):
        build_settings({**ENV, "EMAILIN_ENABLED": "false"})
    for missing in ("EMAILIN_ADDRESS", "EMAILIN_AUTHSERV_ID", "SMTP_HOST", "EMAILIN_IMAP_USER"):
        with pytest.raises(SystemExit, match=missing):
            build_settings({k: v for k, v in ENV.items() if k != missing})


async def test_empty_email_gets_help_reply(tmp_path):
    responder, box, mailer = await make_responder(tmp_path)
    box.messages[2] = forward_raw(body=" ", subject="Fwd:")
    await responder.poll_once()
    assert len(mailer.sent) == 1
    body = mailer.sent[0].get_content()
    assert "Forward as attachment" in body and mailer.sent[0]["Subject"] == empty_reply()[0]


async def test_dry_run_sends_nothing(tmp_path):
    responder, box, mailer = await make_responder(tmp_path, dry_run=True)
    box.messages[2] = forward_raw()
    outcomes = await responder.poll_once()
    assert mailer.sent == [] and outcomes[0].verdict is Verdict.LIKELY_SCAM


def test_country_for_order():
    msg = email.message_from_bytes(forward_raw(), policy=policy.default)
    base = EmailInSettings(address="guard@example.org", authserv_id="x")
    assert country_for(msg, "mum@family.example", base) == ""
    assert country_for(msg, "mum@family.co.uk", base) == "GB"
    assert country_for(msg, "mum@family.example", EmailInSettings(**{**base.__dict__, "default_country": "in"})) == "IN"
    plus = EmailInSettings(**{**base.__dict__, "plus_addressing": True, "default_country": "IN"})
    tagged = email.message_from_bytes(forward_raw().replace(b"To: guard@example.org", b"To: guard+ca@example.org"),
                                      policy=policy.default)
    assert country_for(tagged, "mum@family.co.uk", plus) == "CA"  # tag beats ccTLD and default
    assert country_for(msg, "mum@family.example", plus) == "IN"
    _, body = compose_email_reply(
        __import__("asyncio").run(check_email(extract_submission(forward_raw()).doc)), "", plus, "inline")
    assert "guard+gb@example.org" in body and len(body) <= 6000


def test_demo_forwards():
    import asyncio

    folder = EVALS / "forwards"
    subprocess.run([sys.executable, str(EVALS / "make_demo_forwards.py")], check=True, capture_output=True)
    settings = EmailInSettings(address="guard@example.org", authserv_id="mx.example.org", open=True)
    responder = EmailInResponder(None, Path("unused"), FakeMailer(), settings, dry_run=True)
    expected = {"01": "likely_scam", "02": "likely_scam", "03": "no_red_flags",
                "04": "auth_failed", "05": "auto_submitted"}
    for path in sorted(folder.glob("*.eml")):
        decision, reply, result = asyncio.run(responder.process(path.read_bytes()))
        want = expected[path.name[:2]]
        if want in ("auth_failed", "auto_submitted"):
            assert reply is None and decision.reason == want, path.name
        else:
            assert reply is not None and result.verdict.value == want, path.name
