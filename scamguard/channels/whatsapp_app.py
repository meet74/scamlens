"""WhatsApp adapter (WhatsApp Cloud API).

WhatsApp works the opposite way from Telegram polling: Meta CALLS US at a
public HTTPS address (a "webhook") whenever someone messages the bot's number.

Three things this file must get right:
1. Handshake  - Meta checks we own the address (GET /webhook).
2. Signature  - every POST is signed with our app secret. Anything unsigned
                or wrongly signed is rejected, so nobody can fake messages.
3. Speed      - answer 200 at once and do the work in the background,
                otherwise Meta re-sends the same message. We also remember
                message IDs so a repeat is answered only once.

Run:  uvicorn --factory scamguard.channels.whatsapp_app:create_app_from_env --port 8000

Policy note: Meta bans services whose primary function is AI in most markets,
and decides what that means. The AI vote is therefore OFF on WhatsApp unless
SCAMGUARD_AI_ON_WHATSAPP=true. Read the plan before turning it on.
"""

from __future__ import annotations

import hashlib
import hmac
import asyncio
import json
import logging
import os
from collections import OrderedDict
from dataclasses import dataclass, replace
from typing import Protocol

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, Response

from ..ai_judge import MAX_IMAGE_BYTES
from ..config import build_service
from ..models import IncomingMessage, Reply
from ..pipeline import ScamGuardService
from . import whatsapp_media as wm
from .whatsapp_media import MediaError, MediaTooLarge, SenderRateLimit, mask_number
from ..envfile import load as load_env

log = logging.getLogger(__name__)

MAX_WEBHOOK_BYTES = 1_000_000  # Meta webhook bodies are small JSON

WHATSAPP_MAX_BODY = 4096
WHATSAPP_MAX_BUTTON_BODY = 1024  # interactive messages allow less text


@dataclass(frozen=True)
class WhatsAppSettings:
    verify_token: str  # any secret string you choose; typed into Meta's dashboard
    app_secret: str  # from the Meta app dashboard; used to check signatures
    access_token: str = ""
    phone_number_id: str = ""
    graph_version: str = "v27.0"  # check Meta's docs for the current version
    graph_base: str = "https://graph.facebook.com"  # only changed to point tests at a fake Meta


class Sender(Protocol):
    async def send_reply(self, to: str, reply: Reply) -> None: ...

    async def download_media(self, media_id: str) -> bytes | None: ...


class WhatsAppSender:
    def __init__(self, settings: WhatsAppSettings, client: httpx.AsyncClient | None = None):
        self._settings = settings
        self._client = client or httpx.AsyncClient(timeout=10.0)

    @property
    def _auth(self) -> dict:
        return {"Authorization": f"Bearer {self._settings.access_token}"}

    async def _post(self, payload: dict) -> None:
        s = self._settings
        response = await self._client.post(
            f"{s.graph_base.rstrip('/')}/{s.graph_version}/{s.phone_number_id}/messages",
            headers=self._auth,
            json={"messaging_product": "whatsapp", "to": payload.pop("to"), **payload},
        )
        response.raise_for_status()

    async def send_text(self, to: str, body: str) -> None:
        await self._post({"to": to, "type": "text",
                          "text": {"body": body[:WHATSAPP_MAX_BODY], "preview_url": False}})

    async def send_reply(self, to: str, reply: Reply) -> None:
        """Send text, or text with up to three reply buttons.

        WhatsApp allows three reply buttons per message and the verdict already uses all
        three for the follow-ups. So "Was this right?" never competes with them: a verdict
        with follow-up buttons goes out as it is, and the two feedback buttons ride on the
        next message that has room (the answer to a follow-up button, or a verdict that
        has no follow-ups). See docs/FEEDBACK.md.
        """
        choices, body = reply.buttons, reply.text
        asking = False
        if not choices and reply.feedback:
            choices, asking = reply.feedback, True
            body = f"{body}\n\n{reply.feedback_ask}" if reply.feedback_ask else body
        if not choices:
            await self.send_text(to, reply.text)
            return
        if len(body) > WHATSAPP_MAX_BUTTON_BODY:  # long reply: text first, buttons after
            await self.send_text(to, reply.text)
            body = reply.feedback_ask if asking and reply.feedback_ask else "👇"
        await self._post({
            "to": to,
            "type": "interactive",
            "interactive": {
                "type": "button",
                "body": {"text": body},
                "action": {"buttons": [
                    {"type": "reply", "reply": {"id": key, "title": label[:20]}}
                    for key, label in choices[:3]
                ]},
            },
        })

    async def fetch_media(self, media_id: str, max_bytes: int) -> bytes:
        """Download one media file right away (its URL expires in about 5 minutes)."""
        return await wm.fetch_media(self._client, self._settings.graph_version, self._auth, media_id, max_bytes,
                                    base=self._settings.graph_base)

    async def download_media(self, media_id: str) -> bytes | None:
        """Older image-only helper: bytes, or None when too big or unavailable."""
        try:
            return await self.fetch_media(media_id, MAX_IMAGE_BYTES)
        except MediaError:
            return None


class SeenMessages:
    """Remember recent message IDs so a re-delivered webhook is answered once."""

    def __init__(self, capacity: int = 5000):
        self._ids: OrderedDict[str, None] = OrderedDict()
        self._capacity = capacity

    def first_time(self, message_id: str) -> bool:
        if message_id in self._ids:
            return False
        self._ids[message_id] = None
        if len(self._ids) > self._capacity:
            self._ids.popitem(last=False)
        return True


def signature_is_valid(app_secret: str, raw_body: bytes, header: str | None) -> bool:
    if not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(app_secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header.removeprefix("sha256="))


@dataclass(frozen=True)
class WaEvent:
    """One inbound WhatsApp message, sorted into what we should do about it."""

    sender: str
    message_id: str
    action: str  # "check" (run the pipeline), "help" (say what we accept) or "ignore"
    incoming: IncomingMessage | None = None
    media_kind: str = ""  # "image", "video", "audio", "document" or ""
    declared_size: int = 0  # file_size from the webhook, 0 if absent
    mime: str = ""
    voice: bool = False  # a recorded voice note (audio with "voice": true)


_SILENT_TYPES = {"sticker", "reaction", "system", "unknown", "ephemeral", "request_welcome", "button"}


def _int(value) -> int:
    try:
        return max(int(value or 0), 0)
    except (TypeError, ValueError):
        return 0


def parse_events(payload: dict) -> list[WaEvent]:
    """Webhook JSON -> events. Delivery statuses carry no "messages" and give nothing."""
    events: list[WaEvent] = []
    for entry in payload.get("entry", []) or []:
        for change in entry.get("changes", []) or []:
            value = change.get("value", {}) or {}
            for message in value.get("messages", []) or []:
                sender = str(message.get("from", ""))
                message_id = str(message.get("id", ""))
                if not sender or not message_id:
                    continue
                context = message.get("context", {}) or {}
                kind = message.get("type")

                def build(**fields) -> IncomingMessage:
                    return IncomingMessage(
                        channel="whatsapp", user_id=sender, message_id=message_id,
                        forwarded=bool(context.get("forwarded") or context.get("frequently_forwarded")),
                        frequently_forwarded=bool(context.get("frequently_forwarded")),
                        **{"text": "", **fields},
                    )

                if kind == "text":
                    body = (message.get("text") or {}).get("body", "") or ""
                    if body.strip():
                        events.append(WaEvent(sender, message_id, "check", build(text=body)))
                    else:
                        events.append(WaEvent(sender, message_id, "help"))
                elif kind == "interactive":
                    reply = (message.get("interactive") or {}).get("button_reply") or {}
                    button = str(reply.get("id", ""))
                    if button:
                        events.append(WaEvent(sender, message_id, "check", build(button=button)))
                    else:
                        events.append(WaEvent(sender, message_id, "ignore"))
                elif kind in ("image", "video", "audio", "document"):
                    media = message.get(kind) or {}
                    media_id = str(media.get("id", ""))
                    caption = media.get("caption", "") or ""
                    mime = wm.base_mime(media.get("mime_type", ""))
                    size = _int(media.get("file_size"))
                    voice = kind == "audio" and bool(media.get("voice"))
                    if not media_id:
                        events.append(WaEvent(sender, message_id, "ignore"))
                        continue
                    media_kind = kind
                    if kind == "document":
                        if mime.startswith("image/"):
                            media_kind = "image"  # a photo sent "as a file"
                        elif mime != "application/pdf":
                            events.append(WaEvent(sender, message_id, "help", build(text=caption)))
                            continue
                    elif kind == "video" and mime and mime not in wm.VIDEO_MIMES:
                        events.append(WaEvent(sender, message_id, "help", build(text=caption)))
                        continue
                    elif kind == "image" and mime and not mime.startswith("image/"):
                        events.append(WaEvent(sender, message_id, "help", build(text=caption)))
                        continue
                    fields = {"text": caption, "media_id": media_id, "media_kind": media_kind}
                    if media_kind == "audio":
                        fields["audio_mime"] = str(media.get("mime_type", ""))
                    events.append(WaEvent(sender, message_id, "check", build(**fields),
                                          media_kind=media_kind, declared_size=size, mime=mime, voice=voice))
                elif kind in _SILENT_TYPES:
                    events.append(WaEvent(sender, message_id, "ignore"))
                else:  # location, contacts, anything new: say what we can check
                    events.append(WaEvent(sender, message_id, "help"))
    return events


def parse_webhook(payload: dict) -> list[tuple[IncomingMessage | None, str, str]]:
    """Webhook JSON -> list of (message or None, sender, message_id).

    None means "nothing to check" (ignored or unsupported). Kept for callers
    that only need the simple shape; the app itself uses parse_events.
    """
    return [(e.incoming if e.action == "check" else None, e.sender, e.message_id)
            for e in parse_events(payload)]


_BYTES_FIELD = {"image": "image", "video": "video", "audio": "audio", "document": "document"}


class _SenderDownloader:
    """Use the sender's own fetch_media, or adapt an older download_media(id)."""

    def __init__(self, sender):
        self._sender = sender

    async def fetch(self, media_id: str, max_bytes: int) -> bytes:
        fetch = getattr(self._sender, "fetch_media", None)
        if fetch:
            return await fetch(media_id, max_bytes)
        data = await self._sender.download_media(media_id)
        if not data:
            raise wm.MediaUnavailable("no data")
        if len(data) > max_bytes:
            raise MediaTooLarge("over limit")
        return data


def create_app(
    service: ScamGuardService,
    settings: WhatsAppSettings,
    sender: Sender | None = None,
    downloader=None,
    *,
    media_concurrency: int | None = None,
    rate_limit: SenderRateLimit | None = None,
) -> FastAPI:
    """`downloader` is anything with `async fetch(media_id, max_bytes) -> bytes`
    (raising MediaTooLarge / MediaGone / MediaUnavailable). Default: the sender's."""
    if not settings.app_secret or not settings.verify_token:
        raise ValueError("WhatsApp needs both an app secret and a verify token.")
    sender = sender or WhatsAppSender(settings)
    downloader = downloader or _SenderDownloader(sender)
    seen = SeenMessages()
    limiter = rate_limit or SenderRateLimit(limit=10, window=600.0)
    if media_concurrency is None:
        try:
            media_concurrency = int(os.getenv("FG_WA_MEDIA_CONCURRENCY", "2"))
        except ValueError:
            media_concurrency = 2
    gate = asyncio.Semaphore(max(media_concurrency, 1))
    app = FastAPI(title="Family Guard - WhatsApp webhook", docs_url=None, redoc_url=None)

    async def say(to: str, text: str) -> None:
        await sender.send_reply(to, Reply(text))

    async def run_check(ev: WaEvent, incoming: IncomingMessage, lang: str) -> None:
        """Download (if media), check and reply. Caption text survives a failed download."""
        if ev.media_kind:
            limit = wm.MAX_BYTES[ev.media_kind]
            if ev.media_kind in wm.SLOW_KINDS:  # tell them first: this one takes a while
                try:
                    await say(ev.sender, wm.text(f"checking_{ev.media_kind}", lang))
                except Exception as exc:
                    log.warning("whatsapp progress message failed: %s", type(exc).__name__)
            async with gate:
                try:
                    data = await downloader.fetch(incoming.media_id, limit)
                except MediaTooLarge:
                    await say(ev.sender, wm.text("too_big", lang, limit=limit // wm.MB))
                    return
                except MediaError as exc:
                    log.warning("whatsapp media failed kind=%s who=%s err=%s",
                                ev.media_kind, mask_number(ev.sender), type(exc).__name__)
                    await say(ev.sender, wm.text("failed", lang))
                    if not incoming.text.strip():
                        return
                    incoming = replace(incoming, media_id="", media_kind="")
                else:
                    extra = {_BYTES_FIELD[ev.media_kind]: data}
                    incoming = replace(incoming, media_id="", **extra)
                reply = await service.handle(incoming)
            await sender.send_reply(ev.sender, reply)
            return
        await sender.send_reply(ev.sender, await service.handle(incoming))

    async def answer(ev: WaEvent) -> None:
        who = mask_number(ev.sender)
        try:
            incoming = ev.incoming
            lang = wm.pick_language(incoming.text if incoming else "", ev.sender)
            if not (incoming and incoming.button):  # follow-up buttons are not new checks
                verdict = limiter.hit(ev.sender)
                if verdict != "ok":
                    if verdict == "notice":
                        await say(ev.sender, wm.text("wait", lang))
                    return
            if ev.action == "help" or incoming is None:
                await say(ev.sender, wm.text("help_types", lang))
                return
            if ev.media_kind and ev.declared_size > wm.MAX_BYTES[ev.media_kind]:
                # Meta told us the size already: refuse without downloading.
                await say(ev.sender, wm.text("too_big", lang, limit=wm.MAX_BYTES[ev.media_kind] // wm.MB))
                return
            await run_check(ev, incoming, lang)
        except Exception as exc:
            # Log the kind of failure only: no message text, no phone number.
            detail = ""
            response = getattr(exc, "response", None)
            if response is not None:
                # Meta's error code and status only; never the request or message text.
                code = ""
                try:
                    err = (response.json() or {}).get("error") or {}
                    code = f" meta_code={err.get('code', '')}/{err.get('error_subcode', '')}"
                except Exception:
                    pass
                detail = f" status={response.status_code}{code}"
            log.error("whatsapp reply failed kind=%s who=%s err=%s%s", ev.media_kind or "text", who,
                      type(exc).__name__, detail)

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True}

    @app.get("/webhook")
    async def verify(request: Request) -> Response:
        q = request.query_params
        if q.get("hub.mode") == "subscribe" and hmac.compare_digest(
            q.get("hub.verify_token", ""), settings.verify_token
        ):
            return Response(content=q.get("hub.challenge", ""), media_type="text/plain")
        raise HTTPException(status_code=403, detail="verification failed")

    @app.post("/webhook")
    async def receive(request: Request, background: BackgroundTasks) -> dict:
        # Meta's webhook bodies are small JSON (media arrives by id, not inline).
        # Read at most 1 MB so an unsigned flood can't eat memory.
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_WEBHOOK_BYTES:
            raise HTTPException(status_code=413, detail="too large")
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_WEBHOOK_BYTES:
                raise HTTPException(status_code=413, detail="too large")
            chunks.append(chunk)
        raw = b"".join(chunks)
        if not signature_is_valid(settings.app_secret, raw, request.headers.get("X-Hub-Signature-256")):
            log.warning("whatsapp webhook rejected: bad signature (check WHATSAPP_APP_SECRET)")
            raise HTTPException(status_code=401, detail="bad signature")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="bad json")
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="bad json")
        events = parse_events(payload)
        for entry in payload.get("entry") or []:
            for change in (entry or {}).get("changes") or []:
                for st in ((change or {}).get("value") or {}).get("statuses") or []:
                    status = str((st or {}).get("status", ""))
                    codes = ",".join(str((e or {}).get("code", "")) for e in (st or {}).get("errors") or [])
                    if status == "failed":
                        log.warning("whatsapp delivery failed meta_codes=%s", codes or "none")
                    else:
                        log.info("whatsapp delivery status=%s", status or "unknown")
        log.info("whatsapp webhook received events=%d actions=%s", len(events),
                 ",".join(sorted({ev.action for ev in events})) or "none")
        for ev in events:
            if ev.action != "ignore" and seen.first_time(ev.message_id):
                background.add_task(answer, ev)
        return {"received": True}  # fast 200, work continues in the background

    return app


def create_app_from_env() -> FastAPI:
    load_env()  # fill unset settings from .env when run outside Docker
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines contain request URLs
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    try:
        settings = WhatsAppSettings(
            verify_token=os.environ["WHATSAPP_VERIFY_TOKEN"],
            app_secret=os.environ["WHATSAPP_APP_SECRET"],
            access_token=os.environ["WHATSAPP_ACCESS_TOKEN"],
            phone_number_id=os.environ["WHATSAPP_PHONE_NUMBER_ID"],
            graph_version=os.getenv("WHATSAPP_GRAPH_VERSION", "v27.0"),
            graph_base=os.getenv("WHATSAPP_GRAPH_BASE", "https://graph.facebook.com"),
        )
    except KeyError as missing:
        raise SystemExit(f"Missing setting {missing}. See .env.example.")
    return create_app(build_service(), settings)
