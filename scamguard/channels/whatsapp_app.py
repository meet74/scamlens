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
import json
import logging
import os
from collections import OrderedDict
from dataclasses import dataclass
from typing import Protocol

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, Response

from dataclasses import replace

from ..ai_judge import MAX_IMAGE_BYTES
from ..config import build_service
from ..models import IncomingMessage, Reply
from ..pipeline import ScamGuardService

log = logging.getLogger(__name__)

WHATSAPP_MAX_BODY = 4096
WHATSAPP_MAX_BUTTON_BODY = 1024  # interactive messages allow less text


@dataclass(frozen=True)
class WhatsAppSettings:
    verify_token: str  # any secret string you choose; typed into Meta's dashboard
    app_secret: str  # from the Meta app dashboard; used to check signatures
    access_token: str = ""
    phone_number_id: str = ""
    graph_version: str = "v21.0"  # check Meta's docs for the current version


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
            f"https://graph.facebook.com/{s.graph_version}/{s.phone_number_id}/messages",
            headers=self._auth,
            json={"messaging_product": "whatsapp", "to": payload.pop("to"), **payload},
        )
        response.raise_for_status()

    async def send_text(self, to: str, body: str) -> None:
        await self._post({"to": to, "type": "text",
                          "text": {"body": body[:WHATSAPP_MAX_BODY], "preview_url": False}})

    async def send_reply(self, to: str, reply: Reply) -> None:
        if not reply.buttons:
            await self.send_text(to, reply.text)
            return
        body = reply.text
        if len(body) > WHATSAPP_MAX_BUTTON_BODY:  # long reply: text first, buttons after
            await self.send_text(to, body)
            body = "👇"
        await self._post({
            "to": to,
            "type": "interactive",
            "interactive": {
                "type": "button",
                "body": {"text": body},
                "action": {"buttons": [
                    {"type": "reply", "reply": {"id": key, "title": label[:20]}}
                    for key, label in reply.buttons[:3]
                ]},
            },
        })

    async def download_media(self, media_id: str) -> bytes | None:
        """Media arrives as an id: ask Meta for a short-lived URL, then fetch it."""
        s = self._settings
        meta = await self._client.get(f"https://graph.facebook.com/{s.graph_version}/{media_id}", headers=self._auth)
        meta.raise_for_status()
        info = meta.json()
        if int(info.get("file_size") or 0) > MAX_IMAGE_BYTES or not info.get("url"):
            return None
        media = await self._client.get(info["url"], headers=self._auth)
        media.raise_for_status()
        return media.content if len(media.content) <= MAX_IMAGE_BYTES else None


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


def parse_webhook(payload: dict) -> list[tuple[IncomingMessage | None, str, str]]:
    """Webhook JSON -> list of (message or None, sender, message_id).

    None means "something we can't read yet" (image, voice...). Delivery
    status updates carry no "messages" key and produce nothing.
    """
    found: list[tuple[IncomingMessage | None, str, str]] = []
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
                text, media_id, button = "", "", ""
                if kind == "text":
                    text = (message.get("text") or {}).get("body", "")
                elif kind == "interactive":
                    reply = (message.get("interactive") or {}).get("button_reply") or {}
                    button = str(reply.get("id", ""))
                elif kind in ("image", "video", "document"):
                    media = message.get(kind) or {}
                    text = media.get("caption", "") or ""
                    is_image = kind == "image" or str(media.get("mime_type", "")).startswith("image/")
                    if is_image:
                        media_id = str(media.get("id", ""))
                if text or media_id or button:
                    found.append((
                        IncomingMessage(
                            channel="whatsapp",
                            user_id=sender,
                            text=text,
                            message_id=message_id,
                            forwarded=bool(context.get("forwarded") or context.get("frequently_forwarded")),
                            frequently_forwarded=bool(context.get("frequently_forwarded")),
                            media_id=media_id,
                            button=button,
                        ),
                        sender,
                        message_id,
                    ))
                else:
                    found.append((None, sender, message_id))
    return found


def create_app(service: ScamGuardService, settings: WhatsAppSettings, sender: Sender | None = None) -> FastAPI:
    if not settings.app_secret or not settings.verify_token:
        raise ValueError("WhatsApp needs both an app secret and a verify token.")
    sender = sender or WhatsAppSender(settings)
    seen = SeenMessages()
    app = FastAPI(title="Family Guard - WhatsApp webhook", docs_url=None, redoc_url=None)

    async def answer(incoming: IncomingMessage | None, to: str) -> None:
        try:
            if incoming and incoming.media_id:
                image = await sender.download_media(incoming.media_id)
                incoming = replace(incoming, image=image, media_id="") if image else (
                    incoming if incoming.text else None)
            reply = await service.handle(incoming) if incoming else service.unsupported_reply()
            await sender.send_reply(to, reply)
        except Exception as exc:
            # Log the kind of failure only: no message text, no phone number.
            log.error("whatsapp reply failed: %s", type(exc).__name__)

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
        raw = await request.body()
        if not signature_is_valid(settings.app_secret, raw, request.headers.get("X-Hub-Signature-256")):
            raise HTTPException(status_code=401, detail="bad signature")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="bad json")
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="bad json")
        for incoming, to, message_id in parse_webhook(payload):
            if seen.first_time(message_id):
                background.add_task(answer, incoming, to)
        return {"received": True}  # fast 200, work continues in the background

    return app


def create_app_from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        settings = WhatsAppSettings(
            verify_token=os.environ["WHATSAPP_VERIFY_TOKEN"],
            app_secret=os.environ["WHATSAPP_APP_SECRET"],
            access_token=os.environ["WHATSAPP_ACCESS_TOKEN"],
            phone_number_id=os.environ["WHATSAPP_PHONE_NUMBER_ID"],
            graph_version=os.getenv("WHATSAPP_GRAPH_VERSION", "v21.0"),
        )
    except KeyError as missing:
        raise SystemExit(f"Missing setting {missing}. See .env.example.")
    return create_app(build_service(), settings)
