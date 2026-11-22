"""A small local fake of the Meta (WhatsApp Cloud) Graph API, for end-to-end tests.

It speaks the three calls Family Guard makes:

  GET  /{version}/{media_id}              -> {url, mime_type, sha256, file_size, id, messaging_product}
  GET  {url}                              -> the media bytes (Bearer token required)
  POST /{version}/{phone_number_id}/messages -> records the outgoing message

It also checks what Meta checks (and rejects with Meta-shaped errors): bearer
token, ``messaging_product``, text length (4096), interactive button count
(max 3), button title length (max 20) and interactive body length (max 1024).
Every accepted message and every media request is recorded for assertions.

Run it standalone (``python -m tests.e2e.fake_meta``) or use ``FakeMeta`` in a
background thread via ``serve_in_thread``.
"""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import socket
import threading
import time
from dataclasses import dataclass, field

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

PORT_RANGE = range(8093, 8100)  # the only ports e2e tests may use


@dataclass
class Media:
    data: bytes
    mime: str
    expire_first: int = 0  # the first N url fetches answer 404 (an expired url)
    delay: float = 0.0  # seconds before the bytes are sent
    url_fetches: int = 0
    meta_lookups: int = 0
    bytes_sent: int = 0
    declared_size: int | None = None  # lie about file_size in the metadata, if set


@dataclass
class Sent:
    seq: int
    at: float
    to: str
    kind: str  # "text" or "interactive"
    body: str
    buttons: list[tuple[str, str]] = field(default_factory=list)  # (id, title)
    raw: dict = field(default_factory=dict)


class FakeMeta:
    def __init__(self, access_token: str = "EAAG-test-token", phone_number_id: str = "106540352242922"):
        self.access_token = access_token
        self.phone_number_id = phone_number_id
        self.base = ""  # set once the server knows its port
        self.media: dict[str, Media] = {}
        self.sent: list[Sent] = []
        self.media_requests: list[tuple[str, str]] = []  # (kind, media id)
        self.rejected: list[str] = []  # bad calls seen (wrong token, invalid payload...)
        self.fail_sends = 0  # the next N outgoing messages answer HTTP 500
        self._seq = itertools.count(1)
        self._ids = itertools.count(1000)
        self._tokens: dict[str, str] = {}  # url token -> media id
        self.app = Starlette(routes=[
            Route("/lookaside/attachments/", self._download, methods=["GET"]),
            Route("/{version}/{media_id}", self._media_info, methods=["GET"]),
            Route("/{version}/{phone_number_id}/messages", self._messages, methods=["POST"]),
        ])

    # ---- test-side helpers -------------------------------------------------
    def add_media(self, data: bytes, mime: str, *, expire_first: int = 0, delay: float = 0.0,
                  declared_size: int | None = None) -> str:
        media_id = str(next(self._ids))
        self.media[media_id] = Media(data, mime, expire_first, delay, declared_size=declared_size)
        return media_id

    def reset(self) -> None:
        self.media.clear()
        self.sent.clear()
        self.media_requests.clear()
        self.rejected.clear()
        self._tokens.clear()

    def sent_to(self, number: str) -> list[Sent]:
        return [m for m in list(self.sent) if m.to == number]

    async def wait_for(self, number: str, count: int, timeout: float = 15.0, settle: float = 0.0) -> list[Sent]:
        """Wait until `count` messages went to `number`; then `settle` seconds more, to catch extras."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if len(self.sent_to(number)) >= count:
                break
            await asyncio.sleep(0.02)
        if settle:
            await asyncio.sleep(settle)
        return self.sent_to(number)

    # ---- the API -------------------------------------------------------------
    def _authorised(self, request: Request) -> bool:
        return request.headers.get("authorization", "") == f"Bearer {self.access_token}"

    @staticmethod
    def _error(status: int, message: str, code: int, kind: str = "OAuthException") -> JSONResponse:
        return JSONResponse({"error": {"message": message, "type": kind, "code": code,
                                       "fbtrace_id": "AbCdEf123"}}, status_code=status)

    async def _media_info(self, request: Request) -> Response:
        if not self._authorised(request):
            self.rejected.append("media info: bad token")
            return self._error(401, "Invalid OAuth access token.", 190)
        media_id = request.path_params["media_id"]
        item = self.media.get(media_id)
        if item is None:
            return self._error(404, "Unsupported get request. Object does not exist.", 100)
        item.meta_lookups += 1
        self.media_requests.append(("info", media_id))
        token = f"tok{next(self._seq)}"
        self._tokens[token] = media_id
        return JSONResponse({
            "messaging_product": "whatsapp",
            "url": f"{self.base}/lookaside/attachments/?mid={media_id}&ext=1700000000&hash={token}",
            "mime_type": item.mime,
            "sha256": hashlib.sha256(item.data).hexdigest(),
            "file_size": item.declared_size if item.declared_size is not None else len(item.data),
            "id": media_id,
        })

    async def _download(self, request: Request) -> Response:
        if not self._authorised(request):
            self.rejected.append("download: bad token")
            return self._error(401, "Invalid OAuth access token.", 190)
        media_id = self._tokens.get(request.query_params.get("hash", ""))
        item = self.media.get(media_id or "")
        if item is None:
            return Response(status_code=404)
        self.media_requests.append(("download", media_id))
        item.url_fetches += 1
        if item.expire_first > 0:
            item.expire_first -= 1
            self._tokens.pop(request.query_params["hash"], None)
            return Response(status_code=404)
        if item.delay:
            await asyncio.sleep(item.delay)
        item.bytes_sent += len(item.data)
        return Response(item.data, media_type=item.mime)

    async def _messages(self, request: Request) -> Response:
        if not self._authorised(request):
            self.rejected.append("messages: bad token")
            return self._error(401, "Invalid OAuth access token.", 190)
        if request.path_params["phone_number_id"] != self.phone_number_id:
            self.rejected.append("messages: wrong phone number id")
            return self._error(400, "Unsupported post request.", 100)
        try:
            payload = await request.json()
        except ValueError:
            self.rejected.append("messages: not json")
            return self._error(400, "Malformed JSON", 100)
        if self.fail_sends > 0:
            self.fail_sends -= 1
            return self._error(500, "An unexpected error has occurred.", 2, "OAuthException")
        problem = self._validate(payload)
        if problem:
            self.rejected.append(f"messages: {problem}")
            return self._error(400, problem, 100, "GraphMethodException")
        kind = payload["type"]
        if kind == "text":
            body, buttons = payload["text"]["body"], []
        else:
            action = payload["interactive"]["action"]["buttons"]
            body = payload["interactive"]["body"]["text"]
            buttons = [(b["reply"]["id"], b["reply"]["title"]) for b in action]
        seq = next(self._seq)
        self.sent.append(Sent(seq, time.monotonic(), payload["to"], kind, body, buttons, payload))
        return JSONResponse({
            "messaging_product": "whatsapp",
            "contacts": [{"input": payload["to"], "wa_id": payload["to"]}],
            "messages": [{"id": f"wamid.HBgM{seq:06d}"}],
        })

    @staticmethod
    def _validate(p: dict) -> str:
        if p.get("messaging_product") != "whatsapp":
            return "(#100) The parameter messaging_product is required."
        if not str(p.get("to", "")).isdigit():
            return "(#100) Invalid parameter: to"
        kind = p.get("type")
        if kind == "text":
            body = (p.get("text") or {}).get("body", "")
            if not body or len(body) > 4096:
                return "(#100) Invalid parameter: text.body must be 1-4096 characters"
        elif kind == "interactive":
            inter = p.get("interactive") or {}
            if inter.get("type") != "button":
                return "(#100) Unsupported interactive type"
            body = (inter.get("body") or {}).get("text", "")
            if not body or len(body) > 1024:
                return "(#131009) Parameter value is not valid: body.text must be 1-1024 characters"
            buttons = (inter.get("action") or {}).get("buttons") or []
            if not 1 <= len(buttons) <= 3:
                return "(#131009) Parameter value is not valid: 1-3 buttons"
            ids = set()
            for b in buttons:
                reply = b.get("reply") or {}
                if b.get("type") != "reply" or not reply.get("id") or not reply.get("title"):
                    return "(#131009) Parameter value is not valid: button reply"
                if len(reply["title"]) > 20 or len(reply["id"]) > 256:
                    return "(#131009) Parameter value is not valid: button title max 20 characters"
                if reply["id"] in ids:
                    return "(#131009) Parameter value is not valid: duplicate button id"
                ids.add(reply["id"])
        else:
            return f"(#100) Unsupported message type {kind}"
        return ""


def free_port() -> int:
    for port in PORT_RANGE:
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("no free port in 8093-8099")


class ServerThread:
    """Run any ASGI app under uvicorn (with lifespan) in a background thread."""

    def __init__(self, app, port: int):
        self.port = port
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                                                    access_log=False, lifespan="on"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "ServerThread":
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise RuntimeError("server did not start")
            time.sleep(0.02)
        return self

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def serve_in_thread(meta: FakeMeta) -> ServerThread:
    port = free_port()
    meta.base = f"http://127.0.0.1:{port}"
    return ServerThread(meta.app, port).start()


if __name__ == "__main__":  # manual use: python -m tests.e2e.fake_meta
    meta = FakeMeta()
    port = free_port()
    meta.base = f"http://127.0.0.1:{port}"
    print(f"fake Meta on {meta.base}  token={meta.access_token} phone_number_id={meta.phone_number_id}")
    uvicorn.run(meta.app, host="127.0.0.1", port=port)
