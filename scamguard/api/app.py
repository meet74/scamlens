"""The public JSON API. See docs/API.md for the contract.

    client -> POST /v1/check -> ScamGuardService.check() -> JSON verdict

Rules this file keeps (the same spirit as the web app):
* Nothing submitted is stored. Bytes live in memory for the length of the check.
  Job results hold only the verdict JSON.
* Uploads are identified by their first bytes, never by filename or declared type.
* A URL in the input is only text. It is never fetched here.
* Logs get counts, status codes and timings. Never content, file bytes or URLs.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import secrets
import time
from dataclasses import dataclass

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette import formparsers
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.cors import CORSMiddleware

from .. import __version__
from ..countries import parse_country
from ..images import MAX_IMAGE_PIXELS, image_too_large
from ..reply import media_note_text
from ..models import IncomingMessage
from ..pipeline import MAX_TEXT_CHARS, RateLimiter, ScamGuardService
from ..web.security import SecurityHeaders, client_key
from .jobs import JobStore
from .render import build_response
from .sniff import LIMITS, MB, sniff

log = logging.getLogger("scamguard.api")

MAX_BODY = 17 * MB  # biggest allowed file (16 MB) plus form fields
MAX_JSON_BYTES = 256 * 1024
CHANNEL = "api"
DEFAULT_COUNTRY = "IN"
SOURCES = {"extension-gmail", "extension-outlook", "extension-page", "gmail-addon", "outlook-addin", "api"}
POLL_AFTER_MS = 1500

# Uploads stay in memory: Starlette would otherwise spool files over 1 MB to disk.
formparsers.MultiPartParser.spool_max_size = MAX_BODY + 1


@dataclass(frozen=True)
class ApiSettings:
    api_keys: tuple[str, ...] = ()
    rate_per_min: int = 20
    cors_origins: tuple[str, ...] = ()
    media_concurrency: int = 2
    media_queue: int = 8  # video/audio jobs waiting or running at once
    media_timeout: float = 120.0
    check_concurrency: int = 4
    check_timeout: float = 25.0
    trusted_proxy_hops: int = 0
    job_ttl: float = 600.0
    max_jobs: int = 1000
    hsts: bool = False
    ai_enabled: bool = True


class WindowLimiter(RateLimiter):
    """The shared sliding-window limiter, plus how long until the next hit is allowed."""

    def hit(self, key: str) -> int:
        """0 when allowed, otherwise the whole seconds to wait."""
        if self.allow(key):
            return 0
        hits = self._hits.get(key)
        wait = (hits[0] + self._window - self._clock()) if hits else self._window
        return max(1, math.ceil(wait))


def _json(status: int, body: dict, headers: dict | None = None) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers=headers)


def _error(status: int, message: str, headers: dict | None = None) -> JSONResponse:
    return _json(status, {"status": "error", "message": message}, headers)


class _TooLarge(BaseException):
    """Raised inside receive(). A BaseException so no handler can swallow it."""


class JsonBodyLimit:
    """Pure ASGI middleware: refuse bodies over `max_bytes` with a JSON 413, before reading them."""

    def __init__(self, app, max_bytes: int):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers", [])).get(b"content-length")
        try:
            if declared is not None and int(declared) > self.max_bytes:
                await self._refuse(send)
                return
        except ValueError:
            await self._refuse(send)
            return

        seen, started = 0, False

        async def counting_receive():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    raise _TooLarge()
            return message

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counting_receive, tracking_send)
        except _TooLarge:
            if not started:
                await self._refuse(send)

    @staticmethod
    async def _refuse(send) -> None:
        body = json.dumps({"status": "error", "message": "That request is too large."}).encode()
        await send({"type": "http.response.start", "status": 413, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
            (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})


@dataclass
class _Parsed:
    text: str
    country: str
    source: str
    kind: str  # "text", "image", "document", "video" or "audio"
    data: bytes | None = None
    mime: str = ""


def _line(value, limit: int) -> str:
    """A one-line field (subject, sender, url): no newlines, so it can't forge extra header lines."""
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def combine_text(text: str, url: str, subject: str, sender: str) -> str:
    """Build the one text the checker sees, never longer than MAX_TEXT_CHARS."""
    head = ""
    if sender:
        head += f"From: {sender}\n"
    if subject:
        head += f"Subject: {subject}\n"
    if head:
        head += "\n"
    tail = f"\n{url}" if url else ""
    room = max(0, MAX_TEXT_CHARS - len(head) - len(tail))
    return (head + _clip(text.strip(), room) + tail).strip()[:MAX_TEXT_CHARS]


def _clip(text: str, room: int) -> str:
    """Fit `text` into `room` characters by cutting the MIDDLE, so a link or a demand at the very end survives.

    Cutting only the end let a scammer pad a message with 6,000 harmless characters and put the link last.
    """
    if len(text) <= room:
        return text
    gap = "\n...\n" if room > 40 else ""
    keep = room - len(gap)
    head = keep - keep // 2
    return text[:head] + gap + text[len(text) - (keep - head):]


def create_app(service: ScamGuardService, settings: ApiSettings = ApiSettings(), clock=time.monotonic) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    salt = secrets.token_bytes(16)  # per process: the same client hashes differently after a restart
    limiter = WindowLimiter(settings.rate_per_min, 60.0, clock=clock)
    job_limiter = WindowLimiter(max(settings.rate_per_min * 10, 120), 60.0, clock=clock)  # polling is cheap
    jobs = JobStore(settings.job_ttl, settings.max_jobs, settings.media_queue, clock)
    media_slots = asyncio.Semaphore(max(1, settings.media_concurrency))
    check_slots = asyncio.Semaphore(max(1, settings.check_concurrency))
    tasks: set[asyncio.Task] = set()  # strong references, so background jobs are not garbage collected
    keys = [k.encode() for k in settings.api_keys if k]
    app.state.jobs = jobs

    def authenticate(request: Request) -> bool:
        if not keys:
            return True
        given = request.headers.get("x-api-key", "").encode()
        ok = False
        for key in keys:  # no early exit: the time taken doesn't reveal which key matched
            ok |= hmac.compare_digest(given, key)
        return ok

    def identity(request: Request) -> str:
        """Who the rate limit counts: the API key if there is one, otherwise the client address."""
        if keys:
            return "k:" + hashlib.sha256(salt + request.headers.get("x-api-key", "").encode()).hexdigest()[:16]
        return "ip:" + client_key(request, settings.trusted_proxy_hops, salt)

    def gate(request: Request, bucket: WindowLimiter) -> tuple[str, JSONResponse | None]:
        """Auth, then rate limit. Returns (who, a response to send instead)."""
        ip = "ip:" + client_key(request, settings.trusted_proxy_hops, salt)
        if not authenticate(request):
            wait = limiter.hit("bad:" + ip)  # wrong-key guessing is rate limited per address
            if wait:
                return ip, _error(429, "Too many requests. Please slow down.", {"Retry-After": str(wait)})
            return ip, _error(401, "A valid X-API-Key header is required.")
        who = identity(request)
        wait = bucket.hit(who)
        if wait:
            return who, _error(429, "Too many requests. Please slow down.", {"Retry-After": str(wait)})
        return who, None

    async def parse(request: Request) -> _Parsed | JSONResponse:
        ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
        file_bytes, declared = None, ""
        if ctype == "application/json":
            raw = await request.body()
            if len(raw) > MAX_JSON_BYTES:
                return _error(413, "That request is too large.")
            try:
                fields = json.loads(raw or b"null")
            except (ValueError, RecursionError):  # RecursionError: "[[[[...", nested deeper than Python allows
                return _error(400, "The request body is not valid JSON.")
            if not isinstance(fields, dict):
                return _error(400, "Send a JSON object with text, url or a file.")
        else:
            try:
                form = await request.form(max_files=1, max_fields=12, max_part_size=MAX_JSON_BYTES)
            except Exception as exc:
                if "exceeded maximum size" in str(exc):  # one text field over the size cap
                    return _error(413, "That request is too large.")
                return _error(400, "We couldn't read that request. Send multipart form data or JSON.")
            try:
                fields = {k: v for k, v in form.items() if isinstance(v, str)}
                upload = form.get("file")
                if upload is not None and not isinstance(upload, str):
                    file_bytes = await upload.read()
                    declared = upload.content_type or ""
            finally:
                await form.close()

        text = fields.get("text") if isinstance(fields.get("text"), str) else ""
        url = _line(fields.get("url"), 2048)
        subject = _line(fields.get("subject"), 500)
        sender = _line(fields.get("sender"), 500)
        combined = combine_text(text, url, subject, sender)

        country = DEFAULT_COUNTRY
        raw_country = fields.get("country")
        if isinstance(raw_country, str) and raw_country.strip():
            country = parse_country(raw_country) or ""  # unknown: worldwide advice
        raw_source = fields.get("source")
        source = raw_source if isinstance(raw_source, str) and raw_source in SOURCES else "api"

        if not file_bytes:
            if not combined.strip():
                return _error(400, "Send text, a link or a file to check.")
            return _Parsed(combined, country, source, "text")

        found = sniff(file_bytes, declared)
        if found is None:
            return _error(400, "That kind of file can't be checked. Send a JPEG, PNG or WebP image, a PDF, "
                               "an MP4 or 3GP video, or an OGG, MP3, M4A, AAC or AMR audio file.")
        kind, mime = found
        if kind == "image" and mime == "image/gif":
            return _error(400, "That kind of file can't be checked.")
        if len(file_bytes) > LIMITS[kind]:
            return _error(413, f"That file is too large. The limit for this type is {LIMITS[kind] // MB} MB.")
        if kind == "image" and image_too_large(file_bytes):  # a tiny file can hold billions of pixels
            return _error(413, f"That image is too large. The limit is {MAX_IMAGE_PIXELS // 1_000_000} megapixels.")
        return _Parsed(combined, country, source, kind, file_bytes, mime)

    def message(p: _Parsed, who: str) -> tuple[IncomingMessage, bytes | None]:
        fields: dict = {}
        pdf = None
        if p.kind == "image":
            fields["image"] = p.data
        elif p.kind == "document":
            fields["document"] = pdf = p.data
        elif p.kind == "video":
            fields["video"] = p.data
        elif p.kind == "audio":
            fields["audio"], fields["audio_mime"] = p.data, p.mime
        if p.kind != "text":
            fields["media_kind"] = p.kind
        return IncomingMessage(CHANNEL, who, p.text, **fields), pdf

    async def run_check(p: _Parsed, who: str) -> dict:
        msg, pdf = message(p, who)
        result = await service.check(msg, pdf=pdf, allow_ai=settings.ai_enabled)
        if not result.readable:
            note = getattr(result, "media_note", "") or ""
            text = (media_note_text(note, "en").replace("\n", " ") if note
                    else "We couldn't read that file. Try a clearer copy, or paste the text.")
            return {"status": "error", "message": text}
        return build_response(result, p.country)

    async def run_job(job_id: str, p: _Parsed, who: str) -> None:
        started = time.monotonic()
        try:
            async with media_slots:
                response = await asyncio.wait_for(run_check(p, who), settings.media_timeout)
        except Exception as exc:  # includes timeouts; never echo input
            log.warning("api job failed: %s", type(exc).__name__)
            response = {"status": "error", "message": "We couldn't finish that check. Please try again."}
        finally:
            p.data = None  # drop the bytes as soon as the work is over
        jobs.finish(job_id, response)
        log.info("api job kind=%s status=%s ms=%d", p.kind, response["status"], (time.monotonic() - started) * 1000)

    async def check(request: Request):
        started = time.monotonic()
        try:
            who, blocked = gate(request, limiter)
            if blocked is not None:
                log.info("api check status=%d", blocked.status_code)
                return blocked
            parsed = await parse(request)
            if isinstance(parsed, JSONResponse):
                log.info("api check status=%d", parsed.status_code)
                return parsed
            if parsed.kind in ("video", "audio"):
                job_id = jobs.create()
                if job_id is None:
                    log.info("api check kind=%s status=503", parsed.kind)
                    return _error(503, "Family Guard is busy right now. Please try again in a moment.",
                                  {"Retry-After": "30"})
                task = asyncio.create_task(run_job(job_id, parsed, who))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
                log.info("api check kind=%s status=202 source=%s", parsed.kind, parsed.source)
                return _json(202, {"status": "pending", "job_id": job_id, "poll_after_ms": POLL_AFTER_MS})
            if check_slots.locked():
                log.info("api check status=503")
                return _error(503, "Family Guard is busy right now. Please try again in a moment.",
                              {"Retry-After": "10"})
            async with check_slots:
                response = await asyncio.wait_for(run_check(parsed, who), settings.check_timeout)
            status = 200 if response["status"] == "done" else 400
            log.info("api check kind=%s status=%d verdict=%s source=%s ms=%d", parsed.kind, status,
                     response.get("verdict", "-"), parsed.source, (time.monotonic() - started) * 1000)
            return _json(status, response)
        except Exception as exc:  # includes timeouts; never echo input
            log.warning("api check failed: %s", type(exc).__name__)
            return _error(500, "We couldn't finish that check. Please try again in a moment.")

    async def job(request: Request):
        _, blocked = gate(request, job_limiter)
        if blocked is not None:
            return blocked
        found = jobs.get(request.path_params["job_id"])
        if found is None:
            return _error(404, "That job was not found. Results are kept for 10 minutes.")
        return _json(200, found)

    async def health(request: Request):
        return _json(200, {"status": "ok", "version": __version__})

    async def plain_http_error(request: Request, exc: StarletteHTTPException):
        """Unknown path or wrong method: the same {"status": "error", "message"} shape as every other error."""
        messages = {404: "Not found.", 405: "That method is not allowed here."}
        return _error(exc.status_code, messages.get(exc.status_code, "The request could not be handled."),
                      dict(exc.headers) if exc.headers else None)

    app.add_exception_handler(StarletteHTTPException, plain_http_error)
    app.add_api_route("/v1/check", check, methods=["POST"], include_in_schema=False)
    app.add_api_route("/v1/jobs/{job_id}", job, methods=["GET"], include_in_schema=False)
    app.add_api_route("/v1/health", health, methods=["GET", "HEAD"], include_in_schema=False)

    # The last middleware added is the outermost: security headers go on everything,
    # CORS headers go on the 413 from the body limit as well as on normal answers.
    app.add_middleware(JsonBodyLimit, max_bytes=MAX_BODY)
    origins = [o for o in settings.cors_origins if o and o != "*"]
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["X-API-Key", "Content-Type"], expose_headers=["Retry-After"],
        allow_credentials=False, max_age=600,
    )
    app.add_middleware(SecurityHeaders, hsts=settings.hsts)
    return app


def _csv(value: str | None) -> tuple[str, ...]:
    return tuple(p.strip() for p in (value or "").split(",") if p.strip())


def _flag(name: str, default: str = "true") -> bool:
    return (os.getenv(name) or default).strip().lower() in {"1", "true", "yes", "on"}


def settings_from_env(env=os.environ) -> ApiSettings:
    origins = _csv(env.get("FG_CORS_ORIGINS"))
    if "*" in origins:
        log.warning("FG_CORS_ORIGINS: '*' is ignored; list exact origins")
    return ApiSettings(
        api_keys=_csv(env.get("FG_API_KEYS")),
        rate_per_min=int(env.get("FG_RATE_PER_MIN") or 20),
        cors_origins=origins,
        media_concurrency=int(env.get("FG_MEDIA_CONCURRENCY") or 2),
        media_queue=int(env.get("FG_MEDIA_QUEUE") or 8),
        media_timeout=float(env.get("FG_MEDIA_TIMEOUT") or 120),
        trusted_proxy_hops=int(env.get("FG_TRUSTED_PROXY_HOPS") or 0),
        hsts=(env.get("FG_HSTS") or "").strip().lower() in {"1", "true", "yes", "on"},
        ai_enabled=(env.get("FG_API_AI") or "true").strip().lower() in {"1", "true", "yes", "on"},
    )


def create_app_from_env() -> FastAPI:
    from ..config import build_service

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    settings = settings_from_env()
    service = build_service()  # same AI judge, BudgetedJudge daily cap and unmasker as the bots and web app
    # build_service() enables AI only for the bot channels; allow it on the "api" channel too.
    channels = getattr(service, "_ai_channels", None)
    if settings.ai_enabled and channels is not None:
        channels.add(CHANNEL)
    return create_app(service, settings)
