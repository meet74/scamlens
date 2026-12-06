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
import functools
import hashlib
import hmac
import json
import logging
import math
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import date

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
from .tenancy import Tenant, TenantStore, month_bounds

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
    tenants: TenantStore | None = None  # tenant keys, quotas and usage; see docs/ENTERPRISE.md


class WindowLimiter(RateLimiter):
    """The shared sliding-window limiter, plus how long until the next hit is allowed."""

    def hit(self, key: str) -> int:
        """0 when allowed, otherwise the whole seconds to wait."""
        if self.allow(key):
            return 0
        hits = self._hits.get(key)
        wait = (hits[0] + self._window - self._clock()) if hits else self._window
        return max(1, math.ceil(wait))

    def status(self, key: str) -> tuple[int, int, int]:
        """(limit, remaining, seconds until a slot frees up), for the X-RateLimit headers."""
        hits = self._hits.get(key)
        used = len(hits) if hits else 0
        reset = max(0, math.ceil(hits[0] + self._window - self._clock())) if hits else 0
        return self._limit, max(0, self._limit - used), reset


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


class RequestId:
    """Pure ASGI middleware: give every request an id, return it as X-Request-Id and log one line without content."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        started, status = time.monotonic(), 500

        async def tagged_send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message.setdefault("headers", []).append((b"x-request-id", request_id.encode()))
            await send(message)

        try:
            await self.app(scope, receive, tagged_send)
        finally:
            path = scope.get("path", "")
            if path.startswith("/v1/jobs/"):
                path = "/v1/jobs/{id}"  # job ids are not logged
            elif path not in ("/v1/check", "/v1/usage", "/v1/health"):
                path = "other"  # unknown paths are caller-controlled text
            log.info("api request id=%s method=%s path=%s status=%d ms=%d", request_id, scope.get("method", "-"),
                     path, status, (time.monotonic() - started) * 1000)


@dataclass
class _Parsed:
    text: str
    country: str
    source: str
    kind: str  # "text", "image", "document", "video" or "audio"
    data: bytes | None = None
    mime: str = ""
    input_type: str = "text"  # text, url, image, pdf, audio or video: what the usage counts are keyed by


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

    fb = getattr(service, "feedback", None)  # None for a stand-in service without feedback
    store = settings.tenants
    auth_required = bool(keys) or store is not None
    tenant_limiters: dict[tuple[int, int], tuple[int, WindowLimiter]] = {}

    def authenticate(request: Request) -> tuple[bool, Tenant | None]:
        """(allowed, tenant). Tenant keys are checked first, then the legacy FG_API_KEYS list."""
        if not auth_required:
            return True, None
        raw = request.headers.get("x-api-key", "")
        if store is not None:
            tenant = store.lookup_key(raw)
            if tenant is not None:
                return True, tenant
        given = raw.encode()
        ok = False
        for key in keys:  # no early exit: the time taken doesn't reveal which key matched
            ok |= hmac.compare_digest(given, key)
        return ok, None

    def identity(request: Request) -> str:
        """Who the rate limit counts: the API key if there is one, otherwise the client address."""
        if auth_required:
            return "k:" + hashlib.sha256(salt + request.headers.get("x-api-key", "").encode()).hexdigest()[:16]
        return "ip:" + client_key(request, settings.trusted_proxy_hops, salt)

    def tenant_limiter(tenant: Tenant, scale: int) -> WindowLimiter | None:
        """One sliding window per tenant (all of its keys share it). Quota changes apply at once."""
        per_minute, _ = store.current_quota(tenant.id)
        if per_minute <= 0:
            return None  # 0 = unlimited
        limit = max(per_minute * scale, 120) if scale > 1 else per_minute
        held = tenant_limiters.get((tenant.id, scale))
        if held is None or held[0] != limit:
            held = tenant_limiters[(tenant.id, scale)] = (limit, WindowLimiter(limit, 60.0, clock=clock))
        return held[1]

    def gate(request: Request, bucket: WindowLimiter, scale: int = 1) -> tuple[str, Tenant | None, JSONResponse | None]:
        """Auth, then rate limit. Returns (who, tenant, a response to send instead).

        The X-RateLimit-* headers for this request are left on request.state.rl.
        """
        request.state.rl = {}
        ip = "ip:" + client_key(request, settings.trusted_proxy_hops, salt)
        ok, tenant = authenticate(request)
        if not ok:
            wait = limiter.hit("bad:" + ip)  # wrong-key guessing is rate limited per address
            if wait:
                return ip, None, _error(429, "Too many requests. Please slow down.", {"Retry-After": str(wait)})
            return ip, None, _error(401, "A valid X-API-Key header is required.")
        if tenant is not None:
            who, bucket = f"t:{tenant.id}", tenant_limiter(tenant, scale)
        else:
            who = identity(request)
        if bucket is None:
            return who, tenant, None
        wait = bucket.hit(who)
        limit, remaining, reset = bucket.status(who)
        request.state.rl = {"X-RateLimit-Limit": str(limit), "X-RateLimit-Remaining": str(remaining),
                            "X-RateLimit-Reset": str(reset)}
        if wait:
            return who, tenant, _error(429, "Too many requests. Please slow down.", {"Retry-After": str(wait)})
        return who, tenant, None

    def rid(request: Request) -> str:
        return getattr(request.state, "request_id", "-")

    def counted(tenant: Tenant | None, p: _Parsed | None, response: dict) -> None:
        """Usage metering: two labels from fixed lists, never content."""
        if tenant is not None and p is not None:
            store.record(tenant.id, p.input_type, response.get("verdict") if response.get("status") == "done" else "error")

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
            only_url = bool(url) and not text.strip()
            return _Parsed(combined, country, source, "text", input_type="url" if only_url else "text")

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
        return _Parsed(combined, country, source, kind, file_bytes, mime,
                       "pdf" if kind == "document" else kind)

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
        response = build_response(result, p.country)
        check_id = fb.offer(result, CHANNEL, p.country) if fb is not None else ""
        if check_id:
            response["check_id"] = check_id  # for POST /v1/feedback; random, not derived from the input
        return response

    async def run_job(job_id: str, p: _Parsed, who: str, tenant: Tenant | None = None) -> None:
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
        counted(tenant, p, response)
        log.info("api job kind=%s status=%s ms=%d", p.kind, response["status"], (time.monotonic() - started) * 1000)

    def monthly_block(tenant: Tenant) -> JSONResponse:
        return _error(429, "Your monthly check quota is used up. It resets on the first day of next month (UTC).",
                      {"Retry-After": str(store.seconds_to_next_month())})

    async def check(request: Request):
        started = time.monotonic()
        parsed, tenant, charged = None, None, False
        try:
            who, tenant, blocked = gate(request, limiter)
            if blocked is not None:
                log.info("api check status=%d", blocked.status_code)
                return blocked
            parsed = await parse(request)
            if isinstance(parsed, JSONResponse):
                log.info("api check status=%d", parsed.status_code)
                return parsed
            if tenant is not None:
                if not store.consume_month(tenant):
                    log.info("api check status=429 reason=monthly")
                    return monthly_block(tenant)
                charged = True
            if parsed.kind in ("video", "audio"):
                job_id = jobs.create()
                if job_id is None:
                    if charged:
                        store.refund_month(tenant)
                    log.info("api check kind=%s status=503", parsed.kind)
                    return _error(503, "Family Guard is busy right now. Please try again in a moment.",
                                  {"Retry-After": "30"})
                task = asyncio.create_task(run_job(job_id, parsed, who, tenant))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
                log.info("api check kind=%s status=202 source=%s", parsed.kind, parsed.source)
                return _json(202, {"status": "pending", "job_id": job_id, "poll_after_ms": POLL_AFTER_MS})
            if check_slots.locked():
                if charged:
                    store.refund_month(tenant)
                log.info("api check status=503")
                return _error(503, "Family Guard is busy right now. Please try again in a moment.",
                              {"Retry-After": "10"})
            async with check_slots:
                response = await asyncio.wait_for(run_check(parsed, who), settings.check_timeout)
            status = 200 if response["status"] == "done" else 400
            counted(tenant, parsed, response)
            log.info("api check kind=%s status=%d verdict=%s source=%s ms=%d", parsed.kind, status,
                     response.get("verdict", "-"), parsed.source, (time.monotonic() - started) * 1000)
            return _json(status, response)
        except Exception as exc:  # includes timeouts; never echo input
            log.warning("api check failed: %s id=%s", type(exc).__name__, rid(request))
            if charged:
                counted(tenant, parsed, {"status": "error"})
            return _error(500, "We couldn't finish that check. Please try again in a moment.")

    async def job(request: Request):
        _, _, blocked = gate(request, job_limiter, scale=10)
        if blocked is not None:
            return blocked
        found = jobs.get(request.path_params["job_id"])
        if found is None:
            return _error(404, "That job was not found. Results are kept for 10 minutes.")
        return _json(200, found)

    async def feedback(request: Request):
        """POST /v1/feedback {"check_id": "...", "correct": true}. Never counts toward the quota."""
        _, _, blocked = gate(request, job_limiter, scale=10)
        if blocked is not None:
            return blocked
        if fb is None or not fb.enabled:
            return _error(404, "Feedback is not turned on for this server.")
        raw = await request.body()
        if len(raw) > 4096:
            return _error(413, "That request is too large.")
        try:
            fields = json.loads(raw or b"null")
        except (ValueError, RecursionError):
            return _error(400, "The request body is not valid JSON.")
        check_id = fields.get("check_id") if isinstance(fields, dict) else None
        correct = fields.get("correct") if isinstance(fields, dict) else None
        if not isinstance(check_id, str) or not isinstance(correct, bool):
            return _error(400, 'Send JSON like {"check_id": "...", "correct": true}.')
        ip = "ip:" + client_key(request, settings.trusted_proxy_hops, salt)
        status = fb.submit(check_id, correct, ip)
        if status == "limited":
            return _error(429, "Too many answers. Please try again later.", {"Retry-After": "3600"})
        if status != "ok":
            return _error(404, "That check_id is unknown, expired (they last one hour) or was already answered.")
        return _json(200, {"status": "done"})

    async def usage(request: Request):
        _, tenant, blocked = gate(request, job_limiter, scale=10)
        if blocked is not None:
            return blocked
        if tenant is None:
            return _error(403, "Usage is available with a tenant API key.")
        first, last = month_bounds(store.today())
        start, end = request.query_params.get("from", first), request.query_params.get("to", last)
        try:
            date.fromisoformat(start), date.fromisoformat(end)
        except ValueError:
            return _error(400, "from and to must be dates like 2026-01-31.")
        if start > end or (date.fromisoformat(end) - date.fromisoformat(start)).days > 366:
            return _error(400, "from must not be after to, and the range is at most 366 days.")
        days = [{"date": r["day"], "input_type": r["input_type"], "verdict": r["verdict"], "count": r["n"]}
                for r in store.usage_rows(start, end, tenant.name)]
        per_minute, per_month = store.current_quota(tenant.id)
        return _json(200, {
            "status": "done", "tenant": tenant.name, "from": start, "to": end,
            "total": sum(d["count"] for d in days), "days": days,
            "quota": {"per_minute": per_minute, "per_month": per_month, "used_this_month": store.month_used(tenant.id)},
        })

    async def health(request: Request):
        return _json(200, {"status": "ok", "version": __version__})

    async def plain_http_error(request: Request, exc: StarletteHTTPException):
        """Unknown path or wrong method: the same {"status": "error", "message"} shape as every other error."""
        messages = {404: "Not found.", 405: "That method is not allowed here."}
        return _error(exc.status_code, messages.get(exc.status_code, "The request could not be handled."),
                      dict(exc.headers) if exc.headers else None)

    def with_rate_headers(fn):
        @functools.wraps(fn)
        async def wrapper(request: Request):
            response = await fn(request)
            response.headers.update(getattr(request.state, "rl", {}))
            return response
        return wrapper

    app.add_exception_handler(StarletteHTTPException, plain_http_error)
    app.add_api_route("/v1/check", with_rate_headers(check), methods=["POST"], include_in_schema=False)
    app.add_api_route("/v1/jobs/{job_id}", with_rate_headers(job), methods=["GET"], include_in_schema=False)
    app.add_api_route("/v1/feedback", with_rate_headers(feedback), methods=["POST"], include_in_schema=False)
    if store is not None:
        app.add_api_route("/v1/usage", with_rate_headers(usage), methods=["GET"], include_in_schema=False)
    app.add_api_route("/v1/health", health, methods=["GET", "HEAD"], include_in_schema=False)

    # The last middleware added is the outermost: security headers go on everything,
    # CORS headers go on the 413 from the body limit as well as on normal answers.
    app.add_middleware(JsonBodyLimit, max_bytes=MAX_BODY)
    origins = [o for o in settings.cors_origins if o and o != "*"]
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["X-API-Key", "Content-Type"],
        expose_headers=["Retry-After", "X-Request-Id", "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"],
        allow_credentials=False, max_age=600,
    )
    app.add_middleware(SecurityHeaders, hsts=settings.hsts)
    app.add_middleware(RequestId)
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
        tenants=TenantStore(env["FG_TENANTS_DB"]) if env.get("FG_TENANTS_DB") else None,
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
