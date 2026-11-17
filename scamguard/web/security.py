"""Web security helpers: headers, size limits, client keys, origin checks, file sniffing.

The page has no JavaScript, so the Content-Security-Policy can forbid scripts
completely ("default-src 'none'"). Nothing submitted is written to disk.
"""

from __future__ import annotations

import hashlib
import logging

from ..ai_judge import sniff_image_type

log = logging.getLogger(__name__)

_ERROR_PAGE = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Something went wrong</title></head>'
    "<body><p>Something went wrong on our side. Please try again in a moment.</p></body></html>"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; manifest-src 'self'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
}
NO_STORE = "no-store"
STATIC_CACHE = "public, max-age=3600"
HSTS = "max-age=31536000"


class SecurityHeaders:
    """Pure ASGI middleware: put the security headers on EVERY response."""

    def __init__(self, app, hsts: bool = False):
        self.app, self.hsts = app, hsts

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        static = scope.get("path", "").startswith("/static/")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                ours = {k.lower().encode() for k in SECURITY_HEADERS} | {b"cache-control"}
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() not in ours]
                headers += [(k.lower().encode(), v.encode()) for k, v in SECURITY_HEADERS.items()]
                headers.append((b"cache-control", (STATIC_CACHE if static else NO_STORE).encode()))
                if self.hsts:
                    headers.append((b"strict-transport-security", HSTS.encode()))
                message = {**message, "headers": headers}
            await send(message)

        started = False

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send_with_headers(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception as exc:  # generic page; never the error text, never the input
            log.warning("web error: %s", type(exc).__name__)
            if not started:
                body = _ERROR_PAGE.encode()
                await send_with_headers({"type": "http.response.start", "status": 500, "headers": [
                    (b"content-type", b"text/html; charset=utf-8"), (b"content-length", str(len(body)).encode())]})
                await send_with_headers({"type": "http.response.body", "body": body})


class _TooLarge(BaseException):
    """Raised inside receive(). A BaseException so no handler can swallow it."""


class BodyLimit:
    """Pure ASGI middleware: refuse request bodies over `max_bytes` with 413."""

    def __init__(self, app, max_bytes: int):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers", [])).get(b"content-length")
        try:
            if declared is not None and int(declared) > self.max_bytes:
                await _too_large(send)  # refused before reading a byte
                return
        except ValueError:
            await _too_large(send)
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
                await _too_large(send)


async def _too_large(send) -> None:
    body = b"That upload is too large."
    await send({"type": "http.response.start", "status": 413, "headers": [
        (b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode()),
        (b"connection", b"close")]})
    await send({"type": "http.response.body", "body": body})


def client_key(request, trusted_hops: int, salt: bytes) -> str:
    """A salted hash of the visitor's IP, for rate limits. The IP itself is never kept.

    X-Forwarded-For is only believed when we sit behind `trusted_hops` proxies,
    and then we take the entry that many places from the RIGHT (the one our own
    proxy added). The leftmost entry is whatever the visitor typed.
    """
    ip = request.client.host if request.client else "unknown"
    if trusted_hops > 0:
        parts = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(parts) >= trusted_hops:
            ip = parts[-trusted_hops]
    return hashlib.sha256(salt + ip.encode()).hexdigest()[:16]


def same_origin(request, allowed_origin: str = "") -> bool:
    """CSRF defence without tokens: the browser says where a request came from."""
    site = request.headers.get("sec-fetch-site")
    if site is not None:
        return site in ("same-origin", "none")
    origin = request.headers.get("origin")
    if origin is not None:
        expected = allowed_origin or f"{request.url.scheme}://{request.headers.get('host', '')}"
        return origin == expected
    return True  # not a browser (curl, an app): there is no ambient login to abuse


def sniff_upload(data: bytes) -> str | None:
    """'image', 'pdf' or None, by magic bytes. The filename and claimed type are ignored."""
    if sniff_image_type(data) is not None:
        return "image"
    if data[:5] == b"%PDF-":
        return "pdf"
    return None
