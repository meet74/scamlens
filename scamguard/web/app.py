"""The web app. One form in, one verdict page out, nothing stored.

    browser -> POST /check -> ScamGuardService.check() -> result page

Rules this file keeps:
* No JavaScript, so the CSP can forbid scripts. Pages are Jinja2 templates with
  autoescape on: whatever a visitor submits is escaped when shown back.
* Nothing submitted is written to disk or kept in memory after the reply.
  The only cookie holds a 2-letter country code.
* The submitted text is only ever TEXT. A URL in it is never fetched here
  (the checker may ask a known link shortener where a short link goes).
* Errors are generic. They never echo what was submitted.
* Logs get type names and verdicts, never content, file names or IPs.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader
from starlette import formparsers

from .. import images
from ..advice import advice_sections
from ..ai_judge import MAX_IMAGE_BYTES
from ..countries import COUNTRIES, parse_country
from ..models import IncomingMessage
from ..pipeline import MAX_TEXT_CHARS, RateLimiter, ScamGuardService
from ..reply import compose_reply, service_text
from .security import BodyLimit, SecurityHeaders, client_key, same_origin, sniff_upload

log = logging.getLogger(__name__)

HERE = Path(__file__).parent
MAX_BODY = images.MAX_PDF_BYTES + 256 * 1024  # biggest allowed upload plus form fields
COUNTRY_COOKIE = "fg_country"
ACCEPT = "image/png,image/jpeg,image/webp,image/gif,application/pdf"

# Uploads stay in memory. Starlette would otherwise spill any file over 1 MB to a
# temporary file on disk, which would break "nothing submitted is written to disk".
formparsers.MultiPartParser.spool_max_size = MAX_BODY + 1


@dataclass(frozen=True)
class Disclosures:
    """What this deployment really does with content, so /privacy can say it accurately.

    The three AI flags are filled from the service itself; the rest come from the
    environment (see config.disclosures_from_env). Defaults describe the plain web app.
    """

    whatsapp: bool = False  # the WhatsApp webhook is served from this deployment
    api: bool = False  # the /v1 API is served from this deployment
    link_lookup: bool = True  # known link shorteners are asked where a short link goes
    domain_lookup: bool = False  # domain-age lookups (rdap.org)
    safe_browsing: bool = False  # links are sent to Google Safe Browsing
    contact_email: str = ""  # optional; the postal address is always shown


@dataclass(frozen=True)
class WebSettings:
    checks_per_hour: int = 20
    ai_per_ip_per_day: int = 5
    max_concurrent: int = 4
    trusted_proxy_hops: int = 0
    origin: str = ""
    hsts: bool = False
    check_timeout: float = 25.0
    disclosures: Disclosures = Disclosures()


def create_app(service: ScamGuardService, settings: WebSettings = WebSettings()) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    env = Environment(loader=FileSystemLoader(str(HERE / "templates")), autoescape=True)
    salt = secrets.token_bytes(16)  # per process: the same visitor hashes differently after a restart
    checks = RateLimiter(settings.checks_per_hour, 3600.0)
    ai_quota = RateLimiter(settings.ai_per_ip_per_day, 86400.0)
    slots = asyncio.Semaphore(settings.max_concurrent)

    def page(template: str, status: int = 200, headers: dict | None = None, **context) -> HTMLResponse:
        context.setdefault("ai_enabled", service.ai_enabled_for("web"))
        context.setdefault("countries", [(c.code, c.name) for c in COUNTRIES.values()])
        context.setdefault("country", "")
        context.setdefault("accept", ACCEPT)
        html = env.get_template(template).render(**context)
        return HTMLResponse(html, status_code=status, headers=headers)

    def notice(title: str, text: str, status: int = 200, headers: dict | None = None) -> HTMLResponse:
        return page("message.html", status, headers, title=title, text=text)

    def cookie_country(request: Request) -> str:
        code = parse_country(request.cookies.get(COUNTRY_COOKIE, ""))
        return code if code in COUNTRIES else ""

    async def index(request: Request):
        return page("index.html", country=cookie_country(request))

    def legal(template: str):
        d = settings.disclosures

        async def view(request: Request):
            return page(template, disclosures=d, feedback_on=service.feedback.enabled, ai_web=service.ai_enabled_for("web"),
                        ai_api=d.api and service.ai_enabled_for("api"),
                        ai_whatsapp=d.whatsapp and service.ai_enabled_for("whatsapp"))
        return view

    async def health(request: Request):
        return JSONResponse({"ok": True})

    async def manifest(request: Request):
        return FileResponse(HERE / "static" / "manifest.webmanifest", media_type="application/manifest+json")

    async def share_get(request: Request):
        return RedirectResponse("/", status_code=303)

    async def check(request: Request):
        if not same_origin(request, settings.origin):
            return notice("Request blocked", "This request did not come from this site, so it was blocked.", 403)
        key = client_key(request, settings.trusted_proxy_hops, salt)
        if not checks.allow(key):
            return notice("Too many checks",
                          "You've made a lot of checks in a short time. Please try again in a little while.",
                          429, {"Retry-After": "3600"})
        if slots.locked():
            return notice("Busy", "Family Guard is busy right now. Please try again in a moment.", 503,
                          {"Retry-After": "30"})
        async with slots:
            return await _check(request, key)

    async def _check(request: Request, key: str):
        try:
            form = await request.form(max_files=1, max_fields=8, max_part_size=64 * 1024)
        except Exception:
            return notice("We couldn't read that", "We couldn't read what was sent. Please use the form and try again.", 400)
        try:
            text = "\n".join(v for v in (form.get("text"), form.get("url")) if isinstance(v, str) and v)[:MAX_TEXT_CHARS]
            image = pdf = None
            upload = form.get("file")
            if upload is not None and not isinstance(upload, str):
                data = await upload.read()
                if data:
                    kind = sniff_upload(data)
                    if kind is None:
                        return notice("Unsupported file", "That kind of file can't be checked. Send a screenshot (PNG, JPEG, WebP or GIF) or a PDF.", 415)
                    if kind == "image":
                        if len(data) > MAX_IMAGE_BYTES:
                            return notice("File too large", "That image is too large. The limit is 5 MB.", 413)
                        image = data
                    else:
                        if len(data) > images.MAX_PDF_BYTES:
                            return notice("File too large", "That PDF is too large. The limit is 10 MB.", 413)
                        pdf = data

            country, set_cookie, clear_cookie = cookie_country(request), None, False
            if "country" in form and isinstance(form.get("country"), str):
                chosen = form.get("country", "").strip()
                if chosen == "":
                    country, clear_cookie = "", True  # "prefer not to say" forgets it
                else:
                    code = parse_country(chosen)
                    if code in COUNTRIES:
                        country = set_cookie = code
        finally:
            await form.close()

        def done(response: HTMLResponse) -> HTMLResponse:
            if set_cookie:
                response.set_cookie(COUNTRY_COOKIE, set_cookie, max_age=31536000, httponly=True,
                                    samesite="lax", secure=request.url.scheme == "https")
            elif clear_cookie:
                response.delete_cookie(COUNTRY_COOKIE)
            return response

        if not text.strip() and image is None and pdf is None:
            return done(page("index.html", country=country, notice=service_text("empty", "en")))

        allow_ai = service.ai_enabled_for("web") and ai_quota.allow(key)  # quota is only spent when AI is on
        try:
            result = await asyncio.wait_for(
                service.check(IncomingMessage("web", key, text, image=image), pdf=pdf, allow_ai=allow_ai),
                settings.check_timeout,
            )
        except Exception as exc:  # includes timeouts; never echo input
            log.warning("web check failed: %s", type(exc).__name__)
            return done(notice("Something went wrong", "We couldn't finish that check. Please try again in a moment.", 500))

        if not result.readable:
            needs_ai = not allow_ai
            return done(notice("I couldn't read that", service_text("image_needs_text" if needs_ai else "image_unreadable", result.language)))

        lines = compose_reply(result, country).split("\n")
        return done(page(
            "result.html", country=country, check_id=service.feedback.offer(result, "web", country), headline=lines[0], body="\n".join(lines[1:]).strip(),
            sections=advice_sections(result, country), verdict=result.verdict.value, lang=result.language,
        ))

    async def feedback(request: Request):
        """One answer to "Was this right?". Only a check id and yes/no arrive; see scamguard/feedback.py."""
        if not same_origin(request, settings.origin):
            return notice("Request blocked", "This request did not come from this site, so it was blocked.", 403)
        key = client_key(request, settings.trusted_proxy_hops, salt)
        try:
            form = await request.form(max_files=0, max_fields=4, max_part_size=1024)
        except Exception:
            return notice("We couldn't read that", "We couldn't read what was sent. Please use the buttons and try again.", 400)
        try:
            check_id, answer = form.get("check_id"), form.get("correct")
        finally:
            await form.close()
        if not isinstance(check_id, str) or answer not in ("yes", "no"):
            return notice("We couldn't read that", "We couldn't read what was sent. Please use the buttons and try again.", 400)
        status = service.feedback.submit(check_id, answer == "yes", key)
        if status == "ok":
            return notice("Thank you", "Thank you. We saved only your answer, not your message.")
        if status == "limited":
            return notice("Too many answers", "That is a lot of answers in a short time. Please try again later.", 429,
                          {"Retry-After": "3600"})
        return notice("Already answered", "That check is too old to rate now, or it was already rated. Thank you for trying.", 410)

    app.add_api_route("/", index, methods=["GET", "HEAD"], include_in_schema=False)
    for path, template in (("/privacy", "privacy.html"), ("/terms", "terms.html"), ("/about", "about.html")):
        app.add_api_route(path, legal(template), methods=["GET", "HEAD"], include_in_schema=False)
    app.add_api_route("/health", health, methods=["GET", "HEAD"], include_in_schema=False)
    app.add_api_route("/manifest.webmanifest", manifest, methods=["GET", "HEAD"], include_in_schema=False)
    app.add_api_route("/check", check, methods=["POST"], include_in_schema=False)
    if service.feedback.enabled:
        app.add_api_route("/feedback", feedback, methods=["POST"], include_in_schema=False)
    app.add_api_route("/share", check, methods=["POST"], include_in_schema=False)
    app.add_api_route("/share", share_get, methods=["GET"], include_in_schema=False)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    # The last middleware added is the outermost: headers go on everything,
    # including the 413 from BodyLimit and any unexpected 500.
    app.add_middleware(BodyLimit, max_bytes=MAX_BODY)
    app.add_middleware(SecurityHeaders, hsts=settings.hsts)
    return app


def settings_from_env(env=os.environ, disclosures: Disclosures | None = None) -> WebSettings:
    from ..config import disclosures_from_env

    return WebSettings(
        checks_per_hour=int(env.get("WEB_CHECKS_PER_HOUR") or 20),
        ai_per_ip_per_day=int(env.get("WEB_AI_PER_IP_PER_DAY") or 5),
        max_concurrent=int(env.get("WEB_MAX_CONCURRENT") or 4),
        trusted_proxy_hops=int(env.get("WEB_TRUSTED_PROXY_HOPS") or 0),
        origin=(env.get("WEB_ORIGIN") or "").strip(),
        hsts=(env.get("WEB_HSTS") or "").strip().lower() in {"1", "true", "yes", "on"},
        disclosures=disclosures or disclosures_from_env(env),
    )


def create_app_from_env() -> FastAPI:
    from ..config import build_service

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    return create_app(build_service(), settings_from_env())
