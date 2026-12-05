"""One process for production: web app, /v1 API and the WhatsApp webhook.

    python -m scamguard.serve        # listens on $PORT (Cloud Run sets it)

Routing by path, nothing rewritten:

    GET  /healthz            cheap liveness answer, never calls the AI
    /v1/...                  the JSON API (docs/API.md)
    /webhook                 the WhatsApp webhook (GET handshake, POST messages)
    everything else          the web app (/, /check, /privacy, /terms, /about, /static)

All three apps share ONE ScamGuardService, so the daily AI cap is one cap.
Secrets come from the environment only; see deploy/ENV.md. A missing required
setting stops the process at startup with a message that names it.
"""

from __future__ import annotations

import logging
import os
import secrets
import sys
from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .pipeline import RateLimiter

log = logging.getLogger("scamguard.serve")

# Used when the variable is not set. The cap is per process, so keep it low
# and raise it on purpose once you have watched real traffic.
PRODUCTION_AI_DAILY_CAP = "100"
WHATSAPP_REQUIRED = ("WHATSAPP_VERIFY_TOKEN", "WHATSAPP_APP_SECRET", "WHATSAPP_ACCESS_TOKEN",
                     "WHATSAPP_PHONE_NUMBER_ID")
_TRUE = {"1", "true", "yes", "on"}


class ConfigError(SystemExit):
    """Raised at startup. The message is printed by the interpreter and the process exits non-zero."""


def _on(env, name: str, default: str = "true") -> bool:
    return (env.get(name) or default).strip().lower() in _TRUE


def _int(env, name: str, default: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ConfigError(f"Setting {name} must be a whole number, got {raw!r}. See deploy/ENV.md.")


def check_environment(env) -> list[str]:
    """Return the problems with this environment, empty when it is fit to serve. Never prints values."""
    problems: list[str] = []
    if _on(env, "FG_WHATSAPP"):
        missing = [n for n in WHATSAPP_REQUIRED if not (env.get(n) or "").strip()]
        if missing:
            problems.append("Missing required setting(s): " + ", ".join(missing)
                            + ". Set them, or set FG_WHATSAPP=false to run without the WhatsApp webhook.")
    for name in ("PORT", "TRUSTED_PROXY_HOPS", "WEB_TRUSTED_PROXY_HOPS", "FG_TRUSTED_PROXY_HOPS",
                 "SCAMGUARD_AI_DAILY_CAP", "WEB_CHECKS_PER_HOUR", "FG_RATE_PER_MIN", "WEBHOOK_RATE_PER_MIN"):
        raw = (env.get(name) or "").strip()
        if raw and not raw.lstrip("-").isdigit():
            problems.append(f"Setting {name} must be a whole number, got {raw!r}.")
    cap = (env.get("SCAMGUARD_AI_DAILY_CAP") or "").strip()
    if cap.lstrip("-").isdigit() and int(cap) <= 0:
        problems.append("SCAMGUARD_AI_DAILY_CAP must be 1 or more in production (0 would remove the spending cap).")
    origin = (env.get("WEB_ORIGIN") or "").strip()
    if origin and not origin.startswith("https://"):
        problems.append("WEB_ORIGIN must start with https:// (for example https://scamlens.example.org).")
    return problems


def apply_production_defaults(env) -> None:
    """Fill safe production defaults into `env` without overriding anything that is set."""
    hops = str(_int(env, "TRUSTED_PROXY_HOPS", 1))
    for name, value in (
        ("SCAMGUARD_AI_DAILY_CAP", PRODUCTION_AI_DAILY_CAP),
        ("WEB_TRUSTED_PROXY_HOPS", hops),
        ("FG_TRUSTED_PROXY_HOPS", hops),
        ("WEB_HSTS", "true"),
        ("FG_HSTS", "true"),
        ("WEB_HOST", "0.0.0.0"),
    ):
        if not (env.get(name) or "").strip():
            env[name] = value


@dataclass
class Gateway:
    """Pure ASGI router: picks the app by path. Also answers /healthz and limits webhook traffic per IP."""

    web: object
    api: object
    whatsapp: object | None
    webhook_limiter: RateLimiter
    proxy_hops: int = 1
    salt: bytes = b""

    def __post_init__(self):
        self.salt = self.salt or secrets.token_bytes(16)

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if kind != "http":
            return await Response(status_code=404)(scope, receive, send)  # no websockets here
        path = scope.get("path", "")
        if path == "/healthz":
            return await JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})(scope, receive, send)
        if path == "/v1" or path.startswith("/v1/"):
            return await self.api(scope, receive, send)
        if path == "/webhook" and self.whatsapp is not None:
            from .web.security import client_key

            key = client_key(Request(scope), self.proxy_hops, self.salt)
            if not self.webhook_limiter.allow(key):
                return await Response("Too many requests.", status_code=429, headers={"Retry-After": "60"})(
                    scope, receive, send)
            return await self.whatsapp(scope, receive, send)
        return await self.web(scope, receive, send)


def create_app(env=os.environ):
    """Build the combined app from `env`. Raises ConfigError when something required is missing."""
    problems = check_environment(env)
    if problems:
        raise ConfigError("Family Guard cannot start:\n  - " + "\n  - ".join(problems) + "\nSee deploy/ENV.md.")
    apply_production_defaults(env)

    from .api.app import CHANNEL, create_app as create_api, settings_from_env as api_settings
    from .channels.whatsapp_app import WhatsAppSettings, create_app as create_whatsapp
    from .config import build_service, disclosures_from_env
    from .web.app import create_app as create_web, settings_from_env as web_settings

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    service = build_service()
    api_conf = api_settings(env)
    channels = getattr(service, "_ai_channels", None)
    if api_conf.ai_enabled and channels is not None:
        channels.add(CHANNEL)  # same rule as the stand-alone API

    whatsapp = None
    if _on(env, "FG_WHATSAPP"):
        whatsapp = create_whatsapp(service, WhatsAppSettings(
            verify_token=env["WHATSAPP_VERIFY_TOKEN"], app_secret=env["WHATSAPP_APP_SECRET"],
            access_token=env["WHATSAPP_ACCESS_TOKEN"], phone_number_id=env["WHATSAPP_PHONE_NUMBER_ID"],
            graph_version=env.get("WHATSAPP_GRAPH_VERSION") or "v21.0",
            graph_base=env.get("WHATSAPP_GRAPH_BASE") or "https://graph.facebook.com"))

    web = create_web(service, web_settings(env, disclosures_from_env(env, whatsapp=whatsapp is not None, api=True)))
    api = create_api(service, api_conf)
    hops = _int(env, "WEB_TRUSTED_PROXY_HOPS", 1)
    limiter = RateLimiter(_int(env, "WEBHOOK_RATE_PER_MIN", 600), 60.0)
    return Gateway(web, api, whatsapp, limiter, hops)


def main() -> None:
    import uvicorn

    from .envfile import load as load_env

    load_env()  # a local .env fills gaps; real environment variables always win
    app = create_app()
    host, port = os.environ.get("WEB_HOST", "0.0.0.0"), _int(os.environ, "PORT", 8080)
    print(f"Family Guard: http://{host}:{port}/  (health: /healthz)", file=sys.stderr)
    # proxy_headers stays off: our own code reads X-Forwarded-For, and only from the right.
    uvicorn.run(app, host=host, port=port, access_log=False, server_header=False, proxy_headers=False,
                timeout_graceful_shutdown=10)


if __name__ == "__main__":
    main()
