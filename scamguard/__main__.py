"""Try the checker from the terminal, with no accounts or keys:

    python -m scamguard "Your KYC will expire today. Share OTP to update."
    python -m scamguard --image screenshot.png ["optional caption"]

Screenshots need ANTHROPIC_API_KEY. QR codes in images work without it.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from .config import build_service
from .models import IncomingMessage
from .envfile import load as load_env


def main() -> None:
    load_env()  # fill unset settings from .env when run outside Docker
    args = sys.argv[1:]
    image = None
    if args[:1] == ["--image"] and len(args) >= 2:
        image = Path(args[1]).read_bytes()
        args = args[2:]
    text = " ".join(args).strip()
    if not text and image is None:
        print(__doc__)
        raise SystemExit(1)
    service = build_service()
    reply = asyncio.run(service.handle(IncomingMessage("cli", "local", text, image=image)))
    print(reply.text)
    for _, label in reply.buttons:
        print(f"[{label}]", end=" ")
    if reply.buttons:
        print()


if __name__ == "__main__":
    main()
