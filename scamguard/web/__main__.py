"""Run the web app:  python -m scamguard.web

Settings come from WEB_* environment variables (see .env.example). The server
keeps no access log, because request lines can contain visitors' addresses.
"""

from __future__ import annotations

import os

import uvicorn

from .app import create_app_from_env
from ..envfile import load as load_env


def main() -> None:
    load_env()  # fill unset settings from .env when run outside Docker
    host, port = os.getenv("WEB_HOST", "127.0.0.1"), int(os.getenv("WEB_PORT", "8080"))
    app = create_app_from_env()
    print(f"Family Guard web app: http://{host}:{port}/")
    uvicorn.run(app, host=host, port=port, access_log=False, server_header=False, proxy_headers=False)


if __name__ == "__main__":
    main()
