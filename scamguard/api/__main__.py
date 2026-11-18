"""Run the API:  python -m scamguard.api

Host and port come from FG_API_HOST (default 127.0.0.1) and FG_API_PORT (default 8090).
The server keeps no access log, because request lines can contain visitors' addresses.
"""

from __future__ import annotations

import os

import uvicorn

from .app import create_app_from_env
from ..envfile import load as load_env


def main() -> None:
    load_env()  # fill unset settings from .env when run outside Docker
    host, port = os.getenv("FG_API_HOST", "127.0.0.1"), int(os.getenv("FG_API_PORT", "8090") or 8090)
    app = create_app_from_env()
    print(f"Family Guard API: http://{host}:{port}/v1/health")
    uvicorn.run(app, host=host, port=port, access_log=False, server_header=False, proxy_headers=False)


if __name__ == "__main__":
    main()
