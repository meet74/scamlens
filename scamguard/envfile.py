"""Read settings from a .env file when running outside Docker.

Docker Compose already passes .env to the containers. When you start a
command directly (python -m scamguard.web, scamguard.inbox, ...), this fills
in any setting from .env that is not already set in the environment. Real
environment variables always win, so nothing here can override them.

Format: KEY=value, one per line. Blank lines and lines starting with # are
ignored. Values may be wrapped in single or double quotes. No variable
expansion and no shell commands are ever run.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def parse(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        match = _LINE.match(raw)
        if not match:
            continue
        key, value = match.groups()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0]  # trailing comment
        values[key] = value
    return values


def load(path: str | os.PathLike | None = None) -> list[str]:
    """Load .env (or FG_ENV_FILE) into os.environ without overriding. Returns keys set."""
    target = Path(path or os.getenv("FG_ENV_FILE") or ".env")
    try:
        text = target.read_text(encoding="utf-8")
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        return []
    added = []
    for key, value in parse(text).items():
        if key not in os.environ:
            os.environ[key] = value
            added.append(key)
    return added
