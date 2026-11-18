"""Shared test setup."""

import os

# Tests must never pick up a developer's real .env file.
os.environ["FG_ENV_FILE"] = os.devnull
