"""Max Ip Finder discovery engine package."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

APP_NAME = "Max Ip Finder"
APP_VERSION = "1.0.0"
APP_ID = "MaxIpFinder.Desktop.1.0"
APP_PUBLISHER = "Max Engineering Tools"


def get_user_data_dir() -> Path:
    """Return writable per-user data directory (%LOCALAPPDATA%\\Max Ip Finder)."""
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
    candidates = []
    if base:
        candidates.append(Path(base) / APP_NAME)
    candidates.append(Path.home() / f".{APP_NAME.lower().replace(' ', '_')}")
    candidates.append(Path(tempfile.gettempdir()) / APP_NAME)

    for path in candidates:
        try:
            path.mkdir(parents=True, exist_ok=True)
            return path
        except OSError:
            continue
    return Path(tempfile.gettempdir())
