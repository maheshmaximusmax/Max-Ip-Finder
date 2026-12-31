"""Max Ip Finder discovery engine package."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

APP_NAME = "Max Ip Finder"
APP_VERSION = "1.2.0"
APP_ID = "MaxIpFinder.Desktop.1.2"
APP_PUBLISHER = "Max Engineering Tools"


def get_user_data_dir() -> Path:
    """Return writable per-user data directory for Windows, macOS, or Linux."""
    candidates: list[Path] = []
    if sys.platform == "darwin":
        candidates.append(Path.home() / "Library" / "Application Support" / APP_NAME)
    elif os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            candidates.append(Path(base) / APP_NAME)
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            candidates.append(Path(xdg) / APP_NAME)
        candidates.append(Path.home() / ".local" / "share" / APP_NAME)

    candidates.append(Path.home() / f".{APP_NAME.lower().replace(' ', '_')}")
    candidates.append(Path(tempfile.gettempdir()) / APP_NAME)

    for path in candidates:
        try:
            path.mkdir(parents=True, exist_ok=True)
            return path
        except OSError:
            continue
    return Path(tempfile.gettempdir())
