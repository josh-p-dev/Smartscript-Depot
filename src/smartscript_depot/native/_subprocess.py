"""Internal cross-platform subprocess helper utilities for native Blood execution."""

from __future__ import annotations

import subprocess
import sys
from typing import Any


def _silent_subprocess_kwargs() -> dict[str, Any]:
    """Return platform-specific kwargs to suppress console windows on Windows."""
    if sys.platform == "win32":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        return {
            "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            "startupinfo": startupinfo,
        }
    return {}
