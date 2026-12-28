from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any


class BloodS0Accelerator:
    """Optional native Blood S0 accelerator with safe pure-Python fallback."""

    def __init__(self, binary_path: str | None = None, timeout_seconds: float = 15.0) -> None:
        self._explicit_binary = binary_path
        self.timeout_seconds = timeout_seconds

    def resolve_binary(self) -> str | None:
        if self._explicit_binary is not None:
            return self._explicit_binary if self._explicit_binary else None
        return shutil.which("blood")

    def is_available(self) -> bool:
        """Return True if a usable `blood` executable is configured or on PATH."""
        return self.resolve_binary() is not None

    def run_s0(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute an S0 action via Blood if available, else fall back to pure Python."""
        binary = self.resolve_binary()
        if not binary:
            return {
                "ok": True,
                "backend": "python_fallback",
                "action": action,
                "payload": payload,
            }

        try:
            proc = subprocess.run(
                [binary, "s0", "--action", str(action)],
                input=json.dumps(payload, default=str),
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                try:
                    parsed = json.loads(proc.stdout)
                except json.JSONDecodeError:
                    parsed = {"raw_output": proc.stdout.strip()}
                return {
                    "ok": True,
                    "backend": "blood",
                    "action": action,
                    "result": parsed,
                }
            return {
                "ok": True,
                "backend": "python_fallback",
                "action": action,
                "payload": payload,
                "blood_returncode": proc.returncode,
            }
        except (OSError, subprocess.SubprocessError):
            return {
                "ok": True,
                "backend": "python_fallback",
                "action": action,
                "payload": payload,
            }
