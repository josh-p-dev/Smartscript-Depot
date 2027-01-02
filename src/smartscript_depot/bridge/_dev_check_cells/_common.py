"""Shared timing and receipt construction helpers for dev-check probe cells."""

from __future__ import annotations

import time
from typing import Any


def elapsed_ms(start_ns: int) -> float:
    """Return rounded elapsed milliseconds since *start_ns*."""
    return round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)


def make_check(
    check_id: str,
    title: str,
    status: str,
    message: str,
    fix_hint: str,
    elapsed: float,
    sha384: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    """Construct a standardized dev-check probe result dictionary."""
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "message": message,
        "fix_hint": fix_hint if status != "pass" else "",
        "elapsed_ms": elapsed,
        "sha384": sha384,
        "evidence": evidence,
    }
