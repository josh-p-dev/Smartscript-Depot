"""Pure-stdlib coercion and text-extraction helpers for S0 reference handlers."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any


def extract_suffix(ref: str) -> str:
    """Return the trailing action/step segment of a ``ns:name`` or ``ns.name`` ref."""
    if ":" in ref:
        return ref.rsplit(":", 1)[-1]
    if "." in ref:
        return ref.rsplit(".", 1)[-1]
    return ref


def extract_text(inp: Any) -> str:
    """Extract canonical text payload from a string, mapping, or arbitrary value."""
    if isinstance(inp, str):
        return inp
    if isinstance(inp, Mapping):
        for key in ("log_text", "normalized_log", "content", "text", "input", "prompt"):
            val = inp.get(key)
            if isinstance(val, str):
                return val
        return json.dumps(dict(inp), sort_keys=True, default=str)
    if inp is None:
        return ""
    return str(inp)


def _as_dict(inp: Any) -> dict[str, Any]:
    return dict(inp) if isinstance(inp, Mapping) else {}


def _as_str_tuple(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        return tuple(str(x) for x in raw if str(x).strip())
    return ()


__all__ = [
    "_as_dict",
    "_as_str_tuple",
    "extract_suffix",
    "extract_text",
]
