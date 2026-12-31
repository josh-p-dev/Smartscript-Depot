"""Async-safe ContextVar `/do` frame stack with read-only env ancestry seeding."""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar

DO_STACK_PRIMARY_ENV_VAR = "SMARTSCRIPT_DO_STACK"
DO_STACK_COMPAT_ENV_VAR = "FRACTALPUS_DO_STACK"

_DO_STACK_VAR: ContextVar[tuple[str, ...] | None] = ContextVar(
    "smartscript_do_stack",
    default=None,
)


def _parse_env_stack(env: Mapping[str, str]) -> tuple[str, ...]:
    raw = env.get(DO_STACK_PRIMARY_ENV_VAR, "").strip()
    if not raw:
        raw = env.get(DO_STACK_COMPAT_ENV_VAR, "").strip()
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def current_do_stack(env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Return the active immutable `/do` frame stack, seeding read-only from env if unset."""
    active = _DO_STACK_VAR.get()
    if active is not None:
        return active
    source = os.environ if env is None else env
    return _parse_env_stack(source)


@contextmanager
def do_frame_scope(
    verb_id: str,
    args_digest: str,
    *,
    max_depth: int,
    cycle_exc_cls: type[Exception],
    depth_exc_cls: type[Exception],
) -> Iterator[list[str]]:
    """Enter a `/do` frame using ContextVar token reset without mutating `os.environ`."""
    stack = current_do_stack()
    frame_key = f"{verb_id}:{args_digest[:16]}"
    if frame_key in stack:
        raise cycle_exc_cls(f"DO_CYCLE_DETECTED: {frame_key} already in stack")
    if len(stack) >= max_depth:
        raise depth_exc_cls(f"DO_DEPTH_EXCEEDED: depth {len(stack) + 1} > {max_depth}")
    next_stack = (*stack, frame_key)
    token = _DO_STACK_VAR.set(next_stack)
    try:
        yield list(next_stack)
    finally:
        _DO_STACK_VAR.reset(token)


def child_env_with_do_stack(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a fresh env dict carrying the active `/do` stack for child subprocesses."""
    source = os.environ if base_env is None else base_env
    merged = dict(source)
    stack = current_do_stack(source)
    if stack:
        serialized = ",".join(stack)
        merged[DO_STACK_PRIMARY_ENV_VAR] = serialized
        merged[DO_STACK_COMPAT_ENV_VAR] = serialized
    return merged


__all__ = [
    "DO_STACK_COMPAT_ENV_VAR",
    "DO_STACK_PRIMARY_ENV_VAR",
    "child_env_with_do_stack",
    "current_do_stack",
    "do_frame_scope",
]
