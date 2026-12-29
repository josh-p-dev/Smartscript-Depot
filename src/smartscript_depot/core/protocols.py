"""Core runtime protocols for SmartScript Depot."""

from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

__all__ = ["RouterProtocol"]


@runtime_checkable
class RouterProtocol(Protocol):
    """Structural protocol for model and HTTP routing backends."""

    def resolve(self, need: Any) -> Any: ...

    def invoke_s1(
        self,
        primitive: Literal["noul", "choice", "score", "box"],
        prompt: str,
        options: list[str] | None = None,
        **extra: Any,
    ) -> dict[str, Any]: ...

    def invoke_s2(
        self,
        messages: list[dict[str, Any]],
        need: Any = "s2_fast",
        escalate_if_complex: bool = False,
        use_cache: bool = True,
        **extra: Any,
    ) -> dict[str, Any]: ...

    def invoke_http(  # noqa: PLR0913
        self,
        *,
        url: str | None = None,
        route: str | None = None,
        payload: Any = None,
        prompt: str | None = None,
        idempotent: bool = False,
        ctx: Any = None,
        **extra: Any,
    ) -> Any: ...

    def gate_s1(
        self,
        *,
        step: Any,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]: ...

    def reason_s2(
        self,
        *,
        step: Any,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]: ...
