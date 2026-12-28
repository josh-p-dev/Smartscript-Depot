"""Barge-in turn state machine SmartScript with non-cancelling background handoff."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

try:
    from smartscript_depot.core.base import SmartScript
except ImportError:
    class SmartScript:  # type: ignore[no-redef]
        """Minimal standalone fallback when core.base is not yet merged."""

        pack_uri: str = ""
        abilities: tuple[str, ...] = ()

_URL_RE = re.compile(r"https?://[^\s)\]>]+(?<![.,!?;:])")
_MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_CODE_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_MD_RE = re.compile(r"[`*_#>~]+")
_BULLET_RE = re.compile(r"^\s*[-*+]\s+", re.MULTILINE)
_WHITESPACE_RE = re.compile(r"\s+")
_SENTENCE_END_RE = re.compile(r"(?<=[.!?])\s+")


class TurnState(str, Enum):
    """Lifecycle states for a voice turn with optional background work."""

    IDLE = "idle"
    SPEAKING = "speaking"
    BARGED_IN = "barged_in"
    BACKGROUND_ACTIVE = "background_active"


@dataclass
class BackgroundJob:
    """Background task that continues running across barge-in interruptions."""

    job_id: str
    label: str
    status: str = "running"
    cancelled: bool = False


@dataclass(frozen=True)
class BargeInEvent:
    """Receipt describing a barge-in interruption and preserved background jobs."""

    interrupt_latency_ms: float
    preserved_jobs: tuple[str, ...]
    spoken_ack: str
    state: TurnState


class TurnStateMachine:
    """Tracks speaking state and preserves running background jobs on barge-in."""

    def __init__(self) -> None:
        self._state: TurnState = TurnState.IDLE
        self._active_jobs: dict[str, BackgroundJob] = {}

    @property
    def state(self) -> TurnState:
        """Current state of the turn machine."""
        return self._state

    @property
    def active_jobs(self) -> dict[str, BackgroundJob]:
        """Currently active background jobs keyed by job_id."""
        return dict(self._active_jobs)

    def begin_speaking(self, text: str, job: BackgroundJob | None = None) -> str:
        """Transition into SPEAKING and optionally register a background job."""
        if job is not None:
            self._active_jobs[job.job_id] = job
        self._state = TurnState.SPEAKING
        return text

    def barge_in(
        self,
        interrupt_fn: Callable[[], None] | None = None,
    ) -> BargeInEvent:
        """Interrupt active speech immediately without cancelling background jobs."""
        start = time.perf_counter()
        if interrupt_fn is not None:
            interrupt_fn()
        latency_ms = round((time.perf_counter() - start) * 1000.0, 4)

        preserved = tuple(
            job.job_id
            for job in self._active_jobs.values()
            if not job.cancelled and job.status == "running"
        )
        if preserved:
            self._state = TurnState.BACKGROUND_ACTIVE
            ack = "Got it, I stopped speaking and kept your background task running."
        else:
            self._state = TurnState.BARGED_IN
            ack = "Got it, go ahead."

        return BargeInEvent(
            interrupt_latency_ms=latency_ms,
            preserved_jobs=preserved,
            spoken_ack=ack,
            state=self._state,
        )

    def complete_job(self, job_id: str) -> None:
        """Mark a background job complete and update machine state when none remain."""
        job = self._active_jobs.pop(job_id, None)
        if job is not None:
            job.status = "completed"
        if not self._active_jobs and self._state == TurnState.BACKGROUND_ACTIVE:
            self._state = TurnState.IDLE


class BargeInTurnSmartScript(SmartScript):
    """Formats concise spoken responses and manages non-cancelling barge-in turns."""

    pack_uri: str = "depot://library/barge-in-turn"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def format_spoken_response(
        self,
        text: str,
        max_sentences: int = 2,
        max_chars: int = 280,
    ) -> str:
        """Strip markdown, URLs, and bullets into concise natural speech."""
        cleaned = _CODE_BLOCK_RE.sub("", text)
        cleaned = _MARKDOWN_LINK_RE.sub(r"\1", cleaned)
        cleaned = _URL_RE.sub("", cleaned)
        cleaned = _BULLET_RE.sub("", cleaned)
        cleaned = _INLINE_MD_RE.sub("", cleaned)
        cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()

        if not cleaned:
            return ""

        sentences = _SENTENCE_END_RE.split(cleaned)
        selected = " ".join(sentences[:max_sentences]).strip()
        if len(selected) > max_chars:
            selected = selected[: max_chars - 3].rstrip() + "..."
        return selected

    def create_state_machine(self) -> TurnStateMachine:
        """Create a fresh TurnStateMachine instance."""
        return TurnStateMachine()
