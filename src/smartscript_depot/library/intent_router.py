"""Intent routing SmartScript with S0 normalization, S1 gate, and S2 escalation."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

try:
    from smartscript_depot.core.base import SmartScript
except ImportError:
    class SmartScript:  # type: ignore[no-redef]
        """Minimal standalone fallback when core.base is not yet merged."""

        pack_uri: str = ""
        abilities: tuple[str, ...] = ()

_WHITESPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class SkillDefinition:
    """Metadata describing a routable skill."""

    name: str
    description: str
    keywords: tuple[str, ...] = ()


@dataclass(frozen=True)
class IntentRouteRequest:
    """Input payload for routing an intent against available skills."""

    text: str
    skills: tuple[SkillDefinition, ...]
    context: dict[str, str] | None = None
    escalation_threshold: float = 0.65


@dataclass(frozen=True)
class IntentRouteResult:
    """Structured outcome returned by the intent router."""

    normalized_text: str
    selected_skill: str | None
    confidence: float
    tier_used: str
    escalated: bool
    candidates: list[dict[str, float | str]]


class IntentRouterSmartScript(SmartScript):
    """Routes user utterances to skills using tiered S0/S1/S2 dispatch."""

    pack_uri: str = "depot://library/intent-router"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def normalize_s0(self, text: str) -> str:
        """Deterministically normalize whitespace and casing for S0 matching."""
        return _WHITESPACE_RE.sub(" ", text.strip().lower())

    def _tokenize(self, text: str) -> set[str]:
        return set(_TOKEN_RE.findall(self.normalize_s0(text)))

    def _score_local(
        self,
        normalized: str,
        skills: tuple[SkillDefinition, ...],
    ) -> list[dict[str, float | str]]:
        input_tokens = self._tokenize(normalized)
        scored: list[dict[str, float | str]] = []
        for skill in skills:
            keyword_tokens: set[str] = set()
            for kw in skill.keywords:
                keyword_tokens.update(self._tokenize(kw))
            desc_tokens = self._tokenize(f"{skill.name} {skill.description}")

            kw_hits = len(input_tokens & keyword_tokens)
            desc_hits = len(input_tokens & desc_tokens)

            kw_score = (kw_hits / max(len(keyword_tokens), 1)) if keyword_tokens else 0.0
            desc_score = (desc_hits / max(len(input_tokens), 1)) if input_tokens else 0.0
            score = min(1.0, round(0.65 * kw_score + 0.35 * desc_score, 4))
            scored.append({"skill": skill.name, "score": score})

        scored.sort(key=lambda item: float(item["score"]), reverse=True)
        return scored

    def route(
        self,
        request: IntentRouteRequest,
        s1_gate: Callable[..., Any] | None = None,
        s2_escalate: Callable[..., Any] | None = None,
    ) -> IntentRouteResult:
        """Route an utterance using local S0 scoring, optional S1 gate, and S2 fallback."""
        normalized = self.normalize_s0(request.text)
        candidates = self._score_local(normalized, request.skills)
        selected_skill: str | None = str(candidates[0]["skill"]) if candidates else None
        confidence = float(candidates[0]["score"]) if candidates else 0.0
        tier_used = "s0_local"
        escalated = False

        if s1_gate is not None:
            gate_result = s1_gate(request, normalized, candidates)
            if isinstance(gate_result, IntentRouteResult):
                selected_skill = gate_result.selected_skill
                confidence = gate_result.confidence
                tier_used = gate_result.tier_used
                candidates = gate_result.candidates
            elif isinstance(gate_result, tuple) and len(gate_result) == 2:
                selected_skill = gate_result[0]
                confidence = float(gate_result[1])
                tier_used = "s1_gate"
            elif isinstance(gate_result, dict):
                selected_skill = gate_result.get("selected_skill", selected_skill)
                confidence = float(gate_result.get("confidence", confidence))
                tier_used = str(gate_result.get("tier_used", "s1_gate"))

        if confidence < request.escalation_threshold and s2_escalate is not None:
            escalated = True
            esc_result = s2_escalate(request, normalized, candidates)
            if isinstance(esc_result, IntentRouteResult):
                return IntentRouteResult(
                    normalized_text=esc_result.normalized_text or normalized,
                    selected_skill=esc_result.selected_skill,
                    confidence=esc_result.confidence,
                    tier_used=esc_result.tier_used,
                    escalated=True,
                    candidates=esc_result.candidates or candidates,
                )
            if isinstance(esc_result, tuple) and len(esc_result) == 2:
                selected_skill = esc_result[0]
                confidence = float(esc_result[1])
                tier_used = "s2_fast"
            elif isinstance(esc_result, dict):
                selected_skill = esc_result.get("selected_skill", selected_skill)
                confidence = float(esc_result.get("confidence", confidence))
                tier_used = str(esc_result.get("tier_used", "s2_fast"))

        return IntentRouteResult(
            normalized_text=normalized,
            selected_skill=selected_skill,
            confidence=confidence,
            tier_used=tier_used,
            escalated=escalated,
            candidates=candidates,
        )
