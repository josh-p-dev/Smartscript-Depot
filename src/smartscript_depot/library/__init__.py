"""Standard library of reusable SmartScript packs."""

from __future__ import annotations

import importlib
from typing import Any

from smartscript_depot.library.barge_in_turn import (
    BackgroundJob,
    BargeInEvent,
    BargeInTurnSmartScript,
    TurnState,
    TurnStateMachine,
)
from smartscript_depot.library.idea_distiller import (
    ConceptNode,
    DistilledIdeaGraph,
    IdeaDistillerSmartScript,
)
from smartscript_depot.library.intent_router import (
    IntentRouteRequest,
    IntentRouteResult,
    IntentRouterSmartScript,
    SkillDefinition,
)
from smartscript_depot.library.living_issue_context_packer import (
    ROLE_PROJECTIONS,
    TIER_CHAR_BUDGETS,
    VALID_LEVELS,
    VALID_ROLES,
    CommentRecord,
    ContextPackRequest,
    ContextPackResult,
    LivingIssueContextPacker,
    ParentEpic,
    SiblingIssue,
    pack_issue_context,
)
from smartscript_depot.library.rich_feedback_synthesis import (
    CapabilityOutcomeBreakdown,
    FeedbackSynthesisRequest,
    FeedbackSynthesisResult,
    RecommendationItem,
    RichFeedbackSynthesizer,
    is_generic_placeholder_title,
    redact_bucket_a,
    synthesize_rich_feedback,
)
from smartscript_depot.library.taste_profiler import (
    StreamingEventV1,
    TasteProfile,
    TasteProfilerSmartScript,
    normalize_spotify_export_entry,
)
from smartscript_depot.library.voice_io import (
    AudioFrame,
    SttBackend,
    TtsBackend,
    VadSegmenter,
    VoiceIOSmartScript,
    VoiceSessionPipeline,
    WakeWordDetector,
)

# Guarded lazy re-exports for sibling living-issue modules built in parallel PRs.
_OPTIONAL_SIBLING_MODULES: tuple[str, ...] = (
    "living_issue_author",
    "living_issue_auditor",
    "living_issue_memory_sync",
    "role_evolver",
    "discussion_triage_and_reply",
    "selective_context_router",
)

_OPTIONAL_EXPORTS_CACHE: dict[str, Any] = {}


def __getattr__(name: str) -> Any:
    if name in _OPTIONAL_EXPORTS_CACHE:
        return _OPTIONAL_EXPORTS_CACHE[name]
    for mod_name in _OPTIONAL_SIBLING_MODULES:
        try:
            module = importlib.import_module(f"smartscript_depot.library.{mod_name}")
        except ModuleNotFoundError:
            continue
        if hasattr(module, name):
            value = getattr(module, name)
            _OPTIONAL_EXPORTS_CACHE[name] = value
            return value
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)


__all__ = [
    "ROLE_PROJECTIONS",
    "TIER_CHAR_BUDGETS",
    "VALID_LEVELS",
    "VALID_ROLES",
    "AudioFrame",
    "BackgroundJob",
    "BargeInEvent",
    "BargeInTurnSmartScript",
    "CapabilityOutcomeBreakdown",
    "CommentRecord",
    "ConceptNode",
    "ContextPackRequest",
    "ContextPackResult",
    "DistilledIdeaGraph",
    "FeedbackSynthesisRequest",
    "FeedbackSynthesisResult",
    "IdeaDistillerSmartScript",
    "IntentRouteRequest",
    "IntentRouteResult",
    "IntentRouterSmartScript",
    "LivingIssueContextPacker",
    "ParentEpic",
    "RecommendationItem",
    "RichFeedbackSynthesizer",
    "SiblingIssue",
    "SkillDefinition",
    "StreamingEventV1",
    "SttBackend",
    "TasteProfile",
    "TasteProfilerSmartScript",
    "TtsBackend",
    "TurnState",
    "TurnStateMachine",
    "VadSegmenter",
    "VoiceIOSmartScript",
    "VoiceSessionPipeline",
    "WakeWordDetector",
    "is_generic_placeholder_title",
    "normalize_spotify_export_entry",
    "pack_issue_context",
    "redact_bucket_a",
    "synthesize_rich_feedback",
]
