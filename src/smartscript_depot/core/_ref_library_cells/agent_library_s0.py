"""Lazy-delegated S0 handlers for agent, routing, feedback, taste, and voice packs.

Zero eager imports of ``smartscript_depot.library.*`` occur at module load time;
each handler imports its target module only on first invocation.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from smartscript_depot.core._ref_library_cells.coercion import (
    _as_dict,
    _as_str_tuple,
    extract_text,
)
from smartscript_depot.core.algebra import ExecContext


def _barge_in_format_spoken(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.barge_in_turn import BargeInTurnSmartScript

    data = _as_dict(inp)
    text = str(data.get("response_text") or data.get("text") or (inp if isinstance(inp, str) else ""))
    spoken = BargeInTurnSmartScript().format_spoken_response(
        text,
        max_sentences=int(data.get("max_sentences", 2)),
        max_chars=int(data.get("max_chars", 280)),
    )
    return {"spoken_text": spoken, "gear_used": "s0_local", "provenance": "s0_deterministic"}


def _barge_in_state_machine(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.barge_in_turn import BackgroundJob, BargeInTurnSmartScript

    data = _as_dict(inp)
    machine = BargeInTurnSmartScript().create_state_machine()
    job_ids = _as_str_tuple(data.get("active_background_job_ids"))
    for jid in job_ids:
        machine.begin_speaking(str(data.get("response_text") or ""), job=BackgroundJob(jid, jid))
    if not job_ids and str(data.get("current_state") or "") == "speaking":
        machine.begin_speaking(str(data.get("response_text") or ""))
    event = machine.barge_in()
    return {
        "state": event.state.value,
        "preserved_jobs": list(event.preserved_jobs),
        "spoken_ack": event.spoken_ack,
        "interrupt_latency_ms": event.interrupt_latency_ms,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _coerce_skills(raw_skills: Any) -> tuple[Any, ...]:
    from smartscript_depot.library.intent_router import SkillDefinition

    skills = []
    if isinstance(raw_skills, Sequence) and not isinstance(raw_skills, (str, bytes)):
        for item in raw_skills:
            if isinstance(item, SkillDefinition):
                skills.append(item)
            elif isinstance(item, Mapping):
                skills.append(
                    SkillDefinition(
                        name=str(item.get("name") or item.get("skill_id") or ""),
                        description=str(item.get("description") or ""),
                        keywords=_as_str_tuple(item.get("keywords")),
                    )
                )
    return tuple(skills)


def _intent_normalize_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.intent_router import IntentRouterSmartScript

    data = _as_dict(inp)
    text = str(data.get("utterance") or data.get("text") or (inp if isinstance(inp, str) else ""))
    out = dict(data)
    out.update(
        {
            "normalized_text": IntentRouterSmartScript().normalize_s0(text),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _intent_score_local(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.intent_router import IntentRouterSmartScript

    data = _as_dict(inp)
    router = IntentRouterSmartScript()
    normalized = str(data.get("normalized_text") or router.normalize_s0(extract_text(inp)))
    skills = _coerce_skills(data.get("available_skills") or data.get("skills"))
    scored = router._score_local(normalized, skills)
    return {
        "normalized_text": normalized,
        "candidates": scored,
        "selected_skill": scored[0]["skill"] if scored else None,
        "confidence": float(scored[0]["score"]) if scored else 0.0,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _feedback_redact_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.rich_feedback_synthesis import RichFeedbackSynthesizer

    data = _as_dict(inp)
    res = RichFeedbackSynthesizer().synthesize(data).to_dict()
    out = dict(data)
    out.update(res)
    return out


def _feedback_anti_sparsity_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.rich_feedback_synthesis import (
        RichFeedbackSynthesizer,
        is_generic_placeholder_title,
    )

    data = _as_dict(inp)
    if "verdict" in data and "block_reasons" in data:
        return {
            "verdict": data["verdict"],
            "block_reasons": list(data["block_reasons"]),
            "generic_title": is_generic_placeholder_title(str(data.get("title") or "")),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    res = RichFeedbackSynthesizer().synthesize(data)
    return {
        "verdict": res.verdict,
        "block_reasons": list(res.block_reasons),
        "generic_title": is_generic_placeholder_title(res.title),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _role_evolver_run_s0(inp: Any) -> dict[str, Any]:
    from smartscript_depot.library.role_evolver import evolve_roles

    data = _as_dict(inp)
    raw_mode = str(data.get("mode") or "mint").strip().lower()
    mode = raw_mode if raw_mode in ("mint", "evolve", "autophagy") else "mint"
    raw_scars = data.get("scar_records")
    scars = tuple(raw_scars) if isinstance(raw_scars, Sequence) and not isinstance(raw_scars, (str, bytes)) else ()
    raw_outcomes = data.get("role_outcomes")
    outcomes = tuple(raw_outcomes) if isinstance(raw_outcomes, Sequence) and not isinstance(raw_outcomes, (str, bytes)) else ()
    res = evolve_roles(
        mode,  # type: ignore[arg-type]
        repo_files=_as_str_tuple(data.get("repo_files")),
        scar_records=scars,
        role_outcomes=outcomes,
        candidate_role=data.get("candidate_role") if isinstance(data.get("candidate_role"), Mapping) else None,
        existing_role=data.get("existing_role") if isinstance(data.get("existing_role"), Mapping) else None,
        now_utc=str(data["now_utc"]) if data.get("now_utc") else None,
    )
    return res.to_dict()


def _role_evolver_scan_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    out = _as_dict(inp)
    out.update(_role_evolver_run_s0(inp))
    return out


def _role_evolver_validate_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return _role_evolver_run_s0(inp)


def _selective_context_run_s0(inp: Any) -> dict[str, Any]:
    from smartscript_depot.library.selective_context_router import route_selective_context

    data = _as_dict(inp)
    raw_items = data.get("items")
    items = tuple(raw_items) if isinstance(raw_items, Sequence) and not isinstance(raw_items, (str, bytes)) else ()
    raw_fmt = str(data.get("output_format") or "sections").strip().lower()
    out_fmt = raw_fmt if raw_fmt in ("sections", "json") else "sections"
    res = route_selective_context(
        role_id=str(data.get("role_id") or ""),
        task_family=str(data.get("task_family") or ""),
        items=items,
        touched_globs=_as_str_tuple(data.get("touched_globs")),
        char_budget=int(data.get("char_budget") or 4000),
        output_format=out_fmt,  # type: ignore[arg-type]
    )
    return res.to_dict()


def _selective_context_match_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    out = _as_dict(inp)
    out.update(_selective_context_run_s0(inp))
    return out


def _selective_context_compact_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return _selective_context_run_s0(inp)


def _taste_normalize_s0(inp: Any, _ctx: ExecContext | None = None) -> tuple[Any, ...]:
    from smartscript_depot.library.taste_profiler import (
        StreamingEventV1,
        normalize_spotify_export_entry,
    )

    if isinstance(inp, Mapping) and isinstance(inp.get("events"), Sequence):
        raw_items: Sequence[Any] = inp["events"]
    elif isinstance(inp, Sequence) and not isinstance(inp, (str, bytes)):
        raw_items = inp
    else:
        raw_items = ()
    events: list[StreamingEventV1] = []
    for idx, item in enumerate(raw_items):
        if isinstance(item, StreamingEventV1):
            events.append(item)
        elif isinstance(item, Mapping):
            events.append(normalize_spotify_export_entry(dict(item), index=idx))
    return tuple(events)


def _taste_build_profile_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    from smartscript_depot.library.taste_profiler import TasteProfilerSmartScript

    events = inp if isinstance(inp, tuple) else _taste_normalize_s0(inp)
    return TasteProfilerSmartScript().build_profile(events)


def _taste_summary_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    events = inp if isinstance(inp, tuple) else _taste_normalize_s0(inp)
    return {
        "event_count": len(events),
        "total_ms_played": sum(getattr(e, "ms_played", 0) for e in events),
        "unique_artists": len({getattr(e, "artist_name", "") for e in events if getattr(e, "artist_name", "")}),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _voice_io_contracts_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library import voice_io

    data = _as_dict(inp)
    contract_names = (
        "AudioFrame",
        "WakeWordDetector",
        "VadSegmenter",
        "SttBackend",
        "TtsBackend",
        "VoiceSessionPipeline",
    )
    present = [name for name in contract_names if hasattr(voice_io, name)]
    return {
        "contracts": contract_names,
        "present": tuple(present),
        "local_only": bool(data.get("local_only", True)),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _voice_io_pipeline_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.voice_io import VoiceIOSmartScript, VoiceSessionPipeline

    data = _as_dict(inp)
    pipeline = data.get("pipeline") if isinstance(data.get("pipeline"), VoiceSessionPipeline) else None
    if pipeline is None and all(data.get(k) is not None for k in ("wake_word", "vad", "stt", "tts")):
        pipeline = VoiceIOSmartScript().create_pipeline(
            wake_word=data["wake_word"],
            vad=data["vad"],
            stt=data["stt"],
            tts=data["tts"],
        )
    return {
        "pipeline_ready": pipeline is not None,
        "frame_processed": False,
        "transcript": None,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


__all__ = [
    "_barge_in_format_spoken",
    "_barge_in_state_machine",
    "_coerce_skills",
    "_feedback_anti_sparsity_s0",
    "_feedback_redact_s0",
    "_intent_normalize_s0",
    "_intent_score_local",
    "_role_evolver_run_s0",
    "_role_evolver_scan_s0",
    "_role_evolver_validate_s0",
    "_selective_context_compact_s0",
    "_selective_context_match_s0",
    "_selective_context_run_s0",
    "_taste_build_profile_s0",
    "_taste_normalize_s0",
    "_taste_summary_s0",
    "_voice_io_contracts_s0",
    "_voice_io_pipeline_s0",
]
