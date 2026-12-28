"""Behavioral unit tests for reusable SmartScript library modules, packs, docs, and CI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.library import (
    AudioFrame,
    BackgroundJob,
    BargeInEvent,
    BargeInTurnSmartScript,
    ConceptNode,
    DistilledIdeaGraph,
    IdeaDistillerSmartScript,
    IntentRouteRequest,
    IntentRouterSmartScript,
    IntentRouteResult,
    SkillDefinition,
    StreamingEventV1,
    SttBackend,
    TasteProfile,
    TasteProfilerSmartScript,
    TtsBackend,
    TurnState,
    TurnStateMachine,
    VadSegmenter,
    VoiceIOSmartScript,
    VoiceSessionPipeline,
    WakeWordDetector,
    normalize_spotify_export_entry,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
LIBRARY_SRC_DIR = REPO_ROOT / "src" / "smartscript_depot" / "library"
LIBRARY_PACKS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packs" / "library"

EXPECTED_PACKS = (
    "intent-router.smartscript.json",
    "idea-distiller.smartscript.json",
    "taste-profiler.smartscript.json",
    "voice-io.smartscript.json",
    "barge-in-turn.smartscript.json",
)

REQUIRED_PACK_FIELDS = (
    "uri",
    "extends",
    "name",
    "version",
    "description",
    "abilities",
    "gears",
    "input_schema",
    "output_schema",
    "tags",
)


def _forbidden_model_slugs() -> tuple[str, ...]:
    """Build forbidden model slug tokens dynamically to avoid self-matching."""
    return (
        "gp" + "t-",
        "cla" + "ude-",
        "gem" + "ini-",
        "deep" + "seek-",
        "lla" + "ma-",
        "je" + "v-",
        "anth" + "ropic",
        "open" + "ai",
        ":fl" + "oor",
    )


def _forbidden_hygiene_tokens() -> tuple[str, ...]:
    """Build forbidden host path and secret prefix tokens dynamically."""
    return (
        "C:\\" + "Users\\",
        "/Us" + "ers/",
        "D:" + "\\",
        "s" + "k-",
        "gh" + "p_",
        "AK" + "IA",
    )


# ---------------------------------------------------------------------------
# 1. IntentRouterSmartScript
# ---------------------------------------------------------------------------


def test_intent_router_normalize_s0() -> None:
    router = IntentRouterSmartScript()
    assert router.normalize_s0("  Play   SOME\tLoFi\nBeats  ") == "play some lofi beats"


def test_intent_router_offline_deterministic_routing() -> None:
    router = IntentRouterSmartScript()
    skills = (
        SkillDefinition(
            name="calendar",
            description="Manage schedule events and meetings",
            keywords=("meeting", "calendar", "schedule"),
        ),
        SkillDefinition(
            name="music",
            description="Play tracks, albums, and playlists",
            keywords=("play", "music", "track"),
        ),
    )
    req = IntentRouteRequest(text="Please play music track", skills=skills)
    result = router.route(req)
    assert isinstance(result, IntentRouteResult)
    assert result.selected_skill == "music"
    assert result.tier_used == "s0_local"
    assert result.escalated is False
    assert result.normalized_text == "please play music track"
    assert result.candidates[0]["skill"] == "music"


def test_intent_router_s1_gate_and_s2_escalation() -> None:
    router = IntentRouterSmartScript()
    skills = (
        SkillDefinition(name="search", description="Search docs", keywords=("search",)),
        SkillDefinition(name="notes", description="Take notes", keywords=("note",)),
    )
    req = IntentRouteRequest(text="ambiguous request", skills=skills, escalation_threshold=0.7)

    s1_called = False
    s2_called = False

    def fake_s1_gate(
        request: IntentRouteRequest,
        normalized: str,
        candidates: list[dict[str, float | str]],
    ) -> tuple[str, float]:
        nonlocal s1_called
        s1_called = True
        assert request is req
        assert normalized == "ambiguous request"
        assert len(candidates) == 2
        return ("search", 0.4)

    def fake_s2_escalate(
        request: IntentRouteRequest,
        normalized: str,
        candidates: list[dict[str, float | str]],
    ) -> dict[str, Any]:
        nonlocal s2_called
        s2_called = True
        assert request is req
        assert normalized == "ambiguous request"
        return {"selected_skill": "notes", "confidence": 0.92, "tier_used": "s2_fast"}

    result = router.route(req, s1_gate=fake_s1_gate, s2_escalate=fake_s2_escalate)
    assert s1_called is True
    assert s2_called is True
    assert result.selected_skill == "notes"
    assert result.confidence == 0.92
    assert result.tier_used == "s2_fast"
    assert result.escalated is True


def test_intent_router_no_escalation_when_confident() -> None:
    router = IntentRouterSmartScript()
    skills = (SkillDefinition(name="timer", description="Set timers", keywords=("timer",)),)
    req = IntentRouteRequest(text="set timer", skills=skills, escalation_threshold=0.6)

    def fake_s1_gate(
        _req: IntentRouteRequest,
        _norm: str,
        _cands: list[dict[str, float | str]],
    ) -> IntentRouteResult:
        return IntentRouteResult(
            normalized_text="set timer",
            selected_skill="timer",
            confidence=0.95,
            tier_used="s1_gate",
            escalated=False,
            candidates=[{"skill": "timer", "score": 0.95}],
        )

    def fail_s2(*_args: Any) -> Any:
        raise AssertionError("s2_escalate must not be called when confidence >= threshold")

    result = router.route(req, s1_gate=fake_s1_gate, s2_escalate=fail_s2)
    assert result.selected_skill == "timer"
    assert result.tier_used == "s1_gate"
    assert result.escalated is False


# ---------------------------------------------------------------------------
# 2. IdeaDistillerSmartScript
# ---------------------------------------------------------------------------


def test_idea_distiller_verbatim_and_graph_extraction() -> None:
    distiller = IdeaDistillerSmartScript()
    raw = (
        "Build a plugin for Obsidian Sync with #knowledge-graph and #local.\n"
        "Connect it to [[SmartScript Depot]] and mention Ada Lovelace."
    )
    graph = distiller.distill(raw, existing_concepts=("Obsidian Sync",))
    assert isinstance(graph, DistilledIdeaGraph)
    assert graph.verbatim_archive == raw
    assert len(graph.nodes) == 2
    assert all(isinstance(node, ConceptNode) for node in graph.nodes)
    assert "knowledge-graph" in graph.tags
    assert "local" in graph.tags
    assert "SmartScript Depot" in graph.wikilinks
    assert "Obsidian Sync" in graph.wikilinks
    assert "Ada Lovelace" in graph.entities


def test_idea_distiller_s2_extractor_enrichment() -> None:
    distiller = IdeaDistillerSmartScript()
    raw = "Raw thought about caching."

    def fake_s2(
        text: str,
        nodes: tuple[ConceptNode, ...],
        existing: tuple[str, ...],
    ) -> DistilledIdeaGraph:
        assert text == raw
        assert len(nodes) == 1
        assert existing == ("Caching",)
        enriched_node = ConceptNode(
            node_id="s2-1",
            title="Enriched Caching",
            summary="Structured caching note",
            tags=("perf",),
            entities=(),
            wikilinks=("Caching",),
        )
        return DistilledIdeaGraph(
            verbatim_archive="modified-ignored",
            nodes=(enriched_node,),
            tags=("perf",),
            entities=(),
            wikilinks=("Caching",),
        )

    graph = distiller.distill(raw, existing_concepts=("Caching",), s2_extractor=fake_s2)
    # Verbatim archive must always preserve raw_text
    assert graph.verbatim_archive == raw
    assert graph.nodes[0].node_id == "s2-1"
    assert graph.tags == ("perf",)
    assert graph.wikilinks == ("Caching",)


# ---------------------------------------------------------------------------
# 3. TasteProfilerSmartScript
# ---------------------------------------------------------------------------


def test_normalize_spotify_export_entry_classic_and_extended() -> None:
    classic = {
        "endTime": "2024-01-15 10:30",
        "trackName": "Midnight City",
        "artistName": "M83",
        "msPlayed": 243000,
        "mood_tags": ["energetic"],
        "activity_hint": "commute",
        "release_year": 2011,
        "skipped": False,
    }
    extended = {
        "ts": "2024-02-20T18:00:00Z",
        "master_metadata_track_name": "Nights",
        "master_metadata_album_artist_name": "Frank Ocean",
        "master_metadata_album_album_name": "Blonde",
        "ms_played": 307000,
        "skipped": True,
        "release_year": 2016,
    }

    ev_classic = normalize_spotify_export_entry(classic, index=0)
    assert isinstance(ev_classic, StreamingEventV1)
    assert ev_classic.track_name == "Midnight City"
    assert ev_classic.artist_name == "M83"
    assert ev_classic.ms_played == 243000
    assert ev_classic.source == "spotify"
    assert ev_classic.mood_tags == ("energetic",)
    assert ev_classic.activity_hint == "commute"
    assert ev_classic.release_year == 2011
    assert ev_classic.skipped is False

    ev_extended = normalize_spotify_export_entry(extended, index=1)
    assert ev_extended.timestamp_utc == "2024-02-20T18:00:00Z"
    assert ev_extended.track_name == "Nights"
    assert ev_extended.artist_name == "Frank Ocean"
    assert ev_extended.album_name == "Blonde"
    assert ev_extended.ms_played == 307000
    assert ev_extended.skipped is True


def test_taste_profiler_build_profile_and_empty() -> None:
    profiler = TasteProfilerSmartScript()
    empty = profiler.build_profile([])
    assert isinstance(empty, TasteProfile)
    assert empty.event_count == 0
    assert empty.discovery_ratio == 0.0
    assert empty.skip_rate == 0.0

    events = [
        StreamingEventV1(
            event_id="1",
            timestamp_utc="2024-01-01T00:00:00Z",
            track_name="T1",
            artist_name="Artist A",
            ms_played=1000,
            mood_tags=("calm",),
            activity_hint="focus",
            release_year=2021,
            skipped=False,
        ),
        StreamingEventV1(
            event_id="2",
            timestamp_utc="2024-01-02T00:00:00Z",
            track_name="T2",
            artist_name="Artist A",
            ms_played=2000,
            mood_tags=("calm", "focus"),
            activity_hint="focus",
            release_year=2023,
            skipped=True,
        ),
        StreamingEventV1(
            event_id="3",
            timestamp_utc="2024-01-03T00:00:00Z",
            track_name="T3",
            artist_name="Artist B",
            ms_played=3000,
            mood_tags=("upbeat",),
            activity_hint="workout",
            release_year=1998,
            skipped=False,
        ),
        StreamingEventV1(
            event_id="4",
            timestamp_utc="2024-01-04T00:00:00Z",
            track_name="T4",
            artist_name="Artist C",
            ms_played=4000,
            mood_tags=("calm",),
            activity_hint="sleep",
            release_year=None,
            skipped=False,
        ),
    ]
    profile = profiler.build_profile(events)
    assert profile.event_count == 4
    assert profile.total_ms_played == 10000
    assert profile.top_artists[0] == ("Artist A", 2)
    assert profile.discovery_ratio == pytest.approx(3 / 4, abs=1e-4)
    assert profile.skip_rate == pytest.approx(1 / 4, abs=1e-4)
    assert profile.mood_distribution["calm"] == pytest.approx(0.6, abs=1e-4)
    assert profile.activity_distribution["focus"] == pytest.approx(0.5, abs=1e-4)
    assert profile.era_distribution["2020s"] == pytest.approx(0.5, abs=1e-4)
    assert profile.era_distribution["1990s"] == pytest.approx(0.25, abs=1e-4)
    assert profile.era_distribution["unknown"] == pytest.approx(0.25, abs=1e-4)


# ---------------------------------------------------------------------------
# 4. VoiceIOSmartScript
# ---------------------------------------------------------------------------


class _FakeWakeWord:
    def __init__(self) -> None:
        self.calls = 0

    def detect(self, frame: AudioFrame) -> bool:
        self.calls += 1
        return b"wake" in frame.samples


class _FakeVad:
    def __init__(self) -> None:
        self.buffer: list[AudioFrame] = []

    def is_speech(self, frame: AudioFrame) -> bool:
        if b"speech" in frame.samples:
            self.buffer.append(frame)
            return True
        return False

    def flush(self) -> list[AudioFrame]:
        flushed = list(self.buffer)
        self.buffer.clear()
        return flushed


class _FakeStt:
    def transcribe(self, frames: list[AudioFrame]) -> str:
        return f"transcribed:{len(frames)}"


class _FakeTts:
    def __init__(self) -> None:
        self.spoken: list[str] = []
        self.interrupted = 0

    def speak(self, text: str) -> None:
        self.spoken.append(text)

    def interrupt(self) -> float:
        self.interrupted += 1
        return 12.5


def test_voice_io_protocols_and_pipeline_flow() -> None:
    wake = _FakeWakeWord()
    vad = _FakeVad()
    stt = _FakeStt()
    tts = _FakeTts()

    assert isinstance(wake, WakeWordDetector)
    assert isinstance(vad, VadSegmenter)
    assert isinstance(stt, SttBackend)
    assert isinstance(tts, TtsBackend)

    script = VoiceIOSmartScript()
    pipeline = script.create_pipeline(wake_word=wake, vad=vad, stt=stt, tts=tts)
    assert isinstance(pipeline, VoiceSessionPipeline)

    # Non-wake silence ignored
    assert pipeline.process_frame(AudioFrame(samples=b"silence")) is None
    # Wake + speech arms and buffers
    assert pipeline.process_frame(AudioFrame(samples=b"wake-speech")) is None
    assert pipeline.process_frame(AudioFrame(samples=b"speech")) is None
    # End of speech triggers flush + STT
    transcript = pipeline.process_frame(AudioFrame(samples=b"silence"))
    assert transcript == "transcribed:2"

    pipeline.speak("Hello there")
    assert tts.spoken == ["Hello there"]
    latency = pipeline.interrupt()
    assert latency == 12.5
    assert tts.interrupted == 1


# ---------------------------------------------------------------------------
# 5. BargeInTurnSmartScript
# ---------------------------------------------------------------------------


def test_barge_in_format_spoken_response() -> None:
    script = BargeInTurnSmartScript()
    raw = (
        "```python\nprint('ignore')\n```\n"
        "- **First** sentence with [docs](https://example.com) and https://example.org/x.\n"
        "- *Second* sentence!\n"
        "- Third sentence should be dropped."
    )
    formatted = script.format_spoken_response(raw, max_sentences=2, max_chars=280)
    assert "```" not in formatted
    assert "http" not in formatted
    assert "**" not in formatted
    assert "*" not in formatted
    assert "- " not in formatted
    assert "First sentence with docs and" in formatted
    assert "Third sentence" not in formatted

    truncated = script.format_spoken_response("A" * 100 + ". Second.", max_sentences=2, max_chars=20)
    assert len(truncated) <= 20
    assert truncated.endswith("...")


def test_barge_in_turn_state_machine_non_cancelling_handoff() -> None:
    script = BargeInTurnSmartScript()
    machine = script.create_state_machine()
    assert isinstance(machine, TurnStateMachine)
    assert machine.state == TurnState.IDLE

    job = BackgroundJob(job_id="job-1", label="index repo")
    machine.begin_speaking("Indexing now.", job=job)
    assert machine.state == TurnState.SPEAKING
    assert "job-1" in machine.active_jobs

    interrupted = False

    def interrupt_fn() -> None:
        nonlocal interrupted
        interrupted = True

    event = machine.barge_in(interrupt_fn=interrupt_fn)
    assert isinstance(event, BargeInEvent)
    assert interrupted is True
    assert event.interrupt_latency_ms >= 0.0
    assert event.preserved_jobs == ("job-1",)
    assert event.state == TurnState.BACKGROUND_ACTIVE
    assert machine.state == TurnState.BACKGROUND_ACTIVE
    assert job.cancelled is False
    assert job.status == "running"

    machine.complete_job("job-1")
    assert job.status == "completed"
    assert machine.active_jobs == {}
    assert machine.state == TurnState.IDLE

    # Barge-in with no background jobs transitions to BARGED_IN
    machine.begin_speaking("Short reply.")
    ev2 = machine.barge_in()
    assert ev2.preserved_jobs == ()
    assert ev2.state == TurnState.BARGED_IN


# ---------------------------------------------------------------------------
# 6. SmartScript JSON packs & model-agnosticism
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("filename", EXPECTED_PACKS)
def test_library_pack_json_schema_and_model_agnostic(filename: str) -> None:
    pack_path = LIBRARY_PACKS_DIR / filename
    assert pack_path.exists(), f"Missing pack: {pack_path}"
    raw = pack_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    for field in REQUIRED_PACK_FIELDS:
        assert field in data, f"{filename} missing required field: {field}"

    assert data["extends"] == "depot://bases/3gear-core"
    assert isinstance(data["abilities"], list) and data["abilities"]
    assert isinstance(data["gears"], dict) and data["gears"]
    assert isinstance(data["tags"], list) and data["tags"]

    lowered = raw.lower()
    for slug in _forbidden_model_slugs():
        assert slug not in lowered, f"Forbidden model slug {slug!r} found in {filename}"


def test_library_python_modules_are_model_agnostic() -> None:
    py_files = sorted(LIBRARY_SRC_DIR.glob("*.py"))
    assert len(py_files) >= 5
    for py_file in py_files:
        lowered = py_file.read_text(encoding="utf-8").lower()
        for slug in _forbidden_model_slugs():
            assert slug not in lowered, f"Forbidden model slug {slug!r} found in {py_file.name}"


# ---------------------------------------------------------------------------
# 7. Docs, CI workflow, and public-hygiene checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rel_path",
    (
        "README.md",
        "docs/PHILOSOPHY.md",
        "docs/EXTENDING.md",
        ".github/workflows/ci.yml",
    ),
)
def test_docs_and_ci_exist_and_non_empty(rel_path: str) -> None:
    target = REPO_ROOT / rel_path
    assert target.exists(), f"Missing file: {target}"
    content = target.read_text(encoding="utf-8").strip()
    assert len(content) > 0, f"Empty file: {target}"


def test_readme_mentions_mitnc_license() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "MITNC-1.0" in readme or "LicenseRef-MITNC-1.0" in readme


def test_public_hygiene_no_host_paths_or_secrets() -> None:
    files_to_scan: list[Path] = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "docs" / "PHILOSOPHY.md",
        REPO_ROOT / "docs" / "EXTENDING.md",
    ]
    files_to_scan.extend(sorted(LIBRARY_SRC_DIR.glob("*.py")))
    files_to_scan.extend(sorted(LIBRARY_PACKS_DIR.glob("*.json")))

    forbidden = _forbidden_hygiene_tokens()
    for path in files_to_scan:
        content = path.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in content, f"Forbidden token {token!r} found in {path}"
