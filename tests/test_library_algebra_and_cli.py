"""Behavioral tests for v0.2.2 library algebra, Obsidian context descend, and CLI verbs."""

from __future__ import annotations

import builtins
import hashlib
import json
import socket
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.core.algebra import Comb, ExecContext, MaturityMeta
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.explain import explain_pack
from smartscript_depot.frontier.distill import TraceEventV1
from smartscript_depot.frontier.visualize import (
    render_ascii_tree,
    render_html_report,
    render_mermaid,
)
from smartscript_depot.library.barge_in_turn import (
    BackgroundJob,
    BargeInTurnSmartScript,
)
from smartscript_depot.library.idea_distiller import (
    DistilledIdeaGraph,
    IdeaDistillerSmartScript,
)
from smartscript_depot.library.intent_router import (
    IntentRouteRequest,
    IntentRouterSmartScript,
    SkillDefinition,
)
from smartscript_depot.library.taste_profiler import (
    StreamingEventV1,
    TasteProfilerSmartScript,
)
from smartscript_depot.library.voice_io import (
    AudioFrame,
    VoiceIOSmartScript,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
LIBRARY_PACKS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packs" / "library"

LIBRARY_PACK_SLUGS: tuple[str, ...] = (
    "intent-router",
    "idea-distiller",
    "taste-profiler",
    "barge-in-turn",
    "voice-io",
)


class _StubWakeWord:
    def detect(self, frame: AudioFrame) -> bool:
        return bool(frame.samples)


class _StubVad:
    def __init__(self) -> None:
        self._frames: list[AudioFrame] = []

    def is_speech(self, frame: AudioFrame) -> bool:
        if frame.samples == b"speech":
            self._frames.append(frame)
            return True
        return False

    def flush(self) -> list[AudioFrame]:
        out = list(self._frames)
        self._frames.clear()
        return out


class _StubStt:
    def transcribe(self, frames: list[AudioFrame]) -> str:
        return f"transcribed:{len(frames)}"


class _StubTts:
    def speak(self, text: str) -> None:
        del text

    def interrupt(self) -> float:
        return 1.2


def _library_instances_and_inputs() -> list[tuple[Any, Any, str]]:
    """Return (instance, sample_input, expected_receipt_key) for all 5 library SmartScripts."""
    intent_req = IntentRouteRequest(
        text="Create a daily reminder for standup",
        skills=(
            SkillDefinition(
                name="reminders",
                description="Create and manage reminders",
                keywords=("reminder", "remind", "standup"),
            ),
            SkillDefinition(
                name="weather",
                description="Check weather forecast",
                keywords=("weather", "forecast"),
            ),
        ),
    )
    taste_events = [
        StreamingEventV1(
            event_id="ev-1",
            timestamp_utc="2026-12-01T10:00:00Z",
            track_name="Echoes",
            artist_name="Synth Collective",
            ms_played=180_000,
            mood_tags=("focus",),
            activity_hint="coding",
            release_year=2024,
        ),
        StreamingEventV1(
            event_id="ev-2",
            timestamp_utc="2026-12-01T10:05:00Z",
            track_name="Drift",
            artist_name="Ambient Lab",
            ms_played=210_000,
            mood_tags=("calm",),
            activity_hint="reading",
            release_year=2019,
            skipped=True,
        ),
    ]
    barge_input = {
        "text": "Here is a **concise** answer. See https://example.com for details. Extra sentence.",
        "job": BackgroundJob(job_id="job-1", label="indexing"),
    }
    voice_input = {
        "wake_word": _StubWakeWord(),
        "vad": _StubVad(),
        "stt": _StubStt(),
        "tts": _StubTts(),
        "frame": AudioFrame(samples=b"speech"),
    }
    idea_input = {
        "raw_text": (
            "Build a local voice memory graph using SmartScript combinators #voice #graph. "
            "Keep Obsidian vault links read-only."
        ),
    }

    return [
        (IntentRouterSmartScript(), intent_req, "intent_router:last_result"),
        (IdeaDistillerSmartScript(), idea_input, "idea_distiller:last_graph"),
        (TasteProfilerSmartScript(), taste_events, "taste_profiler:last_profile"),
        (BargeInTurnSmartScript(), barge_input, "barge_in_turn:last_event"),
        (VoiceIOSmartScript(), voice_input, "voice_io:last_state"),
    ]


def _snapshot_tree(root: Path) -> dict[str, tuple[int, str]]:
    """Capture relative path -> (mtime_ns, sha256) for every file under root."""
    snapshot: dict[str, tuple[int, str]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            data = path.read_bytes()
            snapshot[rel] = (path.stat().st_mtime_ns, hashlib.sha256(data).hexdigest())
    return snapshot


def _create_synthetic_vault(tmp_path: Path) -> tuple[Path, str]:
    """Create a synthetic Obsidian vault with allowed and forbidden scopes."""
    vault = tmp_path / "synthetic_vault"
    ideas_dir = vault / "10-Ideas"
    arch_dir = vault / "20-Architecture"
    private_dir = vault / "99-Private"
    ideas_dir.mkdir(parents=True)
    arch_dir.mkdir(parents=True)
    private_dir.mkdir(parents=True)

    sentinel = "PRIVATE_SENTINEL_DO_NOT_READ_99"
    (ideas_dir / "Voice Memory Graph.md").write_text(
        "---\n"
        "title: Voice Memory Graph\n"
        "tags: [voice, memory, graph]\n"
        "---\n"
        "# Voice Memory Graph\n\n"
        "Capture voice rants locally into atomic Obsidian concept nodes with wikilinks "
        "and duplicate detection using SmartScript combinators.\n",
        encoding="utf-8",
    )
    (arch_dir / "Local Fence Architecture.md").write_text(
        "---\n"
        "title: Local Fence Architecture\n"
        "tags: [architecture, fence, local]\n"
        "---\n"
        "# Local Fence Architecture\n\n"
        "Enforce read-only local scopes with S0 Fence airlock gates before context "
        "descent joins Obsidian notes.\n",
        encoding="utf-8",
    )
    (private_dir / "Secret Diary.md").write_text(
        "---\n"
        "title: Secret Diary\n"
        "tags: [private]\n"
        "---\n"
        f"# Secret Diary\n\n{sentinel} voice memory graph obsidian concept nodes.\n",
        encoding="utf-8",
    )
    return vault, sentinel


def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("outbound network forbidden")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


class TestLibraryAlgebraAndManifests:
    @pytest.mark.parametrize("idx", range(5))
    def test_all_five_library_scripts_expose_maturity_and_runnable_comb(self, idx: int) -> None:
        script, sample_input, receipt_key = _library_instances_and_inputs()[idx]

        meta = script.maturity
        assert isinstance(meta, MaturityMeta)
        assert meta.stage in (0, 1, 2, 3)
        assert isinstance(meta.provenance, str) and meta.provenance
        assert isinstance(meta.fallback_ref, str) and meta.fallback_ref

        comb = script.to_comb()
        assert isinstance(comb, Comb)

        store_bucket: dict[str, Any] = {}
        ctx = ExecContext(inputs={}, store=store_bucket)
        result = comb(sample_input, ctx)

        assert result.ok is True
        assert result.verdict == "ALIGNED"
        assert (
            receipt_key in store_bucket
            or receipt_key in ctx.bindings
            or any(receipt_key in str(entry) for entry in ctx.trace)
        )

    @pytest.mark.parametrize("slug", LIBRARY_PACK_SLUGS)
    def test_all_five_library_manifests_are_v21_and_renderable(self, slug: str) -> None:
        manifest_path = LIBRARY_PACKS_DIR / f"{slug}.smartscript.json"
        assert manifest_path.is_file()

        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert raw["schema_version"] == "smartscript.v2.1"
        assert isinstance(raw.get("maturity"), dict)
        assert "stage" in raw["maturity"]
        assert "provenance" in raw["maturity"]
        assert "fallback_ref" in raw["maturity"]
        assert isinstance(raw.get("expr"), dict)

        uri = f"depot://library/{slug}"
        registry = PackRegistry()
        loaded = registry.load_manifest(uri)
        assert loaded is not None

        explanation = explain_pack(uri)
        assert isinstance(explanation, str) and explanation.strip()

        ascii_tree = render_ascii_tree(raw)
        mermaid = render_mermaid(raw)
        html_report = render_html_report(raw)

        assert isinstance(ascii_tree, str) and ascii_tree.strip()
        assert isinstance(mermaid, str) and ("graph" in mermaid or "flowchart" in mermaid)
        assert isinstance(html_report, str) and "<html" in html_report.lower()


class TestIdeaDistillerObsidianContextDescend:
    def test_backward_compat_when_vault_root_is_none(self) -> None:
        distiller = IdeaDistillerSmartScript()
        raw = "Explore #local graph indexing with SmartScript Algebra and Obsidian."
        graph = distiller.distill(raw, existing_concepts=("Obsidian",))

        assert isinstance(graph, DistilledIdeaGraph)
        assert graph.verbatim_archive == raw
        assert graph.possible_duplicate is False
        assert graph.duplicate_candidates == ()
        assert graph.context_receipt is None
        assert "Obsidian" in graph.wikilinks
        assert "local" in graph.tags
        md = graph.to_markdown()
        assert "[[Obsidian]]" in md
        assert "Possible Duplicate" not in md

    def test_live_context_descend_links_duplicates_and_enforces_s0_fence(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        vault, sentinel = _create_synthetic_vault(tmp_path)
        before_snapshot = _snapshot_tree(vault)
        _block_outbound_network(monkeypatch)

        private_reads: list[str] = []
        real_read_text = Path.read_text
        real_open = builtins.open

        def _spy_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
            if "99-Private" in self.as_posix():
                private_reads.append(self.as_posix())
            return real_read_text(self, *args, **kwargs)

        def _spy_open(file: Any, *args: Any, **kwargs: Any) -> Any:
            if "99-Private" in str(file).replace("\\", "/"):
                private_reads.append(str(file))
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _spy_read_text)
        monkeypatch.setattr(builtins, "open", _spy_open)

        distiller = IdeaDistillerSmartScript()
        rant = (
            "Voice Memory Graph should capture voice rants locally into atomic Obsidian "
            "concept nodes with wikilinks and duplicate detection using SmartScript combinators. "
            "Also enforce Local Fence Architecture airlock gates before context descent."
        )
        graph = distiller.distill(
            rant,
            vault_root=vault,
            scopes=("10-Ideas", "20-Architecture"),
            duplicate_threshold=0.35,
        )

        # Exact wikilinks injected from both granted scopes
        assert "Voice Memory Graph" in graph.wikilinks
        assert "Local Fence Architecture" in graph.wikilinks

        # Duplicate detection flagged and rendered in markdown
        assert graph.possible_duplicate is True
        assert len(graph.duplicate_candidates) >= 1
        md = graph.to_markdown()
        assert "[[Voice Memory Graph]]" in md
        assert "[[Local Fence Architecture]]" in md
        assert "[!warning] Possible Duplicate" in md

        # Receipt proves local-only S0 context descend
        assert graph.context_receipt is not None
        assert graph.context_receipt["uri"] == "depot://context/descend"
        assert graph.context_receipt["processing"] == "local_only"
        assert graph.context_receipt["judge_is_remote"] is False
        assert graph.context_receipt["judge_destination"] == "local"
        assert graph.context_receipt["scopes"] == ["10-Ideas", "20-Architecture"]

        # S0 Fence: zero reads from 99-Private, sentinel absent everywhere
        assert private_reads == []
        assert sentinel not in md
        assert sentinel not in json.dumps(graph.context_receipt)
        assert all(sentinel not in w for w in graph.wikilinks)
        assert all(sentinel not in json.dumps(c) for c in graph.duplicate_candidates)

        # S0 Fence: zero vault file mutations (paths, mtimes, sha256 identical)
        after_snapshot = _snapshot_tree(vault)
        assert after_snapshot == before_snapshot


class TestCliVerbs:
    @pytest.mark.parametrize("fmt", ["ascii", "mermaid", "html"])
    def test_viz_stdout_and_out_file(
        self,
        fmt: str,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        rc_stdout = cli_main(["viz", "depot://library/idea-distiller", "--format", fmt])
        assert rc_stdout == 0
        stdout_text = capsys.readouterr().out
        assert stdout_text.strip()

        out_file = tmp_path / f"idea-distiller.{fmt}.txt"
        rc_file = cli_main(
            ["viz", "depot://library/idea-distiller", "--format", fmt, "--out", str(out_file)]
        )
        assert rc_file == 0
        assert out_file.is_file()
        file_text = out_file.read_text(encoding="utf-8")
        assert file_text.strip()
        assert file_text.strip() == stdout_text.strip()

        if fmt == "mermaid":
            assert "graph" in file_text or "flowchart" in file_text
        elif fmt == "html":
            assert "<html" in file_text.lower()

    def test_distill_jsonl_stdout_and_out_file(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        ts_base = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
        events = [
            TraceEventV1(
                session_id="sess-1",
                step_op="fetch_note",
                args_template={"vault": "ideas", "note_id": "n1"},
                effect_row=("read_only",),
                latency_ms=12.0,
                cost_usd=0.0,
                ok=True,
                timestamp_utc=ts_base.replace(minute=1).isoformat(),
            ),
            TraceEventV1(
                session_id="sess-1",
                step_op="link_note",
                args_template={"mode": "wikilink", "note_id": "n1"},
                effect_row=("read_only",),
                latency_ms=8.0,
                cost_usd=0.0,
                ok=True,
                timestamp_utc=ts_base.replace(minute=2).isoformat(),
            ),
            TraceEventV1(
                session_id="sess-2",
                step_op="fetch_note",
                args_template={"vault": "ideas", "note_id": "n2"},
                effect_row=("read_only",),
                latency_ms=11.0,
                cost_usd=0.0,
                ok=True,
                timestamp_utc=ts_base.replace(minute=5).isoformat(),
            ),
            TraceEventV1(
                session_id="sess-2",
                step_op="link_note",
                args_template={"mode": "wikilink", "note_id": "n2"},
                effect_row=("read_only",),
                latency_ms=7.0,
                cost_usd=0.0,
                ok=True,
                timestamp_utc=ts_base.replace(minute=6).isoformat(),
            ),
        ]
        traces_path = tmp_path / "traces.jsonl"
        traces_path.write_text(
            "\n".join(json.dumps(ev.to_dict()) for ev in events) + "\n",
            encoding="utf-8",
        )

        rc_stdout = cli_main(
            [
                "distill",
                str(traces_path),
                "--pack-id",
                "depot://distilled/note-linker",
                "--min-occurrences",
                "2",
            ]
        )
        assert rc_stdout == 0
        stdout_payload = json.loads(capsys.readouterr().out)
        assert stdout_payload["schema_version"] == "smartscript.v2.1"
        assert stdout_payload["id"] == "depot://distilled/note-linker"

        out_manifest = tmp_path / "distilled.smartscript.json"
        rc_file = cli_main(
            [
                "distill",
                str(traces_path),
                "--pack-id",
                "depot://distilled/note-linker",
                "--min-occurrences",
                "2",
                "--out",
                str(out_manifest),
            ]
        )
        assert rc_file == 0
        file_payload = json.loads(out_manifest.read_text(encoding="utf-8"))
        assert file_payload["schema_version"] == "smartscript.v2.1"
        assert file_payload["id"] == "depot://distilled/note-linker"

        def _strip_volatile_timestamps(payload: dict[str, Any]) -> dict[str, Any]:
            normalized = json.loads(json.dumps(payload))
            for meta_key in ("maturity", "maturity_meta"):
                meta = normalized.get(meta_key)
                if isinstance(meta, dict):
                    created = datetime.fromisoformat(meta["created_utc"])
                    expiry = datetime.fromisoformat(meta["expiry_utc"])
                    assert created.tzinfo == UTC
                    assert expiry.tzinfo == UTC
                    assert expiry > created
                    if "expiry" in meta:
                        assert meta["expiry"] == meta["expiry_utc"]
                    for ts_key in ("created_utc", "expiry", "expiry_utc"):
                        meta.pop(ts_key, None)
            return normalized

        assert _strip_volatile_timestamps(file_payload) == _strip_volatile_timestamps(stdout_payload)

    def test_mcp_help_exits_zero_without_importing_mcp_server(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delitem(sys.modules, "smartscript_depot.bridge.mcp_server", raising=False)
        with pytest.raises(SystemExit) as exc_info:
            cli_main(["mcp", "--help"])
        assert exc_info.value.code == 0
        assert "smartscript_depot.bridge.mcp_server" not in sys.modules

    def test_version_flag_exits_zero_and_prints_version(
        self,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        import smartscript_depot

        with pytest.raises(SystemExit) as exc_info:
            cli_main(["--version"])
        assert exc_info.value.code == 0
        captured = capsys.readouterr()
        assert captured.out.strip() == f"smartscript-depot {smartscript_depot.__version__}"
