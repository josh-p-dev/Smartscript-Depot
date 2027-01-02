"""Comprehensive modality-true tests for smartscript_depot.multimodal."""

from __future__ import annotations

import base64
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot import multimodal
from smartscript_depot.core.dag import DagManifest, topological_sort_steps
from smartscript_depot.multimodal import (
    MAX_STILL_DIM,
    MIN_STILL_DIM,
    ContactStripMeta,
    ModalityMismatchError,
    StillGateClient,
    StillGateResult,
    StillImageValidationError,
    StillQuestion,
    VideoBackendConfigError,
    VideoBackendDescriptor,
    VideoJudgeClient,
    VideoJudgeResult,
    assert_video_capable_backend,
    evaluate_still_gate,
    evaluate_video_judge,
    parse_still_image_header,
    validate_still_image,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PACKS_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "packs" / "multimodal"


def _make_png(width: int, height: int) -> bytes:
    """Build a minimal valid PNG header+IEND payload with arbitrary dimensions."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    ihdr_chunk = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", ihdr_crc)
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return signature + ihdr_chunk + iend_chunk


def _make_jpeg(width: int, height: int) -> bytes:
    """Build a minimal valid JPEG SOI+SOF0+EOI payload with arbitrary dimensions."""
    soi = b"\xff\xd8"
    sof0_payload = struct.pack(">BHHB", 8, height, width, 1) + bytes((1, 0x11, 0))
    sof0_segment = b"\xff\xc0" + struct.pack(">H", len(sof0_payload) + 2) + sof0_payload
    eoi = b"\xff\xd9"
    return soi + sof0_segment + eoi


def test_multimodal_public_exports() -> None:
    expected = {
        "ALLOWED_MIME_TYPES",
        "ALLOWED_PRIMITIVES",
        "MAX_STILL_DIM",
        "MIN_STILL_DIM",
        "ContactStripMeta",
        "ModalityMismatchError",
        "ProcessRunnerFn",
        "StillGateClient",
        "StillGateResult",
        "StillImageMeta",
        "StillImageValidationError",
        "StillQuestion",
        "VideoBackendConfigError",
        "VideoBackendDescriptor",
        "VideoJudgeClient",
        "VideoJudgeResult",
        "assert_video_capable_backend",
        "evaluate_still_gate",
        "evaluate_video_judge",
        "parse_still_image_header",
        "validate_still_image",
    }
    assert expected.issubset(set(multimodal.__all__))
    for name in expected:
        assert hasattr(multimodal, name)


# ---------------------------------------------------------------------------
# 1. still-gate tests
# ---------------------------------------------------------------------------


def test_still_gate_http_request_headers_payload_contact_strip_and_primitives(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JEV_API_KEY", "test-jev-key-placeholder")
    png_bytes = _make_png(640, 480)
    captured: list[tuple[str, dict[str, Any], dict[str, str], float]] = []

    def fake_transport(
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> dict[str, Any]:
        captured.append((url, payload, headers, timeout_s))
        return {
            "id": "jev-call-abc123",
            "verdict": "ALIGNED",
            "answers": {
                "q_noul": {"value": True},
                "q_choice": {"choice": "good"},
                "q_score": {"score": 0.91},
                "q_box": {"box": [10, 20, 300, 400]},
            },
        }

    strip = ContactStripMeta(
        frame_count=4,
        timestamps_ms=[0, 500, 1000, 1500],
        layout="2x2",
        source_media_id="media-001",
    )
    questions = [
        StillQuestion(id="q_noul", primitive="noul", instruction="Is the UI legible?"),
        StillQuestion(
            id="q_choice",
            primitive="choice",
            instruction="Overall framing quality?",
            options=["good", "cropped", "blurry"],
        ),
        StillQuestion(
            id="q_score",
            primitive="score",
            instruction="Rate clarity from 0 to 1.",
            rubric={"0": "unreadable", "1": "crisp"},
        ),
        StillQuestion(
            id="q_box",
            primitive="box",
            instruction="Locate primary CTA button.",
        ),
    ]

    result = evaluate_still_gate(
        png_bytes,
        questions,
        contact_strip=strip,
        context="checkout screen check",
        transport=fake_transport,
    )

    assert len(captured) == 1
    url, payload, headers, timeout_s = captured[0]

    assert url == "https://api.typesafe.ai/v1/systemone"
    assert headers["TypeSafe-Danger-Zone-Images"] == "true"
    assert headers["Authorization"] == "Bearer test-jev-key-placeholder"
    assert headers["Content-Type"] == "application/json"
    assert timeout_s == 30.0

    assert payload["model"] == "jev-1.16.0"
    expected_uri = f"data:image/png;base64,{base64.b64encode(png_bytes).decode('ascii')}"
    assert payload["state"]["image"] == expected_uri
    assert payload["state"]["context"] == "checkout screen check"
    assert payload["state"]["contact_strip"] == {
        "frame_count": 4,
        "timestamps_ms": [0, 500, 1000, 1500],
        "layout": "2x2",
        "source_media_id": "media-001",
    }

    assert set(payload["questions"].keys()) == {"q_noul", "q_choice", "q_score", "q_box"}
    assert payload["questions"]["q_noul"]["type"] == "noul"
    assert payload["questions"]["q_choice"]["type"] == "choice"
    assert payload["questions"]["q_choice"]["criteria"] == {
        "good": "good",
        "cropped": "cropped",
        "blurry": "blurry",
    }
    assert payload["questions"]["q_score"]["type"] == "score"
    assert payload["questions"]["q_score"]["rubric"] == {"0": "unreadable", "1": "crisp"}
    assert payload["questions"]["q_box"]["type"] == "box"

    assert isinstance(result, StillGateResult)
    assert result.status == "ok"
    assert result.verdict == "ALIGNED"
    assert result.jev_call_id == "jev-call-abc123"
    assert result.image_meta is not None
    assert (result.image_meta.width, result.image_meta.height) == (640, 480)
    assert result.image_meta.mime_type == "image/png"
    assert result.contact_strip == strip
    assert set(result.answers.keys()) == {"q_noul", "q_choice", "q_score", "q_box"}


def test_still_question_validation() -> None:
    with pytest.raises(ValueError):
        StillQuestion(id="  ", primitive="noul", instruction="Empty id")
    with pytest.raises(ValueError):
        StillQuestion(id="q1", primitive="invalid", instruction="Bad primitive")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("builder", "expected_mime", "width", "height"),
    [
        (_make_png, "image/png", MIN_STILL_DIM, MIN_STILL_DIM),
        (_make_png, "image/png", MAX_STILL_DIM, MAX_STILL_DIM),
        (_make_jpeg, "image/jpeg", MIN_STILL_DIM, MIN_STILL_DIM),
        (_make_jpeg, "image/jpeg", MAX_STILL_DIM, MAX_STILL_DIM),
    ],
)
def test_still_image_dimension_bounds_accepts_edges(
    builder: Any,
    expected_mime: str,
    width: int,
    height: int,
) -> None:
    data = builder(width, height)
    meta = validate_still_image(data, mime_type=expected_mime)
    assert meta.mime_type == expected_mime
    assert meta.width == width
    assert meta.height == height
    assert meta.byte_length == len(data)


@pytest.mark.parametrize(
    ("builder", "width", "height"),
    [
        (_make_png, 279, 400),
        (_make_png, 400, 279),
        (_make_png, 1569, 400),
        (_make_png, 400, 1569),
        (_make_jpeg, 279, 400),
        (_make_jpeg, 400, 279),
        (_make_jpeg, 1569, 400),
        (_make_jpeg, 400, 1569),
    ],
)
def test_still_image_dimension_bounds_rejects_out_of_range(
    builder: Any,
    width: int,
    height: int,
) -> None:
    data = builder(width, height)
    parsed = parse_still_image_header(data)
    assert (parsed.width, parsed.height) == (width, height)
    with pytest.raises(StillImageValidationError, match="out of allowed range"):
        validate_still_image(data)


@pytest.mark.parametrize(
    "payload",
    [
        b"GIF89a\x20\x01\x20\x01\x80\x00\x00",
        b"GIF87a\x20\x01\x20\x01\x80\x00\x00",
        b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00",
        b"\x1a\x45\xdf\xa3\x01\x00\x00\x00",
        b"RIFF\x10\x00\x00\x00WEBPVP8 ",
        b"",
        b"not-an-image",
    ],
)
def test_still_image_rejects_non_still_formats(payload: bytes) -> None:
    with pytest.raises(StillImageValidationError):
        validate_still_image(payload)


def test_still_image_rejects_unsupported_or_mismatched_mime_type() -> None:
    png_bytes = _make_png(400, 400)
    with pytest.raises(StillImageValidationError, match="Unsupported mime_type"):
        validate_still_image(png_bytes, mime_type="image/gif")
    with pytest.raises(StillImageValidationError, match="Unsupported mime_type"):
        validate_still_image(png_bytes, mime_type="video/mp4")
    with pytest.raises(StillImageValidationError, match="does not match"):
        validate_still_image(png_bytes, mime_type="image/jpeg")


def test_still_gate_offline_returns_intelligence_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JEV_API_KEY", "present-but-should-not-be-used")
    called = False

    def fail_transport(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"verdict": "PASS"}

    client = StillGateClient(transport=fail_transport)
    result = client.evaluate(
        _make_jpeg(320, 320),
        [StillQuestion(id="q1", primitive="noul", instruction="Check image")],
        offline=True,
    )

    assert called is False
    assert isinstance(result, StillGateResult)
    assert result.status == "INTELLIGENCE_UNAVAILABLE"
    assert result.verdict == "INTELLIGENCE_UNAVAILABLE"
    assert result.verdict not in ("PASS", "ALIGNED")
    assert result.reason is not None


def test_still_gate_missing_api_key_returns_intelligence_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    monkeypatch.setitem(sys.modules, "keyring", None)
    called = False

    def fail_transport(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"verdict": "ALIGNED"}

    result = evaluate_still_gate(
        _make_png(300, 300),
        [StillQuestion(id="q1", primitive="noul", instruction="Check image")],
        transport=fail_transport,
    )

    assert called is False
    assert isinstance(result, StillGateResult)
    assert result.status == "INTELLIGENCE_UNAVAILABLE"
    assert result.verdict == "INTELLIGENCE_UNAVAILABLE"
    assert result.verdict not in ("PASS", "ALIGNED")
    assert "JEV_API_KEY" in (result.reason or "")


# ---------------------------------------------------------------------------
# 2. video-judge tests
# ---------------------------------------------------------------------------


def test_video_judge_http_openrouter_floor_injects_price_sort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-or-key-placeholder")
    captured: list[tuple[str, dict[str, Any], dict[str, str], float]] = []

    def fake_transport(
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> dict[str, Any]:
        captured.append((url, payload, headers, timeout_s))
        return {
            "choices": [
                {"message": {"content": "PASS: smooth transition"}},
            ]
        }

    backend = VideoBackendDescriptor(
        kind="http",
        name="openrouter-video",
        model="google/gemini-2.5-flash:floor",
        endpoint="https://openrouter.ai/api/v1/chat/completions",
        api_key_env="OPENROUTER_API_KEY",
    )

    result = evaluate_video_judge(
        backend,
        "https://example.com/clip.mp4",
        "Check motion continuity",
        extra_payload={"provider": {"allow_fallbacks": True}},
        transport=fake_transport,
    )

    assert len(captured) == 1
    url, payload, headers, _ = captured[0]
    assert url == "https://openrouter.ai/api/v1/chat/completions"
    assert headers["Authorization"] == "Bearer test-or-key-placeholder"
    assert payload["provider"] == {"allow_fallbacks": True, "sort": "price"}
    assert payload["model"] == "google/gemini-2.5-flash:floor"
    assert payload["messages"][0]["content"][1]["video_url"]["url"] == "https://example.com/clip.mp4"

    assert isinstance(result, VideoJudgeResult)
    assert result.status == "ok"
    assert result.verdict == "PASS: smooth transition"
    assert result.backend_kind == "http"


def test_video_judge_process_backend_placeholders_and_json_stdout() -> None:
    recorded: list[tuple[list[str], float]] = []

    def fake_runner(argv: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        recorded.append((argv, timeout_s))
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout=json.dumps({"verdict": "ALIGNED", "confidence": 0.94}),
            stderr="",
        )

    backend = VideoBackendDescriptor(
        kind="process",
        name="local-cli-judge",
        model="local-video-v1",
        argv=["video-cli", "--input", "{media_ref}", "--ask", "{prompt}"],
        timeout_s=45.0,
    )
    result = VideoJudgeClient(backend, runner=fake_runner).evaluate(
        "media://clip-42",
        "Evaluate pacing",
    )

    assert recorded == [
        (["video-cli", "--input", "media://clip-42", "--ask", "Evaluate pacing"], 45.0)
    ]
    assert result.status == "ok"
    assert result.verdict == "ALIGNED"
    assert result.backend_kind == "process"
    assert result.raw["parsed"]["confidence"] == 0.94


def test_video_judge_process_backend_appends_flags_and_parses_text_stdout() -> None:
    recorded: list[list[str]] = []

    def fake_runner(argv: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        recorded.append(argv)
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout="LOOKS_GOOD\n",
            stderr="",
        )

    backend = VideoBackendDescriptor(
        kind="process",
        name="local-cli-append",
        model="local-video-v2",
        argv=["video-cli", "judge"],
    )
    result = evaluate_video_judge(
        backend,
        "media://clip-99",
        "Any flicker?",
        runner=fake_runner,
    )

    assert recorded == [["video-cli", "judge", "--media", "media://clip-99", "--prompt", "Any flicker?"]]
    assert result.status == "ok"
    assert result.verdict == "LOOKS_GOOD"


def test_video_judge_backend_swap_same_call_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VIDEO_API_KEY", "test-video-key")

    http_backend = VideoBackendDescriptor(
        kind="http",
        name="http-video",
        model="vendor/video-model:floor",
        endpoint="https://example.invalid/v1/chat/completions",
        api_key_env="VIDEO_API_KEY",
    )
    cli_backend = VideoBackendDescriptor(
        kind="process",
        name="cli-video",
        model="local-video",
        argv=["video-cli"],
    )

    http_res = evaluate_video_judge(
        http_backend,
        "media://sample",
        "Check audio sync",
        transport=lambda url, payload, headers, timeout: {"verdict": "SYNC_OK"},
    )
    cli_res = evaluate_video_judge(
        cli_backend,
        "media://sample",
        "Check audio sync",
        runner=lambda argv, timeout: subprocess.CompletedProcess(
            args=argv, returncode=0, stdout="SYNC_OK", stderr=""
        ),
    )

    assert http_res.status == cli_res.status == "ok"
    assert http_res.verdict == cli_res.verdict == "SYNC_OK"
    assert http_res.backend_kind == "http"
    assert cli_res.backend_kind == "process"


@pytest.mark.parametrize(
    "bad_argv",
    [
        "codex --media x",
        b"codex --media x",
        [],
        ["video-cli", "  "],
    ],
)
def test_video_judge_rejects_string_or_invalid_argv(bad_argv: Any) -> None:
    with pytest.raises(VideoBackendConfigError):
        VideoBackendDescriptor(
            kind="process",
            name="unsafe-cli",
            argv=bad_argv,
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kind": "http", "name": "s1-a", "model": "jev-1.16.0", "endpoint": "https://example.com"},
        {"kind": "http", "name": "s1-b", "model": "jev-vision", "endpoint": "https://example.com"},
        {"kind": "http", "name": "typesafe", "model": "video-model", "endpoint": "https://example.com"},
        {
            "kind": "http",
            "name": "s1-d",
            "model": "video-model",
            "endpoint": "https://api.typesafe.ai/v1/systemone",
        },
        {"kind": "process", "name": "s1-e", "argv": ["jev-cli"]},
    ],
)
def test_video_judge_rejects_still_only_jev_backends(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ModalityMismatchError):
        VideoBackendDescriptor(**kwargs)


def test_assert_video_capable_backend_blocks_mutated_descriptor() -> None:
    backend = VideoBackendDescriptor(
        kind="http",
        name="safe-video",
        model="vendor/video-v1",
        endpoint="https://example.com/v1/chat/completions",
    )
    backend.model = "jev-1.16.0"
    with pytest.raises(ModalityMismatchError):
        assert_video_capable_backend(backend)


def test_video_judge_offline_and_failure_modes_return_intelligence_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Offline mode
    http_backend = VideoBackendDescriptor(
        kind="http",
        name="http-video",
        model="vendor/video-v1:floor",
        endpoint="https://example.com/v1/chat/completions",
        api_key_env="VIDEO_MISSING_KEY",
    )
    offline_res = evaluate_video_judge(
        http_backend,
        "media://clip",
        "Check",
        offline=True,
        transport=lambda *args: {"verdict": "PASS"},
    )
    assert offline_res.status == "INTELLIGENCE_UNAVAILABLE"
    assert offline_res.verdict == "INTELLIGENCE_UNAVAILABLE"

    # 2. Missing API key
    monkeypatch.delenv("VIDEO_MISSING_KEY", raising=False)
    monkeypatch.setitem(sys.modules, "keyring", None)
    no_key_res = evaluate_video_judge(
        http_backend,
        "media://clip",
        "Check",
        transport=lambda *args: {"verdict": "PASS"},
    )
    assert no_key_res.status == "INTELLIGENCE_UNAVAILABLE"
    assert no_key_res.verdict == "INTELLIGENCE_UNAVAILABLE"
    assert "VIDEO_MISSING_KEY" in (no_key_res.reason or "")

    # 3. Missing CLI binary (default runner path)
    monkeypatch.setattr("smartscript_depot.multimodal.video_judge.shutil.which", lambda _: None)
    cli_backend = VideoBackendDescriptor(
        kind="process",
        name="cli-missing",
        model="local-v1",
        argv=["definitely-not-installed-video-judge"],
    )
    missing_bin_res = VideoJudgeClient(cli_backend).evaluate("media://clip", "Check")
    assert missing_bin_res.status == "INTELLIGENCE_UNAVAILABLE"
    assert missing_bin_res.verdict == "INTELLIGENCE_UNAVAILABLE"
    assert "not found" in (missing_bin_res.reason or "").lower()

    # 4. Non-zero exit code
    nonzero_res = evaluate_video_judge(
        cli_backend,
        "media://clip",
        "Check",
        runner=lambda argv, timeout: subprocess.CompletedProcess(
            args=argv, returncode=2, stdout="PASS", stderr="decoder crashed"
        ),
    )
    assert nonzero_res.status == "INTELLIGENCE_UNAVAILABLE"
    assert nonzero_res.verdict == "INTELLIGENCE_UNAVAILABLE"
    assert nonzero_res.verdict != "PASS"
    assert "decoder crashed" in (nonzero_res.reason or "")


# ---------------------------------------------------------------------------
# 3. v2.1 IR Pack tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pack_filename",
    [
        "still-gate.smartscript.json",
        "video-judge.smartscript.json",
    ],
)
def test_multimodal_v2_1_ir_packs_load_and_toposort(pack_filename: str) -> None:
    pack_path = _PACKS_DIR / pack_filename
    assert pack_path.is_file()

    raw = json.loads(pack_path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == "smartscript.v2.1"
    assert raw.get("maturity")
    assert "expr" in raw and isinstance(raw["expr"], dict)

    manifest = DagManifest.from_dict(raw)
    assert manifest.schema_version == "smartscript.v2.1"
    assert len(manifest.steps) > 0

    ordered = topological_sort_steps(manifest.steps)
    assert len(ordered) == len(manifest.steps)
    assert {step.id for step in ordered} == {step.id for step in manifest.steps}
