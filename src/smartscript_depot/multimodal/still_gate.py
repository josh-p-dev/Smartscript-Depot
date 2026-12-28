"""Hosted Jev S1 still-image gate (`depot://multimodal/still-gate`).

Pure Python 3.11+ stdlib implementation with strict PNG/JPEG header parsing,
dimension bounds enforcement (280..1568 px per side), contact-strip metadata
support, and honest unavailability reporting when offline or missing credentials.
"""

from __future__ import annotations

import base64
import os
import struct
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from smartscript_depot.config.providers import TransportFn, _default_json_post_transport
from smartscript_depot.config.secrets import resolve_secret

MIN_STILL_DIM: int = 280
MAX_STILL_DIM: int = 1568

ALLOWED_MIME_TYPES: frozenset[str] = frozenset({"image/png", "image/jpeg"})
ALLOWED_PRIMITIVES: frozenset[str] = frozenset({"noul", "choice", "score", "box"})

_PNG_SIGNATURE: bytes = b"\x89PNG\r\n\x1a\n"
_JPEG_SOI: bytes = b"\xff\xd8"
_GIF_SIGNATURES: tuple[bytes, ...] = (b"GIF87a", b"GIF89a")
_WEBM_SIGNATURE: bytes = b"\x1a\x45\xdf\xa3"

_JPEG_STANDALONE_MARKERS: frozenset[int] = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7})
_JPEG_SOF_EXCLUDED: frozenset[int] = frozenset({0xC4, 0xC8, 0xCC})


class StillImageValidationError(ValueError):
    """Raised when image bytes are unsupported, malformed, or out of bounds."""


@dataclass(frozen=True)
class StillImageMeta:
    """Validated metadata parsed from a PNG or JPEG header."""

    mime_type: Literal["image/png", "image/jpeg"]
    width: int
    height: int
    byte_length: int


@dataclass
class ContactStripMeta:
    """Metadata describing a tiled still contact strip derived from video frames."""

    frame_count: int
    timestamps_ms: list[int] = field(default_factory=list)
    layout: str = "horizontal"
    source_media_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize contact-strip metadata for the Jev S1 request state."""
        data: dict[str, Any] = {
            "frame_count": self.frame_count,
            "timestamps_ms": list(self.timestamps_ms),
            "layout": self.layout,
        }
        if self.source_media_id is not None:
            data["source_media_id"] = self.source_media_id
        return data


@dataclass
class StillQuestion:
    """Structured question evaluated against a still image via Jev S1."""

    id: str
    primitive: Literal["noul", "choice", "score", "box"]
    instruction: str
    options: list[str] | None = None
    rubric: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if not self.id or not self.id.strip():
            raise ValueError("StillQuestion 'id' must be a non-empty string")
        if self.primitive not in ALLOWED_PRIMITIVES:
            allowed = ", ".join(sorted(ALLOWED_PRIMITIVES))
            raise ValueError(
                f"Unsupported StillQuestion primitive {self.primitive!r}; expected one of: {allowed}"
            )

    def to_jev_spec(self) -> dict[str, Any]:
        """Convert this question into a Jev System One question specification."""
        spec: dict[str, Any] = {
            "type": self.primitive,
            "instruction": self.instruction,
        }
        if self.primitive == "choice" and self.options is not None:
            spec["criteria"] = {opt: opt for opt in self.options}
        elif self.options is not None:
            spec["options"] = list(self.options)
        if self.rubric is not None:
            spec["rubric"] = dict(self.rubric)
        return spec


@dataclass
class StillGateResult:
    """Result returned by `StillGateClient.evaluate`."""

    status: str
    verdict: str
    model: str
    endpoint: str
    jev_call_id: str | None = None
    answers: dict[str, Any] = field(default_factory=dict)
    image_meta: StillImageMeta | None = None
    contact_strip: ContactStripMeta | None = None
    reason: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


def _reject_known_non_still_format(data: bytes) -> None:
    if any(data.startswith(sig) for sig in _GIF_SIGNATURES):
        raise StillImageValidationError("Unsupported image format: GIF is not allowed (PNG or JPEG required)")
    if len(data) >= 8 and data[4:8] == b"ftyp":
        raise StillImageValidationError("Unsupported media format: MP4/ISOBMFF video is not allowed (PNG or JPEG required)")
    if data.startswith(_WEBM_SIGNATURE):
        raise StillImageValidationError("Unsupported media format: WebM/Matroska video is not allowed (PNG or JPEG required)")
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        raise StillImageValidationError("Unsupported image format: WebP is not allowed (PNG or JPEG required)")


def _parse_png_header(data: bytes) -> StillImageMeta:
    if len(data) < 24:
        raise StillImageValidationError("Truncated PNG header: fewer than 24 bytes")
    if data[12:16] != b"IHDR":
        raise StillImageValidationError("Malformed PNG header: missing IHDR chunk at offset 12")
    width, height = struct.unpack(">II", data[16:24])
    return StillImageMeta(
        mime_type="image/png",
        width=width,
        height=height,
        byte_length=len(data),
    )


def _parse_jpeg_header(data: bytes) -> StillImageMeta:
    length = len(data)
    offset = 2
    while offset < length:
        if data[offset] != 0xFF:
            raise StillImageValidationError(
                f"Malformed JPEG stream: expected marker prefix 0xFF at offset {offset}"
            )
        while offset < length and data[offset] == 0xFF:
            offset += 1
        if offset >= length:
            raise StillImageValidationError("Truncated JPEG header: unexpected end of data after 0xFF")

        marker = data[offset]
        offset += 1

        if marker in (0xD9, 0xDA):
            raise StillImageValidationError("Malformed JPEG header: reached image data before SOF marker")
        if marker in _JPEG_STANDALONE_MARKERS or marker == 0x00:
            continue

        if offset + 2 > length:
            raise StillImageValidationError("Truncated JPEG segment: missing segment length")
        (segment_length,) = struct.unpack(">H", data[offset : offset + 2])
        if segment_length < 2 or offset + segment_length > length:
            raise StillImageValidationError("Malformed JPEG segment: invalid or truncated segment length")

        if 0xC0 <= marker <= 0xCF and marker not in _JPEG_SOF_EXCLUDED:
            if segment_length < 7:
                raise StillImageValidationError("Malformed JPEG SOF segment: fewer than 7 bytes")
            height, width = struct.unpack(">HH", data[offset + 3 : offset + 7])
            return StillImageMeta(
                mime_type="image/jpeg",
                width=width,
                height=height,
                byte_length=length,
            )

        offset += segment_length

    raise StillImageValidationError("Malformed JPEG header: no SOF frame marker found")


def parse_still_image_header(data: bytes) -> StillImageMeta:
    """Parse width, height, and MIME type from raw PNG or JPEG bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise StillImageValidationError("Image data must be bytes")
    raw = bytes(data)
    if not raw:
        raise StillImageValidationError("Image data is empty")

    _reject_known_non_still_format(raw)

    if raw.startswith(_PNG_SIGNATURE):
        return _parse_png_header(raw)
    if raw.startswith(_JPEG_SOI):
        return _parse_jpeg_header(raw)

    raise StillImageValidationError(
        "Unsupported image format: expected PNG or JPEG magic bytes"
    )


def validate_still_image(
    data: bytes,
    mime_type: str | None = None,
) -> StillImageMeta:
    """Validate that `data` is a PNG or JPEG within [280, 1568] px on both sides."""
    normalized_mime: str | None = None
    if mime_type is not None:
        normalized_mime = mime_type.strip().lower()
        if normalized_mime not in ALLOWED_MIME_TYPES:
            raise StillImageValidationError(
                f"Unsupported mime_type {mime_type!r}: only 'image/png' and 'image/jpeg' are allowed"
            )

    meta = parse_still_image_header(data)

    if normalized_mime is not None and normalized_mime != meta.mime_type:
        raise StillImageValidationError(
            f"Declared mime_type {mime_type!r} does not match parsed image header {meta.mime_type!r}"
        )

    if not (MIN_STILL_DIM <= meta.width <= MAX_STILL_DIM) or not (
        MIN_STILL_DIM <= meta.height <= MAX_STILL_DIM
    ):
        raise StillImageValidationError(
            f"Image dimensions {meta.width}x{meta.height} out of allowed range "
            f"[{MIN_STILL_DIM}, {MAX_STILL_DIM}] px per side"
        )

    return meta


def _extract_verdict(response: dict[str, Any], answers: dict[str, Any]) -> str:
    for key in ("verdict", "decision"):
        value = response.get(key)
        if value is not None and str(value).strip():
            return str(value)

    if answers:
        first_answer = next(iter(answers.values()))
        if isinstance(first_answer, dict):
            for key in ("verdict", "choice", "decision", "answer"):
                value = first_answer.get(key)
                if value is not None and str(value).strip():
                    return str(value)
        elif first_answer is not None and str(first_answer).strip():
            return str(first_answer)

    return "ok"


class StillGateClient:
    """Hosted Jev S1 still-image gate client.

    Never fabricates PASS or ALIGNED verdicts when offline or unconfigured.
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key_env: str = "JEV_API_KEY",
        model: str = "jev-1.16.0",
        timeout_s: float = 30.0,
        transport: TransportFn | None = None,
    ) -> None:
        resolved_base = (
            base_url
            or os.environ.get("JEV_API_BASE")
            or "https://api.typesafe.ai/v1"
        )
        self.base_url = resolved_base.rstrip("/")
        self.api_key_env = api_key_env
        self.model = model
        self.timeout_s = timeout_s
        self._transport: TransportFn = transport or _default_json_post_transport

    @property
    def endpoint(self) -> str:
        """Resolved POST endpoint for Jev System One requests."""
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/systemone"
        return f"{self.base_url}/v1/systemone"

    def evaluate(
        self,
        image_bytes: bytes,
        questions: list[StillQuestion],
        *,
        mime_type: str | None = None,
        contact_strip: ContactStripMeta | None = None,
        context: str | None = None,
        offline: bool = False,
    ) -> StillGateResult:
        """Validate `image_bytes` and evaluate `questions` against hosted Jev S1."""
        meta = validate_still_image(image_bytes, mime_type=mime_type)
        url = self.endpoint

        if offline:
            return StillGateResult(
                status="INTELLIGENCE_UNAVAILABLE",
                verdict="INTELLIGENCE_UNAVAILABLE",
                model=self.model,
                endpoint=url,
                image_meta=meta,
                contact_strip=contact_strip,
                reason="Offline mode requested; hosted Jev still-gate call skipped",
            )

        api_key = resolve_secret(self.api_key_env)
        if not api_key:
            return StillGateResult(
                status="INTELLIGENCE_UNAVAILABLE",
                verdict="INTELLIGENCE_UNAVAILABLE",
                model=self.model,
                endpoint=url,
                image_meta=meta,
                contact_strip=contact_strip,
                reason=f"Missing secret in env var {self.api_key_env}",
            )

        encoded_image = base64.b64encode(bytes(image_bytes)).decode("ascii")
        state: dict[str, Any] = {
            "image": f"data:{meta.mime_type};base64,{encoded_image}",
        }
        if contact_strip is not None:
            state["contact_strip"] = contact_strip.to_dict()
        if context is not None:
            state["context"] = context

        payload: dict[str, Any] = {
            "model": self.model,
            "state": state,
            "questions": {question.id: question.to_jev_spec() for question in questions},
        }
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "TypeSafe-Danger-Zone-Images": "true",
        }

        response = self._transport(url, payload, headers, self.timeout_s)
        raw_answers = response.get("answers")
        answers: dict[str, Any] = dict(raw_answers) if isinstance(raw_answers, dict) else {}
        jev_call_id = (
            response.get("jev_call_id")
            or response.get("id")
            or f"jev-{uuid.uuid4().hex[:16]}"
        )
        verdict = _extract_verdict(response, answers)

        return StillGateResult(
            status="ok",
            verdict=verdict,
            model=self.model,
            endpoint=url,
            jev_call_id=str(jev_call_id),
            answers=answers,
            image_meta=meta,
            contact_strip=contact_strip,
            raw=dict(response),
        )


def evaluate_still_gate(
    image_bytes: bytes,
    questions: list[StillQuestion],
    *,
    mime_type: str | None = None,
    contact_strip: ContactStripMeta | None = None,
    context: str | None = None,
    offline: bool = False,
    base_url: str | None = None,
    api_key_env: str = "JEV_API_KEY",
    model: str = "jev-1.16.0",
    timeout_s: float = 30.0,
    transport: TransportFn | None = None,
) -> StillGateResult:
    """Convenience wrapper around `StillGateClient.evaluate`."""
    client = StillGateClient(
        base_url=base_url,
        api_key_env=api_key_env,
        model=model,
        timeout_s=timeout_s,
        transport=transport,
    )
    return client.evaluate(
        image_bytes,
        questions,
        mime_type=mime_type,
        contact_strip=contact_strip,
        context=context,
        offline=offline,
    )
