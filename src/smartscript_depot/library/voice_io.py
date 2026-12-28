"""Voice I/O protocols and session pipeline SmartScript."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from smartscript_depot.core.algebra import (
    AlgebraicResult,
    Comb,
    ExecContext,
    FanOut,
    Fence,
    MaturityMeta,
    Pipe,
    Store,
)

try:
    from smartscript_depot.core.base import SmartScript
except ImportError:
    class SmartScript:  # type: ignore[no-redef]
        """Minimal standalone fallback when core.base is not yet merged."""

        pack_uri: str = ""
        abilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class AudioFrame:
    """Single PCM audio frame delivered to voice pipeline stages."""

    samples: bytes
    sample_rate_hz: int = 16000
    channels: int = 1
    timestamp_ms: float = 0.0


@runtime_checkable
class WakeWordDetector(Protocol):
    """Protocol for detecting wake-word activation on incoming audio frames."""

    def detect(self, frame: AudioFrame) -> bool: ...


@runtime_checkable
class VadSegmenter(Protocol):
    """Protocol for voice activity detection and utterance buffering."""

    def is_speech(self, frame: AudioFrame) -> bool: ...

    def flush(self) -> list[AudioFrame]: ...


@runtime_checkable
class SttBackend(Protocol):
    """Protocol for speech-to-text transcription backends."""

    def transcribe(self, frames: Sequence[AudioFrame]) -> str: ...


@runtime_checkable
class TtsBackend(Protocol):
    """Protocol for text-to-speech playback and barge-in interruption."""

    def speak(self, text: str) -> None: ...

    def interrupt(self) -> float: ...


class VoiceSessionPipeline:
    """Coordinates wake word, VAD, STT, and TTS backends for one voice session."""

    def __init__(
        self,
        wake_word: WakeWordDetector,
        vad: VadSegmenter,
        stt: SttBackend,
        tts: TtsBackend,
    ) -> None:
        self.wake_word = wake_word
        self.vad = vad
        self.stt = stt
        self.tts = tts
        self._armed = False
        self._in_speech = False

    def process_frame(self, frame: AudioFrame) -> str | None:
        """Process one audio frame and return transcribed text when an utterance ends."""
        if not self._armed:
            if self.wake_word.detect(frame):
                self._armed = True
            else:
                return None

        if self.vad.is_speech(frame):
            self._in_speech = True
            return None

        if self._in_speech:
            self._in_speech = False
            self._armed = False
            frames = self.vad.flush()
            if not frames:
                return None
            return self.stt.transcribe(frames)

        return None

    def speak(self, text: str) -> None:
        """Play synthesized speech through the configured TTS backend."""
        self.tts.speak(text)

    def interrupt(self) -> float:
        """Interrupt active speech playback and return latency in milliseconds."""
        return self.tts.interrupt()


class VoiceIOSmartScript(SmartScript):
    """Factory SmartScript for protocol-based local voice pipelines."""

    pack_uri: str = "depot://library/voice-io"
    abilities: tuple[str, ...] = ("s0_local",)

    def create_pipeline(
        self,
        wake_word: WakeWordDetector,
        vad: VadSegmenter,
        stt: SttBackend,
        tts: TtsBackend,
    ) -> VoiceSessionPipeline:
        """Construct a VoiceSessionPipeline from pluggable voice backends."""
        return VoiceSessionPipeline(
            wake_word=wake_word,
            vad=vad,
            stt=stt,
            tts=tts,
        )

    @property
    def maturity(self) -> MaturityMeta:
        """Graduation stage, provenance, fallback pin, and effect metadata."""
        return MaturityMeta(
            stage=0,
            provenance="s0_deterministic",
            fallback_ref=self.pack_uri,
            reason=(
                "effect_row=read_only; protocol-based local-first S0 voice "
                "pipeline contracts"
            ),
        )

    def to_comb(self) -> Comb[Any, Any]:
        """Compile voice I/O contract checks into a runnable Fence >> (Contracts | Pipeline) >> Store combinator."""
        meta = self.maturity
        contract_names = (
            "AudioFrame",
            "WakeWordDetector",
            "VadSegmenter",
            "SttBackend",
            "TtsBackend",
            "VoiceSessionPipeline",
        )

        def _contracts_fn(inp: Any, _ctx: ExecContext) -> AlgebraicResult[dict[str, Any]]:
            present: list[str] = []
            if isinstance(inp, AudioFrame):
                present.append("AudioFrame")
            elif isinstance(inp, VoiceSessionPipeline):
                present.extend(["VoiceSessionPipeline", "WakeWordDetector", "VadSegmenter", "SttBackend", "TtsBackend"])
            elif isinstance(inp, dict):
                if isinstance(inp.get("frame"), AudioFrame):
                    present.append("AudioFrame")
                if isinstance(inp.get("wake_word"), WakeWordDetector):
                    present.append("WakeWordDetector")
                if isinstance(inp.get("vad"), VadSegmenter):
                    present.append("VadSegmenter")
                if isinstance(inp.get("stt"), SttBackend):
                    present.append("SttBackend")
                if isinstance(inp.get("tts"), TtsBackend):
                    present.append("TtsBackend")
                if isinstance(inp.get("pipeline"), VoiceSessionPipeline):
                    present.append("VoiceSessionPipeline")
            return AlgebraicResult(
                value={"contracts": contract_names, "present": tuple(present)},
                ok=True,
                provenance=meta.provenance,
                verdict="ALIGNED",
                evidence_refs=("voice_io:contracts",),
                meta=meta,
            )

        def _pipeline_fn(inp: Any, _ctx: ExecContext) -> AlgebraicResult[dict[str, Any]]:
            pipeline: VoiceSessionPipeline | None = None
            frame: AudioFrame | None = None
            if isinstance(inp, VoiceSessionPipeline):
                pipeline = inp
            elif isinstance(inp, AudioFrame):
                frame = inp
            elif isinstance(inp, dict):
                if isinstance(inp.get("pipeline"), VoiceSessionPipeline):
                    pipeline = inp["pipeline"]
                elif all(
                    inp.get(key) is not None
                    for key in ("wake_word", "vad", "stt", "tts")
                ):
                    pipeline = self.create_pipeline(
                        wake_word=inp["wake_word"],
                        vad=inp["vad"],
                        stt=inp["stt"],
                        tts=inp["tts"],
                    )
                if isinstance(inp.get("frame"), AudioFrame):
                    frame = inp["frame"]

            transcript: str | None = None
            if pipeline is not None and frame is not None:
                transcript = pipeline.process_frame(frame)
            return AlgebraicResult(
                value={
                    "pipeline_ready": pipeline is not None,
                    "frame_processed": pipeline is not None and frame is not None,
                    "transcript": transcript,
                },
                ok=True,
                provenance=meta.provenance,
                verdict="ALIGNED",
                evidence_refs=("voice_io:pipeline",),
                meta=meta,
            )

        fence_comb = Fence("airlock", label="voice_io_input", meta=meta)
        contracts_comb = Comb(_contracts_fn, op="voice_io:contracts", meta=meta)
        pipeline_comb = Comb(_pipeline_fn, op="voice_io:pipeline", meta=meta)
        store_comb = Store("receipt", key="voice_io:last_state", meta=meta)

        branch = FanOut(contracts_comb, pipeline_comb, meta=meta)
        return Pipe(
            fence_comb,
            Pipe(branch, store_comb, meta=meta),
            meta=meta,
        )
