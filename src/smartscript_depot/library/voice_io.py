"""Voice I/O protocols and session pipeline SmartScript."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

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
