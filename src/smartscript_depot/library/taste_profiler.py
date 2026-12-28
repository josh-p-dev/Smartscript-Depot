"""Taste profiling SmartScript for normalized music streaming exports."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

try:
    from smartscript_depot.core.base import SmartScript
except ImportError:
    class SmartScript:  # type: ignore[no-redef]
        """Minimal standalone fallback when core.base is not yet merged."""

        pack_uri: str = ""
        abilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class StreamingEventV1:
    """Normalized listening event across streaming service exports."""

    event_id: str
    timestamp_utc: str
    track_name: str
    artist_name: str
    album_name: str = ""
    ms_played: int = 0
    source: str = "generic"
    mood_tags: tuple[str, ...] = ()
    activity_hint: str = ""
    release_year: int | None = None
    skipped: bool = False


@dataclass(frozen=True)
class TasteProfile:
    """Aggregated temporal taste profile derived from streaming events."""

    event_count: int
    total_ms_played: int
    top_artists: tuple[tuple[str, int], ...]
    mood_distribution: dict[str, float]
    activity_distribution: dict[str, float]
    era_distribution: dict[str, float]
    discovery_ratio: float
    skip_rate: float


def normalize_spotify_export_entry(
    entry: dict[str, Any],
    index: int = 0,
) -> StreamingEventV1:
    """Normalize classic or extended Spotify streaming history JSON entries."""
    is_extended = "master_metadata_track_name" in entry or "ts" in entry
    if is_extended:
        timestamp = str(entry.get("ts") or "")
        track = str(entry.get("master_metadata_track_name") or "")
        artist = str(entry.get("master_metadata_album_artist_name") or "")
        album = str(entry.get("master_metadata_album_album_name") or "")
        ms_played = int(entry.get("ms_played") or 0)
        skipped = bool(entry.get("skipped", False))
    else:
        timestamp = str(entry.get("endTime") or "")
        track = str(entry.get("trackName") or "")
        artist = str(entry.get("artistName") or "")
        album = str(entry.get("albumName") or "")
        ms_played = int(entry.get("msPlayed") or 0)
        skipped = bool(entry.get("skipped", False))

    raw_year = entry.get("release_year")
    release_year = int(raw_year) if raw_year is not None else None
    mood_raw = entry.get("mood_tags") or ()
    mood_tags = tuple(str(tag) for tag in mood_raw)

    return StreamingEventV1(
        event_id=str(entry.get("event_id") or f"spotify-{index}"),
        timestamp_utc=timestamp,
        track_name=track,
        artist_name=artist,
        album_name=album,
        ms_played=ms_played,
        source="spotify",
        mood_tags=mood_tags,
        activity_hint=str(entry.get("activity_hint") or ""),
        release_year=release_year,
        skipped=skipped,
    )


def _era_bucket(year: int | None) -> str:
    if year is None:
        return "unknown"
    decade = (year // 10) * 10
    return f"{decade}s"


def _normalize_distribution(counts: Counter[str]) -> dict[str, float]:
    total = sum(counts.values())
    if total == 0:
        return {}
    return {key: round(value / total, 4) for key, value in counts.items()}


class TasteProfilerSmartScript(SmartScript):
    """Builds deterministic temporal taste profiles from StreamingEventV1 streams."""

    pack_uri: str = "depot://library/taste-profiler"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def build_profile(self, events: Sequence[StreamingEventV1]) -> TasteProfile:
        """Aggregate artist, mood, activity, era, discovery, and skip statistics."""
        event_count = len(events)
        if event_count == 0:
            return TasteProfile(
                event_count=0,
                total_ms_played=0,
                top_artists=(),
                mood_distribution={},
                activity_distribution={},
                era_distribution={},
                discovery_ratio=0.0,
                skip_rate=0.0,
            )

        total_ms = 0
        artist_counts: Counter[str] = Counter()
        mood_counts: Counter[str] = Counter()
        activity_counts: Counter[str] = Counter()
        era_counts: Counter[str] = Counter()
        skip_count = 0

        for event in events:
            total_ms += event.ms_played
            if event.artist_name:
                artist_counts[event.artist_name] += 1
            for mood in event.mood_tags:
                mood_counts[mood] += 1
            if event.activity_hint:
                activity_counts[event.activity_hint] += 1
            era_counts[_era_bucket(event.release_year)] += 1
            if event.skipped:
                skip_count += 1

        discovery_ratio = round(len(artist_counts) / event_count, 4)
        skip_rate = round(skip_count / event_count, 4)

        return TasteProfile(
            event_count=event_count,
            total_ms_played=total_ms,
            top_artists=tuple(artist_counts.most_common(10)),
            mood_distribution=_normalize_distribution(mood_counts),
            activity_distribution=_normalize_distribution(activity_counts),
            era_distribution=_normalize_distribution(era_counts),
            discovery_ratio=discovery_ratio,
            skip_rate=skip_rate,
        )
