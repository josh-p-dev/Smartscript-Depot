"""Airlock-scrubbed deterministic record/replay cassette engine.

Pure-stdlib implementation providing:
- Content-addressed SHA-256 request keys (`canonical_request_key`)
- Fail-closed airlock scrubbing (`scrub_for_cassette`, `verify_cassette_airlock`)
- Atomic/fail-closed JSONL persistence (`CassetteStore`)
- Live recording (`CassetteRecorder`), <1ms/$0 replay (`CassetteReplayer`),
  and unified mode-switched facade (`CassetteHarness`) for callables,
  `Invoke`/`Comb`, `JevS1Client`, and `OpenRouterClient`.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import os
import re
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from smartscript_depot.constitution.kernel import AirlockViolationError, check_airlock
from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, MaturityMeta
from smartscript_depot.core.mixins import AirgapSafeMixin

CassetteMode = Literal["record", "replay", "auto"]
CassetteMissPolicy = Literal["strict", "fallback"]

_VALID_MODES: frozenset[str] = frozenset({"record", "replay", "auto"})
_VALID_MISS_POLICIES: frozenset[str] = frozenset({"strict", "fallback"})

_SENSITIVE_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "cookie",
        "set-cookie",
    }
)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_PEM_MARKER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)(?!\[REDACTED(?:_TOKEN|_HEADER)?\])([^\s\"',;]+)")

_CASSETTE_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PEM_BLOCK_RE, "[REDACTED_PRIVATE_KEY]"),
    (_PEM_MARKER_RE, "[REDACTED_PRIVATE_KEY]"),
    (_BEARER_RE, r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)\bsk-[A-Za-z0-9_\-]{4,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_\-]{4,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"(?i)\bAIza[0-9A-Za-z_\-]{4,}"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"(?i)\bAKIA[0-9A-Z]{4,}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\bxoxb-[A-Za-z0-9\-]{4,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"[A-Za-z]:\\\\Users\\\\[^\\/\s\"']+"), "<HOME>"),
    (re.compile(r"[A-Za-z]:\\Users\\[^\\/\s\"']+"), "<HOME>"),
    (re.compile(r"/(?:Users|home)/[^/\s\"']+"), "<HOME>"),
)

_SECONDARY_AIRLOCK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", _PEM_MARKER_RE),
    ("bearer_token", _BEARER_RE),
    ("github_token", re.compile(r"(?i)\b(?:ghu|ghs|ghr)_[A-Za-z0-9_\-]{4,}")),
)


class CassetteError(RuntimeError):
    """Base error for cassette engine failures."""


class CassetteMissError(CassetteError):
    """Raised when a cassette lookup misses under strict miss policy."""


class CassetteAirlockError(CassetteError):
    """Raised fail-closed when an unredacted secret or host path is detected."""


def _normalize_for_json(value: Any) -> Any:
    """Recursively normalize Python objects into JSON-serializable structures."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, AlgebraicResult):
        return _encode_algebraic_result(value)
    if isinstance(value, MaturityMeta):
        return value.to_dict()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Mapping):
        return {str(k): _normalize_for_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_for_json(item) for item in value]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _normalize_for_json(dataclasses.asdict(value))
    return str(value)


def _encode_algebraic_result(res: AlgebraicResult[Any]) -> dict[str, Any]:
    """Serialize an AlgebraicResult into a tagged JSON-safe dictionary."""
    return {
        "__smartscript_type__": "AlgebraicResult",
        "value": _normalize_for_json(res.value),
        "ok": bool(res.ok),
        "provenance": str(res.provenance),
        "verdict": str(res.verdict),
        "evidence_refs": list(res.evidence_refs),
        "cost_usd": float(res.cost_usd),
        "latency_ms": float(res.latency_ms),
        "error": res.error,
        "meta": res.meta.to_dict() if isinstance(res.meta, MaturityMeta) else MaturityMeta().to_dict(),
    }


def _decode_payload(payload: Any) -> Any:
    """Restore tagged AlgebraicResult payloads; otherwise return a deep copy."""
    if (
        isinstance(payload, Mapping)
        and payload.get("__smartscript_type__") == "AlgebraicResult"
    ):
        meta_raw = payload.get("meta")
        meta = (
            MaturityMeta.from_dict(meta_raw)
            if isinstance(meta_raw, Mapping)
            else MaturityMeta()
        )
        return AlgebraicResult(
            value=copy.deepcopy(payload.get("value")),
            ok=bool(payload.get("ok", True)),
            provenance=payload.get("provenance", "s0_deterministic"),
            verdict=str(payload.get("verdict", "ALIGNED")),
            evidence_refs=tuple(str(r) for r in (payload.get("evidence_refs") or ())),
            cost_usd=float(payload.get("cost_usd", 0.0)),
            latency_ms=float(payload.get("latency_ms", 0.0)),
            error=payload.get("error"),
            meta=meta,
        )
    return copy.deepcopy(payload)


def _extract_cost_usd(response: Any) -> float:
    """Extract USD cost from an AlgebraicResult or provider response dict."""
    if isinstance(response, AlgebraicResult):
        return float(response.cost_usd or 0.0)
    if isinstance(response, Mapping):
        raw_cost = response.get("cost_usd")
        if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool):
            return float(raw_cost)
        usage = response.get("usage")
        if isinstance(usage, Mapping):
            for key in ("cost", "total_cost"):
                val = usage.get(key)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    return float(val)
    return 0.0


def canonical_request_key(kind: str, target: str, payload: Any) -> str:
    """Compute a content-addressed SHA-256 hex digest for a cassette request."""
    normalized = _normalize_for_json(payload)
    canonical = json.dumps(
        [str(kind), str(target), normalized],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_cassette_airlock(payload: Any) -> None:
    """Fail closed if serialized JSON or unescaped text contains secrets or host paths."""
    if isinstance(payload, str):
        raw_text = payload
    else:
        raw_text = json.dumps(
            _normalize_for_json(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )

    candidates = (raw_text, raw_text.replace("\\\\", "\\"))
    for text in candidates:
        try:
            check_airlock(text)
        except AirlockViolationError as exc:
            raise CassetteAirlockError(str(exc)) from exc
        for name, pattern in _SECONDARY_AIRLOCK_PATTERNS:
            if pattern.search(text):
                raise CassetteAirlockError(
                    f"AIRLOCK_VIOLATION: detected disallowed {name} in cassette payload"
                )


def _scrub_string(text: str, compiled_extra: Sequence[re.Pattern[str]]) -> str:
    """Apply AirgapSafeMixin redaction, cassette patterns, and extra regexes."""
    redacted = AirgapSafeMixin.redact_text(text)
    for pattern, replacement in _CASSETTE_SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    for extra_pat in compiled_extra:
        redacted = extra_pat.sub("[REDACTED_CUSTOM]", redacted)
    return redacted


def _scrub_recursive(value: Any, compiled_extra: Sequence[re.Pattern[str]]) -> Any:
    """Recursively scrub strings, mappings, lists, and tuples."""
    if isinstance(value, str):
        return _scrub_string(value, compiled_extra)
    if isinstance(value, Mapping):
        scrubbed_dict: dict[str, Any] = {}
        for k, v in value.items():
            key_str = _scrub_string(str(k), compiled_extra)
            if key_str.strip().lower() in _SENSITIVE_HEADER_KEYS:
                scrubbed_dict[key_str] = "[REDACTED_HEADER]"
            else:
                scrubbed_dict[key_str] = _scrub_recursive(v, compiled_extra)
        return scrubbed_dict
    if isinstance(value, list):
        return [_scrub_recursive(item, compiled_extra) for item in value]
    if isinstance(value, tuple):
        return [_scrub_recursive(item, compiled_extra) for item in value]
    return value


def scrub_for_cassette(
    value: Any,
    *,
    extra_patterns: Sequence[str] | None = None,
) -> Any:
    """Scrub secrets and host paths recursively, then verify via airlock fail-closed."""
    compiled_extra = tuple(re.compile(pat) for pat in (extra_patterns or ()))
    normalized = _normalize_for_json(value)
    pre_redacted = AirgapSafeMixin.redact_value(normalized)
    scrubbed = _scrub_recursive(pre_redacted, compiled_extra)
    verify_cassette_airlock(scrubbed)
    return scrubbed


@dataclass(frozen=True)
class CassetteEntryV1:
    """Versioned immutable cassette record stored as a single JSONL line."""

    key: str
    kind: str
    target: str
    request_payload: Any
    response_payload: Any
    recorded_at_utc: str
    schema_version: str = "1.0"
    latency_ms: float = 0.0
    cost_usd: float = 0.0
    redacted: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "key": self.key,
            "kind": self.kind,
            "target": self.target,
            "request_payload": self.request_payload,
            "response_payload": self.response_payload,
            "recorded_at_utc": self.recorded_at_utc,
            "latency_ms": float(self.latency_ms),
            "cost_usd": float(self.cost_usd),
            "redacted": bool(self.redacted),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CassetteEntryV1:
        if not isinstance(data, Mapping):
            raise CassetteError("Cassette entry must be a JSON object")
        return cls(
            schema_version=str(data.get("schema_version", "1.0")),
            key=str(data["key"]),
            kind=str(data["kind"]),
            target=str(data["target"]),
            request_payload=data.get("request_payload"),
            response_payload=data.get("response_payload"),
            recorded_at_utc=str(data.get("recorded_at_utc", "")),
            latency_ms=float(data.get("latency_ms", 0.0)),
            cost_usd=float(data.get("cost_usd", 0.0)),
            redacted=bool(data.get("redacted", True)),
        )


class CassetteStore:
    """Airlock-verified JSONL cassette reader and writer."""

    def __init__(
        self,
        path: Path | str,
        *,
        airlock_validator: Callable[[Any], None] | None = None,
    ) -> None:
        self.path = Path(path)
        self._airlock_validator: Callable[[Any], None] = (
            airlock_validator if airlock_validator is not None else verify_cassette_airlock
        )

    def _serialize_and_verify_entry(self, entry: CassetteEntryV1) -> str:
        entry_dict = entry.to_dict()
        self._airlock_validator(entry_dict)
        line = json.dumps(
            entry_dict,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        self._airlock_validator(line)
        return line

    def append(self, entry: CassetteEntryV1) -> CassetteEntryV1:
        """Verify entry through airlock BEFORE writing a single byte to disk."""
        line = self._serialize_and_verify_entry(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
        return entry

    record = append

    def save_all(self, entries: Sequence[CassetteEntryV1]) -> None:
        """Verify all entries in memory, then atomically replace the cassette file."""
        lines = [self._serialize_and_verify_entry(entry) for entry in entries]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".cassette-",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                for line in lines:
                    handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def entries(self) -> list[CassetteEntryV1]:
        """Load and airlock-validate every JSONL entry fail-closed."""
        if not self.path.exists():
            return []
        loaded: list[CassetteEntryV1] = []
        raw_text = self.path.read_text(encoding="utf-8")
        for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            self._airlock_validator(stripped)
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise CassetteError(
                    f"Malformed JSONL at {self.path}:{lineno}: {exc}"
                ) from exc
            self._airlock_validator(parsed)
            loaded.append(CassetteEntryV1.from_dict(parsed))
        return loaded

    def load_index(self) -> dict[str, CassetteEntryV1]:
        """Return an in-memory key -> CassetteEntryV1 index (last write wins)."""
        return {entry.key: entry for entry in self.entries()}

    def get(self, key: str) -> CassetteEntryV1 | None:
        """Look up a single entry by canonical request key."""
        return self.load_index().get(key)

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        return key in self.load_index()


def _resolve_store(
    store: CassetteStore | Path | str,
    *,
    airlock_validator: Callable[[Any], None] | None = None,
) -> CassetteStore:
    if isinstance(store, CassetteStore):
        return store
    return CassetteStore(store, airlock_validator=airlock_validator)


class CassetteRecorder:
    """Executes live calls, scrubs via airlock, and persists to CassetteStore."""

    def __init__(
        self,
        store: CassetteStore | Path | str,
        *,
        scrubber: Callable[[Any], Any] | None = None,
        airlock_validator: Callable[[Any], None] | None = None,
        extra_patterns: Sequence[str] | None = None,
    ) -> None:
        self.store = _resolve_store(store, airlock_validator=airlock_validator)
        self._extra_patterns = tuple(extra_patterns or ())
        self._scrubber: Callable[[Any], Any] = (
            scrubber
            if scrubber is not None
            else (lambda value: scrub_for_cassette(value, extra_patterns=self._extra_patterns))
        )

    def record_call(
        self,
        *,
        kind: str,
        target: str,
        request_payload: Any,
        fn: Callable[[], Any],
    ) -> Any:
        """Execute *fn*, scrub request & response, and persist fail-closed."""
        scrubbed_request = self._scrubber(request_payload)
        key = canonical_request_key(kind, target, scrubbed_request)

        start = time.perf_counter()
        raw_response = fn()
        latency_ms = (time.perf_counter() - start) * 1000.0
        cost_usd = _extract_cost_usd(raw_response)

        encoded_response = _normalize_for_json(raw_response)
        scrubbed_response = self._scrubber(encoded_response)

        entry = CassetteEntryV1(
            key=key,
            kind=kind,
            target=target,
            request_payload=scrubbed_request,
            response_payload=scrubbed_response,
            recorded_at_utc=datetime.now(UTC).isoformat(),
            latency_ms=round(latency_ms, 4),
            cost_usd=cost_usd,
            redacted=True,
        )
        self.store.append(entry)
        return raw_response

    def wrap_callable(
        self,
        fn: Callable[..., Any],
        *,
        kind: str = "callable",
        target: str | None = None,
    ) -> Callable[..., Any]:
        """Wrap an arbitrary callable for live recording."""
        resolved_target = target or getattr(fn, "__qualname__", getattr(fn, "__name__", "callable"))

        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            req_payload = {"args": list(args), "kwargs": dict(kwargs)}
            return self.record_call(
                kind=kind,
                target=resolved_target,
                request_payload=req_payload,
                fn=lambda: fn(*args, **kwargs),
            )

        return _wrapped

    def wrap_invoke(
        self,
        comb: Comb[Any, Any],
        *,
        target: str | None = None,
    ) -> Comb[Any, Any]:
        """Wrap an algebraic Comb/Invoke primitive for live recording."""
        resolved_target = target or comb.op

        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            return self.record_call(
                kind="invoke",
                target=resolved_target,
                request_payload={"input": inp},
                fn=lambda: comb(inp, ctx),
            )

        return Comb(_run, op=f"cassette:record:{resolved_target}", meta=comb.meta)


class CassetteReplayer:
    """Deterministic <1ms, $0 in-memory replayer backed by CassetteStore."""

    def __init__(
        self,
        store: CassetteStore | Path | str,
        *,
        miss_policy: CassetteMissPolicy = "strict",
        scrubber: Callable[[Any], Any] | None = None,
        airlock_validator: Callable[[Any], None] | None = None,
        extra_patterns: Sequence[str] | None = None,
    ) -> None:
        if miss_policy not in _VALID_MISS_POLICIES:
            raise ValueError(f"Invalid miss_policy {miss_policy!r}; expected 'strict' or 'fallback'")
        self.store = _resolve_store(store, airlock_validator=airlock_validator)
        self.miss_policy: CassetteMissPolicy = miss_policy
        self._extra_patterns = tuple(extra_patterns or ())
        self._scrubber: Callable[[Any], Any] = (
            scrubber
            if scrubber is not None
            else (lambda value: scrub_for_cassette(value, extra_patterns=self._extra_patterns))
        )
        self._index: dict[str, CassetteEntryV1] = self.store.load_index()

    def reload(self) -> None:
        """Reload and airlock-validate the in-memory cassette index from disk."""
        self._index = self.store.load_index()

    def lookup(
        self,
        *,
        kind: str,
        target: str,
        request_payload: Any,
    ) -> CassetteEntryV1 | None:
        """Look up a cassette entry by canonical scrubbed request key."""
        scrubbed_request = self._scrubber(request_payload)
        key = canonical_request_key(kind, target, scrubbed_request)
        return self._index.get(key)

    def replay(
        self,
        *,
        kind: str,
        target: str,
        request_payload: Any,
        fallback: Callable[[], Any] | None = None,
    ) -> Any:
        """Replay a recorded response or enforce miss_policy on miss."""
        scrubbed_request = self._scrubber(request_payload)
        key = canonical_request_key(kind, target, scrubbed_request)
        entry = self._index.get(key)
        if entry is not None:
            return _decode_payload(entry.response_payload)

        if self.miss_policy == "fallback":
            if fallback is None:
                raise CassetteMissError(
                    f"Cassette miss for kind={kind!r} target={target!r} key={key} "
                    "(fallback policy requires a fallback callable)"
                )
            return fallback()

        raise CassetteMissError(
            f"Cassette miss for kind={kind!r} target={target!r} key={key}"
        )

    def wrap_callable(
        self,
        fn: Callable[..., Any] | None = None,
        *,
        kind: str = "callable",
        target: str | None = None,
    ) -> Callable[..., Any]:
        """Wrap a callable for deterministic replay."""
        resolved_target = target or (
            getattr(fn, "__qualname__", getattr(fn, "__name__", "callable"))
            if fn is not None
            else "callable"
        )

        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            req_payload = {"args": list(args), "kwargs": dict(kwargs)}
            fb = (lambda: fn(*args, **kwargs)) if fn is not None else None
            return self.replay(
                kind=kind,
                target=resolved_target,
                request_payload=req_payload,
                fallback=fb,
            )

        return _wrapped

    def wrap_invoke(
        self,
        comb: Comb[Any, Any],
        *,
        target: str | None = None,
    ) -> Comb[Any, Any]:
        """Wrap an algebraic Comb/Invoke primitive for deterministic replay."""
        resolved_target = target or comb.op

        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            return self.replay(
                kind="invoke",
                target=resolved_target,
                request_payload={"input": inp},
                fallback=lambda: comb(inp, ctx),
            )

        return Comb(_run, op=f"cassette:replay:{resolved_target}", meta=comb.meta)


class _WrappedJevClientProxy:
    """Proxy wrapping JevS1Client.evaluate() through CassetteHarness."""

    def __init__(self, client: Any, harness: CassetteHarness) -> None:
        self._client = client
        self._harness = harness

    def evaluate(
        self,
        primitive: Any,
        prompt: str,
        options: list[str] | None = None,
        context: str | None = None,
        images: list[str] | None = None,
        image: str | None = None,
        danger_zone_images: bool = False,
        **extra: Any,
    ) -> dict[str, Any]:
        req_payload = {
            "model": getattr(self._client, "model", "jev-1.16.0"),
            "primitive": primitive,
            "prompt": prompt,
            "options": options,
            "context": context,
            "images": images,
            "image": image,
            "danger_zone_images": danger_zone_images,
            "extra": extra,
        }
        return self._harness.execute(
            kind="jev_s1",
            target=f"jev:{getattr(self._client, 'model', 'jev-1.16.0')}:{primitive}",
            request_payload=req_payload,
            live_fn=lambda: self._client.evaluate(
                primitive,
                prompt,
                options=options,
                context=context,
                images=images,
                image=image,
                danger_zone_images=danger_zone_images,
                **extra,
            ),
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


class _WrappedOpenRouterClientProxy:
    """Proxy wrapping OpenRouterClient.chat() through CassetteHarness."""

    def __init__(self, client: Any, harness: CassetteHarness) -> None:
        self._client = client
        self._harness = harness

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        use_cache: bool = True,
        **extra: Any,
    ) -> dict[str, Any]:
        req_payload = {
            "model": model,
            "messages": messages,
            "extra": extra,
        }
        return self._harness.execute(
            kind="openrouter",
            target=f"openrouter:{model}",
            request_payload=req_payload,
            live_fn=lambda: self._client.chat(
                model,
                messages,
                use_cache=use_cache,
                **extra,
            ),
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


class CassetteHarness:
    """Unified mode-switched record/replay/auto facade."""

    def __init__(
        self,
        path: Path | str,
        *,
        mode: CassetteMode = "auto",
        miss_policy: CassetteMissPolicy = "strict",
        scrubber: Callable[[Any], Any] | None = None,
        airlock_validator: Callable[[Any], None] | None = None,
        extra_patterns: Sequence[str] | None = None,
    ) -> None:
        if mode not in _VALID_MODES:
            raise ValueError(f"Invalid mode {mode!r}; expected 'record', 'replay', or 'auto'")
        if miss_policy not in _VALID_MISS_POLICIES:
            raise ValueError(f"Invalid miss_policy {miss_policy!r}; expected 'strict' or 'fallback'")
        self.mode: CassetteMode = mode
        self.miss_policy: CassetteMissPolicy = miss_policy
        self.store = CassetteStore(path, airlock_validator=airlock_validator)
        self.recorder = CassetteRecorder(
            self.store,
            scrubber=scrubber,
            airlock_validator=airlock_validator,
            extra_patterns=extra_patterns,
        )
        self.replayer = CassetteReplayer(
            self.store,
            miss_policy=miss_policy,
            scrubber=scrubber,
            airlock_validator=airlock_validator,
            extra_patterns=extra_patterns,
        )

    def execute(
        self,
        *,
        kind: str,
        target: str,
        request_payload: Any,
        live_fn: Callable[[], Any],
    ) -> Any:
        """Execute according to mode: record, replay, or auto (replay hit / record miss)."""
        if self.mode == "record":
            result = self.recorder.record_call(
                kind=kind,
                target=target,
                request_payload=request_payload,
                fn=live_fn,
            )
            self.replayer.reload()
            return result

        if self.mode == "replay":
            return self.replayer.replay(
                kind=kind,
                target=target,
                request_payload=request_payload,
                fallback=live_fn if self.miss_policy == "fallback" else None,
            )

        # mode == "auto"
        entry = self.replayer.lookup(
            kind=kind,
            target=target,
            request_payload=request_payload,
        )
        if entry is not None:
            return _decode_payload(entry.response_payload)

        result = self.recorder.record_call(
            kind=kind,
            target=target,
            request_payload=request_payload,
            fn=live_fn,
        )
        self.replayer.reload()
        return result

    def wrap_callable(
        self,
        fn: Callable[..., Any],
        *,
        kind: str = "callable",
        target: str | None = None,
    ) -> Callable[..., Any]:
        """Wrap an arbitrary callable with mode-switched record/replay/auto."""
        resolved_target = target or getattr(fn, "__qualname__", getattr(fn, "__name__", "callable"))

        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            return self.execute(
                kind=kind,
                target=resolved_target,
                request_payload={"args": list(args), "kwargs": dict(kwargs)},
                live_fn=lambda: fn(*args, **kwargs),
            )

        return _wrapped

    def wrap_invoke(
        self,
        comb: Comb[Any, Any],
        *,
        target: str | None = None,
    ) -> Comb[Any, Any]:
        """Wrap an algebraic Comb/Invoke primitive with mode-switched record/replay/auto."""
        resolved_target = target or comb.op

        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            return self.execute(
                kind="invoke",
                target=resolved_target,
                request_payload={"input": inp},
                live_fn=lambda: comb(inp, ctx),
            )

        return Comb(_run, op=f"cassette:{self.mode}:{resolved_target}", meta=comb.meta)

    def wrap_jev_client(self, client: Any) -> _WrappedJevClientProxy:
        """Return a proxy wrapping JevS1Client.evaluate() through this harness."""
        return _WrappedJevClientProxy(client, self)

    def wrap_openrouter_client(self, client: Any) -> _WrappedOpenRouterClientProxy:
        """Return a proxy wrapping OpenRouterClient.chat() through this harness."""
        return _WrappedOpenRouterClientProxy(client, self)


__all__ = [
    "CassetteAirlockError",
    "CassetteEntryV1",
    "CassetteError",
    "CassetteHarness",
    "CassetteMissError",
    "CassetteMissPolicy",
    "CassetteMode",
    "CassetteRecorder",
    "CassetteReplayer",
    "CassetteStore",
    "canonical_request_key",
    "scrub_for_cassette",
    "verify_cassette_airlock",
]
