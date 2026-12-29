"""Capability macaroons with offline HMAC-SHA256 attenuation and monotonic verification.

Pure Python 3.11+ stdlib implementation for federated SmartScript execution.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, NoReturn

from smartscript_depot.core.verdicts import canonical_json_dumps
from smartscript_depot.verification.effect_checker import (
    CANONICAL_EFFECTS,
    is_effect_subtype,
    normalize_effect_row,
    normalize_effect_tag,
)

MACAROON_SCHEMA_VERSION = "capability_macaroon.v1"
MACAROON_TOKEN_PREFIX = "m1."  # noqa: S105 - public wire format prefix, not a secret

CAVEAT_KINDS: frozenset[str] = frozenset(
    {
        "max_cost_usd",
        "allowed_effects",
        "uri_prefix",
        "expires_utc",
        "max_depth",
        "read_only_only",
        "custom_predicate",
    }
)

_HEX_SIG_LENGTH = 64
_HEX_CHARS = frozenset("0123456789abcdef")
_CUSTOM_PREDICATE_TUPLE_LEN = 2


class MacaroonError(ValueError):
    """Base error for capability macaroon operations."""


class MacaroonFormatError(MacaroonError):
    """Raised when a macaroon, caveat, or serialized token is malformed."""


class MacaroonVerificationError(MacaroonError):
    """Raised when macaroon verification fails under strict assertion."""


def _raise_format(reason: str) -> NoReturn:
    raise MacaroonFormatError(reason)


def _raise_format_from(reason: str, exc: BaseException) -> NoReturn:
    raise MacaroonFormatError(reason) from exc


def _is_valid_hex_signature(signature: Any) -> bool:
    return (
        isinstance(signature, str)
        and len(signature) == _HEX_SIG_LENGTH
        and all(ch in _HEX_CHARS for ch in signature)
    )


def _resolve_key_bytes(root_key: str | bytes) -> bytes:
    if isinstance(root_key, bytes):
        key_bytes = root_key
    elif isinstance(root_key, str):
        key_bytes = root_key.encode("utf-8")
    else:
        _raise_format("root_key must be str or bytes")
    if not key_bytes:
        _raise_format("root_key must be non-empty")
    return key_bytes


def _parse_iso_utc(raw: Any) -> datetime:
    if not isinstance(raw, str):
        _raise_format("timestamp must be a str")
    text = raw.strip()
    if not text:
        _raise_format("timestamp must be non-empty")
    normalized = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        _raise_format_from("invalid ISO-8601 timestamp", exc)
    if parsed.tzinfo is None:
        _raise_format("timestamp must include timezone information")
    return parsed.astimezone(UTC)


def _validate_non_negative_float(raw: Any, label: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        _raise_format(f"{label} must be a finite non-negative number")
    value = float(raw)
    if not math.isfinite(value) or value < 0.0:
        _raise_format(f"{label} must be a finite non-negative number")
    return value


def _validate_non_negative_int(raw: Any, label: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        _raise_format(f"{label} must be a non-negative int")
    return raw


def _validate_effect_tags(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, (str, bytes, Mapping)) or not isinstance(raw, Iterable):
        _raise_format("allowed_effects must be a non-empty iterable of effect tags")
    items = list(raw)
    if not items:
        _raise_format("allowed_effects must be non-empty")
    for item in items:
        if not isinstance(item, str) or normalize_effect_tag(item) is None:
            _raise_format(f"unknown or invalid effect tag: {item!r}")
    return tuple(sorted(normalize_effect_row(items)))


def _canonicalize_uri_prefix(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        _raise_format("uri_prefix must be a non-empty str")
    return raw


def _canonicalize_expires_utc(raw: Any) -> str:
    _parse_iso_utc(raw)
    return str(raw).strip()


def _canonicalize_read_only_only(raw: Any) -> bool:
    if not isinstance(raw, bool):
        _raise_format("read_only_only must be a bool")
    return raw


def _canonicalize_custom_predicate(raw: Any) -> str | dict[str, Any]:
    if isinstance(raw, str):
        name = raw.strip()
        if not name:
            _raise_format("custom_predicate name must be non-empty")
        return name
    if isinstance(raw, Mapping):
        raw_name = raw.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            _raise_format("custom_predicate mapping must contain non-empty 'name'")
        return {"name": raw_name.strip(), "arg": raw.get("arg")}
    if isinstance(raw, tuple) and len(raw) == _CUSTOM_PREDICATE_TUPLE_LEN:
        raw_name, arg = raw
        if not isinstance(raw_name, str) or not raw_name.strip():
            _raise_format("custom_predicate tuple must start with non-empty name")
        return {"name": raw_name.strip(), "arg": arg}
    _raise_format("custom_predicate must be str, mapping, or (name, arg) tuple")


_CAVEAT_CANONICALIZERS: dict[str, Callable[[Any], Any]] = {
    "max_cost_usd": lambda raw: _validate_non_negative_float(raw, "max_cost_usd"),
    "allowed_effects": _validate_effect_tags,
    "uri_prefix": _canonicalize_uri_prefix,
    "expires_utc": _canonicalize_expires_utc,
    "max_depth": lambda raw: _validate_non_negative_int(raw, "max_depth"),
    "read_only_only": _canonicalize_read_only_only,
    "custom_predicate": _canonicalize_custom_predicate,
}


def _custom_predicate_parts(value: str | Mapping[str, Any]) -> tuple[str, Any]:
    if isinstance(value, str):
        return value, None
    return str(value["name"]), value.get("arg")


@dataclass(frozen=True)
class Caveat:
    """Single monotonic restriction attached to a capability macaroon."""

    kind: str
    value: Any
    caveat_id: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in CAVEAT_KINDS:
            _raise_format(f"unsupported caveat kind: {self.kind!r}")
        if not isinstance(self.caveat_id, str):
            _raise_format("caveat_id must be a str")
        canonical_value = _CAVEAT_CANONICALIZERS[self.kind](self.value)
        object.__setattr__(self, "value", canonical_value)

    def _serializable_value(self) -> Any:
        if self.kind == "allowed_effects":
            return list(self.value)
        return self.value

    def canonical_bytes(self) -> bytes:
        payload = {
            "caveat_id": self.caveat_id,
            "kind": self.kind,
            "value": self._serializable_value(),
        }
        return canonical_json_dumps(payload).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self._serializable_value(),
            "caveat_id": self.caveat_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Caveat:
        if not isinstance(data, Mapping):
            _raise_format("caveat data must be a mapping")
        if "kind" not in data or "value" not in data:
            _raise_format("caveat data must include 'kind' and 'value'")
        return cls(
            kind=data["kind"],
            value=data["value"],
            caveat_id=data.get("caveat_id", ""),
        )


@dataclass(frozen=True)
class EffectiveConstraints:
    """Monotonic conjunction summary of all caveats on a macaroon."""

    max_cost_usd: float | None = None
    allowed_effects: tuple[str, ...] | None = None
    uri_prefixes: tuple[str, ...] = ()
    earliest_expires_utc: str | None = None
    max_depth: int | None = None
    read_only_only: bool = False
    custom_predicates: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_cost_usd": self.max_cost_usd,
            "allowed_effects": (
                list(self.allowed_effects) if self.allowed_effects is not None else None
            ),
            "uri_prefixes": list(self.uri_prefixes),
            "earliest_expires_utc": self.earliest_expires_utc,
            "max_depth": self.max_depth,
            "read_only_only": self.read_only_only,
            "custom_predicates": list(self.custom_predicates),
        }


@dataclass(frozen=True)
class MacaroonExecutionContext:
    """Runtime execution context evaluated against macaroon caveats."""

    pack_uri: str = ""
    cost_usd: float = 0.0
    effects: tuple[str, ...] = ("read_only",)
    depth: int = 0
    now_utc: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    custom_predicates: Mapping[str, Callable[[Any, MacaroonExecutionContext], bool]] = field(
        default_factory=dict
    )


@dataclass(frozen=True)
class MacaroonVerificationResult:
    """Structured result returned by ``verify_macaroon``."""

    valid: bool
    signature_valid: bool
    caveats_checked: int
    failed_caveats: tuple[str, ...] = ()
    effective_constraints: EffectiveConstraints = field(default_factory=EffectiveConstraints)
    identifier: str = ""
    location: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "signature_valid": self.signature_valid,
            "caveats_checked": self.caveats_checked,
            "failed_caveats": list(self.failed_caveats),
            "effective_constraints": self.effective_constraints.to_dict(),
            "identifier": self.identifier,
            "location": self.location,
        }


def _compute_root_signature(key_bytes: bytes, *, identifier: str, location: str) -> str:
    payload = canonical_json_dumps({"identifier": identifier, "location": location}).encode("utf-8")
    return hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()


def _chain_caveat_signature(current_signature: str, caveat: Caveat) -> str:
    if not _is_valid_hex_signature(current_signature):
        _raise_format("macaroon signature must be 64-char lowercase hex")
    return hmac.new(
        bytes.fromhex(current_signature),
        caveat.canonical_bytes(),
        hashlib.sha256,
    ).hexdigest()


@dataclass(frozen=True)
class CapabilityMacaroon:
    """Immutable HMAC-chained capability macaroon supporting offline attenuation."""

    schema_version: str = MACAROON_SCHEMA_VERSION
    location: str = ""
    identifier: str = ""
    caveats: tuple[Caveat, ...] = ()
    signature: str = ""

    def attenuate(self, caveat: Caveat) -> CapabilityMacaroon:
        if not isinstance(caveat, Caveat):
            _raise_format("caveat must be a Caveat instance")
        next_sig = _chain_caveat_signature(self.signature, caveat)
        return CapabilityMacaroon(
            schema_version=self.schema_version,
            location=self.location,
            identifier=self.identifier,
            caveats=(*self.caveats, caveat),
            signature=next_sig,
        )

    def add_max_cost_usd(self, limit: float, *, caveat_id: str = "") -> CapabilityMacaroon:
        return self.attenuate(Caveat("max_cost_usd", limit, caveat_id=caveat_id))

    def add_allowed_effects(
        self, effects: Iterable[str], *, caveat_id: str = ""
    ) -> CapabilityMacaroon:
        return self.attenuate(Caveat("allowed_effects", tuple(effects), caveat_id=caveat_id))

    def add_uri_prefix(self, prefix: str, *, caveat_id: str = "") -> CapabilityMacaroon:
        return self.attenuate(Caveat("uri_prefix", prefix, caveat_id=caveat_id))

    def add_expires_utc(self, expires_utc: str, *, caveat_id: str = "") -> CapabilityMacaroon:
        return self.attenuate(Caveat("expires_utc", expires_utc, caveat_id=caveat_id))

    def add_max_depth(self, max_depth: int, *, caveat_id: str = "") -> CapabilityMacaroon:
        return self.attenuate(Caveat("max_depth", max_depth, caveat_id=caveat_id))

    def add_read_only_only(
        self, enabled: bool = True, *, caveat_id: str = ""
    ) -> CapabilityMacaroon:
        return self.attenuate(Caveat("read_only_only", enabled, caveat_id=caveat_id))

    def add_custom_predicate(
        self, name: str, arg: Any = None, *, caveat_id: str = ""
    ) -> CapabilityMacaroon:
        value: Any = name if arg is None else {"name": name, "arg": arg}
        return self.attenuate(Caveat("custom_predicate", value, caveat_id=caveat_id))

    def extract_constraints(self) -> EffectiveConstraints:
        return extract_effective_constraints(self.caveats)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "location": self.location,
            "identifier": self.identifier,
            "caveats": [caveat.to_dict() for caveat in self.caveats],
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CapabilityMacaroon:
        if not isinstance(data, Mapping):
            _raise_format("macaroon data must be a mapping")
        schema_version = data.get("schema_version")
        if schema_version != MACAROON_SCHEMA_VERSION:
            _raise_format(f"unsupported macaroon schema_version: {schema_version!r}")
        location = data.get("location")
        if not isinstance(location, str):
            _raise_format("macaroon location must be a str")
        identifier = data.get("identifier")
        if not isinstance(identifier, str) or not identifier:
            _raise_format("macaroon identifier must be a non-empty str")
        raw_caveats = data.get("caveats", ())
        if not isinstance(raw_caveats, (list, tuple)):
            _raise_format("macaroon caveats must be a list or tuple")
        caveats = tuple(
            item if isinstance(item, Caveat) else Caveat.from_dict(item) for item in raw_caveats
        )
        signature = data.get("signature", "")
        if not _is_valid_hex_signature(signature):
            _raise_format("macaroon signature must be 64-char lowercase hex")
        return cls(
            schema_version=schema_version,
            location=location,
            identifier=identifier,
            caveats=caveats,
            signature=signature,
        )

    def serialize(self) -> str:
        raw_bytes = canonical_json_dumps(self.to_dict()).encode("utf-8")
        encoded = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
        return f"{MACAROON_TOKEN_PREFIX}{encoded}"

    @classmethod
    def deserialize(cls, encoded: str) -> CapabilityMacaroon:
        if not isinstance(encoded, str) or not encoded.startswith(MACAROON_TOKEN_PREFIX):
            _raise_format("invalid macaroon token prefix")
        body = encoded[len(MACAROON_TOKEN_PREFIX) :]
        if not body:
            _raise_format("empty macaroon token body")
        padding = "=" * (-len(body) % 4)
        try:
            raw_bytes = base64.urlsafe_b64decode(f"{body}{padding}".encode("ascii"))
            decoded = json.loads(raw_bytes.decode("utf-8"))
        except (ValueError, UnicodeError, binascii.Error) as exc:
            _raise_format_from("malformed macaroon token encoding", exc)
        return cls.from_dict(decoded)


def mint_macaroon(
    *,
    root_key: str | bytes,
    identifier: str,
    location: str = "depot://root",
    caveats: Iterable[Caveat] = (),
) -> CapabilityMacaroon:
    """Mint a new root capability macaroon and optionally chain initial caveats."""
    key_bytes = _resolve_key_bytes(root_key)
    if not isinstance(identifier, str) or not identifier:
        _raise_format("identifier must be a non-empty str")
    if not isinstance(location, str):
        _raise_format("location must be a str")
    sig = _compute_root_signature(key_bytes, identifier=identifier, location=location)
    token = CapabilityMacaroon(
        schema_version=MACAROON_SCHEMA_VERSION,
        location=location,
        identifier=identifier,
        caveats=(),
        signature=sig,
    )
    for caveat in caveats:
        token = token.attenuate(caveat)
    return token


def attenuate_macaroon(token: CapabilityMacaroon, caveat: Caveat) -> CapabilityMacaroon:
    """Attach a caveat to *token* offline without requiring the root key."""
    if not isinstance(token, CapabilityMacaroon):
        _raise_format("token must be a CapabilityMacaroon")
    return token.attenuate(caveat)


def _finalize_effective_effects(
    permitted_effects: set[str] | None, *, read_only_only: bool
) -> tuple[str, ...] | None:
    if read_only_only:
        return ("read_only",) if permitted_effects is None or "read_only" in permitted_effects else ()
    if permitted_effects is None:
        return None
    if not permitted_effects:
        return ()
    return tuple(sorted(normalize_effect_row(permitted_effects)))


def extract_effective_constraints(caveats: Iterable[Caveat]) -> EffectiveConstraints:
    """Compute the monotonic conjunction of *caveats*."""
    max_cost: float | None = None
    permitted_effects: set[str] | None = None
    uri_prefixes: list[str] = []
    earliest_dt: datetime | None = None
    earliest_raw: str | None = None
    max_depth: int | None = None
    read_only_only = False
    custom_predicates: list[str] = []

    for caveat in caveats:
        kind = caveat.kind
        if kind == "max_cost_usd":
            max_cost = caveat.value if max_cost is None else min(max_cost, caveat.value)
        elif kind == "allowed_effects":
            allowed_now = {
                effect for effect in CANONICAL_EFFECTS if is_effect_subtype((effect,), caveat.value)
            }
            permitted_effects = allowed_now if permitted_effects is None else (permitted_effects & allowed_now)
        elif kind == "uri_prefix" and caveat.value not in uri_prefixes:
            uri_prefixes.append(caveat.value)
        elif kind == "expires_utc":
            dt = _parse_iso_utc(caveat.value)
            if earliest_dt is None or dt < earliest_dt:
                earliest_dt, earliest_raw = dt, caveat.value
        elif kind == "max_depth":
            max_depth = caveat.value if max_depth is None else min(max_depth, caveat.value)
        elif kind == "read_only_only" and caveat.value:
            read_only_only = True
        elif kind == "custom_predicate":
            pred_name, _ = _custom_predicate_parts(caveat.value)
            custom_predicates.append(pred_name)

    return EffectiveConstraints(
        max_cost_usd=max_cost,
        allowed_effects=_finalize_effective_effects(permitted_effects, read_only_only=read_only_only),
        uri_prefixes=tuple(uri_prefixes),
        earliest_expires_utc=earliest_raw,
        max_depth=max_depth,
        read_only_only=read_only_only,
        custom_predicates=tuple(custom_predicates),
    )


def _parse_token_input(
    token: CapabilityMacaroon | str | Mapping[str, Any],
) -> CapabilityMacaroon:
    if isinstance(token, CapabilityMacaroon):
        if token.schema_version != MACAROON_SCHEMA_VERSION:
            _raise_format("unsupported macaroon schema_version")
        if not isinstance(token.identifier, str) or not token.identifier:
            _raise_format("macaroon identifier must be non-empty")
        if not isinstance(token.location, str):
            _raise_format("macaroon location must be a str")
        if not _is_valid_hex_signature(token.signature):
            _raise_format("macaroon signature must be 64-char lowercase hex")
        return token
    if isinstance(token, str):
        return CapabilityMacaroon.deserialize(token)
    if isinstance(token, Mapping):
        return CapabilityMacaroon.from_dict(token)
    _raise_format("unsupported macaroon token type")


def _coerce_context(
    context: MacaroonExecutionContext | Mapping[str, Any] | None,
) -> MacaroonExecutionContext:
    if context is None:
        return MacaroonExecutionContext()
    if isinstance(context, MacaroonExecutionContext):
        return context
    if isinstance(context, Mapping):
        raw_effects = context.get("effects", ("read_only",))
        effects = (
            tuple(raw_effects)
            if isinstance(raw_effects, Iterable) and not isinstance(raw_effects, (str, bytes))
            else raw_effects
        )
        return MacaroonExecutionContext(
            pack_uri=context.get("pack_uri", ""),
            cost_usd=context.get("cost_usd", 0.0),
            effects=effects,  # type: ignore[arg-type]
            depth=context.get("depth", 0),
            now_utc=context.get("now_utc"),
            metadata=context.get("metadata", {}),
            custom_predicates=context.get("custom_predicates", {}),
        )
    _raise_format("context must be MacaroonExecutionContext, mapping, or None")


@dataclass(frozen=True)
class _ValidatedContext:
    ctx: MacaroonExecutionContext
    cost_usd: float
    depth: int
    effects: tuple[str, ...]
    now_dt: datetime
    predicates: Mapping[str, Callable[[Any, MacaroonExecutionContext], bool]]


def _validate_context(
    ctx: MacaroonExecutionContext,
    custom_predicates: Mapping[str, Callable[[Any, MacaroonExecutionContext], bool]] | None,
) -> _ValidatedContext:
    if not isinstance(ctx.pack_uri, str):
        _raise_format("context.pack_uri must be a str")
    cost_usd = _validate_non_negative_float(ctx.cost_usd, "context.cost_usd")
    depth = _validate_non_negative_int(ctx.depth, "context.depth")
    effects = _validate_effect_tags(ctx.effects)
    now_dt = datetime.now(UTC) if ctx.now_utc is None else _parse_iso_utc(ctx.now_utc)
    merged: dict[str, Callable[[Any, MacaroonExecutionContext], bool]] = dict(ctx.custom_predicates)
    if custom_predicates:
        merged.update(custom_predicates)
    return _ValidatedContext(
        ctx=ctx,
        cost_usd=cost_usd,
        depth=depth,
        effects=effects,
        now_dt=now_dt,
        predicates=merged,
    )


def _eval_custom_predicate(value: str | Mapping[str, Any], state: _ValidatedContext) -> bool:
    pred_name, pred_arg = _custom_predicate_parts(value)
    fn = state.predicates.get(pred_name)
    if fn is None or not callable(fn):
        return False
    try:
        return bool(fn(pred_arg, state.ctx))
    except Exception:  # noqa: BLE001 - fail-closed isolation for user-supplied predicate callbacks
        return False


_CAVEAT_EVALUATORS: dict[str, Callable[[Any, _ValidatedContext], bool]] = {
    "max_cost_usd": lambda val, state: state.cost_usd <= val,
    "allowed_effects": lambda val, state: is_effect_subtype(state.effects, val),
    "uri_prefix": lambda val, state: state.ctx.pack_uri.startswith(val),
    "expires_utc": lambda val, state: state.now_dt <= _parse_iso_utc(val),
    "max_depth": lambda val, state: state.depth <= val,
    "read_only_only": lambda val, state: (not val) or is_effect_subtype(state.effects, ("read_only",)),
    "custom_predicate": _eval_custom_predicate,
}


def _evaluate_caveat(caveat: Caveat, state: _ValidatedContext) -> bool:
    return _CAVEAT_EVALUATORS[caveat.kind](caveat.value, state)


def _caveat_label(caveat: Caveat) -> str:
    return f"{caveat.kind}:{caveat.caveat_id}" if caveat.caveat_id else caveat.kind


def verify_macaroon(
    token: CapabilityMacaroon | str | Mapping[str, Any],
    *,
    root_key: str | bytes,
    context: MacaroonExecutionContext | Mapping[str, Any] | None = None,
    custom_predicates: Mapping[str, Callable[[Any, MacaroonExecutionContext], bool]] | None = None,
) -> MacaroonVerificationResult:
    """Verify HMAC chain and all caveats monotonically in fail-closed mode."""
    try:
        key_bytes = _resolve_key_bytes(root_key)
    except MacaroonFormatError:
        return MacaroonVerificationResult(
            valid=False,
            signature_valid=False,
            caveats_checked=0,
            failed_caveats=("invalid_root_key",),
        )

    try:
        parsed = _parse_token_input(token)
    except MacaroonFormatError:
        return MacaroonVerificationResult(
            valid=False,
            signature_valid=False,
            caveats_checked=0,
            failed_caveats=("invalid_token",),
        )

    constraints = extract_effective_constraints(parsed.caveats)
    expected_sig = _compute_root_signature(
        key_bytes, identifier=parsed.identifier, location=parsed.location
    )
    for caveat in parsed.caveats:
        expected_sig = _chain_caveat_signature(expected_sig, caveat)

    if not hmac.compare_digest(expected_sig, parsed.signature):
        return MacaroonVerificationResult(
            valid=False,
            signature_valid=False,
            caveats_checked=0,
            failed_caveats=("signature_mismatch",),
            effective_constraints=constraints,
            identifier=parsed.identifier,
            location=parsed.location,
        )

    try:
        state = _validate_context(_coerce_context(context), custom_predicates)
    except MacaroonFormatError:
        return MacaroonVerificationResult(
            valid=False,
            signature_valid=True,
            caveats_checked=0,
            failed_caveats=("invalid_context",),
            effective_constraints=constraints,
            identifier=parsed.identifier,
            location=parsed.location,
        )

    failed = tuple(
        _caveat_label(caveat)
        for caveat in parsed.caveats
        if not _evaluate_caveat(caveat, state)
    )

    return MacaroonVerificationResult(
        valid=len(failed) == 0,
        signature_valid=True,
        caveats_checked=len(parsed.caveats),
        failed_caveats=failed,
        effective_constraints=constraints,
        identifier=parsed.identifier,
        location=parsed.location,
    )


def assert_valid_macaroon(
    token: CapabilityMacaroon | str | Mapping[str, Any],
    *,
    root_key: str | bytes,
    context: MacaroonExecutionContext | Mapping[str, Any] | None = None,
    custom_predicates: Mapping[str, Callable[[Any, MacaroonExecutionContext], bool]] | None = None,
) -> MacaroonVerificationResult:
    """Verify *token* and raise ``MacaroonVerificationError`` if invalid."""
    result = verify_macaroon(
        token,
        root_key=root_key,
        context=context,
        custom_predicates=custom_predicates,
    )
    if not result.valid:
        details = ", ".join(result.failed_caveats) or "verification_failed"
        msg = f"macaroon verification failed: {details}"
        raise MacaroonVerificationError(msg)
    return result
