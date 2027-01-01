"""Deterministic offline pack contract diff and semantic breaking-change detector.

Pure Python 3.11+ stdlib only. Compares two pack contract snapshots across
input schemas, output schemas, requested capabilities, and SemVer compliance,
producing a canonical SHA-384 digested report.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)

_TYPE_ALIASES: Mapping[str, str] = MappingProxyType(
    {
        "str": "string",
        "int": "integer",
        "float": "number",
        "bool": "boolean",
        "list": "array",
        "dict": "object",
        "none": "null",
    }
)


def _canonical_json(payload: Any) -> str:
    """Serialize ``payload`` into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha384_hex(payload: Any) -> str:
    """Return lowercase 96-hex-char SHA-384 digest of canonical JSON."""
    return hashlib.sha384(_canonical_json(payload).encode("utf-8")).hexdigest()


def _freeze_value(value: Any) -> Any:
    """Recursively copy mappings/lists into plain JSON-compatible structures."""
    if isinstance(value, Mapping):
        return {str(k): _freeze_value(v) for k, v in sorted(value.items(), key=lambda i: str(i[0]))}
    if isinstance(value, (list, tuple)):
        return [_freeze_value(item) for item in value]
    return value


def _validate_str_mapping(value: Any, name: str) -> dict[str, Any]:
    """Validate that ``value`` is a mapping and return a normalized dict."""
    if not isinstance(value, Mapping):
        raise ValueError(f"Pack contract field {name!r} must be a mapping.")  # noqa: TRY004
    return {str(k): _freeze_value(v) for k, v in value.items()}


def _validate_capabilities(value: Any) -> tuple[str, ...]:
    """Validate and normalize capabilities into a sorted unique tuple."""
    if value is None:
        return ()
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ValueError("Pack contract field 'capabilities' must be a sequence of strings.")  # noqa: TRY004
    normalized: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("Each capability must be a non-empty string.")
        normalized.add(item.strip())
    return tuple(sorted(normalized))


@dataclass(frozen=True)
class PackContractSnapshot:
    """Immutable snapshot of a pack's public contract."""

    pack_id: str
    version: str
    inputs: Mapping[str, Any]
    outputs: Mapping[str, Any]
    capabilities: tuple[str, ...]
    metadata: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> PackContractSnapshot:
        """Construct and validate a ``PackContractSnapshot`` from a mapping."""
        if not isinstance(data, Mapping):
            raise ValueError("Pack contract root must be a mapping.")  # noqa: TRY004
        raw_version = data.get("version")
        if not isinstance(raw_version, str) or not raw_version.strip():
            raise ValueError("Pack contract field 'version' must be a non-empty string.")
        raw_pack_id = data.get("pack_id", "")
        if not isinstance(raw_pack_id, str):
            raise ValueError("Pack contract field 'pack_id' must be a string.")  # noqa: TRY004
        inputs = _validate_str_mapping(data.get("inputs", {}), "inputs")
        outputs = _validate_str_mapping(data.get("outputs", {}), "outputs")
        capabilities = _validate_capabilities(data.get("capabilities", ()))
        metadata = _validate_str_mapping(data.get("metadata", {}), "metadata")
        return cls(
            pack_id=raw_pack_id.strip(),
            version=raw_version.strip(),
            inputs=MappingProxyType(inputs),
            outputs=MappingProxyType(outputs),
            capabilities=capabilities,
            metadata=MappingProxyType(metadata),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot to a canonical JSON-compatible dict."""
        return {
            "pack_id": self.pack_id,
            "version": self.version,
            "inputs": _freeze_value(self.inputs),
            "outputs": _freeze_value(self.outputs),
            "capabilities": list(self.capabilities),
            "metadata": _freeze_value(self.metadata),
        }

    def digest_sha384(self) -> str:
        """Return deterministic SHA-384 digest of this snapshot."""
        return _sha384_hex(self.to_dict())


@dataclass(frozen=True)
class SemanticChange:
    """Single detected contract change between baseline and target packs."""

    category: str
    field: str
    change_type: str
    breaking: bool
    reason: str
    old_value: Any = None
    new_value: Any = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize change record to a JSON-compatible dict."""
        return {
            "category": self.category,
            "field": self.field,
            "change_type": self.change_type,
            "breaking": self.breaking,
            "reason": self.reason,
            "old_value": _freeze_value(self.old_value),
            "new_value": _freeze_value(self.new_value),
        }


@dataclass(frozen=True)
class SemanticDiffReport:
    """Structured result of semantic breaking-change detection."""

    ok: bool
    breaking: bool
    semver_valid: bool
    old_version: str
    new_version: str
    bump_kind: str
    changes: tuple[SemanticChange, ...]
    breaking_reasons: tuple[str, ...]
    non_breaking_changes: tuple[str, ...]
    added_capabilities: tuple[str, ...]
    removed_capabilities: tuple[str, ...]
    sha384_digest: str
    computed_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize diff report to a JSON-compatible dict."""
        return {
            "ok": self.ok,
            "breaking": self.breaking,
            "semver_valid": self.semver_valid,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "bump_kind": self.bump_kind,
            "changes": [c.to_dict() for c in self.changes],
            "breaking_reasons": list(self.breaking_reasons),
            "non_breaking_changes": list(self.non_breaking_changes),
            "added_capabilities": list(self.added_capabilities),
            "removed_capabilities": list(self.removed_capabilities),
            "sha384_digest": self.sha384_digest,
            "computed_at_utc": self.computed_at_utc,
        }


def _compute_report_digest(
    *,
    old_version: str,
    new_version: str,
    bump_kind: str,
    breaking: bool,
    semver_valid: bool,
    changes: tuple[SemanticChange, ...],
    added_capabilities: tuple[str, ...],
    removed_capabilities: tuple[str, ...],
) -> str:
    """Compute canonical SHA-384 digest independent of timestamp and key order."""
    payload = {
        "old_version": old_version,
        "new_version": new_version,
        "bump_kind": bump_kind,
        "breaking": breaking,
        "semver_valid": semver_valid,
        "changes": [c.to_dict() for c in changes],
        "added_capabilities": list(added_capabilities),
        "removed_capabilities": list(removed_capabilities),
    }
    return _sha384_hex(payload)


def _fail_closed_report(
    *,
    old_version: str,
    new_version: str,
    bump_kind: str,
    reasons: Sequence[str],
    computed_at_utc: str,
) -> SemanticDiffReport:
    """Build a fail-closed report for load, schema, or SemVer errors."""
    changes = tuple(
        SemanticChange(
            category="validation",
            field="contract",
            change_type="invalid",
            breaking=True,
            reason=reason,
        )
        for reason in reasons
    )
    breaking_reasons = tuple(reasons)
    digest = _compute_report_digest(
        old_version=old_version,
        new_version=new_version,
        bump_kind=bump_kind,
        breaking=True,
        semver_valid=False,
        changes=changes,
        added_capabilities=(),
        removed_capabilities=(),
    )
    return SemanticDiffReport(
        ok=False,
        breaking=True,
        semver_valid=False,
        old_version=old_version,
        new_version=new_version,
        bump_kind=bump_kind,
        changes=changes,
        breaking_reasons=breaking_reasons,
        non_breaking_changes=(),
        added_capabilities=(),
        removed_capabilities=(),
        sha384_digest=digest,
        computed_at_utc=computed_at_utc,
    )


def _load_snapshot(
    source: PackContractSnapshot | Mapping[str, Any] | Path | str,
    label: str,
) -> tuple[PackContractSnapshot | None, str | None]:
    """Load and validate a ``PackContractSnapshot`` from object, mapping, or JSON path."""
    if isinstance(source, PackContractSnapshot):
        return source, None
    if isinstance(source, Mapping):
        try:
            return PackContractSnapshot.from_mapping(source), None
        except ValueError as exc:
            return None, f"{label} contract invalid: {exc}"
    if not isinstance(source, (Path, str)):
        return None, f"{label} contract has unsupported type: {type(source).__name__}."
    path = Path(source)
    if not path.is_file():
        return None, f"{label} contract file not found: {source}."
    try:
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"{label} contract is not valid JSON: {exc}."
    if not isinstance(parsed, Mapping):
        return None, f"{label} contract JSON root must be an object."
    try:
        return PackContractSnapshot.from_mapping(parsed), None
    except ValueError as exc:
        return None, f"{label} contract invalid: {exc}"


def _parse_semver(version: str) -> tuple[int, int, int, tuple[str, ...]] | None:
    """Parse strict SemVer into ``(major, minor, patch, prerelease_parts)``."""
    match = _SEMVER_RE.match(version.strip())
    if not match:
        return None
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre_raw = match.group(4)
    pre_parts = tuple(pre_raw.split(".")) if pre_raw else ()
    return major, minor, patch, pre_parts


def _compare_prerelease(old_pre: tuple[str, ...], new_pre: tuple[str, ...]) -> int:
    """Compare SemVer prerelease tuples per SemVer 2.0.0 section 11."""
    if old_pre == new_pre:
        return 0
    if not old_pre and new_pre:
        return -1
    if old_pre and not new_pre:
        return 1
    for old_id, new_id in zip(old_pre, new_pre, strict=False):
        if old_id == new_id:
            continue
        old_num = old_id.isdigit()
        new_num = new_id.isdigit()
        if old_num and new_num:
            return 1 if int(new_id) > int(old_id) else -1
        if old_num != new_num:
            return -1 if old_num else 1
        return 1 if new_id > old_id else -1
    return 1 if len(new_pre) > len(old_pre) else -1


def _classify_bump(old_version: str, new_version: str) -> str:
    """Classify the SemVer bump kind from ``old_version`` to ``new_version``."""
    old_parsed = _parse_semver(old_version)
    new_parsed = _parse_semver(new_version)
    if old_parsed is None or new_parsed is None:
        return "invalid"
    o_maj, o_min, o_pat, o_pre = old_parsed
    n_maj, n_min, n_pat, n_pre = new_parsed
    if (n_maj, n_min, n_pat) < (o_maj, o_min, o_pat):
        return "downgrade"
    if n_maj > o_maj:
        return "major"
    if n_min > o_min:
        return "minor"
    if n_pat > o_pat:
        return "patch"
    pre_cmp = _compare_prerelease(o_pre, n_pre)
    if pre_cmp < 0:
        return "downgrade"
    if pre_cmp > 0:
        return "prerelease"
    return "none"


def _normalize_type_token(token: str) -> str:
    """Normalize a single type token using canonical JSON Schema names."""
    cleaned = token.strip().lower()
    return _TYPE_ALIASES.get(cleaned, cleaned)


def _parse_type_set(spec: Any) -> frozenset[str]:
    """Extract a normalized union type set from a field specification."""
    if isinstance(spec, str):
        parts = [_normalize_type_token(p) for p in spec.split("|") if p.strip()]
        return frozenset(parts) if parts else frozenset({"any"})
    if isinstance(spec, Mapping):
        raw_type = spec.get("type", "any")
        if isinstance(raw_type, (list, tuple)):
            parts = [_normalize_type_token(str(p)) for p in raw_type if str(p).strip()]
            return frozenset(parts) if parts else frozenset({"any"})
        if isinstance(raw_type, str):
            return _parse_type_set(raw_type)
    return frozenset({"any"})


def _is_type_widening(old_types: frozenset[str], new_types: frozenset[str]) -> bool:
    """Return True if every value accepted by ``old_types`` is accepted by ``new_types``."""
    if old_types == new_types:
        return True
    if "any" in new_types:
        return True
    if "any" in old_types:
        return False
    for old_t in old_types:
        if old_t in new_types:
            continue
        if old_t == "integer" and "number" in new_types:
            continue
        return False
    return True


def _is_required(spec: Any) -> bool:
    """Return True if a schema field specification marks the field as required."""
    if isinstance(spec, Mapping):
        return bool(spec.get("required", False))
    return False


def _extract_enum(spec: Any) -> tuple[Any, ...] | None:
    """Return canonical enum values tuple if defined, else None."""
    if isinstance(spec, Mapping) and "enum" in spec:
        raw_enum = spec["enum"]
        if isinstance(raw_enum, (list, tuple)):
            return tuple(_freeze_value(item) for item in raw_enum)
    return None


def _enum_keys(values: Sequence[Any]) -> frozenset[str]:
    """Return canonical JSON keys for enum membership comparison."""
    return frozenset(_canonical_json(item) for item in values)


def _format_type_set(types: frozenset[str]) -> str:
    """Format a type set deterministically for reporting."""
    return "|".join(sorted(types))


def _diff_input_field(
    name: str,
    old_spec: Any,
    new_spec: Any,
) -> list[SemanticChange]:
    """Compare a single input field across baseline and target contracts."""
    changes: list[SemanticChange] = []
    old_req = _is_required(old_spec)
    new_req = _is_required(new_spec)
    if not old_req and new_req:
        changes.append(
            SemanticChange(
                category="input",
                field=name,
                change_type="became_required",
                breaking=True,
                reason=f"Input '{name}' changed from optional to required.",
                old_value=False,
                new_value=True,
            )
        )
    elif old_req and not new_req:
        changes.append(
            SemanticChange(
                category="input",
                field=name,
                change_type="became_optional",
                breaking=False,
                reason=f"Input '{name}' changed from required to optional.",
                old_value=True,
                new_value=False,
            )
        )

    old_types = _parse_type_set(old_spec)
    new_types = _parse_type_set(new_spec)
    if old_types != new_types:
        old_label = _format_type_set(old_types)
        new_label = _format_type_set(new_types)
        widens = _is_type_widening(old_types, new_types)
        changes.append(
            SemanticChange(
                category="input",
                field=name,
                change_type="type_widened" if widens else "type_narrowed",
                breaking=not widens,
                reason=(
                    f"Input '{name}' type widened from '{old_label}' to '{new_label}'."
                    if widens
                    else f"Input '{name}' type narrowed or changed from '{old_label}' to '{new_label}'."
                ),
                old_value=old_label,
                new_value=new_label,
            )
        )

    old_enum = _extract_enum(old_spec)
    new_enum = _extract_enum(new_spec)
    if old_enum != new_enum:
        if old_enum is None and new_enum is not None:
            changes.append(
                SemanticChange(
                    category="input",
                    field=name,
                    change_type="enum_introduced",
                    breaking=True,
                    reason=f"Input '{name}' introduced enum constraint.",
                    old_value=None,
                    new_value=list(new_enum),
                )
            )
        elif old_enum is not None and new_enum is None:
            changes.append(
                SemanticChange(
                    category="input",
                    field=name,
                    change_type="enum_removed",
                    breaking=False,
                    reason=f"Input '{name}' removed enum constraint.",
                    old_value=list(old_enum),
                    new_value=None,
                )
            )
        elif old_enum is not None and new_enum is not None:
            tightened = not _enum_keys(old_enum).issubset(_enum_keys(new_enum))
            changes.append(
                SemanticChange(
                    category="input",
                    field=name,
                    change_type="enum_tightened" if tightened else "enum_expanded",
                    breaking=tightened,
                    reason=(
                        f"Input '{name}' enum tightened by removing allowed values."
                        if tightened
                        else f"Input '{name}' enum expanded with additional values."
                    ),
                    old_value=list(old_enum),
                    new_value=list(new_enum),
                )
            )
    return changes


def _diff_inputs(
    old_inputs: Mapping[str, Any],
    new_inputs: Mapping[str, Any],
) -> list[SemanticChange]:
    """Diff all input schema fields."""
    changes: list[SemanticChange] = []
    for name in sorted(new_inputs.keys() - old_inputs.keys()):
        req = _is_required(new_inputs[name])
        changes.append(
            SemanticChange(
                category="input",
                field=name,
                change_type="added_required" if req else "added_optional",
                breaking=req,
                reason=(
                    f"Required input '{name}' added."
                    if req
                    else f"Optional input '{name}' added."
                ),
                old_value=None,
                new_value=new_inputs[name],
            )
        )
    for name in sorted(old_inputs.keys() - new_inputs.keys()):
        changes.append(
            SemanticChange(
                category="input",
                field=name,
                change_type="removed",
                breaking=True,
                reason=f"Input '{name}' removed.",
                old_value=old_inputs[name],
                new_value=None,
            )
        )
    for name in sorted(old_inputs.keys() & new_inputs.keys()):
        changes.extend(_diff_input_field(name, old_inputs[name], new_inputs[name]))
    return changes


def _diff_output_field(
    name: str,
    old_spec: Any,
    new_spec: Any,
) -> list[SemanticChange]:
    """Compare a single output field across baseline and target contracts."""
    changes: list[SemanticChange] = []
    old_req = _is_required(old_spec)
    new_req = _is_required(new_spec)
    if old_req and not new_req:
        changes.append(
            SemanticChange(
                category="output",
                field=name,
                change_type="became_optional",
                breaking=True,
                reason=f"Output '{name}' changed from required to optional.",
                old_value=True,
                new_value=False,
            )
        )
    elif not old_req and new_req:
        changes.append(
            SemanticChange(
                category="output",
                field=name,
                change_type="became_required",
                breaking=False,
                reason=f"Output '{name}' changed from optional to required.",
                old_value=False,
                new_value=True,
            )
        )

    old_types = _parse_type_set(old_spec)
    new_types = _parse_type_set(new_spec)
    if old_types != new_types:
        old_label = _format_type_set(old_types)
        new_label = _format_type_set(new_types)
        narrows_compatibly = _is_type_widening(new_types, old_types)
        changes.append(
            SemanticChange(
                category="output",
                field=name,
                change_type="type_narrowed" if narrows_compatibly else "type_incompatible",
                breaking=not narrows_compatibly,
                reason=(
                    f"Output '{name}' type narrowed compatibly from '{old_label}' to '{new_label}'."
                    if narrows_compatibly
                    else f"Output '{name}' type widened or changed incompatibly from '{old_label}' to '{new_label}'."
                ),
                old_value=old_label,
                new_value=new_label,
            )
        )
    return changes


def _diff_outputs(
    old_outputs: Mapping[str, Any],
    new_outputs: Mapping[str, Any],
) -> list[SemanticChange]:
    """Diff all output schema fields."""
    changes: list[SemanticChange] = []
    for name in sorted(old_outputs.keys() - new_outputs.keys()):
        changes.append(
            SemanticChange(
                category="output",
                field=name,
                change_type="removed",
                breaking=True,
                reason=f"Output '{name}' removed.",
                old_value=old_outputs[name],
                new_value=None,
            )
        )
    for name in sorted(new_outputs.keys() - old_outputs.keys()):
        changes.append(
            SemanticChange(
                category="output",
                field=name,
                change_type="added",
                breaking=False,
                reason=f"Output '{name}' added.",
                old_value=None,
                new_value=new_outputs[name],
            )
        )
    for name in sorted(old_outputs.keys() & new_outputs.keys()):
        changes.extend(_diff_output_field(name, old_outputs[name], new_outputs[name]))
    return changes


def _diff_capabilities(
    old_caps: tuple[str, ...],
    new_caps: tuple[str, ...],
) -> tuple[list[SemanticChange], tuple[str, ...], tuple[str, ...]]:
    """Diff requested capabilities and flag newly escalated capabilities."""
    old_set = set(old_caps)
    new_set = set(new_caps)
    added = tuple(sorted(new_set - old_set))
    removed = tuple(sorted(old_set - new_set))
    changes: list[SemanticChange] = []
    for cap in added:
        changes.append(
            SemanticChange(
                category="capability",
                field=cap,
                change_type="capability_escalation",
                breaking=True,
                reason=f"Capability escalation: newly requested capability '{cap}'.",
                old_value=None,
                new_value=cap,
            )
        )
    for cap in removed:
        changes.append(
            SemanticChange(
                category="capability",
                field=cap,
                change_type="capability_removed",
                breaking=False,
                reason=f"Capability '{cap}' removed.",
                old_value=cap,
                new_value=None,
            )
        )
    return changes, added, removed


def detect_semantic_breaking_changes(
    baseline: PackContractSnapshot | Mapping[str, Any] | Path | str,
    target: PackContractSnapshot | Mapping[str, Any] | Path | str,
    *,
    computed_at_utc: str | None = None,
) -> SemanticDiffReport:
    """Detect semantic breaking changes and verify SemVer bump compliance."""
    timestamp = (
        computed_at_utc
        if computed_at_utc is not None
        else datetime.now(UTC).isoformat()
    )
    old_snap, old_err = _load_snapshot(baseline, "Baseline")
    new_snap, new_err = _load_snapshot(target, "Target")
    load_errors = [err for err in (old_err, new_err) if err is not None]
    if load_errors or old_snap is None or new_snap is None:
        return _fail_closed_report(
            old_version=old_snap.version if old_snap else "",
            new_version=new_snap.version if new_snap else "",
            bump_kind="invalid",
            reasons=load_errors,
            computed_at_utc=timestamp,
        )

    bump_kind = _classify_bump(old_snap.version, new_snap.version)
    if bump_kind in {"invalid", "downgrade"}:
        reason = (
            f"Invalid SemVer version transition from '{old_snap.version}' to '{new_snap.version}'."
            if bump_kind == "invalid"
            else f"Version downgrade detected from '{old_snap.version}' to '{new_snap.version}'."
        )
        return _fail_closed_report(
            old_version=old_snap.version,
            new_version=new_snap.version,
            bump_kind=bump_kind,
            reasons=(reason,),
            computed_at_utc=timestamp,
        )

    input_changes = _diff_inputs(old_snap.inputs, new_snap.inputs)
    output_changes = _diff_outputs(old_snap.outputs, new_snap.outputs)
    cap_changes, added_caps, removed_caps = _diff_capabilities(
        old_snap.capabilities,
        new_snap.capabilities,
    )
    all_changes = tuple(input_changes + output_changes + cap_changes)
    breaking_reasons = tuple(c.reason for c in all_changes if c.breaking)
    non_breaking_changes = tuple(c.reason for c in all_changes if not c.breaking)
    breaking = bool(breaking_reasons)
    semver_valid = (bump_kind == "major") if breaking else True
    ok = semver_valid
    digest = _compute_report_digest(
        old_version=old_snap.version,
        new_version=new_snap.version,
        bump_kind=bump_kind,
        breaking=breaking,
        semver_valid=semver_valid,
        changes=all_changes,
        added_capabilities=added_caps,
        removed_capabilities=removed_caps,
    )
    return SemanticDiffReport(
        ok=ok,
        breaking=breaking,
        semver_valid=semver_valid,
        old_version=old_snap.version,
        new_version=new_snap.version,
        bump_kind=bump_kind,
        changes=all_changes,
        breaking_reasons=breaking_reasons,
        non_breaking_changes=non_breaking_changes,
        added_capabilities=added_caps,
        removed_capabilities=removed_caps,
        sha384_digest=digest,
        computed_at_utc=timestamp,
    )


__all__ = [
    "PackContractSnapshot",
    "SemanticChange",
    "SemanticDiffReport",
    "detect_semantic_breaking_changes",
]
