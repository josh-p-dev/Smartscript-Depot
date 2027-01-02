"""Report data models, JSON/text formatting, and SHA-384 manifest I/O."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import DagValidationError
from smartscript_depot.registry._compat_matrix_cells.semver_rules import _format_runtime


@dataclass(frozen=True)
class PackCompatSpec:
    """Pack compatibility metadata including Python version and cross-org dependencies."""

    org: str
    name: str
    version: str
    requires_python: str = ">=3.11"
    dependencies: Mapping[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Return canonical lowercase 'org/name' identifier."""
        return f"{self.org.strip().lower()}/{self.name.strip().lower()}"


@dataclass(frozen=True)
class CompatibilityIssue:
    """Structured compatibility failure discovered during matrix verification."""

    kind: str
    pack: str
    target: str | None = None
    runtime: tuple[int, int] | None = None
    constraint: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this issue."""
        return {
            "kind": self.kind,
            "pack": self.pack,
            "target": self.target,
            "runtime": f"{self.runtime[0]}.{self.runtime[1]}" if self.runtime is not None else None,
            "constraint": self.constraint,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CompatMatrixReport:
    """Deterministic compatibility verification report across packs and Python runtimes."""

    compatible: bool
    target_runtimes: tuple[tuple[int, int], ...]
    checked_packs: tuple[str, ...]
    compatible_runtimes: tuple[tuple[int, int], ...]
    incompatible_pairs: tuple[tuple[str, str], ...]
    issues: tuple[CompatibilityIssue, ...]
    generated_at: datetime

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this report."""
        return {
            "compatible": self.compatible,
            "target_runtimes": [f"{maj}.{minor}" for maj, minor in self.target_runtimes],
            "checked_packs": list(self.checked_packs),
            "compatible_runtimes": [f"{maj}.{minor}" for maj, minor in self.compatible_runtimes],
            "incompatible_pairs": [[left, right] for left, right in self.incompatible_pairs],
            "issues": [issue.to_dict() for issue in self.issues],
            "generated_at": self.generated_at.isoformat(),
        }


class CompatMatrixError(DagValidationError):
    """Raised when strict compatibility matrix verification fails."""

    def __init__(self, report: CompatMatrixReport) -> None:
        self.report = report
        summary = ", ".join(f"{issue.kind}({issue.pack})" for issue in report.issues[:5])
        msg = f"Compatibility matrix check failed with {len(report.issues)} issue(s): {summary}"
        super().__init__(msg)


@dataclass(frozen=True)
class CompatUpgradeIssue:
    """Structured compatibility issue detected when diffing two pack versions."""

    kind: str
    severity: str
    field: str
    detail: str
    old_value: str | None = None
    new_value: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this upgrade issue."""
        return {
            "kind": self.kind,
            "severity": self.severity,
            "field": self.field,
            "detail": self.detail,
            "old_value": self.old_value,
            "new_value": self.new_value,
        }


@dataclass(frozen=True)
class CompatUpgradeDiff:
    """Deterministic compatibility diff between a baseline and target pack spec."""

    compatible: bool
    breaking: bool
    old_pack: str
    new_pack: str
    old_version: str
    new_version: str
    python_constraint_changed: bool
    old_requires_python: str
    new_requires_python: str
    dropped_runtimes: tuple[tuple[int, int], ...]
    gained_runtimes: tuple[tuple[int, int], ...]
    added_dependencies: dict[str, str]
    removed_dependencies: dict[str, str]
    changed_dependencies: dict[str, dict[str, str]]
    issues: tuple[CompatUpgradeIssue, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this upgrade diff."""
        return {
            "compatible": self.compatible,
            "breaking": self.breaking,
            "old_pack": self.old_pack,
            "new_pack": self.new_pack,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "python_constraint_changed": self.python_constraint_changed,
            "old_requires_python": self.old_requires_python,
            "new_requires_python": self.new_requires_python,
            "dropped_runtimes": [_format_runtime(rt) for rt in self.dropped_runtimes],
            "gained_runtimes": [_format_runtime(rt) for rt in self.gained_runtimes],
            "added_dependencies": dict(sorted(self.added_dependencies.items())),
            "removed_dependencies": dict(sorted(self.removed_dependencies.items())),
            "changed_dependencies": {
                k: dict(v) for k, v in sorted(self.changed_dependencies.items())
            },
            "issues": [issue.to_dict() for issue in self.issues],
        }


def _canonical_json_sha384(payload: Mapping[str, Any]) -> str:
    """Compute canonical compact sorted-key JSON SHA-384 hex digest."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def _load_manifest_specs(
    manifest_path: Path,
    *,
    verify_digest: bool = True,
) -> tuple[list[PackCompatSpec], str]:
    """Read and optionally SHA-384 verify a single compatibility manifest JSON file."""
    raw_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        msg = f"Compatibility manifest must be a JSON object: {manifest_path.name}"
        raise TypeError(msg)

    recorded_digest = raw_data.get("sha384")
    payload_without_digest = {k: v for k, v in raw_data.items() if k != "sha384"}
    computed_digest = _canonical_json_sha384(payload_without_digest)
    if verify_digest:
        if not isinstance(recorded_digest, str) or not recorded_digest:
            msg = f"Missing SHA-384 digest in compatibility manifest: {manifest_path.name}"
            raise ValueError(msg)
        if recorded_digest != computed_digest:
            msg = f"SHA-384 verification failed for compatibility manifest: {manifest_path.name}"
            raise ValueError(msg)

    raw_packs = raw_data.get("packs")
    if not isinstance(raw_packs, list):
        msg = f"Manifest 'packs' must be a list: {manifest_path.name}"
        raise TypeError(msg)

    default_org = str(raw_data.get("org", "")).strip()
    specs: list[PackCompatSpec] = []
    for entry in raw_packs:
        if not isinstance(entry, dict):
            msg = f"Manifest pack entry must be an object: {manifest_path.name}"
            raise TypeError(msg)
        raw_deps = entry.get("dependencies", {})
        if not isinstance(raw_deps, dict):
            msg = f"Manifest pack dependencies must be an object: {manifest_path.name}"
            raise TypeError(msg)
        specs.append(
            PackCompatSpec(
                org=str(entry.get("org", default_org)),
                name=str(entry.get("name", "")),
                version=str(entry.get("version", "")),
                requires_python=str(entry.get("requires_python", ">=3.11")),
                dependencies={str(k): str(v) for k, v in raw_deps.items()},
            )
        )
    return specs, computed_digest


def load_manifest_specs_from_target(
    manifest_target: Path | str,
    *,
    verify_digest: bool = True,
) -> list[PackCompatSpec]:
    """Load compatibility manifest specs from a JSON file or directory of JSON files."""
    target_path = Path(manifest_target)
    if target_path.is_dir():
        manifest_files = sorted(path for path in target_path.glob("*.json") if path.is_file())
        if not manifest_files:
            msg = f"No compatibility manifest JSON files found in directory: {target_path.name}"
            raise ValueError(msg)
    elif target_path.is_file():
        manifest_files = [target_path]
    else:
        msg = f"Compatibility manifest path does not exist: {target_path.name}"
        raise FileNotFoundError(msg)

    specs: list[PackCompatSpec] = []
    for manifest_file in manifest_files:
        file_specs, _ = _load_manifest_specs(manifest_file, verify_digest=verify_digest)
        specs.extend(file_specs)
    return specs


def format_compat_report_json(report: CompatMatrixReport, *, indent: int | None = None) -> str:
    """Serialize a ``CompatMatrixReport`` as deterministic sorted-key JSON."""
    separators = (",", ":") if indent is None else None
    return json.dumps(report.to_dict(), sort_keys=True, indent=indent, separators=separators)


def format_compat_report_text(report: CompatMatrixReport) -> str:
    """Render a deterministic plain-text summary for a ``CompatMatrixReport``."""
    status = "COMPATIBLE" if report.compatible else "INCOMPATIBLE"
    runtimes_str = ", ".join(_format_runtime(rt) for rt in report.compatible_runtimes) or "none"
    lines = [
        f"Compatibility matrix: {status}",
        f"Checked packs: {len(report.checked_packs)}",
        f"Compatible runtimes: {runtimes_str}",
        f"Issues: {len(report.issues)}",
    ]
    for issue in report.issues:
        rt_part = f" [py {_format_runtime(issue.runtime)}]" if issue.runtime is not None else ""
        target_part = f" -> {issue.target}" if issue.target else ""
        lines.append(f"- {issue.kind}: {issue.pack}{target_part}{rt_part} ({issue.detail})")
    return "\n".join(lines)


__all__ = [
    "CompatMatrixError",
    "CompatMatrixReport",
    "CompatUpgradeDiff",
    "CompatUpgradeIssue",
    "CompatibilityIssue",
    "PackCompatSpec",
    "_canonical_json_sha384",
    "_load_manifest_specs",
    "format_compat_report_json",
    "format_compat_report_text",
    "load_manifest_specs_from_target",
]
