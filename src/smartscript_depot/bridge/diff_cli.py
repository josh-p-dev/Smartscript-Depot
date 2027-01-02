"""Standalone live pack diff and upgrade safety preview CLI.

Compares two SmartScript pack versions (``<pack_a>`` -> ``<pack_b>``) without
executing any step, subprocess, or network call. Reports three dimensions:
  1. Capabilities & Permissions Delta (declared/inferred effects and abilities)
  2. Input/Schema & Compat Matrix Delta (schema breaks, steps, Python/deps compat)
  3. FIPS 205 PQC Trust & SHA-384 Digest Delta (downgrades, signer changes, revocations)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.plan_cli import (
    TRUST_STATUS_INVALID_SIGNATURE,
    TRUST_STATUS_REVOKED,
    TRUST_STATUS_UNSIGNED,
    TRUST_STATUS_UNTRUSTED_KEY,
    TRUST_STATUS_VERIFIED,
    _airlock_and_resolve,
    _build_registry,
    _resolve_raw_metadata,
    evaluate_pack_trust,
)
from smartscript_depot.bridge.trust_cli import (
    DEFAULT_REGISTRY_ID,
    TrustStoreError,
    load_revocation_state,
)
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
    resolve_manifest_inheritance,
    topological_sort_steps,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackTrustError,
)
from smartscript_depot.explain import extract_input_requirements, infer_effects
from smartscript_depot.registry.compat_matrix_verifier import (
    PackCompatSpec,
    diff_pack_compat_specs,
)

DIFF_SCHEMA_VERSION = "depot.diff.v1"

VERDICT_SAFE = "safe"
VERDICT_CAUTION = "caution"
VERDICT_BREAKING = "breaking"
VERDICT_BLOCKED = "blocked"

_DEFAULT_TARGET_RUNTIMES: tuple[tuple[int, int], ...] = ((3, 11), (3, 12), (3, 13))

_TRUST_RANK: dict[str, int] = {
    TRUST_STATUS_REVOKED: 0,
    TRUST_STATUS_INVALID_SIGNATURE: 1,
    TRUST_STATUS_UNTRUSTED_KEY: 2,
    TRUST_STATUS_UNSIGNED: 3,
    TRUST_STATUS_VERIFIED: 4,
}

_EFFECT_CATEGORY_MAP: dict[str, str] = {
    "read_only": "read",
    "fs_write": "fs",
    "net": "network",
    "process": "subprocess",
    "secret_access": "secret_access",
}

_ELEVATED_EFFECTS: frozenset[str] = frozenset({"fs_write", "net", "process", "secret_access"})
_SENSITIVE_ABILITY_TOKENS: frozenset[str] = frozenset(
    {"shell", "exec", "subprocess", "net", "http", "write", "secret", "vault", "credential"}
)

__all__ = [
    "DIFF_SCHEMA_VERSION",
    "VERDICT_BLOCKED",
    "VERDICT_BREAKING",
    "VERDICT_CAUTION",
    "VERDICT_SAFE",
    "diff_packs",
    "format_diff_report",
    "main",
]


@dataclass(frozen=True, slots=True)
class _PackSnapshot:
    target: str
    path: Path
    sha384: str
    manifest: dict[str, Any]
    ordered_steps: list[dict[str, Any]]
    trust: dict[str, Any]
    compat: PackCompatSpec
    effects: tuple[str, ...]
    abilities: tuple[str, ...]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _load_explicit_revocations(revocation_log_path: str | Path | None) -> tuple[set[str], set[str]]:
    """Load revoked key IDs and SHA-384 digests from an explicit revocation log file."""
    if revocation_log_path is None:
        return set(), set()

    log_path = Path(revocation_log_path)
    if not log_path.is_file():
        msg = f"Revocation log not found: {log_path}"
        raise FileNotFoundError(msg)

    ckpt_path = log_path.parent / "revocation_checkpoint.json"
    if ckpt_path.is_file():
        entries, _log, _ckpt = load_revocation_state(
            log_path,
            ckpt_path,
            registry_id=DEFAULT_REGISTRY_ID,
        )
        return _extract_revoked_sets(entries)

    try:
        parsed = json.loads(log_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Malformed revocation log {log_path.name}: {exc}"
        raise ValueError(msg) from exc

    if isinstance(parsed, list):
        return _extract_revoked_sets(parsed)
    if isinstance(parsed, Mapping):
        entries_raw = parsed.get("entries")
        revoked_ids: set[str] = set()
        revoked_digests: set[str] = set()
        if isinstance(entries_raw, list):
            ids, digests = _extract_revoked_sets(entries_raw)
            revoked_ids.update(ids)
            revoked_digests.update(digests)
        raw_ids = parsed.get("revoked_key_ids")
        if isinstance(raw_ids, list):
            revoked_ids.update(str(item).strip() for item in raw_ids if str(item).strip())
        raw_digests = parsed.get("revoked_sha384")
        if isinstance(raw_digests, list):
            revoked_digests.update(str(item).strip().lower() for item in raw_digests if str(item).strip())
        return revoked_ids, revoked_digests

    msg = f"Revocation log {log_path.name} must be a JSON object or list."
    raise ValueError(msg)


def _extract_revoked_sets(entries: Sequence[Any]) -> tuple[set[str], set[str]]:
    revoked_key_ids: set[str] = set()
    revoked_digests: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        key_id = str(entry.get("key_id", "")).strip()
        digest = str(entry.get("root_sha384", "")).strip().lower()
        if key_id:
            revoked_key_ids.add(key_id)
        if digest:
            revoked_digests.add(digest)
    return revoked_key_ids, revoked_digests


def _apply_explicit_revocations(
    trust: dict[str, Any],
    revoked_key_ids: set[str],
    revoked_digests: set[str],
    *,
    registry: Any,
) -> dict[str, Any]:
    if not revoked_key_ids and not revoked_digests:
        return trust
    key_id = str(trust.get("key_id") or "").strip()
    if key_id and key_id in revoked_key_ids:
        updated = dict(trust)
        updated["status"] = TRUST_STATUS_REVOKED
        updated["revoked"] = True
        updated["reason"] = f"Signer key_id {key_id!r} is revoked in the revocation log."
        return updated

    if key_id and revoked_digests:
        trusted_keys = getattr(registry, "_trusted_keys", {})
        public_key = trusted_keys.get(key_id)
        if public_key is not None:
            pk_fingerprint = hashlib.sha384(public_key).hexdigest()
            if pk_fingerprint in revoked_digests:
                updated = dict(trust)
                updated["status"] = TRUST_STATUS_REVOKED
                updated["revoked"] = True
                updated["reason"] = (
                    f"Signer key_id {key_id!r} public key digest is revoked in the revocation log."
                )
                return updated
    return trust


def _collect_effects(manifest: Mapping[str, Any], ordered_steps: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    collected: set[str] = set()
    for effect in infer_effects(dict(manifest)):
        collected.add(effect)
    for step in ordered_steps:
        for effect in infer_effects(dict(step)):
            collected.add(effect)
    if len(collected) > 1:
        collected.discard("read_only")
    return tuple(sorted(collected))


def _collect_abilities(manifest: Mapping[str, Any]) -> tuple[str, ...]:
    raw = manifest.get("abilities")
    items: set[str] = set()
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, str) and entry.strip():
                items.add(entry.strip())
    raw_caps = manifest.get("capabilities")
    if isinstance(raw_caps, list):
        for entry in raw_caps:
            if isinstance(entry, str) and entry.strip():
                items.add(entry.strip())
    return tuple(sorted(items))


def _extract_compat_spec(manifest: Mapping[str, Any], fallback_name: str) -> PackCompatSpec:
    raw_id = str(manifest.get("id") or manifest.get("name") or fallback_name).strip()
    if "/" in raw_id:
        org, name = raw_id.split("/", 1)
    else:
        org, name = "default", raw_id
    version = str(manifest.get("version") or "0.0.0").strip()
    requires_python = str(manifest.get("requires_python") or ">=3.11").strip()

    deps: dict[str, str] = {}
    raw_deps = manifest.get("dependencies")
    if isinstance(raw_deps, Mapping):
        for k, v in raw_deps.items():
            if str(k).strip():
                deps[str(k).strip()] = str(v).strip()
    for field in ("extends", "uses"):
        raw_refs = manifest.get(field)
        refs: list[str] = []
        if isinstance(raw_refs, str) and raw_refs.strip():
            refs = [raw_refs.strip()]
        elif isinstance(raw_refs, list):
            refs = [str(item).strip() for item in raw_refs if str(item).strip()]
        for ref in refs:
            if "@" in ref:
                ref_name, ref_ver = ref.split("@", 1)
                deps.setdefault(ref_name.strip(), ref_ver.strip())
            else:
                deps.setdefault(ref, "*")

    return PackCompatSpec(
        org=org.strip() or "default",
        name=name.strip() or fallback_name,
        version=version,
        requires_python=requires_python,
        dependencies=deps,
    )


def _snapshot_pack(
    target: str,
    *,
    registry: Any,
    trust_store_path: str | Path | None,
    revoked_key_ids: set[str],
    revoked_digests: set[str],
) -> _PackSnapshot:
    pack_path = _airlock_and_resolve(target, registry)
    raw_bytes = pack_path.read_bytes()
    sha384 = hashlib.sha384(raw_bytes).hexdigest()

    trust = evaluate_pack_trust(
        pack_path,
        registry=registry,
        trust_store_path=trust_store_path,
    )
    trust = _apply_explicit_revocations(
        trust,
        revoked_key_ids,
        revoked_digests,
        registry=registry,
    )

    manifest = load_manifest_from_file(pack_path)
    registry._airlock_manifest_refs(manifest, pack_root=pack_path.parent)
    if manifest.extends:
        def _load_parent(ref: str) -> DagManifest:
            parent_path = _airlock_and_resolve(ref, registry)
            parent_manifest = load_manifest_from_file(parent_path)
            registry._airlock_manifest_refs(parent_manifest, pack_root=parent_path.parent)
            return parent_manifest

        manifest = resolve_manifest_inheritance(manifest, _load_parent)

    ordered_nodes = topological_sort_steps(manifest.steps)
    ordered_steps = [node.to_dict() for node in ordered_nodes]

    merged_raw = _resolve_raw_metadata(pack_path, registry)
    plan_manifest = manifest.to_dict()
    for field in (
        "uri",
        "description",
        "input_schema",
        "output_schema",
        "abilities",
        "capabilities",
        "effect_row",
        "effects",
        "requires_python",
        "dependencies",
    ):
        if field in merged_raw and merged_raw[field] is not None:
            plan_manifest[field] = merged_raw[field]

    effects = _collect_effects(plan_manifest, ordered_steps)
    abilities = _collect_abilities(plan_manifest)
    compat = _extract_compat_spec(plan_manifest, pack_path.stem)

    return _PackSnapshot(
        target=target,
        path=pack_path,
        sha384=sha384,
        manifest=plan_manifest,
        ordered_steps=ordered_steps,
        trust=trust,
        compat=compat,
        effects=effects,
        abilities=abilities,
    )


def _diff_capabilities(old: _PackSnapshot, new: _PackSnapshot) -> dict[str, Any]:
    old_effects = set(old.effects)
    new_effects = set(new.effects)
    added_effects = sorted(new_effects - old_effects)
    removed_effects = sorted(old_effects - new_effects)

    old_abilities = set(old.abilities)
    new_abilities = set(new.abilities)
    added_abilities = sorted(new_abilities - old_abilities)
    removed_abilities = sorted(old_abilities - new_abilities)

    escalations: list[dict[str, str]] = []
    for effect in added_effects:
        if effect in _ELEVATED_EFFECTS:
            category = _EFFECT_CATEGORY_MAP.get(effect, effect)
            escalations.append(
                {
                    "kind": "effect_escalation",
                    "permission": effect,
                    "category": category,
                    "severity": "high" if effect in {"process", "secret_access"} else "medium",
                    "reason": f"Target pack adds elevated '{effect}' ({category}) permission.",
                }
            )
    for ability in added_abilities:
        low = ability.lower()
        if any(tok in low for tok in _SENSITIVE_ABILITY_TOKENS):
            escalations.append(
                {
                    "kind": "ability_escalation",
                    "permission": ability,
                    "category": "ability",
                    "severity": "medium",
                    "reason": f"Target pack adds sensitive ability '{ability}'.",
                }
            )

    return {
        "old_effects": sorted(old_effects),
        "new_effects": sorted(new_effects),
        "added_effects": added_effects,
        "removed_effects": removed_effects,
        "old_abilities": sorted(old_abilities),
        "new_abilities": sorted(new_abilities),
        "added_abilities": added_abilities,
        "removed_abilities": removed_abilities,
        "escalations": escalations,
        "has_escalation": bool(escalations),
    }


def _index_inputs(manifest: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    reqs = extract_input_requirements(dict(manifest))
    indexed: dict[str, dict[str, Any]] = {}
    for bucket in ("required", "optional"):
        items = reqs.get(bucket, ())
        if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
            continue
        for entry in items:
            if not isinstance(entry, Mapping):
                continue
            name = str(entry.get("name") or "").strip()
            if name:
                record = dict(entry)
                record["required"] = bucket == "required" or bool(entry.get("required"))
                indexed[name] = record
    return indexed


def _diff_inputs(
    old_manifest: Mapping[str, Any],
    new_manifest: Mapping[str, Any],
    breaking_changes: list[dict[str, str]],
) -> dict[str, Any]:
    old_inputs = _index_inputs(old_manifest)
    new_inputs = _index_inputs(new_manifest)

    added_required: list[str] = []
    added_optional: list[str] = []
    removed_inputs: list[str] = []
    changed_inputs: list[dict[str, Any]] = []

    for name in sorted(set(old_inputs) | set(new_inputs)):
        in_old = name in old_inputs
        in_new = name in new_inputs
        if in_new and not in_old:
            if new_inputs[name].get("required"):
                added_required.append(name)
                breaking_changes.append(
                    {
                        "kind": "input_required_added",
                        "field": f"input_schema.{name}",
                        "reason": f"Added new required input '{name}'.",
                    }
                )
            else:
                added_optional.append(name)
        elif in_old and not in_new:
            removed_inputs.append(name)
            breaking_changes.append(
                {
                    "kind": "input_removed",
                    "field": f"input_schema.{name}",
                    "reason": f"Removed input '{name}'.",
                }
            )
        else:
            old_req = bool(old_inputs[name].get("required"))
            new_req = bool(new_inputs[name].get("required"))
            old_type = old_inputs[name].get("type")
            new_type = new_inputs[name].get("type")
            old_enum = old_inputs[name].get("enum")
            new_enum = new_inputs[name].get("enum")
            diffs: list[str] = []
            if not old_req and new_req:
                diffs.append("became_required")
                breaking_changes.append(
                    {
                        "kind": "input_became_required",
                        "field": f"input_schema.{name}",
                        "reason": f"Input '{name}' changed from optional to required.",
                    }
                )
            elif old_req and not new_req:
                diffs.append("became_optional")
            if old_type != new_type:
                diffs.append("type_changed")
                breaking_changes.append(
                    {
                        "kind": "input_type_changed",
                        "field": f"input_schema.{name}",
                        "reason": f"Input '{name}' type changed from {old_type!r} to {new_type!r}.",
                    }
                )
            if old_enum != new_enum:
                diffs.append("enum_changed")
                if old_enum is not None and (
                    new_enum is None or not set(old_enum).issubset(set(new_enum))
                ):
                    breaking_changes.append(
                        {
                            "kind": "input_enum_narrowed",
                            "field": f"input_schema.{name}",
                            "reason": f"Input '{name}' allowed enum values changed from {old_enum!r} to {new_enum!r}.",
                        }
                    )
            if diffs:
                changed_inputs.append(
                    {
                        "name": name,
                        "changes": diffs,
                        "old_type": old_type,
                        "new_type": new_type,
                        "old_required": old_req,
                        "new_required": new_req,
                    }
                )

    return {
        "added_required": added_required,
        "added_optional": added_optional,
        "removed": removed_inputs,
        "changed": changed_inputs,
    }


def _diff_steps(
    old_steps: Sequence[Mapping[str, Any]],
    new_steps: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    old_map = {str(s.get("id")): dict(s) for s in old_steps if s.get("id")}
    new_map = {str(s.get("id")): dict(s) for s in new_steps if s.get("id")}

    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    changed: list[dict[str, Any]] = []
    for step_id in sorted(set(old_map) & set(new_map)):
        o_step = old_map[step_id]
        n_step = new_map[step_id]
        diffs: list[str] = []
        for field in ("kind", "ref", "depends_on"):
            if o_step.get(field) != n_step.get(field):
                diffs.append(field)
        if diffs:
            changed.append({"id": step_id, "changed_fields": diffs})

    return {
        "old_count": len(old_map),
        "new_count": len(new_map),
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def _diff_schema_and_compat(
    old: _PackSnapshot,
    new: _PackSnapshot,
    target_runtimes: Sequence[tuple[int, int]],
) -> dict[str, Any]:
    breaking_changes: list[dict[str, str]] = []
    inputs_delta = _diff_inputs(old.manifest, new.manifest, breaking_changes)
    steps_delta = _diff_steps(old.ordered_steps, new.ordered_steps)

    compat_diff = diff_pack_compat_specs(
        old.compat,
        new.compat,
        target_runtimes=target_runtimes,
    )
    for issue in compat_diff.issues:
        if issue.severity == "breaking":
            breaking_changes.append(
                {
                    "kind": issue.kind,
                    "field": issue.field,
                    "reason": issue.detail,
                }
            )

    return {
        "inputs": inputs_delta,
        "steps": steps_delta,
        "compat": compat_diff.to_dict(),
        "breaking_changes": breaking_changes,
        "has_breaking": bool(breaking_changes),
    }


def _diff_trust_and_digest(old: _PackSnapshot, new: _PackSnapshot) -> dict[str, Any]:
    old_status = str(old.trust.get("status") or TRUST_STATUS_UNSIGNED)
    new_status = str(new.trust.get("status") or TRUST_STATUS_UNSIGNED)
    old_key = old.trust.get("key_id")
    new_key = new.trust.get("key_id")

    old_rank = _TRUST_RANK.get(old_status, 0)
    new_rank = _TRUST_RANK.get(new_status, 0)
    downgraded = new_rank < old_rank
    signer_key_changed = bool(old_key and new_key and old_key != new_key)
    blocked = new_status in {TRUST_STATUS_REVOKED, TRUST_STATUS_INVALID_SIGNATURE}

    issues: list[str] = []
    if new_status == TRUST_STATUS_REVOKED:
        issues.append(f"Target pack signer key {new_key!r} is REVOKED.")
    elif new_status == TRUST_STATUS_INVALID_SIGNATURE:
        issues.append(f"Target pack has INVALID FIPS 205 signature ({new.trust.get('reason')}).")
    if downgraded:
        issues.append(f"Trust state downgraded from '{old_status}' to '{new_status}'.")
    if signer_key_changed:
        issues.append(f"Signer key changed from '{old_key}' to '{new_key}'.")

    return {
        "digest_algorithm": "sha384",
        "old_sha384": old.sha384,
        "new_sha384": new.sha384,
        "digest_changed": old.sha384 != new.sha384,
        "old_status": old_status,
        "new_status": new_status,
        "old_algorithm": old.trust.get("algorithm"),
        "new_algorithm": new.trust.get("algorithm"),
        "old_key_id": old_key,
        "new_key_id": new_key,
        "old_revoked": bool(old.trust.get("revoked")),
        "new_revoked": bool(new.trust.get("revoked")),
        "downgraded": downgraded,
        "signer_key_changed": signer_key_changed,
        "blocked": blocked,
        "issues": issues,
    }


def _compute_verdict(
    capabilities_delta: Mapping[str, Any],
    schema_delta: Mapping[str, Any],
    trust_delta: Mapping[str, Any],
) -> str:
    if trust_delta.get("blocked"):
        return VERDICT_BLOCKED
    if schema_delta.get("has_breaking"):
        return VERDICT_BREAKING
    if (
        capabilities_delta.get("has_escalation")
        or trust_delta.get("downgraded")
        or trust_delta.get("signer_key_changed")
    ):
        return VERDICT_CAUTION
    return VERDICT_SAFE


def diff_packs(
    pack_a: str,
    pack_b: str,
    *,
    trust_store_path: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
    revocation_log_path: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
    target_runtimes: Sequence[tuple[int, int]] = _DEFAULT_TARGET_RUNTIMES,
) -> dict[str, Any]:
    """Compare two SmartScript packs without executing either pack."""
    registry = _build_registry(
        trust_store_dir=trust_store_dir,
        registry_roots=registry_roots,
    )
    revoked_key_ids, revoked_digests = _load_explicit_revocations(revocation_log_path)

    snap_a = _snapshot_pack(
        pack_a,
        registry=registry,
        trust_store_path=trust_store_path,
        revoked_key_ids=revoked_key_ids,
        revoked_digests=revoked_digests,
    )
    snap_b = _snapshot_pack(
        pack_b,
        registry=registry,
        trust_store_path=trust_store_path,
        revoked_key_ids=revoked_key_ids,
        revoked_digests=revoked_digests,
    )

    capabilities_delta = _diff_capabilities(snap_a, snap_b)
    schema_delta = _diff_schema_and_compat(snap_a, snap_b, target_runtimes)
    trust_delta = _diff_trust_and_digest(snap_a, snap_b)
    verdict = _compute_verdict(capabilities_delta, schema_delta, trust_delta)

    return {
        "schema_version": DIFF_SCHEMA_VERSION,
        "generated_at_utc": _utc_now_iso(),
        "verdict": verdict,
        "pack_a": {
            "target": snap_a.target,
            "path": str(snap_a.path),
            "id": snap_a.compat.key,
            "version": snap_a.compat.version,
            "sha384": snap_a.sha384,
        },
        "pack_b": {
            "target": snap_b.target,
            "path": str(snap_b.path),
            "id": snap_b.compat.key,
            "version": snap_b.compat.version,
            "sha384": snap_b.sha384,
        },
        "capabilities_delta": capabilities_delta,
        "schema_delta": schema_delta,
        "trust_delta": trust_delta,
    }


def format_diff_report(report: Mapping[str, Any]) -> str:
    """Render a clear plain-English upgrade safety preview report."""
    pack_a = report["pack_a"]
    pack_b = report["pack_b"]
    verdict = str(report["verdict"]).upper()
    cap = report["capabilities_delta"]
    schema = report["schema_delta"]
    trust = report["trust_delta"]

    lines: list[str] = [
        f"Smartscript-Depot Pack Diff ({report['schema_version']})",
        f"Checked: {report['generated_at_utc']}",
        f"Upgrade: {pack_a['id']}@{pack_a['version']} -> {pack_b['id']}@{pack_b['version']}",
        f"Verdict: [{verdict}]",
        "",
        "1. FIPS 205 PQC Trust & SHA-384 Digest Delta",
        (
            f"   SHA-384 changed: {trust['digest_changed']} "
            f"({trust['old_sha384'][:12]}... -> {trust['new_sha384'][:12]}...)"
        ),
        f"   Trust status: {trust['old_status']} -> {trust['new_status']}",
    ]
    for issue in trust.get("issues", ()):
        lines.append(f"   - [TRUST] {issue}")

    lines.extend(["", "2. Capabilities & Permissions Delta"])
    lines.append(f"   Effects: {cap['old_effects']} -> {cap['new_effects']}")
    if cap["escalations"]:
        for esc in cap["escalations"]:
            lines.append(f"   - [ESCALATION:{esc['severity'].upper()}] {esc['reason']}")
    else:
        lines.append("   - No privilege escalations detected.")

    lines.extend(["", "3. Input/Schema & Compat Matrix Delta"])
    if schema["breaking_changes"]:
        for brk in schema["breaking_changes"]:
            lines.append(f"   - [BREAKING] {brk['field']}: {brk['reason']}")
    else:
        lines.append("   - No breaking schema or compatibility changes detected.")

    steps = schema["steps"]
    if steps["added"] or steps["removed"] or steps["changed"]:
        lines.append(
            f"   Steps: added={steps['added']}, removed={steps['removed']}, "
            f"changed={[c['id'] for c in steps['changed']]}"
        )

    return "\n".join(lines)


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    """Allow both ``diff <pack_a> <pack_b>`` and direct ``<pack_a> <pack_b>`` invocations."""
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == "diff":
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-diff",
        description="Preview upgrade safety between two SmartScript pack versions without executing either pack.",
    )
    parser.add_argument("pack_a", help="Baseline pack URI or manifest path.")
    parser.add_argument("pack_b", help="Target pack URI or manifest path.")
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON report.")
    parser.add_argument(
        "--trust-store",
        default=None,
        help="Optional trust_cli JSON trust store file.",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Optional directory containing pinned *.pk.json FIPS 205 public keys.",
    )
    parser.add_argument(
        "--revocation-log",
        default=None,
        help="Optional SHA-384 revocation log JSON file.",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Register an additional filesystem root as namespace=dir (repeatable).",
    )
    parser.add_argument(
        "--fail-on-escalation",
        action="store_true",
        help="Exit non-zero when target pack introduces a privilege escalation.",
    )
    parser.add_argument(
        "--fail-on-breaking",
        action="store_true",
        help="Exit non-zero when target pack introduces a breaking schema or compatibility change.",
    )
    return parser


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {"ok": False, "error_code": error_code, "error": message}
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone SmartScript pack diff CLI."""
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(argv))
    as_json = bool(args.json)

    try:
        report = diff_packs(
            args.pack_a,
            args.pack_b,
            trust_store_path=args.trust_store,
            trust_store_dir=args.trust_store_dir,
            revocation_log_path=args.revocation_log,
            registry_roots=args.registry_root,
        )
    except EntryPointAirlockError as exc:
        return _emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_error("pack_not_found", str(exc), as_json=as_json)
    except (PackTrustError, TrustStoreError) as exc:
        return _emit_error("trust_error", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError) as exc:
        return _emit_error("diff_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(format_diff_report(report))

    if report["trust_delta"]["blocked"]:
        return 1
    if args.fail_on_escalation and report["capabilities_delta"]["has_escalation"]:
        return 1
    if args.fail_on_breaking and report["schema_delta"]["has_breaking"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
