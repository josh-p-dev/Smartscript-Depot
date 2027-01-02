"""Standalone pure-stdlib latency profiler CLI for SmartScript packs.

Measures real ``time.perf_counter()`` millisecond latency breakdowns across:
  1. Cold load (fresh registry construction + airlock + JSON/DAG parse + inheritance)
  2. Warm load (repeated loads after configurable unrecorded warmup iterations)
  3. PQC verification & SHA-384 digest (FIPS 205 SLH-DSA envelope evaluation)
  4. Dry-run / plan preparation (``build_dry_run_plan`` construction)

Emits either a plain-English latency table or deterministic JSON
(``schema_version: "depot.bench.v1"``). Never executes pack steps, subprocesses,
or network calls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.plan_cli import (
    TRUST_STATUS_REVOKED,
    evaluate_pack_trust,
)
from smartscript_depot.bridge.trust_cli import (
    DEFAULT_REGISTRY_ID,
    TrustStoreError,
    load_revocation_state,
    load_trust_store,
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
    PackRegistry,
    PackTrustError,
    validate_entry_point_path,
)
from smartscript_depot.explain import build_dry_run_plan
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    TransparencyLogError,
)

BENCH_SCHEMA_VERSION = "depot.bench.v1"
DEFAULT_ITERATIONS = 5
DEFAULT_WARMUP = 1
_PERCENTILE_P50 = 0.50
_PERCENTILE_P95 = 0.95
_MS_PER_SEC = 1000.0
_ROUND_DIGITS = 4
_MIN_ITERATIONS = 1
_MIN_WARMUP = 0

__all__ = [
    "BENCH_SCHEMA_VERSION",
    "DEFAULT_ITERATIONS",
    "DEFAULT_WARMUP",
    "bench_pack",
    "compute_phase_stats",
    "format_bench_report",
    "main",
]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _parse_registry_root(spec: str) -> tuple[str, Path]:
    """Parse a ``namespace=dir`` CLI flag value."""
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns = namespace.strip().strip("/")
    root_dir = raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def _build_registry(
    *,
    trust_store_dir: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
) -> PackRegistry:
    registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=False,
        trust_store_dir=trust_store_dir,
    )
    for spec in registry_roots or ():
        namespace, root_dir = _parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def _airlock_and_resolve(target: str, registry: PackRegistry) -> Path:
    """Resolve *target* through the entry-point airlock without executing any code."""
    registry._airlock_uri_input(target)
    if not target.startswith("depot://"):
        validate_entry_point_path(target)
    resolved = registry.resolve_uri(target)
    registry._airlock_resolved_path(target, resolved)
    return resolved


def _load_and_validate_manifest(
    target: str,
    registry: PackRegistry,
) -> tuple[Path, DagManifest, list[dict[str, Any]]]:
    """Load, resolve inheritance, and topologically validate a pack manifest."""
    pack_path = _airlock_and_resolve(target, registry)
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
    return pack_path, manifest, ordered_steps


def _load_explicit_revocations(
    revocation_log_path: str | Path | None,
    trust_store_path: str | Path | None,
) -> tuple[set[str], set[str]]:
    """Load revoked key IDs and SHA-384 digests from an explicit ``--revocation-log`` file."""
    if revocation_log_path is None:
        return set(), set()

    log_path = Path(revocation_log_path)
    if not log_path.is_file():
        msg = f"Revocation log file not found: {log_path}"
        raise TrustStoreError(msg)

    reg_id = DEFAULT_REGISTRY_ID
    if trust_store_path is not None and Path(trust_store_path).is_file():
        store = load_trust_store(Path(trust_store_path))
        reg_id = str(store.get("registry_id", DEFAULT_REGISTRY_ID))

    ckpt_path = log_path.parent / "revocation_checkpoint.json"
    entries, _log, _ckpt = load_revocation_state(log_path, ckpt_path, registry_id=reg_id)

    revoked_key_ids: set[str] = set()
    revoked_digests: set[str] = set()
    for entry in entries:
        key_id = str(entry.get("key_id", "")).strip()
        digest = str(entry.get("root_sha384", "")).strip().lower()
        if key_id:
            revoked_key_ids.add(key_id)
        if digest:
            revoked_digests.add(digest)
    return revoked_key_ids, revoked_digests


def _apply_explicit_revocations(
    trust_summary: dict[str, Any],
    *,
    registry: PackRegistry,
    revoked_key_ids: set[str],
    revoked_digests: set[str],
) -> dict[str, Any]:
    """Overlay explicit ``--revocation-log`` matches onto a trust evaluation summary."""
    if not revoked_key_ids and not revoked_digests:
        return trust_summary

    key_id = str(trust_summary.get("key_id") or "").strip()
    if key_id and key_id in revoked_key_ids:
        updated = dict(trust_summary)
        updated["status"] = TRUST_STATUS_REVOKED
        updated["revoked"] = True
        updated["reason"] = f"Signer key_id {key_id!r} is revoked in the specified revocation log."
        return updated

    trusted_keys = getattr(registry, "_trusted_keys", {})
    public_key = trusted_keys.get(key_id) if key_id else None
    if public_key is not None and hashlib.sha384(public_key).hexdigest() in revoked_digests:
        updated = dict(trust_summary)
        updated["status"] = TRUST_STATUS_REVOKED
        updated["revoked"] = True
        updated["reason"] = (
            f"Signer key_id {key_id!r} public key digest is revoked in the specified revocation log."
        )
        return updated

    return trust_summary


def _percentile(sorted_values: Sequence[float], quantile: float) -> float:
    """Compute linear-interpolated percentile over a non-empty sorted sequence."""
    count = len(sorted_values)
    if count == 1:
        return sorted_values[0]
    rank = quantile * (count - 1)
    lower = int(rank)
    upper = min(lower + 1, count - 1)
    weight = rank - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def compute_phase_stats(samples_ms: Sequence[float]) -> dict[str, Any]:
    """Compute deterministic latency summary stats for a non-empty sample series."""
    if not samples_ms:
        msg = "Cannot compute phase stats from an empty sample series."
        raise ValueError(msg)

    rounded_samples = [round(float(val), _ROUND_DIGITS) for val in samples_ms]
    ordered = sorted(float(val) for val in samples_ms)
    mean_val = sum(ordered) / len(ordered)
    return {
        "min_ms": round(ordered[0], _ROUND_DIGITS),
        "p50_ms": round(_percentile(ordered, _PERCENTILE_P50), _ROUND_DIGITS),
        "p95_ms": round(_percentile(ordered, _PERCENTILE_P95), _ROUND_DIGITS),
        "max_ms": round(ordered[-1], _ROUND_DIGITS),
        "mean_ms": round(mean_val, _ROUND_DIGITS),
        "samples": rounded_samples,
    }


def _merge_raw_manifests(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if value is not None:
            merged[key] = value
    return merged


def _resolve_raw_metadata(
    pack_path: Path,
    registry: PackRegistry,
    visited: set[Path] | None = None,
) -> dict[str, Any]:
    seen = visited if visited is not None else set()
    resolved_path = pack_path.resolve()
    if resolved_path in seen:
        return {}
    seen.add(resolved_path)

    raw = json.loads(resolved_path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        msg = f"Expected JSON object in pack manifest: {resolved_path}"
        raise DagValidationError(msg)

    extends = raw.get("extends")
    parents: list[str] = []
    if isinstance(extends, str) and extends.strip():
        parents = [extends.strip()]
    elif isinstance(extends, list):
        parents = [str(item).strip() for item in extends if str(item).strip()]

    merged_parent: dict[str, Any] = {}
    for parent_ref in parents:
        parent_path = _airlock_and_resolve(parent_ref, registry)
        parent_raw = _resolve_raw_metadata(parent_path, registry, seen)
        merged_parent = _merge_raw_manifests(merged_parent, parent_raw)

    return _merge_raw_manifests(merged_parent, raw)


def _measure_ms(fn: Any) -> tuple[float, Any]:
    t0 = time.perf_counter()
    result = fn()
    elapsed_ms = (time.perf_counter() - t0) * _MS_PER_SEC
    return elapsed_ms, result


def _validate_counts(*, iterations: int, warmup: int) -> None:
    if isinstance(iterations, bool) or iterations < _MIN_ITERATIONS:
        msg = f"--iterations must be an integer >= {_MIN_ITERATIONS}; got {iterations!r}"
        raise ValueError(msg)
    if isinstance(warmup, bool) or warmup < _MIN_WARMUP:
        msg = f"--warmup must be an integer >= {_MIN_WARMUP}; got {warmup!r}"
        raise ValueError(msg)


def bench_pack(
    target: str,
    *,
    iterations: int = DEFAULT_ITERATIONS,
    warmup: int = DEFAULT_WARMUP,
    trust_store_path: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
    revocation_log_path: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Profile cold load, warm load, PQC verification, and dry-run plan latency for *target*."""
    _validate_counts(iterations=iterations, warmup=warmup)
    revoked_key_ids, revoked_digests = _load_explicit_revocations(
        revocation_log_path,
        trust_store_path,
    )

    # Phase 1: Cold load (fresh PackRegistry + file read + DAG parse/inheritance/topo sort).
    def _do_cold_load() -> tuple[PackRegistry, Path, DagManifest, list[dict[str, Any]]]:
        reg = _build_registry(
            trust_store_dir=trust_store_dir,
            registry_roots=registry_roots,
        )
        path, manifest, ordered = _load_and_validate_manifest(target, reg)
        return reg, path, manifest, ordered

    cold_elapsed, (warm_registry, pack_path, manifest, ordered_steps) = _measure_ms(_do_cold_load)
    cold_samples = [cold_elapsed]

    # Warmup passes (unrecorded) before measuring warm load / pqc / plan phases.
    for _ in range(warmup):
        _load_and_validate_manifest(target, warm_registry)

    # Phase 2: Warm load (repeated loads against the warm registry).
    warm_samples: list[float] = []
    for _ in range(iterations):
        elapsed, _ = _measure_ms(lambda: _load_and_validate_manifest(target, warm_registry))
        warm_samples.append(elapsed)

    # Phase 3: PQC verification & SHA-384 digest.
    def _do_pqc_verify() -> dict[str, Any]:
        trust = evaluate_pack_trust(
            pack_path,
            registry=warm_registry,
            trust_store_path=trust_store_path,
        )
        return _apply_explicit_revocations(
            trust,
            registry=warm_registry,
            revoked_key_ids=revoked_key_ids,
            revoked_digests=revoked_digests,
        )

    pqc_samples: list[float] = []
    trust_summary: dict[str, Any] = {}
    for _ in range(iterations):
        elapsed, trust_summary = _measure_ms(_do_pqc_verify)
        pqc_samples.append(elapsed)

    # Phase 4: Dry-run plan construction.
    merged_raw = _resolve_raw_metadata(pack_path, warm_registry)
    plan_manifest = manifest.to_dict()
    for field in ("uri", "description", "input_schema", "output_schema", "abilities", "effect_row", "effects"):
        if field in merged_raw and merged_raw[field] is not None:
            plan_manifest[field] = merged_raw[field]
    if target.startswith("depot://") and not plan_manifest.get("uri"):
        plan_manifest["uri"] = target.split("#", 1)[0]

    def _do_dry_run_plan() -> dict[str, Any]:
        return build_dry_run_plan(
            plan_manifest,
            ordered_steps,
            trust_summary=trust_summary,
            source_path=str(pack_path),
        )

    plan_samples: list[float] = []
    for _ in range(iterations):
        elapsed, _ = _measure_ms(_do_dry_run_plan)
        plan_samples.append(elapsed)

    phases = {
        "cold_load": compute_phase_stats(cold_samples),
        "warm_load": compute_phase_stats(warm_samples),
        "pqc_verify": compute_phase_stats(pqc_samples),
        "dry_run_plan": compute_phase_stats(plan_samples),
    }
    total_mean_ms = round(
        sum(float(stats["mean_ms"]) for stats in phases.values()),
        _ROUND_DIGITS,
    )

    return {
        "schema_version": BENCH_SCHEMA_VERSION,
        "benchmarked_utc": _utc_now_iso(),
        "pack": {
            "target": target,
            "uri": plan_manifest.get("uri") or "",
            "name": manifest.name,
            "version": manifest.version,
            "source_path": str(pack_path),
            "step_count": len(ordered_steps),
            "sha384": str(trust_summary.get("payload_sha384", "")),
        },
        "trust": trust_summary,
        "config": {
            "iterations": iterations,
            "warmup": warmup,
        },
        "phases": phases,
        "total_mean_ms": total_mean_ms,
    }


def format_bench_report(report: Mapping[str, Any]) -> str:
    """Format a structured benchmark receipt as a plain-English latency summary."""
    pack = report["pack"]
    trust = report["trust"]
    config = report["config"]
    phases = report["phases"]
    digest = str(pack.get("sha384", ""))
    short_digest = f"{digest[:16]}..." if len(digest) > 16 else digest

    lines = [
        f"Smartscript-Depot Pack Latency Profile ({report['schema_version']})",
        f"Benchmarked: {report['benchmarked_utc']}",
        f"Pack: {pack['name']} v{pack['version']} ({pack['source_path']})",
        f"SHA-384: {short_digest} | Steps: {pack['step_count']}",
        f"Trust: {trust['status']} (revoked={trust['revoked']}, key_id={trust.get('key_id') or 'none'})",
        f"Config: iterations={config['iterations']}, warmup={config['warmup']}",
        "",
        f"{'Phase':<16} {'min_ms':>10} {'p50_ms':>10} {'p95_ms':>10} {'max_ms':>10} {'mean_ms':>10}",
        "-" * 71,
    ]
    for phase_name in ("cold_load", "warm_load", "pqc_verify", "dry_run_plan"):
        stats = phases[phase_name]
        lines.append(
            f"{phase_name:<16} "
            f"{stats['min_ms']:>10.4f} "
            f"{stats['p50_ms']:>10.4f} "
            f"{stats['p95_ms']:>10.4f} "
            f"{stats['max_ms']:>10.4f} "
            f"{stats['mean_ms']:>10.4f}"
        )
    lines.extend(
        [
            "-" * 71,
            f"Total mean latency (sum of phase means): {report['total_mean_ms']:.4f} ms",
        ]
    )
    return "\n".join(lines)


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    """Allow both ``bench <pack>`` and direct ``<pack>`` invocations."""
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == "bench":
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-bench",
        description="Live SmartScript pack cold/warm/PQC/dry-run latency profiler (pure Python stdlib).",
    )
    parser.add_argument(
        "pack",
        help="Pack URI (depot://<ns>/<name> or depot://<name>) or filesystem manifest path.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help="Number of measured iterations per phase (must be >= 1; default: %(default)s).",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=DEFAULT_WARMUP,
        help="Number of unrecorded warmup loads before timing warm phases (must be >= 0; default: %(default)s).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON latency report.",
    )
    parser.add_argument(
        "--trust-store",
        default=None,
        help="Optional trust_cli JSON trust store file (also loads sibling revocation log).",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Optional directory containing pinned *.pk.json FIPS 205 public keys.",
    )
    parser.add_argument(
        "--revocation-log",
        default=None,
        help="Optional explicit SHA-384 revocation log JSON file.",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Register an additional filesystem root as namespace=dir (repeatable).",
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
    """Entry point for the standalone SmartScript pack latency profiler CLI."""
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(argv))
    as_json = bool(args.json)

    try:
        report = bench_pack(
            args.pack,
            iterations=args.iterations,
            warmup=args.warmup,
            trust_store_path=args.trust_store,
            trust_store_dir=args.trust_store_dir,
            revocation_log_path=args.revocation_log,
            registry_roots=args.registry_root,
        )
    except EntryPointAirlockError as exc:
        return _emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_error("pack_not_found", str(exc), as_json=as_json)
    except (PackTrustError, TrustStoreError, TransparencyLogError, CheckpointIntegrityError) as exc:
        return _emit_error("trust_error", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError) as exc:
        return _emit_error("bench_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(format_bench_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
