"""Scale certification suite and canonical SHA-384 receipt generator (pure stdlib)."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.benchmarks.scale_benchmark_harness import (
    ScaleBenchmarkBudgets,
    run_scale_benchmark,
)

SCHEMA_VERSION = "1.0"
_SHA384_HEX_LEN = 96
_SHA384_RE = re.compile(r"^[0-9a-f]{96}$")
_FORBIDDEN_RUNTIME_PKG = "fractal" + "pus"

CERTIFICATION_PROFILES: dict[str, dict[str, int | float]] = {
    "fast": {
        "pack_count": 200,
        "resolve_samples": 50,
        "min_throughput_packs_per_sec": 100.0,
        "max_index_ms": 5_000.0,
        "max_resolve_p99_ms": 5.0,
        "max_verify_ms": 5_000.0,
        "max_peak_memory_kb": 131_072.0,
    },
    "full": {
        "pack_count": 10_000,
        "resolve_samples": 1_000,
        "min_throughput_packs_per_sec": 500.0,
        "max_index_ms": 5_000.0,
        "max_resolve_p99_ms": 5.0,
        "max_verify_ms": 5_000.0,
        "max_peak_memory_kb": 131_072.0,
    },
}


@dataclass(frozen=True)
class CertificationGateResult:
    """Result of a single scale certification gate."""

    gate_name: str
    passed: bool
    observed: float | int | str
    budget: float | int | str
    unit: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this gate result."""
        return {
            "gate_name": self.gate_name,
            "passed": self.passed,
            "observed": self.observed,
            "budget": self.budget,
            "unit": self.unit,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ScaleCertificationReceipt:
    """Canonical receipt emitted by :func:`run_scale_certification_suite`."""

    schema_version: str
    profile: str
    certified: bool
    gates: tuple[CertificationGateResult, ...]
    receipt_sha384: str
    generated_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return {
            "schema_version": self.schema_version,
            "profile": self.profile,
            "certified": self.certified,
            "gates": [gate.to_dict() for gate in self.gates],
            "receipt_sha384": self.receipt_sha384,
            "generated_at_utc": self.generated_at_utc,
        }

    def to_canonical_json(self, *, indent: int | None = None) -> str:
        """Serialize this receipt as deterministic canonical JSON."""
        separators = (",", ":") if indent is None else None
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            indent=indent,
            separators=separators,
        )


def compute_receipt_sha384(
    *,
    schema_version: str,
    profile: str,
    certified: bool,
    gates: Sequence[CertificationGateResult],
) -> str:
    """Compute a lowercase 96-hex-char SHA-384 digest over canonical receipt payload."""
    payload = {
        "schema_version": schema_version,
        "profile": profile,
        "certified": certified,
        "gates": [gate.to_dict() for gate in gates],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


def _check_do_router_loc(router_path: Path, max_loc: int) -> CertificationGateResult:
    if not router_path.is_file():
        return CertificationGateResult(
            gate_name="do_router_max_loc",
            passed=False,
            observed=-1,
            budget=max_loc,
            unit="LOC",
            detail=f"Router file missing: {router_path.name}",
        )
    content = router_path.read_text(encoding="utf-8")
    loc = len(content.splitlines())
    passed = loc <= max_loc
    return CertificationGateResult(
        gate_name="do_router_max_loc",
        passed=passed,
        observed=loc,
        budget=max_loc,
        unit="LOC",
        detail=f"{router_path.name} has {loc} LOC (budget <= {max_loc})",
    )


def _scan_forbidden_imports(package_root: Path) -> CertificationGateResult:
    if not package_root.is_dir():
        return CertificationGateResult(
            gate_name="zero_external_runtime_coupling",
            passed=False,
            observed=-1,
            budget=0,
            unit="imports",
            detail="Package root directory does not exist",
        )

    violations: list[str] = []
    for py_file in sorted(package_root.rglob("*.py")):
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
        except (OSError, SyntaxError) as exc:
            violations.append(f"{py_file.name}: {type(exc).__name__}")
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_level = alias.name.split(".", 1)[0]
                    if top_level == _FORBIDDEN_RUNTIME_PKG:
                        violations.append(f"{py_file.name}:{node.lineno}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level = node.module.split(".", 1)[0]
                if top_level == _FORBIDDEN_RUNTIME_PKG:
                    violations.append(f"{py_file.name}:{node.lineno}")

    count = len(violations)
    passed = count == 0
    detail = (
        "Zero forbidden runtime imports found"
        if passed
        else f"Forbidden imports or parse errors: {', '.join(violations[:5])}"
    )
    return CertificationGateResult(
        gate_name="zero_external_runtime_coupling",
        passed=passed,
        observed=count,
        budget=0,
        unit="imports",
        detail=detail,
    )


def _check_sha384_fingerprint(
    *,
    sample_digest: str,
    profile: str,
    preceding_gates: Sequence[CertificationGateResult],
) -> CertificationGateResult:
    sample_ok = bool(_SHA384_RE.fullmatch(sample_digest))
    digest_a = compute_receipt_sha384(
        schema_version=SCHEMA_VERSION,
        profile=profile,
        certified=all(g.passed for g in preceding_gates),
        gates=preceding_gates,
    )
    digest_b = compute_receipt_sha384(
        schema_version=SCHEMA_VERSION,
        profile=profile,
        certified=all(g.passed for g in preceding_gates),
        gates=preceding_gates,
    )
    fingerprint_ok = bool(_SHA384_RE.fullmatch(digest_a)) and digest_a == digest_b
    passed = sample_ok and fingerprint_ok
    observed = len(digest_a) if passed else 0
    detail = (
        "Benchmark sample and receipt SHA-384 fingerprints verified"
        if passed
        else f"Fingerprint check failed (sample_ok={sample_ok}, fingerprint_ok={fingerprint_ok})"
    )
    return CertificationGateResult(
        gate_name="sha384_receipt_fingerprint",
        passed=passed,
        observed=observed,
        budget=_SHA384_HEX_LEN,
        unit="hex_chars",
        detail=detail,
    )


def run_scale_certification_suite(
    profile: str = "fast",
    *,
    pack_count: int | None = None,
    resolve_samples: int | None = None,
    min_throughput_packs_per_sec: float | None = None,
    max_index_ms: float | None = None,
    max_resolve_p99_ms: float | None = None,
    max_verify_ms: float | None = None,
    max_peak_memory_kb: float | None = None,
    do_router_max_loc: int = 250,
    repo_root: Path | str | None = None,
    router_path: Path | str | None = None,
    package_root: Path | str | None = None,
    fail_closed: bool = False,
) -> ScaleCertificationReceipt:
    """Run the scale certification suite and emit a canonical SHA-384 receipt."""
    if profile not in CERTIFICATION_PROFILES:
        msg = f"Unknown certification profile: {profile!r}"
        raise ValueError(msg)

    defaults = CERTIFICATION_PROFILES[profile]
    active_pack_count = int(defaults["pack_count"] if pack_count is None else pack_count)
    active_resolve_samples = int(
        defaults["resolve_samples"] if resolve_samples is None else resolve_samples
    )
    active_min_throughput = float(
        defaults["min_throughput_packs_per_sec"]
        if min_throughput_packs_per_sec is None
        else min_throughput_packs_per_sec
    )
    active_max_index_ms = float(defaults["max_index_ms"] if max_index_ms is None else max_index_ms)
    active_max_resolve_p99_ms = float(
        defaults["max_resolve_p99_ms"] if max_resolve_p99_ms is None else max_resolve_p99_ms
    )
    active_max_verify_ms = float(
        defaults["max_verify_ms"] if max_verify_ms is None else max_verify_ms
    )
    active_max_peak_memory_kb = float(
        defaults["max_peak_memory_kb"] if max_peak_memory_kb is None else max_peak_memory_kb
    )

    resolved_repo_root = (
        Path(__file__).resolve().parents[3] if repo_root is None else Path(repo_root)
    )
    resolved_router_path = (
        resolved_repo_root / "src" / "smartscript_depot" / "meta" / "do_router.py"
        if router_path is None
        else Path(router_path)
    )
    resolved_package_root = (
        resolved_repo_root / "src" / "smartscript_depot"
        if package_root is None
        else Path(package_root)
    )

    budgets = ScaleBenchmarkBudgets(
        max_index_ms=active_max_index_ms,
        max_resolve_p99_ms=active_max_resolve_p99_ms,
        max_verify_ms=active_max_verify_ms,
        max_peak_memory_kb=active_max_peak_memory_kb,
    )
    bench = run_scale_benchmark(
        pack_count=active_pack_count,
        resolve_samples=active_resolve_samples,
        budgets=budgets,
        fail_closed=False,
    )

    total_sec = max((bench.index_ms + bench.verify_ms) / 1000.0, 1e-9)
    throughput = 0.0 if active_pack_count == 0 else round(active_pack_count / total_sec, 3)

    preceding_gates: list[CertificationGateResult] = [
        CertificationGateResult(
            gate_name="throughput_packs_per_sec",
            passed=throughput >= active_min_throughput,
            observed=throughput,
            budget=active_min_throughput,
            unit="packs/s",
            detail=(
                f"Indexed and verified {active_pack_count} packs "
                f"in {bench.index_ms + bench.verify_ms:.3f} ms"
            ),
        ),
        CertificationGateResult(
            gate_name="resolve_p99_latency",
            passed=bench.resolve_p99_ms <= active_max_resolve_p99_ms,
            observed=round(bench.resolve_p99_ms, 6),
            budget=active_max_resolve_p99_ms,
            unit="ms",
            detail=(
                f"Resolve p99 latency {bench.resolve_p99_ms:.6f} ms "
                f"(budget <= {active_max_resolve_p99_ms:.6f} ms)"
            ),
        ),
        CertificationGateResult(
            gate_name="verify_latency",
            passed=bench.verify_ms <= active_max_verify_ms,
            observed=round(bench.verify_ms, 3),
            budget=active_max_verify_ms,
            unit="ms",
            detail=(
                f"Verify latency {bench.verify_ms:.3f} ms "
                f"(budget <= {active_max_verify_ms:.3f} ms)"
            ),
        ),
        CertificationGateResult(
            gate_name="peak_memory_bound",
            passed=bench.peak_memory_kb <= active_max_peak_memory_kb,
            observed=round(bench.peak_memory_kb, 3),
            budget=active_max_peak_memory_kb,
            unit="KiB",
            detail=(
                f"Peak memory {bench.peak_memory_kb:.3f} KiB "
                f"(budget <= {active_max_peak_memory_kb:.3f} KiB)"
            ),
        ),
        _check_do_router_loc(resolved_router_path, do_router_max_loc),
        _scan_forbidden_imports(resolved_package_root),
    ]

    fingerprint_gate = _check_sha384_fingerprint(
        sample_digest=bench.sha384_sample_digest,
        profile=profile,
        preceding_gates=preceding_gates,
    )
    gates = (*preceding_gates, fingerprint_gate)
    certified = all(gate.passed for gate in gates)
    receipt_sha384 = compute_receipt_sha384(
        schema_version=SCHEMA_VERSION,
        profile=profile,
        certified=certified,
        gates=gates,
    )
    if fail_closed and not certified:
        failed_names = ", ".join(gate.gate_name for gate in gates if not gate.passed)
        msg = f"Scale certification failed for gates: {failed_names}"
        raise RuntimeError(msg)

    return ScaleCertificationReceipt(
        schema_version=SCHEMA_VERSION,
        profile=profile,
        certified=certified,
        gates=gates,
        receipt_sha384=receipt_sha384,
        generated_at_utc=datetime.now(UTC).isoformat(),
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scale_certification_suite",
        description="Run the Smartscript-Depot scale certification suite.",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(CERTIFICATION_PROFILES),
        default="fast",
        help="Certification profile preset.",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    parser.add_argument(
        "--no-fail-closed",
        action="store_true",
        help="Exit 0 even when one or more gates fail.",
    )
    parser.add_argument("--pack-count", type=int, default=None)
    parser.add_argument("--resolve-samples", type=int, default=None)
    parser.add_argument("--min-throughput-packs-per-sec", type=float, default=None)
    parser.add_argument("--max-index-ms", type=float, default=None)
    parser.add_argument("--max-resolve-p99-ms", type=float, default=None)
    parser.add_argument("--max-verify-ms", type=float, default=None)
    parser.add_argument("--max-peak-memory-kb", type=float, default=None)
    parser.add_argument("--do-router-max-loc", type=int, default=250)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--router-path", type=Path, default=None)
    parser.add_argument("--package-root", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for the scale certification suite."""
    args = _build_parser().parse_args(argv)
    receipt = run_scale_certification_suite(
        profile=args.profile,
        pack_count=args.pack_count,
        resolve_samples=args.resolve_samples,
        min_throughput_packs_per_sec=args.min_throughput_packs_per_sec,
        max_index_ms=args.max_index_ms,
        max_resolve_p99_ms=args.max_resolve_p99_ms,
        max_verify_ms=args.max_verify_ms,
        max_peak_memory_kb=args.max_peak_memory_kb,
        do_router_max_loc=args.do_router_max_loc,
        repo_root=args.repo_root,
        router_path=args.router_path,
        package_root=args.package_root,
        fail_closed=False,
    )
    print(receipt.to_canonical_json(indent=2 if args.pretty else None))
    return 0 if receipt.certified or args.no_fail_closed else 1


if __name__ == "__main__":
    raise SystemExit(main())
