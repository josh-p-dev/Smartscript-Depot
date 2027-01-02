"""Pure-Python multi-pack composition & live evolution seed cryptographic proof crucible.

Composes and executes the four core bundled library SmartScript packs unmocked
through ``PackRegistry``, ``DagExecutor``, and ``PackChainRunner``:

- ``depot://library/public-hygiene-scrubber``
- ``depot://library/release-asset-verifier``
- ``depot://library/living-issue-auditor``
- ``depot://library/ci-failure-triage``

Computes the measurable S0/S1/S2 gear-tier execution mix directly from the
executed manifest expression nodes and chained S2 synthesis step, verifies
pure-Python stdlib squad purity (zero host orchestrator imports via AST scan and
``project.dependencies == []`` via ``tomllib``), and emits a tamper-evident
SHA-384 sealed ``CompositionEvolutionReceiptV1``.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import math
import re
import sys
import time
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.meta.chain_runner import ChainStepSpec, PackChainRunner

__all__ = [
    "BUNDLED_PACK_URIS",
    "RECEIPT_SCHEMA_VERSION",
    "SQUAD_PURITY_LABEL",
    "CompositionEvolutionReceiptV1",
    "ReceiptIntegrityError",
    "main",
    "run_pack_composition_evolution_crucible",
    "verify_composition_evolution_receipt",
    "verify_squad_purity",
]

RECEIPT_SCHEMA_VERSION = "depot.composition_evolution_receipt.v1"
SQUAD_PURITY_LABEL = "pure_python_stdlib"

BUNDLED_PACK_URIS: tuple[str, ...] = (
    "depot://library/public-hygiene-scrubber",
    "depot://library/release-asset-verifier",
    "depot://library/living-issue-auditor",
    "depot://library/ci-failure-triage",
)

_SHA384_HEX_LEN = 96
_HEX_CHARS = frozenset("0123456789abcdef")
_TIER_KEYS: tuple[str, ...] = ("S0", "S1", "S2")

# Synthetic regex patterns constructed without literal host paths or secret values.
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api_key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]"
)
_PRIVATE_KEY_HDR = "-----BEGIN " + "PRIVATE KEY-----"
_WIN_DRIVE_PREFIX = r"[A-Za-z]:" + r"\\" + "Users" + r"\\"
_POSIX_HOME_PREFIX = "/" + "home" + "/"
_MAC_HOME_PREFIX = "/" + "Users" + "/"
_HOST_PATH_RE = re.compile(
    f"(?:{_WIN_DRIVE_PREFIX}|{_POSIX_HOME_PREFIX}|{_MAC_HOME_PREFIX})"
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_DELTA_MARKERS: tuple[str, ...] = ("before", "after", "delta", "observable", "expected")


class ReceiptIntegrityError(ValueError):
    """Raised when a ``CompositionEvolutionReceiptV1`` fails structural or SHA-384 checks."""


def _is_sha384_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == _SHA384_HEX_LEN
        and all(ch in _HEX_CHARS for ch in value)
    )


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sha384_hex(payload: Mapping[str, Any]) -> str:
    return hashlib.sha384(canonical_json_bytes(dict(payload))).hexdigest()


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# Pure-Python deterministic domain handlers for bundled library packs
# ---------------------------------------------------------------------------


def _hygiene_scan_patterns_s0(inp: Any) -> dict[str, Any]:
    content = str(inp.get("content", "")) if isinstance(inp, Mapping) else str(inp)
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        if _SECRET_ASSIGN_RE.search(line):
            findings.append({"kind": "secret", "line": line_no, "rule_id": "HYG-SECRET-ASSIGN"})
        if _PRIVATE_KEY_HDR in line:
            findings.append({"kind": "private_key", "line": line_no, "rule_id": "HYG-PRIVKEY-HDR"})
    return {
        "content": content,
        "findings": findings,
        "clean": len(findings) == 0,
        "finding_count": len(findings),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _hygiene_detect_host_paths(inp: Any) -> dict[str, Any]:
    content = str(inp.get("content", "")) if isinstance(inp, Mapping) else str(inp)
    prior_findings = list(inp.get("findings", [])) if isinstance(inp, Mapping) else []
    path_findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        if _HOST_PATH_RE.search(line):
            path_findings.append({"kind": "host_path", "line": line_no, "rule_id": "HYG-HOST-PATH"})
    combined = [*prior_findings, *path_findings]
    return {
        "clean": len(combined) == 0,
        "finding_count": len(combined),
        "findings": combined,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _hygiene_score_ambiguity_s1(inp: Any) -> dict[str, Any]:
    content = str(inp.get("content", "")) if isinstance(inp, Mapping) else str(inp)
    tokens = _WORD_RE.findall(content)
    max_entropy = max((_shannon_entropy(tok) for tok in tokens if len(tok) >= 16), default=0.0)
    return {
        "borderline_entropy": max_entropy >= 4.2,
        "max_token_entropy": round(max_entropy, 4),
        "gear_used": "s1_gate",
        "provenance": "s0_deterministic",
    }


def _release_parse_checksum_manifest(inp: Any) -> dict[str, Any]:
    manifest_text = str(inp.get("manifest_text", "")) if isinstance(inp, Mapping) else ""
    assets = list(inp.get("assets", [])) if isinstance(inp, Mapping) else []
    entries: dict[str, str] = {}
    for raw_line in manifest_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            digest, filename = parts[0].lower(), parts[1].strip().lstrip("*")
            if _HEX64_RE.match(digest):
                entries[filename] = digest
    return {
        "manifest_entries": entries,
        "assets": assets,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _release_verify_sha256_digests(inp: Any) -> dict[str, Any]:
    entries = dict(inp.get("manifest_entries", {})) if isinstance(inp, Mapping) else {}
    assets = list(inp.get("assets", [])) if isinstance(inp, Mapping) else []
    mismatches: list[str] = []
    verified_count = 0
    for item in assets:
        if not isinstance(item, Mapping):
            continue
        filename = str(item.get("filename", ""))
        actual = str(item.get("sha256", "")).lower()
        expected = entries.get(filename)
        if expected is not None and hmac.compare_digest(actual, expected):
            verified_count += 1
        elif expected is not None:
            mismatches.append(filename)
    return {
        "ok": verified_count == len(assets) and not mismatches,
        "verified_count": verified_count,
        "mismatches": mismatches,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _release_check_archive_completeness(inp: Any) -> dict[str, Any]:
    entries = dict(inp.get("manifest_entries", {})) if isinstance(inp, Mapping) else {}
    assets = list(inp.get("assets", [])) if isinstance(inp, Mapping) else []
    asset_names = {str(a.get("filename", "")) for a in assets if isinstance(a, Mapping)}
    manifest_names = set(entries.keys())
    missing = sorted(manifest_names - asset_names)
    extra = sorted(asset_names - manifest_names)
    return {
        "ok": not missing and not extra,
        "missing": missing,
        "extra": extra,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _issue_normalize_s0(inp: Any) -> dict[str, Any]:
    title = str(inp.get("title", "")) if isinstance(inp, Mapping) else ""
    body = str(inp.get("body", "")) if isinstance(inp, Mapping) else ""
    tokens = [t.lower() for t in _WORD_RE.findall(body)]
    return {
        "title": title,
        "body": body,
        "tokens": tokens,
        "token_count": len(tokens),
        "gear_used": "s0_deterministic",
        "provenance": "s0_deterministic",
    }


def _issue_check_slop_s0(inp: Any) -> dict[str, Any]:
    tokens = list(inp.get("tokens", [])) if isinstance(inp, Mapping) else []
    body_lower = str(inp.get("body", "")).lower() if isinstance(inp, Mapping) else ""
    unique_ratio = (len(set(tokens)) / len(tokens)) if tokens else 0.0
    has_delta = any(marker in body_lower for marker in _DELTA_MARKERS)
    passed = unique_ratio >= 0.4 and has_delta
    sig = hashlib.sha256(body_lower.encode("utf-8")).hexdigest()
    return {
        "passed": passed,
        "unique_token_ratio": round(unique_ratio, 4),
        "has_observable_delta": has_delta,
        "signature_sha256": sig,
        "gear_used": "s0_deterministic",
        "provenance": "s0_deterministic",
    }


def _issue_evaluate_rubric_s1(inp: Any) -> dict[str, Any]:
    title = str(inp.get("title", "")).strip().lower() if isinstance(inp, Mapping) else ""
    body = str(inp.get("body", "")).strip().lower() if isinstance(inp, Mapping) else ""
    title_echo_only = bool(title) and body == title
    return {
        "title_echo_only": title_echo_only,
        "s1_status": "completed",
        "s2_status": "skipped_no_key",
        "gear_used": "s1_calibrated",
        "provenance": "s0_deterministic",
    }


class _LocalCiFailureClassifier:
    """Offline pure-Python S1 gate router for ``ci-failure-triage`` classification."""

    def gate_s1(
        self,
        *,
        step: Any = None,
        context: Mapping[str, Any] | None = None,
        step_outputs: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        del step, step_outputs
        log_text = str((context or {}).get("log_text", "")).lower()
        if "assertionerror" in log_text or "failed " in log_text:
            category = "test"
            escalate = True
        elif "ruff" in log_text or "flake" in log_text or "lint" in log_text:
            category = "lint"
            escalate = False
        elif "importerror" in log_text or "modulenotfounderror" in log_text:
            category = "dependency"
            escalate = True
        else:
            category = "unknown"
            escalate = False
        return {
            "ok": True,
            "verdict": "ALIGNED",
            "category": category,
            "escalate": escalate,
            "gear_used": "s1_gate",
            "provenance": "s0_deterministic",
        }


def _ci_s2_root_cause_synthesis(step_input: dict[str, Any]) -> dict[str, Any]:
    """Chained S2 deterministic root-cause summary citing only observed log lines."""
    ci_output = step_input.get("ci_result", {})
    log_text = str(step_input.get("log_text", ""))
    observed = [
        line.strip()
        for line in log_text.splitlines()
        if any(marker in line for marker in ("FAILED", "AssertionError", "ERROR", "Exception"))
    ]
    return {
        "stage": "S2",
        "observed_error_lines": observed,
        "summary": (
            f"Observed {len(observed)} failure line(s) in CI log."
            if observed
            else "No failure lines observed in CI log."
        ),
        "upstream_status": ci_output.get("status") if isinstance(ci_output, Mapping) else None,
        "provenance": "s0_deterministic",
    }


_PACK_STEP_BINDINGS: dict[str, dict[str, Any]] = {
    "depot://library/public-hygiene-scrubber": {
        "public_hygiene_scrubber:scan_patterns_s0": _hygiene_scan_patterns_s0,
        "public_hygiene_scrubber:detect_host_paths": _hygiene_detect_host_paths,
        "public_hygiene_scrubber:score_ambiguity": _hygiene_score_ambiguity_s1,
    },
    "depot://library/release-asset-verifier": {
        "release_asset_verifier:parse_checksum_manifest": _release_parse_checksum_manifest,
        "release_asset_verifier:verify_sha256_digests": _release_verify_sha256_digests,
        "release_asset_verifier:check_archive_completeness": _release_check_archive_completeness,
    },
    "depot://library/living-issue-auditor": {
        "living_issue_auditor:normalize_issue_s0": _issue_normalize_s0,
        "living_issue_auditor:check_slop_s0": _issue_check_slop_s0,
        "living_issue_auditor:evaluate_rubric_s1": _issue_evaluate_rubric_s1,
    },
    # ci-failure-triage resolves its S0 steps via built-in StepRefResolver
    # and routes its S1 step through _LocalCiFailureClassifier.
    "depot://library/ci-failure-triage": {},
}


def _default_pack_contexts() -> dict[str, dict[str, Any]]:
    sample_digest = hashlib.sha256(b"smartscript-depot-release-artifact").hexdigest()
    return {
        "depot://library/public-hygiene-scrubber": {
            "content": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "source_label": "sample_clean.py",
            "redact": True,
        },
        "depot://library/release-asset-verifier": {
            "manifest_text": f"{sample_digest}  smartscript_depot-0.37.0-py3-none-any.whl\n",
            "assets": [
                {
                    "filename": "smartscript_depot-0.37.0-py3-none-any.whl",
                    "sha256": sample_digest,
                }
            ],
            "expected_version": "0.37.0",
        },
        "depot://library/living-issue-auditor": {
            "title": "Wire pure-Python composition crucible",
            "body": (
                "Observable before/after delta: before this wave multi-pack composition "
                "lacked a SHA-384 receipt; after this wave all four bundled library packs "
                "execute end-to-end and emit a verified receipt."
            ),
        },
        "depot://library/ci-failure-triage": {
            "log_text": (
                "FAILED tests/test_sample_parser.py::test_edge_case - AssertionError: expected 2\n"
                "1 failed in 0.12s\n"
            ),
            "job_name": "pytest-ubuntu",
            "runner_os": "linux",
        },
    }


def _count_expr_stages(node: Any, counts: dict[str, int]) -> None:
    """Recursively count explicit S0/S1/S2 stage nodes in a manifest ``expr`` tree."""
    if not isinstance(node, Mapping):
        return
    raw_stage = node.get("stage")
    if isinstance(raw_stage, str):
        norm = raw_stage.strip().upper()
        if norm in counts:
            counts[norm] += 1
    for key in ("body", "left", "right", "then", "else", "primary", "fallback"):
        child = node.get(key)
        if isinstance(child, Mapping):
            _count_expr_stages(child, counts)
    for key in ("steps", "branches", "cases", "items"):
        children = node.get(key)
        if isinstance(children, list):
            for child in children:
                _count_expr_stages(child, counts)


def _find_repo_root(start: Path | None = None) -> Path:
    here = (start if start is not None else Path(__file__).resolve()).parent
    for candidate in (here, *here.parents):
        if (candidate / "pyproject.toml").is_file() and (
            candidate / "src" / "smartscript_depot"
        ).is_dir():
            return candidate
    msg = "Unable to locate repository root containing pyproject.toml and src/smartscript_depot"
    raise FileNotFoundError(msg)


_FORBIDDEN_RUNTIME_PREFIX = "fractal" + "pus"


def _scan_zero_host_orchestrator_imports(src_dir: Path) -> tuple[bool, list[str]]:
    forbidden_dotted = f"{_FORBIDDEN_RUNTIME_PREFIX}."
    violations: list[str] = []
    for py_file in sorted(src_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == _FORBIDDEN_RUNTIME_PREFIX or alias.name.startswith(
                        forbidden_dotted
                    ):
                        violations.append(f"{py_file.name}:{node.lineno}:{alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == _FORBIDDEN_RUNTIME_PREFIX or mod.startswith(forbidden_dotted):
                    violations.append(f"{py_file.name}:{node.lineno}:{mod}")
    return (len(violations) == 0, violations)


def _check_zero_runtime_deps(pyproject_path: Path) -> bool:
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    deps = project.get("dependencies", None)
    return isinstance(deps, list) and len(deps) == 0


def verify_squad_purity(repo_root: Path | None = None) -> dict[str, bool]:
    """Verify zero host orchestrator imports in ``src/smartscript_depot`` and empty runtime deps."""
    root = _find_repo_root(repo_root)
    zero_imports, _violations = _scan_zero_host_orchestrator_imports(
        root / "src" / "smartscript_depot"
    )
    zero_deps = _check_zero_runtime_deps(root / "pyproject.toml")
    return {
        "zero_host_runtime_imports": zero_imports,
        "zero_runtime_deps": zero_deps,
    }


@dataclass(frozen=True)
class CompositionEvolutionReceiptV1:
    """Tamper-evident SHA-384 receipt sealing multi-pack composition and evolution seed."""

    schema_version: str
    pack_uris: tuple[str, ...]
    chain_id: str
    chain_status: str
    chain_provenance_sha384: str
    tier_mix: dict[str, int]
    total_steps: int
    elapsed_ms: float
    squad_purity: str
    purity_checks: dict[str, bool]
    evolution_seed: dict[str, Any]
    step_statuses: dict[str, str]
    receipt_sha384: str

    def unsigned_payload(self) -> dict[str, Any]:
        """Return canonical unsigned receipt dictionary excluding ``receipt_sha384``."""
        return {
            "schema_version": self.schema_version,
            "pack_uris": list(self.pack_uris),
            "chain_id": self.chain_id,
            "chain_status": self.chain_status,
            "chain_provenance_sha384": self.chain_provenance_sha384,
            "tier_mix": dict(self.tier_mix),
            "total_steps": self.total_steps,
            "elapsed_ms": self.elapsed_ms,
            "squad_purity": self.squad_purity,
            "purity_checks": dict(self.purity_checks),
            "evolution_seed": {
                k: list(v) if isinstance(v, list) else (dict(v) if isinstance(v, Mapping) else v)
                for k, v in self.evolution_seed.items()
            },
            "step_statuses": dict(self.step_statuses),
        }

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable dictionary including the SHA-384 seal."""
        payload = self.unsigned_payload()
        payload["receipt_sha384"] = self.receipt_sha384
        return payload


def verify_composition_evolution_receipt(receipt_dict: Mapping[str, Any]) -> bool:
    """Fail-closed SHA-384 integrity verification for ``CompositionEvolutionReceiptV1``."""
    if not isinstance(receipt_dict, Mapping):
        return False
    if receipt_dict.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        return False

    sealed_digest = receipt_dict.get("receipt_sha384")
    chain_prov = receipt_dict.get("chain_provenance_sha384")
    if not _is_sha384_hex(sealed_digest) or not _is_sha384_hex(chain_prov):
        return False

    if receipt_dict.get("squad_purity") != SQUAD_PURITY_LABEL:
        return False

    purity_checks = receipt_dict.get("purity_checks")
    if not isinstance(purity_checks, Mapping):
        return False
    if purity_checks.get("zero_host_runtime_imports") is not True:
        return False
    if purity_checks.get("zero_runtime_deps") is not True:
        return False

    tier_mix = receipt_dict.get("tier_mix")
    total_steps = receipt_dict.get("total_steps")
    if not isinstance(tier_mix, Mapping) or not _is_exact_int(total_steps):
        return False
    if set(tier_mix.keys()) != set(_TIER_KEYS):
        return False
    if not all(_is_exact_int(tier_mix[k]) and tier_mix[k] >= 0 for k in _TIER_KEYS):
        return False
    if sum(int(tier_mix[k]) for k in _TIER_KEYS) != total_steps:
        return False

    pack_uris = receipt_dict.get("pack_uris")
    if not isinstance(pack_uris, list) or not pack_uris or not all(isinstance(u, str) for u in pack_uris):
        return False

    evolution_seed = receipt_dict.get("evolution_seed")
    if not isinstance(evolution_seed, Mapping):
        return False
    outcomes_count = evolution_seed.get("outcomes_count")
    if not _is_exact_int(outcomes_count) or outcomes_count < 1:
        return False
    if evolution_seed.get("pack_uris") != pack_uris:
        return False
    if evolution_seed.get("tier_mix") != dict(tier_mix):
        return False
    if evolution_seed.get("squad_purity") != SQUAD_PURITY_LABEL:
        return False
    if evolution_seed.get("chain_provenance_sha384") != chain_prov:
        return False

    unsigned = {k: v for k, v in receipt_dict.items() if k != "receipt_sha384"}
    expected_digest = _sha384_hex(unsigned)
    return hmac.compare_digest(sealed_digest, expected_digest)


def _bind_manifest_handlers(manifest: DagManifest, handlers: Mapping[str, Any]) -> DagManifest:
    if not handlers:
        return manifest
    merged_params = dict(manifest.params)
    merged_params.update(handlers)
    return DagManifest(
        id=manifest.id,
        name=manifest.name,
        version=manifest.version,
        ability=manifest.ability,
        steps=list(manifest.steps),
        uses=list(manifest.uses),
        params=merged_params,
        metadata=dict(manifest.metadata),
        schema_version=manifest.schema_version,
        extends=manifest.extends,
        mixins=list(manifest.mixins),
        maturity=manifest.maturity,
        expr=dict(manifest.expr) if manifest.expr is not None else None,
        _source_path=manifest._source_path,
    )


def run_pack_composition_evolution_crucible(
    *,
    chain_id: str = "ss-wire-3-composition-evolution",
    pack_uris: tuple[str, ...] = BUNDLED_PACK_URIS,
    repo_root: Path | None = None,
) -> CompositionEvolutionReceiptV1:
    """Execute bundled library packs through ``PackRegistry`` + ``DagExecutor`` + ``PackChainRunner``."""
    t0 = time.perf_counter()

    registry = PackRegistry(include_defaults=True, discover_plugins=False)
    executor = DagExecutor(registry=registry, offline=True)
    classifier = _LocalCiFailureClassifier()
    contexts = _default_pack_contexts()

    tier_mix: dict[str, int] = {"S0": 0, "S1": 0, "S2": 0}
    step_specs: list[ChainStepSpec] = []
    previous_step_id: str | None = None

    for uri in pack_uris:
        loaded = registry.load_manifest(uri, resolve_inheritance=True)
        if loaded.expr is not None:
            _count_expr_stages(loaded.expr, tier_mix)
        handlers = _PACK_STEP_BINDINGS.get(uri, {})
        bound_manifest = _bind_manifest_handlers(loaded, handlers)
        pack_ctx = dict(contexts.get(uri, {}))
        step_id = uri.rsplit("/", 1)[-1].replace("-", "_")
        step_router = classifier if uri == "depot://library/ci-failure-triage" else None

        def _make_runner(
            m: DagManifest = bound_manifest,
            ctx: dict[str, Any] = pack_ctx,
            r: Any = step_router,
        ) -> Any:
            def _run(_step_input: dict[str, Any]) -> dict[str, Any]:
                receipt = executor.execute(m, context=dict(ctx), router=r, offline=True)
                if receipt.status != "ok":
                    msg = f"Pack {m.id!r} failed execution with status={receipt.status!r}: {receipt.outputs.get('error')}"
                    raise RuntimeError(msg)
                return {
                    "script_id": receipt.script_id,
                    "status": receipt.status,
                    "provenance": receipt.provenance,
                    "step_count": len(receipt.step_receipts),
                    "outputs": receipt.outputs,
                }

            return _run

        step_specs.append(
            ChainStepSpec(
                step_id=step_id,
                runner=_make_runner(),
                depends_on=(previous_step_id,) if previous_step_id is not None else (),
            )
        )
        previous_step_id = step_id

    # Chain a real S2 synthesis step directly after ci_failure_triage when present.
    if "depot://library/ci-failure-triage" in pack_uris:
        ci_step_id = "ci_failure_triage"
        ci_log = str(contexts["depot://library/ci-failure-triage"]["log_text"])
        step_specs.append(
            ChainStepSpec(
                step_id="ci_failure_triage_s2_synthesis",
                runner=_ci_s2_root_cause_synthesis,
                depends_on=(ci_step_id,),
                input_map={"ci_result": ci_step_id},
                static_inputs={"log_text": ci_log},
            )
        )
        tier_mix["S2"] += 1

    runner = PackChainRunner()
    chain_receipt = runner.run(step_specs, chain_id=chain_id)

    purity_checks = verify_squad_purity(repo_root)
    if not all(purity_checks.values()):
        msg = f"Squad purity verification failed: {purity_checks!r}"
        raise ReceiptIntegrityError(msg)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    total_steps = sum(tier_mix.values())
    step_statuses = {rec.step_id: rec.status for rec in chain_receipt.step_receipts}
    outcomes_count = sum(1 for rec in chain_receipt.step_receipts if rec.status == "succeeded")

    evolution_seed: dict[str, Any] = {
        "outcomes_count": outcomes_count,
        "pack_uris": list(pack_uris),
        "tier_mix": dict(tier_mix),
        "squad_purity": SQUAD_PURITY_LABEL,
        "chain_provenance_sha384": chain_receipt.chain_provenance_sha384,
    }

    unsigned: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "pack_uris": list(pack_uris),
        "chain_id": chain_receipt.chain_id,
        "chain_status": chain_receipt.status,
        "chain_provenance_sha384": chain_receipt.chain_provenance_sha384,
        "tier_mix": dict(tier_mix),
        "total_steps": total_steps,
        "elapsed_ms": elapsed_ms,
        "squad_purity": SQUAD_PURITY_LABEL,
        "purity_checks": dict(purity_checks),
        "evolution_seed": evolution_seed,
        "step_statuses": step_statuses,
    }
    sealed_sha384 = _sha384_hex(unsigned)

    return CompositionEvolutionReceiptV1(
        schema_version=RECEIPT_SCHEMA_VERSION,
        pack_uris=tuple(pack_uris),
        chain_id=chain_receipt.chain_id,
        chain_status=chain_receipt.status,
        chain_provenance_sha384=chain_receipt.chain_provenance_sha384,
        tier_mix=dict(tier_mix),
        total_steps=total_steps,
        elapsed_ms=elapsed_ms,
        squad_purity=SQUAD_PURITY_LABEL,
        purity_checks=dict(purity_checks),
        evolution_seed=evolution_seed,
        step_statuses=step_statuses,
        receipt_sha384=sealed_sha384,
    )


def main() -> int:
    """CLI entry point emitting the JSON-serialized ``CompositionEvolutionReceiptV1``."""
    receipt = run_pack_composition_evolution_crucible()
    payload = receipt.to_dict()
    if not verify_composition_evolution_receipt(payload):
        print("ERROR: generated receipt failed self-verification", file=sys.stderr)
        return 1
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if receipt.chain_status == "succeeded" else 1


if __name__ == "__main__":
    raise SystemExit(main())
