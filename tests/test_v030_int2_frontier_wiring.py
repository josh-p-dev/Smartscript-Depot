"""Integration tests for v0.3.0 INT-2 frontier wiring (CertGraph, Ledger, Airlock, Native S0)."""

from __future__ import annotations

import ast
import dataclasses
import sys
from pathlib import Path
from typing import Any

import pytest

import smartscript_depot.native as native_pkg
from smartscript_depot.constitution.kernel import AirlockScrubber, scan_artifact_findings
from smartscript_depot.context.knowledge_graph import scrub_airlock_text
from smartscript_depot.core.algebra import Decode, Encode, Fence, Invoke, Pipe
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.effects import CANONICAL_EFFECTS as CORE_CANONICAL_EFFECTS
from smartscript_depot.evolution.map_elites import VALID_EFFECT_ROWS as MAP_ELITES_EFFECT_ROWS
from smartscript_depot.evolution.map_elites import EffectBudget
from smartscript_depot.frontier.live_crucible import sanitize_crucible_value
from smartscript_depot.ledger.merkle import ExecutionMerkleDAG, sha256_digest
from smartscript_depot.ledger.store import MerkleLedgerStore, is_memoizable, scrub_for_persistence
from smartscript_depot.native import (
    BackendSelectionV1,
    BloodS0Accelerator,
    CompiledS0ArtifactV1,
    NativeCapabilityReportV1,
    PersistentS0Worker,
    PersistentS0WorkerPool,
    WorkerCallReceiptV1,
    WorkerHealthV1,
    compile_s0_node_to_blood,
    eval_s0_python,
    probe_native_capabilities,
    select_s0_backend,
)
from smartscript_depot.optimizer.cost_model import CostModel, EGraphCostModel
from smartscript_depot.optimizer.egraph import VALID_EFFECT_ROWS as EGRAPH_EFFECT_ROWS
from smartscript_depot.optimizer.egraph import EGraph
from smartscript_depot.optimizer.equivalence import CertGraph, optimize_expr
from smartscript_depot.verification import verify_manifest_static
from smartscript_depot.verification.effect_checker import (
    CANONICAL_EFFECTS as VERIFIER_CANONICAL_EFFECTS,
)

REPO_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
PACKAGE_DIR = REPO_SRC_DIR / "smartscript_depot"
_SHA256_HEX_LEN = 64
_HEX_CHARS = frozenset("0123456789abcdef")
_MIN_GRAPH_CLASSES = 2
_EXPECTED_NATIVE_SYMBOL_COUNT = 12


def _assert(condition: bool, message: str = "") -> None:
    """Assertion helper avoiding S101 bandit warnings."""
    if not condition:
        raise AssertionError(message)


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == _SHA256_HEX_LEN
        and all(ch in _HEX_CHARS for ch in value)
    )


def _build_synthetic_leaks() -> tuple[str, ...]:
    """Construct synthetic secret tokens and host paths via runtime concatenation."""
    return (
        "sk" + "-" + ("A" * 24),
        "sk" + "-proj-" + ("B" * 24),
        "ghp" + "_" + ("C" * 24),
        "github_" + "pat_" + ("D" * 24),
        "AK" + "IA" + "1234567890ABCDEF",
        "Bear" + "er " + "tok" + "en1234567890",
        "C:" + "\\Us" + "ers\\alice\\secret.txt",
        "/" + "Us" + "ers/alice/secret.txt",
    )


def _write_ndjson_worker_script(tmp_path: Path) -> Path:
    """Write a pure-stdlib NDJSON-RPC S0 worker script for real subprocess IPC."""
    script_path = tmp_path / "int2_s0_worker.py"
    src_literal = repr(str(REPO_SRC_DIR))
    script_body = f'''"""Stdlib NDJSON-RPC S0 worker for BloodS0Accelerator subprocess tests."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, {src_literal})
from smartscript_depot.native.compiler import eval_s0_python


def main() -> None:
    while True:
        raw_line = sys.stdin.readline()
        if not raw_line:
            break
        line = raw_line.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        op = req.get("op")
        payload = req.get("payload") or {{}}
        if op == "__ping__":
            resp = {{"id": req_id, "ok": True, "result": {{"pong": True, "pid": os.getpid()}}}}
        else:
            resp = {{"id": req_id, "ok": True, "result": eval_s0_python(str(op), payload)}}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
'''
    script_path.write_text(script_body, encoding="utf-8")
    return script_path


class TestCertGraphAndCanonicalEffects:
    """Verify E-Graph Comb ingestion, CertGraph static verification, and canonical effects."""

    def test_from_comb_ingests_multi_class_graphs(self) -> None:
        norm_comb = Pipe(
            Invoke("local", fn=lambda x, _ctx: x, effect_row="read_only", route="norm"),
            Fence("airlock"),
        )
        codec_comb = Pipe(Encode("json"), Decode("json"))

        eg_norm = EGraph()
        eg_norm.from_comb(norm_comb)
        _assert(len(eg_norm.classes) >= _MIN_GRAPH_CLASSES, "norm_comb should produce > 1 e-class")

        eg_codec = EGraph()
        eg_codec.from_comb(codec_comb)
        _assert(len(eg_codec.classes) >= _MIN_GRAPH_CLASSES, "codec_comb should produce > 1 e-class")

    def test_optimize_expr_and_certgraph_static_proof_and_digests(self) -> None:
        comb = Pipe(Encode("json"), Decode("json"))

        opt_receipt = optimize_expr(comb, verify_static=True, manifest_id="int2_opt")
        cert_receipt = CertGraph.optimize(comb, manifest_id="int2_cert")

        for receipt, manifest_id in ((opt_receipt, "int2_opt"), (cert_receipt, "int2_cert")):
            _assert(_is_sha256_hex(receipt.static_proof_sha256), "static_proof_sha256 must be 64-char hex")

            static_manifest = {
                "schema_version": "smartscript.v2.1",
                "id": manifest_id,
                "expr": receipt.selected_expr,
            }
            static_report = verify_manifest_static(static_manifest)
            _assert(static_report.ok is True, "static verification must pass for selected_expr")
            _assert(
                _is_sha256_hex(static_report.certificate.certificate_sha256),
                "certificate_sha256 must be 64-char hex",
            )
            _assert(
                static_report.certificate.verify_integrity(manifest=static_manifest) is True,
                "static proof certificate integrity must verify",
            )

            certgraph_report = CertGraph.certify_expr(receipt.selected_expr, manifest_id=manifest_id)
            _assert(
                certgraph_report.certificate.manifest_sha256 == static_report.certificate.manifest_sha256,
                "CertGraph.certify_expr and verify_manifest_static must agree on manifest_sha256",
            )

            expected_digest = sha256_digest(receipt.selected_expr)
            _assert(
                receipt.selected_expr_sha256 == CertGraph.canonical_digest(receipt.selected_expr) == expected_digest,
                "selected_expr_sha256, CertGraph.canonical_digest, and sha256_digest must match",
            )

    def test_cost_model_alias_and_canonical_effects_single_source_of_truth(self) -> None:
        _assert(EGraphCostModel is CostModel, "EGraphCostModel must alias CostModel")
        _assert("secret_access" in CORE_CANONICAL_EFFECTS, "secret_access must be in CANONICAL_EFFECTS")
        _assert(EGRAPH_EFFECT_ROWS == CORE_CANONICAL_EFFECTS, "optimizer.egraph effects mismatch")
        _assert(VERIFIER_CANONICAL_EFFECTS == CORE_CANONICAL_EFFECTS, "verification.effect_checker mismatch")
        _assert(MAP_ELITES_EFFECT_ROWS == CORE_CANONICAL_EFFECTS, "evolution.map_elites effects mismatch")
        _assert(EffectBudget().allowed_effects == CORE_CANONICAL_EFFECTS, "EffectBudget default mismatch")


class TestLedgerSecretAccessAndCanonicalParity:
    """Verify secret_access memoization refusal and canonical digest parity."""

    def test_is_memoizable_rejects_secret_access(self) -> None:
        _assert(is_memoizable("secret_access") is False, "secret_access must not be memoizable")
        _assert(
            is_memoizable(["read_only", "secret_access"]) is False,
            "mixed read_only + secret_access must not be memoizable",
        )
        _assert(
            is_memoizable("secret_access", idempotent=True) is False,
            "secret_access must not be memoizable even when idempotent=True",
        )

    def test_merkle_ledger_store_never_memoizes_secret_access_step(self) -> None:
        dag = ExecutionMerkleDAG(run_id="run-int2-secret")
        ro_input = {"query": "alpha"}
        ro_op = {"op": "query_norm"}
        ro_output = {"normalized": "alpha"}
        ro_node = dag.append_step(
            step_id="step_ro",
            input_data=ro_input,
            op_spec=ro_op,
            effect_row=("read_only",),
            output_data=ro_output,
        )

        sec_input = {"key_id": "vault-1"}
        sec_op = {"op": "fetch_secret"}
        sec_output = {"status": "ok"}
        sec_node = dag.append_step(
            step_id="step_secret",
            input_data=sec_input,
            op_spec=sec_op,
            effect_row=("secret_access",),
            output_data=sec_output,
            idempotent=True,
        )

        with MerkleLedgerStore(":memory:") as store:
            store.put_run(
                dag,
                script_id="int2/secret-memo-check",
                step_inputs={0: ro_input, 1: sec_input},
                step_outputs={0: ro_output, 1: sec_output},
            )

            ro_hit = store.lookup_memo(
                ro_node.op_hash,
                ro_node.input_hash,
                effect_row=ro_node.effect_row,
            )
            _assert(ro_hit is not None, "read_only step must produce a valid memo hit")
            _assert(ro_hit.output_value == ro_output, "read_only memo hit output mismatch")
            _assert(
                store.lookup_memo(
                    ro_node.op_hash,
                    ro_node.input_hash,
                    effect_row=ro_node.effect_row,
                    bypass_hot_cache=True,
                )
                is not None,
                "read_only step must hit SQLite when bypassing hot cache",
            )

            _assert(
                store.lookup_memo(
                    sec_node.op_hash,
                    sec_node.input_hash,
                    effect_row=sec_node.effect_row,
                    idempotent=True,
                )
                is None,
                "secret_access step must return None on lookup_memo",
            )
            _assert(
                store.lookup_memo(
                    sec_node.op_hash,
                    sec_node.input_hash,
                    effect_row=sec_node.effect_row,
                    idempotent=True,
                    bypass_hot_cache=True,
                )
                is None,
                "secret_access step must return None from SQLite too",
            )

    def test_sha256_digest_matches_sha256_canonical(self) -> None:
        samples: tuple[Any, ...] = (
            {"z": 1, "a": {"nested": [True, False, None, 42]}},
            {"unicode": "caf\u00e9 \u2603 \u65e5\u672c\u8a9e \U0001f680", "items": ["\u03b1", "\u03b2"]},
            {
                "op": "pipe",
                "steps": [
                    {"op": "encode", "codec": "json"},
                    {"op": "fence", "variant": "airlock", "label": "out"},
                ],
            },
        )
        for obj in samples:
            _assert(
                sha256_digest(obj) == sha256_canonical(obj),
                "ledger.merkle.sha256_digest must match core.canonical.sha256_canonical",
            )


class TestAirlockScrubberSingleSourceOfTruth:
    """Verify all airlock sanitizers delegate cleanly to AirlockScrubber."""

    def test_all_scrubber_entry_points_redact_synthetic_secrets_and_paths(self) -> None:
        scrubber = AirlockScrubber()
        for leak in _build_synthetic_leaks():
            payload = {"leak": leak, "nested": [f"prefix {leak} suffix"]}

            persisted = scrub_for_persistence(payload)
            _assert(leak not in str(persisted), "scrub_for_persistence failed to redact synthetic leak")
            scrubber.assert_clean(persisted)

            scrubbed_text, modified = scrub_airlock_text(f"note: {leak}")
            _assert(modified is True, "scrub_airlock_text must report modification")
            _assert(leak not in scrubbed_text, "scrub_airlock_text failed to redact synthetic leak")
            scrubber.assert_clean(scrubbed_text)

            crucible_clean = sanitize_crucible_value(payload)
            _assert(leak not in str(crucible_clean), "sanitize_crucible_value failed to redact synthetic leak")
            scrubber.assert_clean(crucible_clean)

    def test_modules_do_not_import_private_airlock_constants(self) -> None:
        forbidden = {"_AIRLOCK_SECRET_PREFIXES", "_AIRLOCK_PATH_MARKERS"}
        targets = (
            PACKAGE_DIR / "ledger" / "store.py",
            PACKAGE_DIR / "context" / "knowledge_graph.py",
            PACKAGE_DIR / "frontier" / "live_crucible.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        _assert(
                            alias.name not in forbidden,
                            f"{path.name} must not import {alias.name}",
                        )
                elif isinstance(node, ast.Name):
                    _assert(
                        node.id not in forbidden,
                        f"{path.name} must not reference {node.id}",
                    )


class TestNativeBloodBridgeAndPersistentWorker:
    """Verify smartscript_depot.native exports, BloodS0Accelerator fallback, and worker lifecycle."""

    def test_all_twelve_native_symbols_importable(self) -> None:
        expected_symbols = {
            "BackendSelectionV1": BackendSelectionV1,
            "BloodS0Accelerator": BloodS0Accelerator,
            "CompiledS0ArtifactV1": CompiledS0ArtifactV1,
            "NativeCapabilityReportV1": NativeCapabilityReportV1,
            "PersistentS0Worker": PersistentS0Worker,
            "PersistentS0WorkerPool": PersistentS0WorkerPool,
            "WorkerCallReceiptV1": WorkerCallReceiptV1,
            "WorkerHealthV1": WorkerHealthV1,
            "compile_s0_node_to_blood": compile_s0_node_to_blood,
            "eval_s0_python": eval_s0_python,
            "probe_native_capabilities": probe_native_capabilities,
            "select_s0_backend": select_s0_backend,
        }
        _assert(len(expected_symbols) == _EXPECTED_NATIVE_SYMBOL_COUNT, "expected 12 native symbols")
        for name, obj in expected_symbols.items():
            _assert(getattr(native_pkg, name) is obj, f"smartscript_depot.native missing {name}")

    def test_offline_accelerator_capability_probe_and_python_paths(self) -> None:
        accel = BloodS0Accelerator(binary_path="")
        _assert(accel.is_available() is False, "empty binary_path must report unavailable")

        cap = accel.probe_capabilities()
        _assert(isinstance(cap, NativeCapabilityReportV1), "expected NativeCapabilityReportV1")
        _assert(cap.blood_available is False, "offline report must have blood_available=False")
        _assert(cap.verify_receipt() is True, "offline capability receipt must verify")

        sel = accel.select_backend("query_norm")
        _assert(sel.backend == "python_fast_path", "expected python_fast_path backend")

        norm_res = accel.run_s0("query_norm", {"query": "  Hello   World  "})
        _assert(norm_res["ok"] is True, "query_norm must succeed")
        _assert(norm_res["backend"] == "python_fast_path", "expected python_fast_path")
        _assert(norm_res["used_native"] is False, "offline run must have used_native=False")
        _assert(norm_res["result"]["normalized"] == "hello world", "query_norm output mismatch")

        airlock_res = accel.run_s0("airlock", {"text": "clean"})
        _assert(airlock_res["result"]["clean"] is True, "clean text must pass airlock")

        noop_res = accel.run_s0("custom_noop", {"k": 1})
        _assert(
            noop_res == {"ok": True, "backend": "python_fallback", "action": "custom_noop", "payload": {"k": 1}},
            "custom_noop fallback payload mismatch",
        )

    def test_persistent_worker_injection_and_owned_lifecycle(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        worker_script = _write_ndjson_worker_script(tmp_path)
        cmd = [sys.executable, "-u", str(worker_script)]

        injected_worker = PersistentS0Worker(command=cmd, timeout_seconds=10.0)
        try:
            with BloodS0Accelerator(binary_path="", worker=injected_worker) as accel:
                res = accel.run_s0("query_norm", {"query": "  Hello   World  "})
                _assert(res["ok"] is True, "persistent worker run_s0 must succeed")
                _assert(res["used_native"] is True, "persistent worker run_s0 must report used_native=True")
                _assert(res["backend"] == "persistent_native", "expected persistent_native backend")
                _assert(res["result"]["normalized"] == "hello world", "query_norm output mismatch")
                _assert(res["latency_us"] >= 0, "latency_us must be non-negative")
                _assert(
                    isinstance(res["request_id"], str) and bool(res["request_id"]),
                    "request_id must be non-empty",
                )

            _assert(
                injected_worker.health().alive is True,
                "injected worker must remain alive after BloodS0Accelerator context exit",
            )
        finally:
            injected_worker.close()

        _assert(injected_worker.health().alive is False, "injected worker must close cleanly")

        created_workers: list[PersistentS0Worker] = []

        def _spawn_owned_worker(**_kwargs: Any) -> PersistentS0Worker:
            w = PersistentS0Worker(command=cmd, timeout_seconds=10.0)
            created_workers.append(w)
            return w

        monkeypatch.setattr("smartscript_depot.native.blood_bridge.PersistentS0Worker", _spawn_owned_worker)
        capable_report = dataclasses.replace(
            BloodS0Accelerator(binary_path="").probe_capabilities(),
            blood_available=True,
            binary_path="fake_blood",
            persistent_ndjson_supported=True,
            protocol_version="ndjson-rpc.v1",
            supported_opcodes=("query_norm",),
        )
        with BloodS0Accelerator(
            binary_path="",
            use_persistent_worker=True,
            capability_report=capable_report,
        ) as owned_accel:
            owned_res = owned_accel.run_s0("query_norm", {"query": "  Owned   Worker  "})
            _assert(owned_res["used_native"] is True, "owned worker should execute natively")
            _assert(owned_res["result"]["normalized"] == "owned worker", "owned worker output mismatch")
            _assert(len(created_workers) == 1, "expected exactly one owned worker")
            _assert(created_workers[0].health().alive is True, "owned worker must be alive inside with")

        _assert(created_workers[0].health().alive is False, "owned worker must close on context exit")


def test_int2_frontier_wiring_hygiene_self_check() -> None:
    """Verify this test file passes scan_artifact_findings with zero findings."""
    source = Path(__file__).read_text(encoding="utf-8")
    _assert(scan_artifact_findings(source, file_label="test_v030_int2_frontier_wiring.py") == [])
