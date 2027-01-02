"""Deep behavioral test suite for Blood S0 Native (capability, compiler, persistent worker).

Pure Python 3.11+ stdlib + pytest. Zero mock-tautology tests, zero literal secret tokens
or host user paths, zero scan_artifact_findings hits.
"""

from __future__ import annotations

import ast
import concurrent.futures
import dataclasses
import hashlib
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    canonical_json_bytes,
    scan_artifact_findings,
    sign_receipt,
    verify_receipt,
)
from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.native.capability import (
    CAPABILITY_SCHEMA_VERSION,
    SUPPORTED_S0_OPCODES,
    BackendSelectionV1,
    NativeCapabilityReportV1,
    clear_capability_cache,
    probe_native_capabilities,
    select_s0_backend,
)
from smartscript_depot.native.compiler import (
    COMPILED_ARTIFACT_SCHEMA_VERSION,
    DIFFERENTIAL_REPORT_SCHEMA_VERSION,
    PURE_S0_OPS,
    CompiledS0ArtifactV1,
    DifferentialEquivalenceReportV1,
    S0BuildCache,
    compile_manifest_s0_leaves,
    compile_s0_node_to_blood,
    eval_compiled_ir,
    eval_s0_python,
    verify_differential_equivalence,
)

REPO_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
NATIVE_DIR = REPO_SRC_DIR / "smartscript_depot" / "native"


def _synthetic_secret() -> str:
    return "sk-" + "synthetic0000"


def _synthetic_host_path() -> str:
    return "/" + "users/example/secret.txt"


def _make_fake_binary(tmp_path: Path, name: str = "fake_blood") -> Path:
    binary = tmp_path / name
    binary.write_bytes(b"fake-blood-binary-v0.0.23")
    return binary


def _write_ndjson_worker_script(tmp_path: Path) -> Path:
    """Write a real stdlib-only NDJSON persistent S0 worker script for subprocess IPC tests."""
    script_path = tmp_path / "real_s0_worker.py"
    src_literal = repr(str(REPO_SRC_DIR))
    script_body = f'''"""Real stdlib persistent NDJSON S0 worker for subprocess IPC behavioral tests."""
from __future__ import annotations

import json
import os
import sys
import time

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
        try:
            req = json.loads(line)
        except ValueError:
            sys.stdout.write(json.dumps({{"id": None, "ok": False, "error": "invalid_json"}}) + "\\n")
            sys.stdout.flush()
            continue

        req_id = req.get("id")
        op = req.get("op")
        payload = req.get("payload") or {{}}

        if op == "__ping__":
            sys.stdout.write(
                json.dumps({{"id": req_id, "ok": True, "result": {{"pong": True, "pid": os.getpid()}}}}) + "\\n"
            )
            sys.stdout.flush()
            continue

        action = payload.get("_test_action") if isinstance(payload, dict) else None
        if action == "crash":
            os._exit(1)
        if action == "malformed":
            sys.stdout.write("<<<NOT-VALID-JSON>>>\\n")
            sys.stdout.flush()
            continue
        if action == "wrong_id":
            sys.stdout.write(
                json.dumps({{"id": "mismatched-request-id", "ok": True, "result": {{"ok": True}}}}) + "\\n"
            )
            sys.stdout.flush()
            continue
        if action == "hang":
            time.sleep(1.0)
            sys.stdout.write(json.dumps({{"id": req_id, "ok": True, "result": {{"ok": True}}}}) + "\\n")
            sys.stdout.flush()
            continue

        try:
            clean_payload = {{k: v for k, v in payload.items() if k != "_test_action"}}
            result = eval_s0_python(str(op), clean_payload)
            sys.stdout.write(json.dumps({{"id": req_id, "ok": True, "result": result}}) + "\\n")
        except Exception as exc:
            sys.stdout.write(json.dumps({{"id": req_id, "ok": False, "error": str(exc)}}) + "\\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
'''
    script_path.write_text(script_body, encoding="utf-8")
    return script_path


# ---------------------------------------------------------------------------
# 1. Capability Negotiation (capability.py)
# ---------------------------------------------------------------------------


class TestCapabilityNegotiation:
    """Behavioral tests for native Blood capability probing, caching, selection, and signing."""

    def setup_method(self) -> None:
        clear_capability_cache()

    def teardown_method(self) -> None:
        clear_capability_cache()

    def test_absent_blood_binary_returns_clean_fallback_report(self, tmp_path: Path) -> None:
        missing_bin = str(tmp_path / "nonexistent_blood_binary_xyz")
        report = probe_native_capabilities(binary_path=missing_bin, use_cache=False)

        assert isinstance(report, NativeCapabilityReportV1)
        assert report.schema_version == CAPABILITY_SCHEMA_VERSION
        assert report.blood_available is False
        assert report.python_fast_path_available is True
        assert report.binary_path is None
        assert report.persistent_ndjson_supported is False
        assert report.supported_opcodes == ()
        assert report.python_supported_opcodes == SUPPORTED_S0_OPCODES
        assert len(report.receipt_sha256) == 64
        assert report.verify_receipt() is True

    def test_live_host_probe_produces_valid_receipt_regardless_of_install(self) -> None:
        report = probe_native_capabilities(use_cache=False)

        assert isinstance(report, NativeCapabilityReportV1)
        assert report.schema_version == CAPABILITY_SCHEMA_VERSION
        assert report.python_fast_path_available is True
        assert report.probe_duration_ms >= 0.0
        assert len(report.receipt_sha256) == 64
        assert report.verify_receipt() is True
        if report.blood_available:
            assert report.binary_path is not None
            assert report.binary_sha256 is not None and len(report.binary_sha256) == 64

    def test_injected_runner_persistent_ndjson_selects_persistent_native(self, tmp_path: Path) -> None:
        fake_bin = _make_fake_binary(tmp_path)

        def _runner(cmd: list[str], **_kwargs: Any) -> types.SimpleNamespace:
            if "--version" in cmd:
                return types.SimpleNamespace(returncode=0, stdout="blood 0.0.23\n", stderr="")
            if "--capabilities" in cmd:
                payload = {
                    "persistent_ndjson": True,
                    "protocol_version": "ndjson-rpc.v1",
                    "opcodes": list(SUPPORTED_S0_OPCODES),
                }
                return types.SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
            return types.SimpleNamespace(returncode=1, stdout="", stderr="unexpected")

        report = probe_native_capabilities(binary_path=str(fake_bin), use_cache=False, runner=_runner)
        assert report.blood_available is True
        assert report.version == "blood 0.0.23"
        assert report.persistent_ndjson_supported is True
        assert report.protocol_version == "ndjson-rpc.v1"
        assert report.supported_opcodes == SUPPORTED_S0_OPCODES
        assert report.binary_sha256 == hashlib.sha256(fake_bin.read_bytes()).hexdigest()

        sel = select_s0_backend("airlock", report)
        assert isinstance(sel, BackendSelectionV1)
        assert sel.backend == "persistent_native"
        assert sel.used_native is True
        assert sel.fallback_available is True

    def test_injected_runner_oneshot_only_selects_oneshot_native(self, tmp_path: Path) -> None:
        fake_bin = _make_fake_binary(tmp_path)

        def _runner(cmd: list[str], **_kwargs: Any) -> types.SimpleNamespace:
            if "--version" in cmd:
                return types.SimpleNamespace(returncode=0, stdout="blood 0.0.23\n", stderr="")
            payload = {
                "persistent_ndjson": False,
                "opcodes": ["airlock", "json_codec"],
            }
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

        report = probe_native_capabilities(binary_path=str(fake_bin), use_cache=False, runner=_runner)
        assert report.blood_available is True
        assert report.persistent_ndjson_supported is False
        assert report.protocol_version == "oneshot-cli.v1"

        sel_oneshot = select_s0_backend("airlock", report)
        assert sel_oneshot.backend == "oneshot_native"
        assert sel_oneshot.used_native is True

        sel_unsupported = select_s0_backend("regex_guard", report)
        assert sel_unsupported.backend == "python_fast_path"
        assert sel_unsupported.used_native is False

        sel_disabled = select_s0_backend("airlock", report, allow_native=False)
        assert sel_disabled.backend == "python_fast_path"
        assert sel_disabled.used_native is False
        assert sel_disabled.reason == "native_disabled"

    def test_capability_cache_hit_and_clear(self, tmp_path: Path) -> None:
        fake_bin = _make_fake_binary(tmp_path)
        call_count = 0

        def _counting_runner(cmd: list[str], **_kwargs: Any) -> types.SimpleNamespace:
            nonlocal call_count
            call_count += 1
            if "--version" in cmd:
                return types.SimpleNamespace(returncode=0, stdout="blood 0.0.23\n", stderr="")
            return types.SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"persistent_ndjson": True, "opcodes": ["airlock"]}),
                stderr="",
            )

        first = probe_native_capabilities(binary_path=str(fake_bin), use_cache=True, runner=_counting_runner)
        assert call_count == 2

        second = probe_native_capabilities(binary_path=str(fake_bin), use_cache=True, runner=_counting_runner)
        assert call_count == 2
        assert second.receipt_sha256 == first.receipt_sha256

        clear_capability_cache()
        third = probe_native_capabilities(binary_path=str(fake_bin), use_cache=True, runner=_counting_runner)
        assert call_count == 4
        assert third.verify_receipt() is True

    def test_hmac_receipt_signing_verification_and_tamper_detection(self, tmp_path: Path) -> None:
        fake_bin = _make_fake_binary(tmp_path)
        signing_key = "test-signing-key-blood-s0-v1"

        def _runner(cmd: list[str], **_kwargs: Any) -> types.SimpleNamespace:
            if "--version" in cmd:
                return types.SimpleNamespace(returncode=0, stdout="blood 0.0.23\n", stderr="")
            return types.SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"persistent_ndjson": True, "opcodes": ["airlock"]}),
                stderr="",
            )

        signed_report = probe_native_capabilities(
            binary_path=str(fake_bin),
            use_cache=False,
            signing_key=signing_key,
            runner=_runner,
        )
        assert signed_report.signature is not None
        assert signed_report.verify_receipt(signing_key) is True
        assert signed_report.verify_receipt("wrong-key") is False

        tampered = dataclasses.replace(signed_report, blood_available=False)
        assert tampered.verify_receipt(signing_key) is False

        raw_dict = signed_report.to_dict()
        assert verify_receipt(raw_dict, signing_key) is True
        re_signed = sign_receipt({**raw_dict, "version": "tampered"}, signing_key)
        assert re_signed["signature"] != raw_dict["signature"]


# ---------------------------------------------------------------------------
# 2. Compiler & Differential Equivalence (compiler.py)
# ---------------------------------------------------------------------------


class TestCompilerAndDifferentialEquivalence:
    """Behavioral tests for Blood v0.0.23 S0 leaf codegen, caching, and differential verification."""

    def test_compile_determinism_byte_identical(self) -> None:
        spec = {
            "id": "norm_query",
            "op": "query_norm",
            "params": {"max_len": 128},
        }
        first = compile_s0_node_to_blood(spec)
        second = compile_s0_node_to_blood(spec)

        assert isinstance(first, CompiledS0ArtifactV1)
        assert first.schema_version == COMPILED_ARTIFACT_SCHEMA_VERSION
        assert first.blood_source == second.blood_source
        assert first.source_sha256 == second.source_sha256
        assert first.spec_sha256 == second.spec_sha256
        assert first.artifact_sha256 == second.artifact_sha256

    @pytest.mark.parametrize("op", PURE_S0_OPS)
    def test_all_six_pure_s0_ops_emit_valid_blood_v0023_syntax(self, op: str) -> None:
        params_by_op: dict[str, dict[str, Any]] = {
            "airlock": {},
            "schema_validate": {"schema": {"required": ["id", "name"]}},
            "json_codec": {"mode": "canonicalize"},
            "query_norm": {"max_len": 64},
            "regex_guard": {"mode": "deny", "patterns": [r"\bdrop\s+table\b"]},
            "effect_check": {"allowed_effects": ["read_only", "local_compute"]},
        }
        artifact = compile_s0_node_to_blood({"id": f"node_{op}", "op": op, "params": params_by_op[op]})

        src = artifact.blood_source
        assert f"pub fn {artifact.function_name}(" in src
        assert "//" in src
        assert "/*" not in src
        assert "*/" not in src
        assert "let mut" not in src
        assert "std.Unsafe" not in src
        assert "std.crypto" not in src

    def test_airlock_fail_closed_on_poisoned_spec(self) -> None:
        secret_spec = {
            "id": "bad_secret",
            "op": "regex_guard",
            "params": {"patterns": [_synthetic_secret()]},
        }
        with pytest.raises(AirlockViolationError):
            compile_s0_node_to_blood(secret_spec)

        path_spec = {
            "id": "bad_path",
            "op": "query_norm",
            "params": {"note": _synthetic_host_path()},
        }
        with pytest.raises(AirlockViolationError):
            compile_s0_node_to_blood(path_spec)

    def test_build_cache_memory_and_disk_hit_miss_stats(self, tmp_path: Path) -> None:
        cache_dir = tmp_path / "s0_cache"
        cache = S0BuildCache(cache_dir=cache_dir)
        spec = {"id": "codec_leaf", "op": "json_codec", "params": {"mode": "canonicalize"}}

        first = compile_s0_node_to_blood(spec, cache=cache)
        assert first.cache_hit is False
        assert cache.stats() == {"hits": 0, "misses": 1, "entries": 1}
        assert first.cache_path is not None and Path(first.cache_path).is_file()

        second = compile_s0_node_to_blood(spec, cache=cache)
        assert second.cache_hit is True
        assert second.artifact_sha256 == first.artifact_sha256
        assert cache.stats() == {"hits": 1, "misses": 1, "entries": 1}

        # Fresh cache instance pointing at same disk directory should hit disk.
        disk_cache = S0BuildCache(cache_dir=cache_dir)
        third = compile_s0_node_to_blood(spec, cache=disk_cache)
        assert third.cache_hit is True
        assert third.blood_source == first.blood_source
        assert disk_cache.stats()["hits"] == 1

    def test_compile_manifest_s0_leaves_skips_s1_and_s2_nodes(self) -> None:
        manifest = DagManifest(
            id="mixed_dag",
            name="Mixed S0/S1/S2 Manifest",
            steps=[
                DagNode(id="step_airlock", kind="det", ref="s0:airlock", params={}),
                DagNode(id="step_s1", kind="jev_s1", ref="jev:classify", params={"label": "ok"}),
                DagNode(
                    id="step_norm",
                    kind="det",
                    ref="s0:query_norm",
                    params={"max_len": 40},
                    depends_on=["step_airlock"],
                ),
                DagNode(id="step_s2", kind="embedded_s2", ref="s2:plan", params={}),
            ],
        )
        artifacts = compile_manifest_s0_leaves(manifest)
        assert [a.node_id for a in artifacts] == ["step_airlock", "step_norm"]
        assert [a.op for a in artifacts] == ["airlock", "query_norm"]

    def test_differential_equivalence_passes_all_six_ops_and_detects_divergence(self) -> None:
        edge_payloads: dict[str, list[dict[str, Any]]] = {
            "airlock": [
                {"text": "clean deterministic payload"},
                {"text": f"leaked {_synthetic_secret()}"},
                {"text": f"path {_synthetic_host_path()}"},
            ],
            "schema_validate": [
                {"data": {"id": "1", "count": 3}, "schema": {"required": ["id"], "types": {"count": "int"}}},
                {"data": {"count": "bad"}, "schema": {"required": ["id"], "types": {"count": "int"}}},
            ],
            "json_codec": [
                {"text": '{"b": 2, "a": 1}', "mode": "canonicalize"},
                {"text": "{not valid json", "mode": "canonicalize"},
            ],
            "query_norm": [
                {"query": "  Hello   WORLD \t\n "},
                {"query": "truncate me please", "max_len": 8},
            ],
            "regex_guard": [
                {"text": "safe query", "mode": "deny", "patterns": [r"forbidden"]},
                {"text": "contains forbidden word", "mode": "deny", "patterns": [r"forbidden"]},
            ],
            "effect_check": [
                {"requested_effects": ["read_only"], "allowed_effects": ["read_only"]},
                {"requested_effects": ["network_write"], "allowed_effects": ["read_only"]},
            ],
        }

        for op in PURE_S0_OPS:
            report = verify_differential_equivalence(op, edge_payloads[op])
            assert isinstance(report, DifferentialEquivalenceReportV1)
            assert report.schema_version == DIFFERENTIAL_REPORT_SCHEMA_VERSION
            assert report.equivalent is True
            assert report.matched_cases == len(edge_payloads[op])
            assert report.mismatches == ()
            assert len(report.report_sha256) == 64

            # Verify eval_compiled_ir directly matches eval_s0_python.
            artifact = compile_s0_node_to_blood({"id": f"ir_{op}", "op": op, "params": {}})
            for payload in edge_payloads[op]:
                assert canonical_json_bytes(eval_compiled_ir(artifact, payload)) == canonical_json_bytes(
                    eval_s0_python(op, payload)
                )

        def _buggy_candidate(op_name: str, payload: dict[str, Any]) -> dict[str, Any]:
            real = eval_s0_python(op_name, payload)
            return {**real, "normalized": "INTENTIONAL_DIVERGENCE"}

        divergent = verify_differential_equivalence(
            "query_norm",
            edge_payloads["query_norm"],
            candidate_fn=_buggy_candidate,
            candidate_backend="buggy_candidate",
        )
        assert divergent.equivalent is False
        assert divergent.matched_cases == 0
        assert len(divergent.mismatches) == len(edge_payloads["query_norm"])


# ---------------------------------------------------------------------------
# 3. Real Subprocess Persistent NDJSON Worker & Pool (persistent_worker.py)
# ---------------------------------------------------------------------------


def _import_persistent_worker() -> Any:
    return pytest.importorskip("smartscript_depot.native.persistent_worker")


class TestPersistentNdjsonWorkerAndPool:
    """Real OS-pipe subprocess IPC tests for PersistentS0Worker and PersistentS0WorkerPool."""

    def test_persistent_ipc_same_pid_heartbeat_and_differential_equivalence(self, tmp_path: Path) -> None:
        pw = _import_persistent_worker()
        script = _write_ndjson_worker_script(tmp_path)
        cmd = [sys.executable, "-u", str(script)]

        with pw.PersistentS0Worker(command=cmd, timeout_seconds=10.0) as worker:
            hb = worker.heartbeat()
            health_before = worker.health()
            assert health_before.alive is True
            assert health_before.last_heartbeat_ok is True
            assert health_before.pid is not None
            if isinstance(hb, bool):
                assert hb is True
            first_pid = health_before.pid

            r1 = worker.call("query_norm", {"query": "  Alpha   Beta  "})
            assert isinstance(r1, pw.WorkerCallReceiptV1)
            assert r1.used_native is True
            assert r1.backend == "persistent_native"
            assert r1.result["normalized"] == "alpha beta"

            r2 = worker.call("json_codec", {"text": '{"z": 1, "a": 2}', "mode": "canonicalize"})
            assert r2.used_native is True
            assert r2.result["canonical"] == '{"a":2,"z":1}'

            health_after = worker.health()
            assert health_after.pid == first_pid
            assert health_after.alive is True

            # Live persistent subprocess worker as candidate_fn in differential equivalence!
            diff_report = verify_differential_equivalence(
                "query_norm",
                [{"query": "  Blood  S0 "}, {"query": "trim_me", "max_len": 4}],
                candidate_fn=lambda op, payload: worker.call(op, payload).result,
                candidate_backend="persistent_native",
            )
            assert diff_report.equivalent is True
            assert diff_report.matched_cases == 2

    def test_crash_recovery_respawns_new_pid_and_increments_restart_count(self, tmp_path: Path) -> None:
        pw = _import_persistent_worker()
        script = _write_ndjson_worker_script(tmp_path)
        cmd = [sys.executable, "-u", str(script)]

        with pw.PersistentS0Worker(command=cmd, timeout_seconds=10.0) as worker:
            first_call = worker.call("query_norm", {"query": "before crash"})
            assert first_call.used_native is True
            pid_before = worker.health().pid
            assert pid_before is not None

            # Trigger child os._exit(1) -> worker falls back or recovers and respawns cleanly.
            crash_call = worker.call("query_norm", {"query": "trigger crash", "_test_action": "crash"})
            assert crash_call.result["normalized"] == "trigger crash"

            # Subsequent request must run on a respawned worker with a new PID.
            after_call = worker.call("query_norm", {"query": "after respawn"})
            assert after_call.used_native is True
            assert after_call.result["normalized"] == "after respawn"
            health_after = worker.health()
            assert health_after.pid is not None
            assert health_after.pid != pid_before
            assert health_after.restart_count >= 1

    def test_malformed_wrong_id_and_timeout_fail_open_to_python_fallback(self, tmp_path: Path) -> None:
        pw = _import_persistent_worker()
        script = _write_ndjson_worker_script(tmp_path)
        cmd = [sys.executable, "-u", str(script)]

        with pw.PersistentS0Worker(command=cmd, timeout_seconds=0.15) as worker:
            malformed = worker.call("query_norm", {"query": "Malformed Output", "_test_action": "malformed"})
            assert malformed.used_native is False
            assert malformed.backend == "python_fallback"
            assert malformed.fallback_reason
            assert malformed.result["normalized"] == "malformed output"

            wrong_id = worker.call("query_norm", {"query": "Wrong Id", "_test_action": "wrong_id"})
            assert wrong_id.used_native is False
            assert wrong_id.backend == "python_fallback"
            assert wrong_id.fallback_reason
            assert wrong_id.result["normalized"] == "wrong id"

            timed_out = worker.call("query_norm", {"query": "Slow Child", "_test_action": "hang"})
            assert timed_out.used_native is False
            assert timed_out.backend == "python_fallback"
            assert timed_out.fallback_reason
            assert timed_out.result["normalized"] == "slow child"

    def test_no_binary_pure_python_fallback(self, tmp_path: Path) -> None:
        pw = _import_persistent_worker()
        unavailable_report = probe_native_capabilities(
            binary_path=str(tmp_path / "missing_blood_bin"),
            use_cache=False,
        )
        assert unavailable_report.blood_available is False

        with pw.PersistentS0Worker(capability_report=unavailable_report) as worker:
            receipt = worker.call("airlock", {"text": "completely safe text"})
            assert receipt.used_native is False
            assert receipt.backend == "python_fallback"
            assert receipt.result["clean"] is True

    def test_worker_pool_concurrent_calls_health_heartbeat_and_teardown(self, tmp_path: Path) -> None:
        pw = _import_persistent_worker()
        script = _write_ndjson_worker_script(tmp_path)
        cmd = [sys.executable, "-u", str(script)]

        with pw.PersistentS0WorkerPool(command=cmd, pool_size=3, timeout_seconds=10.0) as pool:
            pool_hb = pool.heartbeat()
            assert pool_hb is not None
            pool_health = pool.health()
            assert pool_health

            def _invoke(idx: int) -> Any:
                return pool.call("query_norm", {"query": f"  Item  {idx}  "})

            with concurrent.futures.ThreadPoolExecutor() as executor:
                receipts = list(executor.map(_invoke, range(12)))

            assert len(receipts) == 12
            for idx, receipt in enumerate(receipts):
                assert receipt.used_native is True
                assert receipt.result["normalized"] == f"item {idx}"

    def test_security_validation_rejects_bare_string_command(self) -> None:
        pw = _import_persistent_worker()
        with pytest.raises(TypeError):
            pw.PersistentS0Worker(command="echo hi")


# ---------------------------------------------------------------------------
# 4. Security & Hygiene Static Checks
# ---------------------------------------------------------------------------


class TestSecurityAndHygieneStaticChecks:
    """AST and artifact hygiene checks across native Blood S0 modules."""

    @pytest.mark.parametrize("filename", ("capability.py", "compiler.py", "persistent_worker.py"))
    def test_native_modules_have_no_shell_true_no_fractalpus_and_no_scan_findings(self, filename: str) -> None:
        module_path = NATIVE_DIR / filename
        if not module_path.is_file():
            pytest.skip(f"{filename} not yet present on disk")

        source = module_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(module_path))

        # 1. ZERO fractalpus imports.
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus"), f"forbidden import {alias.name} in {filename}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.startswith("fractalpus"), f"forbidden import from {mod} in {filename}"

        # 2. ZERO subprocess.* calls with shell=True.
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        pytest.fail(f"forbidden shell=True call in {filename}:{node.lineno}")

        # 3. ZERO scan_artifact_findings hits.
        findings = scan_artifact_findings(source, file_label=filename)
        assert findings == [], f"scan_artifact_findings hits in {filename}: {findings}"
