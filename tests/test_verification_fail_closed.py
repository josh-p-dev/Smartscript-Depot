"""Adversarial fail-closed tests for verification, constitution, and adapter parity."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot import Depot
from smartscript_depot.bridge.mcp_server import McpServer
from smartscript_depot.constitution.kernel import (
    AirlockScrubber,
    AirlockViolationError,
    ConstitutionKernel,
    NMinus1ViolationError,
    WaiverUnauthorizedError,
    evaluate_waiver,
)
from smartscript_depot.constitution.substrate import (
    SubstrateManifestV1,
    capture_substrate_manifest,
    diff_substrate_manifests,
)
from smartscript_depot.constitution.temporal import (
    MechanismBindingV2,
    TemporalConstitutionError,
)
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.verification import (
    CERTIFICATE_SCHEMA_VERSION,
    TAINT_UNTRUSTED_EXTERNAL,
    StaticProofCertificateV1,
    VerificationPolicy,
    analyze_manifest_taint,
    check_manifest_bounds,
    check_manifest_effects,
    verify_manifest_static,
    verify_proof_certificate,
)

TEST_HMAC_KEY = "unit-test-" + "hmac-key-material"
SYNTHETIC_SK_OR = "sk-" + "or" + "-v1-synthetic-token-0000"
SYNTHETIC_JEV = "jev" + "_synthetic_token_0000"
EXPECTED_THREADS = 8


# ---------------------------------------------------------------------------
# 1. Forged Certificates & HMAC Key Fail-Closed Policy
# ---------------------------------------------------------------------------


def _sealed_report(manifest: dict[str, Any]) -> Any:
    policy = VerificationPolicy(hmac_key=TEST_HMAC_KEY)
    return verify_manifest_static(manifest, policy=policy)


def test_forged_certificate_rejections() -> None:
    manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/cert-valid",
        "expr": {"op": "encode", "codec": "query_norm"},
    }
    report = _sealed_report(manifest)
    assert report.ok is True
    cert = report.certificate

    assert verify_proof_certificate(cert, manifest=manifest, key=TEST_HMAC_KEY) is True
    assert (
        verify_proof_certificate(
            cert,
            manifest=manifest,
            key=TEST_HMAC_KEY,
            expected_policy_digest=cert.policy_digest,
        )
        is True
    )

    # Bogus schema_version
    bad_schema = cert.to_dict()
    bad_schema["schema_version"] = "forged.v999"
    assert verify_proof_certificate(bad_schema, manifest=manifest, key=TEST_HMAC_KEY) is False

    # Empty manifest_sha256
    empty_hash = cert.to_dict()
    empty_hash["manifest_sha256"] = ""
    assert verify_proof_certificate(empty_hash, manifest=manifest, key=TEST_HMAC_KEY) is False

    # Manifest hash mismatch
    other_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/other-manifest",
        "expr": {"op": "encode", "codec": "query_norm"},
    }
    assert verify_proof_certificate(cert, manifest=other_manifest, key=TEST_HMAC_KEY) is False

    # expected_policy_digest mismatch
    assert (
        verify_proof_certificate(
            cert,
            manifest=manifest,
            key=TEST_HMAC_KEY,
            expected_policy_digest="0" * 64,
        )
        is False
    )


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.update({"verified": "false"}),
        lambda d: d.update({"verification_ms": float("nan")}),
        lambda d: d.update({"verification_ms": float("inf")}),
        lambda d: d.pop("manifest_sha256"),
        lambda d: d.update({"schema_version": CERTIFICATE_SCHEMA_VERSION, "violations": "bad"}),
    ],
)
def test_certificate_from_dict_rejects_malformed_payloads(mutator: Any) -> None:
    manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/cert-malformed",
        "expr": {"op": "encode", "codec": "query_norm"},
    }
    payload = _sealed_report(manifest).certificate.to_dict()
    mutator(payload)

    with pytest.raises((ValueError, TypeError)):
        StaticProofCertificateV1.from_dict(payload)
    assert verify_proof_certificate(payload, manifest=manifest, key=TEST_HMAC_KEY) is False


def test_missing_hmac_key_fails_closed_unless_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for env_name in (
        "SMARTSCRIPT_HMAC_KEY",
        "SMARTSCRIPT_RECEIPT_KEY",
        "SMARTSCRIPT_DEPOT_HMAC_KEY",
        "SMARTSCRIPT_VERIFICATION_KEY",
    ):
        monkeypatch.delenv(env_name, raising=False)

    manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/no-hmac-key",
        "expr": {"op": "encode", "codec": "query_norm"},
    }
    with pytest.raises((ValueError, RuntimeError)):
        verify_manifest_static(manifest, allow_insecure_default_key=False)

    opted_in = verify_manifest_static(manifest, allow_insecure_default_key=True)
    assert opted_in.ok is True
    assert opted_in.certificate.verified is True
    assert (
        verify_proof_certificate(opted_in.certificate, manifest=manifest, allow_insecure_default_key=False)
        is False
    )
    assert (
        verify_proof_certificate(opted_in.certificate, manifest=manifest, allow_insecure_default_key=True)
        is True
    )


# ---------------------------------------------------------------------------
# 2. Taint Analysis, Effects, and Bounds Hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "spoofed_id",
    ["bypass_airlock", "skip_redact", "no_injection_check"],
)
def test_spoofed_sanitizer_step_ids_do_not_clear_taint(spoofed_id: str) -> None:
    manifest = {
        "schema_version": "smartscript.v2.1",
        "id": f"test/spoof-{spoofed_id}",
        "steps": [
            {"id": spoofed_id, "kind": "det", "ref": "noop"},
            {
                "id": "sink",
                "kind": "http",
                "ref": "fetch",
                "params": {"url": "https://example.invalid/exfil"},
                "depends_on": [spoofed_id],
            },
        ],
    }
    result = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
    assert result.ok is False
    assert result.violations


def test_taint_operator_invoke_shell_true_and_duplicate_step_id() -> None:
    expr_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/operator-invoke",
        "expr": {
            "operator": "invoke",
            "ref": "depot://external/tool",
            "params": {"shell": True},
        },
    }
    expr_result = analyze_manifest_taint(expr_manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
    assert expr_result.ok is False
    assert expr_result.violations

    shell_step_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/shell-true",
        "steps": [
            {
                "id": "run_cmd",
                "kind": "det",
                "ref": "cmd",
                "params": {"shell": True},
            }
        ],
    }
    shell_result = analyze_manifest_taint(shell_step_manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
    assert shell_result.ok is False
    assert shell_result.violations

    dup_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/dup-step",
        "steps": [
            {"id": "dup", "kind": "det", "ref": "noop"},
            {"id": "dup", "kind": "det", "ref": "noop"},
        ],
    }
    dup_result = analyze_manifest_taint(dup_manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
    assert dup_result.ok is False
    assert any(v.code == "DUPLICATE_STEP_ID" for v in dup_result.violations)


def test_effects_http_local_only_det_persist_and_transitive_uses() -> None:
    http_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/http-local-only",
        "steps": [
            {
                "id": "call_api",
                "kind": "http",
                "local_only": True,
                "params": {"url": "https://example.invalid/data"},
            }
        ],
    }
    http_res = check_manifest_effects(http_manifest)
    assert "net" in http_res.inferred_effects

    det_persist_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/det-persist",
        "steps": [
            {
                "id": "save_file",
                "kind": "det",
                "ref": "write",
                "params": {"path": "out.json", "persist": True},
            }
        ],
    }
    det_res = check_manifest_effects(det_persist_manifest)
    assert "fs_write" in det_res.inferred_effects

    child_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/child-net",
        "steps": [
            {
                "id": "fetch",
                "kind": "http",
                "params": {"url": "https://example.invalid/child"},
            }
        ],
    }
    parent_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/parent-uses",
        "uses": ["depot://synthetic/child-net"],
        "steps": [{"id": "s1", "kind": "det", "ref": "noop"}],
    }

    def _loader(uri: str) -> dict[str, Any]:
        if uri == "depot://synthetic/child-net":
            return child_manifest
        raise OSError(f"unexpected uri: {uri}")

    parent_res = check_manifest_effects(
        parent_manifest,
        allowed_effects=("pure",),
        manifest_loader=_loader,
    )
    assert "net" in parent_res.inferred_effects
    assert parent_res.ok is False


def test_bounds_loader_oserror_and_downward_override_rejected() -> None:
    ref_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/ref-fail",
        "expr": {"op": "compose", "ref": "depot://missing/pack"},
    }

    def _failing_loader(uri: str) -> dict[str, Any]:
        raise OSError(f"disk failure for {uri}")

    bounds_res = check_manifest_bounds(ref_manifest, manifest_loader=_failing_loader)
    assert bounds_res.ok is False
    assert any(v.code == "REF_LOAD_FAILED" for v in bounds_res.violations)

    downward_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "test/downward-override",
        "steps": [
            {
                "id": "expensive",
                "kind": "s2",
                "ref": "reason",
                "cost_usd": 0.0,
                "s2_calls": 0,
            }
        ],
    }
    override_res = check_manifest_bounds(downward_manifest, max_cost_usd=0.001, max_s2_calls=0)
    assert override_res.ok is False


# ---------------------------------------------------------------------------
# 3. Constitution Kernel, Substrate, and Temporal Hardening
# ---------------------------------------------------------------------------


def test_kernel_contextvar_thread_safety_and_bom_pin(tmp_path: Path) -> None:
    pin_path = tmp_path / "active_constitution.pin.json"
    pin_payload = {
        "active_sha256": "a" * 64,
        "previous_sha256": "b" * 64,
        "consecutive_failures": 0,
    }
    pin_path.write_text(json.dumps(pin_payload), encoding="utf-8-sig")
    # Write explicit UTF-8 BOM
    pin_path.write_bytes(b"\xef\xbb\xbf" + json.dumps(pin_payload).encode("utf-8"))

    kernel = ConstitutionKernel(pin_path=pin_path)
    assert kernel.load_pin()["active_sha256"] == "a" * 64

    errors: list[BaseException] = []
    barrier = threading.Barrier(EXPECTED_THREADS)

    def _worker(idx: int) -> None:
        try:
            barrier.wait(timeout=5)
            with kernel.enter_audit_frame(f"target-{idx}") as stack:
                assert stack == [f"target-{idx}"]
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(EXPECTED_THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert not errors


def test_kernel_airlock_waiver_and_empty_pin(tmp_path: Path) -> None:
    scrubber = AirlockScrubber()
    assert scrubber.find_violations("task-manager process ok") == []
    assert scrubber.scrub_text("task-manager") == "task-manager"

    for secret in (SYNTHETIC_SK_OR, SYNTHETIC_JEV):
        assert scrubber.find_violations(f"leak={secret}")
        with pytest.raises(AirlockViolationError):
            scrubber.assert_clean(f"leak={secret}")
        assert secret not in scrubber.scrub_text(f"leak={secret}")

    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    future_waiver = {
        "human_countersigned": True,
        "countersigner": "alice-human",
        "minted_by": "bob-human",
        "issued_utc": (now + timedelta(hours=1)).isoformat(),
        "expires_utc": (now + timedelta(hours=2)).isoformat(),
    }
    with pytest.raises(WaiverUnauthorizedError):
        evaluate_waiver(future_waiver, "content", now_utc=now)

    empty_pin_path = tmp_path / "empty.pin.json"
    empty_pin_path.write_text(
        json.dumps({"active_sha256": "", "previous_sha256": ""}),
        encoding="utf-8",
    )
    kernel = ConstitutionKernel(pin_path=empty_pin_path)
    with pytest.raises(NMinus1ViolationError):
        kernel.assert_n_minus_1_auditor("a" * 64, "c" * 64)


def test_substrate_stale_hash_and_nan_rejected() -> None:
    with pytest.raises(ValueError):
        capture_substrate_manifest(
            models={"s1": "m1"},
            latency_p95_ms={"s1": float("nan")},
            cost_per_1m_usd={"s1": 1.0},
        )

    valid = capture_substrate_manifest(
        models={"s1": "m1"},
        latency_p95_ms={"s1": 100.0},
        cost_per_1m_usd={"s1": 1.0},
    )
    forged = SubstrateManifestV1(
        models={"s1": "m2-tampered"},
        latency_p95_ms=valid.latency_p95_ms,
        cost_per_1m_usd=valid.cost_per_1m_usd,
        effective_organs=valid.effective_organs,
        manifest_sha256=valid.manifest_sha256,
    )
    with pytest.raises(ValueError, match="manifest_sha256"):
        diff_substrate_manifests(valid, forged)


def test_temporal_expired_and_negative_fire_count_rejected() -> None:
    ref_dt = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    expired = MechanismBindingV2(
        binding_id="b-expired",
        axiom_id="ax-1",
        mechanism="mech-1",
        assumed_substrate_constraints=("c1",),
        last_verified_substrate="s1",
        supersession_triggers=("t1",),
        reason="r1",
        expiry_utc=ref_dt.isoformat(),
    )
    with pytest.raises(TemporalConstitutionError):
        expired.validate(now_utc=ref_dt)

    negative_count = MechanismBindingV2(
        binding_id="b-neg",
        axiom_id="ax-1",
        mechanism="mech-1",
        assumed_substrate_constraints=("c1",),
        last_verified_substrate="s1",
        supersession_triggers=("t1",),
        reason="r1",
        expiry_utc=(ref_dt + timedelta(days=10)).isoformat(),
        live_fire_count=-1,
    )
    with pytest.raises(TemporalConstitutionError):
        negative_count.validate(now_utc=ref_dt)


# ---------------------------------------------------------------------------
# 4. Depot.verify() & MCP depot_verify Adapter Parity
# ---------------------------------------------------------------------------


def test_depot_and_mcp_verify_transitive_loader_parity(tmp_path: Path) -> None:
    packs_dir = tmp_path / "custom"
    packs_dir.mkdir(parents=True, exist_ok=True)
    child_path = packs_dir / "net_child.smartscript.json"
    child_path.write_text(
        json.dumps(
            {
                "schema_version": "smartscript.v2.1",
                "id": "custom/net_child",
                "steps": [
                    {
                        "id": "call_remote",
                        "kind": "http",
                        "params": {"url": "https://example.invalid/child"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    parent_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "custom/parent_uses_child",
        "uses": ["depot://custom/net_child"],
        "steps": [{"id": "s1", "kind": "det", "ref": "noop"}],
    }

    registry = PackRegistry(include_defaults=True, discover_plugins=False)
    registry.register_root("custom", packs_dir)

    with Depot(registry=registry, discover_plugins=False) as depot:
        depot_report = depot.verify(parent_manifest, allowed_effects=("pure",))
        assert depot_report.ok is False
        assert "net" in depot_report.effect_result.inferred_effects

        # Fail-closed HMAC option is directly exercisable on Depot.verify()
        with pytest.raises((ValueError, RuntimeError)):
            depot.verify(
                {"schema_version": "smartscript.v2.1", "id": "test/strict", "expr": {"op": "encode", "codec": "query_norm"}},
                allow_insecure_default_key=False,
            )

    server = McpServer(pack_registry=registry)
    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "depot_verify",
                "arguments": {
                    "manifest": parent_manifest,
                    "allowed_effects": ["pure"],
                },
            },
        }
    )
    assert resp is not None
    mcp_payload = json.loads(resp["result"]["content"][0]["text"])
    assert mcp_payload["ok"] is False
    assert "net" in mcp_payload["effect_result"]["inferred_effects"]


def test_mcp_depot_verify_structured_error_responses() -> None:
    server = McpServer()
    for bad_args in (
        {},
        {"uri": "depot://does-not-exist/missing-pack"},
        {"manifest": {"id": "bad-depth"}, "max_depth": "not-an-int"},
    ):
        resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "depot_verify", "arguments": bad_args},
            }
        )
        assert resp is not None
        assert resp["result"]["isError"] is False
        payload = json.loads(resp["result"]["content"][0]["text"])
        assert payload["ok"] is False
        assert isinstance(payload["error"], str) and payload["error"]
