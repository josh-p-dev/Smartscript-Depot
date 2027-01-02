"""Tests for HYP-SS1-3 (#415): Live Fail-Closed Pack Schema & FIPS 205 Tamper Fuzzer CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.fuzz_cli import (
    SCHEMA_VERSION,
    main,
    run_fuzz_audit,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    PackEnvelopeVerificationResult,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_key_rotation import rotate_signing_epoch


def _write_sample_pack(pack_dir: Path, pack_id: str = "fuzz-demo-pack") -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "version": "1.0.0",
        "description": "Sample pack for fail-closed schema and FIPS 205 tamper fuzzing.",
        "inputs": {
            "target": {"type": "string", "required": True},
            "retries": {"type": "integer", "required": False},
        },
        "steps": [
            {
                "id": "step_1",
                "kind": "shell",
                "command": "echo hello",
                "depends_on": [],
            },
            {
                "id": "step_2",
                "kind": "shell",
                "command": "echo done",
                "depends_on": ["step_1"],
            },
        ],
    }
    manifest_path = pack_dir / f"{pack_id}.smartscript.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path


def test_cli_fuzz_subcommand_and_json_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest_path = _write_sample_pack(tmp_path / "pack")
    rc = main(["fuzz", str(manifest_path), "--seed", "42", "--cases", "12", "--json"])
    assert rc == 0

    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["ok"] is True
    assert report["baseline_ok"] is True
    assert report["seed"] == 42
    assert report["total_cases"] == 24
    assert report["fail_closed_count"] == 24
    assert report["fail_open_count"] == 0
    assert report["fail_open_findings"] == []
    assert len(report["report_digest_sha384"]) == 96
    assert report["elapsed_ms"] >= 0.0
    assert report["fuzzed_at_utc"].endswith("Z")

    # Verify all Suite A categories were exercised
    schema_cats = {c["category"] for c in report["schema_fuzz"]["cases"]}
    assert schema_cats == {
        "manifest_structure",
        "dag_topology",
        "opaque_s0_leaf",
        "ast_safety_and_injection",
        "entry_point_airlock",
        "input_boundary",
    }

    # Verify Suite B exercised ed25519 downgrade with DEPRECATED_ALG_BLOCKED
    ed_cases = [c for c in report["pqc_tamper_fuzz"]["cases"] if c["category"] == "alg_downgrade_ed25519"]
    assert len(ed_cases) == 1
    assert ed_cases[0]["rejected"] is True
    assert ed_cases[0]["verifier_error"] == "DEPRECATED_ALG_BLOCKED"


def test_cli_direct_invocation_and_plain_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack_dir = tmp_path / "pack_dir"
    _write_sample_pack(pack_dir)
    rc = main([str(pack_dir), "--seed", "7", "--cases", "6"])
    assert rc == 0

    out = capsys.readouterr().out
    assert "PASS (FAIL-CLOSED)" in out
    assert "sha384:" in out
    assert "ETA" not in out


def test_deterministic_report_digest_for_identical_seed(tmp_path: Path) -> None:
    manifest_path = _write_sample_pack(tmp_path / "det_pack")
    r1 = run_fuzz_audit(str(manifest_path), seed=99, cases=6)
    r2 = run_fuzz_audit(str(manifest_path), seed=99, cases=6)
    r3 = run_fuzz_audit(str(manifest_path), seed=100, cases=6)

    assert r1["ok"] is True
    assert r2["ok"] is True
    assert r1["report_digest_sha384"] == r2["report_digest_sha384"]
    assert r1["report_digest_sha384"] != r3["report_digest_sha384"]


def test_depot_uri_resolution_with_registry_root(tmp_path: Path) -> None:
    ns_dir = tmp_path / "custom_ns"
    _write_sample_pack(ns_dir, pack_id="uri-pack")
    report = run_fuzz_audit(
        "depot://custom/uri-pack",
        registry_roots=[("custom", ns_dir)],
        seed=42,
        cases=6,
    )
    assert report["ok"] is True
    assert report["pack"] == "uri-pack"


def test_airlock_rejects_path_traversal(capsys: pytest.CaptureFixture[str]) -> None:
    traversal = "../" + "secret_pack.smartscript.json"
    rc = main(["fuzz", traversal, "--json"])
    assert rc == 1
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
    assert "ENTRY_POINT_AIRLOCK" in err["error"]


def test_presigned_envelope_with_external_public_key(tmp_path: Path) -> None:
    pack_dir = tmp_path / "signed_pack"
    manifest_path = _write_sample_pack(pack_dir, pack_id="signed-demo")
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    receipt = rotate_signing_epoch(key_dir, current_epoch=0, alg=DEFAULT_PQC_ALG)
    key_id = receipt["key_id"]
    pk_path = key_dir / f"{key_id}.pk.json"
    sk_data = json.loads((key_dir / f"{key_id}.sk.json").read_text(encoding="utf-8"))

    import base64

    sk_bytes = base64.b64decode(sk_data["secret_key_b64"].encode("ascii"))
    raw_bytes = manifest_path.read_bytes()
    env = sign_pack_envelope(raw_bytes, secret_key=sk_bytes, key_id=key_id, deterministic=True)
    sidecar = manifest_path.with_suffix(manifest_path.suffix + ".envelope.json")
    sidecar.write_text(json.dumps(env.to_dict(), indent=2), encoding="utf-8")

    report = run_fuzz_audit(
        str(manifest_path),
        seed=11,
        cases=6,
        public_key_path=pk_path,
    )
    assert report["ok"] is True
    assert report["baseline_ok"] is True
    assert report["pqc_tamper_fuzz"]["ephemeral_keypair"] is False
    assert report["pqc_tamper_fuzz"]["key_id"] == key_id


def test_detects_fail_open_in_schema_and_pqc_suites(tmp_path: Path) -> None:
    manifest_path = _write_sample_pack(tmp_path / "fail_open_pack")

    def _leaky_schema_validator(category: str, _payload: dict[str, Any]) -> tuple[bool, str]:
        if category == "opaque_s0_leaf":
            return False, "LEAKY_ACCEPT"
        return True, "rejected"

    def _leaky_envelope_verifier(
        _payload: Any,
        _env: Any,
        _pk: bytes,
    ) -> PackEnvelopeVerificationResult:
        return PackEnvelopeVerificationResult(ok=True, error=None, alg=DEFAULT_PQC_ALG)

    report = run_fuzz_audit(
        str(manifest_path),
        seed=42,
        cases=6,
        schema_validator=_leaky_schema_validator,
        envelope_verifier=_leaky_envelope_verifier,
    )
    assert report["ok"] is False
    assert report["baseline_ok"] is True
    assert report["schema_fuzz"]["fail_open_count"] == 1
    assert report["pqc_tamper_fuzz"]["fail_open_count"] == 6
    assert report["fail_open_count"] == 7
    assert len(report["fail_open_findings"]) == 7


def test_baseline_verification_failure_exits_nonzero(tmp_path: Path) -> None:
    manifest_path = _write_sample_pack(tmp_path / "bad_baseline_pack")

    def _always_fail_verifier(
        _payload: Any,
        _env: Any,
        _pk: bytes,
    ) -> PackEnvelopeVerificationResult:
        return PackEnvelopeVerificationResult(ok=False, error="BASELINE_BROKEN", alg=DEFAULT_PQC_ALG)

    report = run_fuzz_audit(
        str(manifest_path),
        seed=42,
        cases=4,
        envelope_verifier=_always_fail_verifier,
    )
    assert report["baseline_ok"] is False
    assert report["ok"] is False
    assert report["pqc_tamper_fuzz"]["baseline_error"] == "BASELINE_BROKEN"
