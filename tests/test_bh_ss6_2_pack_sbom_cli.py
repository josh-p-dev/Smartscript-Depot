"""Behavioral and CLI tests for the deterministic pack SBOM emitter (BH-SS6-2)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.sbom_cli import (
    CYCLONEDX_BOM_FORMAT,
    CYCLONEDX_SPEC_VERSION,
    SBOM_DIGEST_ALG,
    PackSBOMError,
    build_pack_sbom,
    format_sbom_json,
    main,
)
from smartscript_depot.security.spdx_license_auditor import (
    SPDXLicensePolicy,
    extract_spdx_license_ids,
    validate_spdx_expression,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    PackEnvelopeV2,
    compute_payload_digest,
)
from smartscript_depot.verification.sbom_provenance_verifier import (
    verify_cyclonedx_sbom,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ROUTER_MAX_LOC = 250


def _make_pack(
    *,
    pack_id: str = "community/demo-pack",
    version: str = "1.2.3",
    license_expr: str | None = "MIT OR Apache-2.0",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "pack_id": pack_id,
        "version": version,
        "steps": [
            {"id": "s0", "kind": "det", "params": {"action": "run"}, "depends_on": []},
        ],
    }
    if license_expr is not None:
        data["license"] = license_expr
    if extra:
        data.update(extra)
    return data


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _props_dict(obj: dict[str, Any]) -> dict[str, str]:
    return {item["name"]: item["value"] for item in obj.get("properties", [])}


def test_spdx_helper_exports_extract_and_validate() -> None:
    valid, detail, ids = validate_spdx_expression("Apache-2.0 WITH LLVM-exception OR MIT")
    assert valid is True
    assert "MIT" in ids
    assert "Apache-2.0" in ids
    assert "Apache-2.0 WITH LLVM-exception" in ids
    assert "WITH" in detail

    assert extract_spdx_license_ids("GPL-2.0+ AND BSD-3-Clause") == ("BSD-3-Clause", "GPL-2.0+")

    bad_valid, bad_reason, bad_ids = validate_spdx_expression("MIT AND")
    assert bad_valid is False
    assert bad_reason
    assert bad_ids == ()

    empty_valid, empty_reason, empty_ids = validate_spdx_expression("   ")
    assert empty_valid is False
    assert empty_reason
    assert empty_ids == ()


def test_single_pack_sbom_determinism_and_verifier_roundtrip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(
        tmp_path / "demo.smartscript.json",
        _make_pack(pack_id="community/demo-pack", version="2.0.0", license_expr="MIT"),
    )
    raw_bytes = pack_path.read_bytes()
    expected_sha384 = hashlib.sha384(raw_bytes).hexdigest()

    exit_1 = main([str(pack_path), "--json"])
    out_1 = capsys.readouterr().out
    exit_2 = main([str(pack_path), "--json"])
    out_2 = capsys.readouterr().out

    assert exit_1 == 0
    assert exit_2 == 0
    assert out_1 == out_2  # Byte-for-byte deterministic

    sbom = json.loads(out_1)
    assert sbom["bomFormat"] == CYCLONEDX_BOM_FORMAT
    assert sbom["specVersion"] == CYCLONEDX_SPEC_VERSION
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert len(sbom["components"]) == 1

    comp = sbom["components"][0]
    assert comp["name"] == "community/demo-pack"
    assert comp["version"] == "2.0.0"
    assert comp["hashes"] == [{"alg": SBOM_DIGEST_ALG, "content": expected_sha384}]
    assert comp["licenses"] == [{"expression": "MIT"}]

    props = _props_dict(comp)
    assert props["smartscript:spdx:valid"] == "true"
    assert props["smartscript:spdx:ids"] == "MIT"
    assert props["smartscript:provenance:status"] == "unsigned"

    # Cross-check with the existing CycloneDX verifier.
    findings, verified = verify_cyclonedx_sbom(sbom, artifacts_root=tmp_path)
    assert findings == ()
    assert verified == ("community/demo-pack",)


def test_directory_sbom_sorted_components_and_output_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "packs"
    _write_json(packs_dir / "z_last.json", _make_pack(pack_id="org/zeta", version="1.0.0", license_expr="MIT"))
    _write_json(
        packs_dir / "nested" / "a_first.json",
        _make_pack(pack_id="org/alpha", version="0.1.0", license_expr="Apache-2.0"),
    )
    _write_json(
        packs_dir / "m_mid.json",
        _make_pack(pack_id="org/middle", version="3.0.0", license_expr="BSD-3-Clause"),
    )

    out_file = tmp_path / "out" / "nested" / "bom.cdx.json"
    code = main([str(packs_dir), "--output", str(out_file)])
    summary_out = capsys.readouterr().out

    assert code == 0
    assert out_file.is_file()
    assert "Pack SBOM Summary" in summary_out
    assert "org/alpha@0.1.0" in summary_out
    assert "SHA-384:" in summary_out

    disk_text = out_file.read_text(encoding="utf-8")
    sbom_from_disk = json.loads(disk_text)
    names = [comp["name"] for comp in sbom_from_disk["components"]]
    assert names == ["org/alpha", "org/middle", "org/zeta"]

    sbom_direct, _ = build_pack_sbom(packs_dir)
    assert disk_text == format_sbom_json(sbom_direct)


def test_envelope_provenance_matched_mismatch_deprecated_and_malformed(tmp_path: Path) -> None:
    # 1. Detached sidecar envelope with matching SHA-384 payload digest.
    matched_pack = _make_pack(pack_id="org/signed-ok", license_expr="MIT")
    matched_path = _write_json(tmp_path / "signed_ok.json", matched_pack)
    matched_digest = compute_payload_digest(matched_path.read_bytes(), digest_alg="sha384")
    matched_env = PackEnvelopeV2(
        alg=DEFAULT_PQC_ALG,
        digest_alg="sha384",
        payload_digest=matched_digest,
        key_id="release-key-01",
        signature_b64="AAAA",
        created_utc="2027-01-01T00:00:00Z",
    )
    _write_json(tmp_path / "signed_ok.envelope.json", matched_env.to_dict())

    # 2. Embedded envelope with mismatched digest.
    mismatch_pack = _make_pack(
        pack_id="org/signed-bad",
        license_expr="MIT",
        extra={
            "envelope": PackEnvelopeV2(
                alg=DEFAULT_PQC_ALG,
                digest_alg="sha384",
                payload_digest="0" * 96,
                key_id="release-key-02",
                signature_b64="BBBB",
                created_utc="2027-01-01T00:00:00Z",
            ).to_dict()
        },
    )
    _write_json(tmp_path / "signed_bad.json", mismatch_pack)

    # 3. Deprecated ed25519 envelope.
    deprecated_pack = _make_pack(
        pack_id="org/legacy-ed25519",
        license_expr="MIT",
        extra={
            "envelope": {
                "schema_version": "2.0",
                "alg": "ed25519",
                "digest_alg": "sha384",
                "payload_digest": "a" * 96,
                "key_id": "legacy-key",
                "signature_b64": "CCCC",
            }
        },
    )
    _write_json(tmp_path / "legacy.json", deprecated_pack)

    # 4. Malformed envelope field.
    malformed_pack = _make_pack(
        pack_id="org/malformed-env",
        license_expr="MIT",
        extra={"envelope": "not-an-object"},
    )
    _write_json(tmp_path / "malformed.json", malformed_pack)

    sbom, _ = build_pack_sbom(tmp_path)
    by_name = {c["name"]: _props_dict(c) for c in sbom["components"]}

    assert by_name["org/signed-ok"]["smartscript:provenance:status"] == "envelope-digest-matched"
    assert by_name["org/signed-ok"]["smartscript:provenance:key-id"] == "release-key-01"
    assert by_name["org/signed-ok"]["smartscript:provenance:alg"] == DEFAULT_PQC_ALG

    assert by_name["org/signed-bad"]["smartscript:provenance:status"] == "envelope-digest-mismatch"
    assert by_name["org/legacy-ed25519"]["smartscript:provenance:status"] == "envelope-deprecated-alg"
    assert by_name["org/malformed-env"]["smartscript:provenance:status"] == "envelope-malformed"


def test_summary_mode_and_policy_enforcement(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(
        tmp_path / "policy_pack.json",
        _make_pack(pack_id="org/copyleft-pack", version="1.0.0", license_expr="AGPL-3.0-only"),
    )
    policy_path = _write_json(
        tmp_path / "spdx_policy.json",
        {
            "allowed_licenses": ["MIT", "Apache-2.0"],
            "denied_licenses": ["AGPL-3.0-only"],
            "org_allowed_licenses": {"special-org": ["MIT", "AGPL-3.0-only"]},
        },
    )

    fail_code = main([str(pack_path), "--policy", str(policy_path), "--summary"])
    fail_out = capsys.readouterr().out
    assert fail_code == 1
    assert "License Policy: FAIL" in fail_out
    assert "AGPL-3.0-only" in fail_out

    # Inline allow/deny check passes for MIT.
    mit_path = _write_json(
        tmp_path / "mit_pack.json",
        _make_pack(pack_id="org/mit-pack", version="1.0.0", license_expr="MIT"),
    )
    pass_code = main([str(mit_path), "--allow-license", "MIT", "--summary"])
    pass_out = capsys.readouterr().out
    assert pass_code == 0
    assert "License Policy: PASS" in pass_out
    assert "SPDX All Valid: true" in pass_out

    # Org override allows when not globally denied.
    gpl_path = _write_json(
        tmp_path / "gpl_pack.json",
        _make_pack(pack_id="org/gpl-pack", version="1.0.0", license_expr="GPL-3.0-only"),
    )
    org_policy = SPDXLicensePolicy(
        allowed_licenses=frozenset({"MIT"}),
        org_allowed_licenses={"research-org": frozenset({"GPL-3.0-only"})},
    )
    _, receipt = build_pack_sbom(gpl_path, policy=org_policy, org_id="research-org")
    assert receipt is not None
    assert receipt.compliant is True


def test_strict_spdx_and_fail_closed_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Invalid SPDX: non-strict succeeds and flags invalid; strict fails closed.
    bad_spdx = _write_json(
        tmp_path / "bad_spdx.json",
        _make_pack(pack_id="org/bad-spdx", license_expr="MIT AND"),
    )
    non_strict_sbom, _ = build_pack_sbom(bad_spdx, strict_spdx=False)
    assert _props_dict(non_strict_sbom["components"][0])["smartscript:spdx:valid"] == "false"

    strict_code = main([str(bad_spdx), "--strict"])
    strict_err = capsys.readouterr().err
    assert strict_code == 1
    assert "Invalid or missing SPDX" in strict_err

    # Missing path.
    assert main([str(tmp_path / "nonexistent.json")]) == 1
    assert "Path not found" in capsys.readouterr().err

    # Malformed JSON.
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{broken", encoding="utf-8")
    assert main([str(corrupt)]) == 1
    assert "Failed to read/parse" in capsys.readouterr().err

    # Non-object root JSON.
    arr_file = _write_json(tmp_path / "array.json", ["not", "an", "object"])
    with pytest.raises(PackSBOMError, match="root must be an object"):
        build_pack_sbom(arr_file)

    # Empty directory.
    empty_dir = tmp_path / "empty_packs"
    empty_dir.mkdir()
    assert main([str(empty_dir)]) == 1
    assert "No pack JSON files found" in capsys.readouterr().err


def test_optional_timestamp_is_utc_and_default_omits_it(tmp_path: Path) -> None:
    pack_path = _write_json(tmp_path / "ts.json", _make_pack(pack_id="org/ts-pack", license_expr="MIT"))

    sbom_default, _ = build_pack_sbom(pack_path)
    assert "timestamp" not in sbom_default["metadata"]

    sbom_with_ts, _ = build_pack_sbom(pack_path, include_timestamp=True)
    ts_str = sbom_with_ts["metadata"]["timestamp"]
    parsed = datetime.fromisoformat(ts_str)
    assert parsed.tzinfo == UTC


def test_repo_invariants_zero_coupling_and_router_ceiling() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    assert len(router_path.read_text(encoding="utf-8").splitlines()) <= ROUTER_MAX_LOC

    sbom_cli_path = REPO_ROOT / "src" / "smartscript_depot" / "bridge" / "sbom_cli.py"
    forbidden = "fractal" + "pus"
    source_lines = sbom_cli_path.read_text(encoding="utf-8").splitlines()
    assert not any(
        line.lstrip().startswith(("import ", "from ")) and forbidden in line
        for line in source_lines
    )
