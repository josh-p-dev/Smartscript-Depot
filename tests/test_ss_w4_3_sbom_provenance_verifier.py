"""Adversarial falsification tests for CycloneDX SBOM & SLSA provenance gate."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from smartscript_depot.verification.contribution_gate import (
    DEFAULT_TARGET_REPO,
    compute_pack_sha256,
    verify_contribution,
)
from smartscript_depot.verification.sbom_provenance_verifier import (
    CYCLONEDX_BOM_FORMAT,
    verify_cyclonedx_sbom,
    verify_sbom_and_provenance,
    verify_slsa_provenance,
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _make_valid_pack_dict() -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2.1",
        "name": "sample-sbom-pack",
        "version": "1.0.0",
        "description": "Sample pack for SBOM and SLSA provenance gate tests.",
        "nodes": [
            {
                "id": "step_a",
                "gear": "S0",
                "op": "noop",
                "effects": ["pure"],
                "taint_in": [],
                "taint_out": [],
                "max_retries": 0,
                "timeout_ms": 1000,
            }
        ],
        "edges": [],
    }


def _make_valid_sbom(
    pack_name: str,
    pack_bytes: bytes,
    *,
    bom_format: str = CYCLONEDX_BOM_FORMAT,
    include_sha384: bool = True,
) -> dict[str, Any]:
    hashes = [{"alg": "SHA-256", "content": _sha256(pack_bytes)}]
    if include_sha384:
        hashes.append({"alg": "SHA-384", "content": _sha384(pack_bytes)})
    return {
        "bomFormat": bom_format,
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "file",
                "bom-ref": pack_name,
                "name": pack_name,
                "purl": f"pkg:smartscript/{pack_name}@1.0.0",
                "hashes": hashes,
            }
        ],
        "dependencies": [{"ref": pack_name, "dependsOn": []}],
    }


def _make_valid_provenance(
    pack_name: str,
    pack_bytes: bytes,
    *,
    predicate_type: str = "https://slsa.dev/provenance/v1",
    include_sha384: bool = True,
) -> dict[str, Any]:
    digest: dict[str, str] = {"sha256": _sha256(pack_bytes)}
    if include_sha384:
        digest["sha384"] = _sha384(pack_bytes)
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": pack_name, "digest": digest}],
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": {"buildType": "https://example.invalid/smartscript/v1"},
            "runDetails": {"builder": {"id": "https://example.invalid/builder/v1"}},
        },
    }


def _make_valid_consent(pack_path: Path, source_repo: str = "acme/packs") -> dict[str, Any]:
    sha = compute_pack_sha256(pack_path)
    return {
        "source_repo_name": source_repo,
        "target_repo": DEFAULT_TARGET_REPO,
        "pack_sha256": sha,
        "consent_phrase": (
            f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo} TO {DEFAULT_TARGET_REPO}"
        ),
    }


def _write_behavioral_test(path: Path) -> None:
    path.write_text(
        "def test_real_behavior():\n"
        "    values = [1, 2, 3]\n"
        "    assert sum(values) == 6\n",
        encoding="utf-8",
    )


def test_valid_cyclonedx_sbom_and_slsa_v1_passes(tmp_path: Path) -> None:
    pack_path = tmp_path / "pack.json"
    pack_bytes = json.dumps(_make_valid_pack_dict(), indent=2).encode("utf-8")
    pack_path.write_bytes(pack_bytes)

    sbom = _make_valid_sbom(pack_path.name, pack_bytes, include_sha384=True)
    prov = _make_valid_provenance(pack_path.name, pack_bytes, include_sha384=True)

    report = verify_sbom_and_provenance(sbom, prov, artifacts_root=tmp_path)
    assert report.valid is True
    assert report.findings == ()
    assert report.verified_components == ("pack.json",)
    assert report.verified_subjects == ("pack.json",)
    assert report.bom_format == CYCLONEDX_BOM_FORMAT
    assert report.predicate_type == "https://slsa.dev/provenance/v1"
    as_dict = report.to_dict()
    assert as_dict["valid"] is True
    assert as_dict["verified_components"] == ["pack.json"]


def test_valid_slsa_v02_provenance_passes(tmp_path: Path) -> None:
    pack_path = tmp_path / "pack.json"
    pack_bytes = b'{"ok": true}\n'
    pack_path.write_bytes(pack_bytes)

    sbom = _make_valid_sbom(pack_path.name, pack_bytes, include_sha384=False)
    prov = _make_valid_provenance(
        pack_path.name,
        pack_bytes,
        predicate_type="https://slsa.dev/provenance/v0.2",
        include_sha384=False,
    )

    report = verify_sbom_and_provenance(sbom, prov, artifacts_root=tmp_path)
    assert report.valid is True
    assert report.predicate_type == "https://slsa.dev/provenance/v0.2"
    assert report.verified_subjects == ("pack.json",)


def test_one_byte_subject_digest_mismatch_fails_closed(tmp_path: Path) -> None:
    pack_bytes = b'{"version": "1.0.0"}\n'
    tampered_bytes = b'{"version": "1.0.1"}\n'
    prov = _make_valid_provenance("pack.json", pack_bytes, include_sha384=False)

    findings, verified, predicate_type = verify_slsa_provenance(
        prov,
        expected_subjects={"pack.json": tampered_bytes},
    )
    assert predicate_type == "https://slsa.dev/provenance/v1"
    assert verified == ()
    assert any(f.code == "SUBJECT_DIGEST_MISMATCH" for f in findings)


def test_component_hash_mismatch_sha256_and_sha384_fails_closed() -> None:
    original = b"original-pack-content"
    tampered = b"tampered-pack-content"
    sbom = _make_valid_sbom("pack.json", original, include_sha384=True)

    findings, verified = verify_cyclonedx_sbom(
        sbom,
        artifact_bytes={"pack.json": tampered},
    )
    assert verified == ()
    mismatch_findings = [f for f in findings if f.code == "COMPONENT_HASH_MISMATCH"]
    assert len(mismatch_findings) == 2
    assert any("SHA-256" in f.message for f in mismatch_findings)
    assert any("SHA-384" in f.message for f in mismatch_findings)


def test_missing_component_artifact_fails_closed(tmp_path: Path) -> None:
    sbom = _make_valid_sbom("missing.json", b"missing-content", include_sha384=False)
    findings, verified = verify_cyclonedx_sbom(sbom, artifacts_root=tmp_path)
    assert verified == ()
    assert any(f.code == "MISSING_COMPONENT_ARTIFACT" for f in findings)


def test_path_traversal_in_component_name_fails_closed(tmp_path: Path) -> None:
    secret_file = tmp_path / "outside.txt"
    secret_bytes = b"outside-root-secret"
    secret_file.write_bytes(secret_bytes)

    sub_root = tmp_path / "sandbox"
    sub_root.mkdir()
    sbom = _make_valid_sbom("../outside.txt", secret_bytes, include_sha384=False)

    findings, verified = verify_cyclonedx_sbom(sbom, artifacts_root=sub_root)
    assert verified == ()
    assert any(f.code == "MISSING_COMPONENT_ARTIFACT" for f in findings)


def test_invalid_bom_format_fails_closed() -> None:
    payload = b"hello"
    sbom = _make_valid_sbom("pack.json", payload, bom_format="SPDX", include_sha384=False)
    findings, _ = verify_cyclonedx_sbom(sbom, artifact_bytes={"pack.json": payload})
    assert any(f.code == "INVALID_BOM_FORMAT" for f in findings)


def test_invalid_slsa_predicate_type_fails_closed() -> None:
    payload = b"hello"
    prov = _make_valid_provenance(
        "pack.json",
        payload,
        predicate_type="https://example.invalid/unknown/v9",
        include_sha384=False,
    )
    findings, _, _ = verify_slsa_provenance(prov, artifact_bytes={"pack.json": payload})
    assert any(f.code == "INVALID_SLSA_PREDICATE_TYPE" for f in findings)


def test_undeclared_external_dependency_rejected() -> None:
    payload = b"pack-bytes"
    sbom = {
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": "1.5",
        "components": [
            {
                "type": "file",
                "bom-ref": "pack.json",
                "name": "pack.json",
                "hashes": [{"alg": "SHA-256", "content": _sha256(payload)}],
            },
            {
                "type": "library",
                "bom-ref": "requests",
                "name": "requests",
                "scope": "required",
                "purl": "pkg:pypi/requests@2.32.3",
                "hashes": [{"alg": "SHA-256", "content": _sha256(b"req")}],
            },
        ],
        "dependencies": [
            {"ref": "pack.json", "dependsOn": ["undeclared-ghost-dep"]},
        ],
    }

    findings, _ = verify_cyclonedx_sbom(
        sbom,
        artifact_bytes={"pack.json": payload, "requests": b"req"},
        allow_external_deps=False,
    )
    ext_findings = [f for f in findings if f.code == "UNDECLARED_EXTERNAL_DEPENDENCY"]
    assert len(ext_findings) >= 2
    assert any(f.component == "requests" for f in ext_findings)
    assert any(f.component == "undeclared-ghost-dep" for f in ext_findings)


def test_contribution_gate_wiring_optional_required_pass_and_tamper(tmp_path: Path) -> None:
    pack_path = tmp_path / "pack.json"
    pack_bytes = json.dumps(_make_valid_pack_dict(), indent=2).encode("utf-8")
    pack_path.write_bytes(pack_bytes)

    test_path = tmp_path / "test_pack.py"
    _write_behavioral_test(test_path)

    consent_path = tmp_path / "pack.consent.json"
    consent_path.write_text(
        json.dumps(_make_valid_consent(pack_path), indent=2),
        encoding="utf-8",
    )

    # 1. Optional omitted preserves existing PASS behavior.
    baseline = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
    )
    assert baseline.ok is True
    assert baseline.findings == ()

    # 2. require_sbom_provenance=True without bundle fails closed.
    missing_bundle = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        require_sbom_provenance=True,
    )
    assert missing_bundle.ok is False
    codes = {f.code for f in missing_bundle.findings if f.gate == "sbom_provenance"}
    assert "MISSING_SBOM_FILE" in codes
    assert "MISSING_PROVENANCE_FILE" in codes

    # 3. Valid pack + test + consent + valid SBOM + valid SLSA provenance passes all 5 gates.
    sbom_path = tmp_path / "pack.sbom.json"
    sbom_path.write_text(
        json.dumps(_make_valid_sbom(pack_path.name, pack_bytes), indent=2),
        encoding="utf-8",
    )
    prov_path = tmp_path / "pack.provenance.json"
    prov_path.write_text(
        json.dumps(_make_valid_provenance(pack_path.name, pack_bytes), indent=2),
        encoding="utf-8",
    )

    full_pass = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        sbom_data=sbom_path,
        provenance_data=prov_path,
        require_sbom_provenance=True,
    )
    assert full_pass.ok is True
    assert full_pass.findings == ()
    assert str(sbom_path) in full_pass.checked_files
    assert str(prov_path) in full_pass.checked_files

    # 4. Partial bundle (only SBOM or only provenance) fails closed.
    only_sbom = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        sbom_data=sbom_path,
    )
    assert only_sbom.ok is False
    assert any(
        f.gate == "sbom_provenance" and f.code == "MISSING_PROVENANCE_FILE"
        for f in only_sbom.findings
    )

    only_prov = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        provenance_data=prov_path,
    )
    assert only_prov.ok is False
    assert any(
        f.gate == "sbom_provenance" and f.code == "MISSING_SBOM_FILE"
        for f in only_prov.findings
    )

    # 5. Tampered SLSA provenance fails closed under gate="sbom_provenance".
    tampered_prov = _make_valid_provenance(pack_path.name, b"tampered-bytes")
    tampered_report = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        sbom_data=sbom_path,
        provenance_data=tampered_prov,
        require_sbom_provenance=True,
    )
    assert tampered_report.ok is False
    assert any(
        f.gate == "sbom_provenance" and f.code == "SUBJECT_DIGEST_MISMATCH"
        for f in tampered_report.findings
    )
