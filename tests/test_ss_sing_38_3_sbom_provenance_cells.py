"""Behavioral and adversarial tests for SS-SING-38-3 (#602) SBOM provenance cells.

Covers:
1. Public API parity, cell layout, and facade LOC ceiling (<= 450 LOC).
2. Pure Python 3.11+ stdlib check, zero fractalpus imports, zero broad silent catches.
3. Byte-identical SHA-384 receipts and deterministic report serialization.
4. Adversarial fail-closed verification: tampered package checksums, missing
   document/component/subject identifiers (including SPDX-format docs rejected by
   CycloneDX format check), unverified external dependencies, path traversal,
   malformed JSON/inputs, and hash algorithm downgrades.

Note: ``sbom_provenance_verifier`` implements CycloneDX SBOM and SLSA v1/v0.2
provenance verification (not SPDX ``SPDXID`` document parsing). Tests assert
honest fail-closed rejection when SPDX-labelled or ID-less documents are supplied.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from smartscript_depot.verification import sbom_provenance_verifier as facade
from smartscript_depot.verification._sbom_provenance_cells import (
    attestation_eval,
    receipt_models,
    spdx_parser,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIF_DIR = REPO_ROOT / "src" / "smartscript_depot" / "verification"
FACADE_PATH = VERIF_DIR / "sbom_provenance_verifier.py"
CELLS_DIR = VERIF_DIR / "_sbom_provenance_cells"

_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_INVENTED_CAP_RE = re.compile(
    r"\b(?:HARD_CAP_[A-Z0-9_]+|MAX_WORKERS|MAX_TABS|clamp_[a-z_]*concurrency)\b"
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _make_cyclonedx_sbom(
    name: str,
    payload: bytes,
    *,
    bom_format: str | None = facade.CYCLONEDX_BOM_FORMAT,
    include_sha384: bool = True,
    extra_components: list[dict[str, Any]] | None = None,
    dependencies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    hashes = [{"alg": "SHA-256", "content": _sha256(payload)}]
    if include_sha384:
        hashes.append({"alg": "SHA-384", "content": _sha384(payload)})
    components: list[dict[str, Any]] = [
        {
            "type": "file",
            "bom-ref": name,
            "name": name,
            "version": "1.0.0",
            "purl": f"pkg:smartscript/{name}@1.0.0",
            "hashes": hashes,
        }
    ]
    if extra_components:
        components.extend(extra_components)
    doc: dict[str, Any] = {
        "specVersion": "1.5",
        "version": 1,
        "components": components,
        "dependencies": (
            [{"ref": name, "dependsOn": []}] if dependencies is None else dependencies
        ),
    }
    if bom_format is not None:
        doc["bomFormat"] = bom_format
    return doc


def _make_slsa_provenance(
    name: str,
    payload: bytes,
    *,
    predicate_type: str = "https://slsa.dev/provenance/v1",
    include_sha384: bool = True,
) -> dict[str, Any]:
    digest: dict[str, str] = {"sha256": _sha256(payload)}
    if include_sha384:
        digest["sha384"] = _sha384(payload)
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": name, "digest": digest}],
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": {"buildType": "https://example.invalid/smartscript/v1"},
            "runDetails": {"builder": {"id": "https://example.invalid/builder/v1"}},
        },
    }


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _make_pqc_dual_sig_envelope(digest_hex: str) -> dict[str, Any]:
    return {
        "schema_version": "pqc_dual_sig.v1",
        "digest_alg": "sha384",
        "payload_digest": digest_hex,
        "ed25519_payload_digest": digest_hex,
        "slh_dsa_payload_digest": digest_hex,
        "ed25519_signature_b64": base64.b64encode(b"E" * 64).decode("ascii"),
        "slh_dsa_signature_b64": base64.b64encode(b"S" * 128).decode("ascii"),
        "slh_dsa_alg": "slh-dsa-shake-256f",
        "ed25519_key_id": "ed25519-key-01",
        "slh_dsa_key_id": "slh-dsa-key-01",
        "created_utc": "2026-01-01T00:00:00Z",
    }


def test_facade_loc_ceiling_and_cell_layout() -> None:
    facade_lines = FACADE_PATH.read_text(encoding="utf-8").splitlines()
    assert len(facade_lines) <= 450, f"Facade exceeded 450 LOC: {len(facade_lines)}"

    expected_cells = {
        "__init__.py",
        "spdx_parser.py",
        "attestation_eval.py",
        "receipt_models.py",
    }
    actual_cells = {p.name for p in CELLS_DIR.glob("*.py")}
    assert expected_cells == actual_cells


def test_facade_reexports_all_public_and_compat_symbols() -> None:
    expected_public = {
        "CYCLONEDX_BOM_FORMAT",
        "SLSA_PROVENANCE_PREDICATE_TYPES",
        "SUPPORTED_HASH_ALGORITHMS",
        "ProvenanceCrossCheckInput",
        "ProvenanceCrossCheckReceipt",
        "SupplyChainFinding",
        "SupplyChainVerificationReport",
        "crosscheck_offline_provenance",
        "crosscheck_sbom_provenance_bundle",
        "verify_cyclonedx_sbom",
        "verify_sbom_and_provenance",
        "verify_slsa_provenance",
    }
    assert expected_public == set(facade.__all__)
    for name in expected_public:
        assert hasattr(facade, name), f"Missing public symbol: {name}"

    # Identity checks: facade delegates directly to decomposed cells.
    assert facade.CYCLONEDX_BOM_FORMAT == receipt_models.CYCLONEDX_BOM_FORMAT
    assert facade.SupplyChainFinding is receipt_models.SupplyChainFinding
    assert facade.SupplyChainVerificationReport is receipt_models.SupplyChainVerificationReport
    assert facade._load_json_mapping is spdx_parser._load_json_mapping
    assert facade._parse_component_hashes is spdx_parser._parse_component_hashes
    assert facade._parse_subject_digests is spdx_parser._parse_subject_digests
    assert facade._check_dependency_refs is spdx_parser._check_dependency_refs
    assert facade._read_safe_artifact is spdx_parser._read_safe_artifact
    assert facade._compute_digest is attestation_eval._compute_digest
    assert facade.verify_cyclonedx_sbom is attestation_eval.verify_cyclonedx_sbom
    assert facade.verify_slsa_provenance is attestation_eval.verify_slsa_provenance
    assert facade.verify_sbom_and_provenance is attestation_eval.verify_sbom_and_provenance
    assert facade.crosscheck_sbom_provenance_bundle is attestation_eval.crosscheck_sbom_provenance_bundle


def test_cells_and_facade_are_pure_stdlib_hygienic_and_no_silent_broad_except() -> None:
    stdlib_names = sys.stdlib_module_names
    targets = [FACADE_PATH, *sorted(CELLS_DIR.glob("*.py"))]
    assert len(targets) == 5

    for path in targets:
        source = path.read_text(encoding="utf-8")
        assert _INVENTED_CAP_RE.search(source) is None, f"Invented cap in {path.name}"
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top != "fractalpus", f"Forbidden fractalpus import in {path.name}"
                    assert top in stdlib_names or top == "smartscript_depot", (
                        f"Non-stdlib import {alias.name!r} in {path.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                assert top != "fractalpus", f"Forbidden fractalpus import in {path.name}"
                assert top in stdlib_names or top == "smartscript_depot", (
                    f"Non-stdlib import {node.module!r} in {path.name}"
                )
            elif isinstance(node, ast.ExceptHandler):
                exc_name = node.type.id if isinstance(node.type, ast.Name) else None
                assert exc_name not in {"Exception", "BaseException"}, (
                    f"Broad exception handler in {path.name}"
                )


def test_byte_identical_sha384_receipts_and_deterministic_report(tmp_path: Path) -> None:
    pack_name = "demo-bundle.tar.gz"
    payload = b'{"schema_version":"smartscript.v2.1","name":"demo"}\n'
    expected_sha384 = _sha384(payload)
    assert _SHA384_HEX_RE.match(expected_sha384)

    pack_path = tmp_path / pack_name
    pack_path.write_bytes(payload)

    sbom = _make_cyclonedx_sbom(pack_name, payload, include_sha384=True)
    prov = _make_slsa_provenance(pack_name, payload, include_sha384=True)
    sbom_path = tmp_path / "sbom.json"
    prov_path = tmp_path / "prov.json"
    sbom_path.write_text(json.dumps(sbom), encoding="utf-8")
    prov_path.write_text(json.dumps(prov), encoding="utf-8")

    # Identical canonical report bytes whether fed mappings or files.
    report_mem = facade.verify_sbom_and_provenance(
        sbom, prov, artifact_bytes={pack_name: payload}
    )
    report_disk = facade.verify_sbom_and_provenance(
        sbom_path, prov_path, artifacts_root=tmp_path
    )
    assert report_mem.valid is True
    assert report_disk.valid is True
    assert _canonical_json_bytes(report_mem.to_dict()) == _canonical_json_bytes(
        report_disk.to_dict()
    )

    # Identical canonical SHA-384 receipt bytes across repeated runs and sources.
    pqc_env = _make_pqc_dual_sig_envelope(expected_sha384)
    receipt_mem = facade.crosscheck_sbom_provenance_bundle(
        sbom,
        prov,
        pqc_dual_sig_envelope=pqc_env,
        bundle_bytes=payload,
        bundle_sha384=expected_sha384,
        artifact_name=pack_name,
    )
    receipt_disk = facade.crosscheck_sbom_provenance_bundle(
        sbom_path,
        prov_path,
        pqc_dual_sig_envelope=pqc_env,
        bundle_bytes=payload,
        bundle_sha384=expected_sha384,
        artifact_name=pack_name,
    )
    assert receipt_mem.consistent is True
    assert receipt_disk.consistent is True
    assert receipt_mem.digest_alg == "SHA-384"
    assert receipt_mem.artifact_sha384 == expected_sha384
    assert receipt_disk.artifact_sha384 == expected_sha384
    mem_dict = receipt_mem.to_dict()
    disk_dict = receipt_disk.to_dict()
    mem_dict.pop("verified_at_utc")
    disk_dict.pop("verified_at_utc")
    assert _canonical_json_bytes(mem_dict) == _canonical_json_bytes(disk_dict)


def test_tampered_package_checksums_fail_closed_with_structured_findings() -> None:
    original = b"deterministic-pack-payload-v1"
    tampered = b"deterministic-pack-payload-v2"
    sbom = _make_cyclonedx_sbom("pack.json", original, include_sha384=True)
    prov = _make_slsa_provenance("pack.json", original, include_sha384=True)

    report = facade.verify_sbom_and_provenance(
        sbom,
        prov,
        artifact_bytes={"pack.json": tampered},
    )
    assert report.valid is False
    assert report.verified_components == ()
    assert report.verified_subjects == ()
    codes = [f.code for f in report.findings]
    assert codes.count("COMPONENT_HASH_MISMATCH") == 2
    assert codes.count("SUBJECT_DIGEST_MISMATCH") == 2
    for finding in report.findings:
        entry = finding.to_dict()
        assert set(entry.keys()) == {"code", "message", "path", "severity", "component"}
        assert entry["severity"] == "error"
        assert entry["component"] == "pack.json"

    # Cross-check with tampered bundle bytes also fails closed on SHA-384 mismatch.
    receipt = facade.crosscheck_sbom_provenance_bundle(
        sbom,
        prov,
        pqc_dual_sig_envelope=_make_pqc_dual_sig_envelope(_sha384(original)),
        bundle_bytes=tampered,
        bundle_sha384=_sha384(original),
        artifact_name="pack.json",
    )
    assert receipt.consistent is False
    assert len(receipt.mismatches) >= 1


def test_missing_spdx_document_ids_and_required_identifiers_fail_closed() -> None:
    payload = b"hello-sbom"

    # 1. SPDX-labelled document without SPDXID / bomFormat=CycloneDX fails closed.
    spdx_without_id = {
        "spdxVersion": "SPDX-2.3",
        "name": "missing-id-doc",
        "packages": [],
    }
    findings_spdx, verified_spdx = facade.verify_cyclonedx_sbom(
        spdx_without_id,
        artifact_bytes={"pack.json": payload},
    )
    assert verified_spdx == ()
    spdx_codes = {f.code for f in findings_spdx}
    assert "INVALID_BOM_FORMAT" in spdx_codes
    assert "INVALID_COMPONENTS_LIST" in spdx_codes

    # 2. Missing bomFormat on otherwise valid CycloneDX payload fails closed.
    no_bom_format = _make_cyclonedx_sbom("pack.json", payload, bom_format=None)
    findings_no_fmt, _ = facade.verify_cyclonedx_sbom(
        no_bom_format,
        artifact_bytes={"pack.json": payload},
    )
    assert any(f.code == "INVALID_BOM_FORMAT" for f in findings_no_fmt)

    # 3. Missing component name / non-mapping component / missing hashes fail closed.
    missing_ids_sbom = {
        "bomFormat": facade.CYCLONEDX_BOM_FORMAT,
        "specVersion": "1.5",
        "components": [
            {"type": "file", "bom-ref": "no-name", "hashes": [{"alg": "SHA-256", "content": _sha256(payload)}]},
            "not-an-object",
            {"type": "file", "name": "no-hash.json", "bom-ref": "no-hash.json"},
        ],
    }
    findings_ids, verified_ids = facade.verify_cyclonedx_sbom(
        missing_ids_sbom,
        artifact_bytes={"no-hash.json": payload},
    )
    assert verified_ids == ()
    id_codes = [f.code for f in findings_ids]
    assert id_codes.count("MISSING_COMPONENT_NAME") == 2
    assert "MISSING_COMPONENT_HASH" in id_codes

    # 4. Missing SLSA subject name / missing digest fail closed.
    bad_prov = {
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [
            {"digest": {"sha384": _sha384(payload)}},
            {"name": "no-digest.json"},
        ],
    }
    prov_findings, prov_verified, _ = facade.verify_slsa_provenance(
        bad_prov, artifact_bytes={"no-digest.json": payload}
    )
    assert prov_verified == ()
    prov_codes = {f.code for f in prov_findings}
    assert "MISSING_SUBJECT_NAME" in prov_codes
    assert "MISSING_SUBJECT_DIGEST" in prov_codes


def test_unverified_external_dependencies_fail_closed() -> None:
    payload = b"internal-pack"
    sbom = _make_cyclonedx_sbom(
        "pack.json",
        payload,
        extra_components=[
            {
                "type": "library",
                "bom-ref": "ext-explicit",
                "name": "ext-explicit",
                "external": True,
                "hashes": [{"alg": "SHA-384", "content": _sha384(b"ext1")}],
            },
            {
                "type": "library",
                "bom-ref": "pypi-dep",
                "name": "pypi-dep",
                "scope": "required",
                "purl": "pkg:pypi/requests@2.32.3",
                "hashes": [{"alg": "SHA-384", "content": _sha384(b"ext2")}],
            },
        ],
        dependencies=[
            {"ref": "pack.json", "dependsOn": ["undeclared-transitive"]},
            {"ref": "ghost-root", "dependsOn": []},
        ],
    )
    findings, verified = facade.verify_cyclonedx_sbom(
        sbom,
        artifact_bytes={
            "pack.json": payload,
            "ext-explicit": b"ext1",
            "pypi-dep": b"ext2",
        },
        allow_external_deps=False,
    )
    assert verified == ("pack.json",)
    ext_components = {
        f.component for f in findings if f.code == "UNDECLARED_EXTERNAL_DEPENDENCY"
    }
    assert ext_components == {
        "ext-explicit",
        "pypi-dep",
        "undeclared-transitive",
        "ghost-root",
    }


def test_path_traversal_and_malformed_inputs_fail_closed(tmp_path: Path) -> None:
    outside = tmp_path / "secret.bin"
    secret_bytes = b"outside-root"
    outside.write_bytes(secret_bytes)
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()

    # Construct synthetic absolute path dynamically for strict public hygiene.
    synth_abs = str(outside)
    for bad_name in ("../secret.bin", "a\x00b", synth_abs):
        assert facade._read_safe_artifact(sandbox, bad_name) is None

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    list_json = tmp_path / "list.json"
    list_json.write_text("[1, 2, 3]", encoding="utf-8")

    f_bad, _ = facade.verify_cyclonedx_sbom(bad_json)
    assert any(f.code == "INVALID_SBOM_JSON" for f in f_bad)
    f_list, _ = facade.verify_cyclonedx_sbom(list_json)
    assert any(f.code == "INVALID_SBOM_TYPE" for f in f_list)
    f_type, _, _ = facade.verify_slsa_provenance(12345)  # type: ignore[arg-type]
    assert any(f.code == "INVALID_PROVENANCE_TYPE" for f in f_type)

    # SHA-384 subject cannot be silently downgraded to a SHA-256 hex target string.
    sha384_prov = _make_slsa_provenance("pack.json", secret_bytes, include_sha384=True)
    f_downgrade, v_downgrade, _ = facade.verify_slsa_provenance(
        sha384_prov,
        expected_subjects={"pack.json": _sha256(secret_bytes)},
    )
    assert v_downgrade == ()
    assert any(f.code == "SUBJECT_DIGEST_MISMATCH" for f in f_downgrade)
