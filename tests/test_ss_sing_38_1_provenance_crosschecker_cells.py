"""Behavioral and adversarial tests for Issue #600 / SS-SING-38-1.

Verifies strangler decomposition of ``verification/provenance_crosschecker.py``
into ``verification/_provenance_crosschecker_cells/``:
1. Public API parity, exact dataclass field ordering, facade LOC <= 450, and
   pure-stdlib / zero-fractalpus-import invariants across all cells.
2. Byte-identical canonical JSON + SHA-384 receipt verification.
3. Adversarial falsification tests for mismatched artifact digests, broken
   cross-layer binding links, missing attestation fields, and invalid inputs
   failing closed with exact violation codes and layer ordering.
"""

from __future__ import annotations

import ast
import base64
import dataclasses
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.verification import provenance_crosschecker as facade
from smartscript_depot.verification._provenance_crosschecker_cells import (
    models as cell_models,
)
from smartscript_depot.verification._provenance_crosschecker_cells import (
    report_builder as cell_reports,
)
from smartscript_depot.verification.provenance_crosschecker import (
    CANONICAL_DIGEST_ALG,
    CYCLONEDX_BOM_FORMAT,
    SHA384_HEX_LENGTH,
    SLSA_PROVENANCE_PREDICATE_TYPES,
    ProvenanceCrossCheckInput,
    ProvenanceCrossCheckReceipt,
    ProvenanceMismatch,
    crosscheck_offline_provenance,
)

_PACK_NAME = "ss-sing-38-1-pack"
_PACK_VERSION = "2.4.1"
_FIXED_UTC = "2027-01-02T05:00:00Z"
_EXPECTED_PUBLIC_EXPORTS = (
    "CANONICAL_DIGEST_ALG",
    "CYCLONEDX_BOM_FORMAT",
    "SHA384_HEX_LENGTH",
    "SLSA_PROVENANCE_PREDICATE_TYPES",
    "ProvenanceCrossCheckInput",
    "ProvenanceCrossCheckReceipt",
    "ProvenanceMismatch",
    "crosscheck_offline_provenance",
)


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=False, separators=(",", ":")).encode("utf-8")


def _make_bundle() -> bytes:
    return _canonical_json_bytes(
        {
            "schema_version": "smartscript.v2.1",
            "name": _PACK_NAME,
            "version": _PACK_VERSION,
            "nodes": [{"id": "n0", "gear": "S0", "op": "noop"}],
            "edges": [],
        }
    )


def _make_slsa(
    digest: str,
    *,
    name: str = _PACK_NAME,
    version: str | None = _PACK_VERSION,
    predicate_type: str = "https://slsa.dev/provenance/v1",
) -> dict[str, Any]:
    subject: dict[str, Any] = {"name": name, "digest": {"sha384": digest}}
    if version is not None:
        subject["version"] = version
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [subject],
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": {"buildType": "https://example.invalid/build/v1"},
            "runDetails": {"builder": {"id": "https://example.invalid/builder/v1"}},
        },
    }


def _make_sbom(
    digest: str,
    *,
    name: str = _PACK_NAME,
    version: str = _PACK_VERSION,
    bom_format: str = CYCLONEDX_BOM_FORMAT,
    hashes: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "bomFormat": bom_format,
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "file",
                "bom-ref": name,
                "name": name,
                "version": version,
                "hashes": (
                    hashes if hashes is not None else [{"alg": "SHA-384", "content": digest}]
                ),
            }
        ],
    }


def _make_pqc_env(digest: str, **overrides: Any) -> dict[str, Any]:
    env: dict[str, Any] = {
        "schema_version": "pqc_dual_sig.v1",
        "digest_alg": "sha384",
        "payload_digest": digest,
        "ed25519_payload_digest": digest,
        "slh_dsa_payload_digest": digest,
        "ed25519_signature_b64": base64.b64encode(b"C" * 64).decode("ascii"),
        "slh_dsa_signature_b64": base64.b64encode(b"Q" * 128).decode("ascii"),
        "slh_dsa_alg": "slh-dsa-shake-256f",
    }
    env.update(overrides)
    return env


def _make_valid_input(bundle_bytes: bytes) -> ProvenanceCrossCheckInput:
    digest = _sha384(bundle_bytes)
    return ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa(digest),
        cyclonedx_sbom=_make_sbom(digest),
        pqc_dual_sig_envelope=_make_pqc_env(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
    )


def _layer_codes(receipt: ProvenanceCrossCheckReceipt) -> list[tuple[str, str]]:
    return [(m.layer, m.code) for m in receipt.mismatches]


# ---------------------------------------------------------------------------
# 1. Public API parity, facade LOC ceiling, and pure-stdlib hygiene
# ---------------------------------------------------------------------------


def test_facade_loc_ceiling_and_public_api_parity() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    ver_dir = repo_root / "src" / "smartscript_depot" / "verification"
    facade_path = ver_dir / "provenance_crosschecker.py"
    cells_dir = ver_dir / "_provenance_crosschecker_cells"

    facade_lines = facade_path.read_text(encoding="utf-8").splitlines()
    assert len(facade_lines) <= 450, f"Facade must be <= 450 LOC, got {len(facade_lines)}"

    expected_cells = {"__init__.py", "models.py", "chain_matcher.py", "report_builder.py"}
    actual_cells = {p.name for p in cells_dir.glob("*.py")}
    assert expected_cells.issubset(actual_cells)

    assert tuple(facade.__all__) == _EXPECTED_PUBLIC_EXPORTS
    for sym in _EXPECTED_PUBLIC_EXPORTS:
        assert hasattr(facade, sym), f"Missing exported symbol: {sym}"

    assert ProvenanceMismatch is cell_models.ProvenanceMismatch
    assert ProvenanceCrossCheckInput is cell_models.ProvenanceCrossCheckInput
    assert ProvenanceCrossCheckReceipt is cell_models.ProvenanceCrossCheckReceipt
    assert CANONICAL_DIGEST_ALG == "SHA-384"
    assert SHA384_HEX_LENGTH == 96
    assert CYCLONEDX_BOM_FORMAT == "CycloneDX"
    assert "https://slsa.dev/provenance/v1" in SLSA_PROVENANCE_PREDICATE_TYPES


def test_dataclass_field_ordering_is_preserved() -> None:
    assert tuple(f.name for f in dataclasses.fields(ProvenanceMismatch)) == (
        "layer",
        "code",
        "message",
        "expected",
        "actual",
    )
    assert tuple(f.name for f in dataclasses.fields(ProvenanceCrossCheckInput)) == (
        "slsa_provenance",
        "cyclonedx_sbom",
        "pqc_dual_sig_envelope",
        "bundle_bytes",
        "bundle_sha384",
        "bundle_digest_alg",
        "artifact_name",
        "expected_version",
        "ed25519_public_key",
        "slh_dsa_public_key",
    )
    assert tuple(f.name for f in dataclasses.fields(ProvenanceCrossCheckReceipt)) == (
        "consistent",
        "artifact_sha384",
        "digest_alg",
        "checked_layers",
        "mismatches",
        "verified_at_utc",
    )


def test_facade_and_all_cells_are_pure_stdlib_and_zero_fractalpus() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    ver_dir = repo_root / "src" / "smartscript_depot" / "verification"
    targets = [
        ver_dir / "provenance_crosschecker.py",
        *sorted((ver_dir / "_provenance_crosschecker_cells").glob("*.py")),
    ]
    stdlib_names = sys.stdlib_module_names
    for target in targets:
        tree = ast.parse(target.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top != "fractalpus", f"Forbidden import in {target.name}: {alias.name}"
                    assert top in stdlib_names or top == "smartscript_depot"
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                top = (node.module or "").split(".", 1)[0]
                assert top != "fractalpus", f"Forbidden import in {target.name}: {node.module}"
                assert top in stdlib_names or top == "smartscript_depot"


# ---------------------------------------------------------------------------
# 2. Byte-identical SHA-384 receipt verification
# ---------------------------------------------------------------------------


def test_receipt_bytes_field_order_and_sha384_are_deterministic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle_bytes = _make_bundle()
    digest = _sha384(bundle_bytes)
    monkeypatch.setattr(facade, "_now_utc_iso", lambda: _FIXED_UTC)

    receipt = crosscheck_offline_provenance(_make_valid_input(bundle_bytes))
    receipt_dict = receipt.to_dict()

    expected_dict = {
        "consistent": True,
        "artifact_sha384": digest,
        "digest_alg": "SHA-384",
        "checked_layers": ["bundle", "slsa", "sbom", "pqc_dual_sig"],
        "mismatches": [],
        "verified_at_utc": _FIXED_UTC,
    }
    assert list(receipt_dict.keys()) == list(expected_dict.keys())
    assert _canonical_json_bytes(receipt_dict) == _canonical_json_bytes(expected_dict)
    assert _sha384(_canonical_json_bytes(receipt_dict)) == _sha384(
        _canonical_json_bytes(expected_dict)
    )

    built_via_cell = cell_reports.build_crosscheck_receipt(
        digest, _FIXED_UTC, (), (), (), ()
    )
    assert _canonical_json_bytes(built_via_cell.to_dict()) == _canonical_json_bytes(expected_dict)


# ---------------------------------------------------------------------------
# 3. Adversarial falsification tests: exact violation codes & fail-closed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "per_sig_key",
    [
        "ed25519_payload_digest",
        "slh_dsa_payload_digest",
        "ml_dsa_payload_digest",
        "pqc_payload_digest",
        "classical_payload_digest",
    ],
)
def test_mismatched_per_sig_digest_key_fails_closed(per_sig_key: str) -> None:
    bundle_bytes = _make_bundle()
    digest = _sha384(bundle_bytes)
    bad_digest = "d" * 96
    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa(digest),
        cyclonedx_sbom=_make_sbom(digest),
        pqc_dual_sig_envelope=_make_pqc_env(digest, **{per_sig_key: bad_digest}),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
    )
    receipt = crosscheck_offline_provenance(inp)
    assert receipt.consistent is False
    assert ("pqc_dual_sig", "DIGEST_MISMATCH") in _layer_codes(receipt)


def test_broken_artifact_name_and_version_links_fail_closed() -> None:
    bundle_bytes = _make_bundle()
    digest = _sha384(bundle_bytes)
    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa(digest, name="other-pack", version="1.0.0"),
        cyclonedx_sbom=_make_sbom(digest, name="wrong-component", version="9.0.0"),
        pqc_dual_sig_envelope=_make_pqc_env(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
    )
    receipt = crosscheck_offline_provenance(inp)
    assert receipt.consistent is False
    assert _layer_codes(receipt) == [
        ("slsa", "ARTIFACT_NAME_MISMATCH"),
        ("sbom", "ARTIFACT_NAME_MISMATCH"),
    ]


def test_sbom_version_mismatch_against_slsa_predicate_version_fails_closed() -> None:
    bundle_bytes = _make_bundle()
    digest = _sha384(bundle_bytes)
    slsa = _make_slsa(digest, version=None)
    slsa["predicate"]["metadata"] = {"version": "3.0.0"}
    inp = ProvenanceCrossCheckInput(
        slsa_provenance=slsa,
        cyclonedx_sbom=_make_sbom(digest, version="2.4.1"),
        pqc_dual_sig_envelope=_make_pqc_env(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version="2.4.1",
    )
    receipt = crosscheck_offline_provenance(inp)
    assert receipt.consistent is False
    assert ("sbom", "VERSION_MISMATCH") in _layer_codes(receipt)


def test_missing_attestation_fields_fail_closed_with_exact_codes() -> None:
    bundle_bytes = _make_bundle()
    digest = _sha384(bundle_bytes)

    # All four layers missing
    all_missing = crosscheck_offline_provenance(
        ProvenanceCrossCheckInput(
            slsa_provenance=None,
            cyclonedx_sbom=None,
            pqc_dual_sig_envelope=None,
        )
    )
    assert all_missing.consistent is False
    assert _layer_codes(all_missing) == [
        ("bundle", "MISSING_LAYER"),
        ("slsa", "MISSING_LAYER"),
        ("sbom", "MISSING_LAYER"),
        ("pqc_dual_sig", "MISSING_LAYER"),
    ]

    # Missing subject/component/hashes/predicate/bomFormat
    bad_fields = crosscheck_offline_provenance(
        ProvenanceCrossCheckInput(
            slsa_provenance={"predicateType": "https://invalid.example/v0", "subject": []},
            cyclonedx_sbom={"bomFormat": "SPDX", "components": []},
            pqc_dual_sig_envelope={
                "digest_alg": "sha384",
                "payload_digest": "not-hex",
                "alg": "RSA-SHA1",
            },
            bundle_bytes=bundle_bytes,
            artifact_name=_PACK_NAME,
        )
    )
    assert bad_fields.consistent is False
    assert _layer_codes(bad_fields) == [
        ("slsa", "INVALID_PREDICATE_TYPE"),
        ("slsa", "MISSING_SUBJECT"),
        ("sbom", "INVALID_BOM_FORMAT"),
        ("sbom", "MISSING_COMPONENT"),
        ("pqc_dual_sig", "INVALID_DIGEST"),
        ("pqc_dual_sig", "DEPRECATED_ALG_BLOCKED"),
        ("pqc_dual_sig", "SINGLE_SIG_DOWNGRADE"),
    ]

    # Missing SHA-384 digest when only SHA-512 is present
    missing_sha384 = crosscheck_offline_provenance(
        ProvenanceCrossCheckInput(
            slsa_provenance={
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"name": _PACK_NAME, "digest": {"sha512": "0" * 128}}],
            },
            cyclonedx_sbom=_make_sbom(
                digest, hashes=[{"alg": "SHA-512", "content": "0" * 128}]
            ),
            pqc_dual_sig_envelope=_make_pqc_env(digest),
            bundle_bytes=bundle_bytes,
            artifact_name=_PACK_NAME,
        )
    )
    assert missing_sha384.consistent is False
    assert _layer_codes(missing_sha384) == [
        ("slsa", "MISSING_SHA384_DIGEST"),
        ("sbom", "MISSING_SHA384_DIGEST"),
    ]


def test_non_input_object_and_invalid_bundle_bytes_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(facade, "_now_utc_iso", lambda: _FIXED_UTC)
    invalid = crosscheck_offline_provenance("not-an-input")  # type: ignore[arg-type]
    assert invalid.consistent is False
    assert _layer_codes(invalid) == [("bundle", "INVALID_INPUT")]
    assert list(invalid.mismatches[0].to_dict().keys()) == [
        "layer",
        "code",
        "message",
        "expected",
        "actual",
    ]
    assert invalid.verified_at_utc == _FIXED_UTC

    bad_bytes = crosscheck_offline_provenance(
        ProvenanceCrossCheckInput(
            slsa_provenance=None,
            cyclonedx_sbom=None,
            pqc_dual_sig_envelope=None,
            bundle_bytes="strings-are-invalid",  # type: ignore[arg-type]
            bundle_sha384="zz-not-hex",
        )
    )
    assert bad_bytes.consistent is False
    assert ("bundle", "INVALID_BUNDLE_BYTES") in _layer_codes(bad_bytes)
    assert ("bundle", "INVALID_DIGEST") in _layer_codes(bad_bytes)
