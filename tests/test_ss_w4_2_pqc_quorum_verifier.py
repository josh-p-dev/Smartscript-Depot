"""Adversarial tests for pure-stdlib PQC M-of-N multi-key quorum verifier (#149)."""

from __future__ import annotations

import base64
from dataclasses import replace
from typing import Any

import pytest

from smartscript_depot.verification.certificate import (
    PqcQuorumReport,
    seal_proof_certificate,
    verify_certificate_quorum,
    verify_pqc_quorum,
    verify_proof_certificate,
)
from smartscript_depot.verification.krl_lockfile_verifier import KRL_SCHEMA_VERSION
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    PackEnvelopeV2,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_quorum_verifier import (
    ERROR_DUPLICATE_SIGNER_REJECTED,
    ERROR_INVALID_SIGNATURE,
    ERROR_INVALID_THRESHOLD,
    ERROR_KEY_REVOKED,
    ERROR_KRL_MALFORMED,
    ERROR_QUORUM_NOT_MET,
    ERROR_UNKNOWN_SIGNER,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_MANIFEST: dict[str, Any] = {
    "manifest_id": "demo/quorum-pack",
    "version": "1.0.0",
    "nodes": [{"id": "n1", "op": "noop"}],
}


@pytest.fixture(scope="module")
def quorum_fixture() -> dict[str, Any]:
    """Generate real FIPS 205 SLH-DSA keypairs and envelopes once per module."""
    keys: dict[str, tuple[bytes, bytes]] = {
        "key-alpha": generate_keypair(alg=DEFAULT_PQC_ALG),
        "key-beta": generate_keypair(alg=DEFAULT_PQC_ALG),
        "key-gamma": generate_keypair(alg=DEFAULT_PQC_ALG),
        "key-unknown": generate_keypair(alg=DEFAULT_PQC_ALG),
    }
    trusted_public_keys = {
        kid: pk for kid, (pk, _sk) in keys.items() if kid != "key-unknown"
    }
    envelopes = {
        kid: sign_pack_envelope(
            _MANIFEST,
            secret_key=sk,
            key_id=kid,
            alg=DEFAULT_PQC_ALG,
            deterministic=True,
        )
        for kid, (_pk, sk) in keys.items()
    }
    return {
        "keys": keys,
        "trusted_public_keys": trusted_public_keys,
        "envelopes": envelopes,
    }


def _forge_envelope(env: PackEnvelopeV2) -> PackEnvelopeV2:
    """Flip one byte of the base64-encoded SLH-DSA signature."""
    raw = bytearray(base64.b64decode(env.signature_b64.encode("ascii")))
    raw[0] ^= 0xFF
    return replace(env, signature_b64=base64.b64encode(bytes(raw)).decode("ascii"))


def test_quorum_2_of_3_and_3_of_3_pass(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]

    report_2_of_3 = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], envs["key-beta"]],
        trusted,
        threshold_m=2,
    )
    assert isinstance(report_2_of_3, PqcQuorumReport)
    assert report_2_of_3.ok is True
    assert report_2_of_3.error_code is None
    assert report_2_of_3.threshold_m == 2
    assert report_2_of_3.trusted_count_n == 3
    assert report_2_of_3.submitted_count == 2
    assert report_2_of_3.valid_distinct_signers == ("key-alpha", "key-beta")
    assert report_2_of_3.rejected_signers == ()

    report_3_of_3 = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"].to_dict(), envs["key-beta"], envs["key-gamma"]],
        trusted,
        threshold_m=3,
    )
    assert report_3_of_3.ok is True
    assert report_3_of_3.valid_distinct_signers == ("key-alpha", "key-beta", "key-gamma")


def test_duplicate_signer_fails_closed(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]

    report = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], envs["key-alpha"]],
        trusted,
        threshold_m=2,
    )
    assert report.ok is False
    assert report.error_code == ERROR_DUPLICATE_SIGNER_REJECTED
    assert report.duplicate_signers == ("key-alpha",)
    assert any(r["error_code"] == ERROR_DUPLICATE_SIGNER_REJECTED for r in report.rejected_signers)


def test_revoked_signer_excluded_before_quorum_count(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]
    krl = {
        "schema_version": KRL_SCHEMA_VERSION,
        "revoked_key_ids": ["key-beta"],
    }

    report = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], envs["key-beta"]],
        trusted,
        threshold_m=2,
        krl=krl,
    )
    assert report.ok is False
    assert report.error_code == ERROR_QUORUM_NOT_MET
    assert report.valid_distinct_signers == ("key-alpha",)
    assert report.revoked_signers == ("key-beta",)
    assert any(r["error_code"] == ERROR_KEY_REVOKED for r in report.rejected_signers)


def test_forged_signature_fails_closed(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]
    forged_beta = _forge_envelope(envs["key-beta"])

    report = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], forged_beta],
        trusted,
        threshold_m=2,
    )
    assert report.ok is False
    assert report.error_code == ERROR_QUORUM_NOT_MET
    assert report.valid_distinct_signers == ("key-alpha",)
    assert report.invalid_signers == ("key-beta",)
    assert any(r["error_code"] == ERROR_INVALID_SIGNATURE for r in report.rejected_signers)


def test_unknown_signer_fails_closed(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]

    report = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], envs["key-unknown"]],
        trusted,
        threshold_m=2,
    )
    assert report.ok is False
    assert report.error_code == ERROR_QUORUM_NOT_MET
    assert report.valid_distinct_signers == ("key-alpha",)
    assert report.unknown_signers == ("key-unknown",)
    assert any(r["error_code"] == ERROR_UNKNOWN_SIGNER for r in report.rejected_signers)


@pytest.mark.parametrize("bad_threshold", [0, -1, 4, True, False])
def test_invalid_threshold_fails_closed(
    quorum_fixture: dict[str, Any],
    bad_threshold: Any,
) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]

    report = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], envs["key-beta"]],
        trusted,
        threshold_m=bad_threshold,
    )
    assert report.ok is False
    assert report.error_code == ERROR_INVALID_THRESHOLD


def test_malformed_krl_fails_closed(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]

    report = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], envs["key-beta"]],
        trusted,
        threshold_m=2,
        krl={"not_a_schema": "broken"},
    )
    assert report.ok is False
    assert report.error_code == ERROR_KRL_MALFORMED


def test_certificate_quorum_integration(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]
    hmac_key = "test-quorum-hmac-key"

    cert = seal_proof_certificate(
        manifest=_MANIFEST,
        manifest_id="demo/quorum-pack",
        effect_result={"ok": True, "inferred_effects": ("pure",), "violations": ()},
        taint_result={"ok": True, "violations": ()},
        bounds_result={"ok": True, "max_depth_bound": 1, "violations": ()},
        key=hmac_key,
    )

    assert verify_proof_certificate(
        cert,
        manifest=_MANIFEST,
        key=hmac_key,
        quorum_envelopes=[envs["key-alpha"], envs["key-beta"]],
        quorum_trusted_public_keys=trusted,
        quorum_threshold_m=2,
    )

    assert not verify_proof_certificate(
        cert,
        manifest=_MANIFEST,
        key=hmac_key,
        quorum_envelopes=[envs["key-alpha"], envs["key-alpha"]],
        quorum_trusted_public_keys=trusted,
        quorum_threshold_m=2,
    )

    krl_revoking_beta = {
        "schema_version": KRL_SCHEMA_VERSION,
        "revoked_key_ids": ["key-beta"],
    }
    assert not verify_proof_certificate(
        cert,
        manifest=_MANIFEST,
        key=hmac_key,
        krl=krl_revoking_beta,
        quorum_envelopes=[envs["key-alpha"], envs["key-beta"]],
        quorum_trusted_public_keys=trusted,
        quorum_threshold_m=2,
    )

    direct_report = verify_certificate_quorum(
        cert,
        manifest=_MANIFEST,
        envelopes=[envs["key-alpha"], envs["key-gamma"]],
        trusted_public_keys=trusted,
        threshold_m=2,
        krl=krl_revoking_beta,
    )
    assert direct_report.ok is True
    assert direct_report.valid_distinct_signers == ("key-alpha", "key-gamma")


def test_quorum_report_to_dict_serialization(quorum_fixture: dict[str, Any]) -> None:
    trusted = quorum_fixture["trusted_public_keys"]
    envs = quorum_fixture["envelopes"]

    report = verify_pqc_quorum(
        _MANIFEST,
        [envs["key-alpha"], envs["key-unknown"]],
        trusted,
        threshold_m=2,
    )
    serialized = report.to_dict()
    assert serialized["ok"] is False
    assert serialized["error_code"] == ERROR_QUORUM_NOT_MET
    assert serialized["threshold_m"] == 2
    assert serialized["trusted_count_n"] == 3
    assert serialized["submitted_count"] == 2
    assert serialized["valid_distinct_signers"] == ["key-alpha"]
    assert serialized["unknown_signers"] == ["key-unknown"]
    assert isinstance(serialized["rejected_signers"], list)
    assert len(serialized["rejected_signers"]) == 1
