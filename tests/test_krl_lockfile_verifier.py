"""Unit and integration tests for KRL and depot.lock.v1 lockfile verification."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

import smartscript_depot.library as depot_library
from smartscript_depot.verification.certificate import (
    seal_proof_certificate,
    verify_proof_certificate,
)
from smartscript_depot.verification.krl_lockfile_verifier import (
    KEY_REVOKED,
    KRL_KEY_ID_INVALID,
    KRL_MALFORMED,
    KRL_SCHEMA_VERSION,
    LOCKFILE_DIGEST_INVALID,
    LOCKFILE_DIGEST_MISMATCH,
    LOCKFILE_DIGEST_MISSING,
    LOCKFILE_ENTRY_MALFORMED,
    LOCKFILE_ENTRY_MISSING,
    LOCKFILE_MALFORMED,
    LOCKFILE_SCHEMA_VERSION,
    LOCKFILE_SCHEMA_VERSION_INVALID,
    verify_krl,
    verify_krl_and_lockfile,
    verify_lockfile_entry,
)

_PAYLOAD = b"smartscript-depot-pack-payload"
_SHA256 = hashlib.sha256(_PAYLOAD).hexdigest()
_SHA384 = hashlib.sha384(_PAYLOAD).hexdigest()
_TEST_KEY = "unit-test-hmac-key"


def _make_cert(manifest_id: str = "pack.alpha") -> Any:
    manifest = {"id": manifest_id, "nodes": []}
    ok_res = {"ok": True, "violations": [], "warnings": []}
    return seal_proof_certificate(
        manifest=manifest,
        manifest_id=manifest_id,
        effect_result=ok_res,
        taint_result=ok_res,
        bounds_result=ok_res,
        key=_TEST_KEY,
        issued_at_utc="2027-01-01T00:00:00Z",
    )


def test_verify_krl_and_lockfile_valid_sha256_sha384_and_payload() -> None:
    krl = {"schema_version": KRL_SCHEMA_VERSION, "revoked_key_ids": ["key-old"]}
    lock_256 = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {"pack.alpha": {"sha256": _SHA256}},
    }
    res = verify_krl_and_lockfile(
        pack_id="pack.alpha",
        krl=krl,
        key_id="key-active",
        lockfile=lock_256,
        expected_sha256=_SHA256,
    )
    assert res.valid is True
    assert res.error_code is None
    assert res.verified_digests == ("sha256",)
    assert res.to_dict()["valid"] is True

    lock_384 = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "packs": {"pack.alpha": {"sha384": _SHA384.upper()}},
    }
    res384 = verify_lockfile_entry(lock_384, "pack.alpha", expected_sha384=_SHA384)
    assert res384.valid is True
    assert res384.verified_digests == ("sha384",)

    lock_both = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {"pack.alpha": {"sha256": _SHA256, "sha384": _SHA384}},
    }
    res_both = verify_lockfile_entry(lock_both, "pack.alpha", payload_bytes=_PAYLOAD)
    assert res_both.valid is True
    assert res_both.verified_digests == ("sha256", "sha384")


def test_verify_krl_revoked_forms() -> None:
    krl_ids = {"schema_version": KRL_SCHEMA_VERSION, "revoked_key_ids": ["key-bad"]}
    res = verify_krl(krl_ids, "key-bad")
    assert res.valid is False
    assert res.error_code == KEY_REVOKED

    krl_objs = {
        "schema_version": KRL_SCHEMA_VERSION,
        "revoked_keys": [{"key_id": "key-compromised", "reason": "rotated"}],
    }
    res2 = verify_krl(krl_objs, "key-compromised")
    assert res2.valid is False
    assert res2.error_code == KEY_REVOKED


@pytest.mark.parametrize(
    ("krl", "key_id", "expected_code"),
    [
        ("not-a-mapping", "key-1", KRL_MALFORMED),
        ({"revoked_key_ids": []}, "key-1", KRL_MALFORMED),
        ({"schema_version": KRL_SCHEMA_VERSION}, "key-1", KRL_MALFORMED),
        ({"schema_version": KRL_SCHEMA_VERSION, "revoked_key_ids": [123]}, "key-1", KRL_MALFORMED),
        ({"schema_version": KRL_SCHEMA_VERSION, "revoked_key_ids": []}, "", KRL_KEY_ID_INVALID),
        ({"schema_version": KRL_SCHEMA_VERSION, "revoked_key_ids": []}, None, KRL_KEY_ID_INVALID),
    ],
)
def test_verify_krl_malformed_fails_closed(krl: Any, key_id: Any, expected_code: str) -> None:
    res = verify_krl(krl, key_id)
    assert res.valid is False
    assert res.error_code == expected_code


def test_verify_lockfile_error_codes() -> None:
    bad_ver = {"schema_version": "depot.lock.v99", "entries": {}}
    assert verify_lockfile_entry(bad_ver, "p").error_code == LOCKFILE_SCHEMA_VERSION_INVALID

    no_ver: dict[str, Any] = {"entries": {}}
    assert verify_lockfile_entry(no_ver, "p").error_code == LOCKFILE_SCHEMA_VERSION_INVALID

    assert verify_lockfile_entry("nope", "p").error_code == LOCKFILE_MALFORMED  # type: ignore[arg-type]
    assert (
        verify_lockfile_entry({"schema_version": LOCKFILE_SCHEMA_VERSION}, "p").error_code
        == LOCKFILE_MALFORMED
    )
    assert (
        verify_lockfile_entry(
            {"schema_version": LOCKFILE_SCHEMA_VERSION, "entries": {}}, "p"
        ).error_code
        == LOCKFILE_ENTRY_MISSING
    )
    assert (
        verify_lockfile_entry(
            {"schema_version": LOCKFILE_SCHEMA_VERSION, "entries": {"p": "bad"}}, "p"
        ).error_code
        == LOCKFILE_ENTRY_MALFORMED
    )
    assert (
        verify_lockfile_entry(
            {"schema_version": LOCKFILE_SCHEMA_VERSION, "entries": {"p": {}}}, "p"
        ).error_code
        == LOCKFILE_DIGEST_MISSING
    )
    assert (
        verify_lockfile_entry(
            {"schema_version": LOCKFILE_SCHEMA_VERSION, "entries": {"p": {"sha256": "xyz"}}}, "p"
        ).error_code
        == LOCKFILE_DIGEST_INVALID
    )

    mismatch_256 = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {"p": {"sha256": "0" * 64}},
    }
    assert (
        verify_lockfile_entry(mismatch_256, "p", expected_sha256=_SHA256).error_code
        == LOCKFILE_DIGEST_MISMATCH
    )

    mismatch_384 = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {"p": {"sha384": "0" * 96}},
    }
    assert (
        verify_lockfile_entry(mismatch_384, "p", expected_sha384=_SHA384).error_code
        == LOCKFILE_DIGEST_MISMATCH
    )


def test_certificate_integration_backward_compatible_and_fail_closed() -> None:
    cert = _make_cert("pack.alpha")
    assert cert.verify_integrity(key=_TEST_KEY) is True
    assert verify_proof_certificate(cert, key=_TEST_KEY) is True

    valid_krl = {"schema_version": KRL_SCHEMA_VERSION, "revoked_key_ids": ["key-old"]}
    valid_lock = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {"pack.alpha": {"sha256": cert.manifest_sha256, "sha384": _SHA384}},
    }
    assert (
        cert.verify_integrity(
            key=_TEST_KEY,
            krl=valid_krl,
            key_id="key-good",
            lockfile=valid_lock,
            pack_sha384=_SHA384,
        )
        is True
    )
    assert (
        verify_proof_certificate(
            cert.to_dict(),
            key=_TEST_KEY,
            krl=valid_krl,
            key_id="key-good",
            lockfile=valid_lock,
            pack_sha384=_SHA384,
        )
        is True
    )

    # Revoked key fails closed
    assert cert.verify_integrity(key=_TEST_KEY, krl=valid_krl, key_id="key-old") is False
    # Malformed KRL fails closed
    assert cert.verify_integrity(key=_TEST_KEY, krl={}, key_id="key-good") is False
    # Missing key_id fails closed when KRL is supplied
    assert cert.verify_integrity(key=_TEST_KEY, krl=valid_krl) is False
    # Mismatched lockfile digest fails closed
    bad_lock = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {"pack.alpha": {"sha256": "f" * 64}},
    }
    assert verify_proof_certificate(cert, key=_TEST_KEY, lockfile=bad_lock) is False
    # Wrong lockfile schema_version fails closed
    wrong_ver_lock = {
        "schema_version": "depot.lock.v0",
        "entries": {"pack.alpha": {"sha256": cert.manifest_sha256}},
    }
    assert cert.verify_integrity(key=_TEST_KEY, lockfile=wrong_ver_lock) is False


def test_selective_context_router_registered_as_optional_sibling() -> None:
    assert "selective_context_router" in depot_library._OPTIONAL_SIBLING_MODULES
