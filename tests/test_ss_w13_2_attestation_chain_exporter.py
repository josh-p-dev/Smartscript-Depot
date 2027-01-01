"""Behavioral tests for Cross-Org PQC Attestation Chain Verifier & Transparency Audit Exporter."""

from __future__ import annotations

import hashlib
import json

import pytest

from smartscript_depot.verification import pqc_envelope
from smartscript_depot.verification.attestation_chain_exporter import (
    ATTESTATION_CHAIN_SCHEMA_VERSION,
    GENESIS_PARENT_DIGEST_SHA384,
    AttestationLink,
    compute_link_digest_sha384,
    export_transparency_audit,
    verify_attestation_chain,
)

SHA384_HEX_LEN = 96
EXPECTED_HOP_COUNT = 3


def _build_valid_three_hop_chain() -> list[AttestationLink]:
    """Build a valid 3-hop cross-org PQC attestation chain."""
    hop0 = AttestationLink.create(
        {
            "link_id": "att-hop-0",
            "org_id": "org-alpha",
            "parent_digest_sha384": GENESIS_PARENT_DIGEST_SHA384,
            "payload_digest_sha384": hashlib.sha384(b"alpha-pack-v1").hexdigest(),
            "signature_alg": "slh-dsa-shake-256f",
            "digest_alg": "sha384",
            "signature_b64": "U0xILURTQS1BTFBIQQ==",
            "issued_at_utc": "2027-01-01T00:00:00Z",
        }
    )
    hop1 = AttestationLink.create(
        {
            "link_id": "att-hop-1",
            "org_id": "org-beta",
            "parent_digest_sha384": hop0.link_digest_sha384,
            "payload_digest_sha384": hashlib.sha384(b"beta-attest-v1").hexdigest(),
            "signature_alg": "ml-dsa-87",
            "digest_alg": "sha384",
            "signature_b64": "TUwtRFNBLUJFVEE=",
            "issued_at_utc": "2027-01-01T00:05:00Z",
        }
    )
    hop2 = AttestationLink.create(
        {
            "link_id": "att-hop-2",
            "org_id": "org-gamma",
            "parent_digest_sha384": hop1.link_digest_sha384,
            "payload_digest_sha384": hashlib.sha384(b"gamma-attest-v1").hexdigest(),
            "signature_alg": "slh-dsa-sha2-256f",
            "digest_alg": "sha512",
            "signature_b64": "U0xILURTQS1HQU1NQQ==",
            "issued_at_utc": "2027-01-01T00:10:00Z",
        }
    )
    return [hop0, hop1, hop2]


def test_valid_three_hop_cross_org_chain_verifies_and_exports_deterministically() -> None:
    chain = _build_valid_three_hop_chain()
    result = verify_attestation_chain(chain)

    assert result.verified is True
    assert result.errors == ()
    assert result.link_count == EXPECTED_HOP_COUNT
    assert result.orgs == ("org-alpha", "org-beta", "org-gamma")
    assert len(result.root_digest_sha384) == SHA384_HEX_LEN

    audit = export_transparency_audit(chain, exported_at_utc="2027-01-01T01:00:00Z")
    assert audit.schema_version == ATTESTATION_CHAIN_SCHEMA_VERSION
    assert audit.verified is True
    assert audit.link_count == EXPECTED_HOP_COUNT
    assert audit.root_digest_sha384 == result.root_digest_sha384
    assert audit.errors == ()

    canonical_json = audit.to_canonical_json()
    parsed = json.loads(canonical_json)
    expected_canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    assert canonical_json == expected_canonical
    assert parsed["root_digest_sha384"] == result.root_digest_sha384


def test_repeated_export_with_different_timestamps_keeps_identical_root_digest() -> None:
    chain = _build_valid_three_hop_chain()
    export_a = export_transparency_audit(chain, exported_at_utc="2027-01-01T01:00:00Z")
    export_b = export_transparency_audit(chain, exported_at_utc="2027-01-02T12:34:56Z")

    assert export_a.verified is True
    assert export_b.verified is True
    assert export_a.root_digest_sha384 == export_b.root_digest_sha384
    assert export_a.exported_at_utc != export_b.exported_at_utc


def test_empty_chain_fails_closed() -> None:
    audit = export_transparency_audit([], exported_at_utc="2027-01-01T01:00:00Z")

    assert audit.verified is False
    assert audit.root_digest_sha384 == ""
    assert audit.link_count == 0
    assert any("link[0]" in err for err in audit.errors)


def test_broken_parent_digest_at_hop_2_fails_closed_with_exact_index() -> None:
    chain = _build_valid_three_hop_chain()
    broken_hop2_dict = chain[2].to_dict()
    broken_hop2_dict["parent_digest_sha384"] = "a" * SHA384_HEX_LEN
    broken_hop2_dict["link_digest_sha384"] = compute_link_digest_sha384(broken_hop2_dict)
    broken_chain = [chain[0], chain[1], AttestationLink.from_dict(broken_hop2_dict)]

    audit = export_transparency_audit(broken_chain, exported_at_utc="2027-01-01T01:00:00Z")

    assert audit.verified is False
    assert audit.root_digest_sha384 == ""
    assert any("link[2]" in err and "parent_digest_sha384" in err for err in audit.errors)


def test_tampered_link_digest_fails_closed_with_exact_index() -> None:
    chain = _build_valid_three_hop_chain()
    tampered_hop1 = chain[1].to_dict()
    tampered_hop1["payload_digest_sha384"] = hashlib.sha384(b"tampered-payload").hexdigest()
    tampered_chain = [chain[0], AttestationLink.from_dict(tampered_hop1), chain[2]]

    result = verify_attestation_chain(tampered_chain)

    assert result.verified is False
    assert result.root_digest_sha384 == ""
    assert any("link[1]" in err and "link_digest_sha384" in err for err in result.errors)


def test_cyclic_or_duplicate_link_fails_closed_with_exact_index() -> None:
    chain = _build_valid_three_hop_chain()
    cyclic_hop2_dict = chain[2].to_dict()
    cyclic_hop2_dict["link_id"] = chain[0].link_id
    cyclic_hop2_dict["parent_digest_sha384"] = chain[0].link_digest_sha384
    cyclic_hop2_dict["link_digest_sha384"] = compute_link_digest_sha384(cyclic_hop2_dict)
    cyclic_chain = [chain[0], chain[1], AttestationLink.from_dict(cyclic_hop2_dict)]

    result = verify_attestation_chain(cyclic_chain)

    assert result.verified is False
    assert result.root_digest_sha384 == ""
    assert any("link[2]" in err and "duplicate link_id" in err for err in result.errors)
    assert any("link[2]" in err and "cyclic parent_digest_sha384" in err for err in result.errors)


@pytest.mark.parametrize("bad_digest_alg", ["sha1", "md5", "sha256"])
def test_downgraded_hash_algorithm_fails_closed(bad_digest_alg: str) -> None:
    chain = _build_valid_three_hop_chain()
    downgraded_hop1 = chain[1].to_dict()
    downgraded_hop1["digest_alg"] = bad_digest_alg
    downgraded_hop1["link_digest_sha384"] = compute_link_digest_sha384(downgraded_hop1)
    hop2 = chain[2].to_dict()
    hop2["parent_digest_sha384"] = downgraded_hop1["link_digest_sha384"]
    hop2["link_digest_sha384"] = compute_link_digest_sha384(hop2)

    result = verify_attestation_chain([chain[0], downgraded_hop1, hop2])

    assert result.verified is False
    assert result.root_digest_sha384 == ""
    assert any("link[1]" in err and "digest_alg" in err for err in result.errors)


@pytest.mark.parametrize("bad_sig_alg", ["ed25519", "rsa", "ecdsa"])
def test_downgraded_signature_algorithm_fails_closed(bad_sig_alg: str) -> None:
    chain = _build_valid_three_hop_chain()
    downgraded_hop0 = chain[0].to_dict()
    downgraded_hop0["signature_alg"] = bad_sig_alg
    downgraded_hop0["link_digest_sha384"] = compute_link_digest_sha384(downgraded_hop0)
    hop1 = chain[1].to_dict()
    hop1["parent_digest_sha384"] = downgraded_hop0["link_digest_sha384"]
    hop1["link_digest_sha384"] = compute_link_digest_sha384(hop1)
    hop2 = chain[2].to_dict()
    hop2["parent_digest_sha384"] = hop1["link_digest_sha384"]
    hop2["link_digest_sha384"] = compute_link_digest_sha384(hop2)

    result = verify_attestation_chain([downgraded_hop0, hop1, hop2])

    assert result.verified is False
    assert result.root_digest_sha384 == ""
    assert any("link[0]" in err and "signature_alg" in err for err in result.errors)


def test_pqc_envelope_reexports_attestation_chain_api() -> None:
    chain = _build_valid_three_hop_chain()
    audit = pqc_envelope.export_transparency_audit(chain, exported_at_utc="2027-01-01T01:00:00Z")

    assert pqc_envelope.AttestationLink is AttestationLink
    assert pqc_envelope.verify_attestation_chain is verify_attestation_chain
    assert pqc_envelope.export_transparency_audit is export_transparency_audit
    assert audit.verified is True
    assert len(audit.root_digest_sha384) == SHA384_HEX_LEN
