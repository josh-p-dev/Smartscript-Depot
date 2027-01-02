"""SING-13B (#459): Equivalence and single-source-of-truth dedup tests."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core import canonical, dag, verdicts
from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    canonical_json_str,
    sha256_canonical,
    sha384_canonical,
)
from smartscript_depot.core.dag import (
    DagNode,
    DagValidationError,
    canonical_dag_digest,
    canonical_topological_sort_steps,
    load_manifest_from_file,
    topological_sort_steps,
)
from smartscript_depot.core.verdicts import (
    ConstitutionalVerdictV1,
    canonical_json_dumps,
    compute_hmac_signature,
    compute_verdict_sha384,
    verify_hmac_signature,
)
from smartscript_depot.verification import attestation_chain_exporter as ace
from smartscript_depot.verification import pqc_envelope as pqc_env
from smartscript_depot.verification.attestation_chain_exporter import (
    GENESIS_PARENT_DIGEST_SHA384,
    AttestationLink,
    compute_link_digest_sha384,
    export_transparency_audit,
    verify_attestation_chain,
)
from smartscript_depot.verification.pqc_envelope import (
    _signing_bytes,
    canonicalize_pack_payload,
    compute_payload_digest,
    sign_pack_envelope,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _golden_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _golden_sha384(obj: Any) -> str:
    return hashlib.sha384(_golden_json(obj).encode("utf-8")).hexdigest()


def _golden_sha256(obj: Any) -> str:
    return hashlib.sha256(_golden_json(obj).encode("utf-8")).hexdigest()


def test_canonical_core_matches_golden_reference() -> None:
    sample = {"b": [3, 2, 1], "a": {"z": "caf\u00e9", "y": True}, "nested": [{"k": 1}]}
    assert canonical_json_str(sample) == _golden_json(sample)
    assert canonical_json_bytes(sample) == _golden_json(sample).encode("utf-8")
    assert sha256_canonical(sample) == _golden_sha256(sample)
    assert sha384_canonical(sample) == _golden_sha384(sample)
    assert canonical_json_str({"s": {"b", "a"}}) == _golden_json({"s": ["a", "b"]})


def test_dag_canonical_digest_and_deduped_helpers(tmp_path: Path) -> None:
    steps = [
        DagNode(id="b", kind="det", ref="op_b", params={"x": 2}, depends_on=["a"], on_error="fail"),
        DagNode(id="a", kind="det", ref="op_a", params={"z": 1, "a": 0}, depends_on=[], on_error="fail"),
    ]
    expected_payload = [
        {
            "id": "a",
            "kind": "det",
            "ref": "op_a",
            "params": {"z": 1, "a": 0},
            "depends_on": [],
            "on_error": "fail",
        },
        {
            "id": "b",
            "kind": "det",
            "ref": "op_b",
            "params": {"x": 2},
            "depends_on": ["a"],
            "on_error": "fail",
        },
    ]
    assert canonical_dag_digest(steps) == _golden_sha384(expected_payload)

    dup_steps = [DagNode(id="dup"), DagNode(id="dup")]
    with pytest.raises(DagValidationError, match="Duplicate DAG step id: 'dup'"):
        topological_sort_steps(dup_steps)
    with pytest.raises(DagValidationError, match="Duplicate DAG step id: 'dup'"):
        canonical_topological_sort_steps(dup_steps)

    manifest_file = tmp_path / "demo-flow.smartscript.json"
    manifest_file.write_text(json.dumps({"steps": []}), encoding="utf-8")
    loaded = load_manifest_from_file(manifest_file)
    assert loaded.id == "demo-flow"


def test_verdicts_digest_hmac_and_exports() -> None:
    verdict = ConstitutionalVerdictV1(
        verdict="ALIGNED",
        g8_action="proceed",
        constitution_sha256="aa" * 32,
        target_sha256="bb" * 32,
        provenance="s0_deterministic",
    )
    assert compute_verdict_sha384(verdict) == _golden_sha384(verdict.to_dict())
    assert compute_verdict_sha384(verdict.to_dict()) == _golden_sha384(verdict.to_dict())

    payload = {"z": 1, "a": [2, 3]}
    assert canonical_json_dumps(payload) == _golden_json(payload)
    key = "unit-test-hmac-key"
    expected_sig = hmac.new(
        key.encode("utf-8"),
        _golden_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    sig = compute_hmac_signature(payload, key=key)
    assert sig == expected_sig
    assert verify_hmac_signature(payload, sig, key=key) is True
    assert verify_hmac_signature(payload, "0" * 64, key=key) is False


def test_pqc_envelope_canonical_bytes_and_fail_closed_paths() -> None:
    payload = {"z": 9, "a": {"k": "val"}}
    golden_bytes = _golden_json(payload).encode("utf-8")
    assert canonicalize_pack_payload(payload) == golden_bytes
    assert canonicalize_pack_payload(b"raw") == b"raw"
    assert canonicalize_pack_payload("text") == b"text"
    assert compute_payload_digest(payload, digest_alg="sha384") == hashlib.sha384(golden_bytes).hexdigest()

    signing_args = {
        "schema_version": "2.0",
        "alg": "slh-dsa-shake-256f",
        "digest_alg": "sha384",
        "payload_digest": "ab" * 48,
        "key_id": "k1",
        "created_utc": "2027-01-01T00:00:00Z",
    }
    assert _signing_bytes(**signing_args) == _golden_json(signing_args).encode("utf-8")

    pk, sk = generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes(range(32)),
        sk_prf=bytes(range(32, 64)),
        pk_seed=bytes(range(64, 96)),
    )
    env = sign_pack_envelope(
        payload,
        secret_key=sk,
        key_id="k1",
        created_utc="2027-01-01T00:00:00Z",
        deterministic=True,
    )
    assert verify_pack_envelope(payload, env, public_key=pk, pqc_strict=True).ok is True

    deprecated = {**env.to_dict(), "alg": "ed25519"}
    res_strict = verify_pack_envelope(payload, deprecated, public_key=pk, pqc_strict=True)
    assert res_strict.ok is False
    assert res_strict.error == "DEPRECATED_ALG_BLOCKED"
    assert res_strict.deprecated_alg is True

    res_non_strict = verify_pack_envelope(payload, deprecated, public_key=pk, pqc_strict=False)
    assert res_non_strict.ok is False
    assert res_non_strict.error == "LEGACY_VERIFIER_UNAVAILABLE"
    assert res_non_strict.deprecated_alg is True

    assert verify_pack_envelope(
        payload, {**env.to_dict(), "alg": "unknown-alg"}, public_key=pk
    ).error == "UNSUPPORTED_ALG"
    assert verify_pack_envelope(
        payload, {**env.to_dict(), "digest_alg": "md5"}, public_key=pk
    ).error == "UNSUPPORTED_DIGEST_ALG"
    assert verify_pack_envelope(
        object(),  # type: ignore[arg-type]
        env,
        public_key=pk,
    ).error == "SIGNATURE_INVALID"


def test_attestation_chain_matches_golden_reference() -> None:
    link_input = {
        "link_id": "link-1",
        "org_id": "org-alpha",
        "parent_digest_sha384": GENESIS_PARENT_DIGEST_SHA384,
        "payload_digest_sha384": "11" * 48,
        "signature_alg": "SLH-DSA-SHAKE-256F",
        "digest_alg": "SHA384",
        "signature_b64": "AQID",
        "issued_at_utc": "2027-01-01T00:00:00Z",
    }
    normalized_expected = {
        **link_input,
        "signature_alg": "slh-dsa-shake-256f",
        "digest_alg": "sha384",
    }
    expected_digest = _golden_sha384(normalized_expected)
    link = AttestationLink.create(link_input)
    assert link.link_digest_sha384 == expected_digest
    assert compute_link_digest_sha384(link) == expected_digest

    verified = verify_attestation_chain([link])
    assert verified.verified is True
    expected_root = _golden_sha384(
        {"schema_version": ace.ATTESTATION_CHAIN_SCHEMA_VERSION, "links": [link.to_dict()]}
    )
    assert verified.root_digest_sha384 == expected_root

    audit = export_transparency_audit([link], exported_at_utc="2027-01-01T00:00:01Z")
    assert audit.to_canonical_json() == _golden_json(audit.to_dict())


def test_ast_no_duplicate_sort_keys_json_dumps_outside_canonical() -> None:
    targets = [
        _REPO_ROOT / "src" / "smartscript_depot" / "core" / "dag.py",
        _REPO_ROOT / "src" / "smartscript_depot" / "core" / "verdicts.py",
        _REPO_ROOT / "src" / "smartscript_depot" / "verification" / "pqc_envelope.py",
        _REPO_ROOT / "src" / "smartscript_depot" / "verification" / "attestation_chain_exporter.py",
    ]
    for path in targets:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "dumps"
                and any(kw.arg == "sort_keys" for kw in node.keywords)
            ):
                raise AssertionError(f"Duplicate sort_keys json.dumps found in {path.name}")

    # Confirm canonical module still owns single source of truth exports.
    for mod, names in (
        (canonical, ("canonical_json_str", "canonical_json_bytes", "sha256_canonical", "sha384_canonical")),
        (dag, ("canonical_dag_digest", "topological_sort_steps", "canonical_topological_sort_steps")),
        (verdicts, ("canonical_json_dumps", "compute_hmac_signature", "verify_hmac_signature", "compute_verdict_sha384")),
        (pqc_env, ("canonicalize_pack_payload", "compute_payload_digest", "sign_pack_envelope", "verify_pack_envelope")),
        (ace, ("compute_link_digest_sha384", "verify_attestation_chain", "export_transparency_audit")),
    ):
        for name in names:
            assert hasattr(mod, name), f"Missing expected export {name!r} on {mod.__name__}"
