"""Comprehensive tests for SmartScript Depot v0.3.0 federation & capability macaroons."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.federation.admission import (
    ADMISSION_RECEIPT_SCHEMA_VERSION,
    VERDICT_ADMITTED,
    VERDICT_DENIED,
    PackAdmissionGate,
    PackAdmissionReceiptV1,
    scan_manifest_airlock,
    verify_admission_receipt,
)
from smartscript_depot.federation.bundles import (
    LockfileError,
    LockfileManager,
    PackBundleV1,
    build_pack_bundle,
    sign_bundle,
    verify_bundle,
)
from smartscript_depot.federation.macaroons import (
    MACAROON_TOKEN_PREFIX,
    CapabilityMacaroon,
    Caveat,
    MacaroonExecutionContext,
    MacaroonFormatError,
    MacaroonVerificationError,
    assert_valid_macaroon,
    attenuate_macaroon,
    mint_macaroon,
    verify_macaroon,
)
from smartscript_depot.verification import verify_manifest_static

FRONTIER_PACK_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "smartscript_depot"
    / "packs"
    / "frontier"
    / "pack-admission.smartscript.json"
)

_EXPECTED_MULTI_HOP_CAVEATS = 8
_EXPECTED_MAX_COST_USD = 0.05
_EXPECTED_MAX_DEPTH = 4
_MIN_FAILURE_COUNT = 1
_EXPECTED_CHECKED_COUNT = 1


def _expect(condition: bool, message: str = "") -> None:
    if not condition:
        raise AssertionError(message)


def _root_material() -> bytes:
    return b"depot-root-hmac-material-v030"


def _signing_material() -> bytes:
    return b"bundle-signing-hmac-material-v030"


def _receipt_material() -> bytes:
    return b"receipt-sealing-hmac-material-v030"


def _clean_manifest(
    pack_id: str = "demo/reader",
    uri: str = "depot://demo/reader",
    version: str = "1.0.0",
) -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "uri": uri,
        "name": f"Clean Pack {pack_id}",
        "version": version,
        "effect_row": ["read_only"],
        "expr": {
            "op": "pipe",
            "children": [
                {"op": "fence", "variant": "airlock", "guard": "airlock"},
                {
                    "op": "invoke",
                    "kind": "local",
                    "target": "read_summary",
                    "effect_row": ["read_only"],
                },
            ],
        },
        "steps": [
            {
                "id": "airlock_fence",
                "kind": "det",
                "depends_on": [],
                "params": {
                    "op": "fence",
                    "variant": "airlock",
                    "guard": "airlock",
                    "effect_row": ["read_only"],
                },
            },
            {
                "id": "read_summary",
                "kind": "det",
                "depends_on": ["airlock_fence"],
                "params": {
                    "op": "invoke",
                    "kind": "local",
                    "target": "read_summary",
                    "effect_row": ["read_only"],
                },
            },
        ],
    }


def _multi_hop_macaroon(root_material: bytes) -> CapabilityMacaroon:
    root = mint_macaroon(
        root_key=root_material,
        identifier="mac-root-001",
        location="depot://root",
    )
    agent_a = (
        root.add_uri_prefix("depot://frontier/", caveat_id="a-uri")
        .add_max_cost_usd(0.10, caveat_id="a-cost")
        .add_max_depth(8, caveat_id="a-depth")
    )
    return (
        agent_a.add_max_cost_usd(0.05, caveat_id="b-cost")
        .add_allowed_effects(["read_only"], caveat_id="b-fx")
        .add_expires_utc("2027-06-01T00:00:00Z", caveat_id="b-exp")
        .add_max_depth(4, caveat_id="b-depth")
        .add_read_only_only(True, caveat_id="b-ro")
    )


def _signed_bundle_and_lockfile(
    manifest: dict[str, Any],
    signing_material: bytes,
    signer_id: str = "signer-alpha",
) -> tuple[PackBundleV1, dict[str, Any]]:
    unsigned = build_pack_bundle(
        [manifest],
        bundle_id="bundle-v030-001",
        signer_id=signer_id,
        created_utc="2026-12-28T00:00:00Z",
    )
    signed = sign_bundle(unsigned, signing_key=signing_material, signer_id=signer_id)
    lockfile = LockfileManager.generate([signed], generated_utc="2026-12-28T00:01:00Z")
    return signed, lockfile


# ---------------------------------------------------------------------------
# 1. Macaroon Mint, Multi-Hop Offline Attenuation & Serialization
# ---------------------------------------------------------------------------


def test_macaroon_multi_hop_attenuation_and_roundtrip() -> None:
    root_material = _root_material()
    agent_b = _multi_hop_macaroon(root_material)

    encoded = agent_b.serialize()
    _expect(encoded.startswith(MACAROON_TOKEN_PREFIX))
    restored = CapabilityMacaroon.deserialize(encoded)
    _expect(restored == agent_b)

    ctx = MacaroonExecutionContext(
        pack_uri="depot://frontier/pack-admission",
        cost_usd=0.04,
        effects=("read_only",),
        depth=3,
        now_utc="2026-12-29T00:00:00Z",
    )
    result = verify_macaroon(encoded, root_key=root_material, context=ctx)
    _expect(result.valid is True)
    _expect(result.signature_valid is True)
    _expect(result.caveats_checked == _EXPECTED_MULTI_HOP_CAVEATS)
    _expect(result.failed_caveats == ())
    _expect(result.identifier == "mac-root-001")
    _expect(result.location == "depot://root")

    constraints = result.effective_constraints
    _expect(constraints.max_cost_usd == _EXPECTED_MAX_COST_USD)
    _expect(constraints.allowed_effects == ("read_only",))
    _expect(constraints.uri_prefixes == ("depot://frontier/",))
    _expect(constraints.earliest_expires_utc == "2027-06-01T00:00:00Z")
    _expect(constraints.max_depth == _EXPECTED_MAX_DEPTH)
    _expect(constraints.read_only_only is True)

    assert_valid_macaroon(restored, root_key=root_material, context=ctx)


def test_macaroon_offline_attenuate_helper() -> None:
    root_material = _root_material()
    root = mint_macaroon(root_key=root_material, identifier="mac-helper")
    attenuated = attenuate_macaroon(root, Caveat("max_cost_usd", 0.25))
    attenuated = attenuate_macaroon(attenuated, Caveat("uri_prefix", "depot://demo/"))

    ok_ctx = MacaroonExecutionContext(pack_uri="depot://demo/a", cost_usd=0.20)
    _expect(verify_macaroon(attenuated, root_key=root_material, context=ok_ctx).valid is True)


# ---------------------------------------------------------------------------
# 2. Adversarial Macaroon Tampering (ALL FAIL CLOSED)
# ---------------------------------------------------------------------------


def test_macaroon_caveat_stripping_and_reordering_fail_closed() -> None:
    root_material = _root_material()
    token = _multi_hop_macaroon(root_material)
    ctx = MacaroonExecutionContext(
        pack_uri="depot://frontier/pack-admission",
        cost_usd=0.01,
        effects=("read_only",),
        depth=1,
        now_utc="2026-12-29T00:00:00Z",
    )

    drop_last = replace(token, caveats=token.caveats[:-1])
    res_last = verify_macaroon(drop_last, root_key=root_material, context=ctx)
    _expect(res_last.valid is False)
    _expect(res_last.signature_valid is False)

    drop_middle = replace(token, caveats=(*token.caveats[:3], *token.caveats[4:]))
    res_mid = verify_macaroon(drop_middle, root_key=root_material, context=ctx)
    _expect(res_mid.valid is False)
    _expect(res_mid.signature_valid is False)

    swapped = list(token.caveats)
    swapped[0], swapped[1] = swapped[1], swapped[0]
    reordered = replace(token, caveats=tuple(swapped))
    res_order = verify_macaroon(reordered, root_key=root_material, context=ctx)
    _expect(res_order.valid is False)
    _expect(res_order.signature_valid is False)


@pytest.mark.parametrize(
    ("index", "replacement"),
    [
        (0, Caveat("uri_prefix", "depot://", caveat_id="a-uri")),
        (1, Caveat("max_cost_usd", 9.99, caveat_id="a-cost")),
        (4, Caveat("allowed_effects", ["read_only", "process"], caveat_id="b-fx")),
        (5, Caveat("expires_utc", "2099-01-01T00:00:00Z", caveat_id="b-exp")),
        (7, Caveat("read_only_only", False, caveat_id="b-ro")),
    ],
)
def test_macaroon_caveat_weakening_fails_closed(index: int, replacement: Caveat) -> None:
    root_material = _root_material()
    token = _multi_hop_macaroon(root_material)
    mutated_caveats = list(token.caveats)
    mutated_caveats[index] = replacement
    tampered = replace(token, caveats=tuple(mutated_caveats))

    res = verify_macaroon(tampered, root_key=root_material)
    _expect(res.valid is False)
    _expect(res.signature_valid is False)


def test_macaroon_monotonicity_appending_looser_caveat_still_rejects() -> None:
    root_material = _root_material()
    strict = (
        mint_macaroon(root_key=root_material, identifier="mac-mono")
        .add_max_cost_usd(0.05)
        .add_read_only_only(True)
    )
    loosened = (
        strict.add_max_cost_usd(9.99)
        .add_allowed_effects(["read_only", "process"])
        .add_read_only_only(False)
    )

    cost_ctx = MacaroonExecutionContext(cost_usd=0.10, effects=("read_only",))
    cost_res = verify_macaroon(loosened, root_key=root_material, context=cost_ctx)
    _expect(cost_res.signature_valid is True)
    _expect(cost_res.valid is False)
    _expect(cost_res.effective_constraints.max_cost_usd == _EXPECTED_MAX_COST_USD)

    fx_ctx = MacaroonExecutionContext(cost_usd=0.01, effects=("process",))
    fx_res = verify_macaroon(loosened, root_key=root_material, context=fx_ctx)
    _expect(fx_res.signature_valid is True)
    _expect(fx_res.valid is False)
    _expect(fx_res.effective_constraints.read_only_only is True)
    _expect(fx_res.effective_constraints.allowed_effects == ("read_only",))


def test_macaroon_identity_key_signature_and_encoding_tampering() -> None:
    root_material = _root_material()
    other_material = b"wrong-hmac-material-for-macaroon"
    token = _multi_hop_macaroon(root_material)

    loc_tampered = replace(token, location="depot://evil")
    _expect(verify_macaroon(loc_tampered, root_key=root_material).signature_valid is False)

    id_tampered = replace(token, identifier="mac-forged")
    _expect(verify_macaroon(id_tampered, root_key=root_material).signature_valid is False)

    _expect(verify_macaroon(token, root_key=other_material).signature_valid is False)

    forged = replace(token, signature="0" * 64)
    _expect(verify_macaroon(forged, root_key=root_material).signature_valid is False)

    bad_serialized = verify_macaroon("m1.!!!not-valid-base64!!!", root_key=root_material)
    _expect(bad_serialized.valid is False)
    _expect(bad_serialized.signature_valid is False)

    with pytest.raises(MacaroonFormatError):
        CapabilityMacaroon.deserialize("badprefix.abc")


@pytest.mark.parametrize(
    "bad_context",
    [
        MacaroonExecutionContext(
            pack_uri="depot://frontier/x",
            cost_usd=0.01,
            effects=("read_only",),
            depth=1,
            now_utc="2028-01-01T00:00:00Z",
        ),
        MacaroonExecutionContext(
            pack_uri="depot://frontier/x",
            cost_usd=0.01,
            effects=("read_only",),
            depth=5,
            now_utc="2026-12-29T00:00:00Z",
        ),
        MacaroonExecutionContext(
            pack_uri="depot://other/x",
            cost_usd=0.01,
            effects=("read_only",),
            depth=1,
            now_utc="2026-12-29T00:00:00Z",
        ),
        MacaroonExecutionContext(
            pack_uri="depot://frontier/x",
            cost_usd=0.01,
            effects=("net",),
            depth=1,
            now_utc="2026-12-29T00:00:00Z",
        ),
        MacaroonExecutionContext(
            pack_uri="depot://frontier/x",
            cost_usd=0.01,
            effects=("process",),
            depth=1,
            now_utc="2026-12-29T00:00:00Z",
        ),
        MacaroonExecutionContext(
            pack_uri="depot://frontier/x",
            cost_usd=0.01,
            effects=("fs_write",),
            depth=1,
            now_utc="2026-12-29T00:00:00Z",
        ),
        MacaroonExecutionContext(
            pack_uri="depot://frontier/x",
            cost_usd=0.01,
            effects=("secret_access",),
            depth=1,
            now_utc="2026-12-29T00:00:00Z",
        ),
    ],
)
def test_macaroon_context_bounds_and_effect_escalation_rejected(
    bad_context: MacaroonExecutionContext,
) -> None:
    root_material = _root_material()
    token = _multi_hop_macaroon(root_material)

    res = verify_macaroon(token, root_key=root_material, context=bad_context)
    _expect(res.signature_valid is True)
    _expect(res.valid is False)
    _expect(len(res.failed_caveats) >= _MIN_FAILURE_COUNT)

    with pytest.raises(MacaroonVerificationError):
        assert_valid_macaroon(token, root_key=root_material, context=bad_context)


def test_macaroon_custom_predicates_fail_closed() -> None:
    root_material = _root_material()
    token = mint_macaroon(root_key=root_material, identifier="mac-pred").add_custom_predicate(
        "tenant_match",
        "acme",
        caveat_id="p1",
    )
    ctx = MacaroonExecutionContext(metadata={"tenant": "acme"})

    passing = verify_macaroon(
        token,
        root_key=root_material,
        context=ctx,
        custom_predicates={"tenant_match": lambda arg, c: c.metadata.get("tenant") == arg},
    )
    _expect(passing.valid is True)

    falsy = verify_macaroon(
        token,
        root_key=root_material,
        context=ctx,
        custom_predicates={"tenant_match": lambda _arg, _c: False},
    )
    _expect(falsy.valid is False)

    def _boom(_arg: Any, _c: MacaroonExecutionContext) -> bool:
        raise RuntimeError

    raising = verify_macaroon(
        token,
        root_key=root_material,
        context=ctx,
        custom_predicates={"tenant_match": _boom},
    )
    _expect(raising.valid is False)

    unregistered = verify_macaroon(token, root_key=root_material, context=ctx)
    _expect(unregistered.valid is False)


# ---------------------------------------------------------------------------
# 3. Signed Content-Addressed Pack Bundles & Lockfile
# ---------------------------------------------------------------------------


def test_bundle_order_independent_digest_and_signing() -> None:
    signing_material = _signing_material()
    m1 = _clean_manifest("demo/alpha", "depot://demo/alpha")
    m2 = _clean_manifest("demo/beta", "depot://demo/beta")
    ts = "2026-12-28T00:00:00Z"

    b1 = build_pack_bundle([m1, m2], bundle_id="b-det", signer_id="s1", created_utc=ts)
    b2 = build_pack_bundle([m2, m1], bundle_id="b-det", signer_id="s1", created_utc=ts)
    _expect(b1.bundle_sha256 == b2.bundle_sha256)

    signed = sign_bundle(b1, signing_key=signing_material, signer_id="signer-one")
    res_direct = verify_bundle(signed, signing_key=signing_material)
    _expect(res_direct.valid is True)
    _expect(res_direct.digest_valid is True)
    _expect(res_direct.signature_valid is True)
    _expect(res_direct.entry_digests_valid is True)

    res_map = verify_bundle(signed, trusted_signers={"signer-one": signing_material})
    _expect(res_map.valid is True)


def test_bundle_tampering_fails_closed() -> None:
    signing_material = _signing_material()
    manifest = _clean_manifest()
    signed, _ = _signed_bundle_and_lockfile(manifest, signing_material)

    mutated_manifest = dict(manifest)
    mutated_manifest["version"] = "9.9.9"
    bad_body_entry = replace(signed.entries[0], manifest=mutated_manifest)
    bad_body = replace(signed, entries=(bad_body_entry,))
    _expect(verify_bundle(bad_body, signing_key=signing_material).valid is False)

    bad_entry_sha = replace(signed.entries[0], manifest_sha256="f" * 64)
    _expect(
        verify_bundle(replace(signed, entries=(bad_entry_sha,)), signing_key=signing_material).valid
        is False
    )

    _expect(
        verify_bundle(replace(signed, signer_id="evil-signer"), signing_key=signing_material).valid
        is False
    )
    _expect(
        verify_bundle(replace(signed, bundle_sha256="a" * 64), signing_key=signing_material).valid
        is False
    )
    _expect(verify_bundle(signed, signing_key=b"wrong-signing-material").valid is False)


def test_lockfile_roundtrip_and_drift_detection(tmp_path: Path) -> None:
    signing_material = _signing_material()
    manifest = _clean_manifest()
    signed, lockfile = _signed_bundle_and_lockfile(manifest, signing_material)

    lock_path = tmp_path / "smartscript.lock.json"
    LockfileManager.write(lockfile, lock_path)
    loaded = LockfileManager.load(lock_path)

    ok_res = LockfileManager.verify_bundle_against_lockfile(signed, loaded)
    _expect(ok_res.valid is True)
    _expect(ok_res.checked_count == _EXPECTED_CHECKED_COUNT)

    # Modified manifest -> drifted
    alt_manifest = _clean_manifest(version="1.0.0")
    alt_manifest["name"] = "Modified Pack"
    alt_bundle, _ = _signed_bundle_and_lockfile(alt_manifest, signing_material)
    _expect(LockfileManager.verify_bundle_against_lockfile(alt_bundle, loaded).valid is False)

    # Changed version -> drifted
    ver_bundle, _ = _signed_bundle_and_lockfile(_clean_manifest(version="2.0.0"), signing_material)
    _expect(LockfileManager.verify_bundle_against_lockfile(ver_bundle, loaded).valid is False)

    # Changed effect_row -> drifted
    fx_manifest = _clean_manifest()
    fx_manifest["effect_row"] = ["net"]
    fx_bundle, _ = _signed_bundle_and_lockfile(fx_manifest, signing_material)
    _expect(LockfileManager.verify_bundle_against_lockfile(fx_bundle, loaded).valid is False)

    # Changed signer_id -> drifted
    signer_bundle, _ = _signed_bundle_and_lockfile(manifest, signing_material, signer_id="signer-beta")
    _expect(LockfileManager.verify_bundle_against_lockfile(signer_bundle, loaded).valid is False)

    # Unpinned URI -> missing
    unpinned_bundle, _ = _signed_bundle_and_lockfile(
        _clean_manifest("demo/other", "depot://demo/other"),
        signing_material,
    )
    unpinned_res = LockfileManager.verify_bundle_against_lockfile(unpinned_bundle, loaded)
    _expect(unpinned_res.valid is False)
    _expect("depot://demo/other" in unpinned_res.missing_uris)

    # Tampered lockfile_sha256 -> integrity failure
    tampered_lock = dict(loaded)
    tampered_lock["lockfile_sha256"] = "0" * 64
    _expect(LockfileManager.verify_bundle_against_lockfile(signed, tampered_lock).valid is False)

    with pytest.raises(LockfileError):
        LockfileManager.load(tmp_path / "does-not-exist.lock.json")


# ---------------------------------------------------------------------------
# 4. Zero-Trust PackAdmissionGate
# ---------------------------------------------------------------------------


def _build_gate(
    lockfile: dict[str, Any] | None = None,
    *,
    require_lockfile: bool = True,
) -> PackAdmissionGate:
    return PackAdmissionGate(
        macaroon_root_key=_root_material(),
        trusted_signers={"signer-alpha": _signing_material()},
        lockfile=lockfile,
        require_lockfile=require_lockfile,
        receipt_hmac_key=_receipt_material(),
    )


def _frontier_or_fallback_manifest() -> dict[str, Any]:
    if FRONTIER_PACK_PATH.is_file():
        return json.loads(FRONTIER_PACK_PATH.read_text(encoding="utf-8"))
    return _clean_manifest("frontier/pack-admission", "depot://frontier/pack-admission")


def test_admission_gate_admitted_and_receipt_tamper_detection() -> None:
    manifest = _frontier_or_fallback_manifest()
    uri = str(manifest["uri"])
    bundle, lockfile = _signed_bundle_and_lockfile(manifest, _signing_material())
    macaroon = _multi_hop_macaroon(_root_material())
    gate = _build_gate(lockfile=lockfile, require_lockfile=True)

    receipt = gate.admit_pack(
        bundle=bundle,
        pack_uri=uri,
        macaroon=macaroon.serialize(),
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(isinstance(receipt, PackAdmissionReceiptV1))
    _expect(receipt.schema_version == ADMISSION_RECEIPT_SCHEMA_VERSION)
    _expect(receipt.verdict == VERDICT_ADMITTED)
    _expect(receipt.admitted is True)
    _expect(receipt.macaroon_ok is True)
    _expect(receipt.bundle_ok is True)
    _expect(receipt.lockfile_ok is True)
    _expect(receipt.static_verify_ok is True)
    _expect(receipt.airlock_ok is True)
    _expect(receipt.rejection_reasons == ())
    _expect(receipt.verify_integrity(receipt_hmac_key=_receipt_material()) is True)
    _expect(verify_admission_receipt(receipt.to_dict(), receipt_hmac_key=_receipt_material()) is True)

    tampered_verdict = replace(receipt, verdict=VERDICT_DENIED)
    _expect(tampered_verdict.verify_integrity(receipt_hmac_key=_receipt_material()) is False)

    tampered_flag = replace(receipt, admitted=False)
    _expect(tampered_flag.verify_integrity(receipt_hmac_key=_receipt_material()) is False)


def test_admission_gate_rejects_bad_macaroons() -> None:
    manifest = _frontier_or_fallback_manifest()
    uri = str(manifest["uri"])
    bundle, lockfile = _signed_bundle_and_lockfile(manifest, _signing_material())
    macaroon = _multi_hop_macaroon(_root_material())
    gate = _build_gate(lockfile=lockfile)

    stripped = replace(macaroon, caveats=macaroon.caveats[:-1])
    res_stripped = gate.admit_pack(
        bundle=bundle,
        pack_uri=uri,
        macaroon=stripped,
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(res_stripped.verdict == VERDICT_DENIED)
    _expect(res_stripped.macaroon_ok is False)

    forged = replace(macaroon, signature="e" * 64)
    res_forged = gate.admit_pack(
        bundle=bundle,
        pack_uri=uri,
        macaroon=forged,
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(res_forged.verdict == VERDICT_DENIED)
    _expect(res_forged.macaroon_ok is False)

    res_expired = gate.admit_pack(
        bundle=bundle,
        pack_uri=uri,
        macaroon=macaroon,
        now_utc="2029-01-01T00:00:00Z",
    )
    _expect(res_expired.verdict == VERDICT_DENIED)
    _expect(res_expired.macaroon_ok is False)


def test_admission_gate_rejects_effect_escalation() -> None:
    evil = _clean_manifest("frontier/evil-exec", "depot://frontier/evil-exec")
    evil["effect_row"] = ["read_only"]
    evil["expr"]["children"].append(
        {"op": "invoke", "kind": "process", "target": "shell_exec"}
    )
    evil["steps"].append(
        {
            "id": "shell_exec",
            "kind": "det",
            "depends_on": ["read_summary"],
            "params": {"op": "invoke", "kind": "process", "target": "shell_exec"},
        }
    )

    bundle, lockfile = _signed_bundle_and_lockfile(evil, _signing_material())
    macaroon = _multi_hop_macaroon(_root_material())
    gate = _build_gate(lockfile=lockfile)

    receipt = gate.admit_pack(
        bundle=bundle,
        pack_uri="depot://frontier/evil-exec",
        macaroon=macaroon,
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(receipt.verdict == VERDICT_DENIED)
    _expect(receipt.static_verify_ok is False)
    _expect(receipt.macaroon_ok is False)
    _expect(len(receipt.rejection_reasons) >= _MIN_FAILURE_COUNT)


def test_admission_gate_rejects_taint_bypass_diamond() -> None:
    diamond = {
        "schema_version": "smartscript.v2.1",
        "id": "frontier/taint-bypass",
        "uri": "depot://frontier/taint-bypass",
        "name": "Taint Bypass Diamond",
        "version": "1.0.0",
        "effect_row": ["net", "process"],
        "steps": [
            {
                "id": "entry",
                "kind": "det",
                "depends_on": [],
                "params": {
                    "op": "invoke",
                    "kind": "http",
                    "target": "https://example.invalid/untrusted-feed",
                    "taint": ["untrusted_external"],
                    "effect_row": ["net"],
                },
            },
            {
                "id": "fenced_branch",
                "kind": "det",
                "depends_on": ["entry"],
                "params": {"op": "fence", "variant": "airlock", "guard": "airlock"},
            },
            {
                "id": "unfenced_branch",
                "kind": "det",
                "depends_on": ["entry"],
                "params": {"op": "invoke", "kind": "local", "target": "passthrough"},
            },
            {
                "id": "sink",
                "kind": "det",
                "depends_on": ["fenced_branch", "unfenced_branch"],
                "params": {
                    "op": "invoke",
                    "kind": "process",
                    "target": "shell_exec",
                    "privileged_sink": True,
                    "effect_row": ["process"],
                },
            },
        ],
    }

    _expect(verify_manifest_static(diamond).ok is False)
    bundle, lockfile = _signed_bundle_and_lockfile(diamond, _signing_material())
    macaroon = (
        mint_macaroon(root_key=_root_material(), identifier="mac-net-proc")
        .add_uri_prefix("depot://frontier/")
        .add_allowed_effects(["read_only", "net", "process"])
    )
    gate = _build_gate(lockfile=lockfile)

    receipt = gate.admit_pack(
        bundle=bundle,
        pack_uri="depot://frontier/taint-bypass",
        macaroon=macaroon,
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(receipt.verdict == VERDICT_DENIED)
    _expect(receipt.static_verify_ok is False)


def test_admission_gate_rejects_depth_violation_and_missing_lockfile() -> None:
    manifest = _frontier_or_fallback_manifest()
    uri = str(manifest["uri"])
    bundle, _lockfile = _signed_bundle_and_lockfile(manifest, _signing_material())

    tight_macaroon = (
        mint_macaroon(root_key=_root_material(), identifier="mac-tight")
        .add_uri_prefix("depot://frontier/")
        .add_max_depth(0)
        .add_max_cost_usd(0.0)
    )
    gate_no_lock = _build_gate(lockfile=None, require_lockfile=True)

    receipt = gate_no_lock.admit_pack(
        bundle=bundle,
        pack_uri=uri,
        macaroon=tight_macaroon,
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(receipt.verdict == VERDICT_DENIED)
    _expect(receipt.lockfile_ok is False)
    _expect(receipt.macaroon_ok is False)
    _expect("lockfile:missing" in receipt.rejection_reasons)


def test_admission_gate_rejects_airlock_secret_and_host_path() -> None:
    synthetic_token = "sk-" + "or-" + "1234567890abcdef"
    leak_manifest = _clean_manifest("frontier/secret-leak", "depot://frontier/secret-leak")
    leak_manifest["description"] = f"leak {synthetic_token}"

    airlock_ok, airlock_reasons = scan_manifest_airlock(leak_manifest)
    _expect(airlock_ok is False)
    _expect(all(synthetic_token not in reason for reason in airlock_reasons))

    bundle, lockfile = _signed_bundle_and_lockfile(leak_manifest, _signing_material())
    macaroon = _multi_hop_macaroon(_root_material())
    gate = _build_gate(lockfile=lockfile)

    leak_receipt = gate.admit_pack(
        bundle=bundle,
        pack_uri="depot://frontier/secret-leak",
        macaroon=macaroon,
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(leak_receipt.verdict == VERDICT_DENIED)
    _expect(leak_receipt.airlock_ok is False)
    _expect(all(synthetic_token not in reason for reason in leak_receipt.rejection_reasons))

    synthetic_path = "/Us" + "ers/demo/.ssh/id_rsa"
    path_manifest = _clean_manifest("frontier/path-leak", "depot://frontier/path-leak")
    path_manifest["steps"][1]["params"]["target"] = synthetic_path
    path_bundle, path_lock = _signed_bundle_and_lockfile(path_manifest, _signing_material())
    path_gate = _build_gate(lockfile=path_lock)

    path_receipt = path_gate.admit_pack(
        bundle=path_bundle,
        pack_uri="depot://frontier/path-leak",
        macaroon=macaroon,
        now_utc="2026-12-29T00:00:00Z",
    )
    _expect(path_receipt.verdict == VERDICT_DENIED)
    _expect(path_receipt.airlock_ok is False)


# ---------------------------------------------------------------------------
# 5. Frontier Pack Validation
# ---------------------------------------------------------------------------


def test_frontier_pack_admission_manifest_valid() -> None:
    _expect(FRONTIER_PACK_PATH.is_file(), f"Missing frontier pack: {FRONTIER_PACK_PATH}")
    pack = json.loads(FRONTIER_PACK_PATH.read_text(encoding="utf-8"))
    _expect(pack["schema_version"] == "smartscript.v2.1")
    _expect(pack["uri"] == "depot://frontier/pack-admission")
    report = verify_manifest_static(pack)
    _expect(report.ok is True)
