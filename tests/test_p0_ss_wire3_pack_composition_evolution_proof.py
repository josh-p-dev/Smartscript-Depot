"""End-to-end cryptographic proof tests for SS-WIRE-3 multi-pack composition crucible."""

from __future__ import annotations

import copy
import json

from smartscript_depot.benchmarks.pack_composition_evolution_crucible import (
    BUNDLED_PACK_URIS,
    RECEIPT_SCHEMA_VERSION,
    SQUAD_PURITY_LABEL,
    main,
    run_pack_composition_evolution_crucible,
    verify_composition_evolution_receipt,
)

_HEX_CHARS = frozenset("0123456789abcdef")


def test_pack_composition_evolution_crucible_executes_unmocked() -> None:
    receipt = run_pack_composition_evolution_crucible()
    payload = receipt.to_dict()

    assert receipt.schema_version == RECEIPT_SCHEMA_VERSION
    assert receipt.chain_status == "succeeded"
    assert receipt.pack_uris == BUNDLED_PACK_URIS
    assert len(receipt.pack_uris) == 4
    assert receipt.total_steps > 0
    assert receipt.elapsed_ms >= 0.0

    # All four bundled library packs and chained S2 step must succeed.
    assert len(receipt.step_statuses) == 5
    assert all(status == "succeeded" for status in receipt.step_statuses.values())

    # Tier mix must have exact S0/S1/S2 integer counts summing to total_steps, all > 0.
    assert set(receipt.tier_mix.keys()) == {"S0", "S1", "S2"}
    assert all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in receipt.tier_mix.values())
    assert sum(receipt.tier_mix.values()) == receipt.total_steps

    # Purity verification must prove pure-Python stdlib squad.
    assert receipt.squad_purity == SQUAD_PURITY_LABEL
    assert receipt.purity_checks == {
        "zero_host_runtime_imports": True,
        "zero_runtime_deps": True,
    }

    # Evolution seed must carry live outcomes bound to the chain provenance.
    seed = receipt.evolution_seed
    assert seed["outcomes_count"] >= 1
    assert seed["pack_uris"] == list(BUNDLED_PACK_URIS)
    assert seed["tier_mix"] == receipt.tier_mix
    assert seed["squad_purity"] == SQUAD_PURITY_LABEL
    assert seed["chain_provenance_sha384"] == receipt.chain_provenance_sha384

    # SHA-384 seal must be 96 lowercase hex chars and pass verification.
    assert len(receipt.receipt_sha384) == 96
    assert all(ch in _HEX_CHARS for ch in receipt.receipt_sha384)
    assert len(receipt.chain_provenance_sha384) == 96
    assert all(ch in _HEX_CHARS for ch in receipt.chain_provenance_sha384)
    assert verify_composition_evolution_receipt(payload) is True


def test_receipt_verification_fails_closed_on_any_tamper() -> None:
    receipt = run_pack_composition_evolution_crucible()
    base = receipt.to_dict()
    assert verify_composition_evolution_receipt(base) is True

    # 1. Tamper tier_mix
    t_tier = copy.deepcopy(base)
    t_tier["tier_mix"]["S0"] += 1
    assert verify_composition_evolution_receipt(t_tier) is False

    # 2. Tamper pack_uris
    t_uris = copy.deepcopy(base)
    t_uris["pack_uris"].append("depot://library/injected-pack")
    assert verify_composition_evolution_receipt(t_uris) is False

    # 3. Tamper evolution_seed outcomes_count
    t_seed = copy.deepcopy(base)
    t_seed["evolution_seed"]["outcomes_count"] += 10
    assert verify_composition_evolution_receipt(t_seed) is False

    # 4. Tamper squad_purity
    t_purity = copy.deepcopy(base)
    t_purity["squad_purity"] = "hybrid_external"
    assert verify_composition_evolution_receipt(t_purity) is False

    # 5. Tamper chain_provenance_sha384
    t_prov = copy.deepcopy(base)
    t_prov["chain_provenance_sha384"] = "0" * 96
    assert verify_composition_evolution_receipt(t_prov) is False

    # 6. Tamper receipt_sha384
    t_seal = copy.deepcopy(base)
    t_seal["receipt_sha384"] = ("a" if base["receipt_sha384"][0] != "a" else "b") + base["receipt_sha384"][1:]
    assert verify_composition_evolution_receipt(t_seal) is False


def test_cli_main_emits_verified_receipt_json(capsys: object) -> None:
    rc = main()
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    parsed = json.loads(captured.out)
    assert verify_composition_evolution_receipt(parsed) is True
