"""Behavioral and adversarial tests for the SHA-384 verdict provenance ledger and replay crucible."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from smartscript_depot.benchmarks.verdict_provenance_crucible import (
    GENESIS_VERDICT_CHAIN_SHA384,
    VERDICT_LEDGER_SCHEMA_VERSION,
    VerdictLedgerEntry,
    append_verdict_ledger_entry,
    replay_verdict_ledger,
    run_verdict_provenance_crucible,
    verify_verdict_ledger_chain,
)
from smartscript_depot.core.verdicts import (
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
    append_verdict_provenance_entry,
    compute_verdict_sha384,
    replay_verdict_provenance_ledger,
    verify_verdict_provenance_chain,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _deterministic_evaluator(admission_input: Any) -> ConstitutionalVerdictV1:
    data = dict(admission_input) if isinstance(admission_input, dict) else {"raw": str(admission_input)}
    if data.get("blocked"):
        return ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.VIOLATION.value,
            g8_action="block",
            constitution_sha256="a" * 64,
            target_sha256="b" * 64,
            provenance="test_deterministic",
            evidence_refs=["policy:blocked"],
        )
    return ConstitutionalVerdictV1(
        verdict=AlignmentVerdict.ALIGNED.value,
        g8_action="proceed",
        constitution_sha256="a" * 64,
        target_sha256="c" * 64,
        provenance="test_deterministic",
        evidence_refs=["policy:ok"],
    )


def _build_sample_ledger() -> tuple[list[VerdictLedgerEntry], list[dict[str, Any]]]:
    inputs: list[dict[str, Any]] = [
        {"pack": "alpha", "blocked": False, "seq": 0},
        {"pack": "beta", "blocked": True, "seq": 1},
        {"pack": "gamma", "blocked": False, "seq": 2},
    ]
    ledger: list[VerdictLedgerEntry] = []
    for idx, payload in enumerate(inputs):
        entry = append_verdict_ledger_entry(
            ledger,
            admission_id=f"adm-{idx}",
            pack_id=f"depot://test/{payload['pack']}",
            admission_input=payload,
            verdict=_deterministic_evaluator(payload),
            recorded_utc=f"2027-01-01T00:00:0{idx}+00:00",
        )
        ledger.append(entry)
    return ledger, inputs


def test_run_verdict_provenance_crucible_passes_with_full_parity() -> None:
    receipt = run_verdict_provenance_crucible()
    assert receipt.passed is True
    assert receipt.schema_version == VERDICT_LEDGER_SCHEMA_VERSION
    assert receipt.entry_count == 4
    assert receipt.replay_matches == 4
    assert receipt.replay_parity_pct == 100.0
    assert receipt.chain_valid is True
    assert receipt.tamper_probe_caught is True
    assert receipt.tampered_index is None
    assert receipt.reason == "OK"
    assert len(receipt.head_sha384) == 96
    assert receipt.to_dict()["head_sha384"] == receipt.head_sha384


def test_one_byte_tamper_in_verdict_or_hashes_fails_closed() -> None:
    ledger, _ = _build_sample_ledger()
    target = ledger[1]

    # Flip VIOLATION -> ALIGNED
    flipped_verdict = dict(target.verdict)
    flipped_verdict["verdict"] = AlignmentVerdict.ALIGNED.value
    tampered_verdict = list(ledger)
    tampered_verdict[1] = VerdictLedgerEntry(
        **{**target.to_dict(), "verdict": flipped_verdict}
    )
    res_verdict = verify_verdict_ledger_chain(tampered_verdict)
    assert res_verdict.valid is False
    assert res_verdict.tampered_index == 1
    assert res_verdict.reason == "ENTRY_HASH_MISMATCH"

    # Alter g8_action
    mutated_action = dict(target.verdict)
    mutated_action["g8_action"] = "proceed"
    tampered_action = list(ledger)
    tampered_action[1] = VerdictLedgerEntry(
        **{**target.to_dict(), "verdict": mutated_action}
    )
    res_action = verify_verdict_ledger_chain(tampered_action)
    assert res_action.valid is False
    assert res_action.tampered_index == 1
    assert res_action.reason == "ENTRY_HASH_MISMATCH"

    # Flip 1 hex char in entry_sha384
    flipped_char = "0" if target.entry_sha384[-1] != "0" else "1"
    tampered_entry_hash = list(ledger)
    tampered_entry_hash[1] = VerdictLedgerEntry(
        **{**target.to_dict(), "entry_sha384": target.entry_sha384[:-1] + flipped_char}
    )
    res_hash = verify_verdict_ledger_chain(tampered_entry_hash)
    assert res_hash.valid is False
    assert res_hash.tampered_index == 1
    assert res_hash.reason == "ENTRY_HASH_MISMATCH"

    # Flip 1 hex char in previous_entry_sha384
    flipped_prev_char = "0" if target.previous_entry_sha384[-1] != "0" else "1"
    tampered_prev = list(ledger)
    tampered_prev[1] = VerdictLedgerEntry(
        **{
            **target.to_dict(),
            "previous_entry_sha384": target.previous_entry_sha384[:-1] + flipped_prev_char,
        }
    )
    res_prev = verify_verdict_ledger_chain(tampered_prev)
    assert res_prev.valid is False
    assert res_prev.tampered_index == 1
    assert res_prev.reason == "BROKEN_CHAIN_LINK"


def test_replay_verdict_drift_fails_closed() -> None:
    ledger, inputs = _build_sample_ledger()

    def drifted_evaluator(admission_input: Any) -> ConstitutionalVerdictV1:
        base = _deterministic_evaluator(admission_input)
        if isinstance(admission_input, dict) and admission_input.get("seq") == 2:
            return ConstitutionalVerdictV1(
                verdict=base.verdict,
                g8_action="escalate",
                constitution_sha256=base.constitution_sha256,
                target_sha256=base.target_sha256,
                provenance=base.provenance,
                evidence_refs=base.evidence_refs,
            )
        return base

    result = replay_verdict_ledger(ledger, inputs, drifted_evaluator)
    assert result.valid is False
    assert result.tampered_index == 2
    assert result.reason == "REPLAY_VERDICT_DRIFT"


def test_replay_input_digest_mismatch_fails_closed() -> None:
    ledger, inputs = _build_sample_ledger()
    altered_inputs = [dict(item) for item in inputs]
    altered_inputs[0]["pack"] = "alpha-tampered"

    result = replay_verdict_ledger(ledger, altered_inputs, _deterministic_evaluator)
    assert result.valid is False
    assert result.tampered_index == 0
    assert result.reason == "REPLAY_INPUT_DIGEST_MISMATCH"


def test_sequence_gap_reorder_empty_and_invalid_verdict_fail_closed() -> None:
    ledger, _ = _build_sample_ledger()

    empty_res = verify_verdict_ledger_chain([])
    assert empty_res.valid is False
    assert empty_res.head_sha384 == GENESIS_VERDICT_CHAIN_SHA384
    assert empty_res.reason == "EMPTY_LEDGER"

    # Sequence gap (remove middle entry)
    gap_res = verify_verdict_ledger_chain([ledger[0], ledger[2]])
    assert gap_res.valid is False
    assert gap_res.tampered_index == 1
    assert gap_res.reason == "SEQUENCE_GAP"

    # Reordered entries
    reordered_res = verify_verdict_ledger_chain([ledger[1], ledger[0], ledger[2]])
    assert reordered_res.valid is False
    assert reordered_res.tampered_index == 0
    assert reordered_res.reason == "SEQUENCE_GAP"

    # Invalid verdict string
    bad_verdict_dict = ledger[0].to_dict()
    bad_verdict_dict["verdict"] = {**ledger[0].verdict, "verdict": "NOT_A_REAL_VERDICT"}
    bad_res = verify_verdict_ledger_chain([bad_verdict_dict])
    assert bad_res.valid is False
    assert bad_res.tampered_index == 0
    assert bad_res.reason == "INVALID_VERDICT"


def test_core_verdicts_wiring_with_receipt() -> None:
    verdict = ConstitutionalVerdictV1(
        verdict=AlignmentVerdict.ALIGNED.value,
        g8_action="proceed",
        constitution_sha256="1" * 64,
        target_sha256="2" * 64,
        provenance="s0_deterministic",
        evidence_refs=["check:passed"],
    )
    digest = compute_verdict_sha384(verdict)
    assert len(digest) == 96
    assert compute_verdict_sha384(verdict.to_dict()) == digest

    receipt = SmartScriptRunReceipt(
        script_id="depot://test/script",
        run_id="run-001",
        status="ok",
        provenance="s0_deterministic",
        verdict=verdict,
    )
    sig = receipt.sign(key="unit-test-key")
    assert sig
    assert receipt.verify_signature(key="unit-test-key") is True

    admission_input = receipt.to_dict()
    ledger: list[VerdictLedgerEntry] = []
    entry = append_verdict_provenance_entry(
        ledger,
        admission_id=receipt.run_id,
        pack_id=receipt.script_id,
        admission_input=admission_input,
        verdict=verdict,
    )
    ledger.append(entry)

    chain_res = verify_verdict_provenance_chain(ledger)
    assert chain_res.valid is True
    assert chain_res.head_sha384 == entry.entry_sha384

    replay_res = replay_verdict_provenance_ledger(
        ledger,
        [admission_input],
        lambda _inp: verdict,
    )
    assert replay_res.valid is True
    assert replay_res.checked_entries == 1


def test_architectural_invariants_do_router_and_zero_coupling() -> None:
    do_router = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    line_count = len(do_router.read_text(encoding="utf-8").splitlines())
    assert line_count <= 250, f"do_router.py exceeded 250 LOC: {line_count}"

    for rel_path in (
        "src/smartscript_depot/benchmarks/verdict_provenance_crucible.py",
        "src/smartscript_depot/core/verdicts.py",
    ):
        source = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel_path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus"), (
                        f"Forbidden fractalpus import in {rel_path}: {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert not node.module.startswith("fractalpus"), (
                    f"Forbidden fractalpus import in {rel_path}: {node.module}"
                )
