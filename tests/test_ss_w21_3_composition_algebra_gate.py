"""Tests for SS-W21-3 pure-stdlib pack composition algebra law gate."""

from __future__ import annotations

import pathlib

import pytest

from smartscript_depot.core import algebra
from smartscript_depot.core.composition_algebra_gate import (
    LAW_ASSOCIATIVITY,
    LAW_EMPTY_OPERATOR_SET,
    LAW_IDEMPOTENCY,
    LAW_LEFT_IDENTITY,
    LAW_RIGHT_IDENTITY,
    AlgebraLawReceipt,
    CompositionAlgebraLawError,
    verify_pack_composition_algebra,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_valid_monoid_operators_pass_all_default_laws() -> None:
    operators = ("", "a", "bc", "def")
    receipt = verify_pack_composition_algebra(
        operators,
        identity="",
        compose=lambda x, y: x + y,
    )
    assert isinstance(receipt, AlgebraLawReceipt)
    assert receipt.laws_satisfied is True
    assert receipt.checked_laws == (
        LAW_LEFT_IDENTITY,
        LAW_RIGHT_IDENTITY,
        LAW_ASSOCIATIVITY,
    )
    assert receipt.violated_laws == ()
    assert receipt.sample_count == 4 + 4 + (4**3)
    assert len(receipt.receipt_sha384) == 96
    assert receipt.verified_at_utc.endswith("+00:00")
    data = receipt.to_dict()
    assert data["laws_satisfied"] is True
    assert data["receipt_sha384"] == receipt.receipt_sha384


def test_algebra_module_exports_gate_symbols() -> None:
    assert algebra.AlgebraLawReceipt is AlgebraLawReceipt
    assert algebra.CompositionAlgebraLawError is CompositionAlgebraLawError
    assert algebra.verify_pack_composition_algebra is verify_pack_composition_algebra
    assert "AlgebraLawReceipt" in algebra.__all__
    assert "verify_pack_composition_algebra" in algebra.__all__


def test_non_associative_operator_fails_closed() -> None:
    # Subtraction is not associative: (a - b) - c != a - (b - c)
    # Also fails left_identity for non-zero a: 0 - a == -a != a
    # Define a custom op with exact identity 0 that is non-associative:
    # x * y = (x + y) if (x == 0 or y == 0) else (x - y)
    def non_assoc(x: int, y: int) -> int:
        if x == 0:
            return y
        if y == 0:
            return x
        return x - y

    receipt = verify_pack_composition_algebra((0, 1, 2, 3), identity=0, compose=non_assoc)
    assert receipt.laws_satisfied is False
    assert receipt.violated_laws == (LAW_ASSOCIATIVITY,)

    with pytest.raises(CompositionAlgebraLawError) as exc_info:
        verify_pack_composition_algebra(
            (0, 1, 2, 3),
            identity=0,
            compose=non_assoc,
            fail_closed=True,
        )
    assert LAW_ASSOCIATIVITY in exc_info.value.receipt.violated_laws


def test_left_identity_violation_fails_closed() -> None:
    # Left identity breaks because compose(identity, a) prepends "prefix:"
    def broken_left(x: str, y: str) -> str:
        if x == "__id__":
            return f"prefix:{y}"
        if y == "__id__":
            return x
        return f"{x}+{y}"

    receipt = verify_pack_composition_algebra(("a", "b"), identity="__id__", compose=broken_left)
    assert receipt.laws_satisfied is False
    assert LAW_LEFT_IDENTITY in receipt.violated_laws
    assert LAW_RIGHT_IDENTITY not in receipt.violated_laws


def test_right_identity_violation_fails_closed() -> None:
    # Right identity breaks because compose(a, identity) appends ":suffix"
    def broken_right(x: str, y: str) -> str:
        if x == "__id__":
            return y
        if y == "__id__":
            return f"{x}:suffix"
        return f"{x}+{y}"

    receipt = verify_pack_composition_algebra(("a", "b"), identity="__id__", compose=broken_right)
    assert receipt.laws_satisfied is False
    assert LAW_RIGHT_IDENTITY in receipt.violated_laws
    assert LAW_LEFT_IDENTITY not in receipt.violated_laws


def test_idempotency_law_passes_and_fails_closed() -> None:
    sets = (frozenset(), frozenset({"a"}), frozenset({"a", "b"}))
    ok_receipt = verify_pack_composition_algebra(
        sets,
        identity=frozenset(),
        compose=lambda x, y: x | y,
        check_idempotency=True,
    )
    assert ok_receipt.laws_satisfied is True
    assert LAW_IDEMPOTENCY in ok_receipt.checked_laws
    assert ok_receipt.sample_count == 3 + 3 + (3**3) + 3

    bad_receipt = verify_pack_composition_algebra(
        (0, 1, 2),
        identity=0,
        compose=lambda x, y: x + y,
        check_idempotency=True,
    )
    assert bad_receipt.laws_satisfied is False
    assert bad_receipt.violated_laws == (LAW_IDEMPOTENCY,)

    with pytest.raises(CompositionAlgebraLawError) as exc_info:
        verify_pack_composition_algebra(
            (0, 1, 2),
            identity=0,
            compose=lambda x, y: x + y,
            check_idempotency=True,
            fail_closed=True,
        )
    assert exc_info.value.receipt.violated_laws == (LAW_IDEMPOTENCY,)


def test_empty_operator_set_fails_closed() -> None:
    receipt = verify_pack_composition_algebra((), identity=0, compose=lambda x, y: x + y)
    assert receipt.laws_satisfied is False
    assert receipt.violated_laws == (LAW_EMPTY_OPERATOR_SET,)
    assert receipt.sample_count == 0


def test_do_router_ceiling_and_zero_fractalpus_imports() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250

    src_dir = REPO_ROOT / "src" / "smartscript_depot"
    forbidden = "fractal" + "pus"
    for py_file in src_dir.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert forbidden not in text, f"Forbidden runtime coupling import in {py_file}"
