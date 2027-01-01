"""Pure-stdlib pack composition algebra & identity/associativity law gate."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TypeVar

from smartscript_depot.core.canonical import canonical_json_bytes

T = TypeVar("T")

__all__ = [
    "LAW_ASSOCIATIVITY",
    "LAW_EMPTY_OPERATOR_SET",
    "LAW_IDEMPOTENCY",
    "LAW_LEFT_IDENTITY",
    "LAW_RIGHT_IDENTITY",
    "AlgebraLawReceipt",
    "CompositionAlgebraLawError",
    "verify_pack_composition_algebra",
]

LAW_LEFT_IDENTITY = "left_identity"
LAW_RIGHT_IDENTITY = "right_identity"
LAW_ASSOCIATIVITY = "associativity"
LAW_IDEMPOTENCY = "idempotency"
LAW_EMPTY_OPERATOR_SET = "empty_operator_set"


@dataclass(frozen=True)
class AlgebraLawReceipt:
    """Immutable SHA-384-sealed receipt for a composition algebra law check."""

    laws_satisfied: bool
    checked_laws: tuple[str, ...]
    violated_laws: tuple[str, ...]
    sample_count: int
    receipt_sha384: str
    verified_at_utc: str
    violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the receipt to a plain dictionary."""
        return {
            "laws_satisfied": self.laws_satisfied,
            "checked_laws": list(self.checked_laws),
            "violated_laws": list(self.violated_laws),
            "sample_count": self.sample_count,
            "receipt_sha384": self.receipt_sha384,
            "verified_at_utc": self.verified_at_utc,
            "violations": list(self.violations),
        }


class CompositionAlgebraLawError(ValueError):
    """Raised when ``fail_closed=True`` and one or more composition laws fail."""

    def __init__(self, receipt: AlgebraLawReceipt) -> None:
        self.receipt = receipt
        laws = ", ".join(receipt.violated_laws) or "unknown"
        super().__init__(f"Composition algebra law gate failed closed: {laws}")


def _seal_receipt_sha384(
    *,
    laws_satisfied: bool,
    checked_laws: tuple[str, ...],
    violated_laws: tuple[str, ...],
    sample_count: int,
    verified_at_utc: str,
    violations: tuple[str, ...],
) -> str:
    payload = {
        "laws_satisfied": laws_satisfied,
        "checked_laws": list(checked_laws),
        "violated_laws": list(violated_laws),
        "sample_count": sample_count,
        "verified_at_utc": verified_at_utc,
        "violations": list(violations),
    }
    return hashlib.sha384(canonical_json_bytes(payload)).hexdigest()


def _default_equals(left: T, right: T) -> bool:
    return bool(left == right)


def verify_pack_composition_algebra(
    operators: Sequence[T],
    identity: T,
    compose: Callable[[T, T], T],
    *,
    equals: Callable[[T, T], bool] | None = None,
    check_idempotency: bool = False,
    fail_closed: bool = False,
) -> AlgebraLawReceipt:
    """Verify monoid/idempotency composition laws for a sequence of pack operators.

    Checks:
      - ``left_identity``: ``compose(identity, a) == a``
      - ``right_identity``: ``compose(a, identity) == a``
      - ``associativity``: ``compose(compose(a, b), c) == compose(a, compose(b, c))``
      - ``idempotency`` (when ``check_idempotency=True``): ``compose(a, a) == a``

    Returns an :class:`AlgebraLawReceipt` sealed with SHA-384 and a UTC timestamp.
    When ``operators`` is empty, fails closed with ``empty_operator_set``.
    When ``fail_closed=True`` and any law is violated, raises
    :class:`CompositionAlgebraLawError` carrying the receipt.
    """
    ops = tuple(operators)
    eq = equals if equals is not None else _default_equals
    checked_list = [LAW_LEFT_IDENTITY, LAW_RIGHT_IDENTITY, LAW_ASSOCIATIVITY]
    if check_idempotency:
        checked_list.append(LAW_IDEMPOTENCY)
    checked_laws = tuple(checked_list)
    verified_at_utc = datetime.now(UTC).isoformat()

    if not ops:
        violated_laws = (LAW_EMPTY_OPERATOR_SET,)
        violations = ("empty_operator_set: at least one operator is required",)
        receipt_sha384 = _seal_receipt_sha384(
            laws_satisfied=False,
            checked_laws=checked_laws,
            violated_laws=violated_laws,
            sample_count=0,
            verified_at_utc=verified_at_utc,
            violations=violations,
        )
        receipt = AlgebraLawReceipt(
            laws_satisfied=False,
            checked_laws=checked_laws,
            violated_laws=violated_laws,
            sample_count=0,
            receipt_sha384=receipt_sha384,
            verified_at_utc=verified_at_utc,
            violations=violations,
        )
        if fail_closed:
            raise CompositionAlgebraLawError(receipt)
        return receipt

    violated: list[str] = []
    violations: list[str] = []
    sample_count = 0

    for idx, op_a in enumerate(ops):
        sample_count += 1
        if not eq(compose(identity, op_a), op_a):
            if LAW_LEFT_IDENTITY not in violated:
                violated.append(LAW_LEFT_IDENTITY)
            violations.append(f"{LAW_LEFT_IDENTITY}: failed at index {idx}")

    for idx, op_a in enumerate(ops):
        sample_count += 1
        if not eq(compose(op_a, identity), op_a):
            if LAW_RIGHT_IDENTITY not in violated:
                violated.append(LAW_RIGHT_IDENTITY)
            violations.append(f"{LAW_RIGHT_IDENTITY}: failed at index {idx}")

    for idx_a, op_a in enumerate(ops):
        for idx_b, op_b in enumerate(ops):
            for idx_c, op_c in enumerate(ops):
                sample_count += 1
                lhs = compose(compose(op_a, op_b), op_c)
                rhs = compose(op_a, compose(op_b, op_c))
                if not eq(lhs, rhs):
                    if LAW_ASSOCIATIVITY not in violated:
                        violated.append(LAW_ASSOCIATIVITY)
                    violations.append(
                        f"{LAW_ASSOCIATIVITY}: failed at indices ({idx_a}, {idx_b}, {idx_c})"
                    )

    if check_idempotency:
        for idx, op_a in enumerate(ops):
            sample_count += 1
            if not eq(compose(op_a, op_a), op_a):
                if LAW_IDEMPOTENCY not in violated:
                    violated.append(LAW_IDEMPOTENCY)
                violations.append(f"{LAW_IDEMPOTENCY}: failed at index {idx}")

    violated_laws = tuple(violated)
    violations_tuple = tuple(violations)
    laws_satisfied = len(violated_laws) == 0
    receipt_sha384 = _seal_receipt_sha384(
        laws_satisfied=laws_satisfied,
        checked_laws=checked_laws,
        violated_laws=violated_laws,
        sample_count=sample_count,
        verified_at_utc=verified_at_utc,
        violations=violations_tuple,
    )
    receipt = AlgebraLawReceipt(
        laws_satisfied=laws_satisfied,
        checked_laws=checked_laws,
        violated_laws=violated_laws,
        sample_count=sample_count,
        receipt_sha384=receipt_sha384,
        verified_at_utc=verified_at_utc,
        violations=violations_tuple,
    )
    if fail_closed and not laws_satisfied:
        raise CompositionAlgebraLawError(receipt)
    return receipt
