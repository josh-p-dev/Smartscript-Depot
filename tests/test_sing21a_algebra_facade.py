"""Facade parity, LOC ceiling, and end-to-end tests for SING-21A algebra split."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from smartscript_depot.core import (
    _algebra_combinators,
    _algebra_compiler,
    _algebra_primitives,
    algebra,
)
from smartscript_depot.core.algebra import (
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _merkle_digest,
    _windows_subprocess_kwargs,
    compile_expr,
)

EXPECTED_PRIMITIVES = (
    "Invoke",
    "Resolve",
    "Encode",
    "Decode",
    "Judge",
    "Structurize",
    "Store",
    "Fence",
)

EXPECTED_COMBINATORS = (
    "Compose",
    "Pipe",
    "FanOut",
    "Fallback",
    "Map",
    "Filter",
    "Branch",
    "Recurse",
    "Partial",
    "Adapt",
)

EXPECTED_COMPILER = ("compile_expr",)

EXPECTED_PRIVATE_HELPERS = (
    "_merkle_digest",
    "_windows_subprocess_kwargs",
    "_compile_meta",
    "_make_predicate",
    "_compile_expr_v1_guard",
    "_validate_opaque_s0_leaf",
    "_lookup_toolset_callable",
    "_matches_expected_type",
    "_validate_dict_against_schema",
    "_extract_json_object",
    "_json_safe_value",
)


def test_algebra_facade_loc_ceiling() -> None:
    algebra_path = Path(algebra.__file__)
    loc = len(algebra_path.read_text(encoding="utf-8").splitlines())
    assert loc <= 450, f"Expected algebra.py <= 450 LOC, got {loc}"


def test_all_exports_and_submodule_identity() -> None:
    exported = set(algebra.__all__)
    for name in (*EXPECTED_PRIMITIVES, *EXPECTED_COMBINATORS, *EXPECTED_COMPILER):
        assert name in exported, f"Missing {name!r} in algebra.__all__"
        assert hasattr(algebra, name), f"Missing attribute {name!r} on algebra facade"

    for name in EXPECTED_PRIMITIVES:
        assert getattr(algebra, name) is getattr(_algebra_primitives, name)

    for name in EXPECTED_COMBINATORS:
        assert getattr(algebra, name) is getattr(_algebra_combinators, name)

    assert algebra.compile_expr is _algebra_compiler.compile_expr

    for name in EXPECTED_PRIVATE_HELPERS:
        assert callable(getattr(algebra, name)), f"Missing callable helper {name!r}"


def test_compile_expr_and_combinators_end_to_end() -> None:
    def double(inp: int) -> int:
        return inp * 2

    def add_one(inp: int) -> int:
        return inp + 1

    def is_even(inp: int) -> bool:
        return inp % 2 == 0

    ctx = ExecContext(
        inputs={"seed": 3},
        bindings={"double": double, "add_one": add_one, "is_even": is_even},
    )

    expr = {
        "op": "pipe",
        "steps": [
            {"op": "call", "target": "double"},
            {"op": "call", "target": "add_one"},
        ],
    }
    graph = compile_expr(expr)
    res = graph(3, ctx)
    assert res.ok is True
    assert res.value == 7
    assert res.verdict == "ALIGNED"
    assert len(ctx.trace) == 2

    # Fan-out + operator overloading (>> and |)
    fan = (algebra.Comb(lambda x, _c: AlgebraicResult(value=x + 1), op="inc")
           | algebra.Comb(lambda x, _c: AlgebraicResult(value=x * 3), op="triple"))
    fan_res = fan(4, ExecContext())
    assert fan_res.ok is True
    assert fan_res.value == (5, 12)

    # Map + Filter over a real sequence
    map_filter = (
        algebra.Filter(is_even)
        >> algebra.Map(Comb(lambda x, _c: AlgebraicResult(value=x * 10), op="scale"))
    )
    mf_res = map_filter([1, 2, 3, 4], ExecContext())
    assert mf_res.ok is True
    assert mf_res.value == [20, 40]


def test_compose_cycle_detection_and_store_roundtrip() -> None:
    cycle_ctx = ExecContext(bindings={"_compose_stack": ("self_ref",)})
    cycle_res = algebra.Compose("call", ref="self_ref")(None, cycle_ctx)
    assert cycle_res.ok is False
    assert cycle_res.verdict == "VIOLATION"
    assert "cycle" in (cycle_res.error or "").lower()

    store_ctx = ExecContext(store={})
    put_res = algebra.Store("put", key="k1")({"hello": "world"}, store_ctx)
    assert put_res.ok is True
    get_res = algebra.Store("get", key="k1")(None, store_ctx)
    assert get_res.ok is True
    assert get_res.value == {"hello": "world"}


def test_compile_expr_v1_guard_and_helpers() -> None:
    guard = compile_expr({"engine": "smartscript.expr.v1", "allow": ["role == 'admin'"]})
    assert guard({"role": "admin"}, ExecContext()).ok is True
    assert guard({"role": "guest"}, ExecContext()).ok is False

    meta = MaturityMeta.from_dict({"stage": 1, "provenance": "s1_gate"})
    assert meta.stage == 1
    assert meta.provenance == "s1_gate"

    assert _merkle_digest("abc123") == "abc123"
    assert _merkle_digest({"root": "deadbeef"}) == "deadbeef"
    assert _merkle_digest(None) is None
    assert isinstance(_windows_subprocess_kwargs(), dict)

    try:
        compile_expr({"op": "nonexistent_op_xyz"})
    except AlgebraCompileError:
        pass
    else:
        raise AssertionError("Expected AlgebraCompileError for unsupported op")


def test_comb_operators_respect_patched_facade_attrs() -> None:
    left = Comb(lambda x, _c: AlgebraicResult(value=x), op="left")
    right = Comb(lambda x, _c: AlgebraicResult(value=x), op="right")

    with patch.object(algebra, "Pipe", return_value="patched_pipe") as pipe_mock:
        assert (left >> right) == "patched_pipe"
        pipe_mock.assert_called_once_with(left, right)

    with patch.object(algebra, "FanOut", return_value="patched_fanout") as fanout_mock:
        assert (left | right) == "patched_fanout"
        fanout_mock.assert_called_once_with(left, right)

    with patch.object(algebra, "Fallback", return_value="patched_fallback") as fallback_mock:
        assert left.or_else(right) == "patched_fallback"
        fallback_mock.assert_called_once_with(left, right)
