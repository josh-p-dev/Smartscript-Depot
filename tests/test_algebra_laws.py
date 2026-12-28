"""Algebraic laws, verdict lattice, termination invariants, and v2.1 explain/pack tests."""

from __future__ import annotations

import importlib.util
import itertools
import json
import random
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.dag import load_manifest_from_file, topological_sort_steps
from smartscript_depot.core.verdicts import ALIGNMENT_VERDICTS
from smartscript_depot.explain import explain_dict, explain_pack, infer_effects

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"
PACKS_ROOT = SRC_ROOT / "packs"
EXPLAIN_MODULE_PATH = SRC_ROOT / "explain.py"

FORBIDDEN_TERM = "".join(("frac", "tal", "pus"))  # noqa: FLY002

# G8 verdict severity lattice:
# ALIGNED (identity) < ESCALATE_TO_CURIOUS_S2 < ESCALATE_TO_S2B < INTELLIGENCE_UNAVAILABLE < VIOLATION (absorbing)
G8_SEVERITY_ORDER: tuple[str, ...] = (
    "ALIGNED",
    "ESCALATE_TO_CURIOUS_S2",
    "ESCALATE_TO_S2B",
    "INTELLIGENCE_UNAVAILABLE",
    "VIOLATION",
)
G8_RANK: dict[str, int] = {verdict: idx for idx, verdict in enumerate(G8_SEVERITY_ORDER)}
VALID_MATURITY_KEYS: frozenset[str] = frozenset(
    {"stage", "provenance", "fallback_ref", "usage_count", "expiry", "reason"}
)


def _identity(value: Any) -> Any:
    return value


@dataclass(frozen=True)
class _Pipe:
    """Minimal pure reference Pipe combinator supporting `>>`."""

    fn: Callable[[Any], Any]

    def __rshift__(self, other: _Pipe | Callable[[Any], Any]) -> _Pipe:
        next_fn = other.fn if isinstance(other, _Pipe) else other
        return _Pipe(lambda x: next_fn(self.fn(x)))

    def __call__(self, value: Any) -> Any:
        return self.fn(value)


def g8_join(left: str, right: str) -> str:
    """Join two G8 alignment verdicts under the severity lattice."""
    if left not in G8_RANK or right not in G8_RANK:
        raise ValueError(f"Unknown verdict(s): {left!r}, {right!r}")
    return left if G8_RANK[left] >= G8_RANK[right] else right


def _fanout_verdicts(branches: list[Callable[[Any], str]], value: Any) -> str:
    """Evaluate parallel branches and reduce verdicts via `g8_join`."""
    acc = "ALIGNED"
    for branch in branches:
        acc = g8_join(acc, branch(value))
    return acc


@dataclass(frozen=True)
class _RecurseResult:
    visited: tuple[str, ...]
    steps: int
    stopped_reason: str


def _run_bounded_recurse(
    graph: dict[str, list[str]],
    start: str,
    *,
    max_depth: int,
    budget: int,
    cycle_guard: bool = True,
) -> _RecurseResult:
    """Deterministic DFS-like bounded recursion over a directed graph."""
    visited_order: list[str] = []
    seen: set[str] = set()
    steps = 0
    stopped_reason = "completed"

    def _visit(node: str, depth: int) -> None:
        nonlocal steps, stopped_reason
        if steps >= budget:
            stopped_reason = "budget"
            return
        if depth > max_depth:
            stopped_reason = "max_depth"
            return
        if cycle_guard and node in seen:
            stopped_reason = "cycle_guard"
            return
        seen.add(node)
        visited_order.append(node)
        steps += 1
        for nxt in graph.get(node, ()):
            _visit(nxt, depth + 1)

    _visit(start, 0)
    return _RecurseResult(visited=tuple(visited_order), steps=steps, stopped_reason=stopped_reason)


# ---------------------------------------------------------------------------
# 1. Pipe associativity
# ---------------------------------------------------------------------------


def test_pipe_associativity_exhaustive_pure_functions() -> None:
    funcs: list[_Pipe] = [
        _Pipe(lambda x: x + 1),
        _Pipe(lambda x: x * 2),
        _Pipe(lambda x: x - 3),
        _Pipe(lambda x: x * x),
    ]
    sample_inputs = (-5, -1, 0, 1, 2, 7, 13)
    for f, g, h in itertools.product(funcs, repeat=3):
        left_assoc = (f >> g) >> h
        right_assoc = f >> (g >> h)
        for x in sample_inputs:
            assert left_assoc(x) == right_assoc(x)


def test_pipe_associativity_randomized_fixed_seed() -> None:
    rng = random.Random(42)

    def _make_affine(a: int, b: int, m: int) -> _Pipe:
        return _Pipe(lambda x, _a=a, _b=b, _m=m: (_a * x + _b) % _m)

    for _ in range(100):
        f = _make_affine(rng.randint(1, 17), rng.randint(-20, 20), rng.randint(5, 97))
        g = _make_affine(rng.randint(1, 17), rng.randint(-20, 20), rng.randint(5, 97))
        h = _make_affine(rng.randint(1, 17), rng.randint(-20, 20), rng.randint(5, 97))
        left_assoc = (f >> g) >> h
        right_assoc = f >> (g >> h)
        for _ in range(5):
            x = rng.randint(-1000, 1000)
            assert left_assoc(x) == right_assoc(x)


# ---------------------------------------------------------------------------
# 2. Pipe identity
# ---------------------------------------------------------------------------


def test_pipe_identity_left_and_right() -> None:
    ident = _Pipe(_identity)
    funcs = [
        _Pipe(lambda x: x),
        _Pipe(lambda x: x + 10),
        _Pipe(lambda x: (x, x * 3)),
        _Pipe(lambda s: s.strip().upper()),
    ]
    int_samples = (-10, 0, 4, 42)
    for f in funcs[:-1]:
        for x in int_samples:
            assert (ident >> f)(x) == f(x) == (f >> ident)(x)

    str_fn = funcs[-1]
    for sample in ("", "  alpha ", "Beta"):
        assert (ident >> str_fn)(sample) == str_fn(sample) == (str_fn >> ident)(sample)


# ---------------------------------------------------------------------------
# 3. G8 verdict lattice laws under FanOut
# ---------------------------------------------------------------------------


def test_g8_verdict_lattice_covers_all_alignment_verdicts() -> None:
    assert set(G8_SEVERITY_ORDER) == set(ALIGNMENT_VERDICTS)
    assert len(G8_SEVERITY_ORDER) == len(ALIGNMENT_VERDICTS) == 5


def test_g8_verdict_lattice_exhaustive_laws() -> None:
    # Commutativity, idempotence, identity, and absorbing fail state.
    for a in ALIGNMENT_VERDICTS:
        assert g8_join(a, a) == a
        assert g8_join(a, "ALIGNED") == a == g8_join("ALIGNED", a)
        assert g8_join(a, "VIOLATION") == "VIOLATION" == g8_join("VIOLATION", a)
        for b in ALIGNMENT_VERDICTS:
            assert g8_join(a, b) == g8_join(b, a)

    # Associativity across all 5^3 = 125 triples.
    for a, b, c in itertools.product(ALIGNMENT_VERDICTS, repeat=3):
        assert g8_join(g8_join(a, b), c) == g8_join(a, g8_join(b, c))


def test_g8_verdict_fanout_reduction_order_independent() -> None:
    rng = random.Random(42)
    for _ in range(50):
        verdicts = [rng.choice(ALIGNMENT_VERDICTS) for _ in range(rng.randint(1, 6))]
        branches = [lambda _x, _v=v: _v for v in verdicts]
        reversed_branches = list(reversed(branches))
        expected = max(verdicts, key=G8_RANK.__getitem__)
        assert _fanout_verdicts(branches, None) == expected
        assert _fanout_verdicts(reversed_branches, None) == expected


# ---------------------------------------------------------------------------
# 4. Deterministic Recurse termination invariants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "graph", "start"),
    [
        ("self_loop", {"a": ["a"]}, "a"),
        ("two_cycle", {"a": ["b"], "b": ["a"]}, "a"),
        ("three_cycle", {"a": ["b"], "b": ["c"], "c": ["a"]}, "a"),
        (
            "diamond_with_cycle",
            {"start": ["left", "right"], "left": ["join"], "right": ["join"], "join": ["start"]},
            "start",
        ),
    ],
)
def test_recurse_terminates_deterministically_on_cycle_graphs(
    name: str,
    graph: dict[str, list[str]],
    start: str,
) -> None:
    first = _run_bounded_recurse(graph, start, max_depth=10, budget=20, cycle_guard=True)
    second = _run_bounded_recurse(graph, start, max_depth=10, budget=20, cycle_guard=True)
    assert first == second, f"Non-deterministic recursion on {name}"
    assert len(first.visited) == len(set(first.visited))
    assert first.steps <= 20
    assert first.stopped_reason == "cycle_guard"


def test_recurse_enforces_max_depth_and_budget_bounds() -> None:
    chain = {f"n{i}": [f"n{i + 1}"] for i in range(10)}
    depth_limited = _run_bounded_recurse(chain, "n0", max_depth=3, budget=50, cycle_guard=True)
    assert depth_limited.visited == ("n0", "n1", "n2", "n3")
    assert depth_limited.steps == 4
    assert depth_limited.stopped_reason == "max_depth"

    budget_limited = _run_bounded_recurse(chain, "n0", max_depth=20, budget=2, cycle_guard=True)
    assert budget_limited.visited == ("n0", "n1")
    assert budget_limited.steps == 2
    assert budget_limited.stopped_reason == "budget"

    # Without cycle_guard, budget alone still forces deterministic termination.
    self_loop = {"loop": ["loop"]}
    unguarded = _run_bounded_recurse(self_loop, "loop", max_depth=100, budget=5, cycle_guard=False)
    assert unguarded.steps == 5
    assert unguarded.visited == ("loop",) * 5
    assert unguarded.stopped_reason == "budget"


# ---------------------------------------------------------------------------
# 5. v2.1 IR JSON <-> expr AST round-trip & explain_dict / explain_pack tests
# ---------------------------------------------------------------------------


def _sample_v21_doc() -> dict[str, Any]:
    return {
        "uri": "depot://test/full-ir",
        "id": "test/full-ir",
        "name": "full-ir",
        "version": "0.2.0",
        "schema_version": "smartscript.v2.1",
        "maturity": {
            "stage": "experimental",
            "provenance": "unit_test",
            "fallback_ref": "depot://bases/3gear-core",
            "usage_count": 3,
            "expiry": None,
            "reason": "test coverage",
        },
        "expr": {
            "op": "Pipe",
            "steps": [
                {
                    "op": "Fence",
                    "mode": "airlock",
                    "body": {"op": "Ref", "ref": "depot://bases/3gear-core", "effects": ["read_only"]},
                },
                {
                    "op": "FanOut",
                    "branches": [
                        {
                            "op": "Map",
                            "fn": {"op": "Partial", "ref": "local/write_note", "kwargs": {"mode": "append"}},
                            "effects": ["fs_write"],
                        },
                        {
                            "op": "Filter",
                            "predicate": {"op": "Ref", "ref": "local/keep_valid", "effects": ["read_only"]},
                            "effects": ["read_only"],
                        },
                        {
                            "op": "Recurse",
                            "max_depth": 3,
                            "budget": 10,
                            "cycle_guard": True,
                            "body": {"op": "Ref", "ref": "local/shell_probe", "kind": "process"},
                        },
                    ],
                },
                {
                    "op": "Structurize",
                    "schema": "CouncilVerdictV1",
                    "body": {"op": "Ref", "ref": "embedded_s2", "kind": "embedded_s2"},
                },
            ],
        },
        "steps": [
            {"id": "seed", "kind": "det", "ref": "depot://bases/3gear-core", "depends_on": []},
            {"id": "persist", "kind": "file_write", "ref": "notes.md", "depends_on": ["seed"]},
            {"id": "probe", "kind": "subprocess", "ref": "echo ok", "depends_on": ["seed"]},
            {"id": "judge", "kind": "embedded_s2", "ref": "local/judge", "depends_on": ["persist", "probe"]},
        ],
    }


def test_v21_ir_json_round_trip_and_explain_dict() -> None:
    doc = _sample_v21_doc()
    round_tripped = json.loads(json.dumps(doc))
    assert round_tripped == doc

    rendered_before = explain_dict(doc)
    rendered_after = explain_dict(round_tripped)
    assert rendered_before == rendered_after

    # Header & maturity metadata
    for expected in (
        "depot://test/full-ir",
        "test/full-ir",
        "full-ir",
        "0.2.0",
        "smartscript.v2.1",
        "experimental",
        "unit_test",
        "depot://bases/3gear-core",
    ):
        assert expected in rendered_after

    # All algebraic combinators and operators
    for token in ("Pipe", ">>", "FanOut", "|", "Map", "Filter", "Recurse", "Partial", "Fence", "Structurize"):
        assert token in rendered_after

    # All canonical effect rows
    for effect in ("read_only", "fs_write", "net", "process"):
        assert effect in rendered_after


def test_explain_pack_renders_existing_base_pack() -> None:
    rendered = explain_pack("depot://bases/3gear-core")
    assert "3gear-core" in rendered
    assert "effects:" in rendered


def test_infer_effects_categories_and_explicit_overrides() -> None:
    assert infer_effects({"kind": "det", "ref": "local/inspect"}) == ("read_only",)
    assert "fs_write" in infer_effects({"kind": "file_write", "ref": "local/save"})
    assert "net" in infer_effects({"kind": "jev_s1", "ref": "remote/check"})
    assert "net" in infer_effects({"kind": "embedded_s2", "ref": "llm/synthesize"})
    assert "process" in infer_effects({"kind": "subprocess", "ref": "local/exec"})

    # Explicit overrides win over heuristic inference.
    assert infer_effects({"kind": "det", "effects": ["net", "fs_write"]}) == ("fs_write", "net")
    assert infer_effects({"kind": "subprocess", "effects": []}) == ("read_only",)
    assert infer_effects({"kind": "det", "effects": "process"}) == ("process",)


# ---------------------------------------------------------------------------
# 6. Pack schema & load verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pack_uri", "rel_path"),
    [
        ("depot://org/blind-council", Path("org") / "blind-council.smartscript.json"),
        ("depot://meta/cone-context", Path("meta") / "cone-context.smartscript.json"),
    ],
)
def test_new_v21_packs_load_and_validate(pack_uri: str, rel_path: Path) -> None:
    pack_path = PACKS_ROOT / rel_path
    assert pack_path.is_file(), f"Missing pack file: {pack_path.name}"

    raw_text = pack_path.read_text(encoding="utf-8")
    assert FORBIDDEN_TERM not in raw_text.lower()

    data = json.loads(raw_text)
    assert data["schema_version"] == "smartscript.v2.1"
    assert isinstance(data.get("maturity"), dict)
    assert VALID_MATURITY_KEYS.issubset(data["maturity"].keys())
    assert isinstance(data.get("expr"), dict)
    assert "op" in data["expr"]
    assert isinstance(data.get("steps"), list) and len(data["steps"]) > 0

    manifest = load_manifest_from_file(pack_path)
    ordered = topological_sort_steps(manifest.steps)
    assert len(ordered) == len(data["steps"])

    rendered = explain_pack(pack_uri)
    assert data["id"] in rendered
    assert "smartscript.v2.1" in rendered


def test_explain_module_contains_no_forbidden_term() -> None:
    assert EXPLAIN_MODULE_PATH.is_file()
    source = EXPLAIN_MODULE_PATH.read_text(encoding="utf-8")
    assert FORBIDDEN_TERM not in source.lower()


# ---------------------------------------------------------------------------
# 7. Optional live smartscript_depot.core.algebra compatibility check
# ---------------------------------------------------------------------------


def test_live_core_algebra_compatibility_when_present() -> None:
    spec = importlib.util.find_spec("smartscript_depot.core.algebra")
    if spec is None:
        pytest.skip("smartscript_depot.core.algebra not present on this branch")

    algebra = importlib.import_module("smartscript_depot.core.algebra")
    pipe_cls = getattr(algebra, "Pipe", None)
    fanout_cls = getattr(algebra, "FanOut", None)
    recurse_cls = getattr(algebra, "Recurse", None)

    assert pipe_cls is not None or fanout_cls is not None or recurse_cls is not None
    if pipe_cls is not None and callable(pipe_cls):
        inc = algebra.Comb(lambda x, _ctx: algebra.AlgebraicResult(value=x + 1), op="inc")
        dbl = algebra.Comb(lambda x, _ctx: algebra.AlgebraicResult(value=x * 2), op="dbl")
        sub = algebra.Comb(lambda x, _ctx: algebra.AlgebraicResult(value=x - 3), op="sub")
        left = pipe_cls(pipe_cls(inc, dbl), sub)
        right = pipe_cls(inc, pipe_cls(dbl, sub))
        ctx = algebra.ExecContext()
        left_res = left(5, ctx)
        right_res = right(5, ctx)
        assert left_res.value == right_res.value == 9
        assert left_res.ok and right_res.ok
