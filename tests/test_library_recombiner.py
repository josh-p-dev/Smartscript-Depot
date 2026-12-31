"""Behavioral tests for smartscript_depot.library.recombiner."""

from __future__ import annotations

import pytest

from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, Invoke
from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.recombiner import (
    DEFAULT_SCHEMA_VERSION,
    RecombinationCycleError,
    RecombinationError,
    SchemaMismatchError,
    UnresolvablePackError,
    recombine,
    recombine_to_comb,
    recombine_to_manifest,
)


def _make_manifest(
    manifest_id: str,
    *,
    schema_version: str = DEFAULT_SCHEMA_VERSION,
    uses: list[str] | None = None,
    steps: list[DagNode] | None = None,
    version: str = "0.1.0",
) -> DagManifest:
    return DagManifest(
        schema_version=schema_version,
        id=manifest_id,
        name=manifest_id,
        version=version,
        ability=f"ability:{manifest_id}",
        uses=list(uses) if uses else [],
        steps=list(steps) if steps else [],
    )


def _det_comb(op: str, fn) -> Comb:
    def _runner(inp, _ctx: ExecContext) -> AlgebraicResult:
        return AlgebraicResult(
            value=fn(inp),
            ok=True,
            provenance="s0_deterministic",
            verdict="ALIGNED",
            evidence_refs=(f"test:{op}",),
        )

    return Comb(_runner, op=op)


def _failing_comb(op: str, error: str) -> Comb:
    def _runner(inp, _ctx: ExecContext) -> AlgebraicResult:
        return AlgebraicResult(
            value=inp,
            ok=False,
            provenance="s0_deterministic",
            verdict="ERROR",
            evidence_refs=(f"fail:{op}:{error}",),
        )

    return Comb(_runner, op=op)


def test_recombine_bundled_depot_with_local_and_comb_pipe() -> None:
    registry = PackRegistry()
    depot_ref = "depot://bases/mixin-airgap"
    local_manifest = _make_manifest(
        "local.normalize",
        steps=[DagNode(id="norm", kind="det", ref="fn:normalize")],
    )
    add_suffix = _det_comb("append_tag", lambda value: f"{value}:done")

    pipeline = recombine(
        ["local://normalize", depot_ref, add_suffix],
        mode="pipe",
        composite_id="test.pipe.composite",
        registry=registry,
        local_packs={"local://normalize": local_manifest},
        callables={"norm": lambda value: str(value).strip().lower()},
    )

    assert pipeline.mode == "pipe"
    assert pipeline.manifest.id == "test.pipe.composite"
    assert pipeline.manifest.ability == "recombined:pipe"

    prov = pipeline.provenance
    assert prov.mode == "pipe"
    assert len(prov.composite_sha256) == 64
    assert [s.source_id for s in prov.sources] == [
        "local.normalize",
        "bases/mixin-airgap",
        "append_tag_2",
    ]
    assert [s.source_id for s in prov.local_sources] == [
        "local.normalize",
        "append_tag_2",
    ]
    assert [s.source_id for s in prov.depot_sources] == ["bases/mixin-airgap"]
    assert all(len(s.sha256) == 64 for s in prov.sources)

    result = pipeline("  Hello World  ")
    assert result.ok is True
    assert str(result.value).endswith(":done")

    # Verify serialized provenance dictionary matches.
    prov_dict = pipeline.to_dict()["provenance"]
    assert prov_dict["composite_sha256"] == prov.composite_sha256
    assert prov_dict["depot_source_ids"] == ["bases/mixin-airgap"]
    assert prov_dict["local_source_ids"] == ["local.normalize", "append_tag_2"]


def test_recombine_fanout_executes_parallel_branches() -> None:
    double = _det_comb("double", lambda x: x * 2)
    plus_ten = _det_comb("plus_ten", lambda x: x + 10)

    comb = recombine_to_comb(
        [double, plus_ten],
        mode="fanout",
        composite_id="test.fanout.composite",
    )

    result = comb(5)
    assert result.ok is True
    assert result.value == (10, 15)


def test_recombine_fallback_uses_secondary_on_primary_failure() -> None:
    primary = _failing_comb("primary", "boom")
    secondary = _det_comb("secondary", lambda x: f"recovered:{x}")

    pipeline = recombine(
        [primary, secondary],
        mode="fallback",
        composite_id="test.fallback.composite",
    )

    result = pipeline("payload")
    assert result.ok is True
    assert result.value == "recovered:payload"
    assert pipeline.manifest.steps[0].on_error == "continue"


def test_recombine_to_manifest_with_bundled_depot_pack() -> None:
    registry = PackRegistry()
    manifest = recombine_to_manifest(
        ["depot://bases/mixin-airgap", _det_comb("noop", lambda x: x)],
        mode="pipe",
        composite_id="test.manifest.only",
        registry=registry,
    )

    assert manifest.id == "test.manifest.only"
    assert "depot://bases/mixin-airgap" in manifest.uses
    assert manifest.metadata["recombination_mode"] == "pipe"
    assert len(manifest.metadata["provenance"]["composite_sha256"]) == 64


def test_recombine_rejects_local_depot_local_cycle() -> None:
    local_a = _make_manifest("local/a", uses=["depot://x"])
    depot_x = _make_manifest("depot/x", uses=["local://a"])

    with pytest.raises(RecombinationCycleError, match="cycle"):
        recombine(
            ["local://a"],
            local_packs={"local://a": local_a},
            depot_packs={"depot://x": depot_x},
        )


def test_recombine_rejects_direct_a_to_b_to_a_cycle() -> None:
    pack_a = _make_manifest("local/a", uses=["local://b"])
    pack_b = _make_manifest("local/b", uses=["local://a"])

    with pytest.raises(RecombinationCycleError, match="cycle"):
        recombine(
            ["local://a"],
            local_packs={"local://a": pack_a, "local://b": pack_b},
        )


def test_recombine_rejects_schema_mismatch() -> None:
    bad_manifest = _make_manifest("local.legacy", schema_version="smartscript.v1")

    with pytest.raises(SchemaMismatchError, match="schema_version"):
        recombine([bad_manifest])


def test_recombine_rejects_unresolvable_depot_pack() -> None:
    registry = PackRegistry()

    with pytest.raises(UnresolvablePackError, match="not found"):
        recombine(["depot://nonexistent/missing-pack"], registry=registry)


def test_recombine_rejects_unresolvable_local_pack() -> None:
    with pytest.raises(UnresolvablePackError, match="Local pack not found"):
        recombine(["local://missing-script"], local_packs={})


def test_recombine_rejects_empty_sources_and_invalid_mode() -> None:
    with pytest.raises(RecombinationError, match="at least one source"):
        recombine([])

    noop = Invoke(kind="local", fn=lambda x: x, route="noop")
    with pytest.raises(RecombinationError, match="Unsupported composition mode"):
        recombine([noop], mode="invalid_mode")  # type: ignore[arg-type]
