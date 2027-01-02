"""Tests for BH-SS7-1 (#405): live pack dependency graph visualizer CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.graph_cli import (
    GRAPH_SCHEMA_VERSION,
    build_pack_graph,
    format_ascii_tree,
    format_mermaid,
    main,
)


def _write_pack(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _sha384(path: Path) -> str:
    return hashlib.sha384(path.read_bytes()).hexdigest()


def test_multihop_dag_extends_uses_mixins_dependencies(tmp_path: Path) -> None:
    ns_dir = tmp_path / "packs"
    base = _write_pack(
        ns_dir / "base.smartscript.json",
        {"id": "demo/base", "name": "base", "version": "1.0.0", "steps": []},
    )
    helper = _write_pack(
        ns_dir / "helper.smartscript.json",
        {"id": "demo/helper", "name": "helper", "version": "1.1.0", "steps": []},
    )
    mixin = _write_pack(
        ns_dir / "mixin.smartscript.json",
        {"id": "demo/mixin", "name": "mixin", "version": "0.5.0", "steps": []},
    )
    dep = _write_pack(
        ns_dir / "dep.smartscript.json",
        {"id": "demo/dep", "name": "dep", "version": "2.0.0", "steps": []},
    )
    app = _write_pack(
        ns_dir / "app.smartscript.json",
        {
            "id": "demo/app",
            "name": "app",
            "version": "3.0.0",
            "extends": "depot://demo/base",
            "uses": ["depot://demo/helper"],
            "mixins": ["depot://demo/mixin"],
            "dependencies": {"depot://demo/dep": ">=2.0.0"},
            "steps": [
                {"id": "s1", "kind": "det", "ref": "depot://demo/helper", "depends_on": []},
            ],
        },
    )

    report = build_pack_graph(
        ["depot://demo/app"],
        registry_roots=[f"demo={ns_dir}"],
    )

    assert report["schema_version"] == GRAPH_SCHEMA_VERSION
    assert report["generated_at_utc"].endswith("Z")
    assert report["has_cycles"] is False
    assert report["cycles"] == []
    assert report["missing_refs"] == []
    assert report["roots"] == ["demo/app"]

    nodes_by_id = {n["id"]: n for n in report["nodes"]}
    assert nodes_by_id["demo/app"]["sha384"] == _sha384(app)
    assert nodes_by_id["demo/base"]["sha384"] == _sha384(base)
    assert nodes_by_id["demo/helper"]["sha384"] == _sha384(helper)
    assert nodes_by_id["demo/mixin"]["sha384"] == _sha384(mixin)
    assert nodes_by_id["demo/dep"]["sha384"] == _sha384(dep)

    edge_kinds = {(e["source"], e["target"], e["kind"]) for e in report["edges"]}
    assert ("demo/app", "demo/base", "extends") in edge_kinds
    assert ("demo/app", "demo/helper", "uses") in edge_kinds
    assert ("demo/app", "demo/mixin", "mixins") in edge_kinds
    assert ("demo/app", "demo/dep", "dependency") in edge_kinds
    assert ("demo/app", "demo/helper", "step_ref") in edge_kinds


def test_diamond_dag_not_misclassified_as_cycle(tmp_path: Path) -> None:
    ns_dir = tmp_path / "diamond"
    _write_pack(
        ns_dir / "shared.smartscript.json",
        {"id": "d/shared", "version": "1.0.0", "steps": []},
    )
    _write_pack(
        ns_dir / "left.smartscript.json",
        {"id": "d/left", "version": "1.0.0", "uses": ["depot://d/shared"], "steps": []},
    )
    _write_pack(
        ns_dir / "right.smartscript.json",
        {"id": "d/right", "version": "1.0.0", "uses": ["depot://d/shared"], "steps": []},
    )
    top = _write_pack(
        ns_dir / "top.smartscript.json",
        {
            "id": "d/top",
            "version": "1.0.0",
            "extends": "depot://d/left",
            "uses": ["depot://d/right"],
            "steps": [],
        },
    )

    report = build_pack_graph([str(top)], registry_roots=[f"d={ns_dir}"])
    assert report["has_cycles"] is False
    assert report["cycles"] == []
    assert all(not e["is_cycle"] for e in report["edges"])
    assert report["summary"]["resolved_pack_count"] == 4


def test_two_node_cycle_detected_and_fail_on_cycle(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ns_dir = tmp_path / "cyc2"
    a_path = _write_pack(
        ns_dir / "a.smartscript.json",
        {"id": "a", "version": "1.0.0", "extends": "depot://c/b", "steps": []},
    )
    _write_pack(
        ns_dir / "b.smartscript.json",
        {"id": "b", "version": "1.0.0", "uses": ["depot://c/a"], "steps": []},
    )

    rc_warn = main(["graph", str(a_path), "--registry-root", f"c={ns_dir}"])
    out_warn = capsys.readouterr().out
    assert rc_warn == 0
    assert "CYCLE" in out_warn
    assert "a -> b -> a" in out_warn

    rc_fail = main(
        [str(a_path), "--registry-root", f"c={ns_dir}", "--fail-on-cycle", "--json"]
    )
    out_fail = capsys.readouterr().out
    assert rc_fail == 1
    payload = json.loads(out_fail)
    assert payload["has_cycles"] is True
    assert payload["cycles"] == [["a", "b", "a"]]
    assert any(e["is_cycle"] for e in payload["edges"])


def test_three_node_cycle_and_self_cycle(tmp_path: Path) -> None:
    ns_dir = tmp_path / "cyc3"
    _write_pack(
        ns_dir / "x.smartscript.json",
        {"id": "x", "version": "1.0.0", "mixins": ["depot://c3/y"], "steps": []},
    )
    _write_pack(
        ns_dir / "y.smartscript.json",
        {"id": "y", "version": "1.0.0", "dependencies": {"depot://c3/z": "*"}, "steps": []},
    )
    _write_pack(
        ns_dir / "z.smartscript.json",
        {"id": "z", "version": "1.0.0", "extends": "depot://c3/x", "steps": []},
    )
    self_pack = _write_pack(
        ns_dir / "self.smartscript.json",
        {"id": "self", "version": "1.0.0", "uses": ["depot://c3/self"], "steps": []},
    )

    report = build_pack_graph(
        ["depot://c3/x", str(self_pack)],
        registry_roots=[f"c3={ns_dir}"],
    )
    assert report["has_cycles"] is True
    assert ["self", "self"] in report["cycles"]
    assert ["x", "y", "z", "x"] in report["cycles"]

    mermaid = format_mermaid(report)
    assert mermaid.startswith("flowchart TD")
    assert "%% CYCLE: self -> self" in mermaid
    assert "%% CYCLE: x -> y -> z -> x" in mermaid
    assert "linkStyle " in mermaid


def test_missing_refs_and_directory_input(tmp_path: Path) -> None:
    pack_dir = tmp_path / "bundle"
    _write_pack(
        pack_dir / "main.smartscript.json",
        {
            "id": "bundle/main",
            "version": "1.0.0",
            "uses": ["depot://nonexistent/missing-pack"],
            "steps": [],
        },
    )
    # Sidecar files must be skipped when scanning a directory
    _write_pack(
        pack_dir / "main.smartscript.consent.json",
        {"consent": True},
    )

    report = build_pack_graph([str(pack_dir)])
    assert report["roots"] == ["bundle/main"]
    assert report["summary"]["missing_count"] == 1
    assert report["missing_refs"][0]["raw_ref"] == "depot://nonexistent/missing-pack"

    ascii_out = format_ascii_tree(report)
    assert "[MISSING]" in ascii_out
    mermaid_out = format_mermaid(report)
    assert "classDef missing" in mermaid_out


def test_include_steps_and_determinism(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack = _write_pack(
        tmp_path / "steps.smartscript.json",
        {
            "id": "steps/demo",
            "version": "0.2.0",
            "steps": [
                {"id": "extract", "kind": "det", "ref": "tool:extract", "depends_on": []},
                {"id": "transform", "kind": "det", "ref": "tool:transform", "depends_on": ["extract"]},
            ],
        },
    )

    rc1 = main([str(pack), "--include-steps", "--json"])
    out1 = json.loads(capsys.readouterr().out)
    rc2 = main(["graph", str(pack), "--include-steps", "--json"])
    out2 = json.loads(capsys.readouterr().out)

    assert rc1 == 0
    assert rc2 == 0
    out1.pop("generated_at_utc")
    out2.pop("generated_at_utc")
    assert out1 == out2
    assert out1["summary"]["step_count"] == 2
    assert any(
        e["source"] == "steps/demo::step:transform"
        and e["target"] == "steps/demo::step:extract"
        and e["kind"] == "depends_on"
        for e in out1["edges"]
    )


def test_mermaid_cli_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack = _write_pack(
        tmp_path / "m.smartscript.json",
        {"id": "m/pack", "version": "1.0.0", "steps": []},
    )
    rc = main(["graph", str(pack), "--mermaid"])
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("flowchart TD")
    assert "m/pack@1.0.0" in out


def test_airlock_rejects_traversal_root_and_dependency(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_root = main(["../escape.smartscript.json", "--json"])
    err_root = capsys.readouterr().err
    assert rc_root == 1
    assert json.loads(err_root)["error_code"] == "entry_point_airlock"

    bad_dep = _write_pack(
        tmp_path / "bad.smartscript.json",
        {"id": "bad", "version": "1.0.0", "uses": ["../../secret.smartscript.json"], "steps": []},
    )
    rc_dep = main([str(bad_dep), "--json"])
    err_dep = capsys.readouterr().err
    assert rc_dep == 1
    assert json.loads(err_dep)["error_code"] == "entry_point_airlock"


def test_bundled_library_pack_graph() -> None:
    report = build_pack_graph(["depot://library/ci-failure-triage"])
    assert report["schema_version"] == GRAPH_SCHEMA_VERSION
    assert report["summary"]["resolved_pack_count"] >= 1
    assert report["has_cycles"] is False
    ascii_out = format_ascii_tree(report)
    assert "sha384:" in ascii_out
