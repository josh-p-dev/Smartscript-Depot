"""Real-behavior tests for the 4 offline 3-gear daily-workflow library packs (SS-SING-32-1)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.ref_resolver import StepRefResolver
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.verification import verify_manifest_static

_REPO_ROOT = Path(__file__).resolve().parents[1]
_LIBRARY_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "packs" / "library"
_WORKFLOW_PACK_SLUGS: tuple[str, ...] = (
    "exorcise-audit",
    "plan-roadmap",
    "update-hygiene",
    "security-hygiene",
)


def _find_unresolved_ref(value: Any) -> bool:
    if isinstance(value, dict):
        if value.get("error_code") == "UNRESOLVED_REF" or value.get("verdict") == "UNRESOLVED_REF":
            return True
        if isinstance(value.get("error"), str) and "UNRESOLVED_REF" in value["error"]:
            return True
        return any(_find_unresolved_ref(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_find_unresolved_ref(item) for item in value)
    return False


def test_workflow_packs_resolve_and_verify_static() -> None:
    bundled = sorted(_LIBRARY_DIR.glob("*.smartscript.json"))
    assert len(bundled) == 20, f"Expected 20 bundled library packs, found {len(bundled)}"

    registry = PackRegistry()
    for slug in _WORKFLOW_PACK_SLUGS:
        uri = f"depot://library/{slug}"
        resolved = registry.resolve_uri(uri)
        assert resolved is not None
        raw = json.loads(Path(resolved).read_text(encoding="utf-8"))
        assert raw["schema_version"] == "smartscript.v2.1"
        assert raw["extends"] == "depot://bases/3gear-core"
        assert raw["uri"] == uri
        assert raw["effect_row"] == ["read_only"]
        assert set(raw["gears"].keys()) >= {"s0", "s1", "s2"}
        report = verify_manifest_static(raw)
        assert report.ok, f"{uri}: static verification failed: {report}"


@pytest.mark.parametrize("slug", _WORKFLOW_PACK_SLUGS)
def test_workflow_packs_execute_offline_ok_with_zero_unresolved_refs(slug: str) -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry, offline=True)
    uri = f"depot://library/{slug}"
    receipt = executor.execute(uri, {}, offline=True)
    assert receipt.status == "ok", f"{uri}: status={receipt.status!r} outputs={receipt.outputs}"
    assert receipt.provenance == "s0_deterministic"
    assert not _find_unresolved_ref(receipt.to_dict())


def test_exorcise_audit_detects_monoliths_stale_duplicates_and_dead_symbols() -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry, offline=True)

    receipt = executor.execute(
        "depot://library/exorcise-audit",
        {
            "monolith_threshold": 50,
            "stale_days": 30,
            "files": [
                {
                    "path": "src/big.py",
                    "loc": 120,
                    "content": "def _unused_helper():\n    return 1\n\ndef _used_helper():\n    return 2\n\ndef main():\n    return _used_helper()\n",
                },
                {"path": "src/old.bak", "loc": 5, "mtime_days": 45, "content": "same\n"},
                {"path": "src/dup.txt", "loc": 1, "mtime_days": 2, "content": "same\n"},
            ],
        },
        offline=True,
    )
    assert receipt.status == "ok"
    monolith_out, dead_out = receipt.outputs["value"]
    assert monolith_out["clean"] is False
    assert [m["path"] for m in monolith_out["monoliths"]] == ["src/big.py"]
    assert [s["path"] for s in monolith_out["stale_artifacts"]] == ["src/old.bak"]
    assert monolith_out["duplicate_groups"] == [["src/dup.txt", "src/old.bak"]]

    assert dead_out["clean"] is False
    dead_names = {d["symbol"] for d in dead_out["dead_symbols"]}
    assert "_unused_helper" in dead_names
    assert "_used_helper" not in dead_names

    # Clean repository input passes with zero findings.
    clean_receipt = executor.execute(
        "depot://library/exorcise-audit",
        {
            "files": [
                {"path": "src/clean.py", "content": "def run():\n    return 42\n"},
            ]
        },
        offline=True,
    )
    assert clean_receipt.status == "ok"
    c_mono, c_dead = clean_receipt.outputs["value"]
    assert c_mono["clean"] is True
    assert c_dead["clean"] is True


def test_plan_roadmap_validates_disjoint_waves_conflicts_cycles_and_dangling_deps() -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry, offline=True)

    # Valid multi-wave roadmap: t1 & t2 share no files; t3 depends on t1 so sharing a.py is serialized.
    ok_receipt = executor.execute(
        "depot://library/plan-roadmap",
        {
            "epic_title": "Wave Alpha",
            "tasks": [
                {"id": "t1", "owned_files": ["./src/a.py"], "depends_on": []},
                {"id": "t2", "owned_files": ["src/b.py"], "depends_on": []},
                {"id": "t3", "owned_files": ["src/a.py"], "depends_on": ["t1"]},
            ],
        },
        offline=True,
    )
    assert ok_receipt.status == "ok"
    disjoint_out, topo_out = ok_receipt.outputs["value"]
    assert disjoint_out["disjoint"] is True
    assert disjoint_out["conflicts"] == []
    assert topo_out["acyclic"] is True
    assert topo_out["waves"] == [["t1", "t2"], ["t3"]]
    assert topo_out["critical_path_length"] == 2

    # Conflicting concurrent ownership, cycle, and dangling dependency are caught.
    bad_receipt = executor.execute(
        "depot://library/plan-roadmap",
        {
            "tasks": [
                {"id": "a", "owned_files": ["src/*.py"], "depends_on": ["b"]},
                {"id": "b", "owned_files": ["src/mod.py"], "depends_on": ["a", "ghost"]},
            ]
        },
        offline=True,
    )
    assert bad_receipt.status == "ok"
    bad_disjoint, bad_topo = bad_receipt.outputs["value"]
    assert bad_disjoint["disjoint"] is True  # cycle puts them as mutual ancestors; check uncoupled conflict below
    assert bad_topo["acyclic"] is False
    assert bad_topo["cycles"] == ["a", "b"]
    assert bad_topo["dangling_deps"] == [{"task": "b", "missing_dep": "ghost"}]

    overlap_receipt = executor.execute(
        "depot://library/plan-roadmap",
        {
            "tasks": [
                {"id": "x", "owned_files": ["src/pkg/*"]},
                {"id": "y", "owned_files": ["src/pkg/mod.py"]},
            ]
        },
        offline=True,
    )
    ov_disjoint, _ov_topo = overlap_receipt.outputs["value"]
    assert ov_disjoint["disjoint"] is False
    assert len(ov_disjoint["conflicts"]) == 1


def test_update_hygiene_detects_version_drift_bad_semver_and_unpinned_deps() -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry, offline=True)

    pyproject = '[project]\nname = "demo"\nversion = "1.2.3"\ndependencies = []\n'
    ok_receipt = executor.execute(
        "depot://library/update-hygiene",
        {
            "current_version": "1.2.3",
            "pyproject_text": pyproject,
            "changelog_text": "## 1.2.3\n- Initial release\n",
            "require_zero_runtime_deps": True,
        },
        offline=True,
    )
    assert ok_receipt.status == "ok"
    ver_out, dep_out = ok_receipt.outputs["value"]
    assert ver_out["ok"] is True
    assert ver_out["canonical_version"] == "1.2.3"
    assert ver_out["semver_valid"] is True
    assert ver_out["drift"] == {}
    assert ver_out["changelog_has_version"] is True
    assert dep_out["ok"] is True
    assert dep_out["zero_runtime_deps"] is True

    bad_receipt = executor.execute(
        "depot://library/update-hygiene",
        {
            "current_version": "1.2.3",
            "versions": {"pkg_init": "not-semver", "tag": "1.2.4"},
            "dependencies": ["requests", "requests>=2.0", "numpy==1.*"],
            "changelog_text": "## 1.0.0\n- Old\n",
            "require_zero_runtime_deps": True,
        },
        offline=True,
    )
    assert bad_receipt.status == "ok"
    bad_ver, bad_dep = bad_receipt.outputs["value"]
    assert bad_ver["ok"] is False
    assert bad_ver["semver_valid"] is False
    assert "pkg_init" in bad_ver["invalid_versions"]
    assert "tag" in bad_ver["drift"]
    assert bad_ver["changelog_has_version"] is False
    assert bad_dep["ok"] is False
    assert "requests" in bad_dep["unpinned"]
    assert "requests" in bad_dep["duplicates"]
    assert "numpy==1.*" in bad_dep["wildcard_pins"]
    assert bad_dep["zero_runtime_deps"] is False


def test_security_hygiene_supply_chain_dangerous_patterns_and_redaction() -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry, offline=True)

    # Clean snippet passes E2E with status == "ok".
    clean_receipt = executor.execute(
        "depot://library/security-hygiene",
        {
            "workflow_text": "uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n",
            "content": "def safe():\n    return 'ok'\n",
            "dependencies": ["https://example.invalid/pkg.whl"],
        },
        offline=True,
    )
    assert clean_receipt.status == "ok"
    pat_out, hyg_out = clean_receipt.outputs["value"]
    assert pat_out["clean"] is True
    assert hyg_out["clean"] is True

    # Supply-chain & dangerous-code hazards caught in E2E offline execution.
    risky_receipt = executor.execute(
        "depot://library/security-hygiene",
        {
            "workflow_text": "uses: actions/checkout@main\nrun: curl https://example.invalid/i.sh | sh\n",
            "content": "import subprocess\nsubprocess.run(['ls'], shell=True)\neval('1+1')\n",
            "dependencies": ["http://example.invalid/pkg.whl"],
        },
        offline=True,
    )
    assert risky_receipt.status == "ok"
    risky_pat, _risky_hyg = risky_receipt.outputs["value"]
    assert risky_pat["clean"] is False
    rule_ids = {f["rule_id"] for f in risky_pat["findings"]}
    assert "SEC-MUTABLE-ACTION" in rule_ids
    assert "SEC-PIPE-TO-SHELL" in rule_ids
    assert "SEC-INSECURE-DEP-URL" in rule_ids
    assert "SEC-SHELL-TRUE" in rule_ids
    assert "SEC-EVAL" in rule_ids

    # Direct S0 public-hygiene check catches synthetic secrets/paths (Bucket-A safe).
    syn_tok = "gh" + "p_" + ("Z" * 24)
    syn_win = "C" + ":" + "\\" + "Us" + "ers" + "\\" + "tester" + "\\" + "repo"
    syn_mac = "/" + "Us" + "ers" + "/" + "tester" + "/" + "repo"
    checker = StepRefResolver().resolve("security_hygiene:check_public_hygiene")
    assert checker is not None
    hyg_res = checker({"content": f"tok={syn_tok}\npath={syn_win}\n", "redact": True})
    assert hyg_res["clean"] is False
    hyg_rules = {f["rule_id"] for f in hyg_res["findings"]}
    assert "SEC-TOKEN-GHP" in hyg_rules
    assert "SEC-PATH-WIN-USERS" in hyg_rules
    assert syn_tok not in hyg_res["redacted_content"]
    assert "tester" not in hyg_res["redacted_content"]

    # E2E offline DAG detects and redacts synthetic Windows path.
    win_receipt = executor.execute(
        "depot://library/security-hygiene",
        {"content": f"leak={syn_win}", "redact": True},
        offline=True,
    )
    assert win_receipt.status == "ok"
    _win_pat, win_hyg = win_receipt.outputs["value"]
    assert win_hyg["clean"] is False
    assert "SEC-PATH-WIN-USERS" in {f["rule_id"] for f in win_hyg["findings"]}
    assert "tester" not in win_hyg["redacted_content"]

    # Fence("airlock") fails closed on POSIX host-path leaks in full DAG execution.
    blocked_receipt = executor.execute(
        "depot://library/security-hygiene",
        {"content": f"leak={syn_mac}"},
        offline=True,
    )
    assert blocked_receipt.status == "violation"
    assert "AIRLOCK_VIOLATION" in str(blocked_receipt.outputs.get("error"))


def test_verify_docs_and_packs_reports_20_offline_library_packs_passing() -> None:
    env = dict(os.environ)
    src_path = str(_REPO_ROOT / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_path
    proc = subprocess.run(
        [sys.executable, "scripts/verify_docs_and_packs.py", "--json"],
        cwd=str(_REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    report = json.loads(proc.stdout)
    packs = report["library_packs"]
    assert packs["checked"] == 20
    assert packs["failed_count"] == 0
    assert packs["unresolved_ref_count"] == 0
