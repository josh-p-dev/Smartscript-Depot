"""Adversarial falsification tests for SS-SING-36-1 (#584): _ref_library_handlers cells."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from smartscript_depot.core import _ref_library_cells as cells
from smartscript_depot.core import _ref_library_handlers as facade
from smartscript_depot.core._ref_library_cells.agent_library_s0 import (
    _barge_in_format_spoken,
    _intent_normalize_s0,
    _taste_summary_s0,
    _voice_io_contracts_s0,
)
from smartscript_depot.core._ref_library_cells.builtins_s0 import (
    BUILTIN_S0_PRIMITIVES,
    _echo_s0,
    _extract_s0,
    _extract_signatures,
    _hash_s0,
    _json_codec_s0,
    _normalize_log_s0,
)
from smartscript_depot.core._ref_library_cells.coercion import (
    extract_suffix,
    extract_text,
)
from smartscript_depot.core._ref_library_cells.hygiene_s0 import (
    _hygiene_detect_host_paths,
    _hygiene_scan_patterns_s0,
    run_security_checks,
)
from smartscript_depot.core._ref_library_cells.issue_ops_s0 import (
    _discussion_airlock,
    _issue_auditor_check_slop_s0,
    _issue_auditor_normalize_s0,
    _issue_author_citations_s0,
    _issue_author_scaffold_s0,
    _memory_sync_airlock,
)
from smartscript_depot.core._ref_library_cells.manifest_helpers import (
    extract_jev_call_id,
    extract_s1_options,
    is_self_manifest_uri,
    is_unavailable_response,
    load_raw_manifest_json,
    manifest_has_step_kind,
    match_manifest_step,
    pack_declares_gear,
    unavailable_msg,
    unavailable_result,
    wrap_receipt_as_result,
)
from smartscript_depot.core._ref_library_cells.release_s0 import (
    _release_check_completeness,
    _release_parse_manifest,
    _release_verify_digests,
)
from smartscript_depot.core.algebra import AlgebraicResult

_REPO_ROOT = Path(__file__).resolve().parents[1]
_FACADE_PATH = _REPO_ROOT / "src" / "smartscript_depot" / "core" / "_ref_library_handlers.py"
_CELLS_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "core" / "_ref_library_cells"


def _src_env() -> dict[str, str]:
    env = dict(os.environ)
    src_dir = str(_REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
    return env


def test_facade_loc_ceiling_and_reexports_match_cells() -> None:
    loc = len(_FACADE_PATH.read_text(encoding="utf-8").splitlines())
    assert loc <= 450, f"_ref_library_handlers.py exceeded 450 LOC ceiling: {loc}"

    for symbol in cells.__all__:
        assert hasattr(facade, symbol), f"Facade missing re-export {symbol!r}"
        assert getattr(facade, symbol) is getattr(cells, symbol), (
            f"Facade symbol {symbol!r} is not identical to cell export"
        )

    for required in (
        "BUILTIN_S0_PRIMITIVES",
        "LIBRARY_S0_HANDLERS",
        "LIBRARY_S1_REFS",
        "resolve_library_s0_handler",
    ):
        assert required in facade.__all__
        assert hasattr(facade, required)

    expected_primitives = {
        "normalize_log_s0",
        "strip_ansi",
        "extract_signatures",
        "validate_contracts_s0",
        "check_defensive_invariants_s0",
        "airlock_check",
        "security_fence",
        "json_codec",
        "hash_check",
        "hash",
        "extract",
        "echo",
    }
    assert expected_primitives == set(facade.BUILTIN_S0_PRIMITIVES.keys())
    assert len(facade.LIBRARY_S1_REFS) == 11
    assert len(facade.LIBRARY_S0_HANDLERS) == 30


def test_subprocess_import_has_zero_eager_library_imports_and_resolves_all_refs() -> None:
    cell_modules = sorted(
        f"smartscript_depot.core._ref_library_cells.{p.stem}"
        for p in _CELLS_DIR.glob("*.py")
        if p.stem != "__init__"
    )
    assert len(cell_modules) >= 5

    probe = (
        "import json, sys; "
        "import smartscript_depot.core._ref_library_handlers as fh; "
        "mods = sorted(m for m in sys.modules if m == 'smartscript_depot.library' or m.startswith('smartscript_depot.library.')); "
        "fp_mods = sorted(m for m in sys.modules if m == 'fractalpus' or m.startswith('fractalpus.')); "
        "resolved = {k: callable(fh.resolve_library_s0_handler(k)) for k in sorted(fh.LIBRARY_S0_HANDLERS)}; "
        "builtins_ok = {k: callable(v) for k, v in sorted(fh.BUILTIN_S0_PRIMITIVES.items())}; "
        "print(json.dumps({'library_mods': mods, 'fractalpus_mods': fp_mods, 'resolved': resolved, 'builtins': builtins_ok}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        check=True,
        capture_output=True,
        text=True,
        env=_src_env(),
    )
    payload = json.loads(proc.stdout.strip())
    assert payload["library_mods"] == [], f"Eager library imports detected: {payload['library_mods']}"
    assert payload["fractalpus_mods"] == [], f"Unexpected fractalpus imports: {payload['fractalpus_mods']}"
    assert all(payload["resolved"].values())
    assert all(payload["builtins"].values())
    assert set(payload["resolved"].keys()) == set(facade.LIBRARY_S0_HANDLERS.keys())

    # Verify importing every individual cell also triggers zero eager library imports.
    cell_probe = (
        "import importlib, json, sys; "
        f"targets = {cell_modules!r}; "
        "[importlib.import_module(m) for m in targets]; "
        "mods = sorted(m for m in sys.modules if m == 'smartscript_depot.library' or m.startswith('smartscript_depot.library.')); "
        "print(json.dumps(mods))"
    )
    cell_proc = subprocess.run(
        [sys.executable, "-c", cell_probe],
        check=True,
        capture_output=True,
        text=True,
        env=_src_env(),
    )
    assert json.loads(cell_proc.stdout.strip()) == []


def test_verify_docs_and_packs_passes_with_zero_unresolved_refs() -> None:
    proc = subprocess.run(
        [sys.executable, str(_REPO_ROOT / "scripts" / "verify_docs_and_packs.py")],
        check=False,
        capture_output=True,
        text=True,
        env=_src_env(),
    )
    combined = proc.stdout + proc.stderr
    assert proc.returncode == 0, f"verify_docs_and_packs.py failed:\n{combined}"
    assert "UNRESOLVED_REF" not in combined


def test_coercion_and_builtins_s0_behaviors() -> None:
    assert extract_suffix("ns:action") == "action"
    assert extract_suffix("ns.step") == "step"
    assert extract_suffix("bare") == "bare"
    assert extract_text("hello") == "hello"
    assert extract_text({"content": "body"}) == "body"
    assert extract_text(None) == ""
    assert extract_text({"k": 1}) == '{"k": 1}'

    raw_log = "\x1b[31mFAILED tests/test_demo.py::test_boom\x1b[0m\nAssertionError: nope"
    norm = _normalize_log_s0({"log_text": raw_log})
    assert norm["ansi_stripped"] is True
    assert norm["line_count"] == 2
    assert facade.BUILTIN_S0_PRIMITIVES["strip_ansi"](raw_log)["ansi_stripped"] is True

    sig = _extract_signatures(norm)
    assert sig["reproducer_command"] == "pytest tests/test_demo.py::test_boom"
    assert len(sig["signature_sha256"]) == 64

    assert _json_codec_s0({"b": 2, "a": 1})["encoded"] == '{"a": 1, "b": 2}'
    assert len(_hash_s0({"x": 1})["sha256"]) == 64
    assert _extract_s0({"z": 1, "a": 2})["keys"] == ["a", "z"]
    assert _echo_s0("ping")["echo"] == "ping"
    assert BUILTIN_S0_PRIMITIVES["echo"] is _echo_s0


def test_hygiene_s0_cell_and_facade_parity() -> None:
    # Synthetic token & host paths built via concatenation (Bucket-A safe).
    synthetic_tok = "gh" + "p_" + ("Z" * 24)
    win_path = "C" + ":" + "\\" + "Us" + "ers" + "\\" + "alice" + "\\" + "work.py"
    mac_path = "/" + "Us" + "ers" + "/" + "alice" + "/" + "notes.md"

    secret_res = _hygiene_scan_patterns_s0({"content": f"TOKEN={synthetic_tok}", "redact": True})
    assert secret_res["clean"] is False
    assert synthetic_tok not in secret_res["redacted_content"]
    assert "[REDACTED:" in secret_res["redacted_content"]
    assert facade.resolve_library_s0_handler("public_hygiene_scrubber:scan_patterns_s0") is _hygiene_scan_patterns_s0

    path_res = _hygiene_detect_host_paths({"content": f"{win_path}\n{mac_path}", "redact": True})
    assert path_res["clean"] is False
    assert path_res["finding_count"] >= 2
    assert "alice" not in path_res["redacted_content"]
    assert facade.resolve_library_s0_handler("public_hygiene_scrubber:detect_host_paths") is _hygiene_detect_host_paths

    ok_sec = run_security_checks("clean release notes", "airlock_check", defensive_only=True)
    assert ok_sec["ok"] is True
    assert ok_sec["defensive_only"] is True

    bad_sec = run_security_checks(f"leak={win_path}", "airlock_check", defensive_only=False)
    assert isinstance(bad_sec, AlgebraicResult)
    assert bad_sec.ok is False
    assert bad_sec.verdict == "VIOLATION"


def test_release_s0_cell_manifest_digest_and_completeness(tmp_path: Path) -> None:
    whl_path = tmp_path / "demo_pkg-1.2.3-py3-none-any.whl"
    sdist_path = tmp_path / "demo_pkg-1.2.3.tar.gz"
    whl_bytes = b"wheel-bytes"
    sdist_bytes = b"sdist-bytes"
    whl_path.write_bytes(whl_bytes)
    sdist_path.write_bytes(sdist_bytes)
    whl_sha = hashlib.sha256(whl_bytes).hexdigest()
    sdist_sha = hashlib.sha256(sdist_bytes).hexdigest()

    manifest_text = f"# checksums\n{whl_sha}  {whl_path.name}\n{sdist_sha} *{sdist_path.name}\n"
    parsed = _release_parse_manifest({"manifest_text": manifest_text})
    assert parsed["entry_count"] == 2
    assert parsed["invalid_lines"] == []

    assets = [
        {"filename": whl_path.name, "path": str(whl_path)},
        {"filename": sdist_path.name, "content": sdist_bytes},
    ]
    verified = _release_verify_digests({**parsed, "assets": assets})
    assert verified["ok"] is True
    assert verified["verified_count"] == 2

    mismatch = _release_verify_digests(
        {
            **parsed,
            "assets": [
                {"filename": whl_path.name, "sha256": "0" * 64},
                {"filename": sdist_path.name, "content": sdist_bytes},
            ],
        }
    )
    assert mismatch["ok"] is False
    assert mismatch["mismatches"] == [whl_path.name]

    complete = _release_check_completeness({"assets": assets, "expected_version": "1.2.3"})
    assert complete["complete"] is True
    incomplete = _release_check_completeness({"assets": [assets[0]], "expected_version": "9.9.9"})
    assert incomplete["complete"] is False
    assert "sdist" in incomplete["missing_archive_types"]
    assert incomplete["version_mismatches"] == [whl_path.name]


def test_issue_ops_and_agent_library_cells_via_facade() -> None:
    norm_issue = _issue_auditor_normalize_s0({"title": "  Title  ", "body": "line1\nline2\n"})
    assert norm_issue["title"] == "Title"
    assert norm_issue["line_count"] == 2
    assert facade.resolve_library_s0_handler("living_issue_auditor:normalize_issue_s0") is _issue_auditor_normalize_s0

    slop = _issue_auditor_check_slop_s0(
        {"title": "Improve", "body": "- [ ] tests pass\n", "repo_files": ["src/smartscript_depot/core/ref_resolver.py"]}
    )
    assert slop["passed"] is False

    scaffold = _issue_author_scaffold_s0(
        {"title": "Split handlers", "raw_notes": "Keep facade slim", "owned_globs": ["src/smartscript_depot/core/**"]}
    )
    assert isinstance(scaffold["markdown"], str)
    cites = _issue_author_citations_s0({"grounded_citations": ["a.py", "b.py"]})
    assert cites["citation_count"] == 2

    mem_clean = _memory_sync_airlock({"notes_text": "clean note"})
    assert mem_clean["airlock_clean"] is True
    disc_clean = _discussion_airlock({"discussion_body": "public question"})
    assert disc_clean["airlock_clean"] is True

    spoken = _barge_in_format_spoken({"text": "First sentence. Second sentence. Third sentence.", "max_sentences": 2})
    assert "Third sentence" not in spoken["spoken_text"]
    assert _intent_normalize_s0({"utterance": "  Run   CI  "})["normalized_text"]
    summary = _taste_summary_s0({"events": [{"artistName": "Demo", "msPlayed": 1500}]})
    assert summary["event_count"] == 1
    assert summary["total_ms_played"] == 1500
    contracts = _voice_io_contracts_s0({"local_only": True})
    assert "AudioFrame" in contracts["present"]


def test_manifest_helpers_cell_behaviors(tmp_path: Path) -> None:
    manifest_file = tmp_path / "pack.json"
    manifest_file.write_text(json.dumps({"id": "demo", "gears": {"s1": {}}}), encoding="utf-8")

    manifest = SimpleNamespace(
        _source_path=str(manifest_file),
        id="library/demo",
        uri="depot://library/demo",
        steps=[SimpleNamespace(id="step_a", ref="demo:step_a", kind="s1", params={"options": ["x", "y"]})],
    )
    loaded = load_raw_manifest_json(manifest)
    assert loaded["id"] == "demo"

    # Registry fallback path when _source_path is missing.
    class _FakeRegistry:
        def resolve_uri(self, uri: str) -> str:
            assert uri == "depot://library/demo"
            return str(manifest_file)

    manifest_no_path = SimpleNamespace(_source_path="", id="library/demo")
    assert load_raw_manifest_json(manifest_no_path, registry=_FakeRegistry())["id"] == "demo"

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    assert load_raw_manifest_json(SimpleNamespace(_source_path=str(bad_file))) == {}

    assert is_unavailable_response(None) is True
    assert is_unavailable_response({"ok": False}) is True
    assert is_unavailable_response({"verdict": "INTELLIGENCE_UNAVAILABLE"}) is True
    assert is_unavailable_response({"ok": True}) is False

    unavail = unavailable_result("s1_status", "no key")
    assert unavail.ok is False
    assert unavail.verdict == "INTELLIGENCE_UNAVAILABLE"
    assert unavailable_msg({"reason": "offline"}, "default") == "offline"
    assert "Invalid response type" in unavailable_msg(123, "default")

    assert extract_jev_call_id({"jev_call_id": "jc-1"}) == "jc-1"
    assert extract_jev_call_id({"raw": {"jev_call_id": "jc-2"}}) == "jc-2"
    assert extract_jev_call_id({}) == ""

    assert extract_s1_options(manifest.steps[0], {}) == ["x", "y"]
    assert extract_s1_options(None, {"output_schema": {"properties": {"category": {"enum": ["a", "b"]}}}}) == ["a", "b"]
    assert pack_declares_gear(loaded, {"s1"}) is True
    assert pack_declares_gear({"gears": ["S2"]}, {"s2"}) is True
    assert manifest_has_step_kind(manifest, frozenset({"s1"})) is True
    assert match_manifest_step(manifest, "demo:step_a", "step_a") is manifest.steps[0]
    assert is_self_manifest_uri("depot://library/demo/", manifest) is True
    assert is_self_manifest_uri("depot://library/other", manifest) is False

    receipt = SimpleNamespace(
        status="ok",
        final_verdict={"verdict": "ALIGNED"},
        outputs={"done": True},
        provenance="s0_deterministic",
        error=None,
    )
    wrapped = wrap_receipt_as_result(receipt, "demo:step_a")
    assert isinstance(wrapped, AlgebraicResult)
    assert wrapped.ok is True
    assert wrapped.evidence_refs == ("depot:demo:step_a",)
    assert wrap_receipt_as_result(wrapped, "demo:step_a") is wrapped


def test_every_cell_module_imports_cleanly_via_importlib() -> None:
    expected = {
        "__init__.py",
        "agent_library_s0.py",
        "builtins_s0.py",
        "coercion.py",
        "hygiene_s0.py",
        "issue_ops_s0.py",
        "manifest_helpers.py",
        "release_s0.py",
    }
    actual = {p.name for p in _CELLS_DIR.glob("*.py")}
    assert expected.issubset(actual)
    for name in sorted(actual):
        if name == "__init__.py":
            continue
        mod: Any = importlib.import_module(f"smartscript_depot.core._ref_library_cells.{name[:-3]}")
        assert mod is not None
