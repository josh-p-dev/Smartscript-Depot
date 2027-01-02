"""Falsifiable tests for offline bundled depot://library/* S0 execution and ref_resolver split."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.ref_resolver import BUILTIN_S0_PRIMITIVES, StepRefResolver
from smartscript_depot.core.registry import PackRegistry

_REPO_ROOT = Path(__file__).resolve().parents[1]
_REF_RESOLVER_PATH = _REPO_ROOT / "src" / "smartscript_depot" / "core" / "ref_resolver.py"
_LIBRARY_PACKS_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "packs" / "library"


def _walk_expr_refs(node: Any, out: list[tuple[str, str | None]] | None = None) -> list[tuple[str, str | None]]:
    if out is None:
        out = []
    if isinstance(node, dict):
        ref = node.get("ref")
        if isinstance(ref, str) and ref.strip():
            stage = node.get("stage")
            out.append((ref.strip(), str(stage) if stage is not None else None))
        for val in node.values():
            _walk_expr_refs(val, out)
    elif isinstance(node, list):
        for item in node:
            _walk_expr_refs(item, out)
    return out


def _bundled_library_manifests() -> list[Path]:
    return sorted(_LIBRARY_PACKS_DIR.glob("*.smartscript.json"))


def test_ref_resolver_loc_ceiling_and_builtin_primitives_preserved() -> None:
    line_count = len(_REF_RESOLVER_PATH.read_text(encoding="utf-8").splitlines())
    assert line_count <= 520, f"ref_resolver.py exceeded 520 LOC ceiling: {line_count}"

    expected = {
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
    assert expected.issubset(BUILTIN_S0_PRIMITIVES.keys())


def test_importing_ref_resolver_does_not_eagerly_import_library_modules() -> None:
    probe = (
        "import json, sys; "
        "import smartscript_depot.core.ref_resolver; "
        "mods = sorted(m for m in sys.modules if m == 'smartscript_depot.library' or m.startswith('smartscript_depot.library.')); "
        "print(json.dumps(mods))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        check=True,
        capture_output=True,
        text=True,
    )
    loaded = json.loads(proc.stdout.strip())
    assert loaded == [], f"Unexpected eager smartscript_depot.library imports: {loaded}"


def test_all_bundled_library_s0_refs_resolve_and_execute_offline() -> None:
    manifests = _bundled_library_manifests()
    assert len(manifests) >= 15

    registry = PackRegistry()
    executor = DagExecutor(registry=registry)

    checked_s0_refs = 0
    for manifest_path in manifests:
        stem = manifest_path.name[: -len(".smartscript.json")]
        uri = f"depot://library/{stem}"
        raw = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        manifest = registry.load_manifest(uri, resolve_inheritance=True)
        resolver = StepRefResolver(registry=registry, manifest=manifest)

        for ref, stage in _walk_expr_refs(raw.get("expr")):
            resolved = resolver.resolve(ref, stage=stage)
            assert resolved is not None, f"{uri}: failed to resolve ref={ref!r} stage={stage!r}"
            if (stage or "").upper() == "S0":
                checked_s0_refs += 1

        receipt = executor.execute(uri, {}, offline=True)
        assert receipt.outputs.get("error_code") != "UNRESOLVED_REF", (
            f"{uri}: crashed with UNRESOLVED_REF: {receipt.outputs}"
        )
        assert receipt.status in {"ok", "degraded"}, (
            f"{uri}: unexpected offline status={receipt.status!r} outputs={receipt.outputs}"
        )
        if receipt.status == "degraded":
            assert receipt.provenance == "intelligence_unavailable"
            fanout_val = receipt.outputs.get("value")
            assert isinstance(fanout_val, tuple) and len(fanout_val) == 2
            s1_payload = fanout_val[1]
            assert isinstance(s1_payload, dict)
            assert s1_payload.get("s1_status") == "skipped_no_key"
            assert s1_payload.get("provenance") == "intelligence_unavailable"

    assert checked_s0_refs >= 25


def test_public_hygiene_scrubber_offline_detects_host_paths_and_secrets() -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry)

    # Clean content runs S0 cleanly and degrades S1 honestly.
    clean_receipt = executor.execute(
        "depot://library/public-hygiene-scrubber",
        {"content": "Release notes for v0.9.0 with zero sensitive values.", "redact": True},
        offline=True,
    )
    assert clean_receipt.outputs.get("error_code") != "UNRESOLVED_REF"
    assert clean_receipt.status == "degraded"
    assert clean_receipt.provenance == "intelligence_unavailable"
    s0_clean, s1_clean = clean_receipt.outputs["value"]
    assert s0_clean["clean"] is True
    assert s0_clean["finding_count"] == 0
    assert s1_clean["s1_status"] == "skipped_no_key"

    # Synthetic Windows and macOS paths built via string concatenation (Bucket-A safe).
    # Fence("airlock") fails closed with VIOLATION on host-path markers.
    win_path = "C" + ":" + "\\" + "Us" + "ers" + "\\" + "demo" + "\\" + "project"
    mac_path = "/" + "Us" + "ers" + "/" + "demo" + "/" + "notes.txt"
    path_receipt = executor.execute(
        "depot://library/public-hygiene-scrubber",
        {"content": f"bad1={win_path}\nbad2={mac_path}", "redact": True},
        offline=True,
    )
    assert path_receipt.outputs.get("error_code") != "UNRESOLVED_REF"
    assert path_receipt.status == "violation"
    assert "AIRLOCK_VIOLATION" in str(path_receipt.outputs.get("error"))

    # Direct S0 path detector returns structured findings and redacted content.
    path_scanner = StepRefResolver().resolve("public_hygiene_scrubber:detect_host_paths")
    assert path_scanner is not None
    path_res = path_scanner({"content": f"bad1={win_path}\nbad2={mac_path}", "redact": True})
    assert path_res["clean"] is False
    assert path_res["finding_count"] >= 2
    assert any(f["kind"] == "host_path" for f in path_res["findings"])
    assert "[REDACTED:" in path_res["redacted_content"]
    assert "demo" not in path_res["redacted_content"]

    # Direct S0 secret scanner handles synthetic token constructed via concatenation.
    synthetic_tok = "gh" + "p_" + ("A" * 24)
    scanner = StepRefResolver().resolve("public_hygiene_scrubber:scan_patterns_s0")
    assert scanner is not None
    scan_res = scanner({"content": f"export TOKEN={synthetic_tok}", "redact": True})
    assert scan_res["clean"] is False
    assert scan_res["finding_count"] >= 1
    assert any(f["kind"] in {"secret", "token"} for f in scan_res["findings"])
    assert synthetic_tok not in scan_res["redacted_content"]


def test_living_issue_auditor_offline_returns_real_slop_findings() -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry)

    slop_receipt = executor.execute(
        "depot://library/living-issue-auditor",
        {
            "title": "Improve stuff",
            "body": "- [ ] all tests pass\n",
            "repo_files": ["src/smartscript_depot/core/ref_resolver.py"],
        },
        offline=True,
    )
    assert slop_receipt.outputs.get("error_code") != "UNRESOLVED_REF"
    assert slop_receipt.status == "degraded"
    assert slop_receipt.provenance == "intelligence_unavailable"
    s0_slop, s1_slop = slop_receipt.outputs["value"]
    assert s0_slop["passed"] is False
    rule_ids = {f["rule_id"] for f in s0_slop["findings"]}
    assert "SLOP-1" in rule_ids
    assert "SLOP-2" in rule_ids
    assert s1_slop["s1_status"] == "skipped_no_key"

    grounded_receipt = executor.execute(
        "depot://library/living-issue-auditor",
        {
            "title": "Slim ref_resolver.py",
            "body": (
                "Update src/smartscript_depot/core/ref_resolver.py.\n"
                "Before: 893 LOC. After: <=520 LOC.\n"
                "- [ ] `pytest -q` returns exit code 0\n"
            ),
            "repo_files": ["src/smartscript_depot/core/ref_resolver.py"],
        },
        offline=True,
    )
    assert grounded_receipt.outputs.get("error_code") != "UNRESOLVED_REF"
    s0_ok, _s1_ok = grounded_receipt.outputs["value"]
    assert s0_ok["passed"] is True
    assert s0_ok["slop1_grounded"] is True
    assert s0_ok["slop2_observable_delta"] is True


def test_release_asset_verifier_offline_verifies_digests_and_completeness() -> None:
    registry = PackRegistry()
    executor = DagExecutor(registry=registry)

    whl_name = "smartscript_depot-0.7.0-py3-none-any.whl"
    sdist_name = "smartscript_depot-0.7.0.tar.gz"
    whl_sha = hashlib.sha256(b"wheel-bytes-v0.7.0").hexdigest()
    sdist_sha = hashlib.sha256(b"sdist-bytes-v0.7.0").hexdigest()
    manifest_text = f"{whl_sha}  {whl_name}\n{sdist_sha}  {sdist_name}\n"

    ok_receipt = executor.execute(
        "depot://library/release-asset-verifier",
        {
            "manifest_text": manifest_text,
            "assets": [
                {"filename": whl_name, "sha256": whl_sha},
                {"filename": sdist_name, "sha256": sdist_sha},
            ],
            "expected_version": "0.7.0",
        },
        offline=True,
    )
    assert ok_receipt.outputs.get("error_code") != "UNRESOLVED_REF"
    assert ok_receipt.status == "ok"
    assert ok_receipt.provenance == "s0_deterministic"
    digest_out, complete_out = ok_receipt.outputs["value"]
    assert digest_out["ok"] is True
    assert digest_out["verified_count"] == 2
    assert digest_out["mismatches"] == []
    assert digest_out["missing"] == []
    assert digest_out["extra"] == []
    assert complete_out["complete"] is True
    assert complete_out["has_wheel"] is True
    assert complete_out["has_sdist"] is True

    # Tampered digest and missing sdist are deterministically flagged.
    bad_receipt = executor.execute(
        "depot://library/release-asset-verifier",
        {
            "manifest_text": manifest_text,
            "assets": [
                {"filename": whl_name, "sha256": "0" * 64},
            ],
            "expected_version": "0.8.0",
        },
        offline=True,
    )
    assert bad_receipt.status == "ok"
    bad_digest, bad_complete = bad_receipt.outputs["value"]
    assert bad_digest["ok"] is False
    assert bad_digest["mismatches"] == [whl_name]
    assert bad_digest["missing"] == [sdist_name]
    assert bad_complete["complete"] is False
    assert "sdist" in bad_complete["missing_archive_types"]
    assert whl_name in bad_complete["version_mismatches"]
