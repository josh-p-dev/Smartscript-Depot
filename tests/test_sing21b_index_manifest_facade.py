"""Tests for SING-21B Strangler-Fig split of ``feed.index_manifest``."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from smartscript_depot.feed import _catalog_search, index_manifest
from smartscript_depot.feed.index_manifest import (
    PACK_SEARCH_SCHEMA_VERSION,
    PackSearchResult,
    _scan_hygiene_text,
    build_depot_index_manifest,
    discover_pack_catalog,
    search_index_packs,
    verify_depot_index_manifest,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
INDEX_MANIFEST_PATH = REPO_ROOT / "src" / "smartscript_depot" / "feed" / "index_manifest.py"
PACKS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packs"
FIXED_UTC = "2026-01-01T00:00:00Z"
MAX_FACADE_LOC = 650


def test_index_manifest_loc_under_target() -> None:
    line_count = len(INDEX_MANIFEST_PATH.read_text(encoding="utf-8").splitlines())
    assert line_count <= MAX_FACADE_LOC, f"index_manifest.py has {line_count} LOC (max {MAX_FACADE_LOC})"


def test_facade_reexports_all_public_and_catalog_symbols() -> None:
    expected_core = (
        "DEPOT_INDEX_SCHEMA_VERSION",
        "PACK_SEARCH_SCHEMA_VERSION",
        "DepotIndexVerificationReport",
        "PackSearchResult",
        "build_depot_index_manifest",
        "verify_depot_index_manifest",
        "serialize_depot_index_manifest",
        "discover_pack_catalog",
        "search_index_packs",
    )
    for symbol in expected_core:
        assert symbol in index_manifest.__all__, f"Missing from __all__: {symbol}"
        assert hasattr(index_manifest, symbol), f"Missing exported symbol: {symbol}"

    assert index_manifest.PACK_SEARCH_SCHEMA_VERSION == PACK_SEARCH_SCHEMA_VERSION
    assert index_manifest.PackSearchResult is _catalog_search.PackSearchResult
    assert index_manifest.discover_pack_catalog is _catalog_search.discover_pack_catalog
    assert index_manifest.search_index_packs is _catalog_search.search_index_packs
    assert index_manifest._evaluate_pack_pqc is _catalog_search._evaluate_pack_pqc
    assert index_manifest._load_pack_trust_context is _catalog_search._load_pack_trust_context
    assert index_manifest._PackTrustContext is _catalog_search._PackTrustContext


def test_discover_and_search_packs_ranking(tmp_path: Path) -> None:
    ns_dir = tmp_path / "demo"
    ns_dir.mkdir()

    alpha_pack = {
        "id": "demo/alpha-audit",
        "name": "Alpha Audit",
        "version": "1.2.0",
        "description": "Deterministic manifest security scanner",
        "tags": ["security", "manifest"],
        "abilities": ["scan_manifest"],
        "effects": ["read_only"],
    }
    beta_pack = {
        "id": "demo/beta-helper",
        "name": "Beta Helper",
        "version": "0.1.0",
        "description": "General helper with security notes",
        "tags": ["utility"],
        "abilities": ["format_text"],
    }
    (ns_dir / "alpha.smartscript.json").write_text(json.dumps(alpha_pack), encoding="utf-8")
    (ns_dir / "beta.smartscript.json").write_text(json.dumps(beta_pack), encoding="utf-8")

    catalog = discover_pack_catalog(packs_dir=tmp_path, include_defaults=False)
    assert len(catalog) == 2
    assert {rec["pack_id"] for rec in catalog} == {"demo/alpha-audit", "demo/beta-helper"}

    exact = search_index_packs("demo/alpha-audit", packs=catalog)
    assert len(exact) == 1
    assert isinstance(exact[0], PackSearchResult)
    assert exact[0].pack_id == "demo/alpha-audit"
    assert exact[0].rank == 1
    assert exact[0].score >= 1000
    assert exact[0].to_dict()["pqc_status"] == "unsigned"

    by_tag = search_index_packs("security", packs=catalog, tags=["security"])
    assert [r.pack_id for r in by_tag] == ["demo/alpha-audit"]

    by_cap = search_index_packs("", packs=catalog, capabilities=["read_only"])
    assert [r.pack_id for r in by_cap] == ["demo/alpha-audit"]

    limited = search_index_packs("", packs=catalog, limit=1)
    assert len(limited) == 1


def test_hygiene_delegation_detects_synthetic_leaks(tmp_path: Path) -> None:
    benign_sk_parts = ("demo/", "sk", "-", "tools")
    benign_sk_id = "".join(benign_sk_parts)
    assert _scan_hygiene_text("clean-depot-manifest-1.0.0") == []
    assert _scan_hygiene_text(benign_sk_id) == []
    assert _scan_hygiene_text("demo/or-tools") == []

    win_parts = ("C:", "Users", "alice", "secret.json")
    win_path = "\\".join(win_parts)
    posix_parts = ("", "home", "alice", "secret.json")
    posix_path = "/".join(posix_parts)
    gh_token = "".join(["ghp", "_", "A" * 24])
    sk_token = "".join(["sk", "-", "B" * 20])
    or_token = "".join(["or", "-", "C" * 16])
    pem_parts = ("-----", "BEGIN ", "PRIVATE ", "KEY", "-----")
    pem_header = "".join(pem_parts)

    assert any("path:" in hit for hit in _scan_hygiene_text(win_path))
    assert any("path:" in hit for hit in _scan_hygiene_text(posix_path))
    assert any("secret:" in hit for hit in _scan_hygiene_text(gh_token))
    assert any("secret:" in hit for hit in _scan_hygiene_text(sk_token))
    assert "secret_or" in _scan_hygiene_text(or_token)
    assert "secret_pem_private_key" in _scan_hygiene_text(pem_header)

    base = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)
    for bad_value in (win_path, or_token, pem_header):
        mutated = copy.deepcopy(base)
        mutated["depot_version"] = bad_value
        report = verify_depot_index_manifest(mutated)
        assert report.ok is False
        assert any(err.startswith("hygiene:") for err in report.errors)

    # Standalone or- token and incomplete PEM header must also fail manifest generation.
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    for label, bad_value in (("or", or_token), ("pem", pem_header)):
        sub = bad_dir / label
        sub.mkdir()
        (sub / "pack.smartscript.json").write_text(
            json.dumps({"id": f"demo/{label}", "version": bad_value}), encoding="utf-8"
        )
        try:
            build_depot_index_manifest(sub, generated_utc=FIXED_UTC)
        except ValueError as exc:
            assert "Bucket-A hygiene" in str(exc)
        else:
            raise AssertionError(f"Expected hygiene rejection during build for {label}")

    # Benign short-prefix pack IDs must build and verify cleanly.
    benign_dir = tmp_path / "benign"
    benign_dir.mkdir()
    benign_pack = {"id": benign_sk_id, "version": "1.0.0", "abilities": ["inspect"]}
    (benign_dir / "sk_tools.smartscript.json").write_text(
        json.dumps(benign_pack), encoding="utf-8"
    )
    benign_manifest = build_depot_index_manifest(benign_dir, generated_utc=FIXED_UTC)
    benign_report = verify_depot_index_manifest(benign_manifest, packs_root=benign_dir)
    assert benign_report.ok is True
