"""Catalog-wide schema unification tests for all 20 bundled smartscript.v2.1 packs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.verification import verify_manifest_static

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PACKS_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "packs"
_LIBRARY_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "library"

_PRUNED_MODULES = (
    "optimizer",
    "causal",
    "evolution",
    "prompt_compiler",
    "calibration",
    "federation",
    "frontier",
    "context",
    "ledger",
    "studio",
)
_PRUNED_URI_RE = re.compile(rf"depot://({'|'.join(_PRUNED_MODULES)})(/|$|#)")
_DEPOT_URI_RE = re.compile(r"depot://[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+(?:#[a-zA-Z0-9_.-]+)?")


def _all_pack_paths() -> list[Path]:
    return sorted(_PACKS_DIR.rglob("*.smartscript.json"))


def _pack_id_from_path(path: Path) -> str:
    return f"{path.parent.name}/{path.name.removesuffix('.smartscript.json')}"


def _collect_depot_uris(obj: Any) -> set[str]:
    uris: set[str] = set()
    if isinstance(obj, str):
        uris.update(_DEPOT_URI_RE.findall(obj))
    elif isinstance(obj, dict):
        for v in obj.values():
            uris.update(_collect_depot_uris(v))
    elif isinstance(obj, list):
        for item in obj:
            uris.update(_collect_depot_uris(item))
    return uris


def test_bundled_pack_count() -> None:
    paths = _all_pack_paths()
    assert len(paths) == 23


@pytest.mark.parametrize("pack_path", _all_pack_paths(), ids=lambda p: p.relative_to(_PACKS_DIR).as_posix())
def test_pack_schema_v21_and_metadata(pack_path: Path) -> None:
    raw = json.loads(pack_path.read_text(encoding="utf-8"))
    expected_id = _pack_id_from_path(pack_path)
    expected_uri = f"depot://{expected_id}"

    assert raw.get("schema_version") == "smartscript.v2.1"
    assert raw.get("id") == expected_id
    assert not str(raw.get("id", "")).startswith("depot://")
    assert raw.get("uri") == expected_uri

    # Metadata presence: name and description (either top-level or inside metadata)
    assert raw.get("name")
    assert raw.get("description") or (raw.get("metadata") or {}).get("description")

    # Maturity stage must be an integer in 0..3 when present
    if "maturity" in raw:
        mat = raw["maturity"]
        assert isinstance(mat, dict), f"{expected_id}: maturity must be a dict"
        stage = mat.get("stage")
        assert isinstance(stage, int) and not isinstance(stage, bool)
        assert 0 <= stage <= 3

    # Canonical top-level effect_row (no top-level legacy "effects")
    assert "effects" not in raw, f"{expected_id}: use 'effect_row' instead of top-level 'effects'"

    # Static verification passes
    report = verify_manifest_static(raw)
    assert report.ok, f"{expected_id}: static verification failed: {report}"


@pytest.mark.parametrize("pack_path", _all_pack_paths(), ids=lambda p: p.relative_to(_PACKS_DIR).as_posix())
def test_pack_registry_resolution_and_uris(pack_path: Path) -> None:
    registry = PackRegistry(include_defaults=True, discover_plugins=False)
    expected_id = _pack_id_from_path(pack_path)
    expected_uri = f"depot://{expected_id}"

    resolved_path = registry.resolve_uri(expected_uri)
    assert resolved_path is not None
    assert Path(resolved_path).resolve() == pack_path.resolve()

    raw = json.loads(pack_path.read_text(encoding="utf-8"))
    for field in ("extends", "uses", "steps", "expr"):
        if field not in raw:
            continue
        for ref_uri in _collect_depot_uris(raw[field]):
            base_uri = ref_uri.split("#", 1)[0]
            assert not _PRUNED_URI_RE.search(base_uri), f"{expected_id}: pruned URI {ref_uri}"
            assert registry.resolve_uri(base_uri) is not None, (
                f"{expected_id}: unresolved URI {ref_uri} in '{field}'"
            )


def test_zero_pruned_uris_in_packs_and_library() -> None:
    for path in list(_all_pack_paths()) + sorted(_LIBRARY_DIR.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        match = _PRUNED_URI_RE.search(text)
        assert match is None, f"{path}: found pruned URI reference {match.group(0)!r}"
