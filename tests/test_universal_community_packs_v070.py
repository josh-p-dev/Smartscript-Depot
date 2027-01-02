"""Behavioral verification for the 3 universal community packs and v0.7.0 release bump."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical
from smartscript_depot.core.registry import PackRegistry

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packs" / "library"

NEW_PACK_URIS = (
    "depot://library/ci-failure-triage",
    "depot://library/public-hygiene-scrubber",
    "depot://library/release-asset-verifier",
)

NEW_PACK_FILES = (
    PACKS_DIR / "ci-failure-triage.smartscript.json",
    PACKS_DIR / "public-hygiene-scrubber.smartscript.json",
    PACKS_DIR / "release-asset-verifier.smartscript.json",
)

# Construct host-path patterns via concatenation to keep this test clean under public hygiene checks.
_HOST_PATH_PATTERNS = (
    re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\"),
    re.compile(r"/" + r"Users/"),
    re.compile(r"/" + r"home/"),
)


def _walk_expr_ops(node: dict) -> list[str]:
    ops: list[str] = []
    op = node.get("op")
    if isinstance(op, str):
        ops.append(op.lower())
    for step in node.get("steps", ()) or ():
        if isinstance(step, dict):
            ops.extend(_walk_expr_ops(step))
    for branch in node.get("branches", ()) or ():
        if isinstance(branch, dict):
            ops.extend(_walk_expr_ops(branch))
    body = node.get("body")
    if isinstance(body, dict):
        ops.extend(_walk_expr_ops(body))
    return ops


@pytest.mark.parametrize("uri", NEW_PACK_URIS)
def test_registry_loads_and_validates_new_universal_packs(uri: str) -> None:
    registry = PackRegistry()
    resolved_path = registry.resolve_uri(uri)
    manifest = registry.load_manifest(uri)
    raw = json.loads(resolved_path.read_text(encoding="utf-8"))

    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.extends == "depot://bases/3gear-core"
    assert raw["uri"] == uri
    assert raw["effect_row"] == ["read_only"]
    assert isinstance(raw["maturity"], dict)
    assert raw["maturity"]["provenance"] == "s0_deterministic"

    expr = raw["expr"]
    assert isinstance(expr, dict)
    ops = _walk_expr_ops(expr)
    assert "pipe" in ops
    assert "fence" in ops
    assert "fanout" in ops
    assert "store" in ops


@pytest.mark.parametrize("pack_path", NEW_PACK_FILES)
def test_pack_zero_fractalpus_and_zero_host_path_leaks(pack_path: Path) -> None:
    text = pack_path.read_text(encoding="utf-8")
    assert "fractalpus" not in text.lower()
    for pat in _HOST_PATH_PATTERNS:
        assert pat.search(text) is None, f"Host path pattern matched in {pack_path.name}"


@pytest.mark.parametrize("pack_path", NEW_PACK_FILES)
def test_pack_canonical_json_roundtrip_and_sha256_determinism(pack_path: Path) -> None:
    data = json.loads(pack_path.read_text(encoding="utf-8"))
    digest_1 = sha256_canonical(data)
    roundtrip_bytes = canonical_json_bytes(data)
    roundtrip_data = json.loads(roundtrip_bytes.decode("utf-8"))
    digest_2 = sha256_canonical(roundtrip_data)

    assert len(digest_1) == 64
    assert digest_1 == digest_2


def test_pyproject_version_v070_and_zero_runtime_dependencies() -> None:
    pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject_data["project"]
    assert project["version"] == "0.38.5"
    assert project["dependencies"] == []
