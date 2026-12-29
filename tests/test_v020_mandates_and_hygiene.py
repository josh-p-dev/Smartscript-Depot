from __future__ import annotations

import ast
from pathlib import Path

import smartscript_depot

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"

CORE_MANTRA_LINES = (
    "Friction is a gift.",
    "Hone autonomic reflex.",
    "Improve through the work.",
    "Channel the water.",
    "Up hill is the only way.",
    "Physics, not wishes.",
    "Signal-to-noisemaxx.",
    "Snoop does not roll his own joints.",
    "There's a guy for that.",
    "Go deep, go wide. Do.",
    "Reduce, Reuse, Recycle.",
    "Take the wheel and drive.",
)

MOJIBAKE_TOKENS = (
    "\u00c3\u00a2",  # Ã¢
    "\u00e2\u201a\u00ac",  # â‚¬
    "\u00e2\u20ac\u201d",  # â€”
)

REQUIRED_ABILITY_DOC_TOKENS = (
    "From each model according to its ability, to each task according to its need.",
    "[providers.http.*]",
    "[providers.process.*]",
    "[abilities.*]",
    "[context]",
    "[apps.<name>]",
    "s0_exact",
    "s1_gate",
    "s1_vision_still",
    "s2_fast",
    "s2_video",
    "s2_curious",
    "local_stt",
    "local_tts",
    "local_wake",
)

EXTENDING_ONLY_TOKENS = (
    "depot://meta/do",
    "depot://context/descend",
)


def test_core_mantra_verbatim_in_readme_and_philosophy() -> None:
    for rel_path in ("README.md", "docs/PHILOSOPHY.md"):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        missing = [line for line in CORE_MANTRA_LINES if line not in text]
        assert not missing, f"{rel_path} is missing core mantra lines: {missing}"


def test_rebuild_meme_asset_exists_is_jpeg_and_embedded() -> None:
    asset = REPO_ROOT / "docs" / "assets" / "now_its_time_to_rebuild_meme.jpg"
    assert asset.is_file(), f"Missing meme asset: {asset}"
    data = asset.read_bytes()
    assert len(data) > 0, "Meme asset must be non-empty"
    assert data.startswith(b"\xff\xd8"), "Meme asset must start with JPEG magic bytes (FF D8)"

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    philosophy = (REPO_ROOT / "docs" / "PHILOSOPHY.md").read_text(encoding="utf-8")
    assert "docs/assets/now_its_time_to_rebuild_meme.jpg" in readme
    assert "assets/now_its_time_to_rebuild_meme.jpg" in philosophy


def test_license_mitnc_and_no_mojibake() -> None:
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT + NO CLAUDE" in license_text
    assert "MITNC-1.0" in license_text
    for token in MOJIBAKE_TOKENS:
        assert token not in license_text, f"LICENSE contains mojibake token: {token!r}"


def test_no_fractalpus_runtime_imports_in_src() -> None:
    offenders: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "fractalpus" or alias.name.startswith("fractalpus."):
                        offenders.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno} import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "fractalpus" or mod.startswith("fractalpus."):
                    offenders.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno} from {mod} import ...")
    assert not offenders, f"Forbidden fractalpus runtime imports found: {offenders}"


def test_version_is_0_3_1() -> None:
    assert smartscript_depot.__version__ == "0.3.1"
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.3.1"' in pyproject_text


def test_philosophy_and_extending_document_abilities_and_providers() -> None:
    for rel_path in ("docs/PHILOSOPHY.md", "docs/EXTENDING.md"):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        missing = [token for token in REQUIRED_ABILITY_DOC_TOKENS if token not in text]
        assert not missing, f"{rel_path} is missing required documentation tokens: {missing}"

    extending_text = (REPO_ROOT / "docs" / "EXTENDING.md").read_text(encoding="utf-8")
    missing_ext = [token for token in EXTENDING_ONLY_TOKENS if token not in extending_text]
    assert not missing_ext, f"docs/EXTENDING.md is missing required tokens: {missing_ext}"
