from __future__ import annotations

import re
import tomllib
from pathlib import Path

import smartscript_depot

REPO_ROOT = Path(__file__).resolve().parent.parent

FRONTIER_CLASS_EXPORTS = (
    "Race",
    "Speculate",
    "TournamentReceiptV1",
    "DistilledMotif",
    "TraceEventV1",
)

FRONTIER_FUNC_EXPORTS = (
    "compile_motif_to_manifest",
    "mine_repeated_motifs",
    "render_ascii_tree",
    "render_mermaid",
    "render_html_report",
)

MCP_TOOL_NAMES = (
    "depot_do",
    "depot_explain",
    "depot_context_descend",
    "depot_still_gate",
    "depot_video_judge",
    "depot_distill",
    "depot_visualize",
    "depot_doctor",
)

MCP_REQUIRED_TOKENS = (
    "resources/list",
    "resources/read",
    "Content-Length",
    "2024-11-05",
    "2025-03-26",
    "check_airlock",
    "Antigravity",
    "Codex CLI",
    "Claude Code",
    "Cursor",
)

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

README_REQUIRED_TOKENS = (
    "docs/assets/now_its_time_to_rebuild_meme.jpg",
    "0.108ms",
    "0.015ms",
    "4.52x",
    "61,331",
    "0.61ms",
    "133,326",
    "smartscript-depot mcp",
    "docs/MCP_SERVER.md",
    "from smartscript_depot import do",
)

EXTENDING_REQUIRED_TOKENS = (
    ".to_comb()",
    "MaturityMeta",
    "v2.1",
    "depot://context/descend",
    "smartscript-depot viz",
    "smartscript-depot distill",
    "smartscript-depot mcp",
)

HYGIENE_SCAN_FILES = (
    "README.md",
    "docs/MCP_SERVER.md",
    "docs/EXTENDING.md",
    "pyproject.toml",
    "src/smartscript_depot/__init__.py",
    "tests/test_v022_docs_and_packaging.py",
)

# Built dynamically so this test file does not match its own patterns.
FORBIDDEN_PATTERNS = (
    ("windows_user_path", re.compile(r"[A-Za-z]:" + r"\\" + "Users" + r"\\", re.IGNORECASE)),
    ("d_drive_path", re.compile(r"\b" + "D:" + r"\\")),
    ("openai_like_key", re.compile(r"\b" + "sk" + "-" + r"[A-Za-z0-9_-]{8,}")),
    ("openai_like_prefix", re.compile(r"\b" + "sk" + "-")),
    ("github_pat", re.compile(r"\b" + "ghp" + "_")),
    ("aws_access_key", re.compile(r"\b" + "AK" + "IA")),
)


def test_version_is_0_3_1_and_matches_pyproject() -> None:
    pyproject_path = REPO_ROOT / "pyproject.toml"
    pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project_version = pyproject_data["project"]["version"]
    assert project_version == "0.3.1"
    assert smartscript_depot.__version__ == "0.3.1"
    assert smartscript_depot.__version__ == project_version


def test_frontier_reexports_available_and_typed() -> None:
    for name in FRONTIER_CLASS_EXPORTS:
        assert hasattr(smartscript_depot, name), f"Missing class re-export: {name}"
        obj = getattr(smartscript_depot, name)
        assert isinstance(obj, type), f"Expected {name} to be a class, got {type(obj).__name__}"
        assert name in smartscript_depot.__all__, f"{name} missing from __all__"

    for name in FRONTIER_FUNC_EXPORTS:
        assert hasattr(smartscript_depot, name), f"Missing function re-export: {name}"
        obj = getattr(smartscript_depot, name)
        assert callable(obj), f"Expected {name} to be callable, got {type(obj).__name__}"
        assert name in smartscript_depot.__all__, f"{name} missing from __all__"


def test_mcp_server_doc_complete() -> None:
    mcp_doc = REPO_ROOT / "docs" / "MCP_SERVER.md"
    assert mcp_doc.is_file(), f"Missing {mcp_doc}"
    text = mcp_doc.read_text(encoding="utf-8")

    missing_tools = [tool for tool in MCP_TOOL_NAMES if tool not in text]
    assert not missing_tools, f"docs/MCP_SERVER.md missing tools: {missing_tools}"

    missing_tokens = [token for token in MCP_REQUIRED_TOKENS if token not in text]
    assert not missing_tokens, f"docs/MCP_SERVER.md missing required tokens: {missing_tokens}"


def test_readme_contains_benchmarks_mcp_and_mantra() -> None:
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    missing_mantra = [line for line in CORE_MANTRA_LINES if line not in text]
    assert not missing_mantra, f"README.md missing Core Mantra lines: {missing_mantra}"

    missing_tokens = [token for token in README_REQUIRED_TOKENS if token not in text]
    assert not missing_tokens, f"README.md missing required tokens: {missing_tokens}"


def test_extending_doc_covers_v022_surfaces() -> None:
    text = (REPO_ROOT / "docs" / "EXTENDING.md").read_text(encoding="utf-8")
    missing = [token for token in EXTENDING_REQUIRED_TOKENS if token not in text]
    assert not missing, f"docs/EXTENDING.md missing required tokens: {missing}"


def test_public_github_hygiene_no_local_paths_or_secrets() -> None:
    findings: list[str] = []
    for rel_path in HYGIENE_SCAN_FILES:
        file_path = REPO_ROOT / rel_path
        assert file_path.is_file(), f"Missing hygiene scan target: {rel_path}"
        text = file_path.read_text(encoding="utf-8")
        for label, pattern in FORBIDDEN_PATTERNS:
            match = pattern.search(text)
            if match is not None:
                findings.append(f"{rel_path}: matched {label} ({match.group(0)!r})")
    assert not findings, f"Public GitHub hygiene violations found: {findings}"
