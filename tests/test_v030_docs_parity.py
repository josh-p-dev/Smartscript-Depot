# ruff: noqa: RUF100, S101, S102, S603
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from smartscript_depot.bridge.mcp_server import (
    SUPPORTED_PROTOCOL_VERSIONS,
    TOOL_DEFINITIONS,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_DOCS_GENERATOR = REPO_ROOT / "scripts" / "generate_mcp_docs.py"
MCP_DOCS_PATH = REPO_ROOT / "docs" / "MCP_SERVER.md"
ARCHITECTURE_DOC_PATH = REPO_ROOT / "docs" / "ARCHITECTURE_V030.md"

MIN_MCP_TOOL_COUNT = 13
MIN_DOCTEST_BLOCKS_PER_DOC = 2

DOCTEST_DOCS = (
    "README.md",
    "docs/EXTENDING.md",
)

V030_MARKDOWN_DOCS = (
    "README.md",
    "docs/EXTENDING.md",
    "docs/MCP_SERVER.md",
    "docs/ARCHITECTURE_V030.md",
)

V030_HYGIENE_TARGETS = (
    *V030_MARKDOWN_DOCS,
    "scripts/generate_mcp_docs.py",
)

STALE_DOC_TOKENS = (
    "[tiers.s0_local]",
    "OWNER/smartscript-depot",
    "SmartScriptContext",
    "SmartScriptResult",
)

README_CI_BADGE_WORKFLOW = "josh-p-dev/Smartscript-Depot/actions/workflows/ci.yml"

V030_FRONTIER_SCORECARD_METRICS = (
    "10.6x",
    "2.05x",
    "0.68ms",
    "21.4",
    "3.0x",
    "3,194x",
    "458",
    "11.06x",
    "93x",
    "154x",
    "96.9%",
    "16.5x",
    "26ms",
    "4.42ms",
)

ARCHITECTURE_CLOSED_LOOP_STAGES = (
    "Trace",
    "Distill",
    "StaticVerify",
    "EGraphOptimize",
    "ConformalGate",
    "AsyncStream",
    "MerkleLedger",
    "CausalBlame",
    "MapElitesEvolve",
    "Studio",
)

PYTHON_FENCE_RE = re.compile(
    r"(?P<marker><!--\s*doctest:exec\s*-->[ \t]*\r?\n(?:[ \t]*\r?\n)*)?"
    r"```python[ \t]*\r?\n(?P<code>.*?)```",
    re.DOTALL,
)

MERMAID_FENCE_RE = re.compile(r"```mermaid[ \t]*\r?\n(?P<diagram>.+?)```", re.DOTALL)


def _join_parts(*parts: str) -> str:
    return "".join(parts)


# Constructed dynamically so this test file itself stays clean under CI Public Hygiene checks.
FORBIDDEN_HYGIENE_PATTERNS = (
    (
        "windows_user_path",
        re.compile(_join_parts(r"[A-Za-z]:", r"\\", "Users", r"\\"), re.IGNORECASE),
    ),
    (
        "d_drive_path",
        re.compile(_join_parts(r"\b", "D:", r"\\")),
    ),
    (
        "macos_user_path",
        re.compile(_join_parts("/", "Users", "/")),
    ),
    (
        "openai_like_key",
        re.compile(_join_parts(r"\b", "sk", "-", r"[A-Za-z0-9_-]{8,}")),
    ),
    (
        "github_pat",
        re.compile(_join_parts(r"\b", "ghp", "_")),
    ),
    (
        "aws_access_key",
        re.compile(_join_parts(r"\b", "AK", "IA")),
    ),
)


def _offline_subprocess_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("OPENROUTER_API_KEY", None)
    env.pop("JEV_API_KEY", None)
    src_path = str(REPO_ROOT / "src")
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else src_path
    return env


def test_mcp_docs_generator_check_passes() -> None:
    result = subprocess.run(
        [sys.executable, str(MCP_DOCS_GENERATOR), "--check"],
        cwd=REPO_ROOT,
        env=_offline_subprocess_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"generate_mcp_docs.py --check failed with exit code {result.returncode}.\n"
        f"stdout:\n{result.stdout}\n"
        f"stderr:\n{result.stderr}"
    )


def test_mcp_docs_generator_detects_drift_fail_closed(tmp_path: Path) -> None:
    assert MCP_DOCS_PATH.is_file(), f"Missing {MCP_DOCS_PATH}"
    drifted_path = tmp_path / "DRIFTED_MCP_SERVER.md"
    drifted_content = MCP_DOCS_PATH.read_text(encoding="utf-8") + "\n<!-- intentional drift -->\n"
    drifted_path.write_text(drifted_content, encoding="utf-8")

    result = subprocess.run(
        [sys.executable, str(MCP_DOCS_GENERATOR), "--check", "--output", str(drifted_path)],
        cwd=REPO_ROOT,
        env=_offline_subprocess_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0, (
        "Expected generate_mcp_docs.py --check to fail closed on drifted output, "
        f"but got exit code 0.\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


def test_mcp_docs_cover_all_tool_definitions_and_schemas() -> None:
    assert MCP_DOCS_PATH.is_file(), f"Missing {MCP_DOCS_PATH}"
    text = MCP_DOCS_PATH.read_text(encoding="utf-8")

    assert len(TOOL_DEFINITIONS) >= MIN_MCP_TOOL_COUNT, (
        f"Expected at least {MIN_MCP_TOOL_COUNT} MCP tools, found {len(TOOL_DEFINITIONS)}"
    )

    missing_tools: list[str] = []
    missing_properties: list[str] = []
    for tool in TOOL_DEFINITIONS:
        tool_name = tool["name"]
        if tool_name not in text:
            missing_tools.append(tool_name)
        properties = tool.get("inputSchema", {}).get("properties", {})
        for prop_name in properties:
            if prop_name not in text:
                missing_properties.append(f"{tool_name}.{prop_name}")

    assert not missing_tools, f"docs/MCP_SERVER.md missing MCP tools: {missing_tools}"
    assert not missing_properties, f"docs/MCP_SERVER.md missing schema properties: {missing_properties}"

    missing_versions = [version for version in SUPPORTED_PROTOCOL_VERSIONS if version not in text]
    assert not missing_versions, f"docs/MCP_SERVER.md missing protocol versions: {missing_versions}"


def test_readme_and_extending_python_blocks_parse_and_execute_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("JEV_API_KEY", raising=False)

    for rel_doc in DOCTEST_DOCS:
        doc_path = REPO_ROOT / rel_doc
        assert doc_path.is_file(), f"Missing {rel_doc}"
        text = doc_path.read_text(encoding="utf-8")

        matches = list(PYTHON_FENCE_RE.finditer(text))
        assert matches, f"No fenced python code blocks found in {rel_doc}"

        exec_blocks: list[tuple[int, str]] = []
        for idx, match in enumerate(matches, start=1):
            block = match.group("code")
            filename = f"{rel_doc}#block-{idx}"
            ast.parse(block, filename=filename)
            if match.group("marker"):
                exec_blocks.append((idx, block))

        assert len(exec_blocks) >= MIN_DOCTEST_BLOCKS_PER_DOC, (
            f"Expected at least {MIN_DOCTEST_BLOCKS_PER_DOC} <!-- doctest:exec --> blocks in {rel_doc}, "
            f"found {len(exec_blocks)}"
        )

        doc_stem = doc_path.stem.lower()
        for idx, block in exec_blocks:
            work_dir = tmp_path / f"{doc_stem}_{idx}"
            work_dir.mkdir(parents=True, exist_ok=True)
            monkeypatch.chdir(work_dir)
            filename = f"{rel_doc}#block-{idx}"
            code = compile(block, filename, "exec")
            exec(code, {"__name__": "__doctest__"})


def test_no_stale_tokens_or_hygiene_leaks_in_v030_docs() -> None:
    stale_findings: list[str] = []
    hygiene_findings: list[str] = []

    for rel_path in V030_HYGIENE_TARGETS:
        file_path = REPO_ROOT / rel_path
        assert file_path.is_file(), f"Missing v0.3.0 target file: {rel_path}"
        text = file_path.read_text(encoding="utf-8")

        if rel_path in V030_MARKDOWN_DOCS:
            for token in STALE_DOC_TOKENS:
                if token in text:
                    stale_findings.append(f"{rel_path}: found stale token {token!r}")

        for label, pattern in FORBIDDEN_HYGIENE_PATTERNS:
            match = pattern.search(text)
            if match is not None:
                hygiene_findings.append(f"{rel_path}: matched {label} ({match.group(0)!r})")

    assert not stale_findings, f"Stale documentation tokens found: {stale_findings}"
    assert not hygiene_findings, f"Public hygiene leaks found: {hygiene_findings}"


def test_readme_badge_and_v030_frontier_scorecard() -> None:
    readme_path = REPO_ROOT / "README.md"
    assert readme_path.is_file(), "Missing README.md"
    text = readme_path.read_text(encoding="utf-8")

    assert README_CI_BADGE_WORKFLOW in text, (
        f"README.md missing CI badge workflow reference: {README_CI_BADGE_WORKFLOW}"
    )

    missing_metrics = [metric for metric in V030_FRONTIER_SCORECARD_METRICS if metric not in text]
    assert not missing_metrics, f"README.md missing v0.3.0 Frontier Scorecard metrics: {missing_metrics}"


def test_architecture_v030_doc_covers_closed_loop_stack() -> None:
    assert ARCHITECTURE_DOC_PATH.is_file(), f"Missing {ARCHITECTURE_DOC_PATH}"
    text = ARCHITECTURE_DOC_PATH.read_text(encoding="utf-8")

    assert MERMAID_FENCE_RE.search(text) is not None, (
        "docs/ARCHITECTURE_V030.md must include at least one fenced mermaid diagram block"
    )

    missing_stages = [stage for stage in ARCHITECTURE_CLOSED_LOOP_STAGES if stage not in text]
    assert not missing_stages, f"docs/ARCHITECTURE_V030.md missing closed-loop stages: {missing_stages}"
