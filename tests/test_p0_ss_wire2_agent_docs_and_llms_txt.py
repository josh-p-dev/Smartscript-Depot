"""Behavioral tests for SS-WIRE-2 agent onboarding README.md and llms.txt."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
README_PATH = REPO_ROOT / "README.md"
LLMS_TXT_PATH = REPO_ROOT / "llms.txt"
LIBRARY_PACKS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packs" / "library"

# Constructed dynamically so this test file itself stays clean under CI Public Hygiene checks.
FORBIDDEN_HYGIENE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_user_path", re.compile(r"[A-Za-z]:" + r"\\" + "Users" + r"\\", re.IGNORECASE)),
    ("d_drive_path", re.compile(r"\b" + "D:" + r"\\")),
    ("macos_home_path", re.compile("/" + "Users" + "/[A-Za-z0-9._-]+/")),
    ("openai_like_key", re.compile(r"\b" + "sk" + "-" + r"[A-Za-z0-9_-]{8,}")),
    ("github_pat", re.compile(r"\b" + "ghp" + "_")),
    ("aws_access_key", re.compile(r"\b" + "AK" + "IA")),
)

STALE_README_PHRASES: tuple[str, ...] = (
    "All 17 `v0.28.0` CLI subcommands",
    "lean `v0.28.0` core architecture",
    "## Post-Quantum Supply-Chain Security (`v0.28.0`)",
    "api.jev.example",
)

REQUIRED_LLMS_CLI_COMMANDS: tuple[str, ...] = (
    "compose --preset pre-pr",
    "verify",
    "mcp",
    "compliance --strict",
    "plan",
    "trust",
    "doctor",
)


def _discover_library_pack_uris() -> list[str]:
    uris: list[str] = []
    for path in sorted(LIBRARY_PACKS_DIR.glob("*.smartscript.json")):
        slug = path.name.removesuffix(".smartscript.json")
        uris.append(f"depot://library/{slug}")
    return uris


def test_readme_and_llms_txt_exist_and_are_non_empty() -> None:
    assert README_PATH.is_file(), "Missing README.md"
    assert LLMS_TXT_PATH.is_file(), "Missing llms.txt"
    assert README_PATH.read_text(encoding="utf-8").strip()
    assert LLMS_TXT_PATH.read_text(encoding="utf-8").strip()


def test_readme_above_the_fold_onboarding_and_wheel_install() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    top_lines = "\n".join(text.splitlines()[:55])

    assert "1-Click Agent Onboarding" in top_lines
    assert "```text" in top_lines

    prompt_match = re.search(r"```text\r?\n(.*?)\r?\n```", top_lines, re.DOTALL)
    assert prompt_match is not None, "Missing fenced text onboarding prompt in top lines"
    prompt_body = prompt_match.group(1)
    prompt_lines = prompt_body.splitlines()

    # Every line inside the copy-paste onboarding prompt must stay <= 78 chars.
    long_lines = [(i + 1, len(line), line) for i, line in enumerate(prompt_lines) if len(line) > 78]
    assert not long_lines, f"Onboarding prompt lines exceed 78 chars: {long_lines}"

    # Consent-first, read-first, interview-first guardrail.
    normalized = " ".join(prompt_body.lower().split())
    assert "do not install anything or modify any files" in normalized
    assert "explicit consent" in normalized
    assert "read-only" in normalized
    assert "llms.txt" in normalized
    assert "readme.md" in normalized
    assert "explain" in normalized
    assert "interview" in normalized or "ask about" in normalized
    assert "standalone" in normalized
    assert "fractalpus" in normalized
    assert "sha256sums.txt" in normalized

    assert "gh release download --repo josh-p-dev/Smartscript-Depot" in top_lines
    assert "SHA256SUMS.txt" in top_lines
    assert "don't clone" in text.lower()
    assert "pip install smartscript_depot-*.whl" in top_lines


def test_readme_core_messaging_and_no_stale_v028_claims() -> None:
    text = README_PATH.read_text(encoding="utf-8")

    for required in (
        "Standalone",
        "Fractalpus",
        "compose --preset pre-pr --emit-adoption-receipt",
        "FIPS 205",
        "SLH-DSA",
        "S0",
        "S1",
        "S2",
        "--offline --json",
        "smartscript-depot mcp",
        "v0.37.0",
        "llms.txt",
    ):
        assert required in text, f"README.md missing required content: {required!r}"

    for stale in STALE_README_PHRASES:
        assert stale not in text, f"README.md contains stale phrase: {stale!r}"


def test_llms_txt_structure_commands_and_guarantees() -> None:
    text = LLMS_TXT_PATH.read_text(encoding="utf-8")
    lines = text.splitlines()

    assert lines[0] == "# SmartScript Depot"
    assert any(line.startswith("> ") for line in lines[1:6]), "llms.txt missing blockquote summary"
    assert "## Core Architecture" in text
    assert "## Agent Onboarding Guardrail (Consent-First)" in text
    assert "explicit consent" in text.lower()
    assert "## Key CLI Commands" in text
    assert "SHA256SUMS.txt" in text
    assert "Don't Clone" in text
    assert "FIPS 205" in text
    assert "SLH-DSA" in text
    assert "SHA-384" in text
    assert "--offline --json" in text

    for cmd in REQUIRED_LLMS_CLI_COMMANDS:
        assert cmd in text, f"llms.txt missing CLI command: {cmd!r}"


def test_readme_and_llms_txt_index_all_bundled_library_packs() -> None:
    pack_uris = _discover_library_pack_uris()
    assert len(pack_uris) >= 20, f"Expected at least 20 bundled library packs, found {len(pack_uris)}"

    readme_text = README_PATH.read_text(encoding="utf-8")
    llms_text = LLMS_TXT_PATH.read_text(encoding="utf-8")

    for uri in pack_uris:
        assert uri in readme_text, f"README.md missing bundled pack URI: {uri}"
        assert uri in llms_text, f"llms.txt missing bundled pack URI: {uri}"


def test_bucket_a_public_hygiene_on_agent_docs() -> None:
    findings: list[str] = []
    for target in (README_PATH, LLMS_TXT_PATH, Path(__file__)):
        text = target.read_text(encoding="utf-8")
        for label, pattern in FORBIDDEN_HYGIENE_PATTERNS:
            match = pattern.search(text)
            if match is not None:
                findings.append(f"{target.name}: matched {label} ({match.group(0)!r})")
    assert not findings, f"Bucket-A public hygiene violations: {findings}"
