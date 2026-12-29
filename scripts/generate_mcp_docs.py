"""Deterministic generator for ``docs/MCP_SERVER.md`` from ``mcp_server.py``.

Pure Python 3.11+ stdlib only. Dynamically imports ``TOOL_DEFINITIONS``,
``SUPPORTED_PROTOCOL_VERSIONS``, and ``DEFAULT_PROTOCOL_VERSION`` from
``smartscript_depot.bridge.mcp_server`` so documentation never drifts from
the live MCP server schema.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_PATH: Path = REPO_ROOT / "docs" / "MCP_SERVER.md"

_MAX_EXAMPLE_ARGS = 2
_SCALAR_EXAMPLES: dict[str, Any] = {
    "boolean": False,
    "integer": 1,
    "number": 1.0,
    "object": {},
}

_STRING_EXAMPLES: dict[str, str] = {
    "intent": "explain depot://bases/3gear-core",
    "uri": "depot://bases/3gear-core",
    "target": "depot://bases/3gear-core",
    "vault_dir": "./vault",
    "root": "./vault",
    "decision": "Summarize active project constraints",
    "query": "project constraints",
    "image_base64": "<base64-png-bytes>",
    "image_path": "./samples/screen.png",
    "media_ref": "https://example.invalid/demo.mp4",
    "video_path": "./samples/demo.mp4",
    "prompt": "Verify the primary action in the clip",
    "run_id": "run-001",
    "ledger_path": "./ledger.sqlite",
    "ledger": "./ledger.sqlite",
    "pack_id": "distilled/motif",
    "name": "distilled-workflow",
}


def _load_mcp_metadata() -> tuple[tuple[dict[str, Any], ...], tuple[str, ...], str]:
    """Import live MCP metadata, adding ``REPO_ROOT / 'src'`` if needed."""
    src_dir = str(REPO_ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)

    from smartscript_depot.bridge.mcp_server import (
        DEFAULT_PROTOCOL_VERSION,
        SUPPORTED_PROTOCOL_VERSIONS,
        TOOL_DEFINITIONS,
    )

    return TOOL_DEFINITIONS, SUPPORTED_PROTOCOL_VERSIONS, DEFAULT_PROTOCOL_VERSION


def _escape_cell(text: str) -> str:
    """Escape pipe characters and newlines for Markdown table cells."""
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _format_type(prop: dict[str, Any]) -> str:
    """Format a JSON Schema property type for the parameter table."""
    raw_type = prop.get("type")
    if not raw_type:
        return "`any`"
    if raw_type == "array":
        items = prop.get("items")
        if isinstance(items, dict) and isinstance(items.get("type"), str):
            return f"`array[{items['type']}]`"
        return "`array`"
    return f"`{raw_type}`"


def _format_default_and_enum(prop: dict[str, Any]) -> str:
    """Format default value and enum choices (preserving falsy defaults)."""
    parts: list[str] = []
    if "default" in prop:
        default_json = json.dumps(prop["default"], ensure_ascii=False)
        parts.append(f"default: `{default_json}`")
    if "enum" in prop and isinstance(prop["enum"], list):
        enum_items = ", ".join(
            f"`{json.dumps(item, ensure_ascii=False)}`" for item in prop["enum"]
        )
        parts.append(f"enum: {enum_items}")
    return "; ".join(parts) if parts else "—"


def _synthesize_array_value(prop: dict[str, Any]) -> list[Any]:
    """Synthesize a sample array value from a JSON Schema array definition."""
    items = prop.get("items")
    if isinstance(items, dict) and items.get("type") == "object":
        item_props = items.get("properties")
        item_req = items.get("required")
        if isinstance(item_props, dict) and isinstance(item_req, list):
            sample_obj = {
                key: _synthesize_value(key, item_props[key])
                for key in item_req
                if key in item_props
            }
            return [sample_obj]
        return [{"step": "s0", "status": "ok"}]
    return ["example"]


def _synthesize_value(prop_name: str, prop: dict[str, Any]) -> Any:
    """Synthesize a safe, realistic example value for a single schema property."""
    if "default" in prop and prop["default"] != "":
        return prop["default"]

    if "enum" in prop and isinstance(prop["enum"], list) and prop["enum"]:
        return prop["enum"][0]

    raw_type = prop.get("type")
    if raw_type == "string":
        return _STRING_EXAMPLES.get(prop_name, f"example-{prop_name}")
    if raw_type == "array":
        return _synthesize_array_value(prop)
    return _SCALAR_EXAMPLES.get(str(raw_type), "example")


def _synthesize_tool_arguments(schema: dict[str, Any]) -> dict[str, Any]:
    """Build a minimal, valid arguments dict using only real schema properties."""
    properties = schema.get("properties")
    if not isinstance(properties, dict) or not properties:
        return {}

    required = schema.get("required")
    req_names = [name for name in required if name in properties] if isinstance(required, list) else []

    chosen: list[str] = list(req_names)
    if not chosen:
        for prop_name, prop_def in properties.items():
            desc = str(prop_def.get("description", ""))
            if desc.lower().startswith("alias for"):
                continue
            chosen.append(prop_name)
            if len(chosen) >= _MAX_EXAMPLE_ARGS:
                break
        if not chosen:
            first_key = next(iter(properties))
            chosen.append(first_key)

    return {
        name: _synthesize_value(name, properties[name])
        for name in chosen
    }


def _render_tool_section(index: int, tool: dict[str, Any]) -> str:
    """Render one ``### N. `<tool_name>` `` section with schema table and example."""
    name = str(tool["name"])
    description = str(tool.get("description", "")).strip()
    schema = tool.get("inputSchema", {})
    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
    required_set = set(schema.get("required", [])) if isinstance(schema, dict) else set()

    lines: list[str] = [
        f"### {index}. `{name}`",
        "",
        description,
        "",
        "| Parameter | Type | Required | Default / Enum | Description |",
        "|---|---|---|---|---|",
    ]

    if isinstance(properties, dict) and properties:
        for prop_name, prop_def in properties.items():
            prop_dict = prop_def if isinstance(prop_def, dict) else {}
            req_label = "Yes" if prop_name in required_set else "No"
            desc_text = str(prop_dict.get("description", "")).strip() or "—"
            lines.append(
                f"| `{prop_name}` | {_format_type(prop_dict)} | {req_label} | "
                f"{_escape_cell(_format_default_and_enum(prop_dict))} | "
                f"{_escape_cell(desc_text)} |"
            )
    else:
        lines.append("| — | — | — | — | No parameters. |")

    example_request = {
        "jsonrpc": "2.0",
        "id": index,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": _synthesize_tool_arguments(schema if isinstance(schema, dict) else {}),
        },
    }
    example_json = json.dumps(example_request, indent=2, ensure_ascii=False)

    lines.extend(
        [
            "",
            "**Example JSON-RPC 2.0 request:**",
            "",
            "```json",
            example_json,
            "```",
        ]
    )
    return "\n".join(lines)


def _render_summary_table(tool_definitions: tuple[dict[str, Any], ...]) -> str:
    """Render the top-level summary index table of all MCP tools."""
    lines: list[str] = [
        "| Tool | Required Parameters | Summary |",
        "|---|---|---|",
    ]
    for tool in tool_definitions:
        name = str(tool["name"])
        schema = tool.get("inputSchema", {})
        required = schema.get("required", []) if isinstance(schema, dict) else []
        req_cell = (
            ", ".join(f"`{param}`" for param in required)
            if isinstance(required, list) and required
            else "*(none)*"
        )
        summary = _escape_cell(str(tool.get("description", "")).strip())
        lines.append(f"| `{name}` | {req_cell} | {summary} |")
    return "\n".join(lines)


def render_mcp_docs() -> str:
    """Deterministically generate the complete ``docs/MCP_SERVER.md`` content."""
    tool_definitions, supported_versions, default_version = _load_mcp_metadata()
    tool_count = len(tool_definitions)
    versions_md = ", ".join(f"`{ver}`" for ver in supported_versions)

    tool_sections = "\n\n".join(
        _render_tool_section(idx, tool)
        for idx, tool in enumerate(tool_definitions, start=1)
    )

    sections: list[str] = [
        "<!-- AUTO-GENERATED by scripts/generate_mcp_docs.py. Do not edit manually. -->",
        "# SmartScript Depot MCP Server",
        "",
        (
            "SmartScript Depot ships a **zero-dependency universal stdio MCP server** so any "
            "MCP-capable client—**Antigravity**, **Codex CLI**, **Claude Code**, or **Cursor**—"
            "can invoke deterministic SmartScripts, fractal compositions, permissioned context "
            "descent, modality-true multimodal gates, static verification, E-Graph optimization, "
            "Merkle replay, causal blame attribution, trace distillation, and DAG visualization "
            "over standard input/output."
        ),
        "",
        "Start it directly from the CLI or as a Python module:",
        "",
        "```bash",
        "smartscript-depot mcp",
        "# or",
        "python -m smartscript_depot.bridge.mcp_server",
        "```",
        "",
        (
            "No extra SDK packages or background daemons are required: the server is pure "
            "Python 3.11+ stdlib and uses the same `~/.smartscript-depot/config.toml` and pack "
            "registry as the CLI."
        ),
        "",
        "---",
        "",
        "## 1. Quickstart: 3-Line Client Configs",
        "",
        "### Antigravity",
        "",
        "```json",
        "{",
        '  "mcpServers": {',
        '    "smartscript-depot": { "command": "smartscript-depot", "args": ["mcp"] }',
        "  }",
        "}",
        "```",
        "",
        "### Codex CLI",
        "",
        "```toml",
        "[mcp_servers.smartscript-depot]",
        'command = "smartscript-depot"',
        'args = ["mcp"]',
        "```",
        "",
        "### Claude Code",
        "",
        "```json",
        "{",
        '  "mcpServers": {',
        '    "smartscript-depot": { "command": "smartscript-depot", "args": ["mcp"] }',
        "  }",
        "}",
        "```",
        "",
        "### Cursor",
        "",
        "```json",
        "{",
        '  "mcpServers": {',
        '    "smartscript-depot": { "command": "smartscript-depot", "args": ["mcp"] }',
        "  }",
        "}",
        "```",
        "",
        (
            '> **Tip:** If `smartscript-depot` is installed inside a virtual environment that is '
            'not on your global `PATH`, substitute `"command": "python"` with '
            '`"args": ["-m", "smartscript_depot.bridge.mcp_server"]` (or point `command` to the '
            "environment's Python binary)."
        ),
        "",
        "---",
        "",
        "## 2. Protocol & Transport Guarantees",
        "",
        "| Capability | Behavior |",
        "|---|---|",
        (
            "| **Dual Framing** | Auto-detects and responds in kind to both "
            "**`Content-Length` framed** JSON-RPC (LSP/MCP standard) and "
            "**newline-delimited JSON-RPC 2.0** (`\\n`). |"
        ),
        (
            f"| **Protocol Negotiation** | Supports {versions_md} during `initialize` "
            f"(default: `{default_version}`); echoes the client's requested version when "
            "supported and preserves stateless `_meta` readiness for `2026-07-28`. |"
        ),
        (
            "| **Resources API** | Supports `resources/list` (enumerating registered `depot://` "
            "packs) and `resources/read` (returning the resolved pack manifest JSON for any "
            "`depot://` URI). |"
        ),
        (
            "| **Fail-Closed Airlock** | Every tool output, error payload, and resource response "
            "passes through `AirlockScrubber` / `check_airlock()` scrubbing before leaving the "
            "server. Secrets, credential prefixes, private keys, and prohibited host paths fail "
            "closed rather than leaking across the MCP boundary. |"
        ),
        (
            "| **Zero-Dependency Runtime** | Pure Python 3.11+ stdlib implementation. Zero "
            "`fractalpus` runtime dependency and zero external MCP SDK requirement. |"
        ),
        "",
        "### Resource Endpoints (`depot://`)",
        "",
        (
            "- **`resources/list`** returns all registered packs from `PackRegistry` with their "
            "canonical `depot://` URI, name, description, and MIME type (`application/json`)."
        ),
        (
            "- **`resources/read`** accepts a `uri` parameter (e.g., `depot://meta/do`, "
            "`depot://context/descend`, `depot://library/idea-distiller`) and returns the "
            "resolved manifest JSON after `AirlockScrubber` / `check_airlock()` verification."
        ),
        "",
        "---",
        "",
        f"## 3. Complete Tool Reference (All {tool_count} `depot_*` Tools)",
        "",
        (
            f"All {tool_count} tools are exposed via `tools/list` and `tools/call` and follow "
            "the Honesty Ladder: deterministic S0 work runs fully offline with zero API calls, "
            "and tools that optionally invoke hosted providers report `INTELLIGENCE_UNAVAILABLE` "
            "honestly when offline or unconfigured."
        ),
        "",
        _render_summary_table(tool_definitions),
        "",
        tool_sections,
        "",
        "---",
        "",
        "## 4. Security & Privacy Architecture",
        "",
        (
            "1. **Airlock-First Boundary:** Every tool response, error message, and "
            "`resources/read` payload passes through `AirlockScrubber` / `check_airlock()` "
            "before serializing bytes to stdout. Violations fail closed instead of leaking "
            "partially scrubbed data."
        ),
        (
            "2. **No Secret Leakage:** API keys, bearer tokens, private key blocks, and "
            "host-specific credential or path patterns are blocked or neutralized before "
            "crossing stdio."
        ),
        (
            "3. **Offline-First S0 Execution:** Inspection, explanation, verification, E-Graph "
            "optimization, Merkle replay, causal blame attribution, visualization, distillation, "
            "local context descent, knowledge-cone retrieval, and doctor diagnostics require no "
            "network access and perform zero LLM calls."
        ),
        (
            "4. **Modality-True Routing:** `depot_still_gate` binds strictly to "
            "`s1_vision_still` and `depot_video_judge` binds strictly to `s2_video`."
        ),
        "",
        "---",
        "",
        "## 5. Related Documentation",
        "",
        (
            "- [Extending SmartScript Depot](EXTENDING.md) — Author custom SmartScripts, "
            "Fractal Algebra combinators, `v2.1` packs, and Obsidian context stores."
        ),
        (
            "- [Architecture v0.3.0](ARCHITECTURE_V030.md) — Deep dive into the v0.3.0 "
            "verification, optimization, Merkle ledger, and knowledge-cone subsystems."
        ),
        (
            "- [Philosophy](PHILOSOPHY.md) — Core design principles, Honesty Ladder, and "
            "constitutional framing."
        ),
    ]

    return "\n".join(sections) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate or verify docs/MCP_SERVER.md from live MCP tool definitions.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that the target file matches generated output without modifying it.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Destination Markdown path (defaults to docs/MCP_SERVER.md).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for generating or checking ``docs/MCP_SERVER.md``."""
    args = _build_parser().parse_args(argv)
    output_path: Path = args.output
    expected = render_mcp_docs()

    if args.check:
        if not output_path.is_file():
            sys.stderr.write(f"ERROR: Missing generated documentation file: {output_path}\n")
            return 1
        actual = output_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        if actual != expected:
            diff = difflib.unified_diff(
                actual.splitlines(keepends=True),
                expected.splitlines(keepends=True),
                fromfile=str(output_path),
                tofile="generated (expected)",
            )
            sys.stderr.writelines(diff)
            return 1
        return 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(expected)
    sys.stdout.write(f"Wrote {output_path}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
