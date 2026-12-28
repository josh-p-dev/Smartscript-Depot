# SmartScript Depot MCP Server

SmartScript Depot ships a **zero-dependency universal stdio MCP server** so any MCP-capable client—**Antigravity**, **Codex CLI**, **Claude Code**, or **Cursor**—can invoke deterministic SmartScripts, fractal compositions, permissioned context descent, modality-true multimodal gates, trace distillation, and DAG visualization over standard input/output.

Start it directly from the CLI or as a Python module:

```bash
smartscript-depot mcp
# or
python -m smartscript_depot.bridge.mcp_server
```

No extra SDK packages or background daemons are required: the server is pure Python stdlib and uses the same `~/.smartscript-depot/config.toml` and pack registry as the CLI.

---

## 1. Quickstart: 3-Line Client Configs

### Antigravity

```json
{
  "mcpServers": {
    "smartscript-depot": { "command": "smartscript-depot", "args": ["mcp"] }
  }
}
```

### Codex CLI

```toml
[mcp_servers.smartscript-depot]
command = "smartscript-depot"
args = ["mcp"]
```

### Claude Code

```json
{
  "mcpServers": {
    "smartscript-depot": { "command": "smartscript-depot", "args": ["mcp"] }
  }
}
```

### Cursor

```json
{
  "mcpServers": {
    "smartscript-depot": { "command": "smartscript-depot", "args": ["mcp"] }
  }
}
```

> **Tip:** If `smartscript-depot` is installed inside a virtual environment that is not on your global `PATH`, substitute `"command": "python"` with `"args": ["-m", "smartscript_depot.bridge.mcp_server"]` (or point `command` to the environment's Python binary).

---

## 2. Protocol & Transport Guarantees

| Capability | Behavior |
|---|---|
| **Dual Framing** | Auto-detects and responds in kind to both **`Content-Length` framed** JSON-RPC (LSP/MCP standard) and **newline-delimited JSON-RPC** (`\n`). |
| **Protocol Negotiation** | Negotiates `2024-11-05` and `2025-03-26` during `initialize`; replies with the client's requested version when supported or falls back cleanly to the latest supported revision. |
| **Resources API** | Supports `resources/list` (enumerating registered `depot://` packs) and `resources/read` (returning the resolved pack manifest JSON for any `depot://` URI). |
| **Fail-Closed Airlock** | Every tool input, resource payload, and outbound response passes through `check_airlock()` scrubbing before leaving the server. Secrets, credential prefixes, private keys, and prohibited paths fail closed rather than leaking across the MCP boundary. |
| **Zero-Dependency Runtime** | Pure Python stdlib implementation. Zero `fractalpus` runtime dependency and zero external MCP SDK requirement. |

### Resource Endpoints (`depot://`)

- **`resources/list`** returns all registered packs from `PackRegistry` with their canonical `depot://` URI, name, description, and MIME type (`application/json`).
- **`resources/read`** accepts a `uri` parameter (e.g., `depot://meta/do`, `depot://context/descend`, `depot://library/idea-distiller`) and returns the resolved manifest JSON after `check_airlock()` verification.

---

## 3. Tool Reference (`depot_*`)

All 8 tools follow the Honesty Ladder: deterministic S0 work runs fully offline with zero API calls, and tools that optionally invoke hosted providers fall back cleanly or report `INTELLIGENCE_UNAVAILABLE` when no provider is configured.

### 1. `depot_do`
Route a natural-language intent or structured plan through the meta router (`depot://meta/do`).

- **Parameters:**
  - `intent` (`string`, required): Goal or command string to route.
  - `context` (`object`, optional): Execution context dictionary.
  - `read_only_leaf` (`boolean`, optional): Force S0 deterministic read-only precision leaf bypass.
- **Output:** JSON receipt containing `status`, `script_id`, `provenance`, `verdict`, and routed execution output.
- **Privacy / Offline:** Runs offline for S0-matched intents and `--read-only-leaf` queries. Escalates to configured `[abilities.*]` only when required; all outbound/inbound payloads pass `check_airlock()`.

### 2. `depot_explain`
Explain a SmartScript pack's composition tree, combinators, fallback edges, and inferred effect row.

- **Parameters:**
  - `target` (`string`, required): Pack URI (`depot://...`) or filesystem path to a manifest.
- **Output:** Structured explanation containing `target`, `explanation` (human-readable tree), and inferred effect metadata.
- **Privacy / Offline:** **100% offline / S0 deterministic.** Reads only local pack metadata and never contacts external providers.

### 3. `depot_context_descend`
Recursively descend through permissioned local context (e.g., Obsidian Markdown vault buckets) under the `[context]` policy via `depot://context/descend`.

- **Parameters:**
  - `query` (`string`, required): Information need or retrieval prompt.
  - `scopes` (`array[string]`, optional): Authorized permission scopes evaluated *before* exposure.
  - `max_depth` (`integer`, optional): Override for maximum bucket recursion depth.
  - `root_path` (`string`, optional): Local context store root path.
- **Output:** Authorized concept/note slices with provenance metadata (`note_id`, `sha256`, `as_of`, and scope indicators).
- **Privacy / Offline:** **100% offline by default.** Pre-exposure scope filtering guarantees unauthorized notes never enter summaries or tool outputs. Outbound slices are scrubbed with `check_airlock()`.

### 4. `depot_still_gate`
Evaluate a still image through the modality-true `s1_vision_still` gate (`depot://multimodal/still-gate`).

- **Parameters:**
  - `image_path` (`string`, required): Path to the still image file.
  - `question` (`string`, optional): Specific gate predicate or verification prompt.
  - `policy` (`object`, optional): Threshold or rubric overrides.
- **Output:** Structured verdict (`pass`/`fail`/`escalate`), confidence score, `tier_used` (`s1_vision_still`), and receipt metadata.
- **Privacy / Offline:** Validates inputs locally first (S0). Calls the configured `s1_vision_still` provider only when available; returns `INTELLIGENCE_UNAVAILABLE` offline rather than fabricating a verdict. Still images are never routed to video models.

### 5. `depot_video_judge`
Evaluate a video clip through the modality-true `s2_video` judge (`depot://multimodal/video-judge`).

- **Parameters:**
  - `video_path` (`string`, required): Path to the video file.
  - `question` (`string`, optional): Evaluation prompt or rubric question.
  - `fps` (`number`, optional): Sampling rate override for frame analysis.
- **Output:** Structured judgment payload, timestamped evidence references, `tier_used` (`s2_video`), and receipt metadata.
- **Privacy / Offline:** Validates media locally first (S0). Routes strictly to `s2_video` (never forces a still-image gate model to judge video). Returns `INTELLIGENCE_UNAVAILABLE` when no `s2_video` provider is configured.

### 6. `depot_distill`
Mine repeated successful execution motifs from `TraceEventV1` records and compile them into declarative `smartscript.v2.1` manifests with `MaturityMeta`.

- **Parameters:**
  - `traces` (`array[object]`, required): Sequence of `TraceEventV1` execution records.
  - `min_support` (`integer`, optional): Minimum motif frequency required to emit a candidate pack.
  - `expiry_days` (`integer`, optional): Maturity expiry window stamped into `maturity`.
- **Output:** Distilled `smartscript.v2.1` manifest JSON objects (or rejected motif diagnostics with security gate reasons).
- **Privacy / Offline:** **100% offline / S0 deterministic.** Enforces fail-closed `check_airlock()`, prompt-injection detection, shell-injection blocking, and secret-leakage scanning on every compiled motif.

### 7. `depot_visualize`
Render a SmartScript manifest (and optional execution receipt) into an inspectable graph representation (`smartscript-depot viz`).

- **Parameters:**
  - `target` (`string`, required): Pack URI (`depot://...`) or manifest path.
  - `format` (`string`, optional): Output format (`mermaid`, `html`, `ascii`, or `json`; default `mermaid`).
  - `receipt` (`object`, optional): Execution receipt overlay to annotate node latency and cost.
- **Output:** Rendered diagram/document string plus graph summary metadata (node count, edge count, mode: `tree`/`dag`).
- **Privacy / Offline:** **100% offline / S0 deterministic.** Sanitizes labels and escapes HTML entities before rendering.

### 8. `depot_doctor`
Run the SmartScript Depot environment, configuration, registry, and hygiene self-check.

- **Parameters:**
  - `verbose` (`boolean`, optional): Include detailed per-check diagnostics.
- **Output:** Health report with overall `ok` boolean, registered pack count, configured providers/abilities summary (secrets redacted), and any actionable warnings.
- **Privacy / Offline:** **100% offline / S0 deterministic.** Never prints secret values or raw credentials; all output passes `check_airlock()`.

---

## 4. Security & Privacy Architecture

1. **Airlock-First Boundary:** Every tool call and `resources/read` response invokes `check_airlock()` before serializing bytes to stdout. Violations fail closed with a structured JSON-RPC error instead of returning partially scrubbed data.
2. **No Secret Leakage:** API keys, bearer tokens, private key blocks, and host-specific credential patterns are stripped or rejected before crossing stdio.
3. **Offline-First S0 Execution:** Inspection, explanation, visualization, distillation, local context descent, and doctor diagnostics require no network access and perform zero LLM calls.
4. **Modality-True Routing:** `depot_still_gate` binds strictly to `s1_vision_still` and `depot_video_judge` binds strictly to `s2_video`.

---

## 5. Related Documentation

- [Extending SmartScript Depot](EXTENDING.md) — Author custom SmartScripts, Fractal Algebra combinators, `v2.1` packs, and Obsidian context stores.
- [Philosophy](PHILOSOPHY.md) — Core design principles, Honesty Ladder, and constitutional framing.
