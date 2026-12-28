# Extending SmartScript Depot

This guide shows how to author custom SmartScripts, compose them with `depot://` URIs, distribute them via Python `entry_points`, and call them from non-Python hosts via `serve-rpc`.

---

## 1. Writing a Custom SmartScript

> *"From each model according to its ability, to each task according to its need."*

Refer only to **semantic `[abilities.*]` names** inside your SmartScript—never hardcode provider-specific model slugs. That way every user's `~/.smartscript-depot/config.toml` decides how each ability is fulfilled.

```python
from smartscript_depot import SmartScript, SmartScriptContext, SmartScriptResult


class ActionExtractorSmartScript(SmartScript):
    uri = "depot://my_pack/action_extractor"
    tier = "s2_fast"

    def run(self, payload: dict, ctx: SmartScriptContext | None = None) -> SmartScriptResult:
        text = payload.get("text", "").strip()
        # System 0 invariant: fail fast on empty input without touching any LLM.
        if not text:
            return SmartScriptResult(ok=False, payload={"actions": []}, tier_used="s0_local")

        # System 1 gate: check whether the input actually contains action items.
        if ctx is not None:
            gate = ctx.call("depot://core/intent_router", {"text": text}, tier="s1_gate")
            if not gate.ok:
                return SmartScriptResult(ok=True, payload={"actions": []}, tier_used="s1_gate")

        # System 2 synthesis: extract structured actions using the configured tier.
        return SmartScriptResult(
            ok=True,
            payload={"actions": [line.strip() for line in text.splitlines() if line.strip()]},
            tier_used=self.tier,
        )
```

---

## 2. Composing SmartScripts with `depot://` URIs

SmartScripts call one another through `ctx.call("depot://<namespace>/<name>", payload)` so System 0, System 1, and System 2 steps remain cleanly decoupled and testable.

Built-in library SmartScripts you can compose right away:

- `IntentRouterSmartScript` — fast System 1 (`s1_gate`) intent classification and escalation gating.
- `IdeaDistillerSmartScript` — structured System 2 (`s2_fast` / `s2_deep`) distillation preserving provenance.
- `TasteProfilerSmartScript` — tracks style, cadence, and preference signals without flattening them.
- `VoiceIOSmartScript` — handles turn formatting and voice-friendly output constraints.
- `BargeInTurnSmartScript` — low-latency System 1 (`s1_gate`) turn-taking and interruption detection.

---

## 3. Packaging & Registering via `entry_points`

Expose your SmartScript pack in `pyproject.toml` using the `smartscript_depot.packs` entry-point group:

```toml
[project]
name = "smartscript-my-pack"
version = "0.1.0"
dependencies = ["smartscript-depot"]

[project.entry-points."smartscript_depot.packs"]
my_pack = "my_pack.smartscripts:register"
```

```python
# my_pack/smartscripts.py
from .action_extractor import ActionExtractorSmartScript


def register(registry) -> None:
    registry.register(ActionExtractorSmartScript())
```

After `pip install -e .`, run `smartscript-depot doctor` to verify that your pack's `depot://` URIs are discovered cleanly.

---

## 4. Configuring Providers, Abilities, Context, and Per-App Overrides (v0.2.0)

SmartScript Depot v0.2.0 keeps configuration DRY in `~/.smartscript-depot/config.toml` using open, declarative tables: `[providers.http.*]`, `[providers.process.*]`, `[abilities.*]`, `[context]`, and open `[apps.<name>]`.

```toml
# HTTP API providers (hosted gates, OpenRouter :floor, multimodal models)
[providers.http.jev]
base_url = "https://api.example.invalid/jev"
model = "jev-1.16.0"
timeout_ms = 180

[providers.http.openrouter]
base_url = "https://openrouter.ai/api/v1"
strategy = "floor"

# Local subprocess providers (speech, wake word, deterministic tools)
[providers.process.whisper]
command = ["whisper", "--model", "base"]

[providers.process.piper]
command = ["piper"]

[providers.process.wake]
command = ["openwakeword"]

# Semantic ability bindings
[abilities.s0_exact]
kind = "deterministic"

[abilities.s1_gate]
provider = "http.jev"
timeout_ms = 180

[abilities.s1_vision_still]
provider = "http.jev"
modality = "image"

[abilities.s2_fast]
provider = "http.openrouter"

[abilities.s2_video]
provider = "http.openrouter"
modality = "video"

[abilities.s2_curious]
provider = "http.openrouter"
max_context = 1000000

[abilities.local_stt]
provider = "process.whisper"

[abilities.local_tts]
provider = "process.piper"

[abilities.local_wake]
provider = "process.wake"

# Shared context policy (used by depot://context/descend)
[context]
max_depth = 8
preserve_provenance = true

# Open per-app overrides — add any [apps.<name>] section without code changes
[apps.obsidian]
default_ability = "s2_fast"
gate_ability = "s1_gate"

[apps.voice_shell]
default_ability = "s2_fast"
gate_ability = "s1_gate"
timeout_ms = 180
```

### Modality-True Multimodal

Always match the ability to the input modality. **Never force `jev-1.16.0` to be a video model** — route still vision to `s1_vision_still` and video to `s2_video`.

---

## 5. v0.2.2 Fractal Algebra, `v2.1` Packs & Meta SmartScripts

SmartScript Depot v0.2.2 expands **Fractal Algebra** — composable combinators over `SmartScript`s so small, single-purpose scripts combine algebraically into deeper workflows without losing ARMOR provenance, `MaturityMeta` lifecycle metadata, or Self-Applying Constitutions:

- **Sequence & branching combinators (`Pipe >>`, `Race`, `Speculate`)** compose SmartScripts while propagating structured envelopes, tier receipts, and failure semantics.
- **Parallel, barrier & fallback combinators (`FanOut |`, `Recurse`, `Fence`, `Store`)** fan out independent steps, enforce airlock/injection barriers, memoize receipts, or degrade gracefully across semantic `[abilities.*]` without duplicating orchestration glue.
- **`.to_comb()` lowering:** Author library SmartScripts as clean Python classes and lower them into algebraic combinators via `.to_comb()` so they participate directly in DAG compilation, explanation, visualization, and replay receipts.
- **`MaturityMeta` & `smartscript.v2.1` packs:** Declarative `smartscript.v2.1` manifests carry both:
  - `expr` — the canonical algebraic combinator expression tree (`Pipe`, `FanOut`, `Recurse`, `Fence`, `Store`, `Race`, `Speculate`), and
  - `maturity` — a `MaturityMeta` block tracking creation timestamp, expiry window, and lifecycle metadata for safe pack evolution.
- **`depot://meta/do`** — the meta-execution SmartScript that accepts a structured plan or natural-language goal, selects and composes the right registered `depot://` SmartScripts, and preserves full execution receipts.
- **`depot://context/descend`** — recursively descends through layered context under the `[context]` policy, pulling only the relevant structured artifacts into System 1/System 2 without flattening provenance or blowing the context budget.

### Wiring Permissioned Local Context (Obsidian `IdeaDistiller` Pattern)

Use `depot://context/descend` alongside `IdeaDistillerSmartScript` to keep personal knowledge graphs local, scoped, and lossless:

1. **Preserve verbatim source text:** `IdeaDistillerSmartScript.distill()` archives the raw note in `verbatim_archive` while extracting atomic `ConceptNode`s, `#tags`, entities, and `[[wikilinks]]`.
2. **Scope before exposure:** Declare scopes in note frontmatter inside your Obsidian vault (`obsidian_store`). `depot://context/descend` filters by authorized scope *before* building summaries or exposing slices to downstream System 1/System 2 steps.
3. **Compose cleanly:** Wire `depot://context/descend` into your custom SmartScript or `depot://meta/do` workflow so mixed-permission folders rebuild safe local bucket views without leaking restricted notes.

---

## 6. Visualizing, Distilling & Exposing Packs over MCP

Turn authored or mined SmartScripts into inspectable artifacts and universal agent tools:

- **Visualize (`smartscript-depot viz`):** Render any `depot://` pack or `smartscript.v2.1` manifest (plus optional execution receipts showing latency and cost overlays) into Mermaid, ASCII, HTML, or JSON graphs. Labels are HTML-escaped and sanitized offline.
- **Distill (`smartscript-depot distill`):** Compile repeated successful `TraceEventV1` motifs into declarative `smartscript.v2.1` manifests complete with lifted typed parameters, `expr` trees, and `MaturityMeta`. Every candidate motif passes fail-closed `check_airlock()`, prompt-injection, shell-injection, and secret-leakage gates before emission.
- **Expose over MCP (`smartscript-depot mcp`):** Launch the zero-dependency universal stdio MCP server to expose all 8 `depot_*` tools and `depot://` resources to Antigravity, Codex CLI, Claude Code, and Cursor. See the full setup and tool reference in [MCP_SERVER.md](MCP_SERVER.md).

---

## 7. Calling from TypeScript, Obsidian, or Rust (`serve-rpc`)

Run the JSON-RPC server:

```bash
smartscript-depot serve-rpc
```

Send newline-delimited JSON-RPC requests on stdin and read responses from stdout:

```json
{"jsonrpc": "2.0", "id": 1, "method": "run", "params": {"uri": "depot://core/intent_router", "payload": {"text": "summarize my notes"}, "app": "obsidian"}}
```

Because `serve-rpc` reads the same `~/.smartscript-depot/config.toml`, TypeScript/Obsidian plugins and Rust binaries automatically inherit your DRY tier routing, ARMOR envelopes, and Self-Applying Constitutions.

---

## License

SmartScript Depot is released under the **MIT + NO CLAUDE License (MITNC-1.0)** (SPDX: `LicenseRef-MITNC-1.0`). See [LICENSE](../LICENSE) for full terms.
