# Extending SmartScript Depot

This guide shows how to author custom SmartScripts, compose them with Fractal Algebra (`Comb`) and `depot://` URIs, distribute them via Python `entry_points`, and call them from non-Python hosts via MCP or `serve-rpc`.

---

## 1. Writing a Custom SmartScript

> *"From each model according to its ability, to each task according to its need."*

Refer only to **semantic `[abilities.*]` names** inside your SmartScript—never hardcode provider-specific model slugs. That way every user's `~/.smartscript-depot/config.toml` decides how each ability is fulfilled.

Subclass `SmartScript` and implement the 3-gear pipeline:

- `s0_extract(self, context)` — deterministic extraction / preprocessing.
- `s1_gate(self, context, s0_out)` — fast alignment / triage gate.
- `s2_reason(self, context, s0_out, s1_out, router=None)` — deeper reasoning or deterministic fallback.

Execute with `.execute(context=..., router=...)` (or its alias `.run(context=..., router=...)`). Both return a signed `SmartScriptRunReceipt` carrying `status`, `verdict`, `outputs`, `step_receipts`, and `verify_signature()`.

<!-- doctest:exec -->
```python
from smartscript_depot import AlignmentVerdict, SmartScript


class ActionExtractorSmartScript(SmartScript):
    name = "action_extractor"
    version = "0.1.0"
    ability = "s2_fast"

    def s0_extract(self, context: dict) -> dict:
        text = str(context.get("text", "")).strip()
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return {"ok": bool(lines), "lines": lines, "provenance": "s0_deterministic"}

    def s1_gate(self, context: dict, s0_out: dict) -> dict:
        if not s0_out.get("ok"):
            return {
                "ok": True,
                "verdict": AlignmentVerdict.ALIGNED.value,
                "escalate": False,
                "provenance": "s0_deterministic",
            }
        has_actions = any(
            line.lower().startswith(("todo:", "action:", "- [ ]"))
            for line in s0_out["lines"]
        )
        return {
            "ok": True,
            "verdict": AlignmentVerdict.ALIGNED.value,
            "escalate": has_actions,
            "provenance": "s1_gate",
        }

    def s2_reason(
        self,
        context: dict,
        s0_out: dict,
        s1_out: dict,
        router=None,
    ) -> dict:
        if not s1_out.get("escalate"):
            return {"ok": True, "actions": [], "provenance": "s0_deterministic"}
        if router is not None:
            return super().s2_reason(context, s0_out, s1_out, router=router)
        actions = [
            line for line in s0_out["lines"]
            if line.lower().startswith(("todo:", "action:", "- [ ]"))
        ]
        return {"ok": True, "actions": actions, "provenance": "s2_deterministic_fallback"}


script = ActionExtractorSmartScript()
receipt = script.execute(
    context={"text": "Note: review notes\nTODO: ship v0.3.0 docs\n- [ ] run pytest"}
)
assert receipt.status == "ok"
assert receipt.verdict.verdict == "ALIGNED"
assert receipt.verify_signature() is True
assert len(receipt.outputs["s2"]["actions"]) == 2

alias_receipt = script.run(context={"text": ""})
assert alias_receipt.outputs["s2"]["actions"] == []
```

---

## 2. Composing with Fractal Algebra (`Comb`) & `Depot`

SmartScripts compose algebraically using `Comb` primitives from `smartscript_depot`:

- `a >> b` (`Pipe`) — sequential composition.
- `a | b` (`FanOut`) — **parallel product** returning a tuple `(a_out, b_out)`, *never* fallback.
- `a.or_else(b)` (`Fallback`) — run `b` only if `a` fails.
- `Fence("airlock")` — fail-closed boundary against unsafe payloads before downstream work.
- `Invoke("local", fn=...)` — deterministic local callable primitive.
- `Store("put", key=...)` — stores structured values/receipts inside `ExecContext`.
- `Race(...)` and `Speculate(...)` — frontier combinators for racing or speculative execution.
- `compile_expr(expr)` — compiles declarative `smartscript.v2.1` expression dicts into runnable `Comb` pipelines.

<!-- doctest:exec -->
```python
from smartscript_depot import (
    Comb,
    ExecContext,
    Fence,
    Invoke,
    Race,
    Speculate,
    Store,
    compile_expr,
)

normalize = Invoke("local", fn=lambda text: text.strip().lower())
count_words = Invoke("local", fn=lambda text: len(text.split()))
has_todo = Invoke("local", fn=lambda text: "todo" in text)

# `>>` is Pipe, `|` is FanOut (parallel product, NOT fallback), `.or_else()` is Fallback.
pipeline = (
    Fence("airlock", label="user_input")
    >> normalize
    >> (count_words | has_todo)
    >> Store("put", key="analysis:last")
)
assert isinstance(pipeline, Comb)

ctx = ExecContext()
res = pipeline("  TODO: verify fractal algebra  ", ctx)
assert res.ok is True
assert res.value == (4, True)

# Fallback via `.or_else()`
always_fail = Invoke("local", fn=lambda _x: (_ for _ in ()).throw(RuntimeError("boom")))
safe_fallback = always_fail.or_else(Invoke("local", fn=lambda x: f"recovered:{x}"))
assert safe_fallback("item").value == "recovered:item"

# Frontier combinators & declarative expr compilation
assert Race is not None and Speculate is not None
compiled = compile_expr({"op": "encode", "codec": "query_norm"})
assert compiled("  Hello   WORLD  ").value == "hello world"
```

### Progressive-Disclosure `Depot` Facade

Use `Depot` as a context manager to verify, optimize, and execute packs or `Comb` pipelines with an optional Merkle ledger (`ledger=":memory:"` for zero-temp-file runs):

<!-- doctest:exec -->
```python
from smartscript_depot import Depot, Invoke

with Depot(ledger=":memory:") as depot:
    upper = Invoke("local", fn=lambda ctx: str(ctx.get("text", "")).upper())
    receipt = depot.run(upper, context={"text": "smartscript"})
    assert receipt.status == "ok"
    assert receipt.verify_signature() is True

    # Static verification and e-graph optimization on declarative exprs
    v_report = depot.verify({"op": "encode", "codec": "query_norm"})
    assert v_report.ok is True

    opt_res = depot.optimize({"expr": {"op": "pipe", "steps": [{"op": "encode", "codec": "query_norm"}]}})
    assert opt_res is not None
```

### Built-in Library SmartScripts

Built-in library SmartScripts can be called directly or lowered via `.to_comb()` so they participate in algebraic pipelines:

- `IntentRouterSmartScript` — fast S0/S1/S2 intent classification and escalation gating.
- `IdeaDistillerSmartScript` — lossless verbatim archive paired with concept nodes, `#tags`, entities, and `[[wikilinks]]`.
- `TasteProfilerSmartScript` — tracks style, cadence, and preference signals without flattening them.
- `VoiceIOSmartScript` — handles turn formatting and voice-friendly output constraints.
- `BargeInTurnSmartScript` — low-latency System 1 (`s1_gate`) turn-taking and interruption detection.

<!-- doctest:exec -->
```python
from smartscript_depot.library.idea_distiller import IdeaDistillerSmartScript
from smartscript_depot.library.intent_router import (
    IntentRouteRequest,
    IntentRouterSmartScript,
    SkillDefinition,
)

router_script = IntentRouterSmartScript()
route_result = router_script.route(
    IntentRouteRequest(
        text="summarize my obsidian notes",
        skills=(
            SkillDefinition(
                name="notes_summary",
                description="Summarize vault notes",
                keywords=("summarize", "notes", "obsidian"),
            ),
            SkillDefinition(
                name="calendar_check",
                description="Inspect upcoming events",
                keywords=("calendar", "meeting", "schedule"),
            ),
        ),
    )
)
assert route_result.selected_skill == "notes_summary"
assert router_script.to_comb() is not None

distiller = IdeaDistillerSmartScript()
graph = distiller.distill("Build #algebra workflows linking [[SmartScript]] nodes.")
assert "algebra" in graph.tags
assert "SmartScript" in graph.wikilinks
assert distiller.to_comb() is not None
```

---

## 3. Packaging & Registering via `entry_points`

Expose your SmartScript pack in `pyproject.toml` using the `smartscript_depot.packs` entry-point group. `PackRegistry.discover_entry_points()` loads each entry point, calls it with **zero arguments** if callable, and registers any returned directory path (or namespace-to-directory dict) containing `*.smartscript.json` manifests:

- Return a `Path` (or `str`) directory → registered under the entry-point name (e.g. `my_pack`).
- Return a `dict[str, Path]` → each key is registered as a namespace pointing to its pack directory.

```toml
[project]
name = "smartscript-my-pack"
version = "0.1.0"
dependencies = ["smartscript-depot"]

[project.entry-points."smartscript_depot.packs"]
my_pack = "my_pack.smartscripts:get_pack_dir"
```

```python
# my_pack/smartscripts.py
from pathlib import Path


def get_pack_dir() -> Path:
    """Return a directory containing *.smartscript.json manifests."""
    return Path(__file__).resolve().parent / "packs"
```

Alternatively, return multiple namespaces from a single entry point:

```python
# my_pack/smartscripts.py
from pathlib import Path


def get_pack_roots() -> dict[str, Path]:
    base = Path(__file__).resolve().parent / "packs"
    return {
        "my_pack": base / "core",
        "my_pack_extra": base / "extra",
    }
```

After `pip install -e .`, verify discovery with `PackRegistry().list_packs()` (or run `smartscript-depot doctor`):

```python
from smartscript_depot import PackRegistry

registry = PackRegistry()
packs = registry.list_packs()
print([entry["uri"] for entry in packs if entry["namespace"] == "my_pack"])
```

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

## 5. Fractal Algebra, `v2.1` Packs & Meta SmartScripts

SmartScript Depot expands **Fractal Algebra** — composable combinators over `SmartScript`s so small, single-purpose scripts combine algebraically into deeper workflows without losing ARMOR provenance, `MaturityMeta` lifecycle metadata, or Self-Applying Constitutions:

- **Sequence & branching combinators (`Pipe >>`, `Race`, `Speculate`)** compose SmartScripts while propagating structured envelopes, tier receipts, and failure semantics.
- **Parallel, barrier & fallback combinators (`FanOut |`, `.or_else()`, `Recurse`, `Fence`, `Store`)** fan out independent steps, enforce airlock/injection barriers, memoize receipts, or degrade gracefully across semantic `[abilities.*]` without duplicating orchestration glue.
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
- **Expose over MCP (`smartscript-depot mcp`):** Launch the zero-dependency universal stdio MCP server to expose all **13** `depot_*` tools and `depot://` resources to Antigravity, Codex CLI, Claude Code, and Cursor. See the full setup and tool reference in [MCP_SERVER.md](MCP_SERVER.md) and the system overview in [ARCHITECTURE_V030.md](ARCHITECTURE_V030.md).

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
