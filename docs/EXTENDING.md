# Extending SmartScript Depot

This guide shows how to author custom SmartScripts, compose them with `depot://` URIs, distribute them via Python `entry_points`, and call them from non-Python hosts via `serve-rpc`.

---

## 1. Writing a Custom SmartScript

Refer only to **semantic ability tiers** (`s0_local`, `s1_gate`, `s2_fast`, `s2_deep`) inside your SmartScript—never hardcode provider-specific model slugs. That way every user's `~/.smartscript-depot/config.toml` decides how each tier is fulfilled.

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

## 4. Configuring Per-App Overrides

Users can override tiers or routing policies for any host application in `~/.smartscript-depot/config.toml`:

```toml
[apps.obsidian]
default_tier = "s2_fast"
gate_tier = "s1_gate"

[apps.voice_shell]
default_tier = "s2_fast"
gate_tier = "s1_gate"
timeout_ms = 180
```

---

## 5. Calling from TypeScript, Obsidian, or Rust (`serve-rpc`)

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
