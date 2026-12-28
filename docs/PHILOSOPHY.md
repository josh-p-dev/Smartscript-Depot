# Philosophy

SmartScript Depot is built around three principles: keeping deterministic truth deterministic, making fast judgment calibrated and cheap, and reserving deep context for genuine exploration.

---

## 1. "Regex is dead, long live Regex"

Modern AI workflows swing between two failure modes:

- **Brittle all-regex pipelines** that break the moment language gets messy, nuanced, or ambiguous.
- **Over-engineered all-LLM pipelines** that burn seconds and tokens asking a frontier model to check a JSON schema, match a URI prefix, or decide whether to bail out on an empty string.

SmartScript Depot resolves this with a strict three-layer cognitive architecture:

### System 0 (`s0_local`) — Exact Formal Invariants
Regex, grammars, Blood checks, AST/type validators, and pure functions run locally in microseconds. They never hallucinate, never drift, and never cost a token. If a rule *can* be expressed as a formal invariant, it belongs in System 0.

### System 1 (`s1_gate`) — Calibrated Fast Decision Gating
When input is fuzzy—routing user intent, detecting a barge-in turn during voice I/O, or deciding whether a task needs deep synthesis—SmartScript Depot delegates to the calibrated `<180ms` hosted `jev-1.16.0` decision gate. System 1 returns structured, calibrated scores and decisions fast enough for interactive loops, keeping System 2 out of the hot path whenever a cheap gate suffices.

### System 2 (`s2_fast`, `s2_deep`) — Uncapped 1M-Context Exploration
For tasks that genuinely require synthesis, taste, architecture, or creative distillation, SmartScript Depot escalates to System 2 via OpenRouter `:floor` routing. Deep tiers preserve full 1M-context windows for curious, unhurried exploration rather than prematurely truncating context into lossy summaries.

---

## 2. "From each model according to its ability, to each task according to its need"

Hardcoding model identifiers inside application code couples every script to yesterday's pricing and provider landscape. Instead, SmartScript Depot centralizes routing in a single DRY source of truth:

```text
~/.smartscript-depot/config.toml
```

Every application reads its overrides from `[apps.<name>]` in that single file while referring only to **semantic ability tiers** (`s0_local`, `s1_gate`, `s2_fast`, `s2_deep`). Changing a provider, adjusting a latency budget, or upgrading a tier updates every app simultaneously—zero duplicated `.env` files, zero drift across repos.

---

## 3. Composable SmartScripts-within-SmartScripts

Complex workflows shouldn't become monolithic prompt blobs. SmartScripts compose cleanly using `depot://` URIs:

- Each SmartScript declares typed inputs, typed outputs, and its required ability tier.
- One SmartScript can invoke another via `depot://<pack>/<name>` without knowing whether the callee is implemented in System 0, System 1, or System 2.
- External packages register new namespaces through standard Python `entry_points`, turning any domain library into a reusable depot pack.

---

## 4. ARMOR Anti-Flattening

Naive chaining flattens rich structure into plain text summaries at every hop—losing constraints, provenance, uncertainty, and user taste.

**ARMOR** prevents cognitive flattening by preserving structured envelopes across SmartScript boundaries:

- **Provenance & tier receipts** stay attached so downstream scripts know *what* produced a value (System 0 invariant vs. System 1 gate vs. System 2 synthesis).
- **Structured uncertainty** passes through untouched instead of being silently rounded into confident prose.
- **Constraints survive composition** so a user's formatting, safety, or style rules remain enforced at the deepest hop.

---

## 5. Self-Applying Constitutions

Documentation that only exists in a README gets ignored. In SmartScript Depot, behavioral rules, airlocks, and domain constraints are packaged as **Self-Applying Constitutions** attached directly to SmartScripts and packs.

When a SmartScript runs, its constitution is automatically evaluated by System 0 (hard invariants) and System 1 (soft judgment gates) before and after execution. Policy enforcement moves from "please remember to read the docs" to a verifiable runtime contract.

---

## License

SmartScript Depot is released under the **MIT + NO CLAUDE License (MITNC-1.0)** (SPDX: `LicenseRef-MITNC-1.0`). See [LICENSE](../LICENSE) for details.
