# SmartScript Depot

**A DRY, composable cognition engine where formal invariants, calibrated System-1 gating, and uncapped System-2 exploration work together.**

> *"Regex is dead, long live Regex."*
> *"From each model according to its ability, to each task according to its need."*

[![CI](https://github.com/OWNER/smartscript-depot/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/smartscript-depot/actions/workflows/ci.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-blue.svg)](LICENSE)

SmartScript Depot separates **deterministic truth** (System 0), **fast calibrated judgment** (System 1), and **deep curious reasoning** (System 2) behind a single `~/.smartscript-depot/config.toml` configuration and composable `depot://` SmartScripts.

---

## Core Mantra

```text
Friction is a gift.
Hone autonomic reflex.
Improve through the work.

Channel the water.
Up hill is the only way.
Physics, not wishes.

Signal-to-noisemaxx.
Snoop does not roll his own joints.
There's a guy for that.

Go deep, go wide. Do.
Reduce, Reuse, Recycle.
Take the wheel and drive.
```

![Now it's time to rebuild](docs/assets/now_its_time_to_rebuild_meme.jpg)

---

## Architecture at a Glance

| Layer | Role | Characteristic | Examples |
| :--- | :--- | :--- | :--- |
| **System 0 (`s0_local`)** | Exact formal invariants, Blood/AST/regex guards | Microseconds, 100% deterministic, zero API cost | Schema checks, path airlocks, command allowlists, grammar validation |
| **System 1 (`s1_gate`)** | Calibrated fast decision gating | `<180ms` hosted `jev-1.16.0` API | Intent routing, barge-in detection, safety/relevance scoring, escalation gates |
| **System 2 (`s2_fast`, `s2_deep`)** | Uncapped 1M-context reasoning & curious exploration | OpenRouter `:floor` routing with ability tiers | Idea distillation, multi-document synthesis, taste profiling, code/prose drafting |

Read [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) for the full rationale behind System 0/1/2, ARMOR anti-flattening, and Self-Applying Constitutions.

---

## Quickstart

### 1. Install

```bash
pip install smartscript-depot
# Or from a local clone for development:
pip install -e ".[dev]"
```

### 2. Initialize & Verify

```bash
smartscript-depot init
smartscript-depot doctor
```

`init` creates your single DRY source of truth at `~/.smartscript-depot/config.toml`, mapping semantic ability tiers (`s0_local`, `s1_gate`, `s2_fast`, `s2_deep`) to providers and wiring per-app overrides under `[apps.<name>]`.

```toml
# ~/.smartscript-depot/config.toml
[tiers.s0_local]
kind = "deterministic"

[tiers.s1_gate]
kind = "jev"
timeout_ms = 180

[tiers.s2_fast]
kind = "openrouter"
strategy = "floor"

[tiers.s2_deep]
kind = "openrouter"
strategy = "floor"
max_context = 1000000

[apps.notes]
default_tier = "s2_fast"
gate_tier = "s1_gate"
```

### 3. Import Library SmartScripts

```python
from smartscript_depot.library import (
    BargeInTurnSmartScript,
    IdeaDistillerSmartScript,
    IntentRouterSmartScript,
    TasteProfilerSmartScript,
    VoiceIOSmartScript,
)

router = IntentRouterSmartScript()
decision = router.run({"text": "distill my last voice memo into three action items"})

distiller = IdeaDistillerSmartScript()
summary = distiller.run({"text": decision.payload["text"], "tier": "s2_fast"})

profiler = TasteProfilerSmartScript()
voice = VoiceIOSmartScript()
barge_in = BargeInTurnSmartScript()
```

### 4. Composable `depot://` URIs & `entry_points`

SmartScripts can invoke other SmartScripts declaratively via `depot://` URIs and discover third-party packs through standard Python `entry_points`:

```toml
# pyproject.toml (in your custom pack)
[project.entry-points."smartscript_depot.packs"]
my_pack = "my_pack.smartscripts:register"
```

See [docs/EXTENDING.md](docs/EXTENDING.md) for a complete walkthrough of custom SmartScripts, ARMOR anti-flattening guards, and Self-Applying Constitutions.

### 5. Call from TypeScript, Obsidian, or Rust

Start the JSON-RPC server over stdio or local socket:

```bash
smartscript-depot serve-rpc
```

Any client (TypeScript, Obsidian plugins, Rust CLIs, desktop apps) can invoke `depot://` SmartScripts by sending newline-delimited JSON-RPC requests without duplicating routing logic or API configuration.

---

## Documentation

- [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) — System 0/1/2, *"Regex is dead, long live Regex"*, ARMOR anti-flattening, and Self-Applying Constitutions.
- [docs/EXTENDING.md](docs/EXTENDING.md) — Writing custom SmartScripts, registering `entry_points` packs, and integrating via `serve-rpc`.

---

## License

This project is licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (SPDX: `LicenseRef-MITNC-1.0`).
See [LICENSE](LICENSE) for full terms.
