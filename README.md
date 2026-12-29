# SmartScript Depot

**A DRY, composable cognition engine where formal invariants, calibrated System-1 gating, and uncapped System-2 exploration work together.**

> *"Regex is dead, long live Regex."*
> *"From each model according to its ability, to each task according to its need."*

[![CI](https://github.com/josh-p-dev/Smartscript-Depot/actions/workflows/ci.yml/badge.svg)](https://github.com/josh-p-dev/Smartscript-Depot/actions/workflows/ci.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-blue.svg)](LICENSE)

SmartScript Depot separates **deterministic truth** (System 0), **fast calibrated judgment** (System 1), and **deep curious reasoning** (System 2) behind a single `~/.smartscript-depot/config.toml` configuration and composable `depot://` SmartScripts. Pure Python 3.11+ standard library runtime — zero required third-party dependencies.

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

Read [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) for the full rationale behind System 0/1/2, ARMOR anti-flattening, and Self-Applying Constitutions, and [docs/ARCHITECTURE_V030.md](docs/ARCHITECTURE_V030.md) for the `v0.3.0` cognitive algebra architecture.

---

## Verified Benchmark Scorecards

### Core Runtime Receipts (`v0.2.1`)

All core runtime paths are pure Python with zero required runtime dependencies:

| Metric | Measured Result | Reference / SLA |
| :--- | :--- | :--- |
| **S0 p95 latency** | `0.108ms` | vs `5ms` SLA |
| **`Comb` algebra dispatch** | `0.015ms` | In-process composition overhead |
| **`Race` / `Speculate` speedup** | `4.52x` | Parallel speculative execution |
| **`Distill` Trace-to-IR throughput** | `61,331 events/s` | Motif mining & compilation |
| **DAG Visualization (`viz`)** | `0.61ms` | ASCII / Mermaid / HTML rendering |
| **Airlock scrubbing throughput** | `133,326 payloads/s` | Fail-closed egress redaction |

### Frontier Capabilities (`v0.3.0`)

| Subsystem | Benchmark Script | Measured Result |
| :--- | :--- | :--- |
| **E-Graph Equality Saturation Optimizer** | `benchmarks/bench_egraph_optimizer.py` | `10.6x` S0 fusion speedup / `2.05x` Split-Hoist security rewrite speedup |
| **Static Verifier (CaMeL/Fides IFC + Effect Rows + Bounds)** | `benchmarks/bench_static_verifier.py` | `0.68ms` p50 static proof verification |
| **Content-Addressed Merkle Ledger & Time-Travel Replay** | `benchmarks/bench_merkle_ledger.py` | `21.4µs` O(log N) lookup / `3.0x` prefix-reusing time-travel replay speedup |
| **Blood Native Persistent S0 Worker** | `benchmarks/bench_blood_native.py` | `3,194x` persistent NDJSON IPC speedup over cold spawn |
| **Async Streaming & Adaptive Backpressure Runtime** | `benchmarks/bench_async_streaming.py` | `458µs` first-event latency / `11.06x` cooperative `AsyncRace` cancellation speedup |
| **MAP-Elites Evolutionary Compiler** | `benchmarks/bench_evolutionary_compiler.py` | `93x` latency frontier / `154x` cost frontier across QD archive |
| **Causal Debugger (`ddmin` + Shapley + SCM)** | `benchmarks/bench_causal_debugger.py` | `96.9%` `ddmin` DAG failure-slice reduction |
| **Obsidian Vault Knowledge Graph** | `benchmarks/bench_live_crucible.py` / `vault` index | `16.5x` incremental re-index speedup / `26ms` Personalized PageRank knowledge cone |
| **Cognitive Algebra Studio** | `benchmarks/bench_studio_server.py` | `4.42ms` SSE first-byte loopback latency |

---

## Quickstart

### 1-Line Python Quickstart

<!-- doctest:exec -->
```python
from smartscript_depot import do

result = do("distill my last voice memo into three action items", read_only_leaf=True)
assert isinstance(result, dict)
```

### Progressive-Disclosure `Depot` Facade

<!-- doctest:exec -->
```python
from smartscript_depot import Depot, Fence, compile_expr

expr = {"op": "fence", "name": "airlock"}
comb = compile_expr(expr)

with Depot(ledger=":memory:") as depot:
    report = depot.verify(expr)
    opt = depot.optimize(expr, profile="balanced")
    receipt = depot.run(Fence("airlock"), {"text": "hello world"})
    assert report.ok
    assert opt.selected_expr is not None
    assert receipt.status == "ok"
```

### Algebraic `Comb` Composition & Library SmartScripts

<!-- doctest:exec -->
```python
from smartscript_depot import AlgebraicResult, Comb, Fence
from smartscript_depot.library import IntentRouteRequest, IntentRouterSmartScript, SkillDefinition

# Compose pipelines with >> (Pipe), | (FanOut), .or_else() (Fallback), and Fence("airlock")
normalize = Comb(
    lambda x, _ctx: AlgebraicResult(value={**x, "text": x["text"].strip().lower()}),
    op="normalize",
)
airlock = Fence("airlock")
pipeline = normalize >> airlock

safe_flow = (pipeline | normalize).or_else(normalize)
out = safe_flow({"text": "  Distill Ideas  "})
assert out.ok

# Use built-in Library SmartScripts directly offline
router = IntentRouterSmartScript()
decision = router.route(
    IntentRouteRequest(
        text="distill my last voice memo into three action items",
        skills=(
            SkillDefinition(name="distill", description="Distill notes and memos", keywords=("distill", "memo")),
            SkillDefinition(name="search", description="Search vault notes", keywords=("search", "find")),
        ),
    )
)
assert decision.selected_skill == "distill"
```

### 3-Line Universal MCP Quickstart

Connect Antigravity, Codex CLI, Claude Code, or Cursor to SmartScript Depot over zero-dependency stdio MCP — see [docs/MCP_SERVER.md](docs/MCP_SERVER.md) for all 4 client snippets and the full `depot_*` tool reference:

```json
{
  "mcpServers": {
    "smartscript-depot": { "command": "smartscript-depot", "args": ["mcp"] }
  }
}
```

### 1. Install

```bash
pip install smartscript-depot
# Or from a local clone for development:
pip install -e ".[dev]"
```

### 2. Initialize & Configure

```bash
smartscript-depot init
smartscript-depot doctor
```

`init` creates your single DRY source of truth at `~/.smartscript-depot/config.toml`, separating provider bindings (`[providers.http.*]`, `[providers.process.*]`) from semantic abilities (`[abilities.*]`), permissioned context descent (`[context]`), and per-app overrides (`[apps.<name>]`):

```toml
# ~/.smartscript-depot/config.toml
[providers.http.openrouter]
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
timeout_s = 60

[providers.http.jev]
base_url = "https://api.jev.example/v1"
api_key_env = "JEV_API_KEY"
timeout_s = 0.18

[providers.process.blood_s0]
command = ["blood", "worker", "--stdio"]
protocol = "ndjson"

[abilities.s0_local]
provider = "process.blood_s0"
mode = "deterministic"

[abilities.s1_gate]
provider = "http.jev"
model = "jev-1.16.0"

[abilities.s2_fast]
provider = "http.openrouter"
model = "openrouter/auto:floor"

[abilities.s2_deep]
provider = "http.openrouter"
model = "openrouter/auto:floor"
max_context = 1000000

[context]
default_processing = "local_only"
max_depth = 3

[apps.notes]
default_ability = "s2_fast"
gate_ability = "s1_gate"
```

### 3. Composable `depot://` URIs & `entry_points`

SmartScripts can invoke other SmartScripts declaratively via `depot://` URIs and discover third-party packs through standard Python `entry_points`:

```toml
# pyproject.toml (in your custom pack)
[project.entry-points."smartscript_depot.packs"]
my_pack = "my_pack.smartscripts:register"
```

See [docs/EXTENDING.md](docs/EXTENDING.md) for a complete walkthrough of custom SmartScripts, ARMOR anti-flattening guards, and Self-Applying Constitutions.

### 4. CLI Workflows

All 19 `v0.3.0` CLI verbs work seamlessly from one entry point:

```bash
# Setup & diagnostics
smartscript-depot init                       # Create ~/.smartscript-depot/config.toml
smartscript-depot doctor                     # Verify environment, registry, and hygiene

# Execute & route
smartscript-depot do "distill my last memo"  # Route an intent through depot://meta/do
smartscript-depot run depot://meta/do        # Execute a pack URI or manifest directly
smartscript-depot list                       # List registered depot:// SmartScript packs
smartscript-depot inspect depot://meta/do    # Inspect resolved manifest JSON and metadata
smartscript-depot explain depot://meta/do    # Explain composition tree and effect row

# Verify, optimize, distill & evolve
smartscript-depot verify depot://meta/do     # Run static IFC, effect-row & bounds verification
smartscript-depot optimize depot://meta/do   # Run E-graph equality saturation optimizer
smartscript-depot distill traces.jsonl       # Mine repeated motifs into IR manifests
smartscript-depot evolve depot://meta/do     # Run MAP-Elites evolutionary compiler

# Replay, debug & knowledge graph
smartscript-depot replay <run_id>            # Prefix-reusing time-travel replay from Merkle ledger
smartscript-depot blame <run_id>             # Causal ddmin + Shapley failure-slice diagnosis
smartscript-depot graph query "concept"      # Query Obsidian vault knowledge graph (PPR cone)
smartscript-depot crucible                   # Run live crucible evaluation suite

# Visualize, studio & interoperability
smartscript-depot viz depot://meta/do        # Render DAG (ASCII, Mermaid, or HTML)
smartscript-depot studio                     # Launch Cognitive Algebra Studio (SSE loopback)
smartscript-depot mcp                        # Zero-dependency stdio MCP server
smartscript-depot serve-rpc                  # Newline-delimited JSON-RPC 2.0 over stdio
```

Any client (TypeScript, Obsidian plugins, Rust CLIs, desktop apps, or MCP hosts) can invoke `depot://` SmartScripts over stdio without duplicating routing logic or API configuration.

---

## Documentation

- [docs/MCP_SERVER.md](docs/MCP_SERVER.md) — Universal stdio MCP server setup for Antigravity, Codex CLI, Claude Code, and Cursor, plus all **13** `depot_*` MCP tools.
- [docs/ARCHITECTURE_V030.md](docs/ARCHITECTURE_V030.md) — Deep dive into the `v0.3.0` cognitive algebra, E-graph optimizer, static verifier, Merkle ledger, async runtime, and Studio.
- [docs/EXTENDING.md](docs/EXTENDING.md) — Writing custom SmartScripts, registering `entry_points` packs, Fractal Algebra (`v2.1`), `viz`, `distill`, and MCP integration.
- [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) — System 0/1/2, *"Regex is dead, long live Regex"*, ARMOR anti-flattening, and Self-Applying Constitutions.

---

## License

This project is licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (SPDX: `LicenseRef-MITNC-1.0`).
See [LICENSE](LICENSE) for full terms.
