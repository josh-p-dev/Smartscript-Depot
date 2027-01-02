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

Read [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) for the full rationale behind System 0/1/2, ARMOR anti-flattening, and Self-Applying Constitutions, and [docs/ARCHITECTURE_V030.md](docs/ARCHITECTURE_V030.md) for the lean `v0.28.0` core architecture.

> **Experimental Frontier Archive:** In `v0.4.0`, the 10 experimental frontier modules (`optimizer`, `causal`, `evolution`, `prompt_compiler`, `calibration`, `federation`, `frontier`, `context`, `ledger`, `studio`) were pruned from `src/` to keep the runtime lean and zero-dependency. They remain preserved at git tag `archive/frontier-2026-12-28`.

---

## Verified Benchmark Scorecards

### Core Runtime Receipts

All core runtime paths are pure Python with zero required runtime dependencies:

| Metric | Measured Result | Reference / SLA |
| :--- | :--- | :--- |
| **S0 p95 latency** | `0.108ms` | vs `5ms` SLA |
| **`Comb` algebra dispatch** | `0.015ms` | In-process composition overhead |
| **Airlock scrubbing throughput** | `133,326 payloads/s` | Fail-closed egress redaction |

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

with Depot() as depot:
    report = depot.verify(expr)
    receipt = depot.run(Fence("airlock"), {"text": "hello world"})
    assert report.ok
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

`init` creates your single DRY source of truth at `~/.smartscript-depot/config.toml`, separating provider bindings (`[providers.http.*]`, `[providers.process.*]`) from semantic abilities (`[abilities.*]`) and per-app overrides (`[apps.<name>]`):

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

All 17 `v0.28.0` CLI subcommands (`run`, `new`, `audit`, `list`, `inspect`, `explain`, `serve-rpc`, `init`, `doctor`, `do`, `mcp`, `verify`, `install`, `attestation verify`, `rotate-key`, `sign`, `revoke-key`) emit human-friendly output by default and support `--json` for structured machine output (except stdio servers `mcp` and `serve-rpc`):

```bash
# Setup & diagnostics
smartscript-depot init                       # Create ~/.smartscript-depot/config.toml
smartscript-depot doctor                     # Verify environment, registry, and hygiene (use --live to probe endpoints)

# Author, execute & route
smartscript-depot new my-pack                # Scaffold a new smartscript.v2.1 pack file
smartscript-depot do "distill my last memo"  # Live /do execution & routing through depot://meta/do
smartscript-depot run depot://meta/do        # Execute a pack URI or manifest directly (--dry-run, --trace, --offline)
smartscript-depot list                       # List registered depot:// SmartScript packs
smartscript-depot inspect depot://meta/do    # Inspect resolved manifest metadata
smartscript-depot explain depot://meta/do    # Explain composition tree and effect row
smartscript-depot audit depot://meta/do      # Run adversarial resilience audit on a pack

# Verify, install & post-quantum signing
smartscript-depot verify depot://meta/do --envelope pack.env.json --public-key pk.json --pqc-strict
                                             # Static IFC, effect-row, bounds & strict FIPS 205 SLH-DSA verification
smartscript-depot install ./pack.json --envelope pack.env.json --public-key pk.json --pqc-strict
                                             # Verify and install a pack with fail-closed PQC gating
smartscript-depot attestation verify bundle.json
                                             # Verify offline bundle attestations
smartscript-depot rotate-key --key-dir ./keys
                                             # Generate a new SLH-DSA signing keypair for the next epoch
smartscript-depot sign ./pack.json --key ./keys/sk.json --out pack.env.json
                                             # Sign a pack into a PackEnvelopeV2 (SLH-DSA + SHA-384)
smartscript-depot revoke-key --krl krl.json --key-id <id>
                                             # Append a key ID to a depot.krl.v1 Key Revocation List

# Interoperability
smartscript-depot mcp                        # Zero-dependency universal stdio MCP server
smartscript-depot serve-rpc                  # Newline-delimited JSON-RPC 2.0 over stdio
```

Append `--json` to any CLI command for deterministic JSON output. Any client (TypeScript, Obsidian plugins, Rust CLIs, desktop apps, or MCP hosts) can invoke `depot://` SmartScripts over stdio without duplicating routing logic or API configuration.

---

## Collective Intelligence (`v0.6.0`)

`v0.6.0` adds signed read-only feed discovery, local+depot recombination, and automated inbound contribution verification while keeping zero third-party runtime dependencies:

- **Read-only `depot_index.v1` feed & auto-refresh** (`smartscript_depot.feed.index_manifest`, `scripts/build_depot_index.py`) — builds and validates signed index manifests for read-only SmartScript discovery and refresh.
- **Local+Depot recombination** (`smartscript_depot.library.recombiner`) — composes local and depot-indexed SmartScripts into verified executable pipelines.
- **Inbound PR anti-slop & provenance-consent CI gate** (`smartscript_depot.verification.contribution_gate`, `.github/workflows/contribution-gate.yml`) — checks community contributions for anti-slop quality and verbatim provenance-consent requirements in CI.

## Ecosystem Hardening (`v0.7.0`)

`v0.7.0` expands offline verification, differential benchmarking, and ready-to-use community SmartScripts with zero third-party runtime dependencies:

- **Offline `attestation.v1` bundle verifier (CLI & MCP)** — verifies attestation bundles offline with deterministic integrity checks.
- **Differential recombination benchmark & quality scorer** — compares candidate local+depot recombinations and scores pipeline quality reproducibly.
- **3 new universal community packs** (`src/smartscript_depot/packs/library/`):
  - `depot://library/ci-failure-triage` — structured CI log classification and minimal reproducer extraction.
  - `depot://library/public-hygiene-scrubber` — secret, token, and machine-local host-path leak detection/redaction check.
  - `depot://library/release-asset-verifier` — wheel, sdist, and `SHA256SUMS` manifest integrity verification.

---

## Post-Quantum Supply-Chain Security (`v0.28.0`)

`v0.28.0` ships a pure Python 3.11+ standard-library runtime (`dependencies = []`, zero third-party runtime dependencies) with end-to-end post-quantum pack signing, verification, and revocation:

- **FIPS 205 `SLH-DSA` + `SHA-384` signing & verification** (`smartscript_depot.verification.pqc_slh_dsa`, `pqc_envelope`) — detached `PackEnvelopeV2` envelopes default to `slh-dsa-shake-256f` and `sha384` digest binding.
- **Fail-closed `pqc_strict` policy** — `verify --pqc-strict` and `install --pqc-strict` require a verified FIPS 205 `SLH-DSA` envelope signature and block deprecated `ed25519` (`DEPRECATED_ALG_BLOCKED`).
- **Key rotation & `depot.krl.v1` revocation lists** (`pqc_key_rotation`, `krl_lockfile_verifier`) — epoch key rotation (`rotate-key`), signing (`sign`), and Key Revocation List management (`revoke-key`).
- **Live `/do` execution & universal stdio MCP bridge** — routes intents directly through `depot://meta/do` and exposes tools and `depot://` resources over dual-framed stdio MCP.

---

## Documentation

- [docs/MCP_SERVER.md](docs/MCP_SERVER.md) — Universal stdio MCP server setup for Antigravity, Codex CLI, Claude Code, and Cursor, plus all **7** `depot_*` MCP tools (`depot_do`, `depot_explain`, `depot_still_gate`, `depot_video_judge`, `depot_doctor`, `depot_verify`, `depot_verify_attestation`).
- [docs/ARCHITECTURE_V030.md](docs/ARCHITECTURE_V030.md) — Architecture of the lean `v0.28.0` core, static verifier, async runtime, and bridges (pruned frontier modules preserved at `archive/frontier-2026-12-28`).
- [docs/EXTENDING.md](docs/EXTENDING.md) — Writing custom SmartScripts, registering `entry_points` packs, Fractal Algebra (`v2.1`), and MCP integration.
- [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) — System 0/1/2, *"Regex is dead, long live Regex"*, ARMOR anti-flattening, and Self-Applying Constitutions.

---

## License

This project is licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (SPDX: `LicenseRef-MITNC-1.0`).
See [LICENSE](LICENSE) for full terms.
