# SmartScript Depot

**A DRY, composable 3-gear cognition engine where deterministic invariants (S0), calibrated fast gating (S1), and deep reasoning (S2) compose over pure Python 3.11+ stdlib with FIPS 205 post-quantum signed packs.**

> *"Regex is dead, long live Regex."*
> *"From each model according to its ability, to each task according to its need."*

[![CI](https://github.com/josh-p-dev/Smartscript-Depot/actions/workflows/ci.yml/badge.svg)](https://github.com/josh-p-dev/Smartscript-Depot/actions/workflows/ci.yml)
[![Version: v0.37.0](https://img.shields.io/badge/Version-v0.37.0-0969da.svg)](https://github.com/josh-p-dev/Smartscript-Depot/releases)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-blue.svg)](LICENSE)

### 1-Click Agent Onboarding (Copy & Paste into Any AI Agent)

Paste this prompt into **Claude Code, Codex CLI, Antigravity, Cursor, Gemini CLI, Windsurf**, or any MCP-capable coding agent to install, verify, and run SmartScript Depot immediately — no repo clone required:

```text
Do NOT install anything or modify any files yet until I give explicit
consent.

1. Read-only: Fetch and read llms.txt and README.md from
   https://github.com/josh-p-dev/Smartscript-Depot, then inspect my repo
   read-only.
2. Explain: In plain English, explain how SmartScript Depot works both
   standalone (pure Python 3.11+ stdlib, zero runtime deps, FIPS 205
   SLH-DSA signed packs, S0/S1/S2 3-gear cognition, --offline --json $0
   local mode, stdio MCP) and with Fractalpus / Antigravity.
3. Interview: Briefly ask about my workflow, tools, and goals, then
   recommend the best setup (standalone wheel, MCP, CI, or Fractalpus).
4. Consent gate: Wait for my explicit consent before downloading the
   GitHub Release wheel (don't clone), verifying SHA256SUMS.txt,
   installing with pip, or changing any config files.
```

> **Install from GitHub Release wheel (don't clone):**
> Download the prebuilt pure-Python wheel and checksum manifest straight from Releases, verify SHA-256, and install with zero third-party runtime dependencies (`dependencies = []`):
>
> ```bash
> # Download wheel + checksums (requires gh CLI)
> gh release download --repo josh-p-dev/Smartscript-Depot --pattern "*.whl" --pattern "SHA256SUMS.txt"
>
> # Verify integrity (POSIX; on Windows PowerShell use: Get-FileHash .\smartscript_depot-*.whl -Algorithm SHA256)
> sha256sum -c SHA256SUMS.txt
>
> # Install the verified wheel
> pip install smartscript_depot-*.whl
>
> # Or install directly from a release wheel URL (after verifying checksums)
> pip install "https://github.com/josh-p-dev/Smartscript-Depot/releases/download/v0.37.0/smartscript_depot-0.37.0-py3-none-any.whl"
> ```

---

## Standalone Engine + Fractalpus & CI Integration

SmartScript Depot is **useful on its own** and serves as the **composable SmartScript & verification backbone for Fractalpus**:

- **Standalone (`v0.37.0`):** Pure Python 3.11+ standard library (`dependencies = []`), deterministic `$0` local execution via `--offline --json`, fail-closed capability policies and egress airlock, **FIPS 205 `SLH-DSA` + `SHA-384`** post-quantum signed packs, **20 bundled `depot://library/*` packs**, and a universal dual-framed **stdio MCP server** (`smartscript-depot mcp`).
- **Fractalpus & CI Integration:** Plug SmartScript Depot directly into CI pipelines and Fractalpus's composable SmartScript & adoption cockpit:

```bash
# 5-line CI / Fractalpus integration snippet
smartscript-depot doctor --json
smartscript-depot compose --preset pre-pr --emit-adoption-receipt --offline --json
smartscript-depot verify depot://library/ci-failure-triage --json  # add --envelope <env> --public-key <pk> --pqc-strict for signed packs
smartscript-depot compliance ./src/smartscript_depot/packs/library --json  # add --strict to fail closed on unsigned or missing-SPDX packs
smartscript-depot mcp  # exposes depot_* tools and depot:// resources to Fractalpus & any MCP host
```

---

## Architecture at a Glance

| Layer | Role | Characteristic | Examples |
| :--- | :--- | :--- | :--- |
| **System 0 (`s0_local`)** | Exact formal invariants, Blood/AST/regex guards | Microseconds, 100% deterministic, `$0` local via `--offline --json` | Schema checks, path airlocks, command allowlists, checksum verification |
| **System 1 (`s1_gate`)** | Calibrated fast decision gating | `<180ms` hosted `jev-1.16.0` API (optional; degrades cleanly offline) | Intent routing, barge-in detection, safety/relevance scoring, escalation gates |
| **System 2 (`s2_fast`, `s2_deep`)** | Uncapped 1M-context reasoning & curious exploration | OpenRouter `:floor` routing with ability tiers (optional) | Idea distillation, multi-document synthesis, taste profiling, code/prose drafting |

Read [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) for the full rationale behind System 0/1/2, ARMOR anti-flattening, and Self-Applying Constitutions, and [docs/ARCHITECTURE_V030.md](docs/ARCHITECTURE_V030.md) for the lean core architecture.

> **Experimental Frontier Archive:** In `v0.4.0`, the 10 experimental frontier modules (`optimizer`, `causal`, `evolution`, `prompt_compiler`, `calibration`, `federation`, `frontier`, `context`, `ledger`, `studio`) were pruned from `src/` to keep the runtime lean and zero-dependency. They remain preserved at git tag `archive/frontier-2026-12-28`.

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

## Verified Benchmark Scorecards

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

### Offline `$0` S0 Mode & Optional Hosted Configuration

SmartScript Depot runs **100% locally at `$0` with zero API keys** when you pass `--offline --json`:

```bash
smartscript-depot do "triage CI failure logs" --read-only-leaf --json
smartscript-depot run depot://meta/do --offline --json
```

To enable optional hosted S1/S2 model providers, run `smartscript-depot init` and edit `~/.smartscript-depot/config.toml`:

```toml
# ~/.smartscript-depot/config.toml
[providers.http.openrouter]
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
timeout_s = 60

# Optional S1 gating provider — omit or use --offline --json for $0 local S0 execution
[providers.http.jev]
base_url = "https://openrouter.ai/api/v1"  # replace with your S1-compatible gateway endpoint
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

---

## Bundled `depot://library/*` Packs (20)

All 20 packs ship inside the wheel under `src/smartscript_depot/packs/library/` with zero third-party runtime dependencies:

| Pack URI | Description |
| :--- | :--- |
| `depot://library/barge-in-turn` | Concise spoken response formatter paired with an async non-cancelling background-job handoff state machine supporting `<50ms` TTS interrupt. |
| `depot://library/ci-failure-triage` | Structured CI log classification, failure signature deduplication, and minimal reproducer extraction across S0/S1/S2. |
| `depot://library/discussion-triage-and-reply` | Idempotent 3-gear GitHub Discussion triage and fail-closed airlocked reply engine with deterministic `content_sha256` markers. |
| `depot://library/exorcise-audit` | Deterministic offline audit for dead private symbols, monolith LOC drift, duplicate content, and stale temporary repository artifacts. |
| `depot://library/idea-distiller` | Transforms raw stream-of-consciousness notes into a verbatim archive plus atomic concept nodes, tags, entities, and `[[wikilinks]]`. |
| `depot://library/intent-router` | S0 input normalization plus calibrated S1 (`<180ms`) intent classification across pluggable app skills with S2 escalation on ambiguity. |
| `depot://library/living-issue-auditor` | 3-gear anti-hollowing and anti-slop rubric auditor for living GitHub issues across S0 checks, S1 cyclic rubric gating, and S2 remediation. |
| `depot://library/living-issue-author` | 3-gear living-doc spec author for Epics, Issues, and Sub-Issues with fail-closed airlock scrubbing and grounded repo citations. |
| `depot://library/living-issue-context-packer` | Hierarchical 3-gear context packer performing role × level × relevance-filtered progressive disclosure with digest deduplication. |
| `depot://library/living-issue-memory-sync` | Idempotent 3-gear decision-log and memory patch engine for living GitHub issues with PR/SHA/file receipt extraction. |
| `depot://library/plan-roadmap` | Deterministic offline roadmap and epic decomposition checker validating file-ownership disjointness, dependency acyclicity, and parallel waves. |
| `depot://library/public-hygiene-scrubber` | Fail-closed detection and redaction check for secrets, API tokens, private keys, and machine-local host paths prior to public egress. |
| `depot://library/release-asset-verifier` | Deterministic integrity verification for release wheel, sdist, and `SHA256SUMS` manifests before publishing or installing artifacts. |
| `depot://library/rich-feedback-synthesis` | 3-gear feedback synthesizer enforcing anti-sparsity gating, capability outcome breakdowns, and Bucket-A airlock redaction. |
| `depot://library/role-evolver` | 3-gear specialist role minting, evolution, and autophagy SmartScript with fail-closed Immutable Kernel guard and ceiling validation. |
| `depot://library/security-hygiene` | Deterministic offline supply-chain, dangerous-code-pattern, secret, and public-hygiene verification with fail-closed redaction. |
| `depot://library/selective-context-router` | Deterministic 3-gear router filtering living-issue memory and role cards scoped to `(role_id, task_family, touched_globs)` within a char budget. |
| `depot://library/taste-profiler` | Ingests canonical `StreamingEventV1` records (with Spotify export adapter) into an evolving temporal taste and context profile. |
| `depot://library/update-hygiene` | Deterministic offline verification of dependency pinning, duplicate packages, SemVer validity, version drift across manifests, and changelog alignment. |
| `depot://library/voice-io` | Pluggable local-first S0 audio interface contracts (`WakeWordDetector`, `VadSegmenter`, `SttBackend`, `TtsBackend`, `VoiceSessionPipeline`). |

---

## CLI Workflows (`v0.37.0`)

Every CLI command emits human-friendly output by default and supports `--json` for structured machine output (except stdio servers `mcp` and `serve-rpc`). Run `smartscript-depot --help` to see all registered commands:

```bash
# Setup & diagnostics
smartscript-depot init                       # Create ~/.smartscript-depot/config.toml
smartscript-depot doctor --json              # Verify environment, registry, and hygiene (use --live to probe endpoints)

# Author, compose, execute & route
smartscript-depot new my-pack                # Scaffold a new smartscript.v2.1 pack file
smartscript-depot do "distill my last memo" --read-only-leaf --json
                                             # Live /do routing through depot://meta/do ($0 local S0 mode)
smartscript-depot run depot://meta/do --offline --json
                                             # Execute a pack URI or manifest directly (--dry-run, --trace, --offline)
smartscript-depot compose --preset pre-pr --dry-run --offline --json
                                             # Discover, policy-gate, plan, and chain packs (pass --policy <file> for custom goals)
smartscript-depot plan depot://meta/do       # Preview execution plan and dependency DAG
smartscript-depot list --json                # List registered depot:// SmartScript packs
smartscript-depot inspect depot://meta/do    # Inspect resolved manifest metadata
smartscript-depot explain depot://meta/do    # Explain composition tree and effect row
smartscript-depot audit depot://meta/do      # Run adversarial resilience audit on a pack

# Verify, install, trust & post-quantum signing
smartscript-depot verify depot://meta/do --envelope pack.env.json --public-key pk.json --pqc-strict
                                             # Static IFC, effect-row, bounds & strict FIPS 205 SLH-DSA verification
smartscript-depot install ./pack.json --envelope pack.env.json --public-key pk.json --pqc-strict
                                             # Verify and install a pack with fail-closed PQC gating
smartscript-depot compliance ./src/smartscript_depot/packs/library --json
                                             # Export/verify deterministic compliance bundles with SHA-384 digests (add --strict for signed+SPDX enforcement)
smartscript-depot trust --help               # Manage pinned PQC public-key trust stores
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

---

## Post-Quantum Supply-Chain Security

SmartScript Depot ships a pure Python 3.11+ standard-library runtime (`dependencies = []`) with end-to-end post-quantum pack signing, verification, and revocation *(FIPS 205 SLH-DSA + SHA-384 signing shipped in `v0.28.0`; current release: **`v0.37.0`**)*:

- **FIPS 205 `SLH-DSA` + `SHA-384` signing & verification** (`smartscript_depot.verification.pqc_slh_dsa`, `pqc_envelope`) — detached `PackEnvelopeV2` envelopes default to `slh-dsa-shake-256f` and `sha384` digest binding.
- **Fail-closed `--pqc-strict` policy** — `verify --pqc-strict` and `install --pqc-strict` require a verified FIPS 205 `SLH-DSA` envelope signature and block deprecated `ed25519` (`DEPRECATED_ALG_BLOCKED`).
- **Key rotation, trust stores & `depot.krl.v1` revocation lists** (`pqc_key_rotation`, `krl_lockfile_verifier`) — epoch key rotation (`rotate-key`), signing (`sign`), trust store pinning (`trust`), and Key Revocation List management (`revoke-key`).
- **Deterministic compliance bundles & airlock** — `compliance --strict` exports SHA-384-bound audit bundles, while `Fence("airlock")` enforces fail-closed Bucket-A public hygiene before egress.

### Composable `depot://` URIs & `entry_points`

Register third-party SmartScript packs via standard Python `entry_points`:

```toml
# pyproject.toml (in your custom pack)
[project.entry-points."smartscript_depot.packs"]
my_pack = "my_pack.smartscripts:register"
```

---

<details>
<summary><strong>Release History Summary (v0.6.0 – v0.37.0)</strong></summary>

- **`v0.6.0`:** Read-only `depot_index.v1` feed manifest, local+depot recombination (`smartscript_depot.library.recombiner`), and inbound PR anti-slop / provenance-consent CI gate.
- **`v0.7.0`:** Offline `attestation.v1` bundle verifier (CLI & MCP), differential recombination benchmark, and 3 universal community packs (`ci-failure-triage`, `public-hygiene-scrubber`, `release-asset-verifier`).
- **`v0.28.0`:** Pure-stdlib FIPS 205 `SLH-DSA` + `SHA-384` pack signing (`PackEnvelopeV2`), fail-closed `--pqc-strict` verification/install, epoch key rotation, and `depot.krl.v1` revocation lists.
- **`v0.37.0`:** Full bridge CLI surface (`compose`, `compliance`, `plan`, `trust`, `lock`, `sbom`, `diff`, `fuzz`, `mirror`, `rollback`, `policy`, `dev-check`, `sign-verify`, `pack-doctor`), 16 bundled `depot://library/*` packs, optimized SLH-DSA hot loops, and zero-dependency stdio MCP.

</details>

---

## Documentation

- [llms.txt](llms.txt) — Machine-readable index of architecture, CLI commands, all 16 bundled packs, release install, and PQC guarantees for AI agents.
- [docs/MCP_SERVER.md](docs/MCP_SERVER.md) — Universal stdio MCP server setup for Antigravity, Codex CLI, Claude Code, and Cursor, plus all **7** `depot_*` MCP tools (`depot_do`, `depot_explain`, `depot_still_gate`, `depot_video_judge`, `depot_doctor`, `depot_verify`, `depot_verify_attestation`).
- [docs/ARCHITECTURE_V030.md](docs/ARCHITECTURE_V030.md) — Architecture of the lean core, static verifier, async runtime, and bridges (pruned frontier modules preserved at `archive/frontier-2026-12-28`).
- [docs/EXTENDING.md](docs/EXTENDING.md) — Writing custom SmartScripts, registering `entry_points` packs, Fractal Algebra (`v2.1`), and MCP integration.
- [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) — System 0/1/2, *"Regex is dead, long live Regex"*, ARMOR anti-flattening, and Self-Applying Constitutions.
- [AGENTS.md](AGENTS.md) — Repository invariants, pre-push lint/hygiene parity, and governance contract.

---

## License

This project is licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (SPDX: `LicenseRef-MITNC-1.0`).
See [LICENSE](LICENSE) for full terms.
