# SmartScript Depot Lean Core Architecture (`v0.4.0`)

Authoritative architectural reference for `smartscript-depot` (`MITNC-1.0`, Python `>=3.11`, pure stdlib runtime with `dependencies = []`).

> **Experimental Frontier Archive:** The 10 experimental frontier modules from `v0.3.x` (`optimizer`, `causal`, `evolution`, `prompt_compiler`, `calibration`, `federation`, `frontier`, `context`, `ledger`, `studio`) were pruned in `v0.4.0` to keep the runtime lean and maintainable. They are preserved at git tag `archive/frontier-2026-12-28`.

---

## 1. System 0 / System 1 / System 2 & Progressive Disclosure

SmartScript Depot separates fast deterministic routing from calibrated gating and deep reasoning through a three-tier cognitive hierarchy exposed via progressive disclosure:

- **System 0 (Deterministic Constitution & Kernel):** Fail-closed security invariants enforced unconditionally at every boundary — `AirlockScrubber`, 5-effect join-semilattice (`core/effects.py`), and canonical JSON/SHA-256/HMAC hashing (`core/canonical.py`).
- **System 1 (Fast Routing & Composition):** The `do()` entry point (`meta/do_router.py`, `<= 250 LOC`, zero hardcoded intent verb lists) dispatches through `RouterProtocol` (`core/protocols.py`) into `Depot` and the `Comb` combinator algebra (`>>` Pipe, `|` FanOut, `.or_else()` Fallback).
- **System 2 (Static Verification & Async Execution):** Static IFC/effect-row verification (`StaticVerify`) and backpressure-governed async streaming (`AsyncStream`) execute over pure stdlib primitives with signed receipts.

Progressive disclosure keeps the public surface minimal:

```text
do(intent)  ->  Depot (registry & execution hub)  ->  Comb (AST-preserving algebra)  ->  StaticVerify + AsyncStream
```

Simple callers invoke `do()` without importing internal modules; advanced callers compose `Comb` pipelines directly or inspect signed receipts.

---

## 2. Lean Core Execution Pipeline

The `v0.4.0` runtime executes a streamlined, signed pipeline with zero external dependencies:

```mermaid
flowchart LR
    Intent["Input / Intent (CLI, RPC, MCP, Python)"] --> Airlock["AirlockScrubber (Fail-Closed Boundary)"]
    Airlock --> Router["DoRouter / Depot (PackRegistry & Dispatch)"]
    Router --> Algebra["Comb Algebra (Pipe >>, FanOut |, Fallback)"]
    Algebra --> StaticVerify["StaticVerify (CaMeL/Fides IFC & Effects)"]
    StaticVerify --> AsyncStream["AsyncStream (RAM/CPU/429 Backpressure)"]
    AsyncStream --> Receipt["Signed Run Receipt (Canonical JSON / HMAC)"]
```

Every execution emits a canonically serialized, SHA-256/HMAC-signed receipt so callers can verify provenance and effect bounds offline.

---

## 3. Canonical Kernel Invariants

`smartscript-depot` consolidates its core primitives into single canonical modules so invariants cannot drift:

| Invariant | Canonical Module | Contract |
| --- | --- | --- |
| **5-Effect Join-Semilattice** | `src/smartscript_depot/core/effects.py` | Single monotonic lattice over `{read_only, fs_write, net, process, secret_access}`. Composition computes the least upper bound (join); effects can widen only through explicit policy approval. |
| **Canonical Serialization & Digest** | `src/smartscript_depot/core/canonical.py` | Single source of truth for canonical JSON (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=True`, `allow_nan=False`), SHA-256 content digests, and HMAC-SHA256 receipt signing. |
| **Fail-Closed Airlock** | `src/smartscript_depot/constitution/kernel.py` | Single public `AirlockScrubber` applied at ingestion, bridge, and egress boundaries. Redacts secrets/credentials and fails closed on malformed or untrusted payloads. |
| **Unified Routing & `Comb` Algebra** | `src/smartscript_depot/core/protocols.py` | Defines `RouterProtocol` and preserves the `_expr_dict` AST on all `Comb` combinators: `>>` (sequential Pipe), `|` (parallel FanOut), and `.or_else()` (deterministic Fallback). |

Additional hard invariants:

- Zero third-party runtime dependencies (`dependencies = []` in `pyproject.toml`).
- Zero `fractalpus` imports anywhere inside `src/smartscript_depot/`.
- Router ceiling: `src/smartscript_depot/meta/do_router.py` remains `<= 250 LOC` with zero hardcoded intent verb lists.
- Zero invented concurrency caps (`HARD_CAP_*`, `MAX_WORKERS`, `MAX_TABS`); concurrency responds solely to real RAM, CPU, latency, `429`, and `Retry-After` signals.

---

## 4. Core Subsystem Table

| # | Stage | Python Module | Core Contract |
| --- | --- | --- | --- |
| 1 | `AirlockScrubber` | `src/smartscript_depot/constitution/` | Fail-closed egress/ingress redaction and prompt-injection checks. |
| 2 | `Depot` & `DoRouter` | `src/smartscript_depot/meta/`, `src/smartscript_depot/core/` | Unified pack registry, config loading, and `do()` intent dispatch. |
| 3 | `Comb` | `src/smartscript_depot/core/algebra.py` | AST-preserving combinators (`Pipe >>`, `FanOut |`, `Fallback .or_else()`, `Fence`, `Invoke`, `Store`, `Recurse`). |
| 4 | `StaticVerify` | `src/smartscript_depot/verification/` | CaMeL/Fides 2-axis Information Flow Control (integrity x confidentiality) + 5-effect join-semilattice check. |
| 5 | `AsyncStream` | `src/smartscript_depot/runtime_async/` | Pure stdlib async streaming governed by real RAM/CPU/latency/`429`/`Retry-After` backpressure with zero invented caps. |
| 6 | Bridges (`CLI`, `RPC`, `MCP`) | `src/smartscript_depot/cli.py`, `src/smartscript_depot/bridge/` | 10 CLI subcommands, newline-delimited JSON-RPC, and 6-tool stdio MCP server. |

---

## 5. Bridge Topology

All external transports share a single `Depot`, `PackRegistry`, and fail-closed `AirlockScrubber` instance so authorization, effect checking, and redaction semantics are identical across CLI, RPC, and MCP:

```mermaid
flowchart TB
    CLI["CLI (10 subcommands)"] --> SharedKernel["Shared Core (Depot + PackRegistry + AirlockScrubber)"]
    RPC["JSON-RPC (serve-rpc)"] --> SharedKernel
    MCP["MCP Bridge (6 tools: 2024-11-05 .. 2026-07-28)"] --> SharedKernel
    SharedKernel --> Effects["5-Effect Lattice (core/effects.py)"]
    SharedKernel --> Canonical["Canonical JSON / SHA-256 / HMAC (core/canonical.py)"]
```

- **CLI (`10` subcommands):** `run`, `list`, `inspect`, `explain`, `serve-rpc`, `init`, `doctor`, `do`, `mcp`, `verify`.
- **JSON-RPC (`serve-rpc`):** Structured stdio RPC bridge for IDE and automation hosts.
- **MCP (`6` tools, `2024-11-05` through `2026-07-28`):** `depot_do`, `depot_explain`, `depot_still_gate`, `depot_video_judge`, `depot_doctor`, `depot_verify`.
