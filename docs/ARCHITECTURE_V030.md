# SmartScript Depot `v0.3.0` Architecture

Authoritative architectural reference for `smartscript-depot` (`MITNC-1.0`, Python `>=3.11`, pure stdlib runtime with `dependencies = []`).

---

## 1. System 0 / System 1 / System 2 & Progressive Disclosure

SmartScript Depot separates fast deterministic routing from deep symbolic reasoning and evolutionary search through a three-tier cognitive hierarchy exposed via progressive disclosure:

- **System 0 (Deterministic Constitution & Kernel):** Fail-closed security invariants enforced unconditionally at every boundary — `AirlockScrubber`, 5-effect join-semilattice (`core/effects.py`), canonical JSON/SHA-256/HMAC hashing (`core/canonical.py`), and capability/macaroon verification.
- **System 1 (Fast Routing & Composition):** The `do()` entry point (`meta/do_router.py`, `<= 250 LOC`, zero hardcoded intent verb lists) dispatches through `RouterProtocol` (`core/protocols.py`) into `Depot` and the `Comb` combinator algebra (`>>` Pipe, `|` FanOut, `.or_else()` Fallback).
- **System 2 (Closed-Loop Verification & Evolution):** Heavyweight static analysis, e-graph optimization, conformal gating, causal blame localization, and MAP-Elites evolution run as signed, replayable pipeline stages inside 12 specialized zero-dependency stdlib organs.

Progressive disclosure keeps the public surface minimal:

```text
do(intent)  ->  Depot (registry & execution hub)  ->  Comb (AST-preserving algebra)  ->  12 zero-dep stdlib organs
```

Simple callers invoke `do()` without importing internal modules; advanced callers compose `Comb` pipelines directly or inspect signed receipts produced by individual organs.

---

## 2. Closed-Loop Cognitive Algebra Stack

The `v0.3.0` runtime executes a 10-stage signed pipeline with a closed verified-candidate feedback loop from `MapElitesEvolve` back into `StaticVerify`:

```mermaid
flowchart LR
    Trace["Trace (Capture Execution)"] --> Distill["Distill (Extract Skill AST)"]
    Distill --> StaticVerify["StaticVerify (CaMeL/Fides IFC)"]
    StaticVerify --> EGraphOptimize["EGraphOptimize (CertGraph Split-Hoist)"]
    EGraphOptimize --> ConformalGate["ConformalGate (DtACI + ONS E-Value)"]
    ConformalGate --> AsyncStream["AsyncStream (RAM/CPU/429 Backpressure)"]
    AsyncStream --> MerkleLedger["MerkleLedger (Signed Receipt Log)"]
    MerkleLedger --> CausalBlame["CausalBlame (ddmin / Shapley Replay)"]
    CausalBlame --> MapElitesEvolve["MapElitesEvolve (GEPA + MAP-Elites)"]
    MapElitesEvolve --> Studio["Studio (127.0.0.1 SSE IDE)"]
    MapElitesEvolve -->|"Verified Candidate Feedback"| StaticVerify
```

Every transition between stages emits a canonically serialized, SHA-256/HMAC-signed receipt so no unverified candidate can bypass static verification or conformal gating.

---

## 3. Canonical Kernel Invariants (`v0.3.0` Integration Hardening)

`v0.3.0` consolidates four core primitives into single canonical modules so invariants cannot drift across organs:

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

## 4. Stage-by-Stage Subsystem Contract Table

| # | Stage | Python Module | Input / Output Signed Receipt | Core Mathematical / Safety Invariant |
| --- | --- | --- | --- | --- |
| 1 | `Trace` | `src/smartscript_depot/frontier/` | Raw call events -> `TraceEventV1` | Deterministic, secret-scrubbed event capture via `AirlockScrubber`. |
| 2 | `Distill` | `src/smartscript_depot/frontier/` | `TraceEventV1` -> `DistilledMotif` / `DagManifest` | Extracts minimal `Comb` `_expr_dict` AST preserving effect annotations. |
| 3 | `StaticVerify` | `src/smartscript_depot/verification/` | `DagManifest` -> `StaticVerificationReport` / `StaticProofCertificateV1` | CaMeL/Fides 2-axis Information Flow Control (integrity x confidentiality) + 5-effect join-semilattice check. |
| 4 | `EGraphOptimize` | `src/smartscript_depot/optimizer/` | `Comb` / `expr` -> `OptimizationReceiptV1` | CertGraph Split-Hoist equivalence saturation with proof-carrying rewrite receipts. |
| 5 | `ConformalGate` | `src/smartscript_depot/calibration/` | `ConformalGateComb` -> `ConformalGateReceiptV1` | DtACI + ONS E-Value anytime-valid risk control; emits `UNLABELED_ABSTAIN` when ground-truth labels are absent. |
| 6 | `AsyncStream` | `src/smartscript_depot/runtime_async/` | `AsyncComb` -> `StreamEventV1` | Pure stdlib async streaming governed by real RAM/CPU/latency/`429`/`Retry-After` backpressure with zero invented caps. |
| 7 | `MerkleLedger` | `src/smartscript_depot/ledger/` (+ `src/smartscript_depot/federation/`) | `SmartScriptRunReceipt` -> `ExecutionMerkleDAG` / `TimeTravelDiffReceiptV1` | Append-only Merkle log built on `core/canonical.py` (`ensure_ascii=True`, `allow_nan=False`) for tamper-evident audit and Macaroon zero-trust federation. |
| 8 | `CausalBlame` | `src/smartscript_depot/causal/` | `ExecutionMerkleDAG` / `CausalDag` -> `CausalBlameReceiptV1` | Merkle-replayed delta debugging (`ddmin`) and Shapley value attribution to isolate minimal failing spans. |
| 9 | `MapElitesEvolve` | `src/smartscript_depot/evolution/` | `DagGenome` -> `EvolutionReceiptV1` | GEPA reflection + MAP-Elites quality-diversity archive; all emitted candidates loop back into `StaticVerify`. |
| 10 | `Studio` | `src/smartscript_depot/studio/` | `StudioServer` / `StudioAPI` SSE stream | Loopback-only (`127.0.0.1`) Server-Sent Events (SSE) IDE and inspection surface backed by `AirlockScrubber`. |

---

## 5. Bridge & Studio Topology

All external transports share a single `Depot`, `PackRegistry`, and fail-closed `AirlockScrubber` instance so authorization, effect checking, and redaction semantics are identical across CLI, RPC, MCP, and Studio:

```mermaid
flowchart TB
    CLI["CLI (smartscript-depot)"] --> SharedKernel["Shared Core (Depot + PackRegistry + AirlockScrubber)"]
    RPC["JSON-RPC (serve-rpc)"] --> SharedKernel
    MCP["MCP Bridge (2024-11-05 .. 2026-07-28)"] --> SharedKernel
    Studio["Studio SSE IDE (127.0.0.1 loopback)"] --> SharedKernel
    SharedKernel --> Effects["5-Effect Lattice (core/effects.py)"]
    SharedKernel --> Canonical["Canonical JSON / SHA-256 / HMAC (core/canonical.py)"]
    SharedKernel --> Macaroon["Macaroon Zero-Trust Federation"]
```

- **CLI:** Local developer entry point invoking `do()` and pack management commands.
- **JSON-RPC (`serve-rpc`):** Structured stdio/socket RPC bridge for IDE and automation hosts.
- **MCP (`2024-11-05` through `2026-07-28`):** Model Context Protocol server exposing verified `Depot` capabilities with explicit effect metadata.
- **Studio (`127.0.0.1` SSE IDE):** Loopback-bound browser IDE streaming Merkle ledger updates, conformal gate decisions, and MAP-Elites archive diffs over SSE.
