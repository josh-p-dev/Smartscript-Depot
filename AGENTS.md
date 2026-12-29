# Smartscript-Depot — Layer-2 Agent Cartridge

Repo-specific contract for `josh-p-dev/Smartscript-Depot` (`MITNC-1.0`, Python `>=3.11`).
Do not duplicate Fractalpus Layer-1 rules here; follow the pointers below.

## 1. Governance & Local Ops Pointers
- **Layer-1 Constitution:** Follow `rules/AGENTS.md` and `pcp/base.md` from the installed Fractalpus plugin (topology, Honesty Ladder, safety rails, and push-not-poll closeout).
- **Local Repo Config & State (gitignored):**
  - `.ops/fractalpus.json` — repo-local Fractalpus overrides and board/model routing
  - `.ops/pcp/project.md` — project-specific post-compaction prompt context
  - `.ops/MISSION.json` — active mission contract (trust only when `status == "active"`, matching `scope_repo`, and `superseded_by == null`)
  - `.ops/CURRENT.md` — current operational snapshot
- **Cross-Harness Hook Bridge:** `.codex/hooks.json` and `.codex/run_hook.py` (zero-username, cross-OS stdlib hook dispatcher).

## 2. Repo-Specific Hard Invariants
- **Pure Python 3.11+ Stdlib Runtime:** Keep `dependencies = []` in `pyproject.toml` (zero third-party runtime packages).
- **Router Ceiling:** `src/smartscript_depot/meta/do_router.py` must stay `<= 250 LOC` with zero hardcoded intent verb lists.
- **Zero Runtime Coupling:** Zero `fractalpus` imports anywhere inside `src/smartscript_depot/`.
- **Strict Bucket-A Public Hygiene:** Zero secrets, credentials, or machine-local host paths (Windows drive or macOS home directory prefixes) in any tracked file, test, doc, commit message, PR, or issue. Construct synthetic test fixtures via string concatenation.
- **Zero Invented Concurrency Caps (`INVENTED_CAP`):** Never add `HARD_CAP_*`, `MAX_WORKERS`, or `MAX_TABS`; govern concurrency strictly by real RAM/CPU/latency/429/`Retry-After` backpressure.

## 3. Pre-Push Cloud CI Parity Verification
Run before every push:

```bash
ruff check src tests
ruff check --select E,F,W,I,B,UP,SIM,RUF,BLE,S,PYI,PLR,TRY,PIE,FURB,ISC,FLY src tests
pytest -q
```

Also run the `.github/workflows/ci.yml` Public Hygiene check across `git ls-files` (after staging new files); it must report `0` hits.

## 4. GitHub Board & Release Discipline
- **Issue-Backed Waves:** Bind every wave to a real Epic (`--epic`) and Sub-Issue (`--issue`) on `josh-p-dev/Smartscript-Depot` via `fractalpus board`. Transition `status:in-progress` -> `status:in-review` (with PR URL and SHA) -> close on merge.
- **Release Assets (`v0.3.0+`):** Attach built `dist/*.whl`, `dist/*.tar.gz`, and `dist/SHA256SUMS.txt` assets to every GitHub Release.
