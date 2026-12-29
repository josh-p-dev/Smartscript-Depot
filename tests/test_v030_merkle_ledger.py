"""Comprehensive v0.3.0 Merkle Ledger, SQLite WAL Store, and Time-Travel Replay tests.

Covers:
1. Canonical hashing determinism & RFC-6962 domain separation.
2. Inclusion proofs across tree sizes 1, 2, 3, 4, 5, 7, 8, 17.
3. Tamper rejection (proofs, node hashes, parent chains, ordering).
4. SQLite WAL mode on file-backed DB & persistence across close/reopen.
5. On-disk SQLite tamper detection (output_json, node_hash, root_hash).
6. Airlock scrubbing before persistence (raw SQLite rows + raw DB file bytes) & reject mode.
7. Effect-row-aware memoization (pure/read_only, side-effecting default vs idempotent=True).
8. Time-travel fork & counterfactual replay (linear, diamond DAG, overrides, diff_runs, HMAC).
9. Pack manifest load, compile, and execution for merkle-replay.smartscript.json.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.constitution.kernel import AirlockViolationError
from smartscript_depot.core.algebra import compile_expr
from smartscript_depot.core.dag import load_manifest_from_file
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.ledger.merkle import (
    LEAF_DOMAIN_PREFIX,
    MERKLE_PROOF_SCHEMA_VERSION,
    MERKLE_SCHEMA_VERSION,
    NODE_DOMAIN_PREFIX,
    ExecutionMerkleDAG,
    InclusionProofStep,
    MerkleInclusionProof,
    MerkleIntegrityError,
    MerkleNode,
    build_inclusion_proof,
    canonical_bytes,
    compute_memo_key,
    compute_merkle_root,
    hash_merkle_leaf,
    hash_merkle_pair,
    normalize_effect_row,
    sha256_digest,
    verify_inclusion_proof,
)
from smartscript_depot.ledger.replay import (
    DIFF_RECEIPT_SCHEMA_VERSION,
    RecordedRun,
    ReplayStepSpec,
    StepDiff,
    TimeTravelDiffReceiptV1,
    TimeTravelReplayEngine,
)
from smartscript_depot.ledger.store import (
    MEMOIZABLE_EFFECT_ROWS,
    SIDE_EFFECT_ROWS,
    LedgerTamperError,
    MemoHit,
    MerkleLedgerStore,
    StoredRunRecord,
    is_memoizable,
    scrub_for_persistence,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_merkle_replay_pack() -> Path:
    """Locate merkle-replay.smartscript.json in the repository pack directories."""
    candidates = (
        REPO_ROOT / "src" / "smartscript_depot" / "packs" / "frontier" / "merkle-replay.smartscript.json",
        REPO_ROOT / "packs" / "merkle-replay.smartscript.json",
        REPO_ROOT / "src" / "smartscript_depot" / "packs" / "library" / "merkle-replay.smartscript.json",
        REPO_ROOT / "src" / "smartscript_depot" / "packs" / "merkle-replay.smartscript.json",
    )
    for path in candidates:
        if path.is_file():
            return path
    return candidates[0]


# ---------------------------------------------------------------------------
# 1. Canonical hashing determinism & RFC-6962 domain separation
# ---------------------------------------------------------------------------


def test_canonical_hashing_determinism_and_domain_separation() -> None:
    """Canonical serialization is key-order independent and RFC-6962 domain-separated."""
    payload_a = {"z": 1, "a": [True, None, {"y": "hello", "x": 42}]}
    payload_b = {"a": [True, None, {"x": 42, "y": "hello"}], "z": 1}

    assert canonical_bytes(payload_a) == canonical_bytes(payload_b)
    assert sha256_digest(payload_a) == sha256_digest(payload_b)
    assert len(sha256_digest(payload_a)) == 64

    # RFC-6962 domain separation: 0x00 prefix for leaf, 0x01 prefix for internal node
    assert LEAF_DOMAIN_PREFIX.startswith(b"\x00")
    assert NODE_DOMAIN_PREFIX.startswith(b"\x01")
    assert LEAF_DOMAIN_PREFIX != NODE_DOMAIN_PREFIX

    raw = b"deterministic-payload"
    expected_leaf = hashlib.sha256(LEAF_DOMAIN_PREFIX + raw).hexdigest()
    assert hash_merkle_leaf(raw) == expected_leaf

    # Internal node hash of (left, right) MUST differ from leaf hash of (left + right)
    left = hash_merkle_leaf(b"left")
    right = hash_merkle_leaf(b"right")
    internal = hash_merkle_pair(left, right)
    leaf_of_concat = hash_merkle_leaf((left + right).encode("utf-8"))
    assert internal != leaf_of_concat
    assert internal != hash_merkle_pair(right, left)

    # Effect row normalization is deterministic and deduplicated
    assert normalize_effect_row(["net", "read_only", "net"]) == ("net", "read_only")
    assert compute_memo_key("op1", "in1") == compute_memo_key("op1", "in1")
    assert MERKLE_SCHEMA_VERSION
    assert MERKLE_PROOF_SCHEMA_VERSION


# ---------------------------------------------------------------------------
# 2. Inclusion proof build + verify for tree sizes 1, 2, 3, 4, 5, 7, 8, 17
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tree_size", [1, 2, 3, 4, 5, 7, 8, 17])
def test_inclusion_proofs_across_tree_sizes(tree_size: int) -> None:
    """Every leaf in trees of size 1, 2, 3, 4, 5, 7, 8, and 17 builds a valid proof."""
    dag = ExecutionMerkleDAG(run_id=f"run-size-{tree_size}")
    parent_hashes: tuple[str, ...] = ()
    for i in range(tree_size):
        node = dag.append_step(
            step_id=f"step_{i}",
            input_data={"i": i},
            op_spec={"op": "transform", "index": i},
            effect_row=("pure",),
            output_data={"out": i * 2},
            parent_hashes=parent_hashes,
        )
        parent_hashes = (node.node_hash,)

    root = compute_merkle_root(dag.leaf_hashes)
    assert dag.root_hash == root

    for idx in range(tree_size):
        proof = build_inclusion_proof(dag.leaf_hashes, idx)
        assert isinstance(proof, MerkleInclusionProof)
        assert proof.leaf_index == idx
        assert proof.tree_size == tree_size
        assert proof.root_hash == root
        assert verify_inclusion_proof(proof, expected_root=root) is True
        assert dag.verify_inclusion_proof(proof) is True

        # Round-trip proof serialization
        rt_proof = MerkleInclusionProof.from_dict(proof.to_dict())
        assert verify_inclusion_proof(rt_proof, expected_root=root) is True

        # DAG helper by index and step_id
        dag_proof = dag.build_inclusion_proof(idx)
        assert dag_proof.leaf_hash == dag.get_by_index(idx).node_hash
        assert dag.verify_inclusion_proof(dag_proof) is True


# ---------------------------------------------------------------------------
# 3. Tamper rejection (proofs, node hashes, parent chains, ordering)
# ---------------------------------------------------------------------------


def test_tamper_rejection_proofs_and_dag() -> None:
    """Tampered proofs, node fields, broken parent chains, and out-of-order parents fail."""
    dag = ExecutionMerkleDAG(run_id="tamper-test")
    n0 = dag.append_step(
        step_id="s0",
        input_data={"x": 1},
        op_spec={"op": "a"},
        effect_row=("pure",),
        output_data={"y": 2},
    )
    n1 = dag.append_step(
        step_id="s1",
        input_data={"x": 2},
        op_spec={"op": "b"},
        effect_row=("pure",),
        output_data={"y": 3},
        parent_hashes=(n0.node_hash,),
    )
    n2 = dag.append_step(
        step_id="s2",
        input_data={"x": 3},
        op_spec={"op": "c"},
        effect_row=("pure",),
        output_data={"y": 4},
        parent_hashes=(n1.node_hash,),
    )
    assert dag.verify_integrity() is True

    proof = dag.build_inclusion_proof(1)
    assert verify_inclusion_proof(proof, expected_root=dag.root_hash) is True

    # 3a. Tampered leaf hash
    bad_leaf = MerkleInclusionProof(
        leaf_hash="0" * 64,
        leaf_index=proof.leaf_index,
        tree_size=proof.tree_size,
        root_hash=proof.root_hash,
        steps=proof.steps,
    )
    assert verify_inclusion_proof(bad_leaf, expected_root=dag.root_hash) is False

    # 3b. Tampered sibling hash
    assert len(proof.steps) >= 1
    bad_sibling_steps = (
        InclusionProofStep(sibling_hash="f" * 64, position=proof.steps[0].position),
        *proof.steps[1:],
    )
    bad_sibling = MerkleInclusionProof(
        leaf_hash=proof.leaf_hash,
        leaf_index=proof.leaf_index,
        tree_size=proof.tree_size,
        root_hash=proof.root_hash,
        steps=bad_sibling_steps,
    )
    assert verify_inclusion_proof(bad_sibling, expected_root=dag.root_hash) is False

    # 3c. Tampered sibling position
    flipped_pos = "right" if proof.steps[0].position == "left" else "left"
    bad_pos_steps = (
        InclusionProofStep(sibling_hash=proof.steps[0].sibling_hash, position=flipped_pos),
        *proof.steps[1:],
    )
    bad_pos = MerkleInclusionProof(
        leaf_hash=proof.leaf_hash,
        leaf_index=proof.leaf_index,
        tree_size=proof.tree_size,
        root_hash=proof.root_hash,
        steps=bad_pos_steps,
    )
    assert verify_inclusion_proof(bad_pos, expected_root=dag.root_hash) is False

    # 3d. Tampered root hash (both in proof.root_hash and via expected_root)
    bad_root = MerkleInclusionProof(
        leaf_hash=proof.leaf_hash,
        leaf_index=proof.leaf_index,
        tree_size=proof.tree_size,
        root_hash="a" * 64,
        steps=proof.steps,
    )
    assert verify_inclusion_proof(bad_root) is False
    assert verify_inclusion_proof(proof, expected_root="a" * 64) is False

    # 3e. Tampered node output_hash fails node.verify() and assert_valid()
    tampered_dict = n1.to_dict()
    tampered_dict["output_hash"] = "9" * 64
    tampered_node = MerkleNode.from_dict(tampered_dict)
    assert tampered_node.verify() is False
    with pytest.raises(MerkleIntegrityError):
        tampered_node.assert_valid()

    # 3f. Broken parent chain (unknown parent hash)
    orphan_node = MerkleNode.create(
        step_id="orphan",
        step_index=3,
        input_hash=sha256_digest({"x": 4}),
        op_hash=sha256_digest({"op": "d"}),
        effect_row=("pure",),
        output_hash=sha256_digest({"y": 5}),
        parent_hashes=("e" * 64,),
    )
    with pytest.raises(MerkleIntegrityError):
        ExecutionMerkleDAG(run_id="broken-parent", nodes=(n0, n1, n2, orphan_node), verify=True)

    # 3g. Out-of-order parent (parent appears after child)
    reordered = ExecutionMerkleDAG(run_id="out-of-order", nodes=(n2, n1, n0), verify=False)
    assert reordered.verify_integrity() is False
    with pytest.raises(MerkleIntegrityError):
        reordered.assert_integrity()


# ---------------------------------------------------------------------------
# 4. SQLite WAL mode on file-backed DB + persistence across close & reopen
# ---------------------------------------------------------------------------


def test_sqlite_wal_mode_and_persistence_across_reopen(tmp_path: Path) -> None:
    """File-backed store enables WAL mode and persists runs/memos across close/reopen."""
    db_file = tmp_path / "merkle_ledger.db"

    store = MerkleLedgerStore(db_file)
    try:
        assert store.journal_mode == "wal"

        dag = ExecutionMerkleDAG(run_id="persist-run-1")
        n0 = dag.append_step(
            step_id="fetch",
            input_data={"query": "alpha"},
            op_spec={"op": "read_index"},
            effect_row=("read_only",),
            output_data={"rows": [1, 2, 3]},
            latency_ms=12.5,
            cost_usd=0.001,
        )
        n1 = dag.append_step(
            step_id="score",
            input_data={"rows": [1, 2, 3]},
            op_spec={"op": "sum"},
            effect_row=("pure",),
            output_data={"total": 6},
            parent_hashes=(n0.node_hash,),
            latency_ms=3.0,
            cost_usd=0.0,
        )

        record = store.put_run(
            dag,
            script_id="demo-script",
            step_inputs={0: {"query": "alpha"}, 1: {"rows": [1, 2, 3]}},
            step_outputs={0: {"rows": [1, 2, 3]}, 1: {"total": 6}},
            metadata={"env": "test"},
        )
        assert isinstance(record, StoredRunRecord)
        assert record.root_hash == dag.root_hash
        assert record.node_count == 2
    finally:
        store.close()

    # Reopen from disk and verify everything survived with cryptographic proofs
    reopened = MerkleLedgerStore(db_file)
    try:
        assert reopened.journal_mode == "wal"
        loaded = reopened.get_run("persist-run-1", verify=True)
        assert loaded is not None
        rec, loaded_dag, step_inputs, step_outputs = loaded
        assert rec.run_id == "persist-run-1"
        assert rec.script_id == "demo-script"
        assert loaded_dag.root_hash == dag.root_hash
        assert step_inputs == {0: {"query": "alpha"}, 1: {"rows": [1, 2, 3]}}
        assert step_outputs == {0: {"rows": [1, 2, 3]}, 1: {"total": 6}}

        # Memo lookup survives reopen with inclusion proof
        hit = reopened.lookup_memo(
            n1.op_hash,
            n1.input_hash,
            effect_row=("pure",),
            include_proof=True,
            verify_integrity=True,
        )
        assert hit is not None
        assert hit.output_value == {"total": 6}
        assert hit.inclusion_proof is not None
        assert verify_inclusion_proof(hit.inclusion_proof, expected_root=dag.root_hash) is True
    finally:
        reopened.close()


# ---------------------------------------------------------------------------
# 5. On-disk SQLite tamper detection
# ---------------------------------------------------------------------------


def test_on_disk_sqlite_tamper_detection(tmp_path: Path) -> None:
    """Direct SQL mutations to output_json, node_hash, or root_hash raise LedgerTamperError."""
    db_file = tmp_path / "tamper_ledger.db"

    with MerkleLedgerStore(db_file) as store:
        dag = ExecutionMerkleDAG(run_id="tamper-db-run")
        n0 = dag.append_step(
            step_id="step0",
            input_data={"k": "v"},
            op_spec={"op": "calc"},
            effect_row=("pure",),
            output_data={"answer": 42},
        )
        store.put_run(
            dag,
            script_id="tamper-script",
            step_inputs={0: {"k": "v"}},
            step_outputs={0: {"answer": 42}},
        )

    # 5a. Mutate output_json in nodes and memo_entries directly via sqlite3
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            "UPDATE nodes SET output_json = ? WHERE run_id = ? AND step_index = 0",
            ('{"answer":999}', "tamper-db-run"),
        )
        conn.execute(
            "UPDATE memo_entries SET output_json = ? WHERE run_id = ?",
            ('{"answer":999}', "tamper-db-run"),
        )
        conn.commit()
    finally:
        conn.close()

    with MerkleLedgerStore(db_file, enable_hot_cache=False) as store:
        with pytest.raises(LedgerTamperError):
            store.get_run("tamper-db-run", verify=True)
        with pytest.raises(LedgerTamperError):
            store.lookup_memo(
                n0.op_hash,
                n0.input_hash,
                effect_row=("pure",),
                verify_integrity=True,
                bypass_hot_cache=True,
            )

    # 5b. Fresh DB: mutate node_hash directly
    db_node_tamper = tmp_path / "tamper_node_hash.db"
    with MerkleLedgerStore(db_node_tamper) as store:
        dag = ExecutionMerkleDAG(run_id="node-hash-run")
        dag.append_step(
            step_id="s0",
            input_data={"a": 1},
            op_spec={"op": "id"},
            effect_row=("pure",),
            output_data={"a": 1},
        )
        store.put_run(dag, step_inputs={0: {"a": 1}}, step_outputs={0: {"a": 1}})

    conn = sqlite3.connect(str(db_node_tamper))
    try:
        conn.execute(
            "UPDATE nodes SET node_hash = ? WHERE run_id = ? AND step_index = 0",
            ("b" * 64, "node-hash-run"),
        )
        conn.commit()
    finally:
        conn.close()

    with MerkleLedgerStore(db_node_tamper) as store:
        with pytest.raises(LedgerTamperError):
            store.get_run("node-hash-run", verify=True)

    # 5c. Fresh DB: mutate runs.root_hash directly
    db_root_tamper = tmp_path / "tamper_root_hash.db"
    with MerkleLedgerStore(db_root_tamper) as store:
        dag = ExecutionMerkleDAG(run_id="root-hash-run")
        dag.append_step(
            step_id="s0",
            input_data={"a": 1},
            op_spec={"op": "id"},
            effect_row=("pure",),
            output_data={"a": 1},
        )
        store.put_run(dag, step_inputs={0: {"a": 1}}, step_outputs={0: {"a": 1}})

    conn = sqlite3.connect(str(db_root_tamper))
    try:
        conn.execute(
            "UPDATE runs SET root_hash = ? WHERE run_id = ?",
            ("c" * 64, "root-hash-run"),
        )
        conn.commit()
    finally:
        conn.close()

    with MerkleLedgerStore(db_root_tamper) as store:
        with pytest.raises(LedgerTamperError):
            store.get_run("root-hash-run", verify=True)


# ---------------------------------------------------------------------------
# 6. Airlock scrubbing before persistence & reject mode
# ---------------------------------------------------------------------------


def test_airlock_scrubbing_before_persistence_and_reject_mode(tmp_path: Path) -> None:
    """Secrets and host user paths are scrubbed before SQLite write; reject mode raises."""
    synthetic_secret = "sk-" + "synthetic00001234567890"
    synthetic_ghp = "ghp_" + "synthetic0000123456789012"
    synthetic_path = "C:\\" + "Users\\alice\\private.txt"

    scrubbed = scrub_for_persistence(
        {"token": synthetic_secret, "gh": synthetic_ghp, "path": synthetic_path},
        mode="redact",
    )
    assert synthetic_secret not in str(scrubbed)
    assert synthetic_ghp not in str(scrubbed)
    assert "alice" not in str(scrubbed)

    db_file = tmp_path / "airlock_scrubbed.db"
    with MerkleLedgerStore(db_file, airlock_mode="redact") as store:
        dag = ExecutionMerkleDAG(run_id="airlock-run")
        dag.append_step(
            step_id="leak_attempt",
            input_data={"api_key": synthetic_secret, "file": synthetic_path},
            op_spec={"op": "echo"},
            effect_row=("pure",),
            output_data={"result": f"used {synthetic_ghp} from {synthetic_path}"},
        )
        store.put_run(
            dag,
            script_id="airlock-script",
            step_inputs={0: {"api_key": synthetic_secret, "file": synthetic_path}},
            step_outputs={0: {"result": f"used {synthetic_ghp} from {synthetic_path}"}},
            metadata={"note": synthetic_secret},
        )

    # Verify via raw SQLite rows
    conn = sqlite3.connect(str(db_file))
    try:
        rows = conn.execute(
            "SELECT input_json, output_json, metadata_json FROM nodes WHERE run_id = ?",
            ("airlock-run",),
        ).fetchall()
        assert len(rows) == 1
        combined_sql = " ".join(str(col) for col in rows[0])
        assert synthetic_secret not in combined_sql
        assert synthetic_ghp not in combined_sql
        assert "alice" not in combined_sql
    finally:
        conn.close()

    # Verify via raw DB file bytes (and WAL file if present)
    raw_bytes = db_file.read_bytes()
    wal_file = Path(f"{db_file}-wal")
    if wal_file.is_file():
        raw_bytes += wal_file.read_bytes()

    assert synthetic_secret.encode("utf-8") not in raw_bytes
    assert synthetic_ghp.encode("utf-8") not in raw_bytes
    assert b"Users\\alice\\private.txt" not in raw_bytes

    # Reject mode must fail closed with AirlockViolationError
    with MerkleLedgerStore(":memory:", airlock_mode="reject") as strict_store:
        dag = ExecutionMerkleDAG(run_id="reject-run")
        dag.append_step(
            step_id="reject_step",
            input_data={"secret": synthetic_secret},
            op_spec={"op": "echo"},
            effect_row=("pure",),
            output_data={"ok": True},
        )
        with pytest.raises(AirlockViolationError):
            strict_store.put_run(
                dag,
                step_inputs={0: {"secret": synthetic_secret}},
                step_outputs={0: {"ok": True}},
            )


# ---------------------------------------------------------------------------
# 7. Effect-row-aware memoization
# ---------------------------------------------------------------------------


def test_effect_row_aware_memoization_and_hot_cache_latency() -> None:
    """pure/read_only memoize (<100us hot hit); side effects never memoize unless idempotent=True."""
    assert "pure" in MEMOIZABLE_EFFECT_ROWS
    assert "read_only" in MEMOIZABLE_EFFECT_ROWS
    assert {"fs_write", "net", "process"}.issubset(SIDE_EFFECT_ROWS)

    assert is_memoizable(("pure",)) is True
    assert is_memoizable(("read_only",)) is True
    for side_eff in ("fs_write", "net", "process"):
        assert is_memoizable((side_eff,), idempotent=False) is False
        assert is_memoizable((side_eff,), idempotent=True) is True

    store = MerkleLedgerStore(":memory:", enable_hot_cache=True)
    engine = TimeTravelReplayEngine(store)

    # 7a. pure & read_only steps memoize across 2 runs (1 execution total)
    pure_calls = 0
    ro_calls = 0

    def pure_fn(inp: dict[str, Any]) -> dict[str, Any]:
        nonlocal pure_calls
        pure_calls += 1
        return {"v": inp["x"] + 1}

    def ro_fn(inp: dict[str, Any]) -> dict[str, Any]:
        nonlocal ro_calls
        ro_calls += 1
        return {"v": inp["v"] * 2}

    specs = [
        ReplayStepSpec(
            step_id="s_pure",
            fn=pure_fn,
            op_id="add1",
            effect_row=("pure",),
        ),
        ReplayStepSpec(
            step_id="s_ro",
            fn=ro_fn,
            op_id="mul2",
            effect_row=("read_only",),
            depends_on=("s_pure",),
        ),
    ]

    run1 = engine.record_run(specs, initial_input={"x": 10}, script_id="memo-test", run_id="memo-run-1")
    run2 = engine.record_run(specs, initial_input={"x": 10}, script_id="memo-test", run_id="memo-run-2")
    assert isinstance(run1, RecordedRun)
    assert isinstance(run2, RecordedRun)
    assert pure_calls == 1
    assert ro_calls == 1
    assert run2.step_outputs[1] == {"v": 22}

    # Measure hot-cache hit latency (<100us median)
    n0 = run1.dag.get_by_index(0)
    # Warm once
    warm_hit = store.lookup_memo(n0.op_hash, n0.input_hash, effect_row=("pure",))
    assert isinstance(warm_hit, MemoHit)
    samples_us: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter_ns()
        hit = store.lookup_memo(n0.op_hash, n0.input_hash, effect_row=("pure",))
        dt_us = (time.perf_counter_ns() - t0) / 1000.0
        assert hit is not None
        samples_us.append(dt_us)
    samples_us.sort()
    median_us = samples_us[len(samples_us) // 2]
    assert median_us < 100.0, f"Hot-cache median latency {median_us:.2f}us exceeded 100us"

    # 7b. Side-effecting steps (fs_write, net, process) NEVER memoize by default
    for eff in ("fs_write", "net", "process"):
        calls = 0

        def side_fn(inp: dict[str, Any], _eff: str = eff) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"count": calls, "eff": _eff}

        side_spec = [
            ReplayStepSpec(
                step_id=f"step_{eff}",
                fn=side_fn,
                op_id=f"do_{eff}",
                effect_row=(eff,),
                idempotent=False,
            )
        ]
        engine.record_run(side_spec, initial_input={"k": 1}, run_id=f"se-{eff}-1")
        engine.record_run(side_spec, initial_input={"k": 1}, run_id=f"se-{eff}-2")
        assert calls == 2, f"Non-idempotent {eff} must execute every run"

    # 7c. Side-effecting steps WITH idempotent=True DO memoize
    for eff in ("fs_write", "net", "process"):
        idem_calls = 0

        def idem_fn(inp: dict[str, Any], _eff: str = eff) -> dict[str, Any]:
            nonlocal idem_calls
            idem_calls += 1
            return {"count": idem_calls, "eff": _eff}

        idem_spec = [
            ReplayStepSpec(
                step_id=f"idem_{eff}",
                fn=idem_fn,
                op_id=f"idem_{eff}",
                effect_row=(eff,),
                idempotent=True,
            )
        ]
        engine.record_run(idem_spec, initial_input={"k": 1}, run_id=f"idem-{eff}-1")
        engine.record_run(idem_spec, initial_input={"k": 1}, run_id=f"idem-{eff}-2")
        assert idem_calls == 1, f"Idempotent {eff} should memoize across runs"

    store.close()


# ---------------------------------------------------------------------------
# 8. Time-travel fork & counterfactual replay
# ---------------------------------------------------------------------------


def test_time_travel_linear_fork_and_hmac_receipt() -> None:
    """5-step linear pipeline forked at step 3 reuses 0..2 verbatim and signs receipt."""
    store = MerkleLedgerStore(":memory:")
    engine = TimeTravelReplayEngine(store, signing_key=b"test-ledger-signing-key-v030")

    call_counts = {f"s{i}": 0 for i in range(5)}

    def make_step_fn(idx: int) -> Any:
        def _fn(inp: dict[str, Any]) -> dict[str, Any]:
            call_counts[f"s{idx}"] += 1
            return {"val": inp["val"] + (idx + 1)}

        return _fn

    specs = [
        ReplayStepSpec(
            step_id=f"s{i}",
            fn=make_step_fn(i),
            op_id=f"add_{i + 1}",
            effect_row=("pure",),
            depends_on=(f"s{i - 1}",) if i > 0 else (),
            cost_usd=0.01,
        )
        for i in range(5)
    ]

    orig = engine.record_run(specs, initial_input={"val": 0}, script_id="lin", run_id="linear-orig")
    assert orig.step_outputs[4] == {"val": 15}
    assert all(call_counts[f"s{i}"] == 1 for i in range(5))

    # Reset counters and fork at step 3 with a counterfactual input override
    for k in call_counts:
        call_counts[k] = 0

    forked, receipt = engine.fork_and_replay(
        orig.run_id,
        3,
        specs,
        counterfactual_input={"val": 100},
        new_run_id="linear-fork-3",
    )

    assert isinstance(receipt, TimeTravelDiffReceiptV1)
    assert receipt.schema_version == DIFF_RECEIPT_SCHEMA_VERSION

    # Steps 0..2 reused verbatim (0 calls during replay); only steps 3..4 re-executed
    assert call_counts["s0"] == 0
    assert call_counts["s1"] == 0
    assert call_counts["s2"] == 0
    assert call_counts["s3"] == 1
    assert call_counts["s4"] == 1

    assert receipt.reused_step_indices == [0, 1, 2]
    assert receipt.reexecuted_step_indices == [3, 4]
    assert receipt.outcome_changed is True
    assert receipt.latency_saved_ms >= 0.0
    assert receipt.cost_saved_usd >= 0.03
    assert forked.step_outputs[4] == {"val": 109}

    # Prefix inclusion proofs are present and cryptographically valid against original root
    assert len(receipt.prefix_inclusion_proofs) == 3
    for raw_proof in receipt.prefix_inclusion_proofs:
        proof = MerkleInclusionProof.from_dict(raw_proof)
        assert verify_inclusion_proof(proof, expected_root=orig.dag.root_hash) is True

    # HMAC signature verifies and rejects tampering
    assert receipt.verify_signature(b"test-ledger-signing-key-v030") is True
    assert receipt.verify_signature(b"wrong-key") is False

    tampered_dict = receipt.to_dict()
    tampered_dict["outcome_changed"] = False
    tampered_receipt = TimeTravelDiffReceiptV1.from_dict(tampered_dict)
    assert tampered_receipt.verify_signature(b"test-ledger-signing-key-v030") is False

    store.close()


def test_time_travel_diamond_dag_causal_cone_and_overrides() -> None:
    """Diamond DAG forked at 'left' re-executes ONLY {left, merge}, never {root, right}."""
    store = MerkleLedgerStore(":memory:")
    engine = TimeTravelReplayEngine(store, signing_key=b"diamond-key")

    calls = {"root": 0, "left": 0, "right": 0, "merge": 0}

    def root_fn(inp: dict[str, Any]) -> dict[str, Any]:
        calls["root"] += 1
        return {"base": inp["seed"]}

    def left_fn(inp: dict[str, Any]) -> dict[str, Any]:
        calls["left"] += 1
        return {"left": inp["base"] + 10}

    def right_fn(inp: dict[str, Any]) -> dict[str, Any]:
        calls["right"] += 1
        return {"right": inp["base"] + 20}

    def merge_fn(inp: dict[str, Any]) -> dict[str, Any]:
        calls["merge"] += 1
        return {"sum": inp["left"]["left"] + inp["right"]["right"]}

    specs = [
        ReplayStepSpec(
            step_id="root",
            fn=root_fn,
            op_id="root",
            effect_row=("pure",),
            cost_usd=0.005,
        ),
        ReplayStepSpec(
            step_id="left",
            fn=left_fn,
            op_id="left",
            effect_row=("pure",),
            depends_on=("root",),
            cost_usd=0.008,
        ),
        ReplayStepSpec(
            step_id="right",
            fn=right_fn,
            op_id="right",
            effect_row=("pure",),
            depends_on=("root",),
            cost_usd=0.012,
        ),
        ReplayStepSpec(
            step_id="merge",
            fn=merge_fn,
            op_id="merge",
            effect_row=("pure",),
            depends_on=("left", "right"),
            cost_usd=0.004,
        ),
    ]

    orig = engine.record_run(specs, initial_input={"seed": 5}, script_id="diamond", run_id="diamond-orig")
    assert orig.step_outputs[3] == {"sum": 40}

    # Verify causal_cone on the DAG itself
    cone = orig.dag.causal_cone("left")
    assert {n.step_id for n in cone} == {"left", "merge"}

    for k in calls:
        calls[k] = 0

    # Fork at 'left' (index 1) using override_fn + updated_expr
    def alt_left_fn(inp: dict[str, Any]) -> dict[str, Any]:
        calls["left"] += 1
        return {"left": inp["base"] + 100}

    forked, receipt = engine.fork_and_replay(
        orig.run_id,
        1,
        specs,
        override_fn=alt_left_fn,
        updated_expr={"op": "left_v2", "delta": 100},
        new_run_id="diamond-fork-left",
    )

    assert calls["root"] == 0
    assert calls["right"] == 0
    assert calls["left"] == 1
    assert calls["merge"] == 1
    assert set(receipt.causal_cone_step_ids) == {"left", "merge"}
    assert receipt.reused_step_indices == [0, 2]
    assert receipt.reexecuted_step_indices == [1, 3]
    assert forked.step_outputs[3] == {"sum": 130}
    assert receipt.outcome_changed is True
    assert receipt.latency_saved_ms >= 0.0
    assert receipt.cost_saved_usd >= 0.017  # root (0.005) + right (0.012)

    # diff_runs compares two persisted runs and produces a valid signed receipt
    diff_receipt = engine.diff_runs(orig.run_id, forked.run_id)
    assert isinstance(diff_receipt, TimeTravelDiffReceiptV1)
    assert diff_receipt.outcome_changed is True
    assert diff_receipt.verify_signature(b"diamond-key") is True
    assert any(
        isinstance(d, StepDiff) and d.step_id == "merge" and d.output_changed
        for d in diff_receipt.step_diffs
    )

    store.close()


# ---------------------------------------------------------------------------
# 9. Pack test: merkle-replay.smartscript.json
# ---------------------------------------------------------------------------


def test_merkle_replay_pack_loads_compiles_and_executes() -> None:
    """merkle-replay.smartscript.json loads, compiles, and executes cleanly via DagExecutor."""
    pack_path = _resolve_merkle_replay_pack()
    assert pack_path.is_file(), f"Expected pack manifest at {pack_path}"

    manifest = load_manifest_from_file(pack_path)
    assert manifest.id

    if manifest.expr is not None:
        compiled = compile_expr(manifest.expr)
        assert compiled is not None

    executor = DagExecutor()
    receipt = executor.execute(manifest, context={"input": {"seed": 1}})
    assert receipt is not None
    assert receipt.run_id
