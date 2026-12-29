"""SQLite WAL-backed Merkle Ledger store with airlock scrubbing and memoization.

Pure Python 3.11+ stdlib implementation providing tamper-evident persistence
for :class:`ExecutionMerkleDAG` runs, effect-row-safe memoization with an
in-process hot cache, and cryptographic inclusion proof verification.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import types
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Self

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,  # noqa: F401
    check_airlock,
)
from smartscript_depot.core.mixins import AirgapSafeMixin
from smartscript_depot.ledger.merkle import (
    ExecutionMerkleDAG,
    MerkleInclusionProof,
    MerkleIntegrityError,
    MerkleNode,
    build_inclusion_proof,
    compute_memo_key,
    normalize_effect_row,
    sha256_digest,
    verify_inclusion_proof,
)

SIDE_EFFECT_ROWS: frozenset[str] = frozenset({"fs_write", "net", "process"})
MEMOIZABLE_EFFECT_ROWS: frozenset[str] = frozenset({"pure", "read_only"})

_SIDE_EFFECT_PREFIXES: tuple[str, ...] = (
    "net:",
    "fs_write:",
    "write:",
    "process:",
    "exec:",
    "shell:",
    "mut:",
)

_SHORT_SECRET_RE = re.compile(r"(?i)(?:sk-|ghp_|gho_|xoxb-|aiza|akia)[A-Za-z0-9_\-]*")
_WIN_HOME_RE = re.compile(r"(?i)[a-z]:\\+users\\+[^\\/\s\"']*")
_POSIX_HOME_RE = re.compile(r"(?i)/(?:users|home)/[^/\s\"']*")


class LedgerTamperError(MerkleIntegrityError):
    """Raised when persisted SQLite ledger rows fail cryptographic integrity checks."""


def _redact_string(text: str) -> str:
    redacted = AirgapSafeMixin.redact_text(text)
    redacted = _SHORT_SECRET_RE.sub("[REDACTED_SECRET]", redacted)
    redacted = _WIN_HOME_RE.sub("<HOME>", redacted)
    redacted = _POSIX_HOME_RE.sub("<HOME>", redacted)
    return redacted


def _redact_recursive(value: Any) -> Any:
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, dict):
        return {
            (_redact_string(k) if isinstance(k, str) else k): _redact_recursive(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_recursive(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_recursive(item) for item in value)
    return value


def _check_airlock_recursive(value: Any) -> None:
    if isinstance(value, str):
        check_airlock(value)
        return
    if isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(k, str):
                check_airlock(k)
            _check_airlock_recursive(v)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_airlock_recursive(item)


def scrub_for_persistence(
    value: Any,
    *,
    mode: Literal["redact", "reject"] = "redact",
) -> Any:
    """Scrub secrets and host user paths from *value* before SQLite persistence.

    In ``mode="reject"``, raises :class:`AirlockViolationError` on any violation.
    In ``mode="redact"``, recursively redacts strings (including dict keys) and
    performs a final fail-closed :func:`check_airlock` verification.
    """
    if mode not in ("redact", "reject"):
        raise ValueError(f"Invalid airlock mode {mode!r}; expected 'redact' or 'reject'")

    if mode == "reject":
        _check_airlock_recursive(value)
        check_airlock(json.dumps(value, sort_keys=True, default=str))
        return value

    scrubbed = _redact_recursive(value)
    if isinstance(scrubbed, str):
        check_airlock(scrubbed)
    check_airlock(json.dumps(scrubbed, sort_keys=True, default=str))
    return scrubbed


def is_memoizable(
    effect_row: Sequence[str] | str | None,
    *,
    idempotent: bool = False,
) -> bool:
    """Return ``True`` iff an operation with *effect_row* may be safely memoized.

    Side-effecting operations (``fs_write``, ``net``, ``process``, and their
    prefixed variants) are NEVER memoized unless ``idempotent is True``.
    Unknown effects fail closed to ``bool(idempotent)``.
    """
    normalized = normalize_effect_row(effect_row)
    for eff in normalized:
        lowered = str(eff).strip().lower()
        if lowered in SIDE_EFFECT_ROWS or lowered.startswith(_SIDE_EFFECT_PREFIXES):
            if idempotent is not True:
                return False
        elif lowered in MEMOIZABLE_EFFECT_ROWS or lowered.startswith("read:"):
            continue
        else:
            if idempotent is not True:
                return False
    return True


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class MemoHit:
    """Verified memoization hit returned by :meth:`MerkleLedgerStore.lookup_memo`."""

    memo_key: str
    node_hash: str
    run_id: str
    step_id: str
    op_hash: str
    input_hash: str
    output_hash: str
    output_value: Any
    effect_row: tuple[str, ...]
    idempotent: bool
    merkle_root: str
    inclusion_proof: MerkleInclusionProof | None = None
    provenance: str = "merkle_memo_hit"
    latency_saved_ms: float = 0.0
    cost_saved_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "memo_key": self.memo_key,
            "node_hash": self.node_hash,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "op_hash": self.op_hash,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "output_value": self.output_value,
            "effect_row": list(self.effect_row),
            "idempotent": self.idempotent,
            "merkle_root": self.merkle_root,
            "inclusion_proof": (
                self.inclusion_proof.to_dict() if self.inclusion_proof is not None else None
            ),
            "provenance": self.provenance,
            "latency_saved_ms": self.latency_saved_ms,
            "cost_saved_usd": self.cost_saved_usd,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MemoHit:
        raw_proof = data.get("inclusion_proof")
        proof = (
            MerkleInclusionProof.from_dict(raw_proof)
            if isinstance(raw_proof, Mapping)
            else None
        )
        return cls(
            memo_key=str(data["memo_key"]),
            node_hash=str(data["node_hash"]),
            run_id=str(data["run_id"]),
            step_id=str(data["step_id"]),
            op_hash=str(data["op_hash"]),
            input_hash=str(data["input_hash"]),
            output_hash=str(data["output_hash"]),
            output_value=data.get("output_value"),
            effect_row=tuple(str(e) for e in data.get("effect_row", ())),
            idempotent=bool(data.get("idempotent", False)),
            merkle_root=str(data["merkle_root"]),
            inclusion_proof=proof,
            provenance=str(data.get("provenance", "merkle_memo_hit")),
            latency_saved_ms=float(data.get("latency_saved_ms", 0.0)),
            cost_saved_usd=float(data.get("cost_saved_usd", 0.0)),
        )


@dataclass(frozen=True)
class StoredRunRecord:
    """Metadata summary for a persisted execution DAG run."""

    run_id: str
    script_id: str
    root_hash: str
    parent_run_id: str | None = None
    fork_step_index: int | None = None
    created_utc: str = ""
    node_count: int = 0
    total_latency_ms: float = 0.0
    total_cost_usd: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "script_id": self.script_id,
            "root_hash": self.root_hash,
            "parent_run_id": self.parent_run_id,
            "fork_step_index": self.fork_step_index,
            "created_utc": self.created_utc,
            "node_count": self.node_count,
            "total_latency_ms": self.total_latency_ms,
            "total_cost_usd": self.total_cost_usd,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StoredRunRecord:
        fork_idx = data.get("fork_step_index")
        return cls(
            run_id=str(data["run_id"]),
            script_id=str(data.get("script_id", "")),
            root_hash=str(data["root_hash"]),
            parent_run_id=(
                str(data["parent_run_id"])
                if data.get("parent_run_id") is not None
                else None
            ),
            fork_step_index=int(fork_idx) if fork_idx is not None else None,
            created_utc=str(data.get("created_utc", "")),
            node_count=int(data.get("node_count", 0)),
            total_latency_ms=float(data.get("total_latency_ms", 0.0)),
            total_cost_usd=float(data.get("total_cost_usd", 0.0)),
            metadata=dict(data.get("metadata") or {}),
        )


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    script_id TEXT NOT NULL,
    root_hash TEXT NOT NULL,
    parent_run_id TEXT,
    fork_step_index INTEGER,
    created_utc TEXT NOT NULL,
    node_count INTEGER NOT NULL,
    total_latency_ms REAL NOT NULL,
    total_cost_usd REAL NOT NULL,
    metadata_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    run_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    node_hash TEXT NOT NULL,
    step_id TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    op_hash TEXT NOT NULL,
    effect_row_json TEXT NOT NULL,
    output_hash TEXT NOT NULL,
    parent_hashes_json TEXT NOT NULL,
    idempotent INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    cost_usd REAL NOT NULL,
    provenance TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    input_json TEXT,
    output_json TEXT,
    stored_output_hash TEXT NOT NULL,
    PRIMARY KEY (run_id, step_index),
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS memo_entries (
    memo_key TEXT PRIMARY KEY,
    node_hash TEXT NOT NULL,
    run_id TEXT NOT NULL,
    step_id TEXT NOT NULL,
    op_hash TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output_hash TEXT NOT NULL,
    stored_output_hash TEXT NOT NULL,
    output_json TEXT NOT NULL,
    effect_row_json TEXT NOT NULL,
    idempotent INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    cost_usd REAL NOT NULL,
    created_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_node_hash ON nodes(node_hash);
CREATE INDEX IF NOT EXISTS idx_runs_script_created ON runs(script_id, created_utc);
CREATE INDEX IF NOT EXISTS idx_memo_op_input ON memo_entries(op_hash, input_hash);
"""


def _is_memory_db(db_path: str) -> bool:
    return db_path == ":memory:" or db_path.startswith("file::memory:")


class MerkleLedgerStore:
    """Thread-safe SQLite WAL store for Merkle execution DAGs and memoization."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        airlock_mode: Literal["redact", "reject"] = "redact",
        enable_hot_cache: bool = True,
    ) -> None:
        if airlock_mode not in ("redact", "reject"):
            raise ValueError(
                f"Invalid airlock_mode {airlock_mode!r}; expected 'redact' or 'reject'"
            )

        self._db_path = str(db_path)
        self._airlock_mode: Literal["redact", "reject"] = airlock_mode
        self._enable_hot_cache = bool(enable_hot_cache)
        self._lock = threading.RLock()
        self._hot_cache: dict[str, MemoHit] = {}

        if not _is_memory_db(self._db_path):
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            self._db_path,
            check_same_thread=False,
            timeout=5.0,
        )
        self._conn.row_factory = sqlite3.Row

        with self._lock:
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            if not _is_memory_db(self._db_path):
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA_SQL)

    @property
    def db_path(self) -> str:
        return self._db_path

    @property
    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row is not None else ""

    def close(self) -> None:
        with self._lock:
            self._hot_cache.clear()
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: types.TracebackType | None,
    ) -> None:
        self.close()

    def put_run(
        self,
        dag: ExecutionMerkleDAG,
        *,
        script_id: str = "",
        step_inputs: Mapping[int, Any] | None = None,
        step_outputs: Mapping[int, Any] | None = None,
        parent_run_id: str | None = None,
        fork_step_index: int | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> StoredRunRecord:
        """Persist a verified :class:`ExecutionMerkleDAG` and memoizable outputs."""
        dag.assert_integrity()

        scrubbed_meta = scrub_for_persistence(
            dict(metadata or {}),
            mode=self._airlock_mode,
        )
        inputs_map = step_inputs or {}
        outputs_map = step_outputs or {}

        scrubbed_inputs: dict[int, Any] = {}
        scrubbed_outputs: dict[int, Any] = {}
        scrubbed_node_metas: dict[int, Any] = {}

        for node in dag.nodes:
            idx = node.step_index
            if idx in inputs_map:
                scrubbed_inputs[idx] = scrub_for_persistence(
                    inputs_map[idx],
                    mode=self._airlock_mode,
                )
            if idx in outputs_map:
                scrubbed_outputs[idx] = scrub_for_persistence(
                    outputs_map[idx],
                    mode=self._airlock_mode,
                )
            scrubbed_node_metas[idx] = scrub_for_persistence(
                dict(node.metadata),
                mode=self._airlock_mode,
            )

        created_utc = _utc_now_iso()
        root_hash = dag.root_hash
        node_count = len(dag)
        total_latency_ms = sum(float(n.latency_ms) for n in dag.nodes)
        total_cost_usd = sum(float(n.cost_usd) for n in dag.nodes)

        record = StoredRunRecord(
            run_id=dag.run_id,
            script_id=str(script_id),
            root_hash=root_hash,
            parent_run_id=parent_run_id,
            fork_step_index=fork_step_index,
            created_utc=created_utc,
            node_count=node_count,
            total_latency_ms=total_latency_ms,
            total_cost_usd=total_cost_usd,
            metadata=dict(scrubbed_meta),
        )

        new_hot_hits: list[MemoHit] = []

        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO runs (
                        run_id, script_id, root_hash, parent_run_id,
                        fork_step_index, created_utc, node_count,
                        total_latency_ms, total_cost_usd, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.run_id,
                        record.script_id,
                        record.root_hash,
                        record.parent_run_id,
                        record.fork_step_index,
                        record.created_utc,
                        record.node_count,
                        record.total_latency_ms,
                        record.total_cost_usd,
                        _canonical_json(record.metadata),
                    ),
                )

                for node in dag.nodes:
                    idx = node.step_index
                    has_input = idx in scrubbed_inputs
                    has_output = idx in scrubbed_outputs
                    input_json = _canonical_json(scrubbed_inputs[idx]) if has_input else None
                    output_json = _canonical_json(scrubbed_outputs[idx]) if has_output else None
                    stored_output_hash = (
                        sha256_digest(scrubbed_outputs[idx])
                        if has_output
                        else node.output_hash
                    )

                    self._conn.execute(
                        """
                        INSERT INTO nodes (
                            run_id, step_index, node_hash, step_id,
                            input_hash, op_hash, effect_row_json, output_hash,
                            parent_hashes_json, idempotent, latency_ms, cost_usd,
                            provenance, metadata_json, input_json, output_json,
                            stored_output_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            dag.run_id,
                            idx,
                            node.node_hash,
                            node.step_id,
                            node.input_hash,
                            node.op_hash,
                            _canonical_json(list(node.effect_row)),
                            node.output_hash,
                            _canonical_json(list(node.parent_hashes)),
                            1 if node.idempotent else 0,
                            float(node.latency_ms),
                            float(node.cost_usd),
                            node.provenance,
                            _canonical_json(scrubbed_node_metas[idx]),
                            input_json,
                            output_json,
                            stored_output_hash,
                        ),
                    )

                    if has_output and is_memoizable(
                        node.effect_row,
                        idempotent=node.idempotent,
                    ):
                        memo_key = compute_memo_key(node.op_hash, node.input_hash)
                        assert output_json is not None
                        self._conn.execute(
                            """
                            INSERT OR REPLACE INTO memo_entries (
                                memo_key, node_hash, run_id, step_id,
                                op_hash, input_hash, output_hash,
                                stored_output_hash, output_json,
                                effect_row_json, idempotent, merkle_root,
                                latency_ms, cost_usd, created_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                memo_key,
                                node.node_hash,
                                dag.run_id,
                                node.step_id,
                                node.op_hash,
                                node.input_hash,
                                node.output_hash,
                                stored_output_hash,
                                output_json,
                                _canonical_json(list(node.effect_row)),
                                1 if node.idempotent else 0,
                                root_hash,
                                float(node.latency_ms),
                                float(node.cost_usd),
                                created_utc,
                            ),
                        )
                        new_hot_hits.append(
                            MemoHit(
                                memo_key=memo_key,
                                node_hash=node.node_hash,
                                run_id=dag.run_id,
                                step_id=node.step_id,
                                op_hash=node.op_hash,
                                input_hash=node.input_hash,
                                output_hash=node.output_hash,
                                output_value=scrubbed_outputs[idx],
                                effect_row=tuple(node.effect_row),
                                idempotent=bool(node.idempotent),
                                merkle_root=root_hash,
                                inclusion_proof=None,
                                provenance="merkle_memo_hit",
                                latency_saved_ms=float(node.latency_ms),
                                cost_saved_usd=float(node.cost_usd),
                            )
                        )

            if self._enable_hot_cache:
                for hit in new_hot_hits:
                    self._hot_cache[hit.memo_key] = hit

        return record

    def put_memo(
        self,
        *,
        node: MerkleNode,
        run_id: str,
        merkle_root: str,
        output_value: Any,
    ) -> bool:
        """Persist a single memoization entry if *node* is memoizable."""
        if not is_memoizable(node.effect_row, idempotent=node.idempotent):
            return False

        node.assert_valid()
        scrubbed_output = scrub_for_persistence(
            output_value,
            mode=self._airlock_mode,
        )
        output_json = _canonical_json(scrubbed_output)
        stored_output_hash = sha256_digest(scrubbed_output)
        memo_key = compute_memo_key(node.op_hash, node.input_hash)
        created_utc = _utc_now_iso()

        hit = MemoHit(
            memo_key=memo_key,
            node_hash=node.node_hash,
            run_id=str(run_id),
            step_id=node.step_id,
            op_hash=node.op_hash,
            input_hash=node.input_hash,
            output_hash=node.output_hash,
            output_value=scrubbed_output,
            effect_row=tuple(node.effect_row),
            idempotent=bool(node.idempotent),
            merkle_root=str(merkle_root),
            inclusion_proof=None,
            provenance="merkle_memo_hit",
            latency_saved_ms=float(node.latency_ms),
            cost_saved_usd=float(node.cost_usd),
        )

        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO memo_entries (
                        memo_key, node_hash, run_id, step_id,
                        op_hash, input_hash, output_hash,
                        stored_output_hash, output_json,
                        effect_row_json, idempotent, merkle_root,
                        latency_ms, cost_usd, created_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        memo_key,
                        node.node_hash,
                        str(run_id),
                        node.step_id,
                        node.op_hash,
                        node.input_hash,
                        node.output_hash,
                        stored_output_hash,
                        output_json,
                        _canonical_json(list(node.effect_row)),
                        1 if node.idempotent else 0,
                        str(merkle_root),
                        float(node.latency_ms),
                        float(node.cost_usd),
                        created_utc,
                    ),
                )
            if self._enable_hot_cache:
                self._hot_cache[memo_key] = hit

        return True

    def lookup_memo(
        self,
        op_hash: str,
        input_hash: str,
        *,
        effect_row: Sequence[str] | str = ("read_only",),
        idempotent: bool = False,
        include_proof: bool = False,
        verify_integrity: bool = True,
        bypass_hot_cache: bool = False,
    ) -> MemoHit | None:
        """Look up a verified memoized output by ``(op_hash, input_hash)``."""
        if not is_memoizable(effect_row, idempotent=idempotent):
            return None

        memo_key = compute_memo_key(op_hash, input_hash)

        with self._lock:
            if (
                self._enable_hot_cache
                and not bypass_hot_cache
                and not include_proof
                and memo_key in self._hot_cache
            ):
                cached = self._hot_cache[memo_key]
                if is_memoizable(cached.effect_row, idempotent=cached.idempotent):
                    return cached
                return None

            row = self._conn.execute(
                "SELECT * FROM memo_entries WHERE memo_key = ?",
                (memo_key,),
            ).fetchone()
            if row is None:
                return None

            try:
                output_value = json.loads(row["output_json"])
            except json.JSONDecodeError as exc:
                raise LedgerTamperError(
                    f"Corrupted output_json for memo_key={memo_key}"
                ) from exc

            if verify_integrity:
                if row["op_hash"] != op_hash or row["input_hash"] != input_hash:
                    raise LedgerTamperError(
                        f"Memo entry op/input hash mismatch for memo_key={memo_key}"
                    )
                actual_hash = sha256_digest(output_value)
                if actual_hash != row["stored_output_hash"]:
                    raise LedgerTamperError(
                        f"Tampered output_json detected for memo_key={memo_key}: "
                        f"expected {row['stored_output_hash']}, got {actual_hash}"
                    )

            stored_effect_row = tuple(json.loads(row["effect_row_json"]))
            stored_idempotent = bool(row["idempotent"])
            if not is_memoizable(stored_effect_row, idempotent=stored_idempotent):
                return None

            proof: MerkleInclusionProof | None = None
            if include_proof:
                node_rows = self._conn.execute(
                    "SELECT step_index, node_hash FROM nodes "
                    "WHERE run_id = ? ORDER BY step_index ASC",
                    (row["run_id"],),
                ).fetchall()
                leaf_hashes = [str(r["node_hash"]) for r in node_rows]
                target_hash = str(row["node_hash"])
                if target_hash not in leaf_hashes:
                    raise LedgerTamperError(
                        f"Node {target_hash} missing from run {row['run_id']} "
                        f"during inclusion proof construction"
                    )
                leaf_index = leaf_hashes.index(target_hash)
                proof = build_inclusion_proof(leaf_hashes, leaf_index)
                if not verify_inclusion_proof(
                    proof,
                    expected_root=str(row["merkle_root"]),
                ):
                    raise LedgerTamperError(
                        f"Inclusion proof verification failed for memo_key={memo_key}"
                    )

            base_hit = MemoHit(
                memo_key=memo_key,
                node_hash=str(row["node_hash"]),
                run_id=str(row["run_id"]),
                step_id=str(row["step_id"]),
                op_hash=str(row["op_hash"]),
                input_hash=str(row["input_hash"]),
                output_hash=str(row["output_hash"]),
                output_value=output_value,
                effect_row=stored_effect_row,
                idempotent=stored_idempotent,
                merkle_root=str(row["merkle_root"]),
                inclusion_proof=None,
                provenance="merkle_memo_hit",
                latency_saved_ms=float(row["latency_ms"]),
                cost_saved_usd=float(row["cost_usd"]),
            )

            if self._enable_hot_cache and verify_integrity:
                self._hot_cache[memo_key] = base_hit

            if proof is not None:
                return MemoHit(
                    memo_key=base_hit.memo_key,
                    node_hash=base_hit.node_hash,
                    run_id=base_hit.run_id,
                    step_id=base_hit.step_id,
                    op_hash=base_hit.op_hash,
                    input_hash=base_hit.input_hash,
                    output_hash=base_hit.output_hash,
                    output_value=base_hit.output_value,
                    effect_row=base_hit.effect_row,
                    idempotent=base_hit.idempotent,
                    merkle_root=base_hit.merkle_root,
                    inclusion_proof=proof,
                    provenance=base_hit.provenance,
                    latency_saved_ms=base_hit.latency_saved_ms,
                    cost_saved_usd=base_hit.cost_saved_usd,
                )

            return base_hit

    @staticmethod
    def _row_to_run_record(row: sqlite3.Row) -> StoredRunRecord:
        return StoredRunRecord(
            run_id=str(row["run_id"]),
            script_id=str(row["script_id"]),
            root_hash=str(row["root_hash"]),
            parent_run_id=(
                str(row["parent_run_id"])
                if row["parent_run_id"] is not None
                else None
            ),
            fork_step_index=(
                int(row["fork_step_index"])
                if row["fork_step_index"] is not None
                else None
            ),
            created_utc=str(row["created_utc"]),
            node_count=int(row["node_count"]),
            total_latency_ms=float(row["total_latency_ms"]),
            total_cost_usd=float(row["total_cost_usd"]),
            metadata=dict(json.loads(row["metadata_json"])),
        )

    def get_run(
        self,
        run_id: str,
        *,
        verify: bool = True,
    ) -> tuple[StoredRunRecord, ExecutionMerkleDAG, dict[int, Any], dict[int, Any]] | None:
        """Load a persisted run, its DAG, and scrubbed step inputs/outputs."""
        with self._lock:
            run_row = self._conn.execute(
                "SELECT * FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if run_row is None:
                return None

            record = self._row_to_run_record(run_row)
            node_rows = self._conn.execute(
                "SELECT * FROM nodes WHERE run_id = ? ORDER BY step_index ASC",
                (run_id,),
            ).fetchall()

        nodes: list[MerkleNode] = []
        step_inputs: dict[int, Any] = {}
        step_outputs: dict[int, Any] = {}

        for row in node_rows:
            step_index = int(row["step_index"])
            node = MerkleNode(
                step_index=step_index,
                step_id=str(row["step_id"]),
                input_hash=str(row["input_hash"]),
                op_hash=str(row["op_hash"]),
                effect_row=tuple(json.loads(row["effect_row_json"])),
                output_hash=str(row["output_hash"]),
                parent_hashes=tuple(json.loads(row["parent_hashes_json"])),
                node_hash=str(row["node_hash"]),
                idempotent=bool(row["idempotent"]),
                latency_ms=float(row["latency_ms"]),
                cost_usd=float(row["cost_usd"]),
                provenance=str(row["provenance"]),
                metadata=dict(json.loads(row["metadata_json"])),
            )
            nodes.append(node)

            if row["input_json"] is not None:
                try:
                    step_inputs[step_index] = json.loads(row["input_json"])
                except json.JSONDecodeError as exc:
                    raise LedgerTamperError(
                        f"Corrupted input_json for run={run_id} step={step_index}"
                    ) from exc

            if row["output_json"] is not None:
                try:
                    parsed_output = json.loads(row["output_json"])
                except json.JSONDecodeError as exc:
                    raise LedgerTamperError(
                        f"Corrupted output_json for run={run_id} step={step_index}"
                    ) from exc
                if verify:
                    actual_hash = sha256_digest(parsed_output)
                    if actual_hash != str(row["stored_output_hash"]):
                        raise LedgerTamperError(
                            f"Tampered output_json for run={run_id} step={step_index}: "
                            f"expected {row['stored_output_hash']}, got {actual_hash}"
                        )
                step_outputs[step_index] = parsed_output

        dag = ExecutionMerkleDAG(run_id=run_id, nodes=nodes, verify=False)

        if verify:
            try:
                dag.assert_integrity()
            except MerkleIntegrityError as exc:
                raise LedgerTamperError(str(exc)) from exc

            if len(dag) != record.node_count:
                raise LedgerTamperError(
                    f"Node count mismatch for run={run_id}: "
                    f"expected {record.node_count}, got {len(dag)}"
                )
            if dag.root_hash != record.root_hash:
                raise LedgerTamperError(
                    f"Root hash mismatch for run={run_id}: "
                    f"expected {record.root_hash}, got {dag.root_hash}"
                )

        return record, dag, step_inputs, step_outputs

    def get_run_record(self, run_id: str) -> StoredRunRecord | None:
        """Return only the :class:`StoredRunRecord` metadata for *run_id*."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            return self._row_to_run_record(row) if row is not None else None

    def list_runs(
        self,
        *,
        script_id: str | None = None,
        limit: int = 100,
    ) -> list[StoredRunRecord]:
        """List persisted run records ordered newest-first."""
        with self._lock:
            if script_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM runs WHERE script_id = ? "
                    "ORDER BY created_utc DESC LIMIT ?",
                    (script_id, int(limit)),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM runs ORDER BY created_utc DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            return [self._row_to_run_record(r) for r in rows]

    def export_run_bundle(
        self,
        run_id: str,
        *,
        verify: bool = True,
    ) -> dict[str, Any]:
        """Export a self-contained JSON-serializable bundle with inclusion proofs."""
        loaded = self.get_run(run_id, verify=verify)
        if loaded is None:
            raise KeyError(f"Run not found: {run_id}")
        record, dag, step_inputs, step_outputs = loaded
        inclusion_proofs = [
            dag.build_inclusion_proof(i).to_dict()
            for i in range(len(dag))
        ]
        return {
            "record": record.to_dict(),
            "dag": dag.to_dict(),
            "inclusion_proofs": inclusion_proofs,
            "step_inputs": {str(k): v for k, v in step_inputs.items()},
            "step_outputs": {str(k): v for k, v in step_outputs.items()},
        }

    def stats(self) -> dict[str, Any]:
        """Return table row counts, active journal mode, and hot cache size."""
        with self._lock:
            runs_count = int(
                self._conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            )
            nodes_count = int(
                self._conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
            )
            memo_count = int(
                self._conn.execute("SELECT COUNT(*) FROM memo_entries").fetchone()[0]
            )
            return {
                "runs": runs_count,
                "nodes": nodes_count,
                "memo_entries": memo_count,
                "journal_mode": self.journal_mode,
                "hot_cache_size": len(self._hot_cache),
            }


__all__ = [
    "MEMOIZABLE_EFFECT_ROWS",
    "SIDE_EFFECT_ROWS",
    "LedgerTamperError",
    "MemoHit",
    "MerkleLedgerStore",
    "StoredRunRecord",
    "is_memoizable",
    "scrub_for_persistence",
]
