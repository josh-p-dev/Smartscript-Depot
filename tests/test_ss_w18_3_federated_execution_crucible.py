from __future__ import annotations

from pathlib import Path

from smartscript_depot.benchmarks.federated_execution_crucible import (
    FederatedExecutionReceipt,
    build_default_federated_manifest,
    run_federated_execution_crucible,
)
from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.core.executor import DagExecutor

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_federated_crucible_valid_pack_is_deterministic_sha384() -> None:
    manifest = build_default_federated_manifest()
    r1 = run_federated_execution_crucible(
        manifest,
        org_id="org-alpha",
        allowed_orgs={"org-alpha", "org-beta"},
        allowed_packs={"federated-crucible-default"},
        allowed_effects={"read"},
        max_steps=5,
        max_payload_bytes=4096,
    )
    r2 = run_federated_execution_crucible(
        manifest,
        org_id="org-alpha",
        allowed_orgs={"org-alpha", "org-beta"},
        allowed_packs={"federated-crucible-default"},
        allowed_effects={"read"},
        max_steps=5,
        max_payload_bytes=4096,
    )

    assert isinstance(r1, FederatedExecutionReceipt)
    assert r1.passed is True
    assert r1.steps_executed == 3
    assert r1.failure_reason is None
    assert len(r1.verdict_sha384) == 96
    assert r1.verdict_sha384 == r2.verdict_sha384

    payload = r1.to_dict()
    assert payload["passed"] is True
    assert payload["steps_executed"] == 3
    assert payload["verdict_sha384"] == r1.verdict_sha384
    assert payload["verification_tier"] == "unit_verified"


def test_federated_crucible_blocks_unauthorized_org_pack_and_cyclic_dag() -> None:
    manifest = build_default_federated_manifest()

    bad_org = run_federated_execution_crucible(
        manifest,
        org_id="org-evil",
        allowed_orgs={"org-alpha"},
    )
    assert bad_org.passed is False
    assert bad_org.steps_executed == 0
    assert bad_org.failure_reason

    bad_pack = run_federated_execution_crucible(
        manifest,
        org_id="org-alpha",
        allowed_packs={"other-pack"},
    )
    assert bad_pack.passed is False
    assert bad_pack.steps_executed == 0
    assert bad_pack.failure_reason

    cyclic = DagManifest(
        id="cyclic-pack",
        steps=[
            DagNode(id="a", depends_on=["b"]),
            DagNode(id="b", depends_on=["a"]),
        ],
    )
    cyclic_receipt = run_federated_execution_crucible(cyclic, org_id="org-alpha")
    assert cyclic_receipt.passed is False
    assert cyclic_receipt.steps_executed == 0
    assert cyclic_receipt.failure_reason


def test_federated_crucible_blocks_effect_and_bounds_violations() -> None:
    manifest = DagManifest(
        id="effectful-pack",
        steps=[
            DagNode(id="s1", params={"effect": "write"}),
            DagNode(id="s2", params={"effects": ["read", "net"]}, depends_on=["s1"]),
        ],
    )

    bad_effect = run_federated_execution_crucible(
        manifest,
        allowed_effects={"read"},
    )
    assert bad_effect.passed is False
    assert bad_effect.steps_executed == 0
    assert bad_effect.failure_reason

    bad_steps = run_federated_execution_crucible(
        manifest,
        max_steps=1,
    )
    assert bad_steps.passed is False
    assert bad_steps.steps_executed == 0
    assert bad_steps.failure_reason

    bad_payload = run_federated_execution_crucible(
        manifest,
        context={"blob": "x" * 256},
        max_payload_bytes=64,
    )
    assert bad_payload.passed is False
    assert bad_payload.steps_executed == 0
    assert bad_payload.failure_reason


def test_dag_executor_execute_federated_crucible_wiring() -> None:
    executor = DagExecutor(offline=True)
    manifest = build_default_federated_manifest()

    receipt = executor.execute_federated_crucible(
        manifest,
        org_id="org-alpha",
        allowed_orgs={"org-alpha"},
        allowed_effects={"read"},
    )
    assert receipt.passed is True
    assert receipt.steps_executed == 3
    assert len(receipt.verdict_sha384) == 96


def test_repo_hard_invariants() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert loc <= 250

    src_root = REPO_ROOT / "src" / "smartscript_depot"
    forbidden = "fractal" + "pus"
    hits = [
        str(p.relative_to(REPO_ROOT))
        for p in src_root.rglob("*.py")
        if forbidden in p.read_text(encoding="utf-8")
    ]
    assert hits == []
