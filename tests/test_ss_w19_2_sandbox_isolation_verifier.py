"""Behavioral and adversarial tests for deterministic sandbox isolation verifier."""

from __future__ import annotations

import datetime

from smartscript_depot.verification import sandbox_capability_analyzer
from smartscript_depot.verification.sandbox_isolation_verifier import (
    IsolationVerificationReceipt,
    IsolationViolation,
    SandboxIsolationProfile,
    verify_sandbox_isolation,
)

SHA384_HEX_LEN = 96


def test_least_privilege_read_only_profile_passes() -> None:
    profile = SandboxIsolationProfile(
        declared_effects=("read_only",),
        allowed_read_paths=("/workspace/project/src", "README.md"),
        workspace_root="/workspace/project",
        read_only=True,
    )
    receipt = verify_sandbox_isolation(profile)
    assert isinstance(receipt, IsolationVerificationReceipt)
    assert receipt.isolated is True
    assert receipt.violations == ()
    assert receipt.violation_codes == ()
    assert len(receipt.digest) == SHA384_HEX_LEN
    assert receipt.digest == verify_sandbox_isolation(profile).digest
    parsed_ts = datetime.datetime.fromisoformat(receipt.verified_at_utc)
    assert parsed_ts.tzinfo is not None

    as_dict = receipt.to_dict()
    assert as_dict["isolated"] is True
    assert as_dict["violations"] == []
    assert as_dict["violation_codes"] == []
    assert as_dict["digest"] == receipt.digest


def test_workspace_scoped_fs_write_profile_passes() -> None:
    profile = SandboxIsolationProfile(
        declared_effects=("fs_write",),
        allowed_read_paths=("/workspace/project/src",),
        allowed_write_paths=("/workspace/project/out",),
        workspace_root="/workspace/project",
        read_only=False,
    )
    receipt = verify_sandbox_isolation(profile)
    assert receipt.isolated is True
    assert receipt.violations == ()
    assert len(receipt.digest) == SHA384_HEX_LEN


def test_workspace_scoped_egress_host_passes() -> None:
    profile = SandboxIsolationProfile(
        declared_effects=("net",),
        allowed_read_paths=("/workspace/project/src",),
        allow_network_egress=True,
        allowed_egress_hosts=("api.example.com",),
        workspace_root="/workspace/project",
    )
    receipt = verify_sandbox_isolation(profile)
    assert receipt.isolated is True
    assert receipt.violations == ()


def test_path_traversal_and_host_root_escape_fail_closed() -> None:
    synthetic_win_root = "C" + ":\\" + "Windows"
    profile = SandboxIsolationProfile(
        declared_effects=("read_only",),
        allowed_read_paths=(
            "/workspace/project/../secret",
            "/etc/passwd",
            "/",
            synthetic_win_root,
            "/other/workspace/data",
        ),
        workspace_root="/workspace/project",
        read_only=True,
    )
    receipt = verify_sandbox_isolation(profile)
    assert receipt.isolated is False
    codes = set(receipt.violation_codes)
    assert "PATH_TRAVERSAL_ESCAPE" in codes
    assert "HOST_ROOT_PATH_ESCAPE" in codes
    assert "PATH_OUTSIDE_WORKSPACE" in codes


def test_toxic_capability_pairs_fail_closed() -> None:
    p1 = SandboxIsolationProfile(
        declared_effects=("fs_write", "net"),
        allowed_write_paths=("/workspace/project/out",),
        allow_network_egress=True,
        allowed_egress_hosts=("api.example.com",),
        workspace_root="/workspace/project",
    )
    r1 = verify_sandbox_isolation(p1)
    assert r1.isolated is False
    assert "TOXIC_PAIR_FS_WRITE_NET" in r1.violation_codes

    p2 = SandboxIsolationProfile(
        declared_effects=("secret_access", "net"),
        allow_network_egress=True,
        allowed_egress_hosts=("api.example.com",),
        workspace_root="/workspace/project",
    )
    r2 = verify_sandbox_isolation(p2)
    assert r2.isolated is False
    assert "TOXIC_PAIR_SECRET_NET" in r2.violation_codes

    p3 = SandboxIsolationProfile(
        declared_effects=("process", "secret_access"),
        workspace_root="/workspace/project",
    )
    r3 = verify_sandbox_isolation(p3)
    assert r3.isolated is False
    assert "TOXIC_PAIR_PROCESS_SECRET" in r3.violation_codes


def test_privilege_escalation_dynamic_escape_and_unknown_capability_fail_closed() -> None:
    profile = SandboxIsolationProfile(
        declared_effects=("read_only", "root_shell", ""),
        allow_privilege_escalation=True,
        allow_dynamic_escape=True,
        workspace_root="",
    )
    receipt = verify_sandbox_isolation(profile)
    assert receipt.isolated is False
    codes = set(receipt.violation_codes)
    assert "UNKNOWN_CAPABILITY" in codes
    assert "MALFORMED_CAPABILITY" in codes
    assert "MISSING_WORKSPACE_CONFINEMENT" in codes
    assert "PRIVILEGE_ESCALATION_FORBIDDEN" in codes
    assert "DYNAMIC_ESCAPE_FORBIDDEN" in codes


def test_read_only_write_and_network_boundary_violations_fail_closed() -> None:
    ro_conflict = SandboxIsolationProfile(
        declared_effects=("read_only", "fs_write"),
        allowed_write_paths=("/workspace/project/out",),
        workspace_root="/workspace/project",
        read_only=True,
    )
    r_ro = verify_sandbox_isolation(ro_conflict)
    assert r_ro.isolated is False
    assert "READ_ONLY_WRITE_BOUNDARY_VIOLATION" in r_ro.violation_codes

    unscoped_write = SandboxIsolationProfile(
        declared_effects=("fs_write",),
        allowed_write_paths=(),
        workspace_root="/workspace/project",
    )
    r_unscoped = verify_sandbox_isolation(unscoped_write)
    assert r_unscoped.isolated is False
    assert "UNSCOPED_FS_WRITE" in r_unscoped.violation_codes

    undeclared_write = SandboxIsolationProfile(
        declared_effects=("read_only",),
        allowed_write_paths=("/workspace/project/out",),
        workspace_root="/workspace/project",
    )
    r_undeclared = verify_sandbox_isolation(undeclared_write)
    assert r_undeclared.isolated is False
    assert "UNDECLARED_FS_WRITE" in r_undeclared.violation_codes

    wildcard_net = SandboxIsolationProfile(
        declared_effects=("net",),
        allow_network_egress=True,
        allowed_egress_hosts=("*",),
        workspace_root="/workspace/project",
    )
    r_net = verify_sandbox_isolation(wildcard_net)
    assert r_net.isolated is False
    assert "UNRESTRICTED_NETWORK_EGRESS" in r_net.violation_codes

    undeclared_net = SandboxIsolationProfile(
        declared_effects=("read_only",),
        allow_network_egress=True,
        allowed_egress_hosts=("api.example.com",),
        workspace_root="/workspace/project",
    )
    r_unet = verify_sandbox_isolation(undeclared_net)
    assert r_unet.isolated is False
    assert "UNDECLARED_NETWORK_EGRESS" in r_unet.violation_codes


def test_sandbox_capability_analyzer_reexports_isolation_verifier() -> None:
    assert sandbox_capability_analyzer.SandboxIsolationProfile is SandboxIsolationProfile
    assert sandbox_capability_analyzer.IsolationViolation is IsolationViolation
    assert sandbox_capability_analyzer.IsolationVerificationReceipt is IsolationVerificationReceipt
    assert sandbox_capability_analyzer.verify_sandbox_isolation is verify_sandbox_isolation

    profile = sandbox_capability_analyzer.SandboxIsolationProfile(
        declared_effects=("read_only",),
        allowed_read_paths=("/workspace/project/src",),
        workspace_root="/workspace/project",
        read_only=True,
    )
    receipt = sandbox_capability_analyzer.verify_sandbox_isolation(profile)
    assert receipt.isolated is True
