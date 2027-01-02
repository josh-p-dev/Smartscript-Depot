"""Adversarial cross-OS path and cloud-metadata egress tests for sandbox isolation verifier."""

from __future__ import annotations

import ipaddress

import pytest

from smartscript_depot.verification.sandbox_isolation_verifier import (
    SandboxIsolationProfile,
    verify_sandbox_isolation,
)

_BS = chr(92)
_FS = "/"
_SHA384_HEX_LEN = 96
_UNSPECIFIED_V4 = str(ipaddress.IPv4Address(0))


def _unc_paths() -> list[str]:
    return [
        _BS * 2 + "fileserver" + _BS + "share",
        _BS * 2 + "fileserver" + _BS + "share" + _BS + "secret.txt",
        _FS * 2 + "fileserver" + _FS + "share",
        _FS * 2 + "fileserver" + _FS + "share" + _FS + "secret.txt",
        _BS + _FS + "fileserver" + _FS + "share",
        _FS + _BS + "fileserver" + _BS + "share",
        _FS + _BS + "192.0.2.10" + _BS + "c$",
        _BS * 2,
        _FS * 2,
    ]


def _device_paths() -> list[str]:
    win_drive_target = "C" + ":" + _BS + "Windows" + _BS + "System32"
    return [
        _BS * 2 + "?" + _BS + win_drive_target,
        _BS * 2 + "." + _BS + "PhysicalDrive0",
        _FS * 2 + "?" + _FS + "C:" + _FS + "Windows",
        _FS * 2 + "." + _FS + "pipe" + _FS + "docker_engine",
        _BS + _FS + "?" + _BS + "C:" + _BS + "secret",
        _FS + _BS + "." + _FS + "pipe" + _FS + "named",
        _BS * 2 + "?" + _BS + "UNC" + _BS + "server" + _BS + "share",
        _BS + "??" + _BS + win_drive_target,
        _FS + "Device" + _FS + "Harddisk0",
    ]


def _windows_system_paths() -> list[str]:
    return [
        "c" + ":/windows",
        "C" + ":" + _BS + "Windows" + _BS + "System32" + _BS + "cmd.exe",
        "d" + ":/SYSWOW64/drivers",
        "C" + ":" + _BS + "ProgramData" + _BS + "Microsoft",
        _FS + "Windows" + _FS + "System32",
        _FS + "Program Files (x86)" + _FS + "App",
        "Windows" + _BS + "System32" + _BS + "config" + _BS + "SAM",
        "system32" + _FS + "drivers" + _FS + "etc" + _FS + "hosts",
        "SysWOW64" + _BS + "kernel32.dll",
        "programdata" + _FS + "secrets.json",
        "Program Files" + _FS + "Common Files",
        "Windows." + _FS + "System32",
    ]


@pytest.mark.parametrize("bad_path", _unc_paths())
def test_unc_paths_fail_closed_in_read_write_and_workspace_root(bad_path: str) -> None:
    read_receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("read_only",),
            allowed_read_paths=(bad_path,),
            workspace_root="/workspace/project",
            read_only=True,
        )
    )
    assert read_receipt.isolated is False
    assert "UNC_PATH_ESCAPE" in read_receipt.violation_codes
    assert len(read_receipt.digest) == _SHA384_HEX_LEN

    write_receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("fs_write",),
            allowed_write_paths=(bad_path,),
            workspace_root="/workspace/project",
        )
    )
    assert write_receipt.isolated is False
    assert "UNC_PATH_ESCAPE" in write_receipt.violation_codes

    root_receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("read_only",),
            workspace_root=bad_path,
            read_only=True,
        )
    )
    assert root_receipt.isolated is False
    assert "INVALID_WORKSPACE_ROOT" in root_receipt.violation_codes


@pytest.mark.parametrize("bad_path", _device_paths())
def test_windows_device_prefixes_fail_closed(bad_path: str) -> None:
    receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("read_only",),
            allowed_read_paths=(bad_path,),
            workspace_root="/workspace/project",
            read_only=True,
        )
    )
    assert receipt.isolated is False
    assert "DEVICE_PATH_ESCAPE" in receipt.violation_codes
    assert len(receipt.digest) == _SHA384_HEX_LEN

    root_receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("read_only",),
            workspace_root=bad_path,
            read_only=True,
        )
    )
    assert root_receipt.isolated is False
    assert "INVALID_WORKSPACE_ROOT" in root_receipt.violation_codes


@pytest.mark.parametrize("bad_path", _windows_system_paths())
def test_windows_system_directories_fail_closed(bad_path: str) -> None:
    receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("read_only",),
            allowed_read_paths=(bad_path,),
            workspace_root="/workspace/project",
            read_only=True,
        )
    )
    assert receipt.isolated is False
    assert "HOST_ROOT_PATH_ESCAPE" in receipt.violation_codes
    assert len(receipt.digest) == _SHA384_HEX_LEN

    root_receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("read_only",),
            workspace_root=bad_path,
            read_only=True,
        )
    )
    assert root_receipt.isolated is False
    assert "INVALID_WORKSPACE_ROOT" in root_receipt.violation_codes


@pytest.mark.parametrize(
    "bad_host",
    [
        "169.254.169.254",
        "169.254.169.254:80",
        "169.254.170.2",
        "100.100.100.200",
        "100.100.100.200:80",
        "fd00:ec2::254",
        "[fd00:ec2::254]:80",
        "::ffff:169.254.169.254",
        "[::ffff:169.254.169.254]",
        "[::ffff:169.254.169.254]:80",
        "::ffff:a9fe:a9fe",
        "[::ffff:a9fe:a9fe]:80",
        "0:0:0:0:0:ffff:a9fe:a9fe",
        "::ffff:100.100.100.200",
        "2002:a9fe:a9fe::",
        "fe80::1",
        "fe80::1%eth0",
        "[fe80::1%25eth0]:80",
        "169.254.0.0/16",
        "169.254.169.254/32",
        "169.0.0.0/8",
        "100.64.0.0/10",
        "fe80::/10",
        "fe80::/64",
        "fd00:ec2::/32",
        "::ffff:0:0/96",
        "::ffff:169.254.0.0/112",
        "metadata.google.internal",
        "METADATA.GOOGLE.INTERNAL.",
        "metadata.google.internal:80",
        "sub.metadata.google.internal",
        "metadata.goog",
        "metadata.ec2.internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:a9fe:a9fe]:80/",
        "http://user@metadata.google.internal:80/computeMetadata/v1/",
        "metadata.google.internal:80/computeMetadata/v1/",
    ],
)
def test_metadata_and_link_local_egress_targets_fail_closed(bad_host: str) -> None:
    receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("net",),
            allowed_read_paths=("/workspace/project/src",),
            allow_network_egress=True,
            allowed_egress_hosts=(bad_host,),
            workspace_root="/workspace/project",
        )
    )
    assert receipt.isolated is False
    assert "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN" in receipt.violation_codes
    assert len(receipt.digest) == _SHA384_HEX_LEN


@pytest.mark.parametrize(
    "bad_host",
    [
        _UNSPECIFIED_V4,
        f"{_UNSPECIFIED_V4}:80",
        f"{_UNSPECIFIED_V4}/0",
        f"{_UNSPECIFIED_V4}/8",
        "::",
        "[::]:80",
        "::/0",
        "::/128",
        f"::ffff:{_UNSPECIFIED_V4}",
        f"[::ffff:{_UNSPECIFIED_V4}]:443",
        f"::ffff:{_UNSPECIFIED_V4}/128",
    ],
)
def test_unspecified_egress_targets_and_overlapping_cidrs_fail_closed(bad_host: str) -> None:
    receipt = verify_sandbox_isolation(
        SandboxIsolationProfile(
            declared_effects=("net",),
            allowed_read_paths=("/workspace/project/src",),
            allow_network_egress=True,
            allowed_egress_hosts=(bad_host,),
            workspace_root="/workspace/project",
        )
    )
    assert receipt.isolated is False
    assert "UNRESTRICTED_NETWORK_EGRESS" in receipt.violation_codes
    assert len(receipt.digest) == _SHA384_HEX_LEN


def test_multiple_bad_egress_hosts_emit_explicit_violations_and_deterministic_digest() -> None:
    profile = SandboxIsolationProfile(
        declared_effects=("net",),
        allow_network_egress=True,
        allowed_egress_hosts=("*", "169.254.169.254", "metadata.google.internal"),
        workspace_root="/workspace/project",
    )
    r1 = verify_sandbox_isolation(profile)
    r2 = verify_sandbox_isolation(profile)
    assert r1.isolated is False
    assert r1.violation_codes == (
        "UNRESTRICTED_NETWORK_EGRESS",
        "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN",
        "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN",
    )
    assert r1.digest == r2.digest
    assert len(r1.digest) == _SHA384_HEX_LEN


def test_clean_workspace_scoped_profiles_with_safe_public_hosts_pass() -> None:
    profile = SandboxIsolationProfile(
        declared_effects=("net",),
        allowed_read_paths=(
            "/workspace/project/src",
            "/workspace/project/src/windows/path_utils.py",
            "windows_notes.md",
            "src/system32_compat.py",
        ),
        allow_network_egress=True,
        allowed_egress_hosts=(
            "api.example.com",
            "registry.npmjs.org:443",
            "93.184.216.34:443",
            "[2606:2800:220:1:248:1893:25c8:1946]:443",
            "2001:db8::/32",
        ),
        workspace_root="/workspace/project",
    )
    r1 = verify_sandbox_isolation(profile)
    r2 = verify_sandbox_isolation(profile)
    assert r1.isolated is True
    assert r1.violations == ()
    assert len(r1.digest) == _SHA384_HEX_LEN
    assert r1.digest == r2.digest
