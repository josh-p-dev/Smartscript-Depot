"""Executable documentation and cold-wheel offline library pack truth gate.

Pure Python 3.11+ stdlib gate that:
1. Parses runnable ``smartscript-depot ...`` commands and ``depot://...`` URIs
   from markdown/text documentation (default: ``README.md`` and ``llms.txt``).
2. Executes every non-placeholder documented CLI command and fails closed on
   usage errors (``EC=2``) or non-zero exit codes for read-only/offline commands.
   Bare stdio/home-mutating commands (``init``, ``mcp``, ``serve-rpc``) and
   placeholder templates are verified via ``<subcommand> --help``.
3. Verifies every non-wildcard ``depot://...`` URI resolves in ``PackRegistry``.
4. Executes every bundled ``depot://library/*.smartscript.json`` pack offline
   via ``DagExecutor(registry=PackRegistry()).execute(..., offline=True)`` and
   asserts zero ``UNRESOLVED_REF`` errors and zero unexpected execution errors.
5. Iterates dynamically over every registered preset in ``COMPOSE_PRESETS``,
   executes each preset offline (``offline=True``), and asserts ``ok=True``,
   non-empty ``receipt_digest_sha384``, and ``violations == []``.
"""

from __future__ import annotations

import argparse
import importlib.resources
import json
import re
import shlex
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import smartscript_depot
from smartscript_depot.bridge._compose_presets import COMPOSE_PRESETS
from smartscript_depot.bridge.compose_cli import compose_packs
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry

_SHELL_FENCE_LANGS: frozenset[str] = frozenset({"bash", "sh", "shell", "console", "zsh"})
_FENCE_START_RE = re.compile(r"^\s*```([A-Za-z0-9_-]*)\s*$")
_FENCE_END_RE = re.compile(r"^\s*```\s*$")
_INLINE_CODE_RE = re.compile(r"`([^`\r\n]+)`")
_DEPOT_URI_RE = re.compile(r"depot://[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_ANGLE_PLACEHOLDER_RE = re.compile(r"<[^>\s]+>")

# Bare commands that either block on stdio or mutate user home state.
_HELP_ONLY_SUBCOMMANDS: frozenset[str] = frozenset({"init", "mcp", "serve-rpc"})

# Illustrative non-existent example filenames used in template docs.
_PLACEHOLDER_TOKENS: frozenset[str] = frozenset(
    {
        "pack.env.json",
        "pk.json",
        "sk.json",
        "./pack.json",
        "bundle.json",
        "krl.json",
        "./keys",
        "my-pack",
    }
)


def _silent_subprocess_kwargs() -> dict[str, Any]:
    """Return Windows silent subprocess kwargs when running on win32."""
    if sys.platform != "win32":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return {
        "creationflags": subprocess.CREATE_NO_WINDOW,
        "startupinfo": startupinfo,
    }


def _strip_shell_comment(line: str) -> str:
    """Strip an unquoted trailing ``# ...`` comment from a shell command line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def extract_doc_commands(doc_paths: Sequence[Path]) -> list[dict[str, str]]:
    """Extract unique ``smartscript-depot`` commands from shell fences and inline code."""
    seen: set[str] = set()
    extracted: list[dict[str, str]] = []

    def _record(raw_cmd: str, source: str) -> None:
        normalized = " ".join(raw_cmd.strip().split())
        if not normalized:
            return
        if normalized != "smartscript-depot" and not normalized.startswith("smartscript-depot "):
            return
        if normalized in seen:
            return
        seen.add(normalized)
        extracted.append({"command": normalized, "source": source})

    for doc_path in doc_paths:
        lines = doc_path.read_text(encoding="utf-8").splitlines()
        in_fence = False
        fence_lang = ""
        pending = ""
        pending_line = 0

        for line_no, raw_line in enumerate(lines, start=1):
            if not in_fence:
                match = _FENCE_START_RE.match(raw_line)
                if match is not None:
                    in_fence = True
                    fence_lang = match.group(1).lower()
                    pending = ""
                    continue
                for code_span in _INLINE_CODE_RE.findall(raw_line):
                    candidate = _strip_shell_comment(code_span.strip())
                    if candidate == "smartscript-depot" or candidate.startswith("smartscript-depot "):
                        _record(candidate, f"{doc_path.name}:{line_no}")
                continue

            if _FENCE_END_RE.match(raw_line):
                if pending:
                    _record(pending, f"{doc_path.name}:{pending_line}")
                    pending = ""
                in_fence = False
                fence_lang = ""
                continue

            if fence_lang not in _SHELL_FENCE_LANGS:
                continue

            cleaned = _strip_shell_comment(raw_line).strip()
            if not cleaned:
                continue
            if cleaned.endswith("\\"):
                fragment = cleaned[:-1].rstrip()
                if not pending:
                    pending_line = line_no
                    pending = fragment
                else:
                    pending = f"{pending} {fragment}"
                continue
            if pending:
                _record(f"{pending} {cleaned}", f"{doc_path.name}:{pending_line}")
                pending = ""
            else:
                _record(cleaned, f"{doc_path.name}:{line_no}")

    return extracted


def extract_doc_uris(doc_paths: Sequence[Path]) -> list[dict[str, str]]:
    """Extract unique non-wildcard ``depot://<ns>/<slug>`` URIs from documentation."""
    seen: set[str] = set()
    extracted: list[dict[str, str]] = []
    for doc_path in doc_paths:
        for line_no, line in enumerate(doc_path.read_text(encoding="utf-8").splitlines(), start=1):
            for match in _DEPOT_URI_RE.findall(line):
                uri = match.rstrip(".,;:)")
                if uri in seen:
                    continue
                seen.add(uri)
                extracted.append({"uri": uri, "source": f"{doc_path.name}:{line_no}"})
    return extracted


def _is_placeholder_command(args: Sequence[str]) -> bool:
    for token in args:
        if _ANGLE_PLACEHOLDER_RE.search(token):
            return True
        if token in _PLACEHOLDER_TOKENS:
            return True
    return False


def _first_subcommand(args: Sequence[str]) -> str | None:
    for token in args:
        if not token.startswith("-"):
            return token
    return None


def _run_cli(
    cli_cmd: Sequence[str],
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_s: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*cli_cmd, *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
        **_silent_subprocess_kwargs(),
    )


def verify_doc_commands(
    commands: Sequence[Mapping[str, str]],
    *,
    cli_cmd: Sequence[str],
    repo_root: Path,
    strict: bool,
) -> dict[str, Any]:
    """Execute documented CLI commands and validate template subcommands."""
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    ec2_count = 0

    for entry in commands:
        cmd_str = entry["command"]
        source = entry["source"]
        try:
            tokens = shlex.split(cmd_str)
        except ValueError as exc:
            item = {
                "command": cmd_str,
                "source": source,
                "mode": "parse_error",
                "ok": False,
                "returncode": None,
                "error": str(exc),
            }
            results.append(item)
            failures.append(item)
            continue

        args = tokens[1:]
        subcommand = _first_subcommand(args)

        if _is_placeholder_command(args):
            if not strict or subcommand is None:
                results.append(
                    {
                        "command": cmd_str,
                        "source": source,
                        "mode": "template_skipped",
                        "ok": True,
                        "returncode": 0,
                    }
                )
                continue
            proc = _run_cli(cli_cmd, [subcommand, "--help"], cwd=repo_root)
            ok = proc.returncode == 0
            item = {
                "command": cmd_str,
                "executed_args": [subcommand, "--help"],
                "source": source,
                "mode": "template_help",
                "ok": ok,
                "returncode": proc.returncode,
            }
            if not ok:
                item["stderr"] = proc.stderr.strip()[:400]
                failures.append(item)
            if proc.returncode == 2:
                ec2_count += 1
            results.append(item)
            continue

        if len(args) == 1 and args[0] in _HELP_ONLY_SUBCOMMANDS:
            proc = _run_cli(cli_cmd, [args[0], "--help"], cwd=repo_root)
            ok = proc.returncode == 0
            item = {
                "command": cmd_str,
                "executed_args": [args[0], "--help"],
                "source": source,
                "mode": "help_only",
                "ok": ok,
                "returncode": proc.returncode,
            }
            if not ok:
                item["stderr"] = proc.stderr.strip()[:400]
                failures.append(item)
            if proc.returncode == 2:
                ec2_count += 1
            results.append(item)
            continue

        proc = _run_cli(cli_cmd, args, cwd=repo_root)
        ok = proc.returncode == 0
        if proc.returncode == 2:
            ec2_count += 1
        item = {
            "command": cmd_str,
            "executed_args": args,
            "source": source,
            "mode": "exec",
            "ok": ok,
            "returncode": proc.returncode,
        }
        if not ok:
            stderr_text = proc.stderr.strip()
            if stderr_text:
                item["stderr"] = stderr_text[-400:]
            elif proc.stdout.strip():
                item["stdout"] = proc.stdout.strip()[-400:]
            failures.append(item)
        results.append(item)

    return {
        "checked": len(results),
        "ec2_count": ec2_count,
        "failed_count": len(failures),
        "results": results,
        "failures": failures,
    }


def verify_doc_uris(
    uris: Sequence[Mapping[str, str]],
    *,
    registry: PackRegistry,
) -> dict[str, Any]:
    """Verify every documented ``depot://...`` URI resolves in ``PackRegistry``."""
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for entry in uris:
        uri = entry["uri"]
        source = entry["source"]
        try:
            resolved = registry.resolve_uri(uri)
        except Exception as exc:  # noqa: BLE001
            item = {
                "uri": uri,
                "source": source,
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
            results.append(item)
            failures.append(item)
            continue
        results.append({"uri": uri, "source": source, "ok": True, "resolved": str(resolved)})
    return {
        "checked": len(results),
        "failed_count": len(failures),
        "results": results,
        "failures": failures,
    }


def _find_unresolved_ref(value: Any, *, path: str = "receipt") -> str | None:
    """Recursively locate any ``UNRESOLVED_REF`` error or verdict inside a receipt."""
    if isinstance(value, Mapping):
        error_code = value.get("error_code")
        if error_code == "UNRESOLVED_REF":
            return f"{path}.error_code=UNRESOLVED_REF ({value.get('error', '')})"
        verdict = value.get("verdict")
        if verdict == "UNRESOLVED_REF":
            return f"{path}.verdict=UNRESOLVED_REF ({value.get('error', '')})"
        error_text = value.get("error")
        if isinstance(error_text, str) and "UNRESOLVED_REF" in error_text:
            return f"{path}.error={error_text}"
        for key in ("outputs", "step_receipts", "sub_receipt", "trace", "verdict"):
            if key in value:
                nested = _find_unresolved_ref(value[key], path=f"{path}.{key}")
                if nested is not None:
                    return nested
        return None
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            nested = _find_unresolved_ref(item, path=f"{path}[{idx}]")
            if nested is not None:
                return nested
    return None


def _discover_library_targets(packs_dir: Path | None) -> list[tuple[str, str]]:
    """Return ``(label_uri, exec_target)`` pairs for bundled or custom library packs."""
    if packs_dir is not None:
        return [
            (f"depot://library/{p.name.removesuffix('.smartscript.json')}", str(p))
            for p in sorted(packs_dir.glob("*.smartscript.json"))
        ]
    lib_files = importlib.resources.files("smartscript_depot").joinpath("packs").joinpath("library")
    targets: list[tuple[str, str]] = []
    for entry in sorted(lib_files.iterdir(), key=lambda item: item.name):
        if entry.name.endswith(".smartscript.json"):
            slug = entry.name.removesuffix(".smartscript.json")
            uri = f"depot://library/{slug}"
            targets.append((uri, uri))
    return targets


def verify_library_packs_offline(
    *,
    registry: PackRegistry,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute every bundled (or custom directory) library pack offline."""
    targets = _discover_library_targets(packs_dir)
    executor = DagExecutor(registry=registry, offline=True)
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    unresolved_ref_count = 0

    for label_uri, exec_target in targets:
        try:
            receipt = executor.execute(exec_target, offline=True)
        except Exception as exc:  # noqa: BLE001
            item = {
                "uri": label_uri,
                "target": exec_target,
                "ok": False,
                "status": "exception",
                "unresolved_ref": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
            results.append(item)
            failures.append(item)
            continue

        receipt_dict = receipt.to_dict()
        unresolved = _find_unresolved_ref(receipt_dict)
        if unresolved is not None:
            unresolved_ref_count += 1
            item = {
                "uri": label_uri,
                "target": exec_target,
                "ok": False,
                "status": receipt.status,
                "unresolved_ref": True,
                "error": unresolved,
            }
            results.append(item)
            failures.append(item)
            continue

        if receipt.status == "error":
            item = {
                "uri": label_uri,
                "target": exec_target,
                "ok": False,
                "status": receipt.status,
                "unresolved_ref": False,
                "error": str(receipt.outputs.get("error") or "pack exited with status=error"),
            }
            results.append(item)
            failures.append(item)
            continue

        results.append(
            {
                "uri": label_uri,
                "target": exec_target,
                "ok": True,
                "status": receipt.status,
                "unresolved_ref": False,
            }
        )

    return {
        "checked": len(results),
        "unresolved_ref_count": unresolved_ref_count,
        "failed_count": len(failures),
        "results": results,
        "failures": failures,
    }


def verify_compose_presets_offline(
    *,
    presets: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Execute every registered ``COMPOSE_PRESETS`` entry offline and fail closed."""
    preset_map = COMPOSE_PRESETS if presets is None else presets
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    for preset_name in sorted(preset_map):
        try:
            report, exit_code = compose_packs("", preset=preset_name, offline=True)
        except Exception as exc:  # noqa: BLE001
            item: dict[str, Any] = {
                "preset": preset_name,
                "ok": False,
                "exit_code": None,
                "violations": [],
                "receipt_digest_sha384": "",
                "error": f"{type(exc).__name__}: {exc}",
            }
            results.append(item)
            failures.append(item)
            continue

        report_ok = bool(report.get("ok"))
        policy_gate = report.get("policy_gate")
        raw_violations = policy_gate.get("violations") if isinstance(policy_gate, Mapping) else None
        if isinstance(raw_violations, Sequence) and not isinstance(raw_violations, (str, bytes)):
            violations = list(raw_violations)
            violations_valid = True
        else:
            violations = []
            violations_valid = False
        receipt_digest = str(report.get("receipt_digest_sha384") or "").strip()

        reasons: list[str] = []
        if exit_code != 0:
            reasons.append(f"exit_code={exit_code}")
        if not report_ok:
            reasons.append("ok=False")
        if not receipt_digest:
            reasons.append("missing receipt_digest_sha384")
        if not violations_valid:
            reasons.append("missing policy_gate.violations")
        elif violations:
            reasons.append(f"violations={len(violations)}")

        if not reasons:
            results.append(
                {
                    "preset": preset_name,
                    "ok": True,
                    "exit_code": exit_code,
                    "violations": [],
                    "receipt_digest_sha384": receipt_digest,
                }
            )
            continue

        execution = report.get("execution")
        exec_error = execution.get("error") if isinstance(execution, Mapping) else None
        error_msg = "; ".join(reasons)
        if exec_error:
            error_msg = f"{error_msg} ({exec_error})"
        item = {
            "preset": preset_name,
            "ok": False,
            "exit_code": exit_code,
            "violations": violations,
            "receipt_digest_sha384": receipt_digest,
            "error": error_msg,
        }
        results.append(item)
        failures.append(item)

    return {
        "checked": len(results),
        "failed_count": len(failures),
        "results": results,
        "failures": failures,
    }


def _format_plain(report: Mapping[str, Any]) -> str:
    cmds = report["cli_commands"]
    uris = report["doc_uris"]
    packs = report["library_packs"]
    presets = report["compose_presets"]
    lines = [
        f"verify_docs_and_packs: ok={report['ok']} strict={report['strict']} package={report['package_file']}",
        f"  cli_commands: checked={cmds['checked']} failed={cmds['failed_count']} ec2={cmds['ec2_count']}",
        f"  doc_uris:     checked={uris['checked']} failed={uris['failed_count']}",
        f"  library_packs: checked={packs['checked']} failed={packs['failed_count']} unresolved_ref={packs['unresolved_ref_count']}",
        f"  compose_presets: checked={presets['checked']} failed={presets['failed_count']}",
    ]
    for fail in cmds["failures"]:
        lines.append(
            f"  [CLI FAIL] {fail['source']}: {fail['command']} (rc={fail['returncode']}) {fail.get('stderr') or fail.get('stdout') or fail.get('error', '')}"
        )
    for fail in uris["failures"]:
        lines.append(f"  [URI FAIL] {fail['source']}: {fail['uri']} ({fail['error']})")
    for fail in packs["failures"]:
        lines.append(f"  [PACK FAIL] {fail['uri']}: status={fail['status']} ({fail['error']})")
    for fail in presets["failures"]:
        lines.append(f"  [PRESET FAIL] {fail['preset']}: rc={fail['exit_code']} ({fail['error']})")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify documented smartscript-depot CLI commands, depot:// URIs, and offline library packs.",
    )
    parser.add_argument(
        "--docs",
        action="append",
        default=None,
        help="Markdown/text documentation file to scan (repeatable; defaults to README.md and llms.txt).",
    )
    parser.add_argument(
        "--packs-dir",
        default=None,
        help="Optional directory of *.smartscript.json packs to verify instead of bundled library packs.",
    )
    parser.add_argument(
        "--cli",
        default=None,
        help="Optional path to smartscript-depot executable (defaults to 'python -m smartscript_depot').",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Working directory used for default doc paths and command execution (defaults to cwd).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail closed on any CLI error, template --help failure, unresolved URI, or pack error.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON verification receipt.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the executable docs and offline library pack truth gate."""
    args = _build_parser().parse_args(argv)
    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    doc_paths = (
        [Path(p).resolve() for p in args.docs]
        if args.docs
        else [repo_root / "README.md", repo_root / "llms.txt"]
    )
    packs_dir = Path(args.packs_dir).resolve() if args.packs_dir else None
    cli_cmd: list[str] = [args.cli] if args.cli else [sys.executable, "-m", "smartscript_depot"]

    missing_docs = [str(p) for p in doc_paths if not p.is_file()]
    if missing_docs:
        print(f"Missing documentation file(s): {', '.join(missing_docs)}", file=sys.stderr)
        return 1
    if packs_dir is not None and not packs_dir.is_dir():
        print(f"Packs directory not found: {packs_dir}", file=sys.stderr)
        return 1

    registry = PackRegistry()
    commands = extract_doc_commands(doc_paths)
    uris = extract_doc_uris(doc_paths)

    cli_report = verify_doc_commands(commands, cli_cmd=cli_cmd, repo_root=repo_root, strict=bool(args.strict))
    uri_report = verify_doc_uris(uris, registry=registry)
    pack_report = verify_library_packs_offline(registry=registry, packs_dir=packs_dir)
    preset_report = verify_compose_presets_offline()

    ok = (
        cli_report["failed_count"] == 0
        and uri_report["failed_count"] == 0
        and pack_report["failed_count"] == 0
        and pack_report["checked"] > 0
        and preset_report["failed_count"] == 0
        and preset_report["checked"] > 0
    )
    report: dict[str, Any] = {
        "schema_version": "depot.verify_docs_and_packs.v1",
        "ok": ok,
        "strict": bool(args.strict),
        "package_file": str(getattr(smartscript_depot, "__file__", "")),
        "docs": [str(p) for p in doc_paths],
        "packs_dir": str(packs_dir) if packs_dir is not None else "package:smartscript_depot/packs/library",
        "cli_commands": cli_report,
        "doc_uris": uri_report,
        "library_packs": pack_report,
        "compose_presets": preset_report,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(_format_plain(report))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
