"""Pure-stdlib AST gate for silent broad-exception handlers and shelfware modules.

Checks a Python source tree (default: ``src/smartscript_depot``) for:
  (a) Silent broad exception handlers (bare ``except:``, ``except Exception:``,
      or ``except BaseException:``) that swallow failures with ``pass``/``...``/
      ``continue`` or fake literals (``None``, ``0``, ``0.0``, ``True``,
      ``False``, ``""``, ``{}``, ``[]``, ``()``, ``set()``, etc.) without
      logging, raising, or narrowing the exception tuple.
  (b) Dead Python modules with zero references across both ``src/`` and ``tests/``.
  (c) Non-benchmark ``src/``-orphan shelfware (modules referenced only in
      ``tests/`` and never from other ``src/`` modules) reported transparently
      in JSON output without false-failing existing test-referenced modules.

Pure Python 3.11+ stdlib; zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Any

_BROAD_EXCEPTION_NAMES: frozenset[str] = frozenset({"Exception", "BaseException"})
_LOGGING_METHODS: frozenset[str] = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
)
_EMPTY_CONSTRUCTORS: frozenset[str] = frozenset(
    {"set", "dict", "list", "tuple", "str", "int", "float"}
)
_ENTRYPOINT_FILENAMES: frozenset[str] = frozenset({"__init__.py", "__main__.py"})

# Pre-existing out-of-scope silent-zero handlers discovered during #546 audit.
# Strictly 1:1 ratcheted and ALWAYS reported in `legacy_silent_zero_findings`
# until their owning follow-up issue narrows/logs them.
# Reason: strictly disjoint file ownership for #546. Expiry: remove each entry
# immediately when its owning file is cured.
LEGACY_OUT_OF_SCOPE_SILENT_HANDLERS: dict[tuple[str, str], str] = {
    ("bridge/cli.py", "_try_default_router"): (
        "Pre-existing out-of-scope for #546; follow-up: narrow+log CapabilityRouter fallback."
    ),
    ("core/executor.py", "_try_create_default_router"): (
        "Pre-existing out-of-scope for #546; follow-up: narrow+log CapabilityRouter fallback."
    ),
}


def _is_broad_handler(handler: ast.ExceptHandler) -> str | None:
    """Return a label if ``handler`` is bare or catches Exception/BaseException."""
    if handler.type is None:
        return "bare except"
    if isinstance(handler.type, ast.Name) and handler.type.id in _BROAD_EXCEPTION_NAMES:
        return f"except {handler.type.id}"
    if isinstance(handler.type, ast.Tuple):
        for elt in handler.type.elts:
            if isinstance(elt, ast.Name) and elt.id in _BROAD_EXCEPTION_NAMES:
                return f"except (..., {elt.id}, ...)"
    return None


def _is_fake_literal(node: ast.expr | None) -> bool:
    """Return True if ``node`` represents a silent fake zero/empty/boolean/None literal."""
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return node.value in (None, False, True, 0, 0.0, "", b"")
    if isinstance(node, ast.Dict):
        return len(node.keys) == 0
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return len(node.elts) == 0
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _EMPTY_CONSTRUCTORS
        and not node.args
        and not node.keywords
    )


def _has_observability(stmts: list[ast.stmt]) -> bool:
    """Return True if ``stmts`` raise or emit structured log/output telemetry."""
    wrapper = ast.Module(body=stmts, type_ignores=[])
    for node in ast.walk(wrapper):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                _LOGGING_METHODS | {"print", "write"}
            ):
                return True
            if isinstance(node.func, ast.Name) and node.func.id in {"print", "warn"}:
                return True
    return False


def _silent_action_label(body: list[ast.stmt]) -> str | None:
    """Return a short description if ``body`` is a silent swallow/fake-return."""
    if not body or _has_observability(body):
        return None
    if len(body) != 1:
        return None
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return "pass"
    if isinstance(stmt, ast.Continue):
        return "continue"
    if (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is ...
    ):
        return "..."
    if isinstance(stmt, ast.Return) and _is_fake_literal(stmt.value):
        return ast.unparse(stmt)
    return None


def _iter_handlers_with_scope(
    tree: ast.AST,
) -> list[tuple[ast.ExceptHandler, str]]:
    """Collect all ``ExceptHandler`` nodes paired with their enclosing symbol name."""
    results: list[tuple[ast.ExceptHandler, str]] = []

    def _visit(node: ast.AST, scope: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            next_scope = node.name
        else:
            next_scope = scope
        if isinstance(node, ast.ExceptHandler):
            results.append((node, next_scope))
        for child in ast.iter_child_nodes(node):
            _visit(child, next_scope)

    _visit(tree, "<module>")
    return results


def _module_name_for(py_file: Path, src_dir: Path) -> str:
    """Derive a dotted Python module name for ``py_file`` relative to ``src_dir``."""
    base = src_dir.parent if (src_dir / "__init__.py").is_file() else src_dir
    rel = py_file.relative_to(base).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _collect_refs(
    py_file: Path,
    src_dir: Path,
) -> tuple[set[str], set[str], str]:
    """Collect imported module refs, imported symbol stems, and raw text for ``py_file``."""
    text = py_file.read_text(encoding="utf-8", errors="replace")
    refs: set[str] = set()
    stems: set[str] = set()
    try:
        tree = ast.parse(text, filename=str(py_file))
    except SyntaxError:
        return refs, stems, text

    pkg_root = src_dir.parent if (src_dir / "__init__.py").is_file() else src_dir
    pkg_parts: list[str] = []
    if pkg_root in py_file.parents:
        pkg_parts = list(py_file.relative_to(pkg_root).parts[:-1])

    top_pkg = src_dir.name if (src_dir / "__init__.py").is_file() else ""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                refs.add(alias.name)
                stems.add(alias.name.split(".")[-1])
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level and pkg_parts:
                up = node.level - 1
                prefix = pkg_parts[: len(pkg_parts) - up] if up else pkg_parts
                full_base = ".".join(prefix + ([base] if base else []))
            else:
                full_base = base
            if full_base:
                refs.add(full_base)
                stems.add(full_base.split(".")[-1])
            for alias in node.names:
                if alias.name != "*":
                    if full_base:
                        refs.add(f"{full_base}.{alias.name}")
                    stems.add(alias.name)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            if top_pkg and f"{top_pkg}." in val:
                refs.add(val)

    return refs, stems, text


def _detect_dynamic_registry_files(src_dir: Path, src_files: list[Path]) -> set[Path]:
    """Detect ``bridge/*_cli.py`` files loaded dynamically via ``glob("*_cli.py")``."""
    registry_path = src_dir / "bridge" / "_cli_registry.py"
    if not registry_path.is_file():
        return set()
    reg_text = registry_path.read_text(encoding="utf-8", errors="replace")
    if '"*_cli.py"' not in reg_text and "'*_cli.py'" not in reg_text:
        return set()
    bridge_dir = src_dir / "bridge"
    return {
        p
        for p in src_files
        if p.parent == bridge_dir
        and not p.name.startswith("_")
        and p.name.endswith("_cli.py")
    }


def _is_module_referenced(
    mod_name: str,
    stem: str,
    refs: set[str],
    stems: set[str],
    raw_text: str,
) -> bool:
    """Return True if ``mod_name``/``stem`` appears in parsed imports or dynamic text."""
    parent_mod = mod_name.rsplit(".", 1)[0] if "." in mod_name else ""
    if mod_name in refs:
        return True
    if any(r.startswith(f"{mod_name}.") for r in refs):
        return True
    if parent_mod and stem in stems and parent_mod in refs:
        return True
    return mod_name in raw_text or f"{stem}.py" in raw_text


def _is_benchmark_module(rel_posix: str) -> bool:
    """Return True for benchmark/crucible modules under ``benchmarks/``."""
    parts = Path(rel_posix).parts
    return bool(parts) and parts[0] == "benchmarks"


def scan_repository(
    *,
    src_dir: Path,
    tests_dir: Path | None,
    strict_legacy: bool = False,
) -> dict[str, Any]:
    """Run silent-broad-exception and dead/orphan module audits."""
    src_resolved = src_dir.resolve()
    src_files = sorted(p for p in src_resolved.rglob("*.py") if "__pycache__" not in p.parts)
    test_files: list[Path] = []
    if tests_dir is not None and tests_dir.is_dir():
        test_files = sorted(
            p for p in tests_dir.resolve().rglob("*.py") if "__pycache__" not in p.parts
        )

    silent_violations: list[dict[str, Any]] = []
    legacy_findings: list[dict[str, Any]] = []
    legacy_seen: dict[tuple[str, str], int] = {}

    src_refs_by_file: dict[Path, tuple[set[str], set[str], str]] = {}

    for py_file in src_files:
        rel_posix = py_file.relative_to(src_resolved).as_posix()
        text = py_file.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(text, filename=str(py_file))
        except SyntaxError as exc:
            silent_violations.append(
                {
                    "file": rel_posix,
                    "line": exc.lineno or 1,
                    "symbol": "<module>",
                    "kind": "SyntaxError",
                    "action": str(exc.msg),
                }
            )
            src_refs_by_file[py_file] = (set(), set(), text)
            continue

        for handler, scope in _iter_handlers_with_scope(tree):
            broad_label = _is_broad_handler(handler)
            if broad_label is None:
                continue
            action = _silent_action_label(handler.body)
            if action is None:
                continue
            entry = {
                "file": rel_posix,
                "line": handler.lineno,
                "symbol": scope,
                "kind": broad_label,
                "action": action,
            }
            key = (rel_posix, scope)
            if (
                not strict_legacy
                and key in LEGACY_OUT_OF_SCOPE_SILENT_HANDLERS
                and legacy_seen.get(key, 0) == 0
            ):
                legacy_seen[key] = 1
                legacy_findings.append(
                    {
                        **entry,
                        "reason": LEGACY_OUT_OF_SCOPE_SILENT_HANDLERS[key],
                    }
                )
            else:
                silent_violations.append(entry)

        src_refs_by_file[py_file] = _collect_refs(py_file, src_resolved)

    test_refs: set[str] = set()
    test_stems: set[str] = set()
    test_texts: list[str] = []
    for t_file in test_files:
        refs, stems, txt = _collect_refs(t_file, src_resolved)
        test_refs |= refs
        test_stems |= stems
        test_texts.append(txt)
    test_blob = "\n".join(test_texts)

    dynamic_registry_files = _detect_dynamic_registry_files(src_resolved, src_files)

    dead_modules: list[dict[str, str]] = []
    src_orphan_shelfware: list[dict[str, str]] = []
    benchmark_only_modules: list[dict[str, str]] = []
    dynamic_registry_modules: list[dict[str, str]] = []

    for py_file in src_files:
        if py_file.name in _ENTRYPOINT_FILENAMES:
            continue
        rel_posix = py_file.relative_to(src_resolved).as_posix()
        mod_name = _module_name_for(py_file, src_resolved)
        stem = py_file.stem

        if py_file in dynamic_registry_files:
            dynamic_registry_modules.append(
                {
                    "module": mod_name,
                    "file": rel_posix,
                    "loader": "bridge/_cli_registry.py",
                }
            )
            continue

        in_src = False
        for other, (refs, stems, raw_text) in src_refs_by_file.items():
            if other == py_file:
                continue
            if _is_module_referenced(mod_name, stem, refs, stems, raw_text):
                in_src = True
                break

        in_tests = _is_module_referenced(mod_name, stem, test_refs, test_stems, test_blob)

        if not in_src and not in_tests:
            dead_modules.append({"module": mod_name, "file": rel_posix})
        elif not in_src and in_tests:
            if _is_benchmark_module(rel_posix):
                benchmark_only_modules.append(
                    {
                        "module": mod_name,
                        "file": rel_posix,
                        "category": "benchmark",
                        "ref_scope": "tests_only",
                    }
                )
            else:
                src_orphan_shelfware.append(
                    {
                        "module": mod_name,
                        "file": rel_posix,
                        "category": "src_orphan",
                        "ref_scope": "tests_only",
                    }
                )

    ok = len(silent_violations) == 0 and len(dead_modules) == 0
    return {
        "ok": ok,
        "src_dir": str(src_resolved),
        "tests_dir": str(tests_dir.resolve()) if tests_dir is not None else None,
        "scanned_modules": len(src_files),
        "silent_broad_exceptions": silent_violations,
        "legacy_silent_zero_findings": legacy_findings,
        "dead_modules": dead_modules,
        "src_orphan_shelfware": src_orphan_shelfware,
        "benchmark_only_modules": benchmark_only_modules,
        "dynamic_registry_modules": dynamic_registry_modules,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    stream = sys.stdout if report["ok"] else sys.stderr
    status = "PASSED" if report["ok"] else "FAILED"
    print(
        f"Silent-zero & shelfware audit {status} "
        f"(scanned={report['scanned_modules']}, "
        f"silent_violations={len(report['silent_broad_exceptions'])}, "
        f"legacy_out_of_scope={len(report['legacy_silent_zero_findings'])}, "
        f"dead_modules={len(report['dead_modules'])}, "
        f"src_orphans={len(report['src_orphan_shelfware'])})",
        file=stream,
    )
    for item in report["silent_broad_exceptions"]:
        print(
            f"  SILENT {item['file']}:{item['line']} [{item['symbol']}] "
            f"{item['kind']}: {item['action']}",
            file=stream,
        )
    for item in report["dead_modules"]:
        print(f"  DEAD   {item['file']} ({item['module']})", file=stream)
    for item in report["legacy_silent_zero_findings"]:
        print(
            f"  LEGACY {item['file']}:{item['line']} [{item['symbol']}] "
            f"{item['kind']}: {item['action']} ({item['reason']})",
            file=stream,
        )
    for item in report["src_orphan_shelfware"]:
        print(
            f"  ORPHAN {item['file']} ({item['module']}) [tests_only]",
            file=stream,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Audit Python sources for silent broad-exception handlers and "
            "dead/orphan modules."
        )
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root directory (default: current directory).",
    )
    parser.add_argument(
        "--src-dir",
        default=None,
        help="Source package directory to scan (default: <root>/src/smartscript_depot).",
    )
    parser.add_argument(
        "--tests-dir",
        default=None,
        help="Tests directory for cross-reference scan (default: <root>/tests).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report to stdout.",
    )
    parser.add_argument(
        "--strict-legacy",
        action="store_true",
        help="Fail on pre-existing out-of-scope legacy silent handlers as well.",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    src_dir = (
        Path(args.src_dir)
        if args.src_dir is not None
        else root / "src" / "smartscript_depot"
    )
    tests_dir = Path(args.tests_dir) if args.tests_dir is not None else root / "tests"

    if not src_dir.is_dir():
        msg = f"Source directory does not exist: {src_dir}"
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            print(msg, file=sys.stderr)
        return 1

    report = scan_repository(
        src_dir=src_dir,
        tests_dir=tests_dir if tests_dir.is_dir() else None,
        strict_legacy=args.strict_legacy,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
