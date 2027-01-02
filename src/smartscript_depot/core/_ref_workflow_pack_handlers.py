"""Deterministic S0 handlers for daily-workflow bundled library packs.

Pure Python 3.11+ stdlib drop-in cell backing:
- ``depot://library/exorcise-audit``
- ``depot://library/plan-roadmap``
- ``depot://library/update-hygiene``
- ``depot://library/security-hygiene``

Zero third-party dependencies, zero runtime coupling to external packages,
zero eager imports of ``smartscript_depot.library.*``, and zero broad silent
exception handlers.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import re
import tomllib
from collections import defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.core._ref_library_handlers import extract_text
from smartscript_depot.core.algebra import ExecContext

# ---------------------------------------------------------------------------
# Shared coercion helpers
# ---------------------------------------------------------------------------


def _as_dict(inp: Any) -> dict[str, Any]:
    return dict(inp) if isinstance(inp, Mapping) else {}


def _as_str_list(raw: Any) -> list[str]:
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def _norm_path(raw: str) -> str:
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _s0_meta() -> dict[str, str]:
    return {"gear_used": "s0_local", "provenance": "s0_deterministic"}


# ---------------------------------------------------------------------------
# 1. exorcise_audit handlers
# ---------------------------------------------------------------------------

_STALE_SUFFIXES: tuple[str, ...] = (".bak", ".tmp", ".orig", ".old", ".swp", ".swo", ".pyc", "~")
_STALE_MARKERS: tuple[str, ...] = ("__pycache__", "copy of ", ".backup.")


def _is_stale_path(path_str: str) -> bool:
    low = path_str.lower()
    return low.endswith(_STALE_SUFFIXES) or any(marker in low for marker in _STALE_MARKERS)


def _exorcise_scan_inventory(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    raw_files = data.get("files")
    entries: list[dict[str, Any]] = []
    if isinstance(raw_files, Sequence) and not isinstance(raw_files, (str, bytes)):
        for item in raw_files:
            if isinstance(item, str):
                norm = _norm_path(item)
                if norm:
                    entries.append({"path": norm, "content": "", "loc": 0, "mtime_days": None})
            elif isinstance(item, Mapping):
                norm = _norm_path(str(item.get("path") or ""))
                if not norm:
                    continue
                content = item.get("content")
                content_str = str(content) if isinstance(content, str) else ""
                raw_loc = item.get("loc")
                loc = int(raw_loc) if isinstance(raw_loc, (int, float)) else len(content_str.splitlines())
                raw_age = item.get("mtime_days")
                age = float(raw_age) if isinstance(raw_age, (int, float)) else None
                entries.append(
                    {
                        "path": norm,
                        "content": content_str,
                        "loc": max(0, loc),
                        "mtime_days": age,
                    }
                )
    out = dict(data)
    out.update(
        {
            "inventory": entries,
            "file_count": len(entries),
            "total_loc": sum(e["loc"] for e in entries),
            **_s0_meta(),
        }
    )
    return out


def _exorcise_detect_monoliths_and_stale(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    inventory = data.get("inventory")
    if not isinstance(inventory, list):
        inventory = _exorcise_scan_inventory(data)["inventory"]

    monolith_threshold = max(1, int(data.get("monolith_threshold", 500)))
    stale_days = float(data.get("stale_days", 90))

    monoliths: list[dict[str, Any]] = []
    stale_artifacts: list[dict[str, Any]] = []
    hash_groups: dict[str, list[str]] = defaultdict(list)

    for entry in inventory:
        path = str(entry["path"])
        loc = int(entry.get("loc", 0))
        age = entry.get("mtime_days")
        content = str(entry.get("content") or "")

        if loc >= monolith_threshold:
            monoliths.append({"path": path, "loc": loc, "threshold": monolith_threshold})

        reasons: list[str] = []
        if _is_stale_path(path):
            reasons.append("stale_name_or_suffix")
        if isinstance(age, (int, float)) and age >= stale_days:
            reasons.append("age_exceeds_threshold")
        if reasons:
            stale_artifacts.append({"path": path, "reasons": reasons, "mtime_days": age})

        if content.strip():
            digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            hash_groups[digest].append(path)

    duplicate_groups = sorted(
        (sorted(paths) for paths in hash_groups.values() if len(paths) > 1),
        key=lambda grp: grp[0],
    )
    finding_count = len(monoliths) + len(stale_artifacts) + len(duplicate_groups)
    return {
        "clean": finding_count == 0,
        "finding_count": finding_count,
        "monoliths": monoliths,
        "stale_artifacts": stale_artifacts,
        "duplicate_groups": duplicate_groups,
        "total_loc": sum(int(e.get("loc", 0)) for e in inventory),
        **_s0_meta(),
    }


def _collect_python_symbol_usage(tree: ast.Module) -> tuple[list[dict[str, Any]], set[str]]:
    defs: list[dict[str, Any]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = node.name
            if name.startswith("_") and not (name.startswith("__") and name.endswith("__")):
                defs.append({"name": name, "line": node.lineno, "kind": type(node).__name__})

    referenced: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            referenced.add(node.id)
        elif isinstance(node, ast.Attribute):
            referenced.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            referenced.add(node.value)
    return defs, referenced


def _exorcise_detect_dead_symbols(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    inventory = data.get("inventory")
    if not isinstance(inventory, list):
        inventory = _exorcise_scan_inventory(data)["inventory"]

    parsed_defs: list[tuple[str, dict[str, Any]]] = []
    global_refs: set[str] = set()
    parse_errors: list[dict[str, str]] = []
    checked_files = 0

    for entry in inventory:
        path = str(entry["path"])
        content = str(entry.get("content") or "")
        if not path.endswith(".py") or not content.strip():
            continue
        checked_files += 1
        try:
            tree = ast.parse(content, filename=path)
        except SyntaxError as exc:
            parse_errors.append({"path": path, "error": f"SyntaxError: {exc.msg} (line {exc.lineno})"})
            continue
        defs, refs = _collect_python_symbol_usage(tree)
        for item in defs:
            parsed_defs.append((path, item))
        global_refs.update(refs)

        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    global_refs.add(alias.name)

    dead_symbols = [
        {"path": path, "symbol": item["name"], "line": item["line"], "kind": item["kind"]}
        for path, item in parsed_defs
        if item["name"] not in global_refs
    ]
    finding_count = len(dead_symbols) + len(parse_errors)
    return {
        "clean": finding_count == 0,
        "finding_count": finding_count,
        "checked_files": checked_files,
        "dead_symbols": dead_symbols,
        "parse_errors": parse_errors,
        **_s0_meta(),
    }


# ---------------------------------------------------------------------------
# 2. plan_roadmap handlers
# ---------------------------------------------------------------------------


def _roadmap_normalize_tasks(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    raw_tasks = data.get("tasks")
    tasks: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []

    if isinstance(raw_tasks, Sequence) and not isinstance(raw_tasks, (str, bytes)):
        for idx, item in enumerate(raw_tasks):
            if not isinstance(item, Mapping):
                continue
            task_id = str(item.get("id") or f"task-{idx + 1}").strip()
            if task_id in seen_ids:
                duplicate_ids.append(task_id)
                continue
            seen_ids.add(task_id)
            owned = sorted({_norm_path(p) for p in _as_str_list(item.get("owned_files"))})
            deps = sorted({d for d in _as_str_list(item.get("depends_on")) if d != task_id})
            tasks.append(
                {
                    "id": task_id,
                    "title": str(item.get("title") or task_id).strip(),
                    "owned_files": owned,
                    "depends_on": deps,
                }
            )

    out = dict(data)
    out.update(
        {
            "normalized_tasks": tasks,
            "duplicate_ids": duplicate_ids,
            "task_count": len(tasks),
            **_s0_meta(),
        }
    )
    return out


def _paths_overlap(left: str, right: str) -> bool:
    if left == right:
        return True
    has_left_glob = any(ch in left for ch in "*?[")
    has_right_glob = any(ch in right for ch in "*?[")
    if has_left_glob and fnmatch.fnmatch(right, left):
        return True
    return bool(has_right_glob and fnmatch.fnmatch(left, right))


def _transitive_ancestors(tasks: Sequence[Mapping[str, Any]]) -> dict[str, set[str]]:
    dep_map = {str(t["id"]): set(_as_str_list(t.get("depends_on"))) for t in tasks}
    memo: dict[str, set[str]] = {}

    def _walk(tid: str, visiting: set[str]) -> set[str]:
        if tid in memo:
            return memo[tid]
        if tid in visiting:
            return set()
        visiting.add(tid)
        anc: set[str] = set()
        for dep in dep_map.get(tid, ()):
            anc.add(dep)
            if dep in dep_map:
                anc.update(_walk(dep, visiting))
        visiting.discard(tid)
        memo[tid] = anc
        return anc

    return {tid: _walk(tid, set()) for tid in dep_map}


def _roadmap_check_disjoint_waves(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    tasks = data.get("normalized_tasks")
    if not isinstance(tasks, list):
        tasks = _roadmap_normalize_tasks(data)["normalized_tasks"]

    ancestors = _transitive_ancestors(tasks)
    unowned = [str(t["id"]) for t in tasks if not t.get("owned_files")]
    conflicts: list[dict[str, str]] = []

    for i in range(len(tasks)):
        left = tasks[i]
        lid = str(left["id"])
        for j in range(i + 1, len(tasks)):
            right = tasks[j]
            rid = str(right["id"])
            if rid in ancestors.get(lid, ()) or lid in ancestors.get(rid, ()):
                continue
            for lp in left.get("owned_files", ()):
                for rp in right.get("owned_files", ()):
                    if _paths_overlap(str(lp), str(rp)):
                        conflicts.append({"task_a": lid, "task_b": rid, "path_a": str(lp), "path_b": str(rp)})

    return {
        "disjoint": len(conflicts) == 0,
        "conflicts": conflicts,
        "unowned_tasks": unowned,
        "task_count": len(tasks),
        **_s0_meta(),
    }


def _roadmap_toposort_dependencies(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    tasks = data.get("normalized_tasks")
    if not isinstance(tasks, list):
        tasks = _roadmap_normalize_tasks(data)["normalized_tasks"]

    task_ids = [str(t["id"]) for t in tasks]
    known = set(task_ids)
    indegree: dict[str, int] = dict.fromkeys(task_ids, 0)
    dependents: dict[str, list[str]] = defaultdict(list)
    dangling_deps: list[dict[str, str]] = []

    for task in tasks:
        tid = str(task["id"])
        for dep in _as_str_list(task.get("depends_on")):
            if dep not in known:
                dangling_deps.append({"task": tid, "missing_dep": dep})
                continue
            indegree[tid] += 1
            dependents[dep].append(tid)

    ready = deque(sorted(tid for tid, deg in indegree.items() if deg == 0))
    waves: list[list[str]] = []
    visited = 0

    while ready:
        wave = list(ready)
        ready.clear()
        waves.append(wave)
        next_wave: list[str] = []
        for tid in wave:
            visited += 1
            for child in dependents.get(tid, ()):
                indegree[child] -= 1
                if indegree[child] == 0:
                    next_wave.append(child)
        for tid in sorted(next_wave):
            ready.append(tid)

    cycles = sorted(tid for tid, deg in indegree.items() if deg > 0)
    acyclic = len(cycles) == 0 and visited == len(task_ids)
    return {
        "acyclic": acyclic,
        "waves": waves,
        "wave_count": len(waves),
        "cycles": cycles,
        "dangling_deps": dangling_deps,
        "critical_path_length": len(waves),
        **_s0_meta(),
    }


# ---------------------------------------------------------------------------
# 3. update_hygiene handlers
# ---------------------------------------------------------------------------

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_PIN_SPEC_RE = re.compile(r"(==|~=|\>=|<=|>|<|!=)\s*[^\s,;]+")


def _update_parse_version_and_deps(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    raw_versions = data.get("versions")
    versions: dict[str, str] = {}
    if isinstance(raw_versions, Mapping):
        for k, v in raw_versions.items():
            if str(v).strip():
                versions[str(k)] = str(v).strip()

    deps = _as_str_list(data.get("dependencies"))
    toml_error = ""
    pyproject_text = data.get("pyproject_text")
    if isinstance(pyproject_text, str) and pyproject_text.strip():
        try:
            parsed = tomllib.loads(pyproject_text)
        except tomllib.TOMLDecodeError as exc:
            toml_error = f"TOMLDecodeError: {exc}"
        else:
            project = parsed.get("project")
            if isinstance(project, Mapping):
                proj_ver = project.get("version")
                if isinstance(proj_ver, str) and proj_ver.strip():
                    versions.setdefault("pyproject.toml", proj_ver.strip())
                proj_deps = project.get("dependencies")
                if not deps and isinstance(proj_deps, list):
                    deps = _as_str_list(proj_deps)

    current_version = str(data.get("current_version") or "").strip()
    if current_version:
        versions.setdefault("current_version", current_version)
    elif versions:
        current_version = next(iter(versions.values()))

    out = dict(data)
    out.update(
        {
            "parsed_versions": versions,
            "parsed_dependencies": deps,
            "canonical_version": current_version,
            "toml_error": toml_error,
            **_s0_meta(),
        }
    )
    return out


def _update_check_version_drift(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    if "parsed_versions" not in data:
        data = _update_parse_version_and_deps(data)

    versions: Mapping[str, str] = data.get("parsed_versions") or {}
    canonical = str(data.get("canonical_version") or "").strip()
    toml_error = str(data.get("toml_error") or "")

    invalid_versions = {src: ver for src, ver in versions.items() if not _SEMVER_RE.match(ver)}
    drift = {src: ver for src, ver in versions.items() if canonical and ver != canonical}

    changelog_text = data.get("changelog_text")
    changelog_has_version: bool | None = None
    if isinstance(changelog_text, str) and changelog_text.strip() and canonical:
        changelog_has_version = canonical in changelog_text

    ok = (
        not toml_error
        and not invalid_versions
        and not drift
        and (changelog_has_version is not False)
    )
    return {
        "ok": ok,
        "canonical_version": canonical,
        "semver_valid": len(invalid_versions) == 0,
        "invalid_versions": invalid_versions,
        "drift": drift,
        "changelog_has_version": changelog_has_version,
        "toml_error": toml_error,
        **_s0_meta(),
    }


def _update_check_dependency_pins(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    if "parsed_dependencies" not in data:
        data = _update_parse_version_and_deps(data)

    deps = _as_str_list(data.get("parsed_dependencies"))
    require_zero = bool(data.get("require_zero_runtime_deps", False))
    unpinned: list[str] = []
    wildcard_pins: list[str] = []
    seen_names: set[str] = set()
    duplicates: list[str] = []

    for spec in deps:
        match = _DEP_NAME_RE.match(spec)
        if not match:
            unpinned.append(spec)
            continue
        pkg_name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        if pkg_name in seen_names:
            duplicates.append(pkg_name)
        seen_names.add(pkg_name)

        if ".*" in spec or spec.endswith("*"):
            wildcard_pins.append(spec)
        if not _PIN_SPEC_RE.search(spec) and " @ " not in spec:
            unpinned.append(spec)

    zero_ok = len(deps) == 0
    ok = (not unpinned) and (not wildcard_pins) and (not duplicates) and (not require_zero or zero_ok)
    return {
        "ok": ok,
        "dependency_count": len(deps),
        "unpinned": unpinned,
        "wildcard_pins": wildcard_pins,
        "duplicates": sorted(set(duplicates)),
        "zero_runtime_deps": zero_ok,
        **_s0_meta(),
    }


# ---------------------------------------------------------------------------
# 4. security_hygiene handlers
# ---------------------------------------------------------------------------

_MUTABLE_ACTION_RE = re.compile(r"uses\s*:\s*[^\s@#]+@(main|master|HEAD|latest)\b", re.IGNORECASE)
_INSECURE_HTTP_RE = re.compile(r"http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s\"'<>]+", re.IGNORECASE)
_PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^|\r\n]*\|\s*(?:ba)?sh\b", re.IGNORECASE)

_DANGEROUS_LINE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SEC-EVAL", re.compile(r"\beval\s*\(")),
    ("SEC-EXEC", re.compile(r"\bexec\s*\(")),
    ("SEC-PICKLE", re.compile(r"\bpickle\.loads?\s*\(")),
    ("SEC-SHELL-TRUE", re.compile(r"\bshell\s*=\s*True\b")),
    ("SEC-BARE-EXCEPT", re.compile(r"^\s*except\s*:")),
)
_YAML_LOAD_RE = re.compile(r"\byaml\.load\s*\(([^)]*)\)")

_SEC_TOKEN_PARTS: tuple[tuple[str, str, str], ...] = (
    ("SEC-TOKEN-GHP", "gh", r"p_[A-Za-z0-9]{20,}"),
    ("SEC-TOKEN-GHO", "gh", r"o_[A-Za-z0-9]{20,}"),
    ("SEC-TOKEN-PAT", "github", r"_pat_[A-Za-z0-9_]{20,}"),
    ("SEC-TOKEN-SK", "s", r"k-[A-Za-z0-9\-_]{16,}"),
    ("SEC-TOKEN-AWS", "AK", r"IA[0-9A-Z]{16}"),
    ("SEC-TOKEN-SLACK", "xo", r"x[baprs]-[A-Za-z0-9\-]{10,}"),
)
_SEC_HYGIENE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "private_key",
        "SEC-PRIVKEY",
        re.compile(r"-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + r" KEY-----"),
    ),
    *(
        ("token", rule_id, re.compile(r"\b" + prefix + rest + r"\b"))
        for rule_id, prefix, rest in _SEC_TOKEN_PARTS
    ),
    ("host_path", "SEC-PATH-WIN-USERS", re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\" + r"[^\s\"'<>]+")),
    ("host_path", "SEC-PATH-MAC-USERS", re.compile(r"/" + r"Users/" + r"[^\s\"'<>]+")),
    ("host_path", "SEC-PATH-LINUX-HOME", re.compile(r"/" + r"home/" + r"[^\s\"'<>]+")),
)


def _security_scan_supply_chain(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    workflow_text = str(data.get("workflow_text") or "")
    content = str(data.get("content") or "")
    combined_text = "\n".join(part for part in (workflow_text, content) if part)
    findings: list[dict[str, Any]] = []

    for line_no, line in enumerate(combined_text.splitlines(), start=1):
        if _MUTABLE_ACTION_RE.search(line):
            findings.append({"kind": "supply_chain", "line": line_no, "rule_id": "SEC-MUTABLE-ACTION"})
        if _INSECURE_HTTP_RE.search(line):
            findings.append({"kind": "supply_chain", "line": line_no, "rule_id": "SEC-INSECURE-HTTP"})
        if _PIPE_TO_SHELL_RE.search(line):
            findings.append({"kind": "supply_chain", "line": line_no, "rule_id": "SEC-PIPE-TO-SHELL"})

    for idx, dep in enumerate(_as_str_list(data.get("dependencies")), start=1):
        if dep.startswith("http://") or ("git+http://" in dep):
            findings.append({"kind": "supply_chain", "line": idx, "rule_id": "SEC-INSECURE-DEP-URL"})

    out = dict(data)
    out.update(
        {
            "clean": len(findings) == 0,
            "finding_count": len(findings),
            "findings": findings,
            "supply_chain_findings": findings,
            **_s0_meta(),
        }
    )
    return out


def _security_scan_dangerous_patterns(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    content = str(data["content"]) if "content" in data else extract_text(inp)
    findings: list[dict[str, Any]] = []

    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        for rule_id, pattern in _DANGEROUS_LINE_RULES:
            if pattern.search(line):
                findings.append({"kind": "dangerous_pattern", "line": line_no, "rule_id": rule_id})
        yaml_match = _YAML_LOAD_RE.search(line)
        if yaml_match and "SafeLoader" not in yaml_match.group(1):
            findings.append({"kind": "dangerous_pattern", "line": line_no, "rule_id": "SEC-YAML-LOAD"})

    prior = data.get("supply_chain_findings")
    combined = [*prior, *findings] if isinstance(prior, list) else list(findings)
    return {
        "clean": len(combined) == 0,
        "finding_count": len(combined),
        "findings": combined,
        "dangerous_pattern_findings": findings,
        **_s0_meta(),
    }


def _security_check_public_hygiene(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    content = str(data["content"]) if "content" in data else extract_text(inp)
    do_redact = bool(data.get("redact", True))
    findings: list[dict[str, Any]] = []
    redacted_lines: list[str] = []

    for line_no, line in enumerate(content.splitlines(), start=1):
        out_line = line
        for kind, rule_id, pattern in _SEC_HYGIENE_RULES:
            if pattern.search(line):
                findings.append({"kind": kind, "line": line_no, "rule_id": rule_id})
                if do_redact:
                    out_line = pattern.sub(f"[REDACTED:{rule_id}]", out_line)
        redacted_lines.append(out_line)

    return {
        "clean": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
        "redacted_content": "\n".join(redacted_lines) if do_redact else content,
        **_s0_meta(),
    }


WORKFLOW_LIBRARY_S0_HANDLERS: dict[str, Callable[..., Any]] = {
    "exorcise_audit:scan_file_inventory": _exorcise_scan_inventory,
    "exorcise_audit:detect_monoliths_and_stale": _exorcise_detect_monoliths_and_stale,
    "exorcise_audit:detect_dead_symbols": _exorcise_detect_dead_symbols,
    "plan_roadmap:normalize_tasks": _roadmap_normalize_tasks,
    "plan_roadmap:check_disjoint_waves": _roadmap_check_disjoint_waves,
    "plan_roadmap:toposort_dependencies": _roadmap_toposort_dependencies,
    "update_hygiene:parse_version_and_deps": _update_parse_version_and_deps,
    "update_hygiene:check_version_drift": _update_check_version_drift,
    "update_hygiene:check_dependency_pins": _update_check_dependency_pins,
    "security_hygiene:scan_supply_chain": _security_scan_supply_chain,
    "security_hygiene:scan_dangerous_patterns": _security_scan_dangerous_patterns,
    "security_hygiene:check_public_hygiene": _security_check_public_hygiene,
}


def resolve_workflow_library_s0_handler(ref: str) -> Callable[..., Any] | None:
    """Resolve a deterministic S0 handler for daily-workflow bundled library packs."""
    return WORKFLOW_LIBRARY_S0_HANDLERS.get(ref)
