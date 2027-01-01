"""Pure-stdlib static AST capability analyzer for SmartScript pack sandboxing.

Inspects Python source code strings and pack manifests without executing any
code, enforcing declared algebraic effect rows (``read_only``, ``fs_write``,
``net``, ``process``, ``secret_access``) and failing closed on syntax errors
or dynamic escape hatches.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from smartscript_depot.core.effects import (
    CANONICAL_EFFECTS,
    normalize_effect_row,
    order_effects,
)
from smartscript_depot.verification.sandbox_isolation_verifier import (
    IsolationVerificationReceipt,
    IsolationViolation,
    SandboxIsolationProfile,
    verify_sandbox_isolation,
)

__all__ = [
    "CapabilityViolation",
    "IsolationVerificationReceipt",
    "IsolationViolation",
    "SandboxCapabilityResult",
    "SandboxIsolationProfile",
    "analyze_pack_capabilities",
    "analyze_python_source",
    "verify_sandbox_isolation",
]

_INLINE_CODE_KEYS: tuple[str, ...] = ("code", "source", "python_source")
_WALK_LIST_KEYS: tuple[str, ...] = ("steps", "args", "children", "branches", "arms", "candidates")
_WALK_MAP_KEYS: tuple[str, ...] = (
    "expr",
    "params",
    "left",
    "right",
    "body",
    "inner",
    "step",
    "fast_arm",
    "deep_arm",
    "then",
    "else",
    "on_true",
    "on_false",
)

_PROCESS_MODULES: frozenset[str] = frozenset({"subprocess"})
_NET_MODULES: frozenset[str] = frozenset(
    {"socket", "urllib", "urllib.request", "http.client", "ftplib", "smtplib", "ssl"}
)

_OS_PROCESS_FUNCS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "execv",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "fork",
        "posix_spawn",
        "posix_spawnp",
    }
)
_OS_FS_WRITE_FUNCS: frozenset[str] = frozenset(
    {
        "remove",
        "unlink",
        "rmdir",
        "removedirs",
        "rename",
        "replace",
        "chmod",
        "chown",
        "mkdir",
        "makedirs",
        "truncate",
    }
)
_SHUTIL_FS_WRITE_FUNCS: frozenset[str] = frozenset(
    {"rmtree", "move", "copy", "copy2", "copyfile", "copytree"}
)
_PATH_FS_WRITE_METHODS: frozenset[str] = frozenset(
    {
        "unlink",
        "rmdir",
        "write_text",
        "write_bytes",
        "rename",
        "replace",
        "chmod",
        "mkdir",
        "touch",
    }
)

_FORBIDDEN_DYNAMIC_BUILTINS: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__"}
)
_RISKY_GETATTR_MODULES: frozenset[str] = frozenset(
    {
        "os",
        "subprocess",
        "shutil",
        "builtins",
        "importlib",
        "socket",
        "urllib",
        "http",
        "sys",
    }
)
_DANGEROUS_ATTR_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "rmtree",
        "eval",
        "exec",
        "compile",
        "__import__",
        "import_module",
        "__subclasses__",
        "__globals__",
        "__builtins__",
    }
)
_WRITE_MODE_CHARS: frozenset[str] = frozenset({"w", "a", "x", "+"})


@dataclass(frozen=True)
class CapabilityViolation:
    """Single static sandbox capability violation."""

    rule_id: str
    capability: str
    message: str
    lineno: int
    col_offset: int
    symbol: str
    node_path: str = "code"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "capability": self.capability,
            "message": self.message,
            "lineno": self.lineno,
            "col_offset": self.col_offset,
            "symbol": self.symbol,
            "node_path": self.node_path,
        }


@dataclass(frozen=True)
class SandboxCapabilityResult:
    """Result of static AST sandbox capability analysis."""

    valid: bool
    declared_effects: tuple[str, ...]
    detected_capabilities: tuple[str, ...]
    violations: tuple[CapabilityViolation, ...]

    @property
    def ok(self) -> bool:
        return self.valid

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "ok": self.ok,
            "declared_effects": list(self.declared_effects),
            "detected_capabilities": list(self.detected_capabilities),
            "violations": [v.to_dict() for v in self.violations],
        }


def _module_capability(module_name: str) -> str | None:
    """Map an imported module name to its required canonical capability, if any."""
    if module_name in _PROCESS_MODULES or module_name.startswith("subprocess."):
        return "process"
    if module_name in _NET_MODULES or any(
        module_name.startswith(f"{mod}.") for mod in _NET_MODULES
    ):
        return "net"
    return None


def _dotted_name(node: ast.AST) -> str | None:
    """Extract a dotted identifier chain from Name / Attribute AST nodes."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        if parent is not None:
            return f"{parent}.{node.attr}"
    return None


def _mode_requires_write(mode_node: ast.AST | None) -> bool:
    """Return True if an open() mode AST node implies write/mutate or is dynamic."""
    if mode_node is None:
        return False
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(ch in _WRITE_MODE_CHARS for ch in mode_node.value)
    return True


def _extract_open_mode_arg(call: ast.Call, *, positional_index: int) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == "mode":
            return kw.value
    if len(call.args) > positional_index:
        return call.args[positional_index]
    return None


class _CapabilityVisitor(ast.NodeVisitor):
    """AST visitor that tracks import aliases and enforces capability rules."""

    def __init__(self, *, allowed: frozenset[str], node_path: str) -> None:
        self._allowed = allowed
        self._node_path = node_path
        self._module_aliases: dict[str, str] = {}
        self._symbol_aliases: dict[str, str] = {}
        self.detected: set[str] = set()
        self.violations: list[CapabilityViolation] = []

    def _record_violation(
        self,
        node: ast.AST,
        *,
        rule_id: str,
        capability: str,
        symbol: str,
        message: str,
    ) -> None:
        self.violations.append(
            CapabilityViolation(
                rule_id=rule_id,
                capability=capability,
                message=message,
                lineno=getattr(node, "lineno", 0),
                col_offset=getattr(node, "col_offset", 0),
                symbol=symbol,
                node_path=self._node_path,
            )
        )

    def _require_capability(
        self,
        node: ast.AST,
        *,
        capability: str,
        rule_id: str,
        symbol: str,
        message: str,
    ) -> None:
        if capability in CANONICAL_EFFECTS:
            self.detected.add(capability)
        if capability not in self._allowed:
            self._record_violation(
                node,
                rule_id=rule_id,
                capability=capability,
                symbol=symbol,
                message=message,
            )

    def _resolve_target(self, node: ast.AST) -> str | None:
        dotted = _dotted_name(node)
        if dotted is None:
            return None
        parts = dotted.split(".")
        head = parts[0]
        tail = parts[1:]
        if head in self._symbol_aliases:
            base = self._symbol_aliases[head]
            return ".".join([base, *tail]) if tail else base
        if head in self._module_aliases:
            base = self._module_aliases[head]
            return ".".join([base, *tail]) if tail else base
        return dotted

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            mod_name = alias.name
            bound_name = alias.asname or mod_name.split(".")[0]
            self._module_aliases[bound_name] = mod_name if alias.asname else mod_name.split(".")[0]
            cap = _module_capability(mod_name)
            if cap is not None:
                self._require_capability(
                    node,
                    capability=cap,
                    rule_id="SANDBOX_FORBIDDEN_IMPORT",
                    symbol=mod_name,
                    message=f"Import '{mod_name}' requires '{cap}' capability",
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod_name = node.module or ""
        cap = _module_capability(mod_name)
        for alias in node.names:
            if alias.name == "*":
                if cap is not None:
                    self._require_capability(
                        node,
                        capability=cap,
                        rule_id="SANDBOX_FORBIDDEN_IMPORT",
                        symbol=f"{mod_name}.*",
                        message=f"Wildcard import from '{mod_name}' requires '{cap}' capability",
                    )
                continue
            bound_name = alias.asname or alias.name
            full_symbol = f"{mod_name}.{alias.name}" if mod_name else alias.name
            self._symbol_aliases[bound_name] = full_symbol
            if cap is not None:
                self._require_capability(
                    node,
                    capability=cap,
                    rule_id="SANDBOX_FORBIDDEN_IMPORT",
                    symbol=full_symbol,
                    message=f"Import '{full_symbol}' requires '{cap}' capability",
                )
            elif full_symbol in {
                *(f"os.{fn}" for fn in _OS_PROCESS_FUNCS),
                *(f"os.{fn}" for fn in _OS_FS_WRITE_FUNCS),
                *(f"shutil.{fn}" for fn in _SHUTIL_FS_WRITE_FUNCS),
            }:
                req_cap = "process" if full_symbol.startswith("os.") and alias.name in _OS_PROCESS_FUNCS else "fs_write"
                self._require_capability(
                    node,
                    capability=req_cap,
                    rule_id="SANDBOX_FORBIDDEN_IMPORT",
                    symbol=full_symbol,
                    message=f"Import '{full_symbol}' requires '{req_cap}' capability",
                )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.value, ast.Call):
            callee = self._resolve_target(node.value.func)
            if callee in {"globals", "locals", "builtins.globals", "builtins.locals"}:
                self._record_violation(
                    node,
                    rule_id="SANDBOX_DYNAMIC_SCOPE_ESCAPE",
                    capability="escape",
                    symbol=f"{callee}[...]",
                    message=f"Dynamic scope subscripting via '{callee}()' is forbidden in sandbox",
                )
        self.generic_visit(node)

    def _check_dynamic_call(self, node: ast.Call, resolved: str) -> bool:
        if resolved in _FORBIDDEN_DYNAMIC_BUILTINS or resolved in {
            f"builtins.{name}" for name in _FORBIDDEN_DYNAMIC_BUILTINS
        }:
            self.detected.add("process")
            rule_id = "SANDBOX_DYNAMIC_IMPORT" if resolved.endswith("__import__") else "SANDBOX_DYNAMIC_EXEC"
            self._record_violation(
                node,
                rule_id=rule_id,
                capability="process",
                symbol=resolved,
                message=f"Dynamic execution/import '{resolved}()' is forbidden in sandbox",
            )
            return True
        if resolved == "importlib.import_module":
            self.detected.add("process")
            self._record_violation(
                node,
                rule_id="SANDBOX_DYNAMIC_IMPORT",
                capability="process",
                symbol=resolved,
                message="Dynamic import 'importlib.import_module()' is forbidden in sandbox",
            )
            return True
        if resolved in {"getattr", "builtins.getattr"}:
            self._check_getattr_call(node)
            return True
        if resolved in {"setattr", "delattr", "builtins.setattr", "builtins.delattr"}:
            if node.args:
                target_name = self._resolve_target(node.args[0])
                if target_name and target_name.split(".")[0] in self._module_aliases.values():
                    self._record_violation(
                        node,
                        rule_id="SANDBOX_DYNAMIC_MUTATION",
                        capability="escape",
                        symbol=resolved,
                        message=f"Dynamic module mutation '{resolved}({target_name}, ...)' is forbidden",
                    )
            return True
        return False

    def _check_getattr_call(self, node: ast.Call) -> None:
        if len(node.args) < 2:
            return
        target = self._resolve_target(node.args[0]) or ""
        target_root = target.split(".")[0] if target else ""
        attr_arg = node.args[1]
        is_dynamic_attr = not (isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str))
        attr_name = attr_arg.value if not is_dynamic_attr and isinstance(attr_arg, ast.Constant) else None

        if (
            is_dynamic_attr
            or target_root in _RISKY_GETATTR_MODULES
            or (isinstance(attr_name, str) and attr_name in _DANGEROUS_ATTR_NAMES)
        ):
            self._record_violation(
                node,
                rule_id="SANDBOX_DYNAMIC_GETATTR",
                capability="escape",
                symbol=f"getattr({target or '?'}, {attr_name or '<dynamic>'})",
                message="Dynamic or privileged getattr() escape hatch is forbidden in sandbox",
            )

    def _check_resolved_call(self, node: ast.Call, resolved: str) -> None:
        if self._check_dynamic_call(node, resolved):
            return
        if resolved.startswith("subprocess."):
            self._require_capability(
                node,
                capability="process",
                rule_id="SANDBOX_FORBIDDEN_CALL",
                symbol=resolved,
                message=f"Call '{resolved}()' requires 'process' capability",
            )
            return
        if resolved.startswith("os."):
            fn = resolved.split(".", 1)[1]
            if fn in _OS_PROCESS_FUNCS:
                self._require_capability(
                    node,
                    capability="process",
                    rule_id="SANDBOX_FORBIDDEN_CALL",
                    symbol=resolved,
                    message=f"Call '{resolved}()' requires 'process' capability",
                )
                return
            if fn in _OS_FS_WRITE_FUNCS:
                self._require_capability(
                    node,
                    capability="fs_write",
                    rule_id="SANDBOX_FORBIDDEN_CALL",
                    symbol=resolved,
                    message=f"Call '{resolved}()' requires 'fs_write' capability",
                )
                return
        if resolved.startswith("shutil."):
            fn = resolved.split(".", 1)[1]
            if fn in _SHUTIL_FS_WRITE_FUNCS:
                self._require_capability(
                    node,
                    capability="fs_write",
                    rule_id="SANDBOX_FORBIDDEN_CALL",
                    symbol=resolved,
                    message=f"Call '{resolved}()' requires 'fs_write' capability",
                )
                return
        if resolved in {"open", "io.open", "builtins.open"}:
            mode_node = _extract_open_mode_arg(node, positional_index=1)
            if _mode_requires_write(mode_node):
                self._require_capability(
                    node,
                    capability="fs_write",
                    rule_id="SANDBOX_FS_WRITE_OPEN",
                    symbol=resolved,
                    message=f"Call '{resolved}()' with write/mutate mode requires 'fs_write' capability",
                )
            return
        cap = _module_capability(resolved)
        if cap is not None:
            self._require_capability(
                node,
                capability=cap,
                rule_id="SANDBOX_FORBIDDEN_CALL",
                symbol=resolved,
                message=f"Call '{resolved}()' requires '{cap}' capability",
            )

    def visit_Call(self, node: ast.Call) -> None:
        resolved = self._resolve_target(node.func)
        if resolved is not None:
            self._check_resolved_call(node, resolved)
        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr in _PATH_FS_WRITE_METHODS:
                self._require_capability(
                    node,
                    capability="fs_write",
                    rule_id="SANDBOX_FS_WRITE_METHOD",
                    symbol=f"*.{attr}",
                    message=f"Method call '.{attr}()' requires 'fs_write' capability",
                )
            elif attr == "open" and resolved not in {"io.open", "builtins.open"}:
                mode_node = _extract_open_mode_arg(node, positional_index=0)
                if _mode_requires_write(mode_node):
                    self._require_capability(
                        node,
                        capability="fs_write",
                        rule_id="SANDBOX_FS_WRITE_OPEN",
                        symbol="*.open",
                        message="Method call '.open()' with write/mutate mode requires 'fs_write' capability",
                    )
        self.generic_visit(node)


def analyze_python_source(
    source: str,
    *,
    declared_effects: Iterable[str] | None = None,
    node_path: str = "code",
) -> SandboxCapabilityResult:
    """Statically AST-scan Python source code against declared effect rows."""
    allowed = normalize_effect_row(declared_effects)
    ordered_declared = order_effects(allowed)

    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        violation = CapabilityViolation(
            rule_id="SANDBOX_SYNTAX_ERROR",
            capability="syntax",
            message=f"Unparseable Python source at {node_path}: {exc.msg}",
            lineno=exc.lineno or 0,
            col_offset=exc.offset or 0,
            symbol="<syntax>",
            node_path=node_path,
        )
        return SandboxCapabilityResult(
            valid=False,
            declared_effects=ordered_declared,
            detected_capabilities=(),
            violations=(violation,),
        )

    visitor = _CapabilityVisitor(allowed=allowed, node_path=node_path)
    visitor.visit(tree)

    detected = order_effects(visitor.detected) if visitor.detected else ()
    return SandboxCapabilityResult(
        valid=len(visitor.violations) == 0,
        declared_effects=ordered_declared,
        detected_capabilities=detected,
        violations=tuple(visitor.violations),
    )


def _collect_inline_sources(
    node: Mapping[str, Any],
    *,
    path: str,
    out: dict[str, str],
) -> None:
    for key in _INLINE_CODE_KEYS:
        val = node.get(key)
        if isinstance(val, str) and val.strip():
            code_path = f"{path}.{key}" if path else key
            out[code_path] = val

    for list_key in _WALK_LIST_KEYS:
        items = node.get(list_key)
        if isinstance(items, list):
            for idx, item in enumerate(items):
                if isinstance(item, Mapping):
                    item_id = str(item.get("id") or idx)
                    child_path = f"{path}.{list_key}[{item_id}]" if path else f"{list_key}[{item_id}]"
                    _collect_inline_sources(item, path=child_path, out=out)

    for map_key in _WALK_MAP_KEYS:
        sub = node.get(map_key)
        if isinstance(sub, Mapping):
            child_path = f"{path}.{map_key}" if path else map_key
            _collect_inline_sources(sub, path=child_path, out=out)


def analyze_pack_capabilities(
    manifest: Mapping[str, Any],
    *,
    sources: Mapping[str, str] | None = None,
    declared_effects: Iterable[str] | None = None,
) -> SandboxCapabilityResult:
    """Analyze inline manifest code and optional external sources against declared effects."""
    raw_declared = declared_effects
    if raw_declared is None:
        raw_declared = manifest.get("effect_row")
        if raw_declared is None:
            raw_declared = manifest.get("effects")
    allowed = normalize_effect_row(raw_declared)
    ordered_declared = order_effects(allowed)

    all_sources: dict[str, str] = {}
    _collect_inline_sources(manifest, path="", out=all_sources)
    if sources:
        for name, code in sources.items():
            if isinstance(code, str) and code.strip():
                all_sources[name] = code

    if not all_sources:
        return SandboxCapabilityResult(
            valid=True,
            declared_effects=ordered_declared,
            detected_capabilities=(),
            violations=(),
        )

    detected: set[str] = set()
    violations: list[CapabilityViolation] = []
    for src_path, code in all_sources.items():
        res = analyze_python_source(
            code,
            declared_effects=allowed,
            node_path=src_path,
        )
        detected.update(res.detected_capabilities)
        violations.extend(res.violations)

    return SandboxCapabilityResult(
        valid=len(violations) == 0,
        declared_effects=ordered_declared,
        detected_capabilities=order_effects(detected) if detected else (),
        violations=tuple(violations),
    )
