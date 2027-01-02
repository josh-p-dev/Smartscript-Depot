"""Shared pure-stdlib CLI helpers for ``smartscript_depot.bridge.*_cli`` modules."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.registry import _ENVELOPE_SIDECAR_SUFFIXES, PackRegistry, validate_entry_point_path
from smartscript_depot.registry.compat_matrix_verifier import PackCompatSpec
from smartscript_depot.verification.pqc_key_rotation import load_public_key

SKIP_SIDECAR_SUFFIXES: tuple[str, ...] = (".envelope.json", ".sig.json", ".consent.json", ".consensus.json", ".pk.json", ".sk.json", ".lock.json")
SKIP_SIDECAR_FILENAMES: frozenset[str] = frozenset({"envelope.json"})
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")
_SHA384_HEX_LEN = 96
ArgDef = tuple[tuple[str, ...], Mapping[str, Any]]

__all__ = [
    "SKIP_SIDECAR_FILENAMES", "SKIP_SIDECAR_SUFFIXES", "ArgDef", "CliSpec", "SubparserSpec",
    "add_common_cli_args", "airlock_and_resolve", "atomic_write_bytes", "atomic_write_json", "atomic_write_text",
    "build_cli_parser", "build_registry", "canonical_json_bytes", "emit_error", "emit_json_or_text",
    "extract_compat_spec", "extract_envelope_data", "find_envelope_sidecar", "has_traversal_segments",
    "is_envelope_sidecar", "is_skipped_json", "is_valid_sha384_hex", "load_explicit_revocations",
    "load_json_object", "load_trusted_keys", "locate_manifest_in_dir", "merge_raw_manifests", "normalize_argv",
    "parse_manifest_json", "parse_registry_root", "positive_int", "resolve_confined_path",
    "resolve_raw_metadata", "run_cli_main", "sha384_bytes", "sha384_canonical_json", "sha384_file",
    "utc_now_iso", "validate_safe_rel_path",
]


@dataclass(frozen=True, slots=True)
class SubparserSpec:
    """Declarative specification for a single CLI subparser."""
    name: str
    help: str = ""
    args: Sequence[ArgDef] = ()
    add_registry_root: bool = False
    add_json: bool = False

@dataclass(frozen=True, slots=True)
class CliSpec:
    """Declarative specification for ``build_cli_parser`` and ``run_cli_main``."""
    prog: str
    description: str
    handler: Callable[[argparse.Namespace], int]
    subcommand: str | None = None
    args: Sequence[ArgDef] = ()
    subparsers: Sequence[SubparserSpec] = ()
    add_registry_root: bool = False
    add_json: bool = False
    json_help: str = "Emit deterministic machine-readable JSON output."
    error_types: tuple[type[BaseException], ...] = (ValueError,)
    default_error_code: str = "error"
    schema_version: str | None = None
    error_extra_fields: Mapping[str, Any] | None = None
    subparser_dest: str = "command"

def utc_now_iso() -> str: return datetime.now(UTC).isoformat().replace("+00:00", "Z")
def canonical_json_bytes(payload: Any) -> bytes: return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
def sha384_bytes(data: bytes) -> str: return hashlib.sha384(data).hexdigest()
def sha384_canonical_json(payload: Any) -> str: return sha384_bytes(canonical_json_bytes(payload))
def has_traversal_segments(raw: str) -> bool: return ".." in raw.replace("\\", "/").split("/")
def is_skipped_json(path: Path) -> bool: return path.name.lower() in SKIP_SIDECAR_FILENAMES or path.name.lower().endswith(SKIP_SIDECAR_SUFFIXES)
def is_envelope_sidecar(path: Path) -> bool: return path.name.lower() == "envelope.json" or path.name.lower().endswith(_ENVELOPE_SIDECAR_SUFFIXES)
def load_json_object(path: Path, *, label: str | None = None) -> dict[str, Any]: return parse_manifest_json(path.read_bytes(), label or path.name)
def merge_raw_manifests(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]: return {**base, **{k: v for k, v in overlay.items() if v is not None}}
def atomic_write_text(path: Path, text: str, *, encoding: str = "utf-8", fsync: bool = False) -> Path: return atomic_write_bytes(path, text.replace("\r\n", "\n").encode(encoding), fsync=fsync)


def sha384_file(path: Path) -> str:
    hasher = hashlib.sha384()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def is_valid_sha384_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != _SHA384_HEX_LEN:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def atomic_write_bytes(path: Path, data: bytes, *, fsync: bool = False) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            if fsync:
                handle.flush()
                os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def atomic_write_json(path: Path, payload: Any, *, indent: int | None = 2, canonical: bool = False, fsync: bool = False) -> Path:
    data = canonical_json_bytes(payload) if canonical else (json.dumps(payload, indent=indent, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    return atomic_write_bytes(path, data, fsync=fsync)


def emit_json_or_text(payload: Any, *, as_json: bool, plain_formatter: Callable[[Any], str], indent: int | None = 2, out_path: str | Path | None = None) -> str:
    rendered = json.dumps(payload, indent=indent, sort_keys=True, ensure_ascii=True) if as_json else plain_formatter(payload)
    if out_path is not None:
        atomic_write_text(Path(out_path), rendered + "\n")
    else:
        print(rendered)
    return rendered


def emit_error(error_code: str, message: str, *, as_json: bool, extra_fields: Mapping[str, Any] | None = None, indent: int | None = None) -> int:
    if as_json:
        payload: dict[str, Any] = {**(extra_fields or {}), "ok": False, "error_code": error_code, "error": message}
        print(json.dumps(payload, indent=indent, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def normalize_argv(argv: Sequence[str] | None, subcommand: str) -> list[str]:
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == subcommand:
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def parse_registry_root(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns, root_dir = namespace.strip().strip("/"), raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def build_registry(registry_roots: Sequence[str] | None = None, *, pqc_strict: bool = False, trust_store_dir: str | Path | None = None) -> PackRegistry:
    registry = PackRegistry(include_defaults=True, discover_plugins=False, pqc_strict=pqc_strict, trust_store_dir=trust_store_dir)
    for spec in registry_roots or ():
        namespace, root_dir = parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def airlock_and_resolve(target: str, registry: PackRegistry) -> Path:
    registry._airlock_uri_input(target)
    if not target.startswith("depot://"):
        validate_entry_point_path(target)
    resolved = registry.resolve_uri(target)
    registry._airlock_resolved_path(target, resolved)
    return resolved


def resolve_raw_metadata(pack_path: Path, registry: PackRegistry, visited: set[Path] | None = None) -> dict[str, Any]:
    seen = visited if visited is not None else set()
    resolved_path = pack_path.resolve()
    if resolved_path in seen:
        return {}
    seen.add(resolved_path)
    raw = load_json_object(resolved_path)
    extends = raw.get("extends")
    parents = [extends.strip()] if isinstance(extends, str) and extends.strip() else [str(i).strip() for i in extends if str(i).strip()] if isinstance(extends, list) else []
    merged_parent: dict[str, Any] = {}
    for parent_ref in parents:
        merged_parent = merge_raw_manifests(merged_parent, resolve_raw_metadata(airlock_and_resolve(parent_ref, registry), registry, seen))
    return merge_raw_manifests(merged_parent, raw)


def positive_int(raw: str, flag_name: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        msg = f"{flag_name} must be a positive integer, got {raw!r}"
        raise ValueError(msg) from exc
    if value <= 0:
        msg = f"{flag_name} must be a positive integer, got {value}"
        raise ValueError(msg)
    return value


def validate_safe_rel_path(raw: str, *, allow_empty: bool = False) -> str:
    if not isinstance(raw, str):
        msg = f"Path must be a string, got {type(raw).__name__}"
        raise TypeError(msg)
    if not raw:
        if allow_empty:
            return ""
        msg = "Path must not be empty."
        raise ValueError(msg)
    if "\x00" in raw or "\\" in raw or raw.startswith("/") or _DRIVE_LETTER_RE.match(raw):
        msg = f"Path must be a safe relative POSIX path: {raw!r}"
        raise ValueError(msg)
    if any(part in ("", ".", "..") for part in raw.split("/")):
        msg = f"Path contains unsafe or empty segment: {raw!r}"
        raise ValueError(msg)
    return raw


def resolve_confined_path(root: Path, rel: str | Path) -> Path:
    clean = validate_safe_rel_path(rel.as_posix() if isinstance(rel, Path) else rel)
    resolved = root.joinpath(*clean.split("/")).resolve(strict=False)
    if not resolved.is_relative_to(root.resolve(strict=False)):
        msg = f"Resolved path escapes root: {clean!r}"
        raise ValueError(msg)
    return resolved


def find_envelope_sidecar(path: Path) -> Path | None:
    candidates = [*(p for s in _ENVELOPE_SIDECAR_SUFFIXES for p in (path.with_suffix(path.suffix + s), path.with_suffix(s))), path.parent / "envelope.json"]
    return next((c for c in candidates if c.is_file()), None)


def locate_manifest_in_dir(target: Path) -> Path | None:
    for pattern in ("*.smartscript.json", "manifest.json", "*.json"):
        matches = sorted(p for p in target.glob(pattern) if p.is_file() and not is_envelope_sidecar(p))
        if matches:
            return matches[0]
    return None


def parse_manifest_json(raw_bytes: bytes, label: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Invalid JSON in pack manifest '{label}': {exc}"
        raise ValueError(msg) from exc
    if not isinstance(parsed, dict):
        msg = f"Pack manifest '{label}' must be a JSON object."
        raise TypeError(msg)
    return parsed


def extract_envelope_data(path: Path, manifest_data: Mapping[str, Any] | None) -> tuple[dict[str, Any] | None, Path | None, str | None]:
    sidecar = find_envelope_sidecar(path)
    if sidecar is not None:
        try:
            loaded = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, sidecar, f"Malformed envelope sidecar '{sidecar.name}': {exc}"
        return (loaded, sidecar, None) if isinstance(loaded, dict) else (None, sidecar, f"Envelope sidecar '{sidecar.name}' must be a JSON object.")
    if manifest_data is not None:
        embedded = manifest_data.get("pqc_envelope") if manifest_data.get("pqc_envelope") is not None else manifest_data.get("envelope")
        return (embedded, None, None) if isinstance(embedded, dict) else (None, None, "Embedded envelope field must be a JSON object.") if embedded is not None else (None, None, None)
    return None, None, None


def load_trusted_keys(trust_store_dir: str | Path | None) -> tuple[dict[str, bytes], str | None]:
    if trust_store_dir is None:
        return {}, None
    root = Path(trust_store_dir)
    if not root.is_dir():
        return {}, f"Trust store directory not found: {root.name}"
    keys: dict[str, bytes] = {}
    for pk_file in sorted(root.glob("*.pk.json")):
        try:
            pk_bytes, key_id, _alg = load_public_key(pk_file)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            return {}, f"Failed to load public key '{pk_file.name}': {exc}"
        keys[key_id] = pk_bytes
    return keys, None


def load_explicit_revocations(trust_store_path: str | Path | None) -> tuple[set[str], set[str]]:
    if trust_store_path is None:
        return set(), set()
    from smartscript_depot.bridge.trust_cli import DEFAULT_REGISTRY_ID, load_revocation_state, load_trust_store
    store_path = Path(trust_store_path)
    store = load_trust_store(store_path)
    revoked_ids: set[str] = set()
    revoked_digests: set[str] = set()

    def _collect(items: Sequence[Any], *, require_revoked: bool) -> None:
        for entry in items:
            if not isinstance(entry, Mapping) or (require_revoked and str(entry.get("status", "")).lower() != "revoked"):
                continue
            kid, digest = str(entry.get("key_id", "")).strip(), str(entry.get("root_sha384", "")).strip().lower()
            if kid:
                revoked_ids.add(kid)
            if digest:
                revoked_digests.add(digest)

    _collect(store.get("keys", []), require_revoked=True)
    entries, _log, _ckpt = load_revocation_state(store_path.parent / "revocation_log.json", store_path.parent / "revocation_checkpoint.json", registry_id=str(store.get("registry_id", DEFAULT_REGISTRY_ID)))
    _collect(entries, require_revoked=False)
    return revoked_ids, revoked_digests


def extract_compat_spec(manifest: Mapping[str, Any], fallback_name: str, *, default_org: str = "default") -> PackCompatSpec:
    raw_id = str(manifest.get("id") or manifest.get("name") or fallback_name).strip()
    org, name = raw_id.split("/", 1) if "/" in raw_id else (default_org, raw_id)
    version, raw_req_py = str(manifest.get("version") or "0.0.0").strip(), manifest.get("requires_python")
    deps: dict[str, str] = {str(k).strip(): str(v).strip() for k, v in (manifest.get("dependencies") or {}).items() if str(k).strip()} if isinstance(manifest.get("dependencies"), Mapping) else {}
    for field in ("extends", "uses"):
        raw_refs = manifest.get(field)
        refs = [raw_refs.strip()] if isinstance(raw_refs, str) and raw_refs.strip() else [str(i).strip() for i in raw_refs if str(i).strip()] if isinstance(raw_refs, list) else []
        for ref in refs:
            rn, rv = ref.split("@", 1) if "@" in ref else (ref, "*")
            deps.setdefault(rn.strip(), rv.strip())
    return PackCompatSpec(org=org.strip() or default_org, name=name.strip() or fallback_name, version=version, requires_python=">=3.11" if raw_req_py is None else str(raw_req_py).strip(), dependencies=deps)


def add_common_cli_args(parser: argparse.ArgumentParser, *, registry_root: bool = False, json_flag: bool = True, json_help: str = "Emit deterministic machine-readable JSON output.") -> None:
    if registry_root:
        parser.add_argument("--registry-root", action="append", default=None, help="Register an additional filesystem root as namespace=dir (repeatable).")
    if json_flag:
        parser.add_argument("--json", action="store_true", help=json_help)


def build_cli_parser(spec: CliSpec) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=spec.prog, description=spec.description)
    for flags, kwargs in spec.args:
        parser.add_argument(*flags, **kwargs)
    add_common_cli_args(parser, registry_root=spec.add_registry_root, json_flag=spec.add_json, json_help=spec.json_help)
    if spec.subparsers:
        sub = parser.add_subparsers(dest=spec.subparser_dest, required=True)
        for sp in spec.subparsers:
            p = sub.add_parser(sp.name, help=sp.help)
            for flags, kwargs in sp.args:
                p.add_argument(*flags, **kwargs)
            add_common_cli_args(p, registry_root=sp.add_registry_root, json_flag=sp.add_json, json_help=spec.json_help)
    return parser


def run_cli_main(spec: CliSpec, argv: Sequence[str] | None = None) -> int:
    norm = normalize_argv(argv, spec.subcommand) if spec.subcommand else list(sys.argv[1:] if argv is None else argv)
    args = build_cli_parser(spec).parse_args(norm)
    try:
        return spec.handler(args)
    except spec.error_types as exc:
        extra = {**(spec.error_extra_fields or {}), **({"schema_version": spec.schema_version} if spec.schema_version else {})}
        return emit_error(str(getattr(exc, "error_code", spec.default_error_code)), str(exc), as_json=bool(getattr(args, "json", False)), extra_fields=extra or None)
