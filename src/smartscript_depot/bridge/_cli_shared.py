"""Shared pure-stdlib CLI helpers for ``smartscript_depot.bridge.*_cli`` modules."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from smartscript_depot.core.registry import _ENVELOPE_SIDECAR_SUFFIXES, PackRegistry
from smartscript_depot.registry.compat_matrix_verifier import PackCompatSpec
from smartscript_depot.verification.pqc_key_rotation import load_public_key

SKIP_SIDECAR_SUFFIXES: tuple[str, ...] = (
    ".envelope.json", ".sig.json", ".consent.json", ".consensus.json", ".pk.json", ".sk.json", ".lock.json",
)
SKIP_SIDECAR_FILENAMES: frozenset[str] = frozenset({"envelope.json"})

__all__ = [
    "SKIP_SIDECAR_FILENAMES",
    "SKIP_SIDECAR_SUFFIXES",
    "add_common_cli_args",
    "atomic_write_text",
    "build_registry",
    "canonical_json_bytes",
    "emit_error",
    "emit_json_or_text",
    "extract_compat_spec",
    "extract_envelope_data",
    "find_envelope_sidecar",
    "has_traversal_segments",
    "is_envelope_sidecar",
    "is_skipped_json",
    "load_json_object",
    "load_trusted_keys",
    "locate_manifest_in_dir",
    "normalize_argv",
    "parse_manifest_json",
    "parse_registry_root",
    "positive_int",
    "sha384_bytes",
    "sha384_canonical_json",
    "sha384_file",
    "utc_now_iso",
]


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 ``Z`` format."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: UP017


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize *payload* to deterministic canonical ASCII JSON bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha384_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA-384 digest of *data*."""
    return hashlib.sha384(data).hexdigest()


def sha384_canonical_json(payload: Any) -> str:
    """Return the lowercase hex SHA-384 digest of canonical JSON for *payload*."""
    return sha384_bytes(canonical_json_bytes(payload))


def sha384_file(path: Path) -> str:
    """Return the lowercase hex SHA-384 digest of the file at *path*."""
    hasher = hashlib.sha384()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def atomic_write_text(path: Path, text: str, *, encoding: str = "utf-8") -> Path:
    """Atomically write *text* to *path* via a sibling temporary file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def emit_json_or_text(
    payload: Any,
    *,
    as_json: bool,
    plain_formatter: Callable[[Any], str],
    indent: int | None = 2,
    out_path: str | Path | None = None,
) -> str:
    """Render *payload* as JSON or plain text, optionally writing atomically to *out_path*."""
    rendered = json.dumps(payload, indent=indent, sort_keys=True, ensure_ascii=True) if as_json else plain_formatter(payload)
    if out_path is not None:
        atomic_write_text(Path(out_path), rendered + "\n")
    else:
        print(rendered)
    return rendered


def emit_error(
    error_code: str,
    message: str,
    *,
    as_json: bool,
    extra_fields: Mapping[str, Any] | None = None,
    indent: int | None = None,
) -> int:
    """Emit a structured JSON or plain-text error message to stderr and return exit code 1."""
    if as_json:
        payload: dict[str, Any] = {**(extra_fields or {}), "ok": False, "error_code": error_code, "error": message}
        print(json.dumps(payload, indent=indent, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def normalize_argv(argv: Sequence[str] | None, subcommand: str) -> list[str]:
    """Strip an optional leading *subcommand* token before positional arguments."""
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == subcommand:
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def parse_registry_root(spec: str) -> tuple[str, Path]:
    """Parse a ``namespace=dir`` CLI flag value into ``(namespace, Path)``."""
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns, root_dir = namespace.strip().strip("/"), raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def build_registry(registry_roots: Sequence[str] | None = None, *, pqc_strict: bool = False) -> PackRegistry:
    """Build a ``PackRegistry`` with defaults enabled and optional ``namespace=dir`` roots."""
    registry = PackRegistry(include_defaults=True, discover_plugins=False, pqc_strict=pqc_strict)
    for spec in registry_roots or ():
        namespace, root_dir = parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def positive_int(raw: str, flag_name: str) -> int:
    """Parse *raw* as a strictly positive integer for CLI flag *flag_name*."""
    try:
        value = int(raw)
    except ValueError as exc:
        msg = f"{flag_name} must be a positive integer, got {raw!r}"
        raise ValueError(msg) from exc
    if value <= 0:
        msg = f"{flag_name} must be a positive integer, got {value}"
        raise ValueError(msg)
    return value


def has_traversal_segments(raw: str) -> bool:
    """Return ``True`` if *raw* contains ``..`` path traversal segments."""
    return ".." in raw.replace("\\", "/").split("/")


def is_skipped_json(path: Path) -> bool:
    """Return ``True`` for sidecar/key/lock JSON files that are not pack manifests."""
    name_lower = path.name.lower()
    return name_lower in SKIP_SIDECAR_FILENAMES or any(name_lower.endswith(s) for s in SKIP_SIDECAR_SUFFIXES)


def is_envelope_sidecar(path: Path) -> bool:
    """Return ``True`` for detached PQC envelope sidecar JSON files."""
    name = path.name.lower()
    return name == "envelope.json" or name.endswith(_ENVELOPE_SIDECAR_SUFFIXES)


def find_envelope_sidecar(path: Path) -> Path | None:
    """Locate a detached PQC envelope sidecar adjacent to *path*."""
    candidates = [
        *(p for s in _ENVELOPE_SIDECAR_SUFFIXES for p in (path.with_suffix(path.suffix + s), path.with_suffix(s))),
        path.parent / "envelope.json",
    ]
    return next((c for c in candidates if c.is_file()), None)


def locate_manifest_in_dir(target: Path) -> Path | None:
    """Locate the primary SmartScript manifest JSON file inside directory *target*."""
    for pattern in ("*.smartscript.json", "manifest.json", "*.json"):
        matches = sorted(p for p in target.glob(pattern) if p.is_file() and not is_envelope_sidecar(p))
        if matches:
            return matches[0]
    return None


def parse_manifest_json(raw_bytes: bytes, label: str) -> dict[str, Any]:
    """Decode UTF-8 (with optional BOM) JSON bytes and verify the root is a JSON object."""
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Invalid JSON in pack manifest '{label}': {exc}"
        raise ValueError(msg) from exc
    if not isinstance(parsed, dict):
        msg = f"Pack manifest '{label}' must be a JSON object."
        raise TypeError(msg)
    return parsed


def load_json_object(path: Path, *, label: str | None = None) -> dict[str, Any]:
    """Read and parse a UTF-8(-sig) JSON object from *path*."""
    return parse_manifest_json(path.read_bytes(), label or path.name)


def extract_envelope_data(
    path: Path,
    manifest_data: Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, Path | None, str | None]:
    """Return ``(env_dict, sidecar_path, error_message)`` from sidecar or embedded envelope."""
    sidecar = find_envelope_sidecar(path)
    if sidecar is not None:
        try:
            loaded = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, sidecar, f"Malformed envelope sidecar '{sidecar.name}': {exc}"
        if not isinstance(loaded, dict):
            return None, sidecar, f"Envelope sidecar '{sidecar.name}' must be a JSON object."
        return loaded, sidecar, None

    if manifest_data is not None:
        embedded = manifest_data.get("pqc_envelope")
        if embedded is None:
            embedded = manifest_data.get("envelope")
        if isinstance(embedded, dict):
            return embedded, None, None
        if embedded is not None:
            return None, None, "Embedded envelope field must be a JSON object."
    return None, None, None


def load_trusted_keys(trust_store_dir: str | Path | None) -> tuple[dict[str, bytes], str | None]:
    """Load all ``*.pk.json`` FIPS 205 public keys from *trust_store_dir*."""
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


def extract_compat_spec(
    manifest: Mapping[str, Any],
    fallback_name: str,
    *,
    default_org: str = "default",
) -> PackCompatSpec:
    """Extract a ``PackCompatSpec`` from a parsed pack manifest mapping."""
    raw_id = str(manifest.get("id") or manifest.get("name") or fallback_name).strip()
    org, name = raw_id.split("/", 1) if "/" in raw_id else (default_org, raw_id)
    version = str(manifest.get("version") or "0.0.0").strip()
    raw_req_py = manifest.get("requires_python")
    requires_python = ">=3.11" if raw_req_py is None else str(raw_req_py).strip()

    deps: dict[str, str] = {}
    raw_deps = manifest.get("dependencies")
    if isinstance(raw_deps, Mapping):
        for k, v in raw_deps.items():
            if str(k).strip():
                deps[str(k).strip()] = str(v).strip()
    for field in ("extends", "uses"):
        raw_refs = manifest.get(field)
        refs = (
            [raw_refs.strip()]
            if isinstance(raw_refs, str) and raw_refs.strip()
            else [str(item).strip() for item in raw_refs if str(item).strip()]
            if isinstance(raw_refs, list)
            else []
        )
        for ref in refs:
            ref_name, ref_ver = ref.split("@", 1) if "@" in ref else (ref, "*")
            deps.setdefault(ref_name.strip(), ref_ver.strip())

    return PackCompatSpec(
        org=org.strip() or default_org,
        name=name.strip() or fallback_name,
        version=version,
        requires_python=requires_python,
        dependencies=deps,
    )


def add_common_cli_args(
    parser: argparse.ArgumentParser,
    *,
    registry_root: bool = False,
    json_flag: bool = True,
    json_help: str = "Emit deterministic machine-readable JSON output.",
) -> None:
    """Attach standard ``--registry-root`` and/or ``--json`` flags to *parser*."""
    if registry_root:
        parser.add_argument(
            "--registry-root",
            action="append",
            default=None,
            help="Register an additional filesystem root as namespace=dir (repeatable).",
        )
    if json_flag:
        parser.add_argument("--json", action="store_true", help=json_help)
