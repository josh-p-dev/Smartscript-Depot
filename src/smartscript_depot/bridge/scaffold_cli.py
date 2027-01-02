"""1-command community SmartScript pack scaffolder with Bucket-A hygiene and FIPS 205 signing.

Generates a ready-to-run SmartScript v2.1 bundle containing:
  - ``<slug>.smartscript.json`` (loadable by ``load_manifest_from_file`` and ``PackRegistry``)
  - ``<module_slug>.py`` (pure Python stdlib handler matching declared schemas)
  - ``test_<module_slug>.py`` (passing pytest verification suite)
  - ``README.md`` (usage, dry-run, test, and FIPS 205 signing guide)

Supports both ``init-pack <name>`` subcommand and direct ``<name>`` positional invocation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import keyword
import os
import re
import sys
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.effects import CANONICAL_EFFECTS

MANIFEST_SCHEMA_VERSION = "smartscript.v2.1"
DEFAULT_NAMESPACE = "community"
DEFAULT_EFFECT_ROW = "read_only"
DEFAULT_PACK_VERSION = "0.1.0"
DEFAULT_AUTHOR = "community"
_VALID_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_MAX_SLUG_LEN = 64

__all__ = [
    "DEFAULT_AUTHOR",
    "DEFAULT_EFFECT_ROW",
    "DEFAULT_NAMESPACE",
    "DEFAULT_PACK_VERSION",
    "MANIFEST_SCHEMA_VERSION",
    "ScaffoldError",
    "build_hygiene_patterns",
    "main",
    "scaffold_pack",
    "scan_text_for_hygiene_violations",
]


class ScaffoldError(ValueError):
    """Raised when pack scaffolding input validation, hygiene, or signing fails closed."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def build_hygiene_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Build Bucket-A hygiene regexes dynamically so this module passes self-scan."""
    sep = r"\\"
    return [
        (
            "windows_users_path",
            re.compile(r"[A-Za-z]:" + sep + "Users" + sep, re.IGNORECASE),
        ),
        (
            "windows_drive_path",
            re.compile(r"[A-Za-z]:" + sep + r"[A-Za-z0-9._-]+" + sep),
        ),
        (
            "posix_home_path",
            re.compile("/" + "(?:Users" + "|[Hh]ome)/" + r"[A-Za-z0-9._-]+/"),
        ),
        (
            "secret_sk_or",
            re.compile(r"\b" + "sk" + "-" + "or" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_sk",
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_or",
            re.compile(r"\b" + "or" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_jev",
            re.compile(r"\b" + "jev" + r"_[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_ghp",
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_github_pat",
            re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}"),
        ),
        (
            "secret_gho",
            re.compile(r"\b" + "gho" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghu",
            re.compile(r"\b" + "ghu" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghs",
            re.compile(r"\b" + "ghs" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghr",
            re.compile(r"\b" + "ghr" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_aws_akia",
            re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
        ),
        (
            "secret_google_aiza",
            re.compile(r"\b" + "AIza" + r"[0-9A-Za-z_-]{35}\b"),
        ),
        (
            "secret_slack_xox",
            re.compile(r"\b" + "xox" + r"[bpa]-[A-Za-z0-9-]{16,}"),
        ),
        (
            "secret_pem_private_key",
            re.compile("-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----"),
        ),
    ]


def scan_text_for_hygiene_violations(text: str, *, label: str = "content") -> list[str]:
    """Return Bucket-A hygiene rule hits for *text*."""
    hits: list[str] = []
    for rule_name, pattern in build_hygiene_patterns():
        if pattern.search(text):
            hits.append(f"{label}: matched rule '{rule_name}'")
    return hits


def _validate_identifier(raw: str, *, field_name: str) -> str:
    if not isinstance(raw, str):
        msg = f"{field_name} must be a string"
        raise ScaffoldError(msg)
    cleaned = raw.strip()
    if not cleaned:
        msg = f"{field_name} must be non-empty"
        raise ScaffoldError(msg)
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        msg = f"{field_name} must not contain path traversal or path separators: {raw!r}"
        raise ScaffoldError(msg)
    if len(cleaned) > _MAX_SLUG_LEN or not _VALID_IDENT_RE.fullmatch(cleaned):
        msg = (
            f"Invalid {field_name} {raw!r}: must start with a letter and contain only "
            "letters, digits, hyphens, or underscores"
        )
        raise ScaffoldError(msg)
    normalized = cleaned.lower()
    module_slug = normalized.replace("-", "_")
    if keyword.iskeyword(module_slug):
        msg = f"Invalid {field_name} {raw!r}: Python keyword is not allowed"
        raise ScaffoldError(msg)
    return normalized


def _validate_effect_row(raw: str) -> str:
    if not isinstance(raw, str):
        msg = "effect_row must be a string"
        raise ScaffoldError(msg)
    cleaned = raw.strip().lower()
    if cleaned not in CANONICAL_EFFECTS:
        allowed = ", ".join(sorted(CANONICAL_EFFECTS))
        msg = f"Invalid effect_row {raw!r}; expected one of: {allowed}"
        raise ScaffoldError(msg)
    return cleaned


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        msg = f"Atomic write failed for {target}: {exc}"
        raise ScaffoldError(msg) from exc


def _human_title(slug: str) -> str:
    return " ".join(part.capitalize() for part in re.split(r"[-_]+", slug) if part)


def _render_manifest(
    *,
    namespace: str,
    slug: str,
    module_slug: str,
    description: str,
    effect_row: str,
    author: str,
    created_utc: str,
) -> dict[str, Any]:
    pack_id = f"{namespace}/{slug}"
    uri = f"depot://{pack_id}"
    tags = list(dict.fromkeys([namespace, effect_row, "community"]))
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "id": pack_id,
        "uri": uri,
        "name": _human_title(slug),
        "version": DEFAULT_PACK_VERSION,
        "description": description,
        "ability": slug,
        "effect_row": effect_row,
        "abilities": [slug],
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Input prompt or payload string."},
            },
            "additionalProperties": True,
        },
        "output_schema": {
            "type": "object",
            "required": ["ok", "pack_id", "echo"],
            "properties": {
                "ok": {"type": "boolean"},
                "pack_id": {"type": "string"},
                "echo": {"type": "string"},
            },
            "additionalProperties": True,
        },
        "steps": [
            {
                "id": "s0_execute",
                "kind": "det",
                "params": {
                    "handler": f"{module_slug}.py",
                    "effect_row": effect_row,
                },
            }
        ],
        "expr": {
            "mode": "sequential",
            "handler": f"{module_slug}.py",
        },
        "tags": tags,
        "metadata": {
            "created_utc": created_utc,
            "author": author,
            "pqc_signable": True,
            "digest_algorithm": "sha384",
            "manifest_schema": MANIFEST_SCHEMA_VERSION,
        },
    }


def _render_handler(
    *,
    pack_id: str,
    description: str,
    effect_row: str,
) -> str:
    return "\n".join(
        [
            f'"""SmartScript handler for {pack_id}.',
            "",
            description,
            '"""',
            "",
            "from __future__ import annotations",
            "",
            "from collections.abc import Mapping",
            "from typing import Any",
            "",
            f'PACK_ID = "{pack_id}"',
            f'EFFECT_ROW = "{effect_row}"',
            "",
            '__all__ = ["EFFECT_ROW", "PACK_ID", "run"]',
            "",
            "",
            "def run(inputs: Mapping[str, Any]) -> dict[str, Any]:",
            '    """Execute the pack handler using pure Python standard library logic."""',
            "    if not isinstance(inputs, Mapping):",
            '        msg = "inputs must be a mapping"',
            "        raise TypeError(msg)",
            '    raw_query = inputs.get("query", "")',
            '    echo = "" if raw_query is None else str(raw_query)',
            "    return {",
            '        "ok": True,',
            '        "pack_id": PACK_ID,',
            '        "effect_row": EFFECT_ROW,',
            '        "echo": echo,',
            "    }",
            "",
        ]
    )


def _render_test_module(
    *,
    namespace: str,
    slug: str,
    module_slug: str,
    pack_id: str,
    uri: str,
    effect_row: str,
) -> str:
    return "\n".join(
        [
            f'"""Contract tests for the {pack_id} SmartScript pack."""',
            "",
            "from __future__ import annotations",
            "",
            "import importlib.util",
            "from pathlib import Path",
            "from typing import Any",
            "",
            "from smartscript_depot.core.dag import load_manifest_from_file",
            "from smartscript_depot.core.registry import PackRegistry",
            "",
            "PACK_DIR = Path(__file__).resolve().parent",
            f'MANIFEST_PATH = PACK_DIR / "{slug}.smartscript.json"',
            f'HANDLER_PATH = PACK_DIR / "{module_slug}.py"',
            "",
            "",
            "def _load_handler() -> Any:",
            f'    spec = importlib.util.spec_from_file_location("{module_slug}", HANDLER_PATH)',
            "    assert spec is not None and spec.loader is not None",
            "    module = importlib.util.module_from_spec(spec)",
            "    spec.loader.exec_module(module)",
            "    return module",
            "",
            "",
            "def test_manifest_loads_via_file_and_registry() -> None:",
            "    manifest = load_manifest_from_file(MANIFEST_PATH)",
            f'    assert manifest.schema_version == "{MANIFEST_SCHEMA_VERSION}"',
            f'    assert manifest.id == "{pack_id}"',
            '    assert manifest.metadata.get("pqc_signable") is True',
            '    assert manifest.metadata.get("digest_algorithm") == "sha384"',
            "",
            "    registry = PackRegistry(include_defaults=False, discover_plugins=False)",
            f'    registry.register_root("{namespace}", PACK_DIR)',
            f'    resolved = registry.resolve_uri("{uri}")',
            "    assert resolved.resolve() == MANIFEST_PATH.resolve()",
            "",
            "",
            "def test_handler_output_contract() -> None:",
            "    handler = _load_handler()",
            '    result = handler.run({"query": "hello depot"})',
            '    assert result["ok"] is True',
            f'    assert result["pack_id"] == "{pack_id}"',
            f'    assert result["effect_row"] == "{effect_row}"',
            '    assert result["echo"] == "hello depot"',
            "",
        ]
    )


def _render_readme(
    *,
    pack_id: str,
    uri: str,
    slug: str,
    module_slug: str,
    description: str,
    effect_row: str,
) -> str:
    return "\n".join(
        [
            f"# {pack_id}",
            "",
            description,
            "",
            f"- **URI:** `{uri}`",
            f"- **Manifest:** `{slug}.smartscript.json` (`{MANIFEST_SCHEMA_VERSION}`)",
            f"- **Handler:** `{module_slug}.py` (pure Python stdlib)",
            f"- **Effect Row:** `{effect_row}`",
            "- **Signing:** FIPS 205 SLH-DSA signable (`sha384` digest)",
            "",
            "## Quick Test",
            "",
            "```bash",
            f"python -m pytest -q test_{module_slug}.py",
            "```",
            "",
            "## Dry-Run Handler",
            "",
            "```bash",
            f'python -c "import {module_slug}; print({module_slug}.run({{\'query\': \'dry-run\'}}))"',
            "```",
            "",
            "## FIPS 205 Signing",
            "",
            "Sign this manifest into a detached `.envelope.json` sidecar and pin its",
            "public key JSON under `trust_store/` so strict registries verify it:",
            "",
            "```bash",
            f"python -m smartscript_depot.bridge.scaffold_cli init-pack {slug} --sign --force",
            "```",
            "",
            "Never commit private key material; only publish the `.envelope.json` sidecar",
            "and public `*.pk.json` trust-store entry.",
            "",
        ]
    )


def _sign_manifest_with_fips205(
    *,
    manifest_path: Path,
    target_dir: Path,
    slug: str,
) -> dict[str, str]:
    from smartscript_depot.verification.pqc_key_rotation import (
        rotate_signing_epoch,
        sign_pack_file,
    )

    key_id = f"{slug}-slh-dsa-e1"
    sidecar_path = manifest_path.with_suffix(manifest_path.suffix + ".envelope.json")
    trust_store_dir = target_dir / "trust_store"

    with tempfile.TemporaryDirectory(prefix="ssdepot_pqc_") as tmp_dir:
        ephemeral_dir = Path(tmp_dir)
        rotated = rotate_signing_epoch(
            ephemeral_dir,
            current_epoch=0,
            key_id=key_id,
        )
        sign_pack_file(
            manifest_path,
            secret_key_path=rotated["secret_key_path"],
            out_path=sidecar_path,
            deterministic=True,
        )
        pk_files = sorted(ephemeral_dir.glob("*.pk.json"))
        if not pk_files:
            msg = "FIPS 205 key generation did not produce a public key JSON file"
            raise ScaffoldError(msg)
        pk_src = pk_files[0]
        pk_dst = trust_store_dir / pk_src.name
        _atomic_write_bytes(pk_dst, pk_src.read_bytes())

    return {
        "key_id": key_id,
        "signature_sidecar": sidecar_path.relative_to(target_dir).as_posix(),
        "trust_store_dir": trust_store_dir.relative_to(target_dir).as_posix(),
        "public_key_file": pk_dst.relative_to(target_dir).as_posix(),
    }


def _check_hygiene_or_raise(entries: Sequence[tuple[str, str]]) -> None:
    violations: list[str] = []
    for label, text in entries:
        violations.extend(scan_text_for_hygiene_violations(text, label=label))
    if violations:
        joined = "; ".join(violations)
        msg = f"Bucket-A hygiene check failed: {joined}"
        raise ScaffoldError(msg)


def _check_overwrite_or_raise(
    target_dir: Path,
    filenames: Sequence[str],
    *,
    force: bool,
) -> None:
    if force:
        return
    existing = [name for name in filenames if (target_dir / name).exists()]
    if existing:
        joined = ", ".join(existing)
        msg = f"Refusing to overwrite existing file(s) without --force: {joined}"
        raise ScaffoldError(msg)


def scaffold_pack(
    name: str,
    *,
    output_dir: str | Path | None = None,
    namespace: str = DEFAULT_NAMESPACE,
    description: str | None = None,
    effect_row: str = DEFAULT_EFFECT_ROW,
    author: str = DEFAULT_AUTHOR,
    sign: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Scaffold a ready-to-run SmartScript v2.1 pack bundle on disk."""
    slug = _validate_identifier(name, field_name="pack name")
    norm_ns = _validate_identifier(namespace, field_name="namespace")
    norm_effect = _validate_effect_row(effect_row)
    module_slug = slug.replace("-", "_")
    pack_id = f"{norm_ns}/{slug}"
    uri = f"depot://{pack_id}"
    desc = (
        description.strip()
        if isinstance(description, str) and description.strip()
        else f"Community SmartScript pack {pack_id} ({norm_effect})."
    )
    norm_author = author.strip() if isinstance(author, str) and author.strip() else DEFAULT_AUTHOR

    target_dir = Path(output_dir) if output_dir is not None else Path.cwd() / slug
    manifest_name = f"{slug}.smartscript.json"
    handler_name = f"{module_slug}.py"
    test_name = f"test_{module_slug}.py"
    readme_name = "README.md"

    planned_files = [manifest_name, handler_name, test_name, readme_name]
    if sign:
        planned_files.append(f"{manifest_name}.envelope.json")

    _check_overwrite_or_raise(target_dir, planned_files, force=force)

    created_utc = _utc_now_iso()
    manifest_data = _render_manifest(
        namespace=norm_ns,
        slug=slug,
        module_slug=module_slug,
        description=desc,
        effect_row=norm_effect,
        author=norm_author,
        created_utc=created_utc,
    )
    manifest_bytes = (json.dumps(manifest_data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_sha384 = hashlib.sha384(manifest_bytes).hexdigest()
    handler_text = _render_handler(pack_id=pack_id, description=desc, effect_row=norm_effect)
    test_text = _render_test_module(
        namespace=norm_ns,
        slug=slug,
        module_slug=module_slug,
        pack_id=pack_id,
        uri=uri,
        effect_row=norm_effect,
    )
    readme_text = _render_readme(
        pack_id=pack_id,
        uri=uri,
        slug=slug,
        module_slug=module_slug,
        description=desc,
        effect_row=norm_effect,
    )

    _check_hygiene_or_raise(
        [
            ("--description", desc),
            ("--author", norm_author),
            (manifest_name, manifest_bytes.decode("utf-8")),
            (handler_name, handler_text),
            (test_name, test_text),
            (readme_name, readme_text),
        ]
    )

    _atomic_write_bytes(target_dir / manifest_name, manifest_bytes)
    _atomic_write_bytes(target_dir / handler_name, handler_text.encode("utf-8"))
    _atomic_write_bytes(target_dir / test_name, test_text.encode("utf-8"))
    _atomic_write_bytes(target_dir / readme_name, readme_text.encode("utf-8"))

    written_files = [manifest_name, handler_name, test_name, readme_name]
    signing_meta: dict[str, str] = {}
    if sign:
        signing_meta = _sign_manifest_with_fips205(
            manifest_path=target_dir / manifest_name,
            target_dir=target_dir,
            slug=slug,
        )
        written_files.extend(
            [
                signing_meta["signature_sidecar"],
                signing_meta["public_key_file"],
            ]
        )

    result: dict[str, Any] = {
        "ok": True,
        "pack_id": pack_id,
        "uri": uri,
        "output_dir": str(target_dir),
        "files": written_files,
        "sha384": manifest_sha384,
        "effect_row": norm_effect,
        "hygiene_clean": True,
        "pqc_signable": True,
        "signed": bool(sign),
        "next_commands": [
            f"python -m pytest -q {test_name}",
            f'python -c "import {module_slug}; print({module_slug}.run({{\'query\': \'hello\'}}))"',
        ],
    }
    if signing_meta:
        result.update(signing_meta)
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-init-pack",
        description=(
            "Scaffold a ready-to-run SmartScript v2.1 community pack bundle. "
            "Accepts either `init-pack <name>` or direct `<name>`."
        ),
    )
    parser.add_argument("name", help="Pack slug/name (e.g., hello-world).")
    parser.add_argument("--output-dir", default=None, help="Target directory for the bundle.")
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE, help="Pack namespace.")
    parser.add_argument("--description", default=None, help="Pack description.")
    parser.add_argument(
        "--effect-row",
        default=DEFAULT_EFFECT_ROW,
        help=f"Canonical effect row ({', '.join(sorted(CANONICAL_EFFECTS))}).",
    )
    parser.add_argument("--author", default=DEFAULT_AUTHOR, help="Pack author metadata.")
    parser.add_argument(
        "--sign",
        action="store_true",
        help="Generate an ephemeral FIPS 205 SLH-DSA keypair and sign the manifest.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing scaffolded files in the target directory.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    items = list(argv)
    if items and items[0] == "init-pack":
        return items[1:]
    return items


def _emit_plain(result: Mapping[str, Any]) -> None:
    print(f"Pack ID: {result['pack_id']}")
    print(f"URI: {result['uri']}")
    print(f"Output Dir: {result['output_dir']}")
    print("Files:")
    for rel in result["files"]:
        print(f"  - {rel}")
    print(f"SHA-384: {result['sha384']}")
    print(f"Hygiene Clean: {result['hygiene_clean']}")
    print(f"PQC Signable: {result['pqc_signable']}")
    print(f"Signed: {result['signed']}")
    if result.get("signed"):
        print(f"Key ID: {result['key_id']}")
        print(f"Signature Sidecar: {result['signature_sidecar']}")
        print(f"Trust Store Dir: {result['trust_store_dir']}")
    print("Next Commands:")
    for cmd in result["next_commands"]:
        print(f"  {cmd}")


def _emit_error(message: str, *, as_json: bool) -> int:
    if as_json:
        print(
            json.dumps({"ok": False, "error": message}, sort_keys=True, ensure_ascii=True),
            file=sys.stderr,
        )
    else:
        print(f"ERROR: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for the 1-command community pack scaffolder."""
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(raw_argv))
    try:
        result = scaffold_pack(
            args.name,
            output_dir=args.output_dir,
            namespace=args.namespace,
            description=args.description,
            effect_row=args.effect_row,
            author=args.author,
            sign=bool(args.sign),
            force=bool(args.force),
        )
    except ScaffoldError as exc:
        return _emit_error(str(exc), as_json=bool(args.json))

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        _emit_plain(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
