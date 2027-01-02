"""PQC trust verification probe (PackEnvelopeV2, SHA-384 digest, FIPS 205 signature)."""

from __future__ import annotations

import base64
import binascii
import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    extract_envelope_data,
    load_trusted_keys,
    sha384_bytes,
)
from smartscript_depot.bridge._dev_check_cells._common import elapsed_ms, make_check
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    PackEnvelopeV2,
    canonicalize_pack_payload,
    compute_payload_digest,
    verify_pack_envelope,
)


def extract_envelope(
    manifest_path: Path,
    raw_bytes: bytes,
    parsed: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, bytes | dict[str, Any], Path | None, str | None]:
    """Locate detached or embedded envelope data and return the payload to verify."""
    env_data, sidecar, env_err = extract_envelope_data(manifest_path, parsed)
    if env_err is not None or env_data is None:
        return None, raw_bytes, sidecar, env_err
    if sidecar is not None:
        return env_data, raw_bytes, sidecar, None
    payload = {k: v for k, v in parsed.items() if k not in {"pqc_envelope", "envelope"}}
    return env_data, payload, None, None


def payload_matches_digest(
    payload: bytes | dict[str, Any],
    expected_digest: str,
    digest_alg: str,
) -> bool:
    """Return True if *payload* (or its parsed JSON dict) matches *expected_digest*."""
    if not expected_digest:
        return False
    alg = digest_alg or DEFAULT_DIGEST_ALG
    try:
        actual = compute_payload_digest(payload, digest_alg=alg)
    except ValueError:
        return False
    if actual == expected_digest:
        return True
    if isinstance(payload, bytes):
        try:
            parsed_alt = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        if isinstance(parsed_alt, dict):
            try:
                return compute_payload_digest(parsed_alt, digest_alg=alg) == expected_digest
            except ValueError:
                return False
    return False


def _validate_envelope_structure(
    env_data: dict[str, Any],
    payload: bytes | dict[str, Any],
    payload_sha384: str,
) -> tuple[PackEnvelopeV2 | None, str | None, str | None, dict[str, Any] | None]:
    """Validate envelope schema, digest, key_id, and signature base64 encoding."""
    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (ValueError, TypeError, KeyError) as exc:
        return (
            None,
            f"Invalid PackEnvelopeV2 structure: {exc}",
            "Re-sign the pack using sign_pack_envelope() to emit a valid v2.0 envelope.",
            {"envelope_present": True},
        )

    if envelope.schema_version != "2.0":
        return (
            None,
            f"Unsupported envelope schema_version '{envelope.schema_version}' (expected '2.0').",
            "Re-sign the pack with PackEnvelopeV2 (schema_version '2.0', alg 'slh-dsa-shake-256f').",
            {"envelope_present": True, "envelope_schema_version": envelope.schema_version},
        )

    if not payload_matches_digest(payload, envelope.payload_digest, envelope.digest_alg):
        return (
            None,
            "Pack payload digest does not match PackEnvelopeV2.payload_digest.",
            "Re-sign the modified pack so the SHA-384 envelope digest matches the current bytes.",
            {
                "envelope_present": True,
                "digest_alg": envelope.digest_alg,
                "expected_digest": envelope.payload_digest,
                "actual_digest": payload_sha384,
                "key_id": envelope.key_id,
            },
        )

    key_id = envelope.key_id.strip()
    if not key_id:
        return (
            None,
            "PackEnvelopeV2 is missing required 'key_id'.",
            "Sign the pack with a non-empty key_id matching a pinned public key.",
            {"envelope_present": True, "alg": envelope.alg},
        )

    sig_b64 = envelope.signature_b64.strip()
    if not sig_b64:
        return (
            None,
            "PackEnvelopeV2 is missing required 'signature_b64'.",
            "Re-sign the pack with a valid FIPS 205 SLH-DSA signature.",
            {"envelope_present": True, "alg": envelope.alg, "key_id": key_id},
        )
    try:
        decoded_sig = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError):
        return (
            None,
            "PackEnvelopeV2 contains malformed base64 in 'signature_b64'.",
            "Re-sign the pack with a valid FIPS 205 SLH-DSA signature.",
            {"envelope_present": True, "alg": envelope.alg, "key_id": key_id},
        )
    if not decoded_sig:
        return (
            None,
            "PackEnvelopeV2 'signature_b64' decoded to empty bytes.",
            "Re-sign the pack with a valid FIPS 205 SLH-DSA signature.",
            {"envelope_present": True, "alg": envelope.alg, "key_id": key_id},
        )

    return envelope, None, None, None


def _verify_signature(
    payload: bytes | dict[str, Any],
    envelope: PackEnvelopeV2,
    public_key: bytes,
) -> Any:
    """Verify FIPS 205 SLH-DSA signature against raw bytes or parsed JSON fallback."""
    verify_result = verify_pack_envelope(payload, envelope, public_key=public_key, pqc_strict=True)
    if not verify_result.ok and verify_result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed_alt = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_alt = None
        if isinstance(parsed_alt, dict):
            verify_result = verify_pack_envelope(
                parsed_alt,
                envelope,
                public_key=public_key,
                pqc_strict=True,
            )
    return verify_result


def check_pqc_trust(
    manifest_path: Path | None,
    raw_bytes: bytes | None,
    parsed: Mapping[str, Any] | None,
    *,
    trust_store_dir: str | Path | None,
    strict_pqc: bool,
) -> dict[str, Any]:
    """Verify PackEnvelopeV2 presence, SHA-384 digest integrity, and FIPS 205 signature."""
    start_ns = time.perf_counter_ns()
    payload_sha384 = sha384_bytes(canonicalize_pack_payload(raw_bytes)) if raw_bytes is not None else ""

    def _res(
        status: str,
        message: str,
        fix_hint: str,
        evidence: dict[str, Any],
        sha: str = payload_sha384,
    ) -> dict[str, Any]:
        return make_check(
            "pqc_trust",
            "PQC Trust Check",
            status,
            message,
            fix_hint,
            elapsed_ms(start_ns),
            sha,
            evidence,
        )

    if manifest_path is None or raw_bytes is None or parsed is None:
        return _res(
            "fail",
            "Cannot check PQC trust without a valid manifest.",
            "Fix the manifest schema errors first, then re-run dev-check.",
            {"envelope_present": False},
            sha=sha384_bytes(raw_bytes) if raw_bytes is not None else "",
        )

    trusted_keys, trust_err = load_trusted_keys(trust_store_dir)
    if trust_err is not None:
        return _res(
            "fail",
            trust_err,
            "Pass a valid --trust-store-dir containing well-formed *.pk.json files.",
            {"envelope_present": False, "trust_store_error": trust_err},
        )

    env_data, payload, sidecar, env_err = extract_envelope(manifest_path, raw_bytes, parsed)
    if env_err is not None:
        return _res(
            "fail",
            env_err,
            "Regenerate the detached PackEnvelopeV2 sidecar with valid JSON.",
            {"envelope_present": False, "envelope_source": sidecar.name if sidecar is not None else None},
        )

    if env_data is None:
        return _res(
            "fail" if strict_pqc else "warn",
            "No PackEnvelopeV2 signature found (unsigned pack).",
            "Sign the pack with FIPS 205 SLH-DSA and save its *.envelope.json sidecar.",
            {"envelope_present": False, "strict_pqc": strict_pqc},
        )

    envelope, err_msg, err_hint, err_ev = _validate_envelope_structure(env_data, payload, payload_sha384)
    if envelope is None:
        return _res("fail", err_msg or "Invalid envelope.", err_hint or "", err_ev or {"envelope_present": True})

    key_id = envelope.key_id.strip()
    base_ev: dict[str, Any] = {
        "envelope_present": True,
        "alg": envelope.alg,
        "digest_alg": envelope.digest_alg,
        "key_id": key_id,
        "digest_verified": True,
        "signature_verified": False,
    }
    public_key = trusted_keys.get(key_id)
    if public_key is None:
        if trust_store_dir is not None:
            return _res(
                "fail",
                f"Signer key_id '{key_id}' is not present in --trust-store-dir.",
                f"Pin the '{key_id}' *.pk.json public key in your trust store directory.",
                base_ev,
            )
        if strict_pqc:
            return _res(
                "fail",
                (
                    f"PackEnvelopeV2 ({envelope.alg}/{envelope.digest_alg}) signature for '{key_id}' "
                    "cannot be verified without --trust-store-dir under --strict-pqc."
                ),
                "Re-run with --trust-store-dir <dir> containing the pinned *.pk.json public key.",
                {**base_ev, "strict_pqc": True},
            )
        return _res(
            "warn",
            (
                f"PackEnvelopeV2 ({envelope.alg}/{envelope.digest_alg}) digest verified for '{key_id}', "
                "but no --trust-store-dir was supplied to verify the signature."
            ),
            "Re-run with --trust-store-dir <dir> to verify the FIPS 205 SLH-DSA signature.",
            base_ev,
        )

    verify_result = _verify_signature(payload, envelope, public_key)
    if not verify_result.ok:
        return _res(
            "fail",
            f"FIPS 205 PQC verification failed ({verify_result.error or 'SIGNATURE_INVALID'}).",
            "Re-sign the pack with the matching SLH-DSA private key and verify the envelope.",
            {**base_ev, "error": verify_result.error},
        )

    return _res(
        "pass",
        f"Verified {envelope.alg} + {envelope.digest_alg} signature for signer '{key_id}'.",
        "",
        {**base_ev, "signature_verified": True},
    )
