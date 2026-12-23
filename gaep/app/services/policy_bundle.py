"""Signed policy bundle verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from gaep.app.config import Settings
from gaep.app.errors import PolicyBundleIntegrityError
from gaep.app.utils.hashing import canonical_json, hmac_sha256_hex, sha256_hex

MANIFEST_SCHEMA_VERSION = "gaep-policy-bundle/v1"
MANIFEST_FILENAME = "policy-bundle.manifest.json"
SIGNATURE_ALGORITHM = "hmac-sha256"


@dataclass(frozen=True)
class PolicyBundleVerification:
    """Result of verifying a signed policy bundle manifest."""

    bundle_path: Path
    manifest_path: Path
    policy_version: str
    bundle_hash: str
    file_count: int


def verify_required_policy_bundle(settings: Settings) -> PolicyBundleVerification | None:
    """Verify the configured signed bundle when production requires it."""

    if not settings.require_signed_policy_bundle:
        return None
    if settings.policy_bundle_path is None:
        raise PolicyBundleIntegrityError(
            "GAEP_POLICY_BUNDLE_PATH is required when signed policy bundles are required"
        )
    if not settings.policy_bundle_signing_secret:
        raise PolicyBundleIntegrityError(
            "GAEP_POLICY_BUNDLE_SIGNING_SECRET is required when signed policy bundles are required"
        )
    return verify_policy_bundle(
        bundle_path=settings.policy_bundle_path,
        policy_version=settings.policy_version,
        secret=settings.policy_bundle_signing_secret,
        manifest_path=settings.policy_bundle_manifest_path,
    )


def verify_policy_bundle(
    *,
    bundle_path: Path,
    policy_version: str,
    secret: str,
    manifest_path: Path | None = None,
) -> PolicyBundleVerification:
    """Verify that a policy bundle matches its trusted manifest."""

    resolved_bundle_path = bundle_path.expanduser().resolve()
    resolved_manifest_path = _resolve_manifest_path(
        resolved_bundle_path,
        manifest_path.expanduser().resolve() if manifest_path else None,
    )
    if not resolved_manifest_path.exists():
        raise PolicyBundleIntegrityError(
            "signed policy bundle manifest is missing",
            details={"manifest_path": str(resolved_manifest_path)},
        )
    try:
        manifest = json.loads(resolved_manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PolicyBundleIntegrityError(
            "signed policy bundle manifest could not be read",
            details={"manifest_path": str(resolved_manifest_path)},
        ) from error
    expected_payload = _unsigned_manifest_payload(
        bundle_path=resolved_bundle_path,
        policy_version=policy_version,
        signed_at=str(manifest.get("signed_at") or ""),
        manifest_path=resolved_manifest_path,
    )
    _assert_manifest_shape(manifest, expected_payload, policy_version)
    expected_signature = hmac_sha256_hex(secret, expected_payload)
    actual_signature = str(manifest.get("signature") or "")
    if not hmac.compare_digest(actual_signature, expected_signature):
        raise PolicyBundleIntegrityError(
            "signed policy bundle signature mismatch",
            details={"manifest_path": str(resolved_manifest_path)},
        )
    return PolicyBundleVerification(
        bundle_path=resolved_bundle_path,
        manifest_path=resolved_manifest_path,
        policy_version=policy_version,
        bundle_hash=sha256_hex(canonical_json(expected_payload)),
        file_count=len(expected_payload["files"]),
    )


def create_policy_bundle_manifest(
    *,
    bundle_path: Path,
    policy_version: str,
    secret: str,
    manifest_path: Path | None = None,
    signed_at: datetime | None = None,
) -> dict[str, Any]:
    """Create a signed manifest payload for a policy bundle."""

    resolved_bundle_path = bundle_path.expanduser().resolve()
    resolved_manifest_path = _resolve_manifest_path(
        resolved_bundle_path,
        manifest_path.expanduser().resolve() if manifest_path else None,
    )
    signed_at_value = (signed_at or datetime.now(timezone.utc)).isoformat()
    payload = _unsigned_manifest_payload(
        bundle_path=resolved_bundle_path,
        policy_version=policy_version,
        signed_at=signed_at_value,
        manifest_path=resolved_manifest_path,
    )
    return {
        **payload,
        "signature": hmac_sha256_hex(secret, payload),
    }


def write_policy_bundle_manifest(
    *,
    bundle_path: Path,
    policy_version: str,
    secret: str,
    manifest_path: Path | None = None,
) -> Path:
    """Create and write a signed policy bundle manifest."""

    resolved_bundle_path = bundle_path.expanduser().resolve()
    resolved_manifest_path = _resolve_manifest_path(
        resolved_bundle_path,
        manifest_path.expanduser().resolve() if manifest_path else None,
    )
    manifest = create_policy_bundle_manifest(
        bundle_path=resolved_bundle_path,
        policy_version=policy_version,
        secret=secret,
        manifest_path=resolved_manifest_path,
    )
    resolved_manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return resolved_manifest_path


def _assert_manifest_shape(
    manifest: dict[str, Any],
    expected_payload: dict[str, Any],
    policy_version: str,
) -> None:
    unsigned_manifest = {key: value for key, value in manifest.items() if key != "signature"}
    if unsigned_manifest != expected_payload:
        raise PolicyBundleIntegrityError(
            "signed policy bundle manifest does not match current files",
            details={"policy_version": policy_version},
        )
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise PolicyBundleIntegrityError("signed policy bundle schema is unsupported")
    if manifest.get("algorithm") != SIGNATURE_ALGORITHM:
        raise PolicyBundleIntegrityError("signed policy bundle algorithm is unsupported")
    if manifest.get("policy_version") != policy_version:
        raise PolicyBundleIntegrityError(
            "signed policy bundle policy_version does not match runtime settings",
            details={
                "manifest_policy_version": manifest.get("policy_version"),
                "runtime_policy_version": policy_version,
            },
        )


def _unsigned_manifest_payload(
    *,
    bundle_path: Path,
    policy_version: str,
    signed_at: str,
    manifest_path: Path,
) -> dict[str, Any]:
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "algorithm": SIGNATURE_ALGORITHM,
        "policy_version": policy_version,
        "signed_at": signed_at,
        "files": _bundle_file_records(bundle_path, manifest_path),
    }


def _bundle_file_records(bundle_path: Path, manifest_path: Path) -> list[dict[str, Any]]:
    files = _bundle_files(bundle_path, manifest_path)
    return [
        {
            "path": _relative_bundle_path(bundle_path, path),
            "sha256": _file_sha256(path),
            "size": path.stat().st_size,
        }
        for path in files
    ]


def _bundle_files(bundle_path: Path, manifest_path: Path) -> list[Path]:
    if not bundle_path.exists():
        raise PolicyBundleIntegrityError(
            "signed policy bundle path does not exist",
            details={"bundle_path": str(bundle_path)},
        )
    if bundle_path.is_file():
        return [bundle_path]
    if not bundle_path.is_dir():
        raise PolicyBundleIntegrityError(
            "signed policy bundle path must be a file or directory",
            details={"bundle_path": str(bundle_path)},
        )
    return sorted(
        path
        for path in bundle_path.rglob("*")
        if path.is_file() and path.resolve() != manifest_path.resolve()
    )


def _resolve_manifest_path(bundle_path: Path, manifest_path: Path | None) -> Path:
    if manifest_path is not None:
        return manifest_path
    if bundle_path.is_dir():
        return bundle_path / MANIFEST_FILENAME
    return bundle_path.with_name(bundle_path.name + ".manifest.json")


def _relative_bundle_path(bundle_path: Path, file_path: Path) -> str:
    if bundle_path.is_file():
        return bundle_path.name
    return file_path.relative_to(bundle_path).as_posix()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
