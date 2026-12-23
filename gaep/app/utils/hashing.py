"""Hashing helpers for the append-only ledger."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime
from typing import Any


def _normalize(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _normalize(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    return value


def canonical_json(value: Any) -> str:
    """Serialize data into deterministic JSON."""

    return json.dumps(_normalize(value), separators=(",", ":"), sort_keys=True)


def sha256_hex(text: str) -> str:
    """Return the SHA-256 hex digest of a string."""

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ledger_hash(prev_hash: str, payload: Any) -> str:
    """Compute the chained hash for a ledger event."""

    return sha256_hex(prev_hash + canonical_json(payload))


def hmac_sha256_hex(secret: str, payload: Any) -> str:
    """Return an HMAC-SHA256 hex digest for a canonical payload."""

    return hmac.new(
        secret.encode("utf-8"),
        canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
