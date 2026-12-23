"""External ledger anchor persistence."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx

from gaep.app.models.ledger import LedgerEntry
from gaep.app.utils.hashing import canonical_json


@dataclass(frozen=True)
class LedgerAnchorRecord:
    """External anchor record stored outside SQLite."""

    anchor_id: str
    ledger_entry_id: str
    transaction_id: str
    ledger_hash: str
    ledger_prev_hash: str
    ledger_signature: str | None
    anchored_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "anchor_id": self.anchor_id,
            "ledger_entry_id": self.ledger_entry_id,
            "transaction_id": self.transaction_id,
            "ledger_hash": self.ledger_hash,
            "ledger_prev_hash": self.ledger_prev_hash,
            "ledger_signature": self.ledger_signature,
            "anchored_at": self.anchored_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "LedgerAnchorRecord":
        required = {
            "anchor_id",
            "ledger_entry_id",
            "transaction_id",
            "ledger_hash",
            "ledger_prev_hash",
            "anchored_at",
        }
        missing = required - payload.keys()
        if missing:
            raise ValueError(
                "anchor record is missing required fields: {fields}".format(
                    fields=", ".join(sorted(missing))
                )
            )
        return cls(
            anchor_id=str(payload["anchor_id"]),
            ledger_entry_id=str(payload["ledger_entry_id"]),
            transaction_id=str(payload["transaction_id"]),
            ledger_hash=str(payload["ledger_hash"]),
            ledger_prev_hash=str(payload["ledger_prev_hash"]),
            ledger_signature=(
                str(payload["ledger_signature"])
                if payload.get("ledger_signature") is not None
                else None
            ),
            anchored_at=str(payload["anchored_at"]),
        )


class FileAnchorStore:
    """Append-only JSONL anchor store outside the SQLite ledger."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def append(self, entry: LedgerEntry) -> LedgerAnchorRecord:
        record = build_anchor_record(entry)
        return self.append_record(record)

    def append_record(self, record: LedgerAnchorRecord) -> LedgerAnchorRecord:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_json(record.to_dict()) + "\n")
        return record

    def latest(self) -> LedgerAnchorRecord | None:
        if not self.path.exists():
            return None
        last_line: str | None = None
        with self.path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if line:
                    last_line = line
        if last_line is None:
            return None
        return LedgerAnchorRecord.from_dict(json.loads(last_line))


class HttpAnchorStore:
    """Remote HTTP anchor sink."""

    def __init__(
        self,
        url: str,
        *,
        timeout_seconds: float = 5.0,
        bearer_token: str | None = None,
    ) -> None:
        self.url = url
        self.timeout_seconds = timeout_seconds
        self.bearer_token = bearer_token

    def append(self, entry: LedgerEntry) -> LedgerAnchorRecord:
        record = build_anchor_record(entry)
        response = httpx.post(
            self.url,
            json=record.to_dict(),
            timeout=self.timeout_seconds,
            headers=self._headers(),
        )
        response.raise_for_status()
        return record

    def latest(self) -> LedgerAnchorRecord | None:
        response = httpx.get(
            self.url,
            timeout=self.timeout_seconds,
            headers=self._headers(),
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return LedgerAnchorRecord.from_dict(response.json())

    def _headers(self) -> dict[str, str] | None:
        if not self.bearer_token:
            return None
        return {"Authorization": "Bearer " + self.bearer_token}


def build_anchor_record(entry: LedgerEntry) -> LedgerAnchorRecord:
    """Convert a ledger entry into a stable anchor record."""

    return LedgerAnchorRecord(
        anchor_id=str(uuid4()),
        ledger_entry_id=entry.ledger_entry_id,
        transaction_id=entry.transaction_id,
        ledger_hash=entry.hash,
        ledger_prev_hash=entry.prev_hash,
        ledger_signature=entry.signature,
        anchored_at=datetime.now(timezone.utc).isoformat(),
    )
