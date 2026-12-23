"""Ledger persistence and integrity verification."""

from __future__ import annotations

import hmac
import json
import threading
from pathlib import Path
from typing import Any
from uuid import uuid4

from gaep.app.db import Database
from gaep.app.errors import LedgerIntegrityError
from gaep.app.models.api import (
    AnchorRecordResponse,
    LedgerAuditResponse,
    LedgerHeadResponse,
)
from gaep.app.models.ledger import ActorType, LedgerEntry, utc_now
from gaep.app.observability import log_event
from gaep.app.services.anchor_store import (
    FileAnchorStore,
    HttpAnchorStore,
    LedgerAnchorRecord,
)
from gaep.app.utils.hashing import canonical_json, hmac_sha256_hex, ledger_hash


class LedgerService:
    """Append-only hash-chained ledger operations.

    The ledger expects a single writing process. Multiple server processes
    sharing one database are not supported in v0.1.
    """

    GENESIS_HASH = "GENESIS"

    def __init__(
        self,
        database: Database,
        *,
        signing_enabled: bool = False,
        signing_secret: str | None = None,
        anchor_path: Path | None = None,
        anchor_url: str | None = None,
        anchor_timeout_seconds: float = 5.0,
        anchor_token: str | None = None,
    ) -> None:
        self.database = database
        self.signing_enabled = signing_enabled
        self.signing_secret = signing_secret
        self._append_lock = threading.Lock()
        if anchor_path and anchor_url:
            raise ValueError(
                "configure either GAEP_LEDGER_ANCHOR_PATH or GAEP_LEDGER_ANCHOR_URL, not both"
            )
        if anchor_url:
            self.anchor_store = HttpAnchorStore(
                anchor_url,
                timeout_seconds=anchor_timeout_seconds,
                bearer_token=anchor_token,
            )
        elif anchor_path:
            self.anchor_store = FileAnchorStore(anchor_path)
        else:
            self.anchor_store = None
        if self.signing_enabled and not self.signing_secret:
            raise ValueError(
                "GAEP_LEDGER_SIGNING_SECRET is required when ledger signing is enabled"
            )

    def append(
        self,
        transaction_id: str,
        event_type: str,
        event_payload: dict[str, Any],
        *,
        actor_type: ActorType = ActorType.SYSTEM,
        actor_id: str | None = None,
        request_id: str | None = None,
    ) -> LedgerEntry:
        with self._append_lock:
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT hash FROM ledger_entries ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = row["hash"] if row else self.GENESIS_HASH
                ledger_entry_id = str(uuid4())
                timestamp = utc_now()
                body = {
                    "ledger_entry_id": ledger_entry_id,
                    "timestamp": timestamp.isoformat(),
                    "transaction_id": transaction_id,
                    "event_type": event_type,
                    "event_payload": event_payload,
                    "actor_type": actor_type.value,
                    "actor_id": actor_id,
                    "request_id": request_id,
                }
                entry = LedgerEntry(
                    ledger_entry_id=ledger_entry_id,
                    timestamp=timestamp,
                    transaction_id=transaction_id,
                    event_type=event_type,
                    event_payload=event_payload,
                    prev_hash=prev_hash,
                    hash=ledger_hash(prev_hash, body),
                    actor_type=actor_type,
                    actor_id=actor_id,
                    request_id=request_id,
                )
                if self.signing_enabled:
                    entry.signature = self._sign_entry(entry)
                connection.execute(
                    """
                    INSERT INTO ledger_entries (
                        ledger_entry_id, transaction_id, event_type, event_payload_json,
                        prev_hash, hash, timestamp, actor_type, actor_id, request_id, signature
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry.ledger_entry_id,
                        entry.transaction_id,
                        entry.event_type,
                        canonical_json(entry.event_payload),
                        entry.prev_hash,
                        entry.hash,
                        entry.timestamp.isoformat(),
                        entry.actor_type.value,
                        entry.actor_id,
                        entry.request_id,
                        entry.signature,
                    ),
                )
            # The entry commits before it is anchored. The state change it
            # records has already been committed by the caller, so rolling the
            # entry back on an anchor failure would leave a silent gap in the
            # audit trail. A failed anchor raises instead, and the next
            # successful append anchors the new head.
            if self.anchor_store is not None:
                try:
                    self.anchor_store.append(entry)
                except Exception as error:
                    raise LedgerIntegrityError(
                        message="failed to persist ledger anchor",
                        details=self._anchor_details(),
                    ) from error
            return entry

    def verify_ledger_integrity(self) -> None:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT transaction_id, event_type, event_payload_json, prev_hash, hash,
                       actor_type, actor_id, request_id, ledger_entry_id, timestamp, signature
                FROM ledger_entries
                ORDER BY seq ASC
                """
            ).fetchall()
        expected_prev_hash = self.GENESIS_HASH
        for index, row in enumerate(rows, start=1):
            if row["prev_hash"] != expected_prev_hash:
                raise LedgerIntegrityError(
                    message="ledger previous hash mismatch",
                    details={"entry_index": index},
                )
            payload = {
                "ledger_entry_id": row["ledger_entry_id"],
                "timestamp": row["timestamp"],
                "transaction_id": row["transaction_id"],
                "event_type": row["event_type"],
                "event_payload": json.loads(row["event_payload_json"]),
                "actor_type": row["actor_type"],
                "actor_id": row["actor_id"],
                "request_id": row["request_id"],
            }
            expected_hash = ledger_hash(expected_prev_hash, payload)
            if row["hash"] != expected_hash:
                raise LedgerIntegrityError(
                    message="ledger hash mismatch",
                    details={"entry_index": index},
                )
            if self.signing_enabled:
                signature = row["signature"]
                if not signature:
                    raise LedgerIntegrityError(
                        message="ledger signature missing",
                        details={"entry_index": index},
                    )
                expected_signature = self._signature_for_row(row)
                if not hmac.compare_digest(signature, expected_signature):
                    raise LedgerIntegrityError(
                        message="ledger signature mismatch",
                        details={"entry_index": index},
                    )
            expected_prev_hash = row["hash"]
        self._verify_anchor_head(rows)

    def _sign_entry(self, entry: LedgerEntry) -> str:
        if not self.signing_secret:
            raise ValueError("ledger signing secret is not configured")
        return hmac_sha256_hex(self.signing_secret, self._signature_payload_for_entry(entry))

    def _signature_for_row(self, row: Any) -> str:
        if not self.signing_secret:
            raise ValueError("ledger signing secret is not configured")
        return hmac_sha256_hex(
            self.signing_secret,
            {
                "ledger_entry_id": row["ledger_entry_id"],
                "transaction_id": row["transaction_id"],
                "event_type": row["event_type"],
                "event_payload": json.loads(row["event_payload_json"]),
                "prev_hash": row["prev_hash"],
                "hash": row["hash"],
                "timestamp": row["timestamp"],
                "actor_type": row["actor_type"],
                "actor_id": row["actor_id"],
                "request_id": row["request_id"],
            },
        )

    @staticmethod
    def _signature_payload_for_entry(entry: LedgerEntry) -> dict[str, Any]:
        return {
            "ledger_entry_id": entry.ledger_entry_id,
            "transaction_id": entry.transaction_id,
            "event_type": entry.event_type,
            "event_payload": entry.event_payload,
            "prev_hash": entry.prev_hash,
            "hash": entry.hash,
            "timestamp": entry.timestamp.isoformat(),
            "actor_type": entry.actor_type.value,
            "actor_id": entry.actor_id,
            "request_id": entry.request_id,
        }

    def _verify_anchor_head(self, rows: list[Any]) -> None:
        if self.anchor_store is None:
            return
        try:
            latest_anchor = self.anchor_store.latest()
        except Exception as error:
            raise LedgerIntegrityError(
                message="failed to read ledger anchor store",
                details=self._anchor_details(),
            ) from error
        if not rows:
            if latest_anchor is None:
                return
            raise LedgerIntegrityError(
                message="ledger anchor exists but the ledger is empty",
                details=self._anchor_details(),
            )
        if latest_anchor is None:
            raise LedgerIntegrityError(
                message="ledger anchor missing",
                details=self._anchor_details(),
            )
        if self.signing_enabled and latest_anchor.ledger_entry_id != rows[-1][
            "ledger_entry_id"
        ]:
            # An anchor write failed after its entry committed, so the anchor
            # lags the head. With signing, every entry after the anchored one
            # has already passed signature verification, so a lagging anchor
            # cannot hide forged entries; it still has to match an entry in the
            # verified chain, so a truncated or replaced ledger still fails.
            # The next append anchors the head again.
            for index, row in enumerate(rows[:-1]):
                if row["ledger_entry_id"] == latest_anchor.ledger_entry_id:
                    self._assert_anchor_matches_row(latest_anchor, row)
                    log_event(
                        "ledger_anchor_behind_head",
                        anchored_entry_id=latest_anchor.ledger_entry_id,
                        unanchored_entries=len(rows) - index - 1,
                        **self._anchor_details(),
                    )
                    return
        self._assert_anchor_matches_row(latest_anchor, rows[-1])

    def _assert_anchor_matches_row(
        self, anchor: LedgerAnchorRecord, row: Any
    ) -> None:
        details = {
            **self._anchor_details(),
            "anchored_hash": anchor.ledger_hash,
            "ledger_hash": row["hash"],
            "anchored_entry_id": anchor.ledger_entry_id,
            "ledger_entry_id": row["ledger_entry_id"],
        }
        if (
            anchor.ledger_hash != row["hash"]
            or anchor.ledger_entry_id != row["ledger_entry_id"]
        ):
            raise LedgerIntegrityError(
                message="ledger anchor mismatch",
                details=details,
            )
        if self.signing_enabled and anchor.ledger_signature != row["signature"]:
            raise LedgerIntegrityError(
                message="ledger anchor signature mismatch",
                details=details,
            )

    def _anchor_details(self) -> dict[str, str | None]:
        if self.anchor_store is None:
            return {}
        if isinstance(self.anchor_store, FileAnchorStore):
            return {
                "anchor_backend": "file",
                "anchor_path": str(self.anchor_store.path),
            }
        if isinstance(self.anchor_store, HttpAnchorStore):
            return {
                "anchor_backend": "http",
                "anchor_url": self.anchor_store.url,
            }
        return {"anchor_backend": type(self.anchor_store).__name__}

    def audit_status(self) -> LedgerAuditResponse:
        latest_row = self._latest_ledger_row()
        latest_anchor = self._latest_anchor_record()
        return LedgerAuditResponse(
            signing_enabled=self.signing_enabled,
            anchor_backend=self._anchor_details().get("anchor_backend"),
            head=(
                LedgerHeadResponse(
                    ledger_entry_id=latest_row["ledger_entry_id"],
                    transaction_id=latest_row["transaction_id"],
                    event_type=latest_row["event_type"],
                    hash=latest_row["hash"],
                    prev_hash=latest_row["prev_hash"],
                    timestamp=latest_row["timestamp"],
                    actor_type=ActorType(latest_row["actor_type"]),
                    actor_id=latest_row["actor_id"],
                    request_id=latest_row["request_id"],
                    signature_present=bool(latest_row["signature"]),
                )
                if latest_row is not None
                else None
            ),
            latest_anchor=(
                AnchorRecordResponse(
                    anchor_id=latest_anchor.anchor_id,
                    ledger_entry_id=latest_anchor.ledger_entry_id,
                    transaction_id=latest_anchor.transaction_id,
                    ledger_hash=latest_anchor.ledger_hash,
                    ledger_prev_hash=latest_anchor.ledger_prev_hash,
                    ledger_signature=latest_anchor.ledger_signature,
                    anchored_at=latest_anchor.anchored_at,
                )
                if latest_anchor is not None
                else None
            ),
        )

    def list_entries(
        self, *, limit: int = 50, transaction_id: str | None = None
    ) -> list[LedgerEntry]:
        safe_limit = max(1, min(limit, 200))
        query = """
            SELECT ledger_entry_id, transaction_id, event_type, event_payload_json,
                   prev_hash, hash, timestamp, actor_type, actor_id, request_id, signature
            FROM ledger_entries
        """
        parameters: tuple[object, ...]
        if transaction_id is not None:
            query += " WHERE transaction_id = ?"
            parameters = (transaction_id, safe_limit)
        else:
            parameters = (safe_limit,)
        query += " ORDER BY seq DESC LIMIT ?"
        with self.database.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [self._ledger_entry_from_row(row) for row in rows]

    def _latest_ledger_row(self) -> Any | None:
        with self.database.connect() as connection:
            return connection.execute(
                """
                SELECT ledger_entry_id, transaction_id, event_type, prev_hash, hash,
                       timestamp, actor_type, actor_id, request_id, signature
                FROM ledger_entries
                ORDER BY seq DESC
                LIMIT 1
                """
            ).fetchone()

    def _latest_anchor_record(self) -> LedgerAnchorRecord | None:
        if self.anchor_store is None:
            return None
        try:
            return self.anchor_store.latest()
        except Exception as error:
            raise LedgerIntegrityError(
                message="failed to read ledger anchor store",
                details=self._anchor_details(),
            ) from error

    def _ledger_entry_from_row(self, row: Any) -> LedgerEntry:
        return LedgerEntry.model_validate(
            {
                "ledger_entry_id": row["ledger_entry_id"],
                "transaction_id": row["transaction_id"],
                "event_type": row["event_type"],
                "event_payload": json.loads(row["event_payload_json"]),
                "prev_hash": row["prev_hash"],
                "hash": row["hash"],
                "timestamp": row["timestamp"],
                "actor_type": row["actor_type"],
                "actor_id": row["actor_id"],
                "request_id": row["request_id"],
                "signature": row["signature"],
            }
        )
