"""Approval helpers."""

from __future__ import annotations

from datetime import datetime, timezone

from gaep.app.models.transaction import TransactionEnvelope


class ApprovalService:
    """Marks transactions as explicitly approved."""

    def approve(self, transaction: TransactionEnvelope, approved_by: str) -> None:
        transaction.approved_by = approved_by
        transaction.approved_at = datetime.now(timezone.utc)
