"""Compensation orchestration."""

from __future__ import annotations

from collections.abc import Mapping

from gaep.app.adapters.base import Adapter
from gaep.app.errors import ValidationError
from gaep.app.models.compensation import CompensationRecord
from gaep.app.models.execution import ExecutionRecord
from gaep.app.models.transaction import TransactionEnvelope


class CompensationService:
    """Runs compensation through an adapter."""

    def __init__(self, adapters: Mapping[str, Adapter]) -> None:
        self.adapters = dict(adapters)

    def check_allowed(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> None:
        self._adapter_for(transaction).check_compensation_allowed(
            transaction, execution
        )

    def compensate(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> CompensationRecord:
        return self._adapter_for(transaction).compensate_transaction(transaction, execution)

    def _adapter_for(self, transaction: TransactionEnvelope) -> Adapter:
        try:
            return self.adapters[transaction.adapter_type]
        except KeyError as error:
            raise ValidationError(
                "unsupported adapter type",
                transaction_id=transaction.transaction_id,
                details={"adapter_type": transaction.adapter_type},
            ) from error
