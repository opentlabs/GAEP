"""Execution orchestration."""

from __future__ import annotations

from collections.abc import Mapping

from gaep.app.adapters.base import Adapter
from gaep.app.errors import ValidationError
from gaep.app.models.execution import ExecutionRecord
from gaep.app.models.transaction import TransactionEnvelope


class ExecutionService:
    """Executes transactions through an adapter."""

    def __init__(self, adapters: Mapping[str, Adapter]) -> None:
        self.adapters = dict(adapters)

    def check_target_allowed(self, transaction: TransactionEnvelope) -> None:
        self._adapter_for(transaction).check_target_allowed(transaction)

    def execute(self, transaction: TransactionEnvelope) -> ExecutionRecord:
        return self._adapter_for(transaction).execute_transaction(transaction)

    def _adapter_for(self, transaction: TransactionEnvelope) -> Adapter:
        try:
            return self.adapters[transaction.adapter_type]
        except KeyError as error:
            raise ValidationError(
                "unsupported adapter type",
                transaction_id=transaction.transaction_id,
                details={"adapter_type": transaction.adapter_type},
            ) from error
